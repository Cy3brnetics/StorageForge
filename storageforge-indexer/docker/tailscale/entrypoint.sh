#!/bin/sh
# The stack's own place on a tailnet (docker-compose.yml, service tailscale). It shares the StorageForge container's network,
# as the remote-node tunnel does, so:
#   - the web UI is served on the tailnet at https://<hostname>.<tailnet>.ts.net (tailscale serve, a tailnet certificate),
#     passed to the proxy like any browser, with the Host the tailnet browser sent, so the proxy's limits and headers still apply
#     and the sign-in service sees that name; people sign in there once STORAGEFORGE_TS_DOMAIN is that name (said below);
#   - the server reaches tailnet addresses (100.64.0.0/10) over the tailnet, and everything else (the LAN) the way it always
#     did: no subnet routes, no exit node and no tailnet DNS are taken, so a LAN host stays on the LAN and service names resolve;
#   - from the tailnet, only the web UI comes in: the server's own plain-HTTP port and anything else listening beside it are
#     dropped on tailscale0.
# With no key and no tailnet state from before, it joins nothing and waits. The key: STORAGEFORGE_TS_AUTHKEY, or a file
# mounted at /run/ts-authkey (STORAGEFORGE_TS_AUTHKEY_FILE in docker-compose.yml). It is only needed the first time: the node
# is kept in the sf-tailscale volume. To leave the tailnet, remove the node in the admin console and that volume.
set -eu

STATE=${TS_STATE_DIR:-/var/lib/tailscale}
SOCK=${TS_SOCKET:-/tmp/tailscaled.sock}
NAME=${STORAGEFORGE_TS_HOSTNAME:-storageforge}
UPSTREAM=${STORAGEFORGE_TS_UPSTREAM:-https+insecure://proxy:8444}   # the proxy's listener for this sidecar; its certificate is self-signed: the tailnet one is in front
KEYFILE=${TS_AUTHKEY_PATH:-/run/ts-authkey}

say() { echo "tailscale: $*"; }
idle() { while :; do sleep 3600; done; }

key=''
if [ -r "$KEYFILE" ] && [ -s "$KEYFILE" ]; then
  key=$(tr -d ' \t\r\n' < "$KEYFILE")
fi
[ -n "$key" ] || key=$(printf '%s' "${STORAGEFORGE_TS_AUTHKEY:-}" | tr -d ' \t\r\n')

if [ -z "$key" ] && [ ! -s "$STATE/tailscaled.state" ]; then
  say "no key (STORAGEFORGE_TS_AUTHKEY or STORAGEFORGE_TS_AUTHKEY_FILE): not joining a tailnet"
  idle
fi
case $NAME in ''|-*|*[!A-Za-z0-9-]*) say "not a host name: $NAME: set STORAGEFORGE_TS_HOSTNAME in .env to letters, digits and hyphens (storageforge if unset), then run: docker compose up -d"; exit 2 ;; esac
case $UPSTREAM in https+insecure://?*|https://?*|http://?*) ;; *) say "not an address to serve: $UPSTREAM: set STORAGEFORGE_TS_UPSTREAM in .env to https+insecure://proxy:8444 (or https+insecure://<address>:8444), then run: docker compose up -d"; exit 2 ;; esac

# Never the proxy's published listener (8443, or the port STORAGEFORGE_HTTPS_PORT publishes it on): there nginx tells the app the
# group of this sidecar's own connection, so every tailnet session would show as post-quantum whatever the browser used. The
# listener for this sidecar is 8444, which tells it "relayed". v0.6.11's .env.example suggested an address on 8443, so an upgraded
# .env may still hold one. The app's own check (a request from this container's address reads relayed) cannot see the route through
# a published port, which shows the Docker gateway instead, so this is the guard there. The one exception: with
# STORAGEFORGE_PROXY_TLS_HEADERS off the app believes no group at all, and tailnet sessions read "not known" anyway.
# The port as Go's URL parser and dialer read it: the authority ends at '/', '?' or '#', and 08443 is 8443.
rest=${UPSTREAM#*://}
hostport=${rest%%[/?#]*}
hostport=${hostport##*@}
case $hostport in
  *\]|*\]:) uhost=${hostport%:}; uport='' ;;
  *:*) uhost=${hostport%:*}; uport=${hostport##*:} ;;
  *) uhost=$hostport; uport='' ;;
esac
case $uport in *[!0-9]*) say "not an address to serve: $UPSTREAM (its port is not a number): set STORAGEFORGE_TS_UPSTREAM in .env to https+insecure://proxy:8444 (or https+insecure://<address>:8444), then run: docker compose up -d"; exit 2 ;; esac
if [ -z "$uport" ]; then
  case $UPSTREAM in http://*) uport=80 ;; *) uport=443 ;; esac
fi
number() { n=$1; while [ "${#n}" -gt 1 ] && [ "${n#0}" != "$n" ]; do n=${n#0}; done; printf '%s' "$n"; }
uport=$(number "$uport")
published=$(number "${STORAGEFORGE_HTTPS_PORT:-8443}")
if [ "$uport" = 8443 ] || { [ "$uhost" != proxy ] && [ "$uport" = "$published" ]; }; then
  case $(printf '%s' "${STORAGEFORGE_PROXY_TLS_HEADERS:-1}" | tr '[:upper:]' '[:lower:]') in
    1|true|yes)
      say "not serving the tailnet through $UPSTREAM: that is the proxy's published listener, where StorageForge would be told the group of this sidecar's own connection and show every tailnet session as post-quantum, whatever the browser used."
      say "Set STORAGEFORGE_TS_UPSTREAM=https+insecure://proxy:8444 in .env. Where the log says \"lookup proxy ... no such host\", publish 8444 on this host's address in a docker-compose.override.yml (services: { proxy: { ports: [\"<address>:8444:8444\"] } }) and use https+insecure://<address>:8444. Then run: docker compose up -d"
      exit 2 ;;
    *)
      say "warning: $UPSTREAM is the proxy's published listener. STORAGEFORGE_PROXY_TLS_HEADERS is off, so StorageForge believes no session's TLS group and tailnet sessions show as not known; https+insecure://proxy:8444 is the sidecar's own listener" ;;
  esac
fi

# A tun device puts tailscale0 in this network, which is what lets the server reach tailnet hosts. Without one the UI is still
# served (tailscaled answers it itself), but connections out to tailnet addresses would go the LAN way and fail.
tun=tailscale0
if [ ! -c /dev/net/tun ]; then
  mkdir -p /dev/net 2>/dev/null || :
  mknod /dev/net/tun c 10 200 2>/dev/null || :
fi
if [ ! -c /dev/net/tun ]; then
  tun=userspace-networking
  say "no /dev/net/tun here: the web UI is served on the tailnet, but this server cannot reach tailnet hosts through it"
fi

TS_DEBUG_FIREWALL_MODE=nftables tailscaled --no-logs-no-support --statedir="$STATE" --socket="$SOCK" --tun="$tun" &   # not legacy iptables, whatever the host runs; no log upload to Tailscale (docs/privacy.md)
daemon=$!
trap 'kill "$daemon" 2>/dev/null' TERM INT
i=0
until [ -S "$SOCK" ]; do
  i=$((i + 1))
  [ "$i" -le 30 ] || { say "tailscaled did not start"; exit 1; }
  kill -0 "$daemon" 2>/dev/null || { say "tailscaled exited"; exit 1; }
  sleep 1
done

if [ "$tun" = tailscale0 ]; then
  # Before anything can arrive: from the tailnet, replies to what the server opened, and the web UI. Nothing else.
  # One nftables table for IPv4 and IPv6, in this (the server's) network only. If it cannot be put in place, the server is
  # not put on the tailnet at all: its plain-HTTP port would be open there.
  if ! nft -f - <<'SF_NFT'
add table inet storageforge_tailnet
flush table inet storageforge_tailnet
table inet storageforge_tailnet {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "tailscale0" ct state established,related accept
    iifname "tailscale0" tcp dport 443 accept
    iifname "tailscale0" drop
  }
}
SF_NFT
  then
    say "could not put the firewall table on tailscale0 (nft failed, see above): not joining the tailnet, so the server's own ports stay off it"
    kill "$daemon" 2>/dev/null || :
    exit 1
  fi
fi

# The key goes to `up` as file:PATH, never on its command line, which any local user can read in ps while `up` waits for the
# control server: a 0600 file on this container's /tmp (a tmpfs), removed once `up` returns.
set -- --hostname="$NAME" --accept-dns=false --accept-routes=false --netfilter-mode=off
keytmp=''
if [ -n "$key" ]; then
  keytmp=${TMPDIR:-/tmp}/sf-ts-authkey.$$
  (umask 077 && rm -f "$keytmp" && printf '%s\n' "$key" > "$keytmp") || { say "could not write the key to $keytmp"; kill "$daemon" 2>/dev/null || :; exit 1; }
  key=''
  set -- "$@" --auth-key="file:$keytmp"
fi
if ! tailscale --socket="$SOCK" up "$@"; then
  [ -z "$keytmp" ] || rm -f "$keytmp"
  say "could not join the tailnet: check the key (it may have expired or been used already)"
  kill "$daemon" 2>/dev/null || :
  exit 1
fi
[ -z "$keytmp" ] || rm -f "$keytmp"
say "joined as $NAME ($(tailscale --socket="$SOCK" ip -4 2>/dev/null || echo 'no IPv4 yet'))"

# This node's full name as the tailnet gave it (MagicDNS; another node may hold $NAME already, and this one is then $NAME-1): the
# first DNSName of the status is this node's own. People sign in at that name only once the stack is told it, in
# STORAGEFORGE_TS_DOMAIN: the sign-in service keeps a cookie and a portal address for it, and the proxy answers to it. It is never
# guessed from $NAME. A name in .env that is not this node's (it was renamed, or re-joined as $NAME-1) is not served at all: the
# stack would still sign people in by it, and the tailnet may since have given that name, with a valid certificate, to another
# machine, which could then pass a session cookie or a whole sign-in on through this node. So the web UI is off the tailnet until
# .env says this node's name, and it is taken off again when the node is renamed while this runs (watched below).
WANT=$(printf '%s' "${STORAGEFORGE_TS_DOMAIN:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t\r\n')
WANT=${WANT%.}
node_name() {
  n=$(tailscale --socket="$SOCK" status --json --peers=false 2>/dev/null | awk -F'"' '/"DNSName"[ \t]*:/ { print tolower($4); exit }')
  printf '%s' "${n%.}"
}
serving=0     # 1 serving, 0 not (failed), 2 held back: .env names another node
serve_as() {
  self=$1
  if [ -n "$WANT" ] && [ -n "$self" ] && [ "$self" != "$WANT" ]; then
    tailscale --socket="$SOCK" serve reset >/dev/null 2>&1 || :     # what a start before this one served stays in the node's state
    serving=2
    say "the web UI is not served on the tailnet: .env says STORAGEFORGE_TS_DOMAIN=$WANT, which is not this node's name ($self), and the stack would sign people in by a name the tailnet may have given another machine. Put this line in .env, then run: docker compose up -d"
    say "STORAGEFORGE_TS_DOMAIN=$self"
    return 0
  fi
  if ! tailscale --socket="$SOCK" serve --bg --https=443 "$UPSTREAM"; then
    serving=0
    say "the web UI is not served on the tailnet: turn on MagicDNS and HTTPS certificates in the Tailscale admin console, then restart this container"
    return 0
  fi
  serving=1
  if [ -z "$self" ]; then
    say "web UI on the tailnet: https://$NAME.<your tailnet>.ts.net, passed to $UPSTREAM"
  elif [ "$self" = "$WANT" ]; then
    say "web UI on the tailnet: https://$self, passed to $UPSTREAM; people sign in there too"
  else
    say "web UI on the tailnet: https://$self, passed to $UPSTREAM"
    say "nobody can sign in at https://$self yet. Put this line in .env, then run: docker compose up -d"
    say "STORAGEFORGE_TS_DOMAIN=$self"
  fi
}
SELF=$(node_name)
serve_as "$SELF"

# This shares the server container's network. When that container is made again alone (an update, or a manager such as Arcane
# recreating it outside compose's depends_on), its network is made again and this is left in the old one, where only lo and
# tailscale0 remain: no way out, so the node drops off the tailnet and keeps failing to reach DERP and the control server.
# Stop then, so that Docker's restart policy starts this again in the network the server has now (the sfnet link does the same).
# /proc/net/dev lists the interfaces of this process's own network, with no tool needed in the image.
NETDEV=${STORAGEFORGE_TS_NETDEV:-/proc/net/dev}
EVERY=${STORAGEFORGE_TS_WATCH_EVERY:-10}
alone() {
  [ -r "$NETDEV" ] || return 1
  n=$(awk -F: 'NR > 2 { gsub(/[ \t]/, "", $1); if ($1 != "lo" && $1 != "tailscale0") c++ } END { print c + 0 }' "$NETDEV")
  [ "$n" -eq 0 ]
}
stopping=0
trap 'stopping=1; kill "$daemon" 2>/dev/null' TERM INT
while [ "$stopping" = 0 ] && kill -0 "$daemon" 2>/dev/null; do
  # renamed while running (the admin console): the name .env holds is no longer this node's, so stop serving; named back, serve again
  if [ -n "$WANT" ] && [ "$serving" != 0 ]; then
    now=$(node_name)
    if [ -n "$now" ] && [ "$now" != "$SELF" ]; then
      SELF=$now
      serve_as "$SELF"
    fi
  fi
  if alone; then
    say "the network this was started in is gone (the server container was made again): stopping, to be started again in the one it has now"
    kill "$daemon" 2>/dev/null || :
    wait "$daemon" 2>/dev/null || :
    exit 1
  fi
  sleep "$EVERY" & wait $! 2>/dev/null || :
done
wait "$daemon"
