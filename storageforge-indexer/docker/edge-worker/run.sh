#!/bin/sh
# The worker container's supervisor (docker/edge-exit/compose.yml, service worker; the SF Edge design, "Workers on the exits").
# It runs as uid 10007 with nothing but two volumes: /conf, which the exit writes and this reads only, and /data, the workers' own
# (their Durable Objects and their log folder). It never fetches anything and holds no secret.
#
#   /conf/current            the generation to run (a folder name, g-<16 hex>), written by the exit last
#   /conf/<gen>/SHA256SUMS   every file of the generation; checked before anything of it starts. A generation that does not match
#                            is not run, and the one before keeps running
#   /conf/<gen>/<resource>/  one attachment: config.capnp and its files, health.port
#
# One workerd per attachment, so a worker that loops or runs out of memory takes only its own resource down (nginx fails it open
# or closed). Each answers on 127.0.0.1:<health.port>; HEALTH_FAILS failed probes in a row and it is killed and started again,
# which is the watchdog a busy loop needs (workerd has no CPU limit of its own). /data/supervisor.status says what runs, for the
# exit to ship; restarts are written to the resource's log folder as lines the exit gathers.
set -u
umask 0007

CONF=${STORAGEFORGE_EDGE_WORKER_CONF:-/conf}
DATA=${STORAGEFORGE_EDGE_WORKER_DATA:-/data}
WORKERD=${STORAGEFORGE_EDGE_WORKERD:-/usr/bin/workerd}
RUN=${STORAGEFORGE_EDGE_WORKER_RUN:-/tmp/sfe-run}
EVERY=${STORAGEFORGE_EDGE_WORKER_EVERY:-5}
HEALTH_FAILS=3

mkdir -p "$RUN"
gen=''
refused=''

say() { echo "worker: $*"; }

log_line() {      # resource level message: one line in the resource's log folder (the exit ships it, no body ever)
  d="$DATA/logs/$1"
  [ -d "$d" ] || return 0
  now=$(date +%s)
  msg=$(printf '%s' "$3" | tr -d '"\\\000-\037' | cut -c1-500)
  printf '{"t":%s,"level":"%s","msg":"%s"}\n' "$now" "$2" "$msg" > "$d/sup-$now-$$-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ').jsonl" 2>/dev/null || :
}

healthy() {       # port: the worker's health socket answers 200 within 2 seconds (a busy loop accepts, and never answers)
  printf 'GET / HTTP/1.0\r\nHost: health\r\n\r\n' | timeout 3 nc -w 2 127.0.0.1 "$1" 2>/dev/null | head -n 1 | grep -q ' 200 '
}

stop_one() {
  pidf="$RUN/$1.pid"
  [ -f "$pidf" ] || return 0
  pid=$(cat "$pidf")
  kill -TERM "$pid" 2>/dev/null
  n=0
  while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 20 ]; do sleep 0.25; n=$((n + 1)); done
  kill -KILL "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  rm -f "$pidf" "$RUN/$1.fails"
}

start_one() {     # resource folder
  ( cd "$2" && exec "$WORKERD" serve config.capnp config ) &
  echo $! > "$RUN/$1.pid"
  echo 0 > "$RUN/$1.fails"
  echo "$2" > "$RUN/$1.dir"
}

stop_all() {
  for p in "$RUN"/*.pid; do
    [ -e "$p" ] || continue
    r=$(basename "$p" .pid)
    stop_one "$r"
  done
}

verified() {      # generation: its SHA256SUMS hold, and every folder in it is listed
  [ -f "$CONF/$1/SHA256SUMS" ] || return 1
  if [ -s "$CONF/$1/SHA256SUMS" ]; then      # empty: no worker is attached here any more
    ( cd "$CONF/$1" && sha256sum -c -s SHA256SUMS ) || return 1
  fi
  listed=$(sed 's/^[0-9a-f]*  //' "$CONF/$1/SHA256SUMS" | sort)
  there=$(cd "$CONF/$1" && find . -type f ! -name SHA256SUMS | sort)
  [ "$listed" = "$there" ]
}

switch_to() {
  new=$1
  if ! printf '%s' "$new" | grep -Eq '^g-[0-9a-f]{16}$' || [ ! -d "$CONF/$new" ]; then
    say "the generation '$new' is not one: left as it is"
    return 1
  fi
  if ! verified "$new"; then
    say "$new does not match its SHA256SUMS: not run, the one before keeps running"
    return 1
  fi
  stop_all
  for d in "$CONF/$new"/*/; do
    [ -f "$d/config.capnp" ] || continue
    r=$(basename "$d")
    printf '%s' "$r" | grep -Eq '^[a-z0-9][a-z0-9-]{0,62}$' || continue
    start_one "$r" "$d"
  done
  gen=$new
  say "running $new"
}

check_all() {     # the health of each: a dead process or HEALTH_FAILS failed probes in a row and it starts again
  out="generation $gen"
  for p in "$RUN"/*.pid; do
    [ -e "$p" ] || continue
    r=$(basename "$p" .pid)
    pid=$(cat "$p")
    dir=$(cat "$RUN/$r.dir")
    port=$(cat "$dir/health.port" 2>/dev/null)
    fails=$(cat "$RUN/$r.fails" 2>/dev/null || echo 0)
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null
      code=$?
      log_line "$r" error "the worker stopped (exit $code) and was started again"
      say "$r stopped (exit $code): started again"
      start_one "$r" "$dir"
      out="$out
starting $r"
      continue
    fi
    if healthy "$port"; then
      echo 0 > "$RUN/$r.fails"
      out="$out
ok $r"
    else
      fails=$((fails + 1))
      echo "$fails" > "$RUN/$r.fails"
      if [ "$fails" -ge "$HEALTH_FAILS" ]; then
        log_line "$r" error "the worker did not answer $HEALTH_FAILS health probes in a row (a loop, or out of memory): killed and started again"
        say "$r did not answer: killed and started again"
        stop_one "$r"
        start_one "$r" "$dir"
        out="$out
starting $r"
      else
        out="$out
failed $r"
      fi
    fi
  done
  printf '%s\n' "$out" > "$DATA/.supervisor.status.new" && mv -f "$DATA/.supervisor.status.new" "$DATA/supervisor.status"
}

trap 'stop_all; exit 0' TERM INT
"$WORKERD" --version >/dev/null 2>&1 || { say "workerd does not run here"; exit 1; }
say "waiting for the exit's configuration in $CONF"
while :; do
  want=$(cat "$CONF/current" 2>/dev/null | tr -d ' \n')
  if [ -n "$want" ] && [ "$want" != "$gen" ] && [ "$want" != "$refused" ]; then
    switch_to "$want" || refused=$want      # said once; tried again when the exit writes another generation
  fi
  check_all
  sleep "$EVERY" &
  wait $!
done
