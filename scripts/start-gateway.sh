#!/bin/bash
# Start the Workrelay MCP gateway on 127.0.0.1:<port>.
#
# Repo template for the per-install <root>/gateway/start-gateway.sh (the live
# copy is installed by hand; see docs/gateway-supervision.md). All paths come
# from the environment so one script fits any install:
#   WORKRELAY_ROOT          install root (default: the parent of this script's dir, i.e. <root>/gateway/..)
#   WORKRELAY_GATEWAY_DIR   gateway dir with mcp.json, gateway.pid, gateway.log (default: $WORKRELAY_ROOT/gateway)
#   WORKRELAY_SRC           workrelay checkout (default: $WORKRELAY_ROOT/workrelay)
#   WORKRELAY_STATE_DIR     bridge state dir (default: $WORKRELAY_ROOT/workrelay-state)
#   WORKRELAY_GATEWAY_PORT  gateway port (default 49380; must match mcp.json "port")
#   WORKRELAY_START_WAIT    seconds to wait for the port after start (default 5)
#   WORKRELAY_NODE          node binary (default: node on PATH)
#   WORKRELAY_START_LOCK_WAIT  seconds to wait for a concurrent start (default WORKRELAY_START_WAIT + 10)
# Concurrent starts are serialized by flock(1) on $WORKRELAY_GATEWAY_DIR/start-gateway.lock
# (pid check, start and pid file write); a second start waits, then sees "already running".
# Exit: 0 running (started or already running), 3 private-mode preflight failed,
# 4 node exited or never listened (see gateway.log), 5 port taken by another process,
# 6 start lock unavailable (flock(1) missing, or another start held it past the lock wait).
set -u
umask 077
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${WORKRELAY_ROOT:-$(dirname "$here")}
G=${WORKRELAY_GATEWAY_DIR:-$ROOT/gateway}
SRC=${WORKRELAY_SRC:-$ROOT/workrelay}
STATE=${WORKRELAY_STATE_DIR:-$ROOT/workrelay-state}
PORT=${WORKRELAY_GATEWAY_PORT:-49380}
WAIT=${WORKRELAY_START_WAIT:-5}
LOCK_WAIT=${WORKRELAY_START_LOCK_WAIT:-$((WAIT + 10))}
NODE=${WORKRELAY_NODE:-node}
CONFIG=$G/mcp.json
PIDFILE=$G/gateway.pid
LOG=$G/gateway.log
LOCKFILE=$G/start-gateway.lock

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(ts) start-gateway: $*" >> "$LOG" 2>/dev/null; }

# Private-directory check: mcp.mjs refuses to start unless these are 0700.
bad=0
for d in "$ROOT" "$G" "$G/issuer" "$G/secrets" "$G/managed" "$STATE"; do
  [ -e "$d" ] || continue  # optional directories (issuer, managed, secrets) may be absent
  m=$(stat -c %a "$d" 2>/dev/null) || { echo "ERROR: cannot stat $d" >&2; bad=1; continue; }
  [ $((8#$m & 8#077)) -eq 0 ] || { echo "ERROR: $d is mode $m; gateway needs 0700. Fix: chmod 700 $d" >&2; bad=1; }
done
# Sensitive files: 0600 and owned by us (names only; contents never read here).
for f in "$CONFIG" "$G"/secrets/* "$G"/issuer/*.json "$G"/issuer/*.sqlite "$G"/managed/*.json "$STATE"/*.json; do
  [ -f "$f" ] || continue
  m=$(stat -c %a "$f" 2>/dev/null) || continue
  o=$(stat -c %u "$f" 2>/dev/null)
  [ $((8#$m & 8#077)) -eq 0 ] || { echo "ERROR: $f is mode $m; needs 0600. Fix: chmod 600 $f" >&2; bad=1; }
  [ "$o" = "$(id -u)" ] || { echo "ERROR: $f is owned by uid $o, not $(id -u)" >&2; bad=1; }
done
[ -f "$CONFIG" ] || { echo "ERROR: missing $CONFIG" >&2; bad=1; }
if [ $bad -ne 0 ]; then log "preflight failed (private modes); not started"; exit 3; fi

# True only when $1 is a live process running mcp.mjs with our config.
is_gateway() {
  local pid=$1 cmd
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null) || return 1
  [[ "$cmd" == *"src/workrelay/mcp.mjs $CONFIG"* || "$cmd" == *"$SRC/src/workrelay/mcp.mjs $CONFIG"* ]]
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }

# Serialize check-pid / start / write-pidfile: two concurrent starts must never
# leave a live gateway without a pid file. fd 9 is closed for the gateway itself.
command -v flock >/dev/null 2>&1 || {
  echo "ERROR: flock(1) not found (util-linux); cannot lock $LOCKFILE" >&2; log "flock missing; not started"; exit 6; }
exec 9>>"$LOCKFILE" || { echo "ERROR: cannot open $LOCKFILE" >&2; exit 6; }
if ! flock -w "$LOCK_WAIT" 9; then
  echo "ERROR: another start-gateway.sh held $LOCKFILE for over ${LOCK_WAIT}s" >&2
  log "start lock busy after ${LOCK_WAIT}s; not started"; exit 6
fi

if [ -f "$PIDFILE" ]; then
  old=$(head -c 32 "$PIDFILE" 2>/dev/null | tr -dc 0-9)
  if is_gateway "$old"; then echo "already running pid $old"; exit 0; fi
  [ -n "$old" ] && log "stale pid file (pid $old is not the gateway); removing"
  rm -f "$PIDFILE"
fi
if listening; then
  echo "ERROR: 127.0.0.1:$PORT is already in use by a process that is not this gateway" >&2
  log "port $PORT busy (not the gateway); not started"; exit 5
fi

cd "$SRC" || { echo "ERROR: missing $SRC" >&2; exit 4; }
log "starting"
setsid nohup "$NODE" src/workrelay/mcp.mjs "$CONFIG" >> "$LOG" 2>&1 < /dev/null 9>&- &
pid=$!
echo "$pid" > "$PIDFILE"
for _ in $(seq 1 $((WAIT * 4))); do
  sleep 0.25
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  if listening; then echo "started pid $pid"; log "started pid $pid port $PORT"; exit 0; fi
done
if kill -0 "$pid" 2>/dev/null; then
  kill "$pid" 2>/dev/null
  echo "ERROR: gateway pid $pid did not listen on 127.0.0.1:$PORT within ${WAIT}s; stopped it (see $LOG)" >&2
  log "pid $pid not listening after ${WAIT}s; stopped"
else
  echo "ERROR: gateway exited at startup (see $LOG)" >&2
  log "pid $pid exited at startup"
fi
rm -f "$PIDFILE"
exit 4
