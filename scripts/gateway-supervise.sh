#!/bin/bash
# Keep the Workrelay MCP gateway up: every WORKRELAY_SUPERVISE_INTERVAL seconds
# (default 60) check that gateway.pid names a live mcp.mjs for our config and
# that 127.0.0.1:<port> accepts connections; otherwise run start-gateway.sh,
# with exponential backoff (WORKRELAY_SUPERVISE_BACKOFF_MAX, default 600 s)
# while starts keep failing. A live gateway that stops listening is given one
# more interval, then stopped and restarted. Every restart is logged to
# $WORKRELAY_GATEWAY_DIR/supervise.log (timestamped, no config contents).
# Optional WORKRELAY_SUPERVISE_ALERT: a command run (no shell) with the event
# text as its single argument after each restart attempt.
#   gateway-supervise.sh           run forever (systemd user unit / nohup)
#   gateway-supervise.sh --once    one check (cron); exit 0 healthy or restarted, 1 restart failed
# Environment as for start-gateway.sh. Not enabled anywhere automatically.
set -u
umask 077
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${WORKRELAY_ROOT:-$(dirname "$here")}
G=${WORKRELAY_GATEWAY_DIR:-$ROOT/gateway}
SRC=${WORKRELAY_SRC:-$ROOT/workrelay}
PORT=${WORKRELAY_GATEWAY_PORT:-49380}
START=${WORKRELAY_START_SCRIPT:-$G/start-gateway.sh}
INTERVAL=${WORKRELAY_SUPERVISE_INTERVAL:-60}
BACKOFF_MAX=${WORKRELAY_SUPERVISE_BACKOFF_MAX:-600}
ALERT=${WORKRELAY_SUPERVISE_ALERT:-}
CONFIG=$G/mcp.json
LOG=$G/supervise.log
export WORKRELAY_ROOT=$ROOT WORKRELAY_GATEWAY_DIR=$G WORKRELAY_SRC=$SRC WORKRELAY_GATEWAY_PORT=$PORT

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(ts) $*" >> "$LOG"; }
alert() { [ -n "$ALERT" ] && "$ALERT" "$1" >/dev/null 2>&1 < /dev/null; return 0; }
pid_of() { head -c 32 "$G/gateway.pid" 2>/dev/null | tr -dc 0-9; }
is_gateway() {
  local pid=$1 cmd
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null) || return 1
  [[ "$cmd" == *"src/workrelay/mcp.mjs $CONFIG"* ]]
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }

deaf=0
REASON=
# Return 0 = restart needed (reason in $REASON). Runs in the main shell so the
# not-listening counter persists between checks.
needs_restart() {
  local pid; pid=$(pid_of)
  if ! is_gateway "$pid"; then REASON=not_running; deaf=0; return 0; fi
  if listening; then deaf=0; return 1; fi
  deaf=$((deaf + 1))
  if [ "$deaf" -lt "${WORKRELAY_SUPERVISE_DEAF_CHECKS:-2}" ]; then return 1; fi
  REASON="not_listening pid=$pid"; kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; deaf=0; return 0
}

restart() {  # $1 reason
  local out rc
  out=$("$START" 2>&1); rc=$?
  out=$(printf '%s' "$out" | tr '\n' ' ' | head -c 400)
  if [ $rc -eq 0 ]; then
    log "restart reason=$1 result=ok: $out"; alert "workrelay gateway restarted (reason $1)"; return 0
  fi
  log "restart reason=$1 result=failed exit=$rc: $out"; alert "workrelay gateway restart FAILED (reason $1, exit $rc); see $LOG"; return 1
}

if [ "${1:-}" = "--once" ]; then
  WORKRELAY_SUPERVISE_DEAF_CHECKS=1
  needs_restart || exit 0
  restart "$REASON"; exit $?
fi

log "supervisor started interval=${INTERVAL}s port=$PORT"
backoff=$INTERVAL
while :; do
  if needs_restart; then
    if restart "$REASON"; then backoff=$INTERVAL; else
      log "next attempt in ${backoff}s"; sleep "$backoff"
      backoff=$((backoff * 2)); [ "$backoff" -gt "$BACKOFF_MAX" ] && backoff=$BACKOFF_MAX
      continue
    fi
  fi
  sleep "$INTERVAL"
done
