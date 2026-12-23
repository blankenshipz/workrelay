#!/bin/bash
# Keep the Workrelay MCP gateway up: every WORKRELAY_SUPERVISE_INTERVAL seconds
# (default 60) check that gateway.pid names a live mcp.mjs for our config and
# that 127.0.0.1:<port> accepts connections; otherwise run start-gateway.sh,
# with exponential backoff (WORKRELAY_SUPERVISE_BACKOFF_MAX, default 600 s)
# while starts keep failing. A live gateway that stops listening is stopped and
# restarted after WORKRELAY_SUPERVISE_DEAF_CHECKS failed port checks in a row
# (default 2, so it gets one more interval; always 1 with --once). All three are
# whole numbers from 1 to 86400; anything else means the default and is logged
# once, without the rejected value. Every restart is logged to $WORKRELAY_GATEWAY_DIR/supervise.log
# (timestamped, no config contents).
# Optional WORKRELAY_SUPERVISE_ALERT: a command run (no shell) with the event
# text as its single argument when the state changes: the gateway was restarted,
# a restart failed (once, not for every further failed attempt), or it is back
# after failed attempts. The state is kept in $WORKRELAY_GATEWAY_DIR/supervise.state
# so --once from cron does not repeat an alert either. The command is stopped
# after WORKRELAY_SUPERVISE_ALERT_TIMEOUT seconds (1-300, default 30); a failed or
# stopped one is logged with its exit code only (124 = timed out). Without
# timeout(1) it runs with no time limit, which is logged once.
# start-gateway.sh is run with WORKRELAY_REPAIR_MODES=1 (tighten-only repair of
# private modes, e.g. after a restore).
#   gateway-supervise.sh           run forever (systemd user unit / nohup)
#   gateway-supervise.sh --once    one check (cron); exit 0 healthy or restarted, 1 restart failed
# Either way exit 2, with nothing started or stopped: unknown arguments, or a
# WORKRELAY_GATEWAY_PORT that is not a whole number from 1 to 65535.
# Environment as for start-gateway.sh. Not enabled anywhere automatically.
set -u
umask 077
if [ $# -gt 1 ] || { [ -n "${1:-}" ] && [ "$1" != --once ]; }; then
  echo "usage: gateway-supervise.sh [--once]" >&2; exit 2
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${WORKRELAY_ROOT:-$(dirname "$here")}
G=${WORKRELAY_GATEWAY_DIR:-$ROOT/gateway}
SRC=${WORKRELAY_SRC:-$ROOT/workrelay}
PORT=${WORKRELAY_GATEWAY_PORT:-49380}
START=${WORKRELAY_START_SCRIPT:-$G/start-gateway.sh}
NODE=${WORKRELAY_NODE:-node}
INTERVAL=${WORKRELAY_SUPERVISE_INTERVAL:-60}
BACKOFF_MAX=${WORKRELAY_SUPERVISE_BACKOFF_MAX:-600}
DEAF_CHECKS=${WORKRELAY_SUPERVISE_DEAF_CHECKS:-2}
ALERT=${WORKRELAY_SUPERVISE_ALERT:-}
ALERT_TIMEOUT=${WORKRELAY_SUPERVISE_ALERT_TIMEOUT:-30}
[[ "$ALERT_TIMEOUT" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$ALERT_TIMEOUT" -le 300 ] || ALERT_TIMEOUT=30
INVALID=
whole() {  # $1 variable name, $2 default: a whole number from 1 to 86400, else the default
  [[ "${!1}" =~ ^[1-9][0-9]{0,4}$ ]] && [ "${!1}" -le 86400 ] && return 0
  INVALID="$INVALID WORKRELAY_SUPERVISE_$1=$2"; printf -v "$1" %s "$2"
}
whole INTERVAL 60
whole BACKOFF_MAX 600
whole DEAF_CHECKS 2
TIMEOUT_BIN=$(command -v timeout 2>/dev/null || true)
CONFIG=$G/mcp.json
LOG=$G/supervise.log
STATE_FILE=$G/supervise.state
export WORKRELAY_ROOT=$ROOT WORKRELAY_GATEWAY_DIR=$G WORKRELAY_SRC=$SRC WORKRELAY_GATEWAY_PORT=$PORT

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(ts) $*" >> "$LOG"; }
# Refused, not defaulted: the default may not be the port in mcp.json, and with a
# wrong port a live gateway looks dead. The rejected value is never printed.
if ! [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$PORT" -gt 65535 ]; then
  echo "ERROR: WORKRELAY_GATEWAY_PORT must be a whole number from 1 to 65535" >&2
  log "invalid WORKRELAY_GATEWAY_PORT; nothing done"; exit 2
fi
unlimited_logged=0
alert() {  # time-limited (given timeout(1)), so a hung command cannot stop supervision
  local rc=0
  [ -n "$ALERT" ] || return 0
  if [ -n "$TIMEOUT_BIN" ]; then
    "$TIMEOUT_BIN" -k 2 "$ALERT_TIMEOUT" "$ALERT" "$1" >/dev/null 2>&1 < /dev/null || rc=$?
  else
    [ "$unlimited_logged" = 1 ] || log "alert command not time-limited: timeout not found"
    unlimited_logged=1
    # exec, so that (as with timeout) $ALERT never names a function or builtin.
    # --: a name starting with - is no option of exec (timeout needs no --).
    (exec -- "$ALERT" "$1") >/dev/null 2>&1 < /dev/null || rc=$?
  fi
  [ "$rc" -eq 0 ] || log "alert command failed: exit=$rc"
  return 0
}
pid_of() { head -c 32 "$G/gateway.pid" 2>/dev/null | tr -dc 0-9; }
# is_gateway, proc_start and stop_gateway are the same as in start-gateway.sh.
# True only when $1 is a live node process (or the $NODE shell wrapper around one; then
# WRAPPED=1) whose last two arguments are mcp.mjs and our config, so a recycled
# pid is never taken for the gateway.
is_gateway() {
  local pid=$1 exe n; local -a argv
  WRAPPED=0
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  mapfile -d '' -t argv 2>/dev/null < "/proc/$pid/cmdline" || return 1
  n=${#argv[@]}
  [ "$n" -ge 3 ] || return 1
  [[ "${argv[n-2]}" == src/workrelay/mcp.mjs || "${argv[n-2]}" == */src/workrelay/mcp.mjs ]] && [ "${argv[n-1]}" = "$CONFIG" ] || return 1
  exe=${argv[0]##*/}
  [[ "$exe" == node || "$exe" == nodejs || "$exe" == "${NODE##*/}" ]] && return 0
  # A shell-script $NODE that runs node as a child instead of exec'ing it stays
  # as `<shell> [options] <that script> .../mcp.mjs <config>`.
  [[ "$exe" =~ ^(sh|bash|dash|ash|ksh|zsh)$ ]] && [ "$n" -ge 4 ] || return 1
  [ "${argv[n-3]}" = "$NODE" ] || [ "${argv[n-3]}" = "$(command -v -- "$NODE" 2>/dev/null)" ] || return 1
  WRAPPED=1
}
# Print the start time of process $1 (field 22 of its stat; the command name,
# field 2, may itself contain spaces and parentheses). Nothing if it is gone.
proc_start() {
  local stat; local -a f
  stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  read -ra f <<< "${stat##*) }"  # from field 3 on
  echo "${f[19]:-}"
}
# SIGTERM gateway $1, wait up to 4 s (it saves its state), then kill -9. A
# wrapper does not pass signals on, so then its own process group is stopped
# (the start script makes it a group leader), node child included. The pid is
# not killed if it was reused by another process during the wait.
stop_gateway() {
  local pid=$1 target=$1 stat started now; local -a f
  started=$(proc_start "$pid")
  if is_gateway "$pid" && [ "$WRAPPED" = 1 ] && stat=$(cat "/proc/$pid/stat" 2>/dev/null); then
    read -ra f <<< "${stat##*) }"  # state ppid pgrp ...
    [ "${f[2]:-}" = "$pid" ] && target=-$pid
  fi
  kill -- "$target" 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8; do kill -0 -- "$target" 2>/dev/null || return 0; sleep 0.5; done
  now=$(proc_start "$pid")
  if [ -n "$now" ]; then
    [ "$now" = "$started" ] || return 0  # another process: ours has exited
  elif [ "$target" = "$pid" ]; then
    return 0  # exited just now
  fi  # else only group members are left; their group id cannot be reused
  kill -9 -- "$target" 2>/dev/null
  for _ in 1 2 3 4; do kill -0 -- "$target" 2>/dev/null || break; sleep 0.25; done
  return 1  # had to be forced
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }

failing=0
[ "$(head -c 16 "$STATE_FILE" 2>/dev/null)" = failed ] && failing=1
set_failing() {  # $1 0|1; kept in memory too, in case the file cannot be written
  [ "$failing" = "$1" ] && return 0
  failing=$1
  if [ "$1" = 1 ]; then echo failed > "$STATE_FILE"; else rm -f "$STATE_FILE"; fi 2>/dev/null
  return 0
}
healthy() {  # up without a restart by us; news only after failed attempts
  [ "$failing" = 1 ] || return 0
  set_failing 0; log "gateway is running again"; alert "workrelay gateway is running again"
}

deaf=0
REASON=
# Return 0 = restart needed (reason in $REASON). Runs in the main shell so the
# not-listening counter persists between checks.
needs_restart() {
  local pid; pid=$(pid_of)
  if ! is_gateway "$pid"; then REASON=not_running; deaf=0; return 0; fi
  if listening; then deaf=0; return 1; fi
  deaf=$((deaf + 1))
  if [ "$deaf" -lt "$DEAF_CHECKS" ]; then return 1; fi
  REASON="not_listening pid=$pid"; stop_gateway "$pid"
  deaf=0; return 0
}

restart() {  # $1 reason
  local out rc
  out=$(WORKRELAY_REPAIR_MODES=1 "$START" 2>&1); rc=$?
  out=$(printf '%s' "$out" | tr '\n' ' ' | head -c 400)
  if [ $rc -eq 0 ]; then
    set_failing 0
    log "restart reason=$1 result=ok: $out"; alert "workrelay gateway restarted (reason $1)"; return 0
  fi
  log "restart reason=$1 result=failed exit=$rc: $out"
  [ "$failing" = 1 ] || alert "workrelay gateway restart FAILED (reason $1, exit $rc); no further alert until it is back; see $LOG"
  set_failing 1; return 1
}

if [ "${1:-}" = "--once" ]; then
  DEAF_CHECKS=1
  needs_restart || { healthy; exit 0; }
  restart "$REASON"; exit $?
fi

[ -z "$INVALID" ] || log "invalid setting ignored, using:$INVALID"
log "supervisor started interval=${INTERVAL}s port=$PORT"
backoff=$INTERVAL
while :; do
  if needs_restart; then
    if restart "$REASON"; then backoff=$INTERVAL; else
      log "next attempt in ${backoff}s"; sleep "$backoff"
      backoff=$((backoff * 2)); [ "$backoff" -gt "$BACKOFF_MAX" ] && backoff=$BACKOFF_MAX
      continue
    fi
  else
    # deaf > 0: not listening yet, so neither healthy nor due for a restart.
    [ "$deaf" -eq 0 ] && { healthy; backoff=$INTERVAL; }
  fi
  sleep "$INTERVAL"
done
