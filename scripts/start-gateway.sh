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
#   WORKRELAY_GATEWAY_PORT  gateway port (1 to 65535, default 49380; must match mcp.json "port")
#   WORKRELAY_START_WAIT    seconds to wait for the port after start (1 to 3600, default 15; a cold boot is slow)
#   WORKRELAY_NODE          node binary, or a shell script that runs it with the same arguments (default: node on PATH)
#   WORKRELAY_START_LOCK_WAIT  seconds to wait for a concurrent start (0 to 3610, default WORKRELAY_START_WAIT + 10)
#                           Both are whole numbers; anything else means the default, with one warning.
#   WORKRELAY_REPAIR_MODES  1: before the mode check, remove group/other access (chmod go-rwx) from
#                           our own private directories and files, logging each path. Tighten only:
#                           never adds a permission, never chowns, never touches a symlink or a path behind one
#                           (root-owned ancestor links such as /var -> /private/var are fine).
# Concurrent starts are serialized by flock(1) on $WORKRELAY_GATEWAY_DIR/start-gateway.lock
# (pid check, start and pid file write); a second start waits, then sees "already running".
# Exit: 0 running (started or already running), 2 invalid WORKRELAY_GATEWAY_PORT (nothing done),
# 3 private-mode preflight failed,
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
WAIT=${WORKRELAY_START_WAIT:-15}
LOCK_WAIT=${WORKRELAY_START_LOCK_WAIT:-}
NODE=${WORKRELAY_NODE:-node}
CONFIG=$G/mcp.json
PIDFILE=$G/gateway.pid
LOG=$G/gateway.log
LOCKFILE=$G/start-gateway.lock

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(ts) start-gateway: $*" >> "$LOG" 2>/dev/null; }
# Refused, not defaulted: the default may not be the port in mcp.json, and with a
# wrong port a live gateway looks dead. The rejected value is never printed.
if ! [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$PORT" -gt 65535 ]; then
  echo "ERROR: WORKRELAY_GATEWAY_PORT must be a whole number from 1 to 65535" >&2
  log "invalid WORKRELAY_GATEWAY_PORT; nothing done"; exit 2
fi

# Invalid waits mean the default; the rejected value is never printed.
IGNORED=
[[ "$WAIT" =~ ^[1-9][0-9]{0,3}$ ]] && [ "$WAIT" -le 3600 ] || { WAIT=15; IGNORED=" WORKRELAY_START_WAIT=15"; }
[ -n "$LOCK_WAIT" ] || LOCK_WAIT=$((WAIT + 10))
[[ "$LOCK_WAIT" =~ ^(0|[1-9][0-9]{0,3})$ ]] && [ "$LOCK_WAIT" -le 3610 ] || {
  LOCK_WAIT=$((WAIT + 10)); IGNORED="$IGNORED WORKRELAY_START_LOCK_WAIT=$LOCK_WAIT"; }
if [ -n "$IGNORED" ]; then
  echo "WARNING: invalid setting ignored, using:$IGNORED" >&2; log "invalid setting ignored, using:$IGNORED"
fi

PRIVATE_DIRS=("$ROOT" "$G" "$G/issuer" "$G/secrets" "$G/managed" "$STATE")

# Opt-in repair of the modes a restore resets (WORKRELAY_REPAIR_MODES=1).
symlinked_ancestor() {  # $1 path: print its first ancestor that is a symlink not owned by root
  local p=$1
  [[ "$p" == /* ]] || p=$PWD/$p
  while :; do
    while [[ "$p" == */ ]]; do p=${p%/}; done
    p=${p%/*}
    [ -n "$p" ] || return 1
    while [[ "$p" == */ ]]; do p=${p%/}; done  # "link/" would name its target
    if [ -L "$p" ] && [ "$(stat -c %u "$p" 2>/dev/null)" != 0 ]; then echo "$p"; return 0; fi
  done
}
repair_mode() {  # $1 path: only ours, only if group/other bits are set
  local m link p=$1
  while [[ "$p" == */ && "$p" != / ]]; do p=${p%/}; done  # "link/" would name its target
  [ ! -L "$p" ] && [ -O "$p" ] || return 0
  m=$(stat -c %a "$p" 2>/dev/null) || return 0
  [ $((8#$m & 8#077)) -ne 0 ] || return 0
  if link=$(symlinked_ancestor "$p"); then echo "ERROR: mode of $1 not repaired: $link is a symlink" >&2; return 0; fi
  if chmod go-rwx "$p" 2>/dev/null; then repaired+=("$1 (was $m)"); else echo "ERROR: cannot repair mode of $1" >&2; fi
}
if [ "${WORKRELAY_REPAIR_MODES:-0}" = 1 ]; then
  repaired=()
  # Directories first, parents before children: then nobody else can swap a file.
  for d in "${PRIVATE_DIRS[@]}"; do [ -d "$d" ] && repair_mode "$d"; done
  for f in "$G"/*.json "$G"/*.jsonl* "$G"/*.log "$G"/secrets/* "$G"/issuer/* "$G"/managed/* "$STATE"/*; do
    [ -f "$f" ] && [ ! -L "${f%/*}" ] && repair_mode "$f"  # nor files behind a symlinked directory
  done
  for r in ${repaired[@]+"${repaired[@]}"}; do echo "repaired mode: $r"; log "repaired mode: $r"; done
fi

# Private-directory check: mcp.mjs refuses to start unless these are 0700.
bad=0
for d in "${PRIVATE_DIRS[@]}"; do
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

# True only when $1 is a live node process (or the $NODE shell wrapper around
# one; then WRAPPED=1) whose last two arguments are mcp.mjs and our config, so a
# recycled pid is never taken for the gateway.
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
  # The pid file goes only once the process is gone: never leave an orphan.
  if stop_gateway "$pid"; then how=stopped; else how="killed (ignored SIGTERM)"; fi
  echo "ERROR: gateway pid $pid did not listen on 127.0.0.1:$PORT within ${WAIT}s; $how (see $LOG)" >&2
  log "pid $pid not listening after ${WAIT}s; $how"
else
  echo "ERROR: gateway exited at startup (see $LOG)" >&2
  log "pid $pid exited at startup"
fi
rm -f "$PIDFILE"
exit 4
