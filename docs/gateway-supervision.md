# Gateway start and supervision

This guide covers the two optional scripts that start the Workrelay 0.7.5
gateway (`node src/workrelay/mcp.mjs <gateway>/mcp.json`) and keep it running.
They need Linux: `bash`, `/proc`, GNU `stat`, `setsid` and `flock`.

To use the start script, copy `scripts/start-gateway.sh` to
`<root>/gateway/start-gateway.sh` (keep a `.bak` of any script already there)
and set the variables below only where your layout differs from the defaults.
Nothing in this repo installs, enables or runs either script for you.

## `scripts/start-gateway.sh`

| Variable | Default |
|---|---|
| `WORKRELAY_ROOT` | the directory above the script's directory (`<root>` when installed as `<root>/gateway/start-gateway.sh`) |
| `WORKRELAY_GATEWAY_DIR` | `$WORKRELAY_ROOT/gateway` (`mcp.json`, `gateway.pid`, `gateway.log`) |
| `WORKRELAY_SRC` | `$WORKRELAY_ROOT/workrelay` |
| `WORKRELAY_STATE_DIR` | `$WORKRELAY_ROOT/workrelay-state` |
| `WORKRELAY_GATEWAY_PORT` | `49380` (must match `port` in `mcp.json`); a whole number from 1 to 65535, anything else is exit 2 and nothing is started or stopped (both scripts) |
| `WORKRELAY_START_WAIT` | `15` seconds (a cold boot is slow); a whole number from 1 to 3600 |
| `WORKRELAY_NODE` | `node`; may be a shell script that runs node with the same arguments |
| `WORKRELAY_START_LOCK_WAIT` | `WORKRELAY_START_WAIT` + 10 seconds; a whole number from 0 (do not wait) to 3610 |
| `WORKRELAY_REPAIR_MODES` | unset; `1` repairs private modes first (see below) |

Any other value for the two waits means the default. The script then writes one
`invalid setting ignored, using: <setting>=<default> ...` warning to stderr and
`gateway.log`, without the rejected value.

What it checks:

- **Private modes.** `<root>`, `gateway`, `gateway/{issuer,secrets,managed}` (when
  present) and the state dir must be 0700. `mcp.json`, `gateway/secrets/*`,
  `gateway/issuer/*.json|*.sqlite`, `gateway/managed/*.json` and
  `<state dir>/*.json` must be 0600 (no group/other bits) and owned by the
  current user. Only names and modes are printed, never contents. Exit 3.
- **Mode repair (opt-in).** A restore can leave these paths 755/644, and the
  gateway then does not start. With `WORKRELAY_REPAIR_MODES=1` the script first
  runs `chmod go-rwx` on those directories, on the files in `issuer`, `secrets`,
  `managed` and the state dir, and on `gateway/*.json`, `*.jsonl*` and `*.log`.
  It only touches paths owned by the current user, only removes permissions, and
  never changes an owner. A symlink, or a path with a symlink anywhere above it,
  is left alone (exception: ancestor links owned by root); a path skipped for its ancestor is named on stderr, and the check
  above then refuses its mode. Point the variables at the real path instead. Each repaired path is logged
  to `gateway.log` as `repaired mode: <path> (was <mode>)`. While the modes were
  open, other local users could read those files: rotate the secrets if that
  matters on your host.
- **"already running" means the gateway.** The pid in `gateway.pid` must be a
  live `node` process whose last two arguments are `src/workrelay/mcp.mjs` and
  `<gateway>/mcp.json`. A stale or recycled pid is logged and the file replaced.
  If `WORKRELAY_NODE` is a wrapper script that does not `exec` node, the pid is
  the shell's; it counts only as `<sh|bash|dash|ash|ksh|zsh> [options] <that
  script> .../src/workrelay/mcp.mjs <gateway>/mcp.json`. A wrapper in another
  language, or one started with different arguments, is not recognised: use
  `exec node "$@"` there. Set the same `WORKRELAY_NODE` for both scripts.
- **"started" means listening.** After launch it polls `127.0.0.1:<port>` for
  up to `WORKRELAY_START_WAIT` seconds. If node exits, or stays up without
  listening, the script exits 4 and removes `gateway.pid`. A gateway that stays
  up gets SIGTERM, up to 4 s to exit, then `kill -9`; the pid file is removed
  only after that. For a wrapper that does not `exec`, the whole process group
  is stopped, node included.
  A port already held by some other process is exit 5.
- **One start at a time.** The pid check, launch and `gateway.pid` write run
  under `flock(1)` on `<gateway>/start-gateway.lock` (0600; the gateway itself
  does not inherit it). A concurrent start waits up to
  `WORKRELAY_START_LOCK_WAIT` seconds (default `WORKRELAY_START_WAIT` + 10) and
  then reports "already running". No `flock`, or the wait running out, is exit 6.
- `umask 077`, so a new `gateway.log` is 0600. The script adds timestamped
  `start-gateway:` lines to `gateway.log`.

| Exit code | Meaning |
|---|---|
| 0 | Started, or already running |
| 2 | Invalid `WORKRELAY_GATEWAY_PORT` |
| 3 | A private-mode check failed, or `mcp.json` is missing |
| 4 | Node exited or never listened, or the source directory is missing |
| 5 | Another process holds the port |
| 6 | The start lock is unavailable |

## `scripts/gateway-supervise.sh`

Every `WORKRELAY_SUPERVISE_INTERVAL` seconds (default 60) it checks that
`gateway.pid` is the gateway (same `/proc` check) and that the port accepts
connections. If not, it runs `start-gateway.sh` (`WORKRELAY_START_SCRIPT`,
default `<gateway>/start-gateway.sh`). A gateway that is alive but not
listening is stopped (as on a start timeout) and restarted after
`WORKRELAY_SUPERVISE_DEAF_CHECKS` failed port checks in a row (default 2, always
1 with `--once`). While starts keep
failing the wait doubles up to `WORKRELAY_SUPERVISE_BACKOFF_MAX` (default 600 s).
All three settings are whole numbers from 1 to 86400, without a unit. Anything else
(such as `60s`, `0` or `08`) means the default, and the supervisor writes one
`invalid setting ignored, using: <setting>=<default> ...` line to
`supervise.log` at start, without the rejected value (`--once` uses none
of them and logs nothing about them).
Each restart writes one timestamped `restart reason=<not_running|not_listening>
result=<ok|failed ...>` line to `<gateway>/supervise.log`. Optionally,
`WORKRELAY_SUPERVISE_ALERT=/path/to/command` is run with a one-line message
when the state changes (for example a script that calls your notify webhook; the
message has no secrets): the gateway was restarted, a restart failed, or the
gateway is back after failed attempts. Further failed attempts are only logged.
`<gateway>/supervise.state` keeps this across `--once` runs.

The alert command gets `WORKRELAY_SUPERVISE_ALERT_TIMEOUT` seconds (an integer
from 1 to 300, default 30; any other value means 30). Then it gets SIGTERM, and
SIGKILL 2 s later, so a hung command cannot stop supervision. A command that
fails or is stopped writes one `alert command failed: exit=<code>` line to
`supervise.log` (124 = timed out, 137 = had to be killed), without the command
or the message. It is not run again for that state change. On a host without
coreutils `timeout` the command still runs, but with no time limit, so a hung
one does stop supervision there; `supervise.log` then has one `alert command not
time-limited: timeout not found` line per supervisor process.

The supervisor takes the same path, port and `WORKRELAY_NODE` variables as the
start script. Its default `WORKRELAY_ROOT` is the directory above its own, so
set `WORKRELAY_ROOT` when you run it from `<root>/workrelay/scripts/`, as the
examples below do. It always runs the start script with
`WORKRELAY_REPAIR_MODES=1`.

`--once` does one check and at most one restart (exit 0 if the gateway is
healthy or was restarted, 1 if the restart failed); with `--once` a live gateway that is not listening is restarted on the
first check. Any other argument prints the usage line and is exit 2; nothing is
checked, started or stopped. The same holds for an invalid
`WORKRELAY_GATEWAY_PORT` (see the table above), which also writes one line to
`supervise.log`, without the rejected value.

### Running it (opt-in)

systemd user unit, `~/.config/systemd/user/workrelay-gateway-supervise.service`:

```ini
[Unit]
Description=Workrelay gateway supervisor

[Service]
Environment=WORKRELAY_ROOT=/path/to/root
ExecStart=/path/to/root/workrelay/scripts/gateway-supervise.sh
Restart=on-failure
# 2 = bad argument or port: a retry cannot help.
RestartPreventExitStatus=2

[Install]
WantedBy=default.target
```

Then `systemctl --user daemon-reload && systemctl --user enable --now
workrelay-gateway-supervise`. For the gateway to survive logout, run
`loginctl enable-linger` once.

Without systemd (for example in a sandbox), use a detached loop:

```sh
WORKRELAY_ROOT=/path/to/root setsid nohup /path/to/root/workrelay/scripts/gateway-supervise.sh \
  >/dev/null 2>&1 </dev/null &
```

or a cron entry: `* * * * * WORKRELAY_ROOT=/path/to/root /path/to/root/workrelay/scripts/gateway-supervise.sh --once`.
The supervisor is a separate process: stop it before you stop the gateway on
purpose (deploys), or it will start the gateway again.
