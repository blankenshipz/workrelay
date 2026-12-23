// Gateway self-checks that used to fail silently after a restore (Fable dec8
// gateway M4): sensitive file modes, issuer store readiness, audit writes.
// Only config key names, file basenames and closed reason codes are logged or
// alerted; never file contents, secret values, tokens or exception text.
import { randomBytes } from 'node:crypto';
import { lstatSync, readdirSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

export const FILE_REASONS = Object.freeze(['missing', 'symlink', 'not_regular_file', 'wrong_owner', 'group_or_other_access', 'hardlinked', 'unreadable',
  'dir_symlink', 'dir_not_directory', 'dir_wrong_owner', 'dir_group_or_other_access', 'dir_unreadable']);
export const HEALTH_CHECKS = Object.freeze(['private_file', 'issuer_store', 'tool_audit']);

// Closed reason for one file that must be 0600-or-stricter, ours, regular,
// not a symlink and singly linked. null when fine (or absent and optional).
export function privateFileReason(path, { optional = false } = {}) {
  let info;
  try { info = lstatSync(path); }
  catch (error) { return error?.code === 'ENOENT' ? (optional ? null : 'missing') : 'unreadable'; }
  if (info.isSymbolicLink()) return 'symlink';
  if (!info.isFile()) return 'not_regular_file';
  if (info.uid !== process.getuid()) return 'wrong_owner';
  if (info.mode & 0o077) return 'group_or_other_access';
  if (info.nlink !== 1) return 'hardlinked';
  return null;
}

// Closed reason for a directory that must be 0700-or-stricter, ours and real.
// null when fine or absent (a missing required file is reported by itself).
export function privateDirReason(path) {
  let info;
  try { info = lstatSync(path); }
  catch (error) { return ['ENOENT', 'ENOTDIR'].includes(error?.code) ? null : 'dir_unreadable'; }
  if (info.isSymbolicLink()) return 'dir_symlink';
  if (!info.isDirectory()) return 'dir_not_directory';
  if (info.uid !== process.getuid()) return 'dir_wrong_owner';
  if (info.mode & 0o077) return 'dir_group_or_other_access';
  return null;
}

// Every sensitive file the config names (present ones; required ones flagged
// when missing). Returns [{key, file, reason}] where file is a basename.
export function sensitiveFiles(config, { configPath, sessionNotifyPaths } = {}) {
  const files = [];
  const add = (key, path, optional = true) => { if (typeof path === 'string' && path.startsWith('/')) files.push({ key, path, optional }); };
  add('config', configPath, false);
  // start-gateway.sh sends our stdout/stderr here, next to mcp.json.
  if (typeof configPath === 'string') add('gateway_log', join(dirname(configPath), 'gateway.log'));
  add('bridge_config', config.bridge_config, false);
  add('managed_supervisor_file', config.managed_supervisor_file, false);
  add('revocation_file', config.revocation_file, false);
  // All absent until first used. With loose modes on the state file or its lock
  // every events transaction fails (unsafe_state_file) and event delivery stops;
  // loose authorization markers are refused by mcp.mjs, which stops events too.
  if (config.events_enabled === true && typeof config.events_state_path === 'string') {
    add('events_state_path', config.events_state_path);
    add('events_state_path', config.events_state_path + '.lock');
    add('events_state_path', config.events_state_path + '.revoke');
    add('events_state_path', config.events_state_path + '.auth');
  }
  const notify = config.session_notify;
  if (notify?.enabled !== false && notify) {
    add('session_notify.secrets_file', notify.secrets_file, false);
    const paths = sessionNotifyPaths?.(config);
    add('session_notify.state_file', paths?.statePath);
    add('session_notify.clients_file', paths?.clientsPath);
    add('session_notify.drop_log', paths?.dropLogPath);
    if (paths?.dropLogPath) add('session_notify.drop_log', paths.dropLogPath + '.1'); // rotated
  }
  if (config.issuer_mode === 'self-hosted' && typeof config.issuer_state_dir === 'string') {
    add('issuer_state_dir', join(config.issuer_state_dir, 'issuer.json'), false);
    add('issuer_state_dir', join(config.issuer_state_dir, 'human.json'), false);
    let names = [];
    try { names = readdirSync(config.issuer_state_dir); } catch { /* reported via issuer.json */ }
    for (const name of names.sort()) if (/\.(sqlite|sqlite3|db)(-wal|-shm)?$/.test(name) || ['tokens.json', 'expiry-watch.json'].includes(name))
      add('issuer_state_dir', join(config.issuer_state_dir, name));
  }
  return files;
}

// Parent directories first (each once, under the first key that names it, as
// `<dir>/`): most private readers refuse a file in a non-private directory, and
// a restore typically resets directory modes.
export function privateFilePreflight(config, options = {}) {
  const failures = [], directories = new Set(), files = sensitiveFiles(config, options);
  for (const { key, path } of files) {
    const directory = dirname(path);
    if (directories.has(directory)) continue;
    directories.add(directory);
    const reason = privateDirReason(directory);
    if (reason) failures.push({ key, file: basename(directory) + '/', reason });
  }
  for (const { key, path, optional } of files) {
    const reason = privateFileReason(path, { optional });
    if (reason) failures.push({ key, file: basename(path), reason });
  }
  return failures;
}

// Why the private config could not be read, as a closed reason (main() only).
export function configFailureReason(path) {
  if (typeof path !== 'string' || !path.startsWith('/')) return 'config_path_invalid';
  try {
    const dir = lstatSync(dirname(path));
    if (!dir.isDirectory() || dir.uid !== process.getuid() || dir.mode & 0o077) return 'config_dir_not_private';
  } catch { return 'config_dir_missing'; }
  const reason = privateFileReason(path);
  if (reason) return `config_${reason}`;
  return 'config_invalid_or_ancestor_unsafe';
}

// Reports the current preflight failures and clears the ones that are fixed.
export function reportPreflight(health, config, options = {}) {
  const failures = privateFilePreflight(config, options);
  const subjects = new Set(failures.map(failure => `${failure.key}:${failure.file}`));
  for (const { check, subject } of health.active()) if (check === 'private_file' && !subjects.has(subject)) health.clear(check, subject);
  for (const failure of failures) health.report('private_file', failure.reason, `${failure.key}:${failure.file}`);
  return failures;
}

// One gateway.log line and at most one operator alert per distinct
// (check, subject, reason) until the check recovers; clear() logs and sends
// one recovery alert for a check that had failed.
export function createHealthReporter({ log = () => {}, alert, now = Date.now } = {}) {
  const active = new Map(); // key -> reasons reported since it last worked, latest last
  function send(check, reason, subject, fields) {
    const event = { type: 'workrelay.gateway.health', schema_version: 2, event_id: 'evt_' + randomBytes(12).toString('hex'), source: 'workrelay',
      at: new Date(now()).toISOString(), check, reason, ...(subject ? { subject } : {}), ...fields };
    try { alert?.(event); } catch { /* ignored */ }
  }
  return {
    report(check, reason, subject = '') {
      if (!HEALTH_CHECKS.includes(check)) return false;
      const key = `${check}\0${subject}`;
      const reasons = active.get(key) ?? new Set();
      const known = reasons.delete(reason);
      reasons.add(reason);
      active.set(key, reasons);
      if (known) return false;
      const what = subject ? ` ${subject}` : '';
      try { log(`gateway health: check=${check}${what} reason=${reason}`); } catch { /* ignored */ }
      send(check, reason, subject, { recovered: false,
        summary: `Workrelay gateway self-check failed: ${check}${what} (${reason}).`,
        guidance: 'An operator must fix this on the gateway host (file modes 0600/0700, owner, issuer store); see gateway.log. Agents cannot fix it.' });
      return true;
    },
    clear(check, subject = '') {
      const key = `${check}\0${subject}`;
      const reasons = active.get(key);
      if (!reasons) return false;
      active.delete(key);
      const what = subject ? ` ${subject}` : '';
      try { log(`gateway health: check=${check}${what} recovered`); } catch { /* ignored */ }
      const reason = [...reasons].at(-1);
      send(check, reason, subject, { recovered: true,
        summary: `Workrelay gateway self-check recovered: ${check}${what} (was ${reason}).`,
        guidance: 'No action needed.' });
      return true;
    },
    active: () => [...active.entries()].map(([key, reasons]) => { const [check, subject] = key.split('\0'); return { check, subject, reason: [...reasons].at(-1) }; }),
  };
}

// Saves the notifier's in-memory state. flush() says when it could not:
// `blocked` (the existing state file is unreadable), `failed` or `nothing_to_save`.
async function flushNotifier(notifier) {
  if (!notifier) return 'none';
  const outcome = await notifier.flush();
  return ['blocked', 'failed', 'nothing_to_save'].includes(outcome) ? outcome : 'flushed';
}
// Where an uncaught error came from: up to five `file:line` pairs, no message
// text (it can quote request data) and no directories.
function errorOrigin(error) {
  const closed = (value, pattern, fallback) => typeof value === 'string' && pattern.test(value) ? value : fallback;
  const code = closed(error?.code, /^[A-Z][A-Z0-9_]{1,40}$/, 'none');
  const name = closed(error?.name, /^[A-Za-z]{1,40}$/, 'unknown');
  const frames = typeof error?.stack !== 'string' ? [] : error.stack.split('\n').filter(line => /^\s+at /.test(line)).slice(0, 5)
    .map(line => line.match(/([\w.-]+:\d+):\d+\)?$/)?.[1]).filter(Boolean);
  return `error=${name} code=${code} at=${frames.join(',') || 'unknown'}`;
}
// Entry point only: SIGTERM/SIGINT and uncaught errors save the notifier state
// (bounded wait) and write one exit line, instead of dying without a trace.
export function installExitHandlers(server, { proc = process, log = () => {}, flushMs = 2000 } = {}) {
  let exiting = false;
  async function finish(status, cause) {
    if (exiting) return;
    exiting = true;
    try { server.expiryWatch?.stop(); } catch { /* ignored */ }
    let timer;
    const state = await Promise.race([flushNotifier(server.sessionNotifier).catch(() => 'failed'),
      new Promise(done => { timer = setTimeout(() => done('timeout'), flushMs); })]);
    clearTimeout(timer);
    try { log(`gateway exit: ${cause} notifier_state=${state}`); } catch { /* ignored */ }
    proc.exit(status);
  }
  proc.on('SIGTERM', () => finish(143, 'signal=SIGTERM'));
  proc.on('SIGINT', () => finish(130, 'signal=SIGINT'));
  proc.on('uncaughtException', (error, origin) => finish(1, `${origin === 'unhandledRejection' ? origin : 'uncaughtException'} ${errorOrigin(error)}`));
}
