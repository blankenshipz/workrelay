// Gateway self-checks that used to fail silently after a restore (Fable dec8
// gateway M4): sensitive file modes, issuer store readiness, audit writes.
// Only config key names, file basenames and closed reason codes are logged or
// alerted; never file contents, secret values, tokens or exception text.
import { randomBytes } from 'node:crypto';
import { lstatSync, readdirSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

export const FILE_REASONS = Object.freeze(['missing', 'symlink', 'not_regular_file', 'wrong_owner', 'group_or_other_access', 'hardlinked', 'unreadable']);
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

// Every sensitive file the config names (present ones; required ones flagged
// when missing). Returns [{key, file, reason}] where file is a basename.
export function sensitiveFiles(config, { configPath, sessionNotifyPaths } = {}) {
  const files = [];
  const add = (key, path, optional = true) => { if (typeof path === 'string' && path.startsWith('/')) files.push({ key, path, optional }); };
  add('config', configPath, false);
  add('bridge_config', config.bridge_config, false);
  add('managed_supervisor_file', config.managed_supervisor_file, false);
  add('revocation_file', config.revocation_file, false);
  const notify = config.session_notify;
  if (notify?.enabled !== false && notify) {
    add('session_notify.secrets_file', notify.secrets_file, false);
    const paths = sessionNotifyPaths?.(config);
    add('session_notify.state_file', paths?.statePath);
    add('session_notify.clients_file', paths?.clientsPath);
  }
  if (config.issuer_mode === 'self-hosted' && typeof config.issuer_state_dir === 'string') {
    add('issuer_state_dir', join(config.issuer_state_dir, 'issuer.json'), false);
    add('issuer_state_dir', join(config.issuer_state_dir, 'human.json'), false);
    let names = [];
    try { names = readdirSync(config.issuer_state_dir); } catch { /* reported via issuer.json */ }
    for (const name of names.sort()) if (/\.(sqlite|sqlite3|db)(-wal|-shm)?$/.test(name) || name === 'tokens.json')
      add('issuer_state_dir', join(config.issuer_state_dir, name));
  }
  return files;
}

export function privateFilePreflight(config, options = {}) {
  const failures = [];
  for (const { key, path, optional } of sensitiveFiles(config, options)) {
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

// One gateway.log line and at most one operator alert per distinct
// (check, subject, reason) until the check recovers (clear()).
export function createHealthReporter({ log = () => {}, alert, now = Date.now } = {}) {
  const active = new Map();
  return {
    report(check, reason, subject = '') {
      if (!HEALTH_CHECKS.includes(check)) return false;
      const key = `${check}\0${subject}`;
      if (active.get(key) === reason) return false;
      active.set(key, reason);
      const what = subject ? ` ${subject}` : '';
      try { log(`gateway health: check=${check}${what} reason=${reason}`); } catch { /* ignored */ }
      const event = { type: 'workrelay.gateway.health', schema_version: 2, event_id: 'evt_' + randomBytes(12).toString('hex'), source: 'workrelay',
        at: new Date(now()).toISOString(), check, reason, ...(subject ? { subject } : {}),
        summary: `Workrelay gateway self-check failed: ${check}${what} (${reason}).`,
        guidance: 'An operator must fix this on the gateway host (file modes 0600/0700, owner, issuer store); see gateway.log. Agents cannot fix it.' };
      try { alert?.(event); } catch { /* ignored */ }
      return true;
    },
    clear(check, subject = '') {
      const key = `${check}\0${subject}`;
      if (!active.has(key)) return false;
      active.delete(key);
      try { log(`gateway health: check=${check}${subject ? ` ${subject}` : ''} recovered`); } catch { /* ignored */ }
      return true;
    },
    active: () => [...active.entries()].map(([key, reason]) => { const [check, subject] = key.split('\0'); return { check, subject, reason }; }),
  };
}
