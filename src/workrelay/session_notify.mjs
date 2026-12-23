// Per-session progress notifications to the delegating agent, on any agent
// platform: a Grok Bot routine webhook, a Slack incoming webhook, ntfy, or any
// agent's HTTP hook. Opt-in by gateway config (session_notify.enabled).
// Targets come from, in order of precedence:
//  - the caller, per session (workrelay_server_create/message/resume `notify`,
//    or workrelay_server_notify scope session),
//  - the delegating agent's own listener: agents that share one MCP client
//    (OAuth client_id) each register under their stable agent name
//    (workrelay_server_notify scope agent) and pass `agent` on
//    create/message/resume (remembered per session), else
//  - the caller's own client default: each MCP client (OAuth client_id)
//    registers its listener once (workrelay_server_notify scope client, or the
//    notify-register.mjs CLI on the workrelay host) and it applies to every
//    session that client creates, messages or resumes. Stored in a private
//    0600 clients file, resolved at send time, never returned, or
//  - an optional operator fallback (session_notify.default_targets), matched by
//    session directory glob and/or OAuth client id. Its URL/header/HMAC secrets
//    live in a private 0600 secrets file or environment variables, never in the
//    gateway config, and are resolved at send time (never copied to state).
// A per-call target overrides a default; `notify: false` (or the notify tool's
// clear) opts the session out of defaults.
//
// Events are sent ONLY for: a new live permission ask, a run finishing, a
// child failing, or a run stalling. No per-step events. Permission asks and
// completion are never rate limited; everything else is limited to one event
// per session per min_interval_ms (default 2 minutes) and coalesced.
//
// Fail safe: delivery is fire-and-forget from a background poller. Errors are
// recorded as delivery status only; they never affect a tool call or a run.
// Secrets (URL path, header value, HMAC secret) are never returned by any
// tool, log line or event payload; tools see only the URL host and flags.
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { openSync, closeSync, readSync, writeSync, fsyncSync, fstatSync, renameSync, readFileSync, writeFileSync, lstatSync, unlinkSync, constants } from 'node:fs';
import { dirname, basename, join, isAbsolute, resolve as resolvePath } from 'node:path';
import { isIP } from 'node:net';
import { createPinnedWebhookTransport } from './events.mjs';
import { managedText } from './managed_server.mjs';

const SID = /^ses[A-Za-z0-9_-]{1,160}$/;
const HEADER_NAME = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const TARGET_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export const NOTIFY_FORMATS = ['json', 'slack', 'text'];
export const EVENT_SCHEMA_VERSION = 2;
// Upper bound on one serialized event; optional task detail is dropped first.
export const EVENT_MAX_BYTES = 8192;
// Headers a caller may never set: framing, routing, our own event headers.
const RESERVED_HEADERS = new Set(['host', 'content-length', 'content-type', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade',
  'te', 'trailer', 'proxy-authorization', 'proxy-connection', 'expect', 'cookie', 'user-agent']);
const MINUTE = 60000;
const TARGET_FIELDS = ['url', 'header_name', 'header_value', 'hmac_secret', 'format', 'stall_minutes'];

const safePath = value => typeof value === 'string' && value.length <= 4096 && isAbsolute(value) && resolvePath(value) === value;

function validateDefaultTarget(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  if (!Object.keys(entry).every(key => ['name', 'secret', 'env', 'directories', 'clients', 'format', 'stall_minutes'].includes(key))) return false;
  if (typeof entry.name !== 'string' || !TARGET_NAME.test(entry.name)) return false;
  if ((entry.secret === undefined) === (entry.env === undefined)) return false; // exactly one secret source
  if (entry.secret !== undefined && (typeof entry.secret !== 'string' || !TARGET_NAME.test(entry.secret))) return false;
  if (entry.env !== undefined && (!entry.env || typeof entry.env !== 'object' || Array.isArray(entry.env) || typeof entry.env.url !== 'string' ||
      !Object.entries(entry.env).every(([key, value]) => ['url', 'header_name', 'header_value', 'hmac_secret'].includes(key) && typeof value === 'string' && ENV_NAME.test(value)))) return false;
  if (entry.directories !== undefined && (!Array.isArray(entry.directories) || !entry.directories.length || entry.directories.length > 100 ||
      !entry.directories.every(glob => typeof glob === 'string' && glob.length <= 4096 && glob.startsWith('/') && !glob.split('/').includes('..') && !glob.split('/').includes('.')))) return false;
  if (entry.clients !== undefined && (!Array.isArray(entry.clients) || !entry.clients.length || entry.clients.length > 50 ||
      !entry.clients.every(client => typeof client === 'string' && client.length >= 1 && client.length <= 512))) return false;
  if (entry.format !== undefined && !NOTIFY_FORMATS.includes(entry.format)) return false;
  if (entry.stall_minutes !== undefined && (!Number.isSafeInteger(entry.stall_minutes) || entry.stall_minutes < 1 || entry.stall_minutes > 1440)) return false;
  return true;
}

export function validateSessionNotifySettings(value) {
  if (value === undefined) return;
  const ints = { stall_minutes: [1, 1440], tool_stall_minutes: [1, 1440], min_interval_ms: [30000, 3600000], poll_interval_ms: [5000, 600000], max_targets: [1, 1000], ttl_hours: [1, 720],
    undelivered_max_age_hours: [1, 720] };
  const defaults = value?.default_targets;
  const ok = value && typeof value === 'object' && !Array.isArray(value) && value.enabled === true &&
    Object.keys(value).every(key => ['enabled', 'state_file', 'secrets_file', 'clients_file', 'default_targets', 'permission_park_log', 'resume_state_file', 'drop_log', ...Object.keys(ints)].includes(key)) &&
    (value.drop_log === undefined || safePath(value.drop_log)) &&
    (value.state_file === undefined || typeof value.state_file === 'string' && value.state_file.startsWith('/') && !value.state_file.split('/').includes('..')) &&
    (value.secrets_file === undefined || safePath(value.secrets_file)) && (value.permission_park_log === undefined || safePath(value.permission_park_log)) && (value.resume_state_file === undefined || safePath(value.resume_state_file)) && (value.clients_file === undefined || safePath(value.clients_file)) &&
    (defaults === undefined || Array.isArray(defaults) && defaults.length <= 50 && defaults.every(validateDefaultTarget) &&
      new Set(defaults.map(entry => entry.name)).size === defaults.length &&
      (value.secrets_file !== undefined || defaults.every(entry => entry.secret === undefined))) &&
    Object.entries(ints).every(([key, [min, max]]) => value[key] === undefined || Number.isSafeInteger(value[key]) && value[key] >= min && value[key] <= max);
  if (!ok) throw Error('invalid session_notify configuration');
}

// Where the notifier keeps its private files for a validated gateway config:
// the state file and the per-client defaults file (shared with the CLI).
export function sessionNotifyPaths(config) {
  const settings = config?.session_notify ?? {};
  const base = config?.managed_supervisor_file ? dirname(config.managed_supervisor_file) : null;
  const statePath = settings.state_file ?? (base && join(base, 'session-notify.json'));
  return { statePath, clientsPath: settings.clients_file ?? (base && join(base, 'notify-clients.json')),
    // Every dropped event (no header values, no URL path): JSON lines.
    dropLogPath: settings.drop_log ?? (statePath ? join(dirname(statePath), 'session-notify-drops.jsonl') : null) };
}

// Standard Webhooks (https://www.standardwebhooks.com) HMAC-SHA256 signature:
// base64(HMAC(key, `${id}.${timestamp}.${body}`)), sent as `v1,<sig>`. The
// secret is `whsec_<base64>` (24-64 key bytes, as for MCP Events); the decoded
// bytes are the key, exactly as Standard Webhooks libraries expect.
export function signStandardWebhook(secret, id, timestamp, body) {
  const key = Buffer.from(secret.slice(6), 'base64');
  return 'v1,' + createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest('base64');
}

function validHmacSecret(secret) {
  if (typeof secret !== 'string' || !/^whsec_[A-Za-z0-9+/]+={0,2}$/.test(secret)) return false;
  const bytes = Buffer.from(secret.slice(6), 'base64');
  return bytes.length >= 24 && bytes.length <= 64 && bytes.toString('base64') === secret.slice(6);
}

// Caller-supplied target. Public HTTPS only (no IP literals, credentials,
// fragments or non-443 ports); the pinned transport additionally rejects any
// DNS answer that is not a public address, at send time, and never redirects.
export function validateNotifyTarget(input) {
  const fail = reason => { throw Object.assign(Error('invalid notify target'), { reason }); };
  if (!input || typeof input !== 'object' || Array.isArray(input)) fail('invalid_target');
  if (Object.keys(input).some(key => !TARGET_FIELDS.includes(key))) fail('unknown_field');
  let url;
  try { url = new URL(input.url); } catch { fail('invalid_url'); }
  // A trailing-dot FQDN (`localhost.`) must not slip past the name checks.
  if (url.hostname.endsWith('.')) fail('invalid_url');
  if (typeof input.url !== 'string' || input.url.length > 2048 || url.protocol !== 'https:' || url.username || url.password || url.hash ||
      (url.port && url.port !== '443') || isIP(url.hostname) || url.hostname.startsWith('[') || !url.hostname.includes('.') ||
      /(^|\.)(localhost|local|internal|invalid|test|example|lan|home|arpa)$/i.test(url.hostname)) fail('invalid_url');
  if ((input.header_name === undefined) !== (input.header_value === undefined)) fail('header_pair_required');
  if (input.header_name !== undefined && (typeof input.header_name !== 'string' || !HEADER_NAME.test(input.header_name) ||
      RESERVED_HEADERS.has(input.header_name.toLowerCase()) || /^x-workrelay-/i.test(input.header_name) || /^webhook-/i.test(input.header_name))) fail('invalid_header_name');
  if (input.header_value !== undefined && (typeof input.header_value !== 'string' || !input.header_value.length || input.header_value.length > 1024 ||
      !/^[\x20-\x7e]+$/.test(input.header_value))) fail('invalid_header_value');
  if (input.hmac_secret !== undefined && !validHmacSecret(input.hmac_secret)) fail('invalid_hmac_secret');
  if (input.format !== undefined && !NOTIFY_FORMATS.includes(input.format)) fail('invalid_format');
  if (input.stall_minutes !== undefined && (!Number.isSafeInteger(input.stall_minutes) || input.stall_minutes < 1 || input.stall_minutes > 1440)) fail('invalid_stall_minutes');
  return { url: url.href, ...(input.header_name ? { header_name: input.header_name, header_value: input.header_value } : {}),
    ...(input.hmac_secret ? { hmac_secret: input.hmac_secret } : {}), ...(input.format && input.format !== 'json' ? { format: input.format } : {}),
    ...(input.stall_minutes ? { stall_minutes: input.stall_minutes } : {}) };
}

// Private file checks shared by the state and secrets files: owner-only
// directory, regular owner-only file, no symlinks.
function privateDirectory(path) {
  const dir = lstatSync(dirname(path));
  return dir.isDirectory() && !dir.isSymbolicLink() && dir.uid === process.getuid() && !(dir.mode & 0o077);
}
// O_NONBLOCK: a FIFO at the path must not block the event loop.
const READ_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
export function readPrivateJSON(path, maxBytes = 65536) {
  const refuse = () => { throw Object.assign(Error('not private'), { reason: 'secrets_file_not_private' }); };
  if (!privateDirectory(path)) refuse();
  const fd = openSync(path, READ_FLAGS);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.mode & 0o077 || stat.size > maxBytes) refuse();
    // The file may grow after the size check: read at most one byte past the limit.
    const chunks = [];
    for (let total = 0; ;) {
      const chunk = Buffer.allocUnsafe(Math.min(65536, maxBytes + 1 - total)), count = readSync(fd, chunk, 0, chunk.length, null);
      if (!count) break;
      total += count; chunks.push(chunk.subarray(0, count));
      if (total > maxBytes) refuse();
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } finally { closeSync(fd); }
}

// `/a/b` matches /a/b and anything below it; globs (`*` one segment, `**` any
// depth, `?` one character) match the whole path.
export function directoryMatcher(globs) {
  const patterns = globs.map(raw => {
    const glob = raw.length > 1 ? raw.replace(/\/+$/, '') : raw; // `/a/b/` means `/a/b`
    if (!/[*?]/.test(glob)) return directory => directory === glob || directory.startsWith(glob === '/' ? '/' : glob + '/');
    let source = '';
    for (let i = 0; i < glob.length; i++) {
      if (glob.startsWith('/**', i) && (i + 3 === glob.length || glob[i + 3] === '/')) { source += '(?:/.*)?'; i += 2; }
      else if (glob.startsWith('**', i)) { source += '.*'; i += 1; }
      else if (glob[i] === '*') source += '[^/]*';
      else if (glob[i] === '?') source += '[^/]';
      else source += glob[i].replace(/[\\^$.|+()[\]{}]/g, '\\$&');
    }
    const regex = new RegExp(`^${source}$`);
    return directory => regex.test(directory);
  });
  return directory => typeof directory === 'string' && patterns.some(test => test(directory));
}

/**
 * Gateway default targets. Matching uses only config; secrets are read at
 * use time from the private secrets file or the environment, so filling the
 * secrets file takes effect without a restart and secrets never enter the
 * notifier state file.
 */
export function createDefaultTargets({ entries = [], secretsFile, env = process.env } = {}) {
  const compiled = entries.map(entry => ({ ...entry, matchDirectory: entry.directories ? directoryMatcher(entry.directories) : () => true }));
  const byName = new Map(compiled.map(entry => [entry.name, entry]));
  const clientMatches = (entry, clientID) => !entry.clients || entry.clients.includes(clientID);
  return {
    size: compiled.length,
    has: name => byName.has(name),
    // Any default that could apply to this client (directory not yet known).
    mayMatch: clientID => compiled.some(entry => clientMatches(entry, clientID)),
    match: ({ directory, client_id: clientID }) => compiled.find(entry => clientMatches(entry, clientID) && entry.matchDirectory(directory)) ?? null,
    resolve(name) {
      const entry = byName.get(name);
      if (!entry) return { reason: 'default_target_removed' };
      let raw;
      if (entry.secret !== undefined) {
        let file;
        try { file = readPrivateJSON(secretsFile); } catch (error) { return { reason: error.reason ?? 'secrets_file_unavailable' }; }
        if (file?.version !== 1 || !file.targets || typeof file.targets !== 'object' || Array.isArray(file.targets)) return { reason: 'secrets_file_invalid' };
        raw = file.targets[entry.secret];
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { reason: 'secret_entry_missing' };
      } else raw = Object.fromEntries(Object.entries(entry.env).map(([key, variable]) => [key, env[variable]]));
      // Empty values are "not set": a placeholder entry is inert.
      const fields = Object.fromEntries(Object.entries(raw).filter(([key, value]) => ['url', 'header_name', 'header_value', 'hmac_secret', 'format'].includes(key) &&
        value !== undefined && value !== null && value !== ''));
      if (!fields.url) return { reason: 'url_not_configured' };
      try { return { target: validateNotifyTarget({ ...(entry.format ? { format: entry.format } : {}), ...fields }), stall_minutes: entry.stall_minutes }; }
      catch (error) { return { reason: `secret_entry_${error.reason ?? 'invalid'}` }; }
    },
  };
}

// Redacted view of a resolved target: never the URL path, header value or HMAC secret.
export function redactTarget(target) {
  return { url_host: target ? new URL(target.url).host : null, secret_header: target?.header_name ?? null, signed: Boolean(target?.hmac_secret),
    format: target?.format ?? 'json' };
}

const CLIENT_ID = /^[\x21-\x7e]{1,512}$/;
export const validClientID = value => typeof value === 'string' && CLIENT_ID.test(value) && !['__proto__', 'constructor', 'prototype'].includes(value);
// Stable agent name, chosen by the agent itself ("Harny", "Scanner"): several
// agents that share one MCP connection (one OAuth client) each register their
// own listener under (client_id, agent).
export const AGENT_NAME = /^[A-Za-z0-9._-]{1,64}$/;
export const validAgentName = value => typeof value === 'string' && AGENT_NAME.test(value) && !['__proto__', 'constructor', 'prototype'].includes(value);
const MAX_CLIENTS = 100;
const MAX_AGENTS = 100; // per client

/**
 * Per-client and per-agent default targets ("register your own listener
 * once"). Keyed by the authenticated OAuth client_id and, optionally, the
 * agent's own stable name under that client. Stored in a private 0600 file
 * (owner-only directory, no symlinks, atomic replace) that both the gateway
 * and the notify-register CLI write; read at use time, so CLI changes apply
 * without a restart. Secrets are never returned: callers see only redacted
 * views. File: { version: 1, clients: { id: entry } }, or version 2 with agents: { id: { name: entry } }.
 */
export function createClientDefaults({ file, now = Date.now } = {}) {
  const plain = value => value && typeof value === 'object' && !Array.isArray(value);
  function readAll() {
    if (!file) return { clients: new Map(), agents: new Map() };
    let data;
    try { data = readPrivateJSON(file, 1048576); }
    catch (error) { return error?.code === 'ENOENT' ? { clients: new Map(), agents: new Map() } : { error: error.reason ?? 'clients_file_unavailable' }; }
    if (![1, 2].includes(data?.version) || !plain(data.clients) || data.agents !== undefined && !plain(data.agents)) return { error: 'clients_file_invalid' };
    return { clients: new Map(Object.entries(data.clients).filter(([id, entry]) => validClientID(id) && plain(entry))),
      agents: new Map(Object.entries(data.agents ?? {}).filter(([id, byName]) => validClientID(id) && plain(byName))
        .map(([id, byName]) => [id, new Map(Object.entries(byName).filter(([name, entry]) => validAgentName(name) && plain(entry)))])) };
  }
  // Exact lookup: the agent's own entry when `agent` is given, else the
  // client entry. { state: 'present', entry } | { state: 'absent' } | { state: 'error', reason }
  function lookupExact(clientID, agent) {
    if (!validClientID(clientID) || agent !== undefined && !validAgentName(agent)) return { state: 'absent' };
    const all = readAll();
    if (all.error) return { state: 'error', reason: all.error };
    const entry = agent !== undefined ? all.agents.get(clientID)?.get(agent) : all.clients.get(clientID);
    return entry ? { state: 'present', entry } : { state: 'absent' };
  }
  // Effective lookup for delegation: the agent's own listener, else the
  // client's. `agent` in the result names the agent entry used, if any.
  function lookup(clientID, agent) {
    if (agent !== undefined && validAgentName(agent)) {
      const own = lookupExact(clientID, agent);
      if (own.state !== 'absent') return own.state === 'present' ? { ...own, agent } : own;
    }
    return lookupExact(clientID);
  }
  function resolveEntry(entry) {
    const { stall_minutes: stall, ...fields } = Object.fromEntries(Object.entries(entry).filter(([key]) => TARGET_FIELDS.includes(key)));
    try { return { target: validateNotifyTarget(fields), ...(stall ? { stall_minutes: stall } : {}) }; }
    catch (error) { return { reason: `client_default_${error.reason ?? 'invalid'}` }; }
  }
  function view(clientID, entry, agent) {
    const resolved = resolveEntry(entry);
    return { client_id: clientID, ...(agent !== undefined ? { agent } : {}), configured: Boolean(resolved.target), ...(resolved.reason ? { reason: resolved.reason } : {}), ...redactTarget(resolved.target),
      ...(entry.stall_minutes ? { stall_minutes: entry.stall_minutes } : {}), updated_at: entry.updated_at ?? null, updated_by: entry.updated_by ?? null };
  }
  // Version 2 when agent entries exist, so a pre-agent reader (which would
  // rewrite the file without them) fails closed instead of erasing them.
  function write(all) {
    const agents = Object.fromEntries([...all.agents].filter(([, byName]) => byName.size).map(([id, byName]) => [id, Object.fromEntries(byName)]));
    writePrivateJSON(file, { version: Object.keys(agents).length ? 2 : 1, clients: Object.fromEntries(all.clients), ...(Object.keys(agents).length ? { agents } : {}) });
  }
  const fail = reason => { throw Object.assign(Error('client default unavailable'), { reason }); };
  const checkAgent = agent => { if (agent !== undefined && !validAgentName(agent)) fail('invalid_agent'); };
  return {
    lookup, lookupExact,
    any: () => { const all = readAll(); return Boolean(all.error || all.clients.size || [...all.agents.values()].some(byName => byName.size)); },
    // Exact: the agent's entry (agent given) or the client entry.
    resolve(clientID, agent) {
      const found = lookupExact(clientID, agent);
      if (found.state === 'error') return { reason: found.reason };
      if (found.state === 'absent') return { reason: agent !== undefined ? 'agent_default_removed' : 'client_default_removed' };
      return resolveEntry(found.entry);
    },
    get(clientID, agent) {
      const found = lookupExact(clientID, agent);
      return found.state === 'present' ? view(clientID, found.entry, agent) :
        found.state === 'error' ? { client_id: clientID, ...(agent !== undefined ? { agent } : {}), error: found.reason } : null;
    },
    list() {
      const all = readAll();
      return all.error ? { error: all.error } : { clients: [...all.clients].map(([id, entry]) => view(id, entry)),
        agents: [...all.agents].flatMap(([id, byName]) => [...byName].map(([name, entry]) => view(id, entry, name))) };
    },
    // `by` is a non-secret label ("mcp" or "cli") recorded for operators.
    set(clientID, rawTarget, { by = 'mcp', agent } = {}) {
      if (!file) fail('clients_file_not_configured');
      if (!validClientID(clientID)) fail('invalid_client_id');
      checkAgent(agent);
      const target = validateNotifyTarget(rawTarget);
      const all = readAll();
      if (all.error) fail(all.error);
      const known = all.clients.has(clientID) || all.agents.has(clientID);
      if (!known && new Set([...all.clients.keys(), ...all.agents.keys()]).size >= MAX_CLIENTS) fail('too_many_clients');
      const entry = { ...target, updated_at: new Date(now()).toISOString(), updated_by: by };
      if (agent === undefined) all.clients.set(clientID, entry);
      else {
        const byName = all.agents.get(clientID) ?? new Map();
        if (!byName.has(agent) && byName.size >= MAX_AGENTS) fail('too_many_agents');
        byName.set(agent, entry); all.agents.set(clientID, byName);
      }
      write(all);
      return view(clientID, entry, agent);
    },
    clear(clientID, { agent } = {}) {
      if (!file) fail('clients_file_not_configured');
      checkAgent(agent);
      const all = readAll();
      if (all.error) fail(all.error);
      const had = agent === undefined ? all.clients.delete(clientID) : Boolean(all.agents.get(clientID)?.delete(agent));
      if (had) write(all);
      return { client_id: clientID, ...(agent !== undefined ? { agent } : {}), cleared: had };
    },
  };
}

export function writePrivateJSON(path, data) {
  if (!privateDirectory(path)) throw Object.assign(Error('directory not private'), { reason: 'directory_not_private' });
  const text = JSON.stringify(data);
  const temporary = join(dirname(path), `.${basename(path)}.${randomBytes(6).toString('hex')}`);
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    // writeFileSync, not writeSync: a short write (full disk) must fail, not be renamed into place.
    try { writeFileSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(temporary, path);
  } catch (error) { try { unlinkSync(temporary); } catch { /* ignored */ } throw error; }
}

// Private state file: owner-only directory and file, atomic replace, no symlinks.
// null: a file may exist but cannot be read safely now, so it must not be
// replaced. A missing or corrupt file, or another version, is an empty state.
function loadState(path) {
  let fd;
  try {
    if (!privateDirectory(path)) return null;
    fd = openSync(path, READ_FLAGS);
    if (!fstatSync(fd).isFile()) return null;
    const text = readFileSync(fd, 'utf8');
    const data = JSON.parse(text);
    return data?.version === 1 && data.targets && typeof data.targets === 'object' ? data : {};
  } catch (error) { return error?.code === 'ENOENT' || error instanceof SyntaxError ? {} : null; }
  finally { if (fd !== undefined) closeSync(fd); }
}
function saveState(path, state) { writePrivateJSON(path, { version: 1, ...state }); }

// Task detail for finished/failed/permission_asked (schema 2): harness
// self-reported outcome, checks, review verdict and reviewed tree, HEAD
// before/after, blocker/next action and usage, bounded to 3 tasks.
export function taskFields(detail) {
  if (!detail || typeof detail !== 'object') return {};
  const tasks = Array.isArray(detail.tasks) ? detail.tasks.slice(0, 3).map(task => ({ task_id: task.task_id, status: task.status,
    checks: (task.checks ?? []).slice(0, 12), checks_passed: task.checks_passed, checks_total: task.checks_total,
    last_reported_status: task.last_reported_status ?? null,
    ...Object.fromEntries(['review_verdict', 'reviewed_tree', 'head_before', 'head_after', 'blocker', 'next_action', 'usage']
      .filter(key => task[key] !== undefined).map(key => [key, task[key]])) })) : undefined;
  return { task: { status: typeof detail.status === 'string' ? detail.status : 'unknown', verification: detail.verification ?? 'unverified',
    ...(tasks ? { tasks } : {}), ...(detail.tasks?.length > 3 ? { tasks_omitted: detail.tasks.length - 3 } : {}) } };
}
// Size cap: shrink task detail, then drop it, so the event stays deliverable.
export function capEvent(event, maxBytes = EVENT_MAX_BYTES) {
  const size = value => Buffer.byteLength(JSON.stringify(value));
  if (size(event) <= maxBytes || !event.task) return event;
  const slim = { ...event, task: { status: event.task.status, verification: event.task.verification,
    ...(event.task.tasks ? { tasks: event.task.tasks.map(({ checks: _checks, ...task }) => task) } : {}) }, truncated: true };
  if (size(slim) <= maxBytes) return slim;
  const { task, ...rest } = slim;
  return { ...rest, task: { status: task.status, verification: task.verification }, truncated: true };
}

// Harness auto-deny records (permission-park.jsonl / deny-log lines with
// `event`/`type`/`kind` = `ask_timeout_denied` or `ask_hard_denied`) and native
// "reject" replies for asks this target was told about. Rule/reason are
// redacted and bounded like other event text; the event always says rejected,
// never approved or pending.
//
// Identity: a native ask carries a string permissionID. A hook or shell-guard
// hard deny never became an ask, so its permissionID is null; it is identified
// by `denyID` (harness >= the M3 change) and/or `callID`. The dedupe key is
// `permissionID`, else `call:<callID>`, else `deny:<denyID>`, so one tool call
// denied by an older harness (callID only) and a newer one (denyID = callID)
// is reported once. Record shape written by the harness (one JSON line):
//   {event:"ask_hard_denied", denyID, callID, permissionID:null, sessionID,
//    parentSessionID?, rule, action, source?, reason?, ts}
// `ts` is epoch milliseconds or an ISO-8601 string.
export const AUTO_DENY_KINDS = new Set(['ask_timeout_denied', 'ask_hard_denied']);
const str = value => typeof value === 'string' && value.length > 0 && value.length <= 512 ? value : undefined;
export function recordTime(entry) {
  const raw = entry.ts ?? entry.at ?? entry.time ?? entry.timestamp;
  if (Number.isSafeInteger(raw) && raw > 0) return raw;
  if (typeof raw === 'string' && raw.length <= 64) { const parsed = Date.parse(raw); if (Number.isFinite(parsed)) return parsed; }
  return undefined;
}
export function parseAutoDenials(text, maxLines = 2000) {
  if (typeof text !== 'string') return [];
  const out = [];
  for (const line of text.split('\n').slice(-maxLines)) {
    let entry; try { entry = JSON.parse(line); } catch { continue; }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const kind = [entry.event, entry.type, entry.kind].find(value => AUTO_DENY_KINDS.has(value));
    if (!kind) continue;
    const permissionID = str(entry.permission_id ?? entry.permissionID ?? entry.request_id ?? entry.id);
    const callID = str(entry.call_id ?? entry.callID);
    const denyID = str(entry.deny_id ?? entry.denyID);
    const key = permissionID ?? (callID ? `call:${callID}` : denyID ? `deny:${denyID}` : undefined);
    if (!key) continue;
    out.push(autoDenial({ permission_id: permissionID, call_id: callID, deny_id: denyID, key,
      session_id: entry.session_id ?? entry.sessionID, parent_session_id: entry.parent_session_id ?? entry.parentSessionID,
      rule: entry.rule, action: entry.action, reason: entry.reason ?? kind, source: kind, at: recordTime(entry) }));
  }
  return out;
}
export function autoDenial({ permission_id, call_id, deny_id, key, session_id, parent_session_id, rule, action, reason, source, at }) {
  const text = (value, max) => typeof value === 'string' && value ? managedText(value, max).text : null;
  const denial = { permission_id: text(permission_id, 200), child_session_id: text(session_id, 200), rule: text(rule, 240),
    reason: text(reason, 400), source: text(source, 40) ?? 'native_reject', decision: 'rejected', approved: false, pending: false };
  // Additive (schema 2): present only for id-less hook/shell-guard denies.
  if (typeof call_id === 'string' && call_id) denial.call_id = text(call_id, 200);
  if (typeof deny_id === 'string' && deny_id) denial.deny_id = text(deny_id, 200);
  if (typeof parent_session_id === 'string' && parent_session_id) denial.parent_session_id = text(parent_session_id, 200);
  if (typeof action === 'string' && action) denial.action = text(action, 80);
  if (Number.isSafeInteger(at)) denial.denied_at = new Date(at).toISOString();
  Object.defineProperty(denial, 'key', { value: key ?? permission_id, enumerable: false });
  Object.defineProperty(denial, 'at', { value: at, enumerable: false });
  return denial;
}
function readTail(path, maxBytes = 262144) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const size = fstatSync(fd).size;
    const buffer = Buffer.alloc(Math.min(size, maxBytes));
    readSync(fd, buffer, 0, buffer.length, Math.max(0, size - buffer.length));
    return buffer.toString('utf8');
  } catch { return ''; }
  finally { if (fd !== undefined) closeSync(fd); }
}

// Event detection for a blocking wait (workrelay_server_wait). `view` is the
// session_watch shape (see managed_server.mjs); `state` is the caller's
// per-wait memory: { initial_pending: Set, initial_failed: Set, saw_work,
// first_idle_at, last_signature, last_progress_at }. Returns an event or null.
export const WAIT_EVENTS = ['finished', 'failed', 'permission_asked', 'child_failed', 'stalled'];
// A tree must stay idle this long (since its last activity / root idle, or as
// observed) before it counts as finished: the harness re-wakes a root a few
// seconds after a child stops (result delivery), and an idle gap in between is
// not completion.
export const IDLE_CONFIRM_MS = 20000;
const quietSince = view => Math.max(0, ...[view.idle_at, view.last_activity_at].filter(value => Number.isSafeInteger(value) && value > 0));
// A running tool call is activity, up to toolStallMs (default 30 minutes, never
// below stallMs): past that a hung tool is reported as stalled with
// tool_running: true (M5).
export const TOOL_STALL_MINUTES = 30;
export function detectWaitEvent(view, state, { now = Date.now(), until = WAIT_EVENTS, stallMs = 10 * MINUTE, toolStallMs = TOOL_STALL_MINUTES * MINUTE, idleGraceMs = 5000, idleConfirmMs = IDLE_CONFIRM_MS } = {}) {
  const pending = view.pending ?? [];
  const busy = BUSY.has(view.aggregate_status) || view.root_active === true || view.running_children > 0 || pending.length > 0;
  const base = { session_id: view.session_id, title: view.title ?? null, status: view.aggregate_status ?? 'unknown' };
  if (until.includes('permission_asked') && pending.length) return { event: 'permission_asked', ...base,
    asks: pending.slice(0, 5).map(item => ({ permission_id: item.permission_id, child_session_id: item.session_id, action: item.action,
      resource_preview: item.resource_preview })), asks_omitted: Math.max(0, pending.length - 5), decision: 'human_operator_only', ...taskFields(view.task_detail) };
  const failed = (view.failed_children ?? []).filter(id => !state.initial_failed?.has(id));
  if (until.includes('child_failed') && busy && failed.length) return { event: 'child_failed', ...base, child_session_ids: failed.slice(0, 10) };
  const signature = JSON.stringify([view.last_activity_at, view.aggregate_status, view.running_children, pending.length]);
  if (signature !== state.last_signature) { state.last_signature = signature; state.last_progress_at = now; }
  if (busy) { state.saw_work = true; state.first_idle_at = undefined; }
  else {
    state.first_idle_at ??= now;
    // Idle from the first look: allow a short grace for a just-queued input to
    // start. With `after` (a message was sent then), an idle root counts only
    // when it went idle after that time, however long the grace.
    const idleAfterSend = state.after === undefined || (Number.isSafeInteger(view.idle_at) && view.idle_at > state.after);
    const quiet = quietSince(view);
    const confirmed = (quiet > 0 && now - quiet >= idleConfirmMs) || now - state.first_idle_at >= idleConfirmMs;
    if (confirmed && (state.saw_work || (idleAfterSend && now - state.first_idle_at >= idleGraceMs))) {
      const type = view.runtime_status === 'failed' ? 'failed' : 'finished';
      if (until.includes(type)) return { event: type, ...base, outcome: view.runtime_status ?? null, task_outcome: view.task_outcome ?? null,
        ...((view.failed_children ?? []).length ? { failed_child_session_ids: view.failed_children.slice(0, 10) } : {}), ...taskFields(view.task_detail) };
    }
  }
  const lastActivity = Number.isSafeInteger(view.last_activity_at) && view.last_activity_at > 0 ? view.last_activity_at : state.last_progress_at;
  // A running tool call is activity (its session's update time does not move),
  // but only up to the longer tool limit: a hung tool still yields stalled.
  const toolRunning = view.tool_running === true;
  if (until.includes('stalled') && busy && !pending.length && now - lastActivity >= (toolRunning ? Math.max(toolStallMs, stallMs) : stallMs))
    return { event: 'stalled', ...base, idle_minutes: Math.floor((now - lastActivity) / MINUTE), tool_running: toolRunning ? true : view.tool_running === false ? false : null };
  return null;
}

// Children interrupted (typically by a service restart). Managed sessions are
// resumed by the delegating agent with its own authority, or by the deploy
// hook (`workrelay resume-interrupted`). Each interrupted child is reported
// once per target (`reported`), and never when the resume state file already
// records it as resumed for this root (`resumed`). The suggested operation_id
// is derived from the sorted child ids, so two agents (or a retry) acting on
// the same interruption collapse into one native message.
export const RESUME_GUIDANCE = 'Child sessions were interrupted (for example by a server restart). Read the session first: the deploy hook (workrelay resume-interrupted) may already have sent a resume message. To continue, call workrelay_server_resume on this session with operation_id set to resume_operation_id; reusing that operation_id never sends twice.';
// `attempt` > 1: these children were named by a resume that was lost, so the
// suggestion must not collapse into an operation used for that earlier send.
export const resumeOperationID = (ids, attempt = 1) => 'resume-' + createHash('sha256').update([...ids].sort().join(',') + (attempt > 1 ? `\0${attempt}` : '')).digest('hex').slice(0, 24);
// `since` (epoch ms, the target's armed time): a child whose interruption
// (idle time, view.interrupted_idle_at) predates it is old news, not reported.
export function interruptedFields(view, { reported = new Set(), resumed = new Set(), lost, since } = {}) {
  const all = Array.isArray(view?.interrupted_children) ? view.interrupted_children.filter(id => typeof id === 'string') : [];
  const idleAt = view?.interrupted_idle_at && typeof view.interrupted_idle_at === 'object' ? view.interrupted_idle_at : {};
  const stale = id => Number.isSafeInteger(since) && Number.isSafeInteger(idleAt[id]) && idleAt[id] < since;
  // `resumed`: a Set (any marker suppresses) or a Map child -> marker (the
  // child's time.idle when its resume was sent, or null), compared like the CLI.
  const wasResumed = id => resumed instanceof Map ? resumed.has(id) && markerCovers(resumed.get(id), idleAt[id]) : resumed.has(id);
  const ids = all.filter(id => !reported.has(id) && !wasResumed(id) && !stale(id)).slice(0, 10);
  return ids.length ? { interrupted_child_session_ids: ids, resume_operation_id: resumeOperationID(ids, lost && ids.some(id => lost.children.has(id)) ? lost.attempt + 1 : 1), resume_guidance: RESUME_GUIDANCE,
    resume_cli: 'workrelay resume-interrupted --owner <owner> --restart-id <id> --root ' + view.session_id } : {};
}
// Same rule as the CLI (supervision.already_resumed) and the guarded transport
// (transport.mjs alreadyResumed): a marker covers the current interruption
// unless the child's idle time (view.interrupted_idle_at, its native time.idle)
// is newer than the marker. Markers hold time.idle at resume (0.6.1 markers
// hold time.updated, which is >= that idle, so they compare the same way).
// A null/non-integer marker or a missing/invalid current idle time counts as
// already resumed (suppressed): the conservative CLI choice, so an
// interruption the deploy hook may already have resumed is not suggested twice.
function markerCovers(marker, current) {
  return !Number.isSafeInteger(marker) || !Number.isSafeInteger(current) || current < 0 || current <= marker;
}
// A recorded resume send (resume-after-restart.json) is lost when it is the
// latest one to `root` and the root was cut off after it (lost at once), or it
// is older than 15 minutes and the root never consumed it.
// `drain` is the root's last finished drain, { idle: time.idle, outcome }.
// Cut off: it ended `interrupted` at or after sent_at and at most 6 hours later
// (a second restart may have stopped the root while it handled the message).
// Consumed: it ended at or after sent_at and was not cut off; an interruption
// after the 6 hours is about other work.
// The caller must know that the root is not running. That includes a root
// blocked on a permission ask: OpenCode lists it as running in
// /api/session/active, which is assumed here, not checked. Same rule as the CLI
// (supervision._cut_off, _consumed, lost_resume); the guarded transport uses this
// function. Returns { children, attempt } or null.
export const RESUME_PENDING_LIMIT_MS = 15 * MINUTE;
export const RESUME_CUT_OFF_WINDOW_MS = 6 * 3600 * 1000;
export const resumeAttempt = record => Number.isSafeInteger(record?.attempt) && record.attempt >= 1 ? record.attempt : 1;
export function lostResume(state, root, drain, now = Date.now()) {
  if (!state?.sent || typeof state.sent !== 'object') return null;
  let latest = null;
  for (const [key, record] of Object.entries(state.sent))
    if (key.endsWith(':' + root) && Number.isSafeInteger(record?.sent_at) && (!latest || record.sent_at > latest.sent_at)) latest = record;
  if (!latest) return null;
  const ended = Number.isSafeInteger(drain?.idle) && drain.idle >= latest.sent_at;
  const cutOff = ended && drain.outcome === 'interrupted' && drain.idle <= latest.sent_at + RESUME_CUT_OFF_WINDOW_MS;
  if (!cutOff && (ended || now - latest.sent_at <= RESUME_PENDING_LIMIT_MS)) return null; // consumed, or still pending
  return { children: new Set(Array.isArray(latest.children) ? latest.children : []), attempt: resumeAttempt(latest) };
}
// Children of `root` the resume CLI already resumed (resume-after-restart.json):
// `resumed`, child id -> marker (integer idle time, or null), without the
// children of a lost send; `lost`, that send (or null).
function resumedChildren(path, root, drain, now) {
  if (typeof path === 'function') { try { path = path(); } catch { path = undefined; } }
  if (!path) return { resumed: new Map(), lost: null };
  try {
    const state = readPrivateJSON(path, 8_000_000), markers = state?.resumed?.[root], lost = lostResume(state, root, drain, now);
    return { lost, resumed: new Map(markers && typeof markers === 'object' && !Array.isArray(markers) ?
      Object.entries(markers).filter(([id]) => !lost?.children.has(id)).map(([id, marker]) => [id, Number.isSafeInteger(marker) ? marker : null]) : []) };
  } catch { return { resumed: new Map(), lost: null }; }
}

// Human/agent readable one-line summary. Titles are untrusted session text.
function summarize(type, fields) {
  const name = `"${fields.title || 'untitled'}" (${fields.session_id})`;
  switch (type) {
    case 'permission_asked': {
      const actions = [...new Set(fields.asks.map(ask => ask.action))].join(', ');
      const count = fields.asks.length + fields.asks_omitted;
      return `Session ${name} needs human approval: ${count} permission ask${count === 1 ? '' : 's'} (${actions}). Only a human operator can approve or deny, on the Workrelay operator page.`;
    }
    case 'finished': return `Session ${name} finished (outcome: ${fields.outcome ?? 'unknown'}). Read the session for the result; runtime completion is not verified task success.`;
    case 'failed': return `Session ${name} failed. Read the session to see what happened.`;
    case 'child_failed': return `Session ${name}: ${fields.child_session_ids.length} child session${fields.child_session_ids.length === 1 ? '' : 's'} failed while the run continues.`;
    case 'stalled': return `Session ${name}: no new output for ${fields.idle_minutes} minutes${fields.tool_running === false ? ' and no tool call is running' :
      fields.tool_running === true ? ' while one tool call keeps running (it may be hung)' : ' (a tool may be running)'}. Read it; consider steer or interrupt.`;
    case 'permission_auto_denied': return `Session ${name}: ${fields.denials.length} permission ask${fields.denials.length === 1 ? ' was' : 's were'} automatically REJECTED (${[...new Set(fields.denials.map(d => d.rule ?? d.reason))].join(', ')}). Nothing was approved; read the session.`;
    default: return `Workrelay cannot observe session ${name}.`;
  }
}
const slackEscape = text => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function renderText(event) {
  return `[workrelay] ${event.summary}` + (event.read ? `\nNext: ${event.read.tool} ${JSON.stringify(event.read.arguments)}` : '') +
    (event.approval_url ? `\nApprove: ${event.approval_url}` : '');
}
// Body + content type for a target format. json is the canonical event.
export function renderNotifyBody(event, format = 'json') {
  if (format === 'slack') return { body: JSON.stringify({ text: slackEscape(renderText(event)) }), contentType: 'application/json' };
  if (format === 'text') return { body: renderText(event), contentType: 'text/plain; charset=utf-8' };
  return { body: JSON.stringify(event), contentType: 'application/json' };
}

// One POST of an event to a resolved target. Standard Webhooks headers when
// the target has an hmac_secret: stable id (event_id), fresh timestamp and
// signature per attempt. Resolves to the HTTP status; throws on network errors,
// and with reason build_failed (never the original error, which may quote the
// target) when the body or headers cannot be built: nothing was sent.
export async function postNotifyEvent(target, event, { transport, now = Date.now }) {
  let wire;
  try {
    const { body, contentType } = renderNotifyBody(event, target.format);
    const timestamp = String(Math.floor(now() / 1000));
    wire = { body, headers: { 'Content-Type': contentType,
      'User-Agent': 'workrelay-notify/1', 'X-Workrelay-Event': event.type, 'X-Workrelay-Event-Id': event.event_id,
      ...(target.hmac_secret ? { 'webhook-id': event.event_id, 'webhook-timestamp': timestamp,
        'webhook-signature': signStandardWebhook(target.hmac_secret, event.event_id, timestamp, body) } : {}),
      ...(target.header_name ? { [target.header_name]: target.header_value } : {}) } };
  } catch { throw Object.assign(Error('notify event could not be built'), { data: { reason: 'build_failed' } }); }
  const response = await transport(target.url, wire);
  return response?.status ?? null;
}

// `workrelay.test`: sent only on request (notify tool action test, or the CLI)
// so a newly set up listener can be verified end to end. Receivers ignore it.
export function testNotifyEvent({ sessionID, serverId, scope, agent, now = Date.now } = {}) {
  return { type: 'workrelay.test', schema_version: EVENT_SCHEMA_VERSION, event_id: 'evt_' + randomBytes(12).toString('hex'), source: 'workrelay',
    ...(sessionID ? { session_id: sessionID } : {}), ...(serverId ? { server_id: serverId } : {}), ...(scope ? { scope } : {}), ...(agent ? { agent } : {}),
    at: new Date(now()).toISOString(),
    summary: 'Workrelay test event: this listener is set up correctly. No action needed.',
    guidance: 'Verification only. Do not call any tool; real events have types workrelay.session.*.' };
}

// Sends a test event and reports the outcome (no secrets).
export async function sendTestEvent(target, event, { transport, now = Date.now }) {
  try {
    const status = await postNotifyEvent(target, event, { transport, now });
    return { sent: true, ok: status >= 200 && status < 300, status, event_id: event.event_id, ...redactTarget(target) };
  } catch (error) {
    return { sent: false, ok: false, delivery_error: error?.data?.reason ?? 'network_error', event_id: event.event_id, ...redactTarget(target) };
  }
}

const BUSY = new Set(['running', 'blocked_on_permission']);
const COMPLETION_MAX_AGE_MS = 72 * 60 * MINUTE;
const DAY = 24 * 60 * MINUTE;
const YEAR = 365 * DAY;
const MAX_FAILURE_KINDS = 8;
// The rate-limited event types (enqueue with limited: true), the only ones ever deferred.
const DEFERRABLE = new Set(['stalled', 'child_failed', 'unobservable']);
// Saved state: a time that Date can represent, and a plain object.
const validTime = value => Number.isSafeInteger(value) && value >= 0 && value <= 8.64e15;
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// Failed session reads tolerated before an overdue restored target expires
// anyway (the service may still be starting after the same outage).
const OVERDUE_WATCH_FAILURES = 10;

/**
 * createSessionNotifier({ watch, settings, approvalUrl, serverId, defaults, clients })
 * watch(session_id) -> operator-only session_watch projection (see managed_server.mjs).
 * clients: createClientDefaults(...) (per-client self-registered listeners).
 * defaults: createDefaultTargets(...) (optional operator fallback targets).
 */
export function createSessionNotifier({ watch, settings = {}, approvalUrl, serverId, defaults = createDefaultTargets(), clients = createClientDefaults(), statePath,
  transport = createPinnedWebhookTransport({ timeoutMs: 10000 }), now = Date.now, log = () => {}, parkLogPath, resumeStatePath, dropLogPath } = {}) {
  if (typeof watch !== 'function') throw Error('session notifier requires watch');
  const stallDefault = (settings.stall_minutes ?? 10) * MINUTE;
  // A running tool call counts as activity only up to this limit (M5).
  const toolStallDefault = (settings.tool_stall_minutes ?? TOOL_STALL_MINUTES) * MINUTE;
  // A kept undelivered event older than this is dropped, not re-sent (L). The
  // configured limit is for asks, which go stale; a completion stays true, so
  // it (and an auto-deny) is kept at least 72 hours.
  const askMaxAge = (settings.undelivered_max_age_hours ?? 6) * 60 * MINUTE;
  const undeliveredMaxAge = event => event?.type === 'workrelay.session.permission_asked' ? askMaxAge : Math.max(askMaxAge, COMPLETION_MAX_AGE_MS);
  const minInterval = settings.min_interval_ms ?? 2 * MINUTE;
  const maxTargets = settings.max_targets ?? 200;
  const ttl = (settings.ttl_hours ?? 72) * 60 * MINUTE;
  const targets = new Map();
  // Sessions opted out of gateway defaults -> expiry time.
  const optedOut = new Map();
  // The delegating agent's name per session (create/message/resume `agent`),
  // remembered so later calls need not repeat it: session -> { agent, client_id, until }.
  const sessionAgents = new Map();
  // Sessions whose target came from the state file, until their first tick (see tick).
  const restored = new Set();
  // Sessions given an automatic default while the state file was unreadable
  // (a saved opt-out or per-call target was not known then).
  const automatic = new Set();
  const maxAgents = Math.max(1000, maxTargets * 5);
  const trimAgents = () => { while (sessionAgents.size > maxAgents) sessionAgents.delete(sessionAgents.keys().next().value); };
  // A target is "settled" after its finished event until new work is seen.
  const settled = t => t.finished_sent && !t.saw_work;
  // Every removal goes through here, so `restored` and `automatic` never hold
  // more than the sessions in `targets` (at most maxTargets).
  function remove(id) { restored.delete(id); automatic.delete(id); return targets.delete(id); }
  // Expiry extended to at least a full TTL from `at`; a missing or invalid one counts as none.
  const extended = (t, at) => Math.max(Number.isFinite(t.expires_at) ? t.expires_at : 0, at + ttl);
  // Evict down to `limit`: settled targets first (oldest), then the oldest
  // registrations. Returns how many were removed.
  function evict(limit) {
    const excess = targets.size - limit;
    if (excess <= 0) return 0;
    const order = [...targets].sort((a, b) => Number(settled(b[1])) - Number(settled(a[1])) || a[1].registered_at - b[1].registered_at);
    for (const [id] of order.slice(0, excess)) remove(id);
    return excess;
  }
  // Repairs a saved target in place and returns whether anything changed. It can
  // lack valid times (NaN is saved as null; past 8.64e15 is no date), lists or
  // whole events, each of which would make a later check or status read throw.
  // A valid expiry in the past is kept: such a target gets its last look (see tick).
  // One further ahead than any TTL gives (a year, or a longer ttl) counts as invalid.
  function normalize(t) {
    let changed = false;
    const put = (object, key, value) => { object[key] = value; changed = true; };
    const drop = key => { delete t[key]; changed = true; };
    if (!validTime(t.registered_at)) put(t, 'registered_at', now());
    // min: a registration time in the future must not give an invalid expiry again.
    if (!validTime(t.expires_at) || t.expires_at > now() + Math.max(ttl, YEAR)) put(t, 'expires_at', Math.min(t.registered_at, now()) + ttl);
    for (const key of ['outbox', 'notified']) if (!Array.isArray(t[key])) put(t, key, []);
    // The trim to 20 writes no drop-log entry and keeps no undelivered copy:
    // push never leaves more, so only a hand-edited file can hold them.
    const items = t.outbox.filter(item => isObject(item) && isObject(item.event)).slice(-20);
    if (items.length !== t.outbox.length) put(t, 'outbox', items);
    for (const item of t.outbox) {
      // 5 minutes is the longest retry delay (see deliver); a later time would hold the event back.
      if (!Number.isFinite(item.next_at) || item.next_at > now() + 5 * MINUTE) put(item, 'next_at', now());
      if (!Number.isSafeInteger(item.attempts) || item.attempts < 0) put(item, 'attempts', 0);
    }
    if (t.undelivered !== undefined) {
      if (!isObject(t.undelivered) || !isObject(t.undelivered.event)) drop('undelivered');
      else if (!validTime(t.undelivered.dropped_at)) put(t.undelivered, 'dropped_at', now());
    }
    // Any other type is never deferred; its summary could throw on every check.
    const d = t.deferred;
    if (d !== undefined && !(isObject(d) && DEFERRABLE.has(d.type) && isObject(d.fields) &&
        (d.type !== 'child_failed' || Array.isArray(d.fields.child_session_ids)))) drop('deferred');
    return changed;
  }
  // Add saved entries. What was set or cleared in memory meanwhile wins, but an
  // automatic default gives way to a saved opt-out or a saved per-call target.
  function merge(state) {
    const savedTargets = Object.entries(state.targets ?? {}).filter(([id, t]) => SID.test(id) && t && typeof t === 'object' &&
      (typeof t.url === 'string' || typeof t.default_name === 'string' || t.default_pending === true || t.client_default === true && validClientID(t.client_id)) &&
      !optedOut.has(id) && (!targets.has(id) || automatic.has(id) && typeof t.url === 'string'));
    const savedOptOuts = Object.entries(state.opt_out ?? {}).filter(([id, until]) => SID.test(id) && Number.isSafeInteger(until) &&
      !optedOut.has(id) && (!targets.has(id) || automatic.has(id) && until > now()));
    const savedAgents = Object.entries(state.agents ?? {}).filter(([id, a]) => SID.test(id) && a && validAgentName(a.agent) &&
      (a.client_id === undefined || validClientID(a.client_id)) && Number.isSafeInteger(a.until) && !sessionAgents.has(id));
    let repaired = 0;
    for (const [id, t] of savedTargets) {
      if (normalize(t)) repaired++;
      const replaced = targets.get(id);
      if (replaced) arm(t, replaced.armed_at); // work started meanwhile is reported to the saved target
      targets.set(id, t); restored.add(id);
    }
    for (const [id, until] of savedOptOuts) { remove(id); optedOut.set(id, until); }
    automatic.clear();
    const newer = [...sessionAgents]; // Map order is the eviction order: saved ones are older
    sessionAgents.clear();
    for (const [id, a] of [...savedAgents, ...newer]) sessionAgents.set(id, a);
    const evicted = evict(maxTargets);
    if (repaired) log(`session notify state repaired: targets=${repaired}`);
    if (evicted) log(`session notify state merged: targets_evicted=${evicted} max_targets=${maxTargets}`);
    if (repaired || evicted) dirty = true;
    trimAgents();
  }
  // blocked: the state file could not be read safely yet (for example a restore
  // reset the directory mode). It is never overwritten until it was loaded.
  let blocked = Boolean(statePath), blockedLogged = false;
  // dirty: loading repaired or evicted targets, so the file differs from memory.
  let dirty = false;
  function load() {
    if (!blocked) return true;
    const state = loadState(statePath);
    if (!state) {
      if (!blockedLogged) log('session notify state not saved: existing state unreadable');
      blockedLogged = true; return false;
    }
    merge(state); blocked = false;
    return true;
  }
  load();
  // Returns the outcome as the gateway exit line reports it.
  const persist = () => {
    if (!statePath) return 'nothing_to_save';
    if (!load()) return 'blocked';
    dirty = false;
    try { saveState(statePath, { targets: Object.fromEntries(targets), opt_out: Object.fromEntries(optedOut), agents: Object.fromEntries(sessionAgents) }); return 'flushed'; }
    catch { log('session notify state not saved'); return 'failed'; }
  };
  // Saved at once, so the next restart does not repair, trim and log it again.
  if (dirty) persist();
  // Last save before exit. An empty state is skipped: there is nothing to lose.
  const flush = () => !blocked && !targets.size && !optedOut.size && !sessionAgents.size ? 'nothing_to_save' : persist();
  // The session's agent for this client (a remembered name applies only to the
  // client that set it). Expired entries are dropped.
  function agentOf(sessionID, clientID) {
    const a = sessionAgents.get(sessionID);
    if (!a) return undefined;
    if (a.until <= now()) { sessionAgents.delete(sessionID); return undefined; }
    return a.client_id === clientID ? a.agent : undefined;
  }
  // A different agent replaces the remembered one only if it has its own
  // listener: an unregistered or mistyped name never detaches the session
  // from the listener it already reports to.
  function rememberAgent(sessionID, agent, clientID, at = now()) {
    if (!validAgentName(agent) || !SID.test(sessionID ?? '')) return;
    const previous = agentOf(sessionID, clientID);
    if (previous !== undefined && previous !== agent && clients.lookupExact(clientID, agent).state !== 'present') agent = previous;
    sessionAgents.delete(sessionID); // re-insert: Map order is the eviction order
    sessionAgents.set(sessionID, { agent, ...(validClientID(clientID) ? { client_id: clientID } : {}), until: at + ttl });
    trimAgents();
  }
  const isOptedOut = (sessionID, at = now()) => {
    const until = optedOut.get(sessionID);
    if (until !== undefined && until <= at) { optedOut.delete(sessionID); return false; }
    return until !== undefined;
  };
  // Effective delivery target: a per-call target, or a default resolved now.
  const effective = t => t.client_default ? clients.resolve(t.client_id, t.listener_agent) : t.default_name ? defaults.resolve(t.default_name) :
    t.url ? { target: { url: t.url, header_name: t.header_name, header_value: t.header_value, hmac_secret: t.hmac_secret, format: t.format } } :
    { reason: 'default_pending' };
  const sourceOf = t => t.url ? 'per_call' : t.client_default ? (t.listener_agent !== undefined ? 'agent_default' : 'client_default') : 'gateway_default';
  // Redacted view: never the URL path, header value or HMAC secret.
  function publicStatus(id, t) {
    if (!t) return { session_id: id, enabled: false, ...(isOptedOut(id) ? { opted_out: true } : {}) };
    const resolved = t.default_pending ? { reason: 'default_pending' } : effective(t);
    const target = resolved.target;
    return { session_id: id, enabled: true, source: sourceOf(t),
      ...(t.client_default ? { client_id: t.client_id, ...(t.listener_agent !== undefined ? { agent: t.listener_agent } : {}) } : {}),
      ...(t.default_name ? { default_target: t.default_name } : {}), ...(t.default_pending ? { pending: true } : {}),
      configured: Boolean(target), ...(resolved.reason ? { reason: resolved.reason } : {}), ...redactTarget(target),
      stall_minutes: Math.round((t.stall_ms ?? (resolved.stall_minutes ? resolved.stall_minutes * MINUTE : stallDefault)) / MINUTE),
      registered_at: new Date(t.registered_at).toISOString(), expires_at: new Date(t.expires_at).toISOString(),
      delivered: t.delivered ?? 0, failed: t.failed ?? 0, skipped: t.skipped ?? 0, last_delivery: t.last_delivery ?? null,
      undelivered: undeliveredView(t) };
  }
  // The last important event (ask, auto-deny, finished, failed) that was given
  // up on: re-sent (same event_id) after the next successful delivery.
  function undeliveredView(t) {
    const u = t?.undelivered;
    return u ? { event: u.event.type, event_id: u.event.event_id, event_at: u.event.at ?? null, dropped_at: new Date(u.dropped_at).toISOString(),
      reason: u.reason, ...(u.status ? { status: u.status } : {}), will_resend: 'after the next successful delivery to this target' } : null;
  }

  // `auto`: attached by default, not asked for by the caller (see `automatic`).
  function ensure(sessionID, at, { auto = false } = {}) {
    if (auto && blocked) automatic.add(sessionID); else automatic.delete(sessionID);
    let t = targets.get(sessionID);
    if (!t) evict(maxTargets - 1);
    if (!t) { t = { notified: [], saw_work: false, outbox: [], armed_at: at, denials_since: at }; targets.set(sessionID, t); }
    if (!t.armed_at && !t.saw_work) t.armed_at = at; // a run ending after registration is reported
    t.registered_at = at; t.expires_at = extended(t, at);
    return t;
  }
  const CALL_FIELDS = ['url', 'header_name', 'header_value', 'hmac_secret', 'format', 'stall_ms', 'default_name', 'default_pending', 'client_id', 'client_default', 'listener_agent'];
  function set(sessionID, rawTarget, at = now()) {
    if (!SID.test(sessionID ?? '')) throw Object.assign(Error('invalid session'), { reason: 'invalid_session' });
    const target = validateNotifyTarget(rawTarget);
    // Mutate in place: a tick in progress may hold this object, and
    // re-registering must keep dedupe/run state so asks are not re-sent.
    const t = ensure(sessionID, at);
    for (const key of CALL_FIELDS) delete t[key];
    Object.assign(t, { url: target.url, header_name: target.header_name, header_value: target.header_value, hmac_secret: target.hmac_secret,
      format: target.format, stall_ms: target.stall_minutes ? target.stall_minutes * MINUTE : undefined });
    optedOut.delete(sessionID);
    persist();
    return publicStatus(sessionID, t);
  }
  function applyDefault(t, entry, clientID) {
    for (const key of CALL_FIELDS) delete t[key];
    // client_id is kept so the match can be re-checked against current config.
    Object.assign(t, { default_name: entry.name, client_id: clientID, stall_ms: entry.stall_minutes ? entry.stall_minutes * MINUTE : undefined });
  }
  // `own` is a present clients.lookup result: the agent's own entry (own.agent) or the client's.
  function applyClient(t, clientID, own) {
    for (const key of CALL_FIELDS) delete t[key];
    Object.assign(t, { client_default: true, client_id: clientID, ...(own.agent !== undefined ? { listener_agent: own.agent } : {}),
      stall_ms: own.entry.stall_minutes ? own.entry.stall_minutes * MINUTE : undefined });
  }
  const sameListener = (t, clientID, own) => t.client_default && t.client_id === clientID && t.listener_agent === own.agent;
  // A default whose source no longer exists counts as no target (a transient
  // clients-file error does not).
  const stale = t => t?.default_name !== undefined && !defaults.has(t.default_name) || t?.client_default === true && clients.lookupExact(t.client_id, t.listener_agent).state === 'absent';
  const bounded = (promise, ms) => {
    let timer;
    return Promise.race([promise.catch(() => null), new Promise(done => { timer = setTimeout(() => done(null), ms); timer.unref?.(); })]).finally(() => clearTimeout(timer));
  };
  // Attach the matching gateway default. Automatic (create/message/resume):
  // never replaces an existing target and is skipped when the session opted
  // out; the directory is matched via watch now (bounded) or on the next tick.
  // Explicit (workrelay_server_notify set without url): replaces a per-call
  // target and lifts the opt-out, but only when a default matches.
  // `agent` (optional) names the delegating agent; it is remembered for the
  // session, so later calls may omit it.
  async function attachDefault(sessionID, { client_id: clientID, agent, at = now(), explicit = false, waitMs = 4000 } = {}) {
    if (!SID.test(sessionID ?? '')) return null;
    if (agent !== undefined) { rememberAgent(sessionID, agent, clientID, at); persist(); }
    // The caller's own registered listener comes first (the agent's, else the
    // client's); no directory needed.
    const own = clients.lookup(clientID, agentOf(sessionID, clientID) ?? agent);
    if (explicit) {
      if (own.state === 'present') {
        const t = ensure(sessionID, at); applyClient(t, clientID, own); optedOut.delete(sessionID); persist();
        return publicStatus(sessionID, t);
      }
      if (!defaults.size || !defaults.mayMatch(clientID)) return { error: 'no_default_target' };
      const view = await bounded(watch(sessionID), waitMs);
      if (!view) return { error: 'session_unobservable' };
      const entry = defaults.match({ directory: view.directory, client_id: clientID });
      if (!entry) return { error: 'no_default_target' };
      const t = ensure(sessionID, at); applyDefault(t, entry, clientID); optedOut.delete(sessionID); persist();
      return publicStatus(sessionID, t);
    }
    // Saving can merge a state file that is readable again, which may replace
    // the automatic target or opt the session out: report what is there now.
    const attached = () => targets.has(sessionID) ? publicStatus(sessionID, targets.get(sessionID)) : null;
    const free = () => { const t = targets.get(sessionID); if (stale(t)) { remove(sessionID); persist(); } return !targets.has(sessionID); };
    if (!free()) {
      const t = targets.get(sessionID);
      // An automatic target follows the delegating client's own listener;
      // a per-call target is never replaced.
      if (!t.url && own.state === 'present' && !sameListener(t, clientID, own)) { applyClient(t, clientID, own); persist(); }
      return attached();
    }
    if (isOptedOut(sessionID, at)) return null;
    if (own.state === 'present') {
      const t = ensure(sessionID, at, { auto: true }); applyClient(t, clientID, own); persist();
      return attached();
    }
    if (!defaults.size || !defaults.mayMatch(clientID)) return null;
    // Match BEFORE creating an entry, so a session in an unmatched directory
    // never evicts a live target at max_targets.
    const view = await bounded(watch(sessionID), waitMs);
    if (!free()) return publicStatus(sessionID, targets.get(sessionID)); // set concurrently
    if (isOptedOut(sessionID, at)) return null;
    if (view) {
      const entry = defaults.match({ directory: view.directory, client_id: clientID });
      if (!entry) return null;
      const t = ensure(sessionID, at, { auto: true }); applyDefault(t, entry, clientID); persist();
      return attached();
    }
    // Native read unavailable: resolve on a later tick, but never evict for it.
    if (targets.size >= maxTargets) return null;
    const t = ensure(sessionID, at, { auto: true });
    Object.assign(t, { default_pending: true, client_id: clientID });
    persist();
    return attached();
  }
  async function resolvePending(sessionID, t, view) {
    if (!t?.default_pending) return;
    try { view ??= await watch(sessionID); } catch { return; } // retried on the next tick
    if (!t.default_pending || targets.get(sessionID) !== t) return;
    const own = clients.lookup(t.client_id, agentOf(sessionID, t.client_id));
    const entry = own.state === 'present' ? null : defaults.match({ directory: view.directory, client_id: t.client_id });
    if (own.state === 'present') applyClient(t, t.client_id, own);
    else if (entry) applyDefault(t, entry, t.client_id); else remove(sessionID);
    persist();
  }
  const hasDefaults = () => defaults.size > 0 || clients.any();
  function clear(sessionID, { optOut = true } = {}) {
    const had = remove(sessionID);
    // Sticky even when no default exists yet, so a listener registered later
    // is not attached to a session that opted out.
    const out = optOut;
    if (out) optedOut.set(sessionID, now() + ttl);
    if (had || out) persist();
    return { session_id: sessionID, enabled: false, cleared: had, ...(out ? { opted_out: true } : {}) };
  }
  function get(sessionID) { return publicStatus(sessionID, targets.get(sessionID)); }
  // Status plus whether a gateway default would apply (bounded native read).
  async function status(sessionID, { client_id: clientID, agent, waitMs = 4000 } = {}) {
    const current = get(sessionID);
    const sessionAgent = agent ?? agentOf(sessionID, clientID);
    if (current.enabled) return { ...current, ...(sessionAgent !== undefined ? { session_agent: sessionAgent } : {}) };
    const guidance = current.opted_out ? 'This session opted out of defaults. Call set without url to re-attach the default.' :
      'Delegating with create/message/resume attaches it automatically; or call set without url.';
    const own = clients.lookup(clientID, sessionAgent);
    if (own.state === 'present') {
      const resolved = clients.resolve(clientID, own.agent);
      return { ...current, default_available: { source: own.agent !== undefined ? 'agent_default' : 'client_default', client_id: clientID,
        ...(own.agent !== undefined ? { agent: own.agent } : {}), configured: Boolean(resolved.target),
        ...(resolved.reason ? { reason: resolved.reason } : {}), ...redactTarget(resolved.target) }, guidance };
    }
    if (!defaults.size || !defaults.mayMatch(clientID)) return current;
    const view = await bounded(watch(sessionID), waitMs);
    const entry = view && defaults.match({ directory: view.directory, client_id: clientID });
    if (!entry) return { ...current, default_available: view ? null : 'unknown' };
    const resolved = defaults.resolve(entry.name);
    return { ...current, default_available: { source: 'gateway_default', default_target: entry.name, configured: Boolean(resolved.target),
      ...(resolved.reason ? { reason: resolved.reason } : {}), ...redactTarget(resolved.target) }, guidance };
  }

  // Test event (action test): to the session's effective target, or the one a
  // delegation would attach; or (no session) to the client's own default.
  // Sent now, outside the outbox, and not counted in delivery stats.
  const lastTest = new Map();
  // `agent` without a session tests that agent's own listener (scope agent).
  async function test({ session_id: sessionID, client_id: clientID, agent } = {}) {
    const key = sessionID ? `s:${sessionID}` : agent !== undefined ? `a:${clientID}\n${agent}` : `c:${clientID}`;
    if (now() - (lastTest.get(key) ?? -Infinity) < 10000) return { error: 'test_rate_limited' };
    let resolved, source;
    if (!sessionID) {
      if (clients.lookupExact(clientID, agent).state !== 'present') return { error: agent !== undefined ? 'no_agent_default' : 'no_client_default' };
      resolved = clients.resolve(clientID, agent); source = agent !== undefined ? 'agent_default' : 'client_default';
    } else {
      const t = targets.get(sessionID);
      if (t) { resolved = t.default_pending ? { reason: 'default_pending' } : effective(t); source = sourceOf(t); }
      else {
        const available = (await status(sessionID, { client_id: clientID, agent })).default_available;
        if (!available || available === 'unknown') return { error: 'no_target' };
        source = available.source;
        resolved = source === 'gateway_default' ? defaults.resolve(available.default_target) : clients.resolve(clientID, available.agent);
      }
    }
    if (!resolved.target) return { error: 'target_not_configured', source, ...(resolved.reason ? { reason: resolved.reason } : {}) };
    lastTest.set(key, now());
    if (lastTest.size > 1000) lastTest.delete(lastTest.keys().next().value);
    const event = testNotifyEvent({ sessionID, serverId, scope: sessionID ? 'session' : agent !== undefined ? 'agent' : 'client', ...(agent !== undefined ? { agent } : {}), now });
    const result = await sendTestEvent(resolved.target, event, { transport, now });
    // The listener works again: re-send what it missed (next tick).
    let resent = 0;
    if (result.ok) for (const [id, t] of targets) {
      if (!t.undelivered || !(sessionID ? id === sessionID : t.client_default && t.client_id === clientID && t.listener_agent === agent)) continue;
      if (!liveUndelivered(id, t)) { persist(); continue; }
      push(t, id, { event: t.undelivered.event, attempts: 0, next_at: now(), resend: true }); t.undelivered = undefined; resent++;
    }
    if (resent) persist();
    return { ...(sessionID ? { session_id: sessionID } : { client_id: clientID, ...(agent !== undefined ? { agent } : {}) }), source, ...result,
      ...(resent ? { undelivered_requeued: resent } : {}) };
  }

  // The delegating agent started/continued work (message/resume/steer).
  // `at` is taken BEFORE the native request, so a run that ends before the
  // tool returns still has idle_at > armed_at and is reported.
  function armed(sessionID, at = now()) {
    const t = targets.get(sessionID); if (!t) return;
    arm(t, at); persist();
  }
  function arm(t, at) {
    // Not yet "saw work": a queued message may not have started. Completion
    // needs an observed busy tree or a root idle transition after `at`.
    t.saw_work = false; t.armed_at = at; t.finished_sent = false; t.last_progress_at = now(); t.output_at = now(); t.stall_sent = false; t.tool_stall_sent = false; t.last_observed_at = 0;
    t.expires_at = extended(t, now());
  }

  const IMPORTANT = new Set(['permission_asked', 'permission_auto_denied', 'finished', 'failed']);
  const isImportant = event => IMPORTANT.has(String(event?.type ?? '').slice('workrelay.session.'.length));
  // Drop log: one JSON line per dropped event; no header value, URL path or body.
  function logDrop(sessionID, t, item, reason, status) {
    if (!dropLogPath) return;
    let fd;
    try {
      if (!privateDirectory(dropLogPath)) return;
      try { if (lstatSync(dropLogPath).size > 1048576) renameSync(dropLogPath, dropLogPath + '.1'); } catch { /* missing */ }
      fd = openSync(dropLogPath, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
      writeSync(fd, JSON.stringify({ at: new Date(now()).toISOString(), session_id: sessionID, event: item.event.type ?? null, event_id: item.event.event_id ?? null,
        important: isImportant(item.event), reason, ...(status ? { status } : {}), attempts: item.attempts ?? 0,
        url_host: (() => { try { const r = effective(t); return r.target ? new URL(r.target.url).host : null; } catch { return null; } })() }) + '\n');
    } catch { log('session notify drop not logged'); }
    finally { if (fd !== undefined) closeSync(fd); }
  }
  // Every drop goes through here: counted, logged, and an important event is
  // kept (the newest one per target) for a later re-send.
  function dropped(sessionID, t, item, reason, { status, counter = 'failed' } = {}) {
    t.outbox = (t.outbox ?? []).filter(entry => entry !== item);
    t[counter] = (t[counter] ?? 0) + 1;
    if (isImportant(item.event)) t.undelivered = { event: item.event, dropped_at: now(), reason, ...(status ? { status } : {}) };
    logDrop(sessionID, t, item, reason, status);
  }
  // A target past its TTL: every event it still holds is logged as dropped
  // (`target_expired`), or one line without an event when it holds none.
  function expire(sessionID, t) {
    remove(sessionID);
    const items = [...(t.outbox ?? []), ...(t.undelivered && !(t.outbox ?? []).some(item => item.event.event_id === t.undelivered.event.event_id) ? [{ event: t.undelivered.event }] : [])];
    if (t.deferred) items.push({ event: { type: `workrelay.session.${t.deferred.type}` } });
    for (const item of items.length ? items : [{ event: {} }]) logDrop(sessionID, t, item, 'target_expired');
  }
  // The kept undelivered event, unless it is older than its limit (asks:
  // undelivered_max_age_hours, others at least 72 hours; by event time, else
  // drop time): then it is dropped and logged as
  // `undelivered_expired`, so a days-old ask is never re-sent as if current.
  function liveUndelivered(sessionID, t) {
    const u = t?.undelivered;
    if (!u) return undefined;
    const born = Date.parse(u.event?.at ?? '');
    if (now() - (Number.isFinite(born) ? born : u.dropped_at ?? 0) <= undeliveredMaxAge(u.event)) return u;
    t.undelivered = undefined;
    logDrop(sessionID, t, { event: u.event, attempts: 0 }, 'undelivered_expired');
    return undefined;
  }
  const readHint = sessionID => ({ tool: 'workrelay_server_read', arguments: { session_id: sessionID, include_messages: true } });
  function enqueue(t, sessionID, type, fields, { limited }) {
    const at = now();
    if (limited && at - (t.last_limited_at ?? 0) < minInterval) {
      // Coalesce inside the window: merge child failures, otherwise keep the newest.
      if (type === 'child_failed' && t.deferred?.type === 'child_failed')
        fields = { ...fields, child_session_ids: [...new Set([...t.deferred.fields.child_session_ids, ...fields.child_session_ids])].slice(0, 10) };
      t.deferred = { type, fields }; return;
    }
    if (limited) { t.last_limited_at = at; t.deferred = undefined; }
    let event = { type: `workrelay.session.${type}`, schema_version: EVENT_SCHEMA_VERSION, event_id: 'evt_' + randomBytes(12).toString('hex'),
      source: 'workrelay', session_id: sessionID, ...(serverId ? { server_id: serverId } : {}), project_id: t.project_id ?? null, directory: t.directory ?? null,
      at: new Date(at).toISOString(), ...fields };
    event.summary = summarize(type, event);
    event.read = readHint(sessionID);
    event = capEvent(event);
    push(t, sessionID, { event, attempts: 0, next_at: at });
  }
  // Bounded outbox (20): evict the oldest unimportant event first; an evicted
  // important event is kept as undelivered, never lost silently.
  function push(t, sessionID, item) {
    t.outbox = [...(t.outbox ?? []), item];
    while (t.outbox.length > 20) {
      const victim = t.outbox.find(entry => !isImportant(entry.event)) ?? t.outbox[0];
      dropped(sessionID, t, victim, 'outbox_full');
    }
  }
  function flushDeferred(t, sessionID) {
    if (t.deferred && now() - (t.last_limited_at ?? 0) >= minInterval) { const { type, fields } = t.deferred; enqueue(t, sessionID, type, fields, { limited: true }); }
  }

  // Reasons that mean "deliberately no receiver": drop instead of retrying.
  const INERT = new Set(['url_not_configured', 'default_target_removed', 'default_pending', 'client_default_removed', 'agent_default_removed']);
  async function deliver(sessionID, t) {
    const ready = (t.outbox ?? []).filter(item => item.next_at <= now());
    // At most 3 sends per target per tick; targets are delivered concurrently.
    for (const item of ready.slice(0, 3)) {
      // Re-check per send: a clear/set during an awaited send must take effect.
      if (targets.get(sessionID) !== t || !t.outbox.includes(item)) return;
      const resolved = effective(t);
      if (!resolved.target && INERT.has(resolved.reason)) {
        // Inert target (e.g. placeholder secrets): drop, never queue unbounded.
        for (const entry of t.outbox.filter(entry => entry.next_at <= now())) dropped(sessionID, t, entry, resolved.reason, { counter: 'skipped' });
        t.last_delivery = { at: new Date(now()).toISOString(), event: item.event.type, ok: false, error: resolved.reason };
        return;
      }
      item.attempts++;
      const important = isImportant(item.event);
      let status;
      if (!resolved.target) {
        // Transient (secrets file unreadable/invalid): retry with backoff so a
        // fixed file still delivers the ask/completion.
        t.last_delivery = { at: new Date(now()).toISOString(), event: item.event.type, ok: false, error: resolved.reason ?? 'not_configured' };
      } else {
        try {
          status = await postNotifyEvent(resolved.target, item.event, { transport, now });
          const ok = status >= 200 && status < 300;
          t.last_delivery = { at: new Date(now()).toISOString(), event: item.event.type, ok, status };
          if (ok) {
            t.outbox = t.outbox.filter(entry => entry !== item); t.delivered = (t.delivered ?? 0) + 1;
            if (t.undelivered?.event.event_id === item.event.event_id) t.undelivered = undefined;
            // The listener is back: re-send the last given-up important event.
            if (liveUndelivered(sessionID, t) && !t.outbox.some(entry => entry.event.event_id === t.undelivered.event.event_id)) {
              push(t, sessionID, { event: t.undelivered.event, attempts: 0, next_at: now(), resend: true }); t.undelivered = undefined;
            }
            continue;
          }
          // A rotated or briefly missing listener credential/route (401/403/
          // 404/408) is retried for important events; other 4xx are final.
          const retryable = status === 429 || important && [401, 403, 404, 408].includes(status);
          if (status >= 400 && status < 500 && !retryable) { dropped(sessionID, t, item, `http_${status}`, { status }); continue; }
        } catch (error) {
          t.last_delivery = { at: new Date(now()).toISOString(), event: item.event.type, ok: false, error: error?.data?.reason ?? 'network_error' };
          // Building the same event again would fail the same way.
          if (error?.data?.reason === 'build_failed') { dropped(sessionID, t, item, 'build_failed'); continue; }
        }
      }
      // Asks and completion retry 10 times (~22 minutes); other events 3 times.
      if (item.attempts >= (important ? 10 : 3)) dropped(sessionID, t, item, 'retries_exhausted', { ...(status ? { status } : {}) });
      else item.next_at = now() + Math.min(30000 * item.attempts, 5 * MINUTE);
    }
  }

  async function observe(sessionID, t) {
    // Settled targets are checked every 2 minutes (to notice a new run started
    // elsewhere) instead of every poll.
    if (settled(t) && now() - (t.last_observed_at ?? 0) < 2 * MINUTE) return;
    t.last_observed_at = now();
    let view;
    try { view = await watch(sessionID); t.watch_failures = 0; }
    catch {
      t.watch_failures = (t.watch_failures ?? 0) + 1;
      if (t.watch_failures === 10) enqueue(t, sessionID, 'unobservable', { title: t.title ?? null, status: 'unknown' }, { limited: true });
      flushDeferred(t, sessionID);
      return;
    }
    if (t.default_pending) { await resolvePending(sessionID, t, view); if (targets.get(sessionID) !== t || t.default_pending) return; }
    else if (!t.url) {
      // Re-check an automatic target against the current client defaults and
      // config: a newly registered client listener takes over, a removed one
      // falls back to the gateway default, and narrowed, renamed or removed
      // gateway entries re-match or detach instead of lingering.
      // (The remembered agent name may have expired during an outage: the
      // target then still belongs to the agent listener it was attached to.)
      const own = clients.lookup(t.client_id, agentOf(sessionID, t.client_id) ?? t.listener_agent);
      const stallOf = entry => entry.stall_minutes ? entry.stall_minutes * MINUTE : undefined;
      if (own.state === 'present') { if (!sameListener(t, t.client_id, own) || stallOf(own.entry) !== t.stall_ms) applyClient(t, t.client_id, own); }
      // A gateway-default target persisted before client ids were recorded
      // cannot be re-matched by client: keep it while its entry exists.
      else if (!t.client_default && t.client_id === undefined) { if (!defaults.has(t.default_name)) { remove(sessionID); return; } }
      else if (!(own.state === 'error' && t.client_default)) {
        const entry = defaults.match({ directory: view.directory, client_id: t.client_id });
        if (!entry) { remove(sessionID); return; }
        if (t.client_default || entry.name !== t.default_name || stallOf(entry) !== t.stall_ms) applyDefault(t, entry, t.client_id);
      }
    }
    const at = now();
    t.directory = typeof view.directory === 'string' ? view.directory : null;
    t.project_id = typeof view.project_id === 'string' ? view.project_id : null;
    t.title = view.title;
    const base = { title: view.title, status: view.aggregate_status };
    // 1) New live permission asks: immediate, deduped by permission id.
    const notified = new Set(t.notified ?? []);
    const fresh = (view.pending ?? []).filter(item => !notified.has(item.permission_id));
    if (fresh.length) {
      for (const item of fresh) notified.add(item.permission_id);
      t.notified = [...notified].slice(-200);
      enqueue(t, sessionID, 'permission_asked', { ...base, asks: fresh.slice(0, 5).map(item => ({ permission_id: item.permission_id,
        child_session_id: item.session_id, action: item.action, resource_preview: item.resource_preview, resources_omitted: item.resources_omitted,
        directory: item.directory })), asks_omitted: Math.max(0, fresh.length - 5),
        decision: 'human_operator_only', ...(approvalUrl ? { approval_url: approvalUrl } : {}), ...taskFields(view.task_detail),
        guidance: 'A human operator must approve or deny on the Workrelay operator page; no agent tool can. Tell the human, then wait for the next event or read the session.' }, { limited: false });
    }
    // 1b) Asks this target was told about that were auto-denied (harness park
    // log) or natively rejected (view.replied[].reply === 'reject').
    const deniedSent = new Set(t.denied_notified ?? []);
    // Membership: the watched root, any session in its watched tree (children
    // included: harness work runs in child sessions), a deny whose parent is
    // in the tree, or an ask this target was already told about.
    const tree = new Set([sessionID, ...(Array.isArray(view.tree_session_ids) ? view.tree_session_ids : [])]);
    t.denials_since ??= at; // replay guard: never report denies recorded before this target existed
    const denials = [...(parkLogPath ? parseAutoDenials(readTail(parkLogPath)) : []),
      ...(Array.isArray(view.replied) ? view.replied.filter(item => item?.reply === 'reject' && typeof item.permission_id === 'string')
        .map(item => autoDenial({ ...item, source: 'native_reject' })) : [])]
      .filter((item, index, all) => {
        const known = item.permission_id !== null && notified.has(item.permission_id);
        const member = known || tree.has(item.child_session_id) || (item.parent_session_id !== undefined && tree.has(item.parent_session_id));
        // Undated records are accepted only for an ask we announced (pre-ts harness timeout denies).
        const fresh = Number.isSafeInteger(item.at) ? item.at >= t.denials_since : known;
        return member && fresh && !deniedSent.has(item.key) && all.findIndex(other => other.key === item.key) === index;
      });
    if (denials.length) {
      for (const item of denials) deniedSent.add(item.key);
      t.denied_notified = [...deniedSent].slice(-2000); // >= the 2000-line read window (L1)
      enqueue(t, sessionID, 'permission_auto_denied', { ...base, denials: denials.slice(0, 5), denials_omitted: Math.max(0, denials.length - 5),
        decision: 'rejected', guidance: 'The ask was rejected automatically, not approved and no longer pending. Read the session to see how the run continued.' }, { limited: false });
    }
    // Progress bookkeeping for stall detection.
    const signature = JSON.stringify([view.last_activity_at, view.aggregate_status, view.running_children, (view.pending ?? []).length]);
    if (signature !== t.signature) {
      t.signature = signature; t.last_progress_at = at; t.output_at = at; t.stall_sent = false; t.tool_stall_sent = false;
      if (t.deferred?.type === 'stalled') t.deferred = undefined; // progress resumed
    }
    // A running tool call is activity: its session's update time does not
    // move during a long call (M3). It resets only the normal stall clock;
    // the tool limit runs from the last real progress or the tool's first
    // sighting, whichever is later, so a hung tool still yields stalled (M5).
    if (view.tool_running === true) {
      t.tool_seen_at ??= at;
      t.last_progress_at = at; t.stall_sent = false;
      if (t.deferred?.type === 'stalled' && t.deferred.fields?.tool_running !== true) t.deferred = undefined;
    } else { t.tool_seen_at = undefined; t.tool_stall_sent = false; }
    const busy = BUSY.has(view.aggregate_status) || view.root_active === true || view.running_children > 0 || (view.pending ?? []).length > 0;
    // Idle on two consecutive observations, or quiet for IDLE_CONFIRM_MS:
    // a harness result delivery re-wakes the root seconds after a child stops.
    t.idle_streak = busy ? 0 : (t.idle_streak ?? 0) + 1;
    const quiet = quietSince(view);
    const idleConfirmed = t.idle_streak >= 2 || (quiet > 0 && at - quiet >= IDLE_CONFIRM_MS);
    if (busy) {
      // A new run (also one started outside workrelay) re-opens completion.
      if (t.finished_sent) { t.finished_sent = false; t.failed_children = []; }
      t.saw_work = true; t.expires_at = extended(t, at);
    } else if (t.armed_at && Number.isSafeInteger(view.idle_at) && view.idle_at > t.armed_at) t.saw_work = true;
    // 2) Completion: the tree was busy since registration/arming and is now
    // not. A truncated tree (unknown aggregate) counts when the root is not
    // running and no visible child is running.
    if (!busy && t.saw_work && !t.finished_sent && idleConfirmed) {
      // Interrupted children: once each (a child seen running/finished again
      // since is forgotten, so a later re-interruption is reported again).
      const tree = new Set(Array.isArray(view.tree_session_ids) ? view.tree_session_ids : []);
      const nowInterrupted = new Set(Array.isArray(view.interrupted_children) ? view.interrupted_children : []);
      const reported = new Set((t.interrupted_reported ?? []).filter(id => !tree.has(id) || nowInterrupted.has(id)));
      // Interruptions from before this run was armed (or before the previous
      // finished event) were old news when the run started (M1).
      const interrupted = interruptedFields(view, { reported, ...resumedChildren(settings.resume_state_file ?? resumeStatePath, sessionID, { idle: view.idle_at, outcome: view.runtime_status }, at),
        since: t.armed_at ?? t.finished_at });
      for (const id of interrupted.interrupted_child_session_ids ?? []) reported.add(id);
      t.interrupted_reported = [...reported].slice(-200);
      t.finished_sent = true; t.saw_work = false; t.armed_at = undefined; t.deferred = undefined; t.finished_at = at;
      enqueue(t, sessionID, view.runtime_status === 'failed' ? 'failed' : 'finished', { ...base, outcome: view.runtime_status, task_outcome: view.task_outcome,
        ...((view.failed_children ?? []).length ? { failed_child_session_ids: view.failed_children.slice(0, 10) } : {}),
        ...interrupted,
        ...(view.tree_truncated ? { tree_truncated: true } : {}), ...taskFields(view.task_detail),
        next: readHint(sessionID),
        guidance: 'Runtime completion is not verified task success; read the session for the result.' }, { limited: false });
    }
    // 3) Child failures while the run continues (rate limited, merged).
    const failed = (view.failed_children ?? []).filter(id => !(t.failed_children ?? []).includes(id));
    if (failed.length && busy) {
      t.failed_children = [...(t.failed_children ?? []), ...failed].slice(-50);
      enqueue(t, sessionID, 'child_failed', { ...base, child_session_ids: failed.slice(0, 10) }, { limited: true });
    }
    // 4) Stall: running (not waiting on a human) with no observed progress.
    const stallMs = t.stall_ms ?? stallDefault;
    if (busy && !(view.pending ?? []).length && view.tool_running !== true && !t.stall_sent && at - (t.last_progress_at ?? at) >= stallMs) {
      t.stall_sent = true;
      enqueue(t, sessionID, 'stalled', { ...base, idle_minutes: Math.floor((at - t.last_progress_at) / MINUTE),
        tool_running: view.tool_running === false ? false : null,
        guidance: 'No new output observed. Read the session; consider steer or interrupt.' }, { limited: true });
    }
    // 4b) Hung tool: one tool call running past the (longer) tool limit.
    const toolStallMs = Math.max(toolStallDefault, stallMs);
    const toolClock = Math.max(t.output_at ?? 0, t.tool_seen_at ?? at);
    if (busy && !(view.pending ?? []).length && view.tool_running === true && !t.tool_stall_sent && at - toolClock >= toolStallMs) {
      t.tool_stall_sent = true;
      enqueue(t, sessionID, 'stalled', { ...base, idle_minutes: Math.floor((at - toolClock) / MINUTE), tool_running: true,
        guidance: 'A tool call has been running with no new output past the tool stall limit; it may be hung. Read the session; consider steer or interrupt.' }, { limited: true });
    }
    flushDeferred(t, sessionID);
  }

  // Targets restored from the state file that are already past their TTL on
  // their first tick: the gateway was down, so their last events were never seen.
  // Each is observed and delivered to once before it expires. It stays while
  // the session cannot be read yet (bounded), a just-seen idle still needs its
  // confirming look, or a delivery is being retried (bounded by the outbox
  // retry limits).
  const overdue = new Set();
  const overdueDone = t => (t.watch_failures ?? 0) >= OVERDUE_WATCH_FAILURES ||
    !t.watch_failures && !(t.outbox ?? []).length && !(t.saw_work && t.idle_streak === 1);
  // Checks that throw are logged once per kind of error (name and code; one
  // line each, also when several are new in one tick, at most
  // MAX_FAILURE_KINDS), then again when more targets fail than before, or once
  // a day (one line, naming the first error); a tick without any failure starts
  // over. The highest count is kept, not the last
  // one, so a flapping count does not log on every tick. Closed shape: no
  // message text, session id or URL. `targets` counts the targets whose own
  // check failed (0: the tick failed outside them).
  const noFailures = () => ({ seen: new Set(), high: 0, at: undefined });
  let checkFailures = noFailures();
  function logCheckFailed(errors, count) {
    const closed = (value, pattern, fallback) => typeof value === 'string' && pattern.test(value) ? value : fallback;
    const kinds = errors.map(error => `error=${closed(error?.name, /^[A-Za-z]{1,40}$/, 'unknown')} code=${closed(error?.code, /^[A-Z][A-Z0-9_]{1,40}$/, 'none')}`);
    const { seen, high, at } = checkFailures;
    let time; try { time = now(); } catch { /* the clock itself may be what failed */ }
    // Past MAX_FAILURE_KINDS a new kind is not logged on its own.
    const fresh = [];
    for (const kind of kinds) if (!seen.has(kind) && seen.size < MAX_FAILURE_KINDS) { seen.add(kind); fresh.push(kind); }
    checkFailures.high = Math.max(high, count);
    if (!fresh.length && count <= high && !(time - (at ?? time) >= DAY)) { checkFailures.at ??= time; return; }
    checkFailures.at = time;
    for (const kind of fresh.length ? fresh : [kinds[0]]) log(`session notify check failed: ${kind} targets=${count}`);
  }
  let running = false;
  async function tick() {
    if (running) return; running = true;
    const failed = new Map(); // session -> its first error in this tick
    const fail = (sessionID, error) => { if (!failed.has(sessionID)) failed.set(sessionID, error); };
    try {
      if (blocked && load()) persist(); // readable again: no registration needed to recover
      const before = JSON.stringify([[...targets], [...optedOut], [...sessionAgents]]);
      for (const [id, until] of [...optedOut]) if (until <= now()) optedOut.delete(id);
      for (const [id, a] of [...sessionAgents]) if (a.until <= now()) sessionAgents.delete(id);
      const live = [];
      for (const [sessionID, t] of [...targets]) {
        if (restored.delete(sessionID) && t.expires_at <= now()) {
          overdue.add(sessionID); t.watch_failures = 0;
          // A completion given up before the outage gets one more round too,
          // unless it is past its age limit (then dropped and logged here).
          const kept = liveUndelivered(sessionID, t)?.event;
          if (kept && kept.type !== 'workrelay.session.permission_asked') {
            if (!(t.outbox ?? []).some(item => item.event.event_id === kept.event_id)) push(t, sessionID, { event: kept, attempts: 0, next_at: now(), resend: true });
            t.undelivered = undefined;
          }
        }
        if (t.expires_at <= now() && !overdue.has(sessionID)) { expire(sessionID, t); continue; }
        liveUndelivered(sessionID, t); // expire a stale kept event even with no delivery
        try { await observe(sessionID, t); } catch (error) { fail(sessionID, error); /* never let one target stop the loop */ }
        if (targets.get(sessionID) === t) live.push([sessionID, t]);
      }
      // One slow receiver must not delay another session's events.
      await Promise.all(live.map(([sessionID, t]) => deliver(sessionID, t).catch(error => fail(sessionID, error))));
      for (const sessionID of [...overdue]) {
        const t = targets.get(sessionID);
        if (!t || t.expires_at > now()) overdue.delete(sessionID); // gone, or busy/re-armed again
        else if (overdueDone(t)) { overdue.delete(sessionID); expire(sessionID, t); }
      }
      if (JSON.stringify([[...targets], [...optedOut], [...sessionAgents]]) !== before) persist();
      if (failed.size) logCheckFailed([...failed.values()], failed.size); else checkFailures = noFailures();
    } catch (error) { logCheckFailed([error, ...failed.values()], failed.size); throw error; }
    finally { running = false; }
  }
  let timer;
  const undelivered = sessionID => undeliveredView(targets.get(sessionID));
  // Sessions whose listener is this client's (agent's) own default and that
  // hold an undelivered important event (bounded).
  const undeliveredFor = (clientID, agent) => [...targets].filter(([, t]) => t.undelivered && t.client_default && t.client_id === clientID && t.listener_agent === agent)
    .slice(-10).map(([id, t]) => ({ session_id: id, ...undeliveredView(t) }));
  return { set, clear, get, status, test, attachDefault, armed, undelivered, undeliveredFor, rememberAgent: (sessionID, agent, clientID) => { rememberAgent(sessionID, agent, clientID); persist(); }, flush, tick, hasDefaults, hasGatewayDefaults: () => defaults.size > 0, clients,
    size: () => targets.size,
    start() { if (!timer) { timer = setInterval(() => { void tick().catch(() => {}); }, settings.poll_interval_ms ?? 30000); timer.unref?.(); } },
    stop() { clearInterval(timer); timer = undefined; } };
}
