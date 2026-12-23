// Private in-process credential handoff from the installed @opencode/client.
// JSON body arrives via stdin; credentials and request text never enter argv.
import { existsSync, readFileSync, statSync, lstatSync, realpathSync, openSync, fstatSync, closeSync, constants } from 'node:fs';
import { isAbsolute, relative } from 'node:path';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { createManagedReader } from './managed_server.mjs';
import { legacyDirectoryOK } from './legacy_location.mjs';
import { readManagedCapability } from './mcp.mjs';
import { lostResume, resumeAttempt } from './session_notify.mjs';

const rootRoutes = new Set(['/api/plugin', '/api/integration/openai', '/api/provider/openai', '/api/integration/anthropic', '/api/provider/anthropic', '/api/model']);
const sessionPath = /^\/api\/session\/(ses_bridge_[0-9a-f]{32})(?:\/(prompt|message\/(msg_[0-9a-f]{32})|inbox(?:\/(msg_[0-9a-f]{32}))?|interrupt\?resume=false))?$/;
const resultReadPath = /^\/api\/session\/(ses_bridge_[0-9a-f]{32})\/(permission|message\?[^#]+)$/;
const fields = (value, expected) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...expected].sort().join(',');

function boundedMessageQuery(tail) {
  if (!tail.startsWith('message?')) return false;
  const raw = tail.slice('message?'.length);
  // V2 cursors are opaque strings, not assumed to be base64 or session IDs.
  // Reject ambiguous encodings/control characters, duplicate/extra fields and
  // cursor+order. Every page must retain the assistant filter and bounded limit.
  if (/%(?![0-9a-f]{2})/i.test(raw)) return false;
  const query = new URLSearchParams(raw);
  const keys = [...query.keys()];
  const expected = query.has('cursor') ? ['cursor', 'limit', 'type'] : ['limit', 'order', 'type'];
  if (keys.sort().join(',') !== expected.sort().join(',')) return false;
  const limit = query.get('limit');
  if (!/^(?:[1-9]|[1-4][0-9]|50)$/.test(limit ?? '') || query.get('type') !== 'assistant') return false;
  if (!query.has('cursor')) return query.get('order') === 'desc';
  const cursor = query.get('cursor');
  return cursor.length > 0 && cursor.length <= 4096 && !/[\x00-\x1f\x7f\ufffd]/.test(cursor);
}

async function boundedJSON(response) {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 2_000_000) throw new Error('response too large');
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
  }
  const body = Buffer.concat(chunks).toString('utf8');
  return body ? JSON.parse(body) : null;
}

function ledger(config, sid) {
  // No ledger yet means no owned task: a scope denial, not a service failure.
  if (!existsSync(`${config.state_dir}/bridge.sqlite`)) return { task: null, feedback: [] };
  const code = `import json,sqlite3,sys
db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True,timeout=3)
r=db.execute('SELECT task_key,session_id,prompt_id,workspace,phase,owner,request_hash FROM tasks WHERE session_id=?',(sys.argv[2],)).fetchone()
f=db.execute('SELECT prompt_id,request_hash FROM feedback WHERE task_key=?',(r[0],)).fetchall() if r else []
print(json.dumps({'task':r,'feedback':f}))`;
  const result = execFileSync('/usr/bin/python3', ['-c', code, `${config.state_dir}/bridge.sqlite`, sid],
    { encoding: 'utf8', timeout: 5000, maxBuffer: 200_000, stdio: ['ignore', 'pipe', 'ignore'] });
  return JSON.parse(result);
}

function enrollment(config, grantID) {
  if (typeof grantID !== 'string' || !/^grant_[0-9a-f]{32}$/.test(grantID)) return null;
  const code = `import json,sqlite3,sys
db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True,timeout=3)
r=db.execute('SELECT session_id,owner,workspace,project_id,revoked,owner_snapshot FROM supervision_grants WHERE grant_id=?',(sys.argv[2],)).fetchone()
print(json.dumps(r))`;
  return JSON.parse(execFileSync('/usr/bin/python3', ['-c', code, `${config.state_dir}/bridge.sqlite`, grantID],
    { encoding: 'utf8', timeout: 5000, maxBuffer: 200_000, stdio: ['ignore', 'pipe', 'ignore'] }));
}

function adminAuthenticated(config, token) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096) return false;
  const stat = statSync(config.enrollment_admin_token_file);
  if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) || stat.size > 4096) return false;
  const expected = Buffer.from(readFileSync(config.enrollment_admin_token_file, 'utf8').trim());
  const supplied = Buffer.from(token);
  return expected.length >= 32 && expected.length === supplied.length && timingSafeEqual(expected, supplied);
}

async function allowEnrollment(input, config, endpoint, headers) {
  if (input.method !== 'GET' || input.body !== null) return false;
  const match = /^\/api\/session\/(ses[A-Za-z0-9_-]{1,160})(?:\/(permission|message\?[^#]+))?$/.exec(input.path);
  if (!match || (match[2] && match[2] !== 'permission' && !boundedMessageQuery(match[2]))) return false;
  const sid = match[1];
  let row = null;
  if (input.local_admin_selection !== undefined || input.local_admin_token !== undefined) {
    if (input.grant_id !== undefined || match[2] || !adminAuthenticated(config, input.local_admin_token)) return false;
    const selection = input.local_admin_selection;
    if (!fields(selection, ['session_id', 'owner', 'workspace']) || selection.session_id !== sid ||
        selection.owner !== config.authorized_owner || selection.workspace !== config.directory) return false;
  } else {
    row = enrollment(config, input.grant_id);
    if (!row || row[0] !== sid || row[1] !== config.authorized_owner || row[2] !== config.directory ||
        !row[3] || row[4] !== 0 || !row[5]) return false;
  }
  const found = await fetch(new URL(`/api/session/${sid}`, endpoint.url), { headers, redirect: 'manual',
    signal: AbortSignal.timeout(5000) });
  if (!found.ok) return false;
  const session = (await boundedJSON(found))?.data;
  if (session?.id !== sid || session?.location?.directory !== config.directory || !session?.projectID) return false;
  if (row) {
    if (session.projectID !== row[3] || !isDeepStrictEqual(JSON.parse(row[5]),
        { metadata: session.metadata ?? null, parentID: session.parentID ?? null })) return false;
    // Recheck persisted revocation after the remote ownership probe.
    if (!isDeepStrictEqual(enrollment(config, input.grant_id), row)) return false;
  }
  return true;
}

// Scoped resume-after-restart authority (`workrelay resume-interrupted`). It
// grants exactly three request shapes for a ledger-proven root and nothing else:
//   GET  /api/session/<root>                          (ownership probe)
//   GET  /api/session?parentID=<root>&limit=50&order=desc (direct children)
//   GET  /api/session/active                          (running sessions: never resume those)
//   POST /api/session/<root>/prompt {id,text}         (one resume message)
// plus the fixed attestation reads (rootRoutes). The prompt ID is derived from
// (restart_id, root), so a re-sent POST after a timeout is the same message (a
// lost resume re-sent under the same restart id adds its attempt number), and
// the text must be the fixed resume template naming only children that the
// service itself reports as interrupted direct children of that root.
const RESUME_TEXT_PATTERN = /^Workrelay: the server restarted and interrupted child session\(s\) of this task: (ses[A-Za-z0-9_-]{1,160}(?:, ses[A-Za-z0-9_-]{1,160}){0,9})\. Re-check their state and resume or re-dispatch the interrupted work; do not repeat completed steps\.$/;
const resumeMessageID = (restartID, sid, attempt = 1) => 'msg_' + createHash('sha256').update(`${restartID}\0${sid}` + (attempt > 1 ? `\0${attempt}` : '')).digest('hex').slice(0, 32);

// Owner-only private file (no symlink, this uid, no group/other bits), read
// through one O_NOFOLLOW descriptor. Missing -> null; unsafe -> throws (exit 2).
function privateJSON(path, maxBytes) {
  let fd;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (error) { if (error?.code === 'ENOENT') return null; throw Error('unsafe private state'); }
  try {
    const entry = fstatSync(fd);
    if (!entry.isFile() || entry.uid !== process.getuid() || entry.mode & 0o077 || entry.size > maxBytes) throw Error('unsafe private state');
    return JSON.parse(readFileSync(fd, 'utf8'));
  } finally { closeSync(fd); }
}

function managedRoot(config, sid) {
  // Same ledger safety as cli.managed_resume_roots: no symlink, owner-only.
  const path = `${config.state_dir}/managed-control.sqlite`;
  let entry;
  try { entry = lstatSync(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw Error('unsafe control ledger'); }
  if (entry.isSymbolicLink() || !entry.isFile() || entry.uid !== process.getuid() || entry.mode & 0o077) throw Error('unsafe control ledger');
  const code = `import json,sqlite3,sys
db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True,timeout=3)
r=db.execute("SELECT binding,operation FROM managed_operations WHERE session=? AND kind='create' AND phase IN ('created','created_observed') LIMIT 2",(sys.argv[2],)).fetchall()
print(json.dumps(r[0] if len(r)==1 else None))`;
  return JSON.parse(execFileSync('/usr/bin/python3', ['-c', code, path, sid],
    { encoding: 'utf8', timeout: 5000, maxBuffer: 200_000, stdio: ['ignore', 'pipe', 'ignore'] }));
}

// The binding ID managed control would use now (managed_server.mjs: sha256 of
// the capability JSON). A rotated, revoked or absent capability -> null.
function currentBindingID(config) {
  if (typeof config.managed_supervisor_file !== 'string' || !config.managed_supervisor_file.startsWith('/')) return null;
  const binding = privateJSON(config.managed_supervisor_file, 200_000);
  if (!binding || binding.enabled !== true || binding.revoked !== false) return null;
  return createHash('sha256').update(JSON.stringify(binding)).digest('hex');
}

// A managed session's directory is in scope when the profile still allows it,
// or it is the native project root the session was created at (create-time
// workrelayProjectRootHash), exactly the two ways create admits a directory.
function managedDirectoryAllowed(config, session) {
  const directory = session?.location?.directory;
  if (typeof directory !== 'string' || !isAbsolute(directory)) return false;
  const allowed = config.managed_allowed_directories ?? [config.directory];
  if (Array.isArray(allowed) && allowed.includes(directory)) return true;
  const rootHash = session.metadata?.workrelayProjectRootHash;
  return typeof rootHash === 'string' && directory !== '/' && rootHash === createHash('sha256').update(directory).digest('hex');
}

// Per-child resumed markers written by `workrelay resume-interrupted`
// (supervision.resumed_marker): a child already resumed is never named again
// unless it was interrupted again since (newer time.idle: the interruption
// itself; time.updated also moves while a re-dispatched child runs with its
// stale outcome). Same rule as the CLI.
function alreadyResumed(state, root, child) {
  let found = false, marker = null;
  const markers = state?.resumed?.[root];
  if (markers && typeof markers === 'object' && !Array.isArray(markers) && Object.hasOwn(markers, child.id)) {
    found = true; marker = Number.isSafeInteger(markers[child.id]) ? markers[child.id] : null;
  } else if (state?.sent && typeof state.sent === 'object') {
    // 0.6.0 records only (no sent_at): later sends always wrote markers.
    found = Object.entries(state.sent).some(([key, record]) => key.endsWith(':' + root) && !Number.isSafeInteger(record?.sent_at) && Array.isArray(record?.children) && record.children.includes(child.id));
  }
  if (!found) return false;
  const current = child.time?.idle;
  return marker === null || !Number.isSafeInteger(current) || current < 0 || current <= marker;
}

class GuardServiceError extends Error {}
async function guardFetch(url, endpoint, headers) {
  let response;
  try { response = await fetch(new URL(url, endpoint.url), { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) }); }
  catch { throw new GuardServiceError(); } // refused/timeout: the service, not the scope
  if (response.status >= 500) { await response.body?.cancel(); throw new GuardServiceError(); }
  return response;
}

// A resumable root is either a legacy ledger task owned by the configured owner
// in the configured workspace, or a session this installation created through
// managed control (managed-control.sqlite kind=create) under the CURRENT
// managed binding. The native session's metadata must match the ledger exactly
// in both cases. Returns the native session, 'missing' (ledger-proven root the
// service answers 404 for), or false (scope denial). With `scoped`, a managed
// root must also be in a directory managed control still allows.
async function resumableRoot(config, sid, endpoint, headers, { scoped = false } = {}) {
  if (!/^ses[A-Za-z0-9_-]{1,160}$/.test(sid ?? '')) return false;
  const legacy = /^ses_bridge_[0-9a-f]{32}$/.test(sid) ? ledger(config, sid).task : null;
  const legacyOK = legacy && legacy[1] === sid && legacy[3] === config.directory && legacy[5] === config.authorized_owner;
  const managed = legacyOK ? null : managedRoot(config, sid);
  if (!legacyOK && !(Array.isArray(managed) && /^[0-9a-f]{64}$/.test(managed[0] ?? '') && managed[0] === currentBindingID(config))) return false;
  const found = await guardFetch(`/api/session/${sid}`, endpoint, headers);
  if (found.status === 404) { await found.body?.cancel(); return 'missing'; }
  if (!found.ok) { await found.body?.cancel(); return false; }
  let session;
  try { session = (await boundedJSON(found))?.data; } catch { throw new GuardServiceError(); }
  if (session?.id !== sid || session.parentID) return false;
  if (legacyOK) return legacyDirectoryOK(config.directory, session.location?.directory) &&
    session.metadata?.agentComputerBridge === legacy[0] && session.metadata?.agentComputerBridgeOwner === legacy[5] ? session : false;
  return session.metadata?.workrelayBinding === managed[0] && session.metadata?.workrelayOperation === managed[1] &&
    (!scoped || managedDirectoryAllowed(config, session)) ? session : false;
}

// Running executions (`/api/session/active`). null when unreadable.
async function activeSessions(endpoint, headers) {
  const response = await guardFetch('/api/session/active', endpoint, headers);
  if (!response.ok) { await response.body?.cancel(); return null; }
  let data;
  try { data = (await boundedJSON(response))?.data; } catch { throw new GuardServiceError(); }
  return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
}

async function interruptedChildren(sid, endpoint, headers) {
  const response = await guardFetch('/api/session?' + new URLSearchParams({ parentID: sid, limit: '50', order: 'desc' }), endpoint, headers);
  if (!response.ok) { await response.body?.cancel(); return null; }
  let data;
  try { data = (await boundedJSON(response))?.data; } catch { throw new GuardServiceError(); }
  if (!Array.isArray(data) || data.length > 50) return null;
  return new Map(data.filter(child => child?.parentID === sid && child?.outcome === 'interrupted' && typeof child.id === 'string').map(child => [child.id, child]));
}

const attestationProvider = /^\/api\/(provider|integration)\/(openai|anthropic)$/;
async function allowResume(input, config, endpoint, headers) {
  const authority = input.resume;
  if (!(fields(authority, ['restart_id']) || fields(authority, ['restart_id', 'session_id'])) ||
      !/^[A-Za-z0-9._:-]{1,80}$/.test(authority.restart_id ?? '') ||
      (authority.session_id !== undefined && !/^ses[A-Za-z0-9_-]{1,160}$/.test(authority.session_id ?? '')) ||
      input.grant_id !== undefined || input.local_admin_selection !== undefined || input.local_admin_token !== undefined ||
      input.managed !== undefined) return false;
  const path = input.path;
  if (rootRoutes.has(path)) {
    if (input.method !== 'GET' || input.body !== null) return false;
    if (authority.session_id === undefined) return true;
    // Session-scoped attestation (managed roots, as control() attests): the
    // plugin/provider/model reads are made at that session's own native
    // location, and the answer must be attributed to that location.
    const session = await resumableRoot(config, authority.session_id, endpoint, headers, { scoped: true });
    if (!session || session === 'missing') return false;
    const directory = session.location.directory;
    let identity;
    try { identity = lstatSync(directory); } catch { return false; }
    if (!identity.isDirectory() || identity.isSymbolicLink() || realpathSync(directory) !== directory ||
        directory.split('/').some(part => part === '.' || part === '..')) return false;
    const provider = attestationProvider.exec(path);
    if (provider && provider[2] !== session.model?.providerID) return false;
    input.path = path + '?' + new URLSearchParams({ 'location[directory]': directory });
    input.attested_directory = directory;
    return true;
  }
  if (authority.session_id !== undefined) return false; // session scope is for attestation reads only
  if (input.method === 'GET' && input.body === null) {
    if (path === '/api/session/active') return true;
    const probe = /^\/api\/session\/(ses[A-Za-z0-9_-]{1,160})$/.exec(path);
    // A ledger-proven root the service no longer has is forwarded: its 404
    // is the answer (not_found), not a scope denial.
    if (probe) return Boolean(await resumableRoot(config, probe[1], endpoint, headers));
    if (!path.startsWith('/api/session?') || /%(?![0-9a-f]{2})/i.test(path)) return false;
    const query = new URLSearchParams(path.slice('/api/session?'.length));
    if ([...query.keys()].sort().join(',') !== 'limit,order,parentID' || query.get('limit') !== '50' || query.get('order') !== 'desc') return false;
    const root = await resumableRoot(config, query.get('parentID'), endpoint, headers);
    return Boolean(root) && root !== 'missing';
  }
  const prompt = /^\/api\/session\/(ses[A-Za-z0-9_-]{1,160})\/prompt$/.exec(path);
  if (!prompt || input.method !== 'POST' || !fields(input.body, ['id', 'text']) || typeof input.body.text !== 'string') return false;
  const sid = prompt[1];
  const named = RESUME_TEXT_PATTERN.exec(input.body.text);
  if (!named || !/^msg_[0-9a-f]{32}$/.test(input.body.id)) return false; // the exact ID is checked below
  const root = await resumableRoot(config, sid, endpoint, headers, { scoped: true });
  if (root === 'missing') throw new Error('resume root missing'); // generic (exit 2): nothing to resume
  if (!root) return false;
  const interrupted = await interruptedChildren(sid, endpoint, headers);
  const listed = named[1].split(', ');
  if (interrupted === null || new Set(listed).size !== listed.length || !listed.every(child => interrupted.has(child))) return false;
  // Never resume a running root or name a running child (its interrupted
  // outcome is stale until it idles again).
  const active = await activeSessions(endpoint, headers);
  if (active === null || [sid, ...listed].some(id => active[id]?.type === 'running')) return false;
  // One resume per interruption, whatever the restart id: refuse a child the
  // resume state already records as resumed (H1), unless that was the latest
  // send and it is lost (this idle root was cut off after it, or it expired unconsumed).
  const state = privateJSON(`${config.state_dir}/resume-after-restart.json`, 8_000_000);
  const lost = lostResume(state, sid, { idle: root.time?.idle, outcome: root.outcome });
  // Exactly the ID the CLI computes: the next attempt only for a lost re-send.
  const sent = state?.sent?.[`${authority.restart_id}:${sid}`];
  const attempt = sent ? resumeAttempt(sent) + (lost ? 1 : 0) : 1;
  if (input.body.id !== resumeMessageID(authority.restart_id, sid, attempt)) return false;
  return !listed.some(child => !lost?.children.has(child) && alreadyResumed(state, sid, interrupted.get(child)));
}

async function allow(input, config, endpoint, headers) {
  const path = input.path;
  if (typeof path !== 'string' || path.length > 50_000 || /[\x00-\x1f\x7f\\#]/.test(path) ||
      !['GET', 'POST', 'DELETE'].includes(input.method)) return false;
  if (input.resume !== undefined) return allowResume(input, config, endpoint, headers);
  if (input.grant_id !== undefined || input.local_admin_selection !== undefined || input.local_admin_token !== undefined)
    return allowEnrollment(input, config, endpoint, headers);
  if (rootRoutes.has(path)) return input.method === 'GET' && input.body === null;
  const resultRead = resultReadPath.exec(path);
  if (resultRead && (input.method !== 'GET' || input.body !== null ||
      (resultRead[2] !== 'permission' && !boundedMessageQuery(resultRead[2])))) return false;
  const match = resultRead ?? sessionPath.exec(path);
  if (path !== '/api/session' && !match) return false;
  const sid = path === '/api/session' ? input.body?.id : match[1];
  if (!/^ses_bridge_[0-9a-f]{32}$/.test(sid ?? '')) return false;
  const { task: row, feedback } = ledger(config, sid);
  if (!row || row[1] !== sid || row[3] !== config.directory || row[5] !== config.authorized_owner ||
      !/^msg_[0-9a-f]{32}$/.test(row[2])) return false;
  const [key, , mid, , phase, owner, digest] = row;
  if (path === '/api/session') {
    const body = input.body;
    return input.method === 'POST' && phase === 'reserved' &&
      fields(body, ['id', 'title', 'location', 'model', 'agent', 'metadata']) &&
      fields(body.location, ['directory']) && fields(body.model, Object.keys(config.model)) &&
      fields(body.metadata, ['agentComputerBridge', 'agentComputerBridgeOwner']) &&
      body.id === sid && body.title === `Workrelay: ${key}` &&
      body?.location?.directory === config.directory && body?.agent === (config.agent ?? 'quick-builder') &&
      JSON.stringify(body?.model) === JSON.stringify(config.model) &&
      body?.metadata?.agentComputerBridge === key && body?.metadata?.agentComputerBridgeOwner === owner;
  }
  const tail = match[2];
  const found = await fetch(new URL(`/api/session/${sid}`, endpoint.url), { headers, redirect: 'manual',
    signal: AbortSignal.timeout(5000) });
  // Exact missing-session GET is required for safe deterministic creation recovery.
  if (found.status === 404) return input.method === 'GET' && !tail && input.body === null;
  if (!found.ok) return false;
  const session = (await boundedJSON(found))?.data;
  if (session?.id !== sid || !legacyDirectoryOK(config.directory, session?.location?.directory) ||
      session?.metadata?.agentComputerBridge !== key ||
      session?.metadata?.agentComputerBridgeOwner !== owner) return false;
  if (!tail) return input.method === 'GET' && input.body === null;
  if (resultRead) return true; // GET/body/query already checked; ownership revalidated above.
  if (tail === 'inbox') return input.method === 'GET' && input.body === null;
  if (tail.startsWith('message/')) return input.method === 'GET' && input.body === null &&
    (match[3] === mid || feedback.some(([id]) => id === match[3]));
  if (tail.startsWith('inbox/')) return input.method === 'DELETE' && input.body === null &&
    match[4] === mid && ['queued', 'submitting', 'interrupt_pending'].includes(phase);
  if (tail === 'interrupt?resume=false') return input.method === 'POST' && input.body === null &&
    ['running', 'queued', 'submitting', 'interrupt_pending'].includes(phase);
  if (tail === 'prompt') {
    if (input.method !== 'POST' || !fields(input.body, ['id', 'text']) ||
        !/^msg_[0-9a-f]{32}$/.test(input.body.id) || typeof input.body.text !== 'string' ||
        !input.body.text.trim() || input.body.text.length > 16000) return false;
    const hash = value => createHash('sha256').update(value).digest('hex');
    return (phase === 'submitting' && input.body.id === mid && hash(`${owner}\0${input.body.text}`) === digest) ||
      (phase === 'running' && feedback.some(([id, textHash]) => id === input.body.id &&
        hash(input.body.text) === textHash));
  }
  return false;
}

const createAgent = config => {
  const agent = config.agent ?? 'quick-builder';
  return ['quick-builder', 'builder', 'harness-router'].includes(agent) ? agent : undefined;
};

const CREATE_AGENT_WARMUP_DELAYS_MS = [250, 500, 1000];

// Independently re-resolve the creation model immediately before POST, with the
// same policy as managed_control.create_model: the target agent's native model
// at this location, else the profile model; 'profile' forces the profile model.
// Unknown policy or unavailable/foreign agent yields undefined (deny).
async function expectedCreateModel(config, directory, endpoint, headers) {
  const source = config.managed_create_model ?? 'agent_default';
  if (source === 'profile') return config.model;
  if (source !== 'agent_default') return undefined;
  const agent = createAgent(config);
  if (agent === undefined) return undefined;
  const url = new URL(`/api/agent/${agent}?` + new URLSearchParams({ 'location[directory]': directory }), endpoint.url);
  let response = await fetch(url, { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
  // A location OpenCode evicted (or restarted) since the Python-side lookup
  // answers 404 until its agent registry reloads. Only that is retried,
  // briefly; this runs before the POST is forwarded.
  for (const delay of CREATE_AGENT_WARMUP_DELAYS_MS) {
    if (response.status !== 404) break;
    await response.body?.cancel();
    await new Promise(resolve => setTimeout(resolve, delay));
    response = await fetch(url, { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
  }
  if (!response.ok) { await response.body?.cancel(); return undefined; }
  const data = (await boundedJSON(response))?.data;
  if (!data || typeof data !== 'object' || data.id !== agent) return undefined;
  return data.model ?? config.model;
}

async function managedRequest(input, config, observe) {
  const authority = input.managed;
  if (!fields(authority, ['claims', 'session_id', 'operation_id']) ||
      !/^ses[A-Za-z0-9_-]{1,160}$/.test(authority.session_id ?? '') ||
      !/^[A-Za-z0-9_-]{1,80}$/.test(authority.operation_id ?? '') ||
      config.server !== config.managed_server?.server ||
      config.service_registration !== config.managed_server?.service_registration ||
      config.client_service_module !== config.managed_server?.client_service_module) throw Error('managed handoff denied');
  const reader = createManagedReader({ ...config.managed_identity, managed_server: config.managed_server },
    () => readManagedCapability(config.managed_supervisor_file), {
      internalAuthorize: async (request, binding, endpoint, headers) => {
        const sid = authority.session_id;
        if (request.method === 'GET' && request.body === null) {
          if (rootRoutes.has(request.path) || request.path === '/api/project' || request.path === `/api/session/${sid}` ||
              request.path === `/api/session/${sid}/inbox` || request.path === `/api/session/${sid}/permission` ||
              request.path === `/api/session/${sid}/form`) return true;
        }
        const code = `import json,sqlite3,sys
db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True,timeout=3)
r=db.execute('SELECT kind,digest,message,phase,identity FROM managed_operations WHERE binding=? AND session=? AND operation=?',sys.argv[2:5]).fetchone()
print(json.dumps(r))`;
        const row = JSON.parse(execFileSync('/usr/bin/python3', ['-c', code, `${config.state_dir}/managed-control.sqlite`, binding, sid, authority.operation_id],
          { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }));
        if (!row) return false;
        if (request.method === 'GET' && request.body === null) {
          if (row[0] === 'create' && typeof request.path === 'string' && request.path.startsWith('/api/agent/')) {
            // Creation-model resolution: only the configured agent, only at a
            // directory the profile allowlists or the ledger-pinned project root.
            let agentURL;
            try { agentURL = new URL(request.path, 'http://managed.local'); } catch { return false; }
            const keys = [...agentURL.searchParams.keys()];
            const directory = agentURL.searchParams.get('location[directory]');
            if (row[3] !== 'reserved' || createAgent(config) === undefined || agentURL.origin !== 'http://managed.local' || agentURL.hash ||
                agentURL.pathname !== `/api/agent/${createAgent(config)}` || keys.length !== 1 || keys[0] !== 'location[directory]' ||
                agentURL.searchParams.getAll('location[directory]').length !== 1 || typeof directory !== 'string' || !isAbsolute(directory)) return false;
            const allowed = config.managed_allowed_directories ?? [config.directory];
            if (Array.isArray(allowed) && allowed.includes(directory)) return true;
            const projectsResponse = await fetch(new URL('/api/project', endpoint.url), { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
            if (!projectsResponse.ok) { await projectsResponse.body?.cancel(); return false; }
            const projects = await boundedJSON(projectsResponse);
            return Array.isArray(projects) && projects.length <= 10000 &&
              projects.filter(project => project?.id === row[2]).length === 1 &&
              projects.find(project => project?.id === row[2]).canonical === directory;
          }
          if (row[0] === 'create') {
            const body = JSON.parse(row[4]);
            const root = body.location?.directory;
            let locationURL;
            if (typeof request.path !== 'string' || !request.path.startsWith('/api/location?')) return false;
            try { locationURL = new URL(request.path, 'http://managed.local'); } catch { return false; }
            const keys = [...locationURL.searchParams.keys()];
            if (['reserved', 'sending'].includes(row[3]) && body?.id === sid && typeof root === 'string' &&
                locationURL.origin === 'http://managed.local' && locationURL.pathname === '/api/location' && !locationURL.hash &&
                keys.length === 1 && keys[0] === 'location[directory]' && locationURL.searchParams.getAll('location[directory]').length === 1 &&
                locationURL.searchParams.get('location[directory]') === root) return true;
          }
          if (request.path === `/api/session/${sid}/message/${row[2]}`) return true;
          if ((row[0] === 'question_reply' || row[0] === 'question_cancel') &&
              (request.path === `/api/session/${sid}/form/${row[2]}` || new RegExp(`^/api/session/${sid}/message/msg[A-Za-z0-9_-]{1,160}$`).test(request.path))) return true;
          return false;
        }
        if ((row[0] === 'question_reply' || row[0] === 'question_cancel')) {
          if (row[3] !== 'sending') return false;
          const reply = row[0] === 'question_reply';
          if ((reply ? request.method !== 'POST' || request.path !== `/api/session/${sid}/form/${row[2]}/reply` || !fields(request.body, ['answer']) :
              request.method !== 'DELETE' || request.path !== `/api/session/${sid}/form/${row[2]}` || request.body !== null)) return false;
          const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object' ?
            Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
          const decision = reply ? request.body.answer : null;
          const found = await fetch(new URL(`/api/session/${sid}`, endpoint.url), { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
          if (!found.ok) return false;
          const session = (await boundedJSON(found))?.data;
          const hash = execFileSync('/usr/bin/python3', ['-c', 'import json,sys;from workrelay.managed_control import identity;print(identity(json.load(sys.stdin),sys.argv[1]))', sid],
            { input: JSON.stringify(session), encoding: 'utf8', timeout: 5000, stdio: ['pipe', 'pipe', 'ignore'] }).trim();
          return hash === row[4] && createHash('sha256').update(row[0] + '\0' + row[2] + '\0' + JSON.stringify(canonical(decision))).digest('hex') === row[1];
        }
        if (request.method !== 'POST' || row[3] !== 'sending') return false;
        if (row[0] === 'create') {
          const body = JSON.parse(row[4]);
          const allowed = config.managed_allowed_directories ?? [config.directory];
          const projectsResponse = await fetch(new URL('/api/project', endpoint.url), { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
          if (!projectsResponse.ok) return false;
          const projects = await boundedJSON(projectsResponse);
          if (!Array.isArray(projects) || projects.length > 10000) return false;
          const selected = projects.filter(project => project?.id === row[2]);
          if (selected.length !== 1 || typeof selected[0].canonical !== 'string') return false;
          const root = selected[0].canonical, directory = body.location?.directory;
          if (!isAbsolute(root) || realpathSync(root) !== root || !statSync(root).isDirectory() ||
              typeof directory !== 'string' || !isAbsolute(directory) || realpathSync(directory) !== directory || !statSync(directory).isDirectory()) return false;
          const within = (parent, child) => { const rel = relative(parent, child); return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('../'); };
          if (!within(root, directory)) return false;
          const candidates = projects.filter(project => typeof project?.canonical === 'string' && within(project.canonical, directory));
          candidates.sort((a, b) => b.canonical.length - a.canonical.length);
          const deepest = candidates[0]?.canonical.length;
          const deepestRoots = new Set(candidates.filter(project => project.canonical.length === deepest).map(project => project.canonical));
          if (deepestRoots.size !== 1 || !deepestRoots.has(root)) return false;
          // Session.create resolves locations natively. Re-read that exact,
          // ledger-pinned root immediately before POST so a stale inventory ID
          // cannot create in a replacement project sharing the same directory.
          const locationResponse = await fetch(new URL('/api/location?' + new URLSearchParams({ 'location[directory]': directory }), endpoint.url), { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
          if (!locationResponse.ok) return false;
          const location = await boundedJSON(locationResponse);
          if (location?.directory !== directory || location?.project?.id !== row[2] || location.project?.canonical !== root) return false;
          const rootHash = body.metadata?.workrelayProjectRootHash;
          const scopedNativeRoot = rootHash !== undefined && root !== '/' && directory === root &&
            rootHash === createHash('sha256').update(root).digest('hex');
          const scopedProfile = Array.isArray(allowed) && allowed.includes(directory) &&
            (rootHash === undefined || rootHash === createHash('sha256').update(root).digest('hex'));
          const expectedModel = await expectedCreateModel(config, directory, endpoint, headers);
          return request.path === '/api/session' && body.id === sid &&
            isDeepStrictEqual(request.body, body) && expectedModel !== undefined && isDeepStrictEqual(body.model, expectedModel) &&
            body.agent === createAgent(config) && (scopedNativeRoot || scopedProfile) &&
            fields(body, ['id', 'title', 'location', 'model', 'agent', 'metadata']) &&
            fields(body.location, ['directory']) && fields(body.metadata, rootHash === undefined ? ['workrelayBinding', 'workrelayOperation'] : ['workrelayBinding', 'workrelayOperation', 'workrelayProjectRootHash']) &&
            body.metadata.workrelayBinding === binding && body.metadata.workrelayOperation === authority.operation_id;
        }
        if (row[0] === 'queue' || row[0] === 'steer') {
          if (request.path !== `/api/session/${sid}/prompt` || !fields(request.body, ['id', 'text', 'delivery']) ||
              request.body.id !== row[2] || request.body.delivery !== row[0] || typeof request.body.text !== 'string' ||
              createHash('sha256').update(row[0] + '\0' + request.body.text).digest('hex') !== row[1]) return false;
        } else if (row[0] !== 'interrupt' || request.path !== `/api/session/${sid}/interrupt?resume=false` || request.body !== null) return false;
        const found = await fetch(new URL(`/api/session/${sid}`, endpoint.url), { headers, redirect: 'manual', signal: AbortSignal.timeout(5000) });
        if (!found.ok) return false;
        const session = (await boundedJSON(found))?.data;
        const hash = execFileSync('/usr/bin/python3', ['-c', 'import json,sys;from workrelay.managed_control import identity;print(identity(json.load(sys.stdin),sys.argv[1]))', sid],
          { input: JSON.stringify(session), encoding: 'utf8', timeout: 5000, stdio: ['pipe', 'pipe', 'ignore'] }).trim();
        return hash === row[4];
      },
    });
  if (input.path === '/__managed/plugin-inventory') {
    return reader('plugin_inventory', input, authority.claims);
  }
  if (input.path === '/__managed/attestation-plugin') {
    return reader('attestation_plugin', input, authority.claims);
  }
  if (['/__managed/attestation-provider', '/__managed/attestation-integration', '/__managed/attestation-models'].includes(input.path)) {
    return reader('attestation_metadata', input, authority.claims, observe);
  }
  return reader(['/__managed/authorize', '/__managed/authorize-create-project'].includes(input.path) && input.method === 'GET' && input.body === null ? 'authorize' : 'internal', input, authority.claims, observe);
}

// Exit codes (stderr carries only the fixed line, never request/response text):
//   2  guarded local service request unavailable (generic failure)
//   3  request scope denied: the guard refused this request shape/identity
//      (never a 404/5xx/timeout of the guard's own probes)
//   4  service unavailable: no registered loopback service endpoint, or the
//      guard's own probe got a 5xx/timeout/refusal
class ScopeDenied extends Error {}
class ServiceUnavailable extends Error {}

const writeFully = (text, stream = process.stdout) => new Promise((resolve, reject) =>
  stream.write(text, error => error ? reject(error) : resolve()));

let providerDiagnostic;
try {
  const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  const module = await import(pathToFileURL(config.client_service_module).href);
  let endpoint;
  try { endpoint = await module.discover({ file: config.service_registration }); } catch { throw new ServiceUnavailable(); }
  if (!endpoint || endpoint.url !== config.server || !endpoint.auth ||
      new URL(endpoint.url).hostname !== '127.0.0.1') throw new ServiceUnavailable();
  const input = JSON.parse(await new Promise((resolve, reject) => {
    let text = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', chunk => { text += chunk; if (text.length > 100_000) reject(new Error('request too large')); });
    process.stdin.on('end', () => resolve(text));
    process.stdin.on('error', reject);
  }));
  if (input.method === 'GET' && ['/api/provider/openai', '/__managed/attestation-provider'].includes(input.path)) providerDiagnostic = { http_status: null };
  if (input.managed !== undefined) {
    const data = await managedRequest(input, config, (stage, action, status) => {
      if (providerDiagnostic && stage === 'native_status' && ['internal', 'attestation_metadata'].includes(action) && Number.isInteger(status) && status >= 100 && status <= 599) providerDiagnostic.http_status = status;
    });
    // stdout to a pipe is asynchronous: exiting before the write drains
    // truncates any response over the 64 KiB pipe buffer (e.g. an agent
    // definition with a large permission ruleset), which surfaced as
    // UNEXPECTED_PREPOST on create. Exit only after the write is flushed.
    await writeFully(JSON.stringify({ status: data === null ? 404 : 200, data, ...(providerDiagnostic ? { provider_diagnostic: providerDiagnostic } : {}) }));
    process.exit(0);
  }
  const headers = { ...module.headers(endpoint), 'content-type': 'application/json' };
  if (input.resume !== undefined && input.path === '/__resume/binding') {
    // Local answer for the resume CLI: which managed binding is current, so it
    // never probes roots from a rotated binding (they are out of scope, not denied).
    if (input.method !== 'GET' || input.body !== null || !fields(input.resume, ['restart_id']) ||
        !/^[A-Za-z0-9._:-]{1,80}$/.test(input.resume.restart_id ?? '')) throw new ScopeDenied();
    await writeFully(JSON.stringify({ status: 200, data: { binding_id: currentBindingID(config) } }));
    process.exit(0);
  }
  let allowed;
  try { allowed = await allow(input, config, endpoint, headers); }
  catch (error) { if (error instanceof GuardServiceError) throw new ServiceUnavailable(); throw error; }
  if (!allowed) throw new ScopeDenied();
  const target = new URL(input.path, endpoint.url);
  if (target.origin !== new URL(config.server).origin) throw new Error('off-host request denied');
  const response = await fetch(target, { method: input.method, headers,
  body: input.body === null ? undefined : JSON.stringify(input.body), redirect: 'manual',
  signal: AbortSignal.timeout(15000) });
  if (providerDiagnostic) providerDiagnostic.http_status = response.status;
  if (response.status >= 300 && response.status < 400) throw new Error('redirect denied');
  if (response.status === 404 && input.method === 'GET') {
    process.stdout.write(JSON.stringify({ status: 404, data: null, ...(providerDiagnostic ? { provider_diagnostic: providerDiagnostic } : {}) }));
  } else if (!response.ok) {
    // Upstream errors can include credentials/transcripts. Status is sufficient.
    await response.body?.cancel();
    process.stdout.write(JSON.stringify({ status: response.status, data: null, ...(providerDiagnostic ? { provider_diagnostic: providerDiagnostic } : {}) }));
  } else {
    const value = await boundedJSON(response);
    // Session-scoped resume attestation: usable data must come from that location.
    if (input.attested_directory !== undefined && value?.data !== null && typeof value?.data === 'object' &&
        value.location?.directory !== input.attested_directory) throw new Error('attestation location mismatch');
    process.stdout.write(JSON.stringify({ status: response.status, data: value, ...(providerDiagnostic ? { provider_diagnostic: providerDiagnostic } : {}) }));
  }
} catch (error) {
  if (providerDiagnostic) process.stdout.write(JSON.stringify({ provider_diagnostic: providerDiagnostic }));
  // Never emit request/response bodies, transport exceptions or auth material.
  if (error instanceof ScopeDenied) { process.stderr.write('request scope denied\n'); process.exitCode = 3; }
  else if (error instanceof ServiceUnavailable || (error instanceof TypeError && error.message === 'fetch failed')) { process.stderr.write('service unavailable\n'); process.exitCode = 4; }
  else { process.stderr.write('guarded local service request unavailable\n'); process.exitCode = 2; }
}
