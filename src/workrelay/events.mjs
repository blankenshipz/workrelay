import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { dirname, resolve as resolvePath } from 'node:path';
import { lookup, resolve4, resolve6 } from 'node:dns/promises';
import { isIP } from 'node:net';
import https from 'node:https';

const NAMES = ['task.decision', 'task.completed', 'session.completed', 'session.failed', 'session.needs_input', 'session.progress'];
const sessionName = name => name?.startsWith('session.');
const sessionId = value => typeof value === 'string' && /^ses[A-Za-z0-9_-]{1,160}$/.test(value);
const MAX_QUEUE = 2048;
// POSIX flock is process-owned and released by the kernel, not an age-based lease.
// This custodian is the ONLY state writer: killing it cannot permit a stale Node
// snapshot to overwrite a newer transaction. The permanent lock inode is never unlinked.
const CUSTODIAN = String.raw`
import os, sys, json, time, stat, fcntl, tempfile, subprocess
path, parent, wait = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])/1000
def emit(value):
 print(json.dumps(value, separators=(',', ':')), flush=True)
def identity(pid):
 try:
  os.kill(pid, 0)
 except ProcessLookupError:
  return 'dead'
 except OSError:
  return 'unknown'
 try:
  if sys.platform.startswith('linux'):
   with open('/proc/%d/stat' % pid) as f:
    return f.read().rsplit(')', 1)[1].split()[19]
  result = subprocess.run(['ps', '-p', str(pid), '-o', 'lstart='], capture_output=True, text=True, timeout=2)
  return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else 'unknown'
 except Exception:
  return 'unknown'
def safe(fd):
 s = os.fstat(fd)
 if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o077 or s.st_uid != os.getuid() or s.st_size >= 16777216:
  raise ValueError('unsafe_state_file')
try:
 lock = os.open(path+'.lock', os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW, 0o600)
 safe(lock)
 deadline = time.monotonic()+wait
 while True:
  try:
   fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
   break
  except BlockingIOError:
   if time.monotonic() >= deadline:
    raise ValueError('lock_timeout')
   time.sleep(.025)
 try:
  fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW)
  safe(fd)
  with os.fdopen(fd) as f:
   state = json.load(f)
 except FileNotFoundError:
  state = {'version':1, 'subscriptions':{}, 'queue':[], 'seen':[]}
 owner = identity(parent)
 if owner in ('dead', 'unknown'):
  raise ValueError('owner_identity_unavailable')
 live = []
 for item in state.get('queue', []):
  claim = item.get('claim')
  if claim:
   current = identity(claim['pid'])
   if current == 'unknown' or current == claim['start']:
    live.append(claim['token'])
 emit({'state':state, 'owner':owner, 'live':live})
 for line in sys.stdin:
  message = json.loads(line)
  if message.get('op') != 'save':
   raise ValueError('invalid_lock_protocol')
  data = json.dumps(message['state'], separators=(',', ':'), ensure_ascii=False).encode()
  if len(data) >= 16777216:
   raise ValueError('state_too_large')
  fd, temp = tempfile.mkstemp(prefix='.events-', dir=os.path.dirname(path))
  try:
   with os.fdopen(fd, 'wb') as f:
    f.write(data)
    f.flush()
    os.fsync(f.fileno())
   os.replace(temp, path)
   directory = os.open(os.path.dirname(path), os.O_RDONLY)
   try:
    os.fsync(directory)
   finally:
    os.close(directory)
  finally:
   if os.path.exists(temp):
    os.unlink(temp)
  emit({'saved':True})
except Exception as e:
 reason = str(e) if isinstance(e, ValueError) and str(e) in ('lock_timeout','unsafe_state_file','owner_identity_unavailable','state_too_large') else 'state_lock_failed'
 emit({'error':reason})
 sys.exit(1)
`;

async function transaction(path, timeoutMs, fn) {
  const child = spawn('python3', ['-u', '-c', CUSTODIAN, path, String(process.pid), String(timeoutMs)], { stdio: ['pipe', 'pipe', 'ignore'] });
  const lines = [], waiters = []; let ended = false;
  const reader = createInterface({ input: child.stdout });
  reader.on('line', line => { const waiter = waiters.shift(); if (waiter) waiter.resolve(line); else lines.push(line); });
  const exited = new Promise(resolve => {
    const finish = () => { ended = true; for (const waiter of waiters.splice(0)) waiter.reject(failure('state_lock_failed', -32000)); resolve(); };
    child.once('exit', finish); child.once('error', finish);
  });
  child.stdin.on('error', () => {});
  async function receive() {
    const line = lines.length ? lines.shift() : await new Promise((resolve, reject) => { if (ended) reject(failure('state_lock_failed', -32000)); else waiters.push({ resolve, reject }); });
    let message; try { message = JSON.parse(line); } catch { throw failure('state_lock_failed', -32000); }
    if (message.error) throw failure(message.error, -32000);
    return message;
  }
  try {
    const { state, owner, live } = await receive();
    requireValue(state?.version === 1 && state.subscriptions && Array.isArray(state.queue) && Array.isArray(state.seen), 'invalid_state');
    const persist = async () => {
      if (ended) throw failure('state_lock_failed', -32000);
      child.stdin.write(JSON.stringify({ op: 'save', state }) + '\n');
      if (!(await receive()).saved) throw failure('state_lock_failed', -32000);
    };
    const result = await fn(state, persist, owner, new Set(live));
    await persist();
    return result;
  } finally { child.stdin.end(); await exited; reader.close(); }
}
function failure(reason, code = -32015) {
  return Object.assign(new Error(code === -32015 ? 'Callback endpoint rejected' : 'Event request rejected'), { code, data: { reason } });
}
function requireValue(ok, reason) { if (!ok) throw failure(reason, -32602); }
function identifier(value) { return typeof value === 'string' && /^[\w.:/-]{1,160}$/.test(value); }
function key(secret) {
  requireValue(typeof secret === 'string' && /^whsec_[A-Za-z0-9+/]+={0,2}$/.test(secret), 'invalid_secret');
  const bytes = Buffer.from(secret.slice(6), 'base64');
  requireValue(bytes.length >= 24 && bytes.length <= 64 && bytes.toString('base64') === secret.slice(6), 'invalid_secret');
  return bytes;
}
function callbackURL(value) {
  let u; try { u = new URL(value); } catch { throw failure('invalid_url'); }
  if (typeof value !== 'string' || value.length > 2048 || u.protocol !== 'https:' || u.username || u.password || u.hash || (u.port && u.port !== '443') || isIP(u.hostname) || u.hostname.startsWith('[')) throw failure('invalid_url');
  return u;
}

// Conservative public-only allowlist. IPv6 transition, mapped and special ranges fail closed.
export function isPublicAddress(address) {
  if (isIP(address) === 4) {
    const [a, b, c] = address.split('.').map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
  }
  if (isIP(address) !== 6) return false;
  const parts = address.toLowerCase().split(':');
  const a = parseInt(parts[0] || '0', 16), b = parseInt(parts[1] || '0', 16);
  return a >= 0x2000 && a < 0x4000 && a !== 0x2002 && a !== 0x3fff &&
    !(a === 0x2001 && (b < 0x200 || b === 0xdb8));
}

/** Trusted injectable DNS/HTTPS primitives are for isolated tests, NOT caller-supplied MCP input.
 * Each request resolves anew, rejects every nonpublic answer, then pins that address in the
 * actual TLS connection's lookup while retaining hostname certificate verification. No fetch,
 * redirects, proxy environment, connection pooling, or second unvalidated DNS resolution.
 */
// getaddrinfo can hide AAAA-only records when AI_ADDRCONFIG filters unavailable
// address families. Query the SAME configured DNS resolver on no-answer OS
// lookup, or for A records when OS lookup returns only IPv6. Never substitute
// public DNS/proxy or bypass rejected/private answers.
export function createCallbackResolver({ osLookup = lookup, ipv4 = resolve4, ipv6 = resolve6 } = {}) {
  return async (hostname, options) => {
    try {
      const addresses = await osLookup(hostname, options);
      // Preserve every OS answer for transport validation. Do not supplement an
      // already unsafe/malformed answer set or hide it behind a public A record.
      if (Array.isArray(addresses) && addresses.length && addresses.every(x => x.family === 6 && isIP(x.address) === 6 && isPublicAddress(x.address))) {
        try { return [...addresses, ...(await ipv4(hostname)).map(address => ({ address, family: 4 }))]; }
        catch { /* AAAA-only destinations remain supported with the original set. */ }
      }
      return addresses;
    }
    catch (cause) {
      if (!['ENOTFOUND', 'EAI_AGAIN'].includes(cause?.code)) throw cause;
      const results = await Promise.allSettled([ipv4(hostname), ipv6(hostname)]);
      const addresses = results.flatMap((result, index) => result.status === 'fulfilled' ? result.value.map(address => ({ address, family: index === 0 ? 4 : 6 })) : []);
      if (!addresses.length) throw cause;
      return addresses; // transport validates EVERY answer, then pins at connect
    }
  };
}
// Certificate failures that another attempt cannot fix, by Node error code, and
// the reason an operator alert logs for each (permission_notify.mjs).
export const TLS_CERT_FAILURE_REASONS = Object.freeze({
  CERT_HAS_EXPIRED: 'tls_cert_expired',
  ERR_TLS_CERT_ALTNAME_INVALID: 'tls_cert_name_mismatch',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'tls_cert_self_signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'tls_cert_self_signed',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'tls_cert_untrusted',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'tls_cert_untrusted',
});
// Node refused to build the request (e.g. an invalid header value), so nothing
// was sent. ERR_INVALID_IP_ADDRESS is about the resolved address instead.
const requestInvalid = code => typeof code === 'string' && /^ERR_(HTTP_)?INVALID_/.test(code) && code !== 'ERR_INVALID_IP_ADDRESS';
export function createPinnedWebhookTransport({ resolve = createCallbackResolver(), request = https.request, timeoutMs = 10000, maxResponseBytes = 8192 } = {}) {
  return async (url, { body, headers }) => {
    const u = callbackURL(url);
    if (Buffer.byteLength(body) > 262144) throw failure('payload_too_large');
    let req, timer, expired = false, phase = 'dns';
    const networkFailure = cause => {
      const known = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'ERR_INVALID_IP_ADDRESS', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'SELF_SIGNED_CERT_IN_CHAIN', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY']);
      const codes = [cause?.code, ...(Array.isArray(cause?.errors) ? cause.errors.map(error => error?.code) : [])];
      const rejected = failure('network_error'); rejected.data.phase = phase; rejected.data.native_code = codes.find(code => known.has(code)) ?? 'OTHER_NETWORK_ERROR';
      if (['dns', 'connect'].includes(phase) && requestInvalid(cause?.code)) rejected.data.native_code = 'REQUEST_INVALID';
      return rejected;
    };
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => { expired = true; req?.destroy(); reject(failure('timeout')); }, timeoutMs); });
    try {
      return await Promise.race([timeout, (async () => {
        const addresses = await resolve(u.hostname, { all: true, verbatim: true });
        if (expired) throw failure('timeout');
        if (!Array.isArray(addresses) || !addresses.length || addresses.some(x => !isPublicAddress(x.address) || isIP(x.address) !== x.family)) throw failure('non_public_address');
        // Prefer IPv4 on hosts with DNS-visible but unroutable IPv6. Validate ALL
        // answers above, then make exactly one pinned HTTPS attempt: no second
        // POST/challenge after an ambiguous timeout or TLS failure.
        const pinned = addresses.find(x => x.family === 4) ?? addresses[0];
        phase = 'connect';
        return await new Promise((accept, reject) => {
          req = request(u, { method: 'POST', agent: false, servername: u.hostname, rejectUnauthorized: true, minVersion: 'TLSv1.2',
            lookup: (_hostname, options, cb) => options?.all ? cb(null, [pinned]) : cb(null, pinned.address, pinned.family), headers }, res => {
            if (res.statusCode >= 300 && res.statusCode < 400) { res.destroy(); reject(failure('redirect')); return; }
            const chunks = []; let size = 0;
            res.on('data', chunk => { size += chunk.length; if (size > maxResponseBytes) { res.destroy(); reject(Object.assign(failure('response_too_large'), { status: res.statusCode })); } else chunks.push(chunk); });
            phase = 'response';
            res.on('error', cause => reject(networkFailure(cause)));
            res.on('end', () => accept({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
          });
          req.on('socket', socket => { socket.once('connect', () => { phase = 'tls'; }); socket.once('secureConnect', () => { phase = 'response'; }); });
          req.on('error', cause => reject(networkFailure(cause)));
          req.end(body);
        });
      })()]);
    } catch (error) { throw error?.code === -32015 ? error : networkFailure(error); }
    finally { clearTimeout(timer); }
  };
}

const schema = { type: 'object', properties: { task_id: { type: 'string', maxLength: 160 } }, required: ['task_id'], additionalProperties: false };
const definitions = NAMES.map(name => ({ name, description: name === 'task.decision' ? 'An owned task needs a human decision; summary is untrusted task data.' : 'An owned task completed; retrieve full results using the task result tool.', delivery: ['webhook'], inputSchema: schema,
  payloadSchema: { type: 'object', properties: { task_id: { type: 'string', maxLength: 160 }, summary: { type: 'string', maxLength: 2000 } }, required: ['task_id', 'summary'], additionalProperties: false } }));
for (const definition of definitions.filter(d => sessionName(d.name))) {
  definition.description = `Observed managed-server ${definition.name}; safe current-state reconciliation, not transcript or historical replay.`;
  definition.inputSchema = { type: 'object', properties: { server_id: { type: 'string', pattern: '^srv_[a-f0-9]{64}$' }, session_id: { type: 'string', pattern: '^ses[A-Za-z0-9_-]{1,160}$' } }, required: ['server_id'], additionalProperties: false };
  definition.payloadSchema = { type: 'object', properties: { server_id: { type: 'string' }, session_id: { type: 'string' }, state: { enum: ['succeeded', 'failed', 'interrupted', 'needs_input', 'running', 'retrying', 'idle'] }, summary: { type: 'string', maxLength: 2000 } }, required: ['server_id', 'session_id', 'state', 'summary'], additionalProperties: false };
}

/** MCP core API (all methods async):
 * createEventsService({statePath, principal, authorize(principal, taskId, name), ...})
 * principal MUST come from verified authentication, never tool input. authorize MUST query
 * current task/project grants; false/rejected checks stop delivery. POSIX Python3 flock
 * serializes processes and durable claims prevent simultaneous sends, even if the lock
 * custodian dies. Missing flock/Python/owner identity fails closed. Directory/state are private.
 * list() -> events/list result; subscribe(params), unsubscribe(params) -> protocol results.
 * publish({name,task_id,summary,eventId,timestamp?}) -> {eventId,queued}; a trusted observer
 * supplies a stable eventId and sanitized bounded summary, not raw secrets/logs/prompts.
 * deliverDue() -> counts; call periodically under EACH authenticated principal's service.
 * revoke(taskId?) -> {}; also invoke at disconnect/revocation. No polling cursor/replay.
 * No timer is started here. Integration owns scheduler/shutdown and principal enumeration.
 * Persistent queue allows retry across restarts; finite TTL, queue, dedupe and attempt bounds.
 * Event-ID dedupe lasts twice maxTtlMs (then an ID may be reused). Each dispatch handles at
 * most batchSize requests; keep scheduling until due work drains. Core restores principal
 * services from its trusted owner registry at startup; do not wait for remote reconnect.
 * Delivery is at-least-once: a crash AFTER remote receipt but BEFORE durable acknowledgement
 * may retry the SAME eventId. Receivers must dedupe that ID; exactly-once HTTP is impossible.
 * Claims recover when their process identity is proven dead/changed (never by lease age).
 * Unknown process liveness fails closed. Lock contention fails after lockTimeoutMs.
 * Stop success means durable removal: no new/retried sends for those subscriptions.
 * It cannot recall an HTTP request already sent. Stop waits for the delivery lock; a
 * timeout or surviving orphan claim returns -32000/revocation_pending (retryable), NOT
 * success. Native HTTPS attempts end within 10s; injected transports must also bound
 * attempts. A batch can hold the lock longer, so pending errors require a stop retry.
 */
export function createEventsService({ statePath, principal, authorize, observeManaged, transport = createPinnedWebhookTransport(), now = Date.now, ttlMs = 3600000, maxTtlMs = 86400000, verificationTtlMs = 300000, rotationMs = 300000, maxAttempts = 6, batchSize = 16, lockTimeoutMs = 30000, log = () => {} } = {}) {
  requireValue(typeof principal === 'string' && principal.length > 0 && principal.length <= 512 && typeof authorize === 'function' && typeof statePath === 'string', 'missing_authenticated_context');
  requireValue(Number.isSafeInteger(ttlMs) && ttlMs > 0 && Number.isSafeInteger(maxTtlMs) && maxTtlMs >= ttlMs && maxTtlMs <= 604800000 && verificationTtlMs > 0 && maxAttempts >= 1 && maxAttempts <= 20 && Number.isInteger(batchSize) && batchSize >= 1 && batchSize <= 64, 'invalid_configuration');
  const path = resolvePath(statePath);
  requireValue(Number.isInteger(lockTimeoutMs) && lockTimeoutMs > 0 && lockTimeoutMs <= 300000, 'invalid_lock_timeout');
  const allowed = async (owner, task, name, filter) => { try { return (await authorize(owner, task, name, filter)) === true; } catch { return false; } };
  const idFor = (name, task, url) => 'sub_' + createHash('sha256').update(JSON.stringify([principal, url, name, { task_id: task }])).digest('hex');
  async function locked(fn) {
    await fs.mkdir(dirname(path), { recursive: true, mode: 0o700 });
    const dir = await fs.lstat(dirname(path));
    requireValue(dir.isDirectory() && !dir.isSymbolicLink() && !(dir.mode & 0o077), 'state_directory_not_private');
    return transaction(path, lockTimeoutMs, fn); // same-process contenders also get a bounded OS lock wait
  }
  function params(p, needsSecret) {
    requireValue(p && NAMES.includes(p.name) && p.arguments && p.delivery?.mode === 'webhook', 'invalid_subscription');
    let filter, task;
    if (sessionName(p.name)) {
      requireValue(typeof observeManaged === 'function' && /^srv_[a-f0-9]{64}$/.test(p.arguments.server_id) && Object.keys(p.arguments).every(k => ['server_id', 'session_id'].includes(k)) && (p.arguments.session_id === undefined || sessionId(p.arguments.session_id)), 'invalid_managed_filter');
      filter = { server_id: p.arguments.server_id, ...(p.arguments.session_id ? { session_id: p.arguments.session_id } : {}) };
      task = 'managed:' + filter.server_id + ':' + (filter.session_id ?? '*');
    } else { requireValue(Object.keys(p.arguments).length === 1 && identifier(p.arguments.task_id), 'invalid_subscription'); task = p.arguments.task_id; }
    const url = callbackURL(p.delivery.url).href;
    if (needsSecret) key(p.delivery.secret);
    requireValue(p.cursor == null, 'replay_not_supported');
    return { task, filter, url, id: idFor(p.name, task, url) };
  }
  async function signed(sub, body, eventId) {
    const timestamp = String(Math.floor(now() / 1000));
    const secrets = [sub.secret];
    if (sub.previousSecret && sub.rotationUntil > now()) secrets.push(sub.previousSecret);
    const signature = secrets.map(secret => 'v1,' + createHmac('sha256', key(secret)).update(`${eventId}.${timestamp}.${body}`).digest('base64')).join(' ');
    return transport(sub.url, { body, headers: { 'Content-Type': 'application/json', 'webhook-id': eventId, 'webhook-timestamp': timestamp, 'webhook-signature': signature, 'X-MCP-Subscription-Id': sub.id } });
  }
  function drop(state, id) { delete state.subscriptions[id]; state.queue = state.queue.filter(x => x.subscriptionId !== id); }
  async function stop(matches) {
    try {
      return await locked((state, _persist, _owner, live) => {
        const ids = new Set(Object.values(state.subscriptions).filter(matches).map(sub => sub.id));
        if (state.queue.some(item => ids.has(item.subscriptionId) && item.claim && live.has(item.claim.token))) throw failure('revocation_pending', -32000);
        for (const id of ids) drop(state, id);
        return {};
      });
    } catch (error) {
      if (error.data?.reason === 'lock_timeout' || error.data?.reason === 'revocation_pending') {
        const pending = failure('revocation_pending', -32000); pending.data.retryable = true; throw pending;
      }
      throw error;
    }
  }
  // One line per reason, repeated at most daily. Never an ID or upstream text.
  const skipLogged = new Map();
  function skipped(reason) {
    if (skipLogged.get(reason) > now() - 86400000) return;
    skipLogged.set(reason, now());
    try { log(`managed events: skipped reason=${reason}`); } catch { /* ignored */ }
  }
  function managedFilter(filter) {
    requireValue(filter && /^srv_[a-f0-9]{64}$/.test(filter.server_id) && Object.keys(filter).every(k => ['server_id', 'session_id'].includes(k)) && (filter.session_id === undefined || sessionId(filter.session_id)), 'invalid_managed_filter');
  }
  const matchesFilter = (sub, filter) => sub.principal === principal && sub.filter?.server_id === filter.server_id && (!filter.session_id || sub.filter.session_id === filter.session_id);
  function publicSubscription(state, sub) {
    const pending = state.queue.filter(item => item.subscriptionId === sub.id);
    return { id: sub.id, name: sub.name, filter: { ...sub.filter }, status: sub.expires <= now() ? 'expired' : 'active', refresh_before: new Date(sub.expires).toISOString(),
      queued: pending.length, delivery_state: pending.some(item => item.claim) ? 'in_flight' : pending.some(item => item.attempts > 0) ? 'retrying' : pending.length ? 'queued' : 'idle',
      next_attempt_at: pending.length ? new Date(Math.min(...pending.map(item => item.due))).toISOString() : null,
      delivered: sub.delivery?.delivered ?? 0, dropped: sub.delivery?.dropped ?? 0, last_attempt_at: sub.delivery?.last_attempt_at ?? null,
      last_ack_at: sub.delivery?.last_ack_at ?? null, last_http_status: sub.delivery?.last_http_status ?? null };
  }
  async function candidate(state, p, { id, task, filter, url }) {
    const old = state.subscriptions[id];
    requireValue(Object.keys(state.subscriptions).length < 256 || old, 'subscription_limit');
    const sub = { id, principal, task, name: p.name, createdAt: old?.createdAt ?? now(), filter,
      observations: structuredClone(old?.observations ?? {}), nativeEvents: structuredClone(old?.nativeEvents ?? {}), scanCursor: old?.scanCursor ?? null,
      ...(old?.delivery ? { delivery: structuredClone(old.delivery) } : {}), url, secret: p.delivery.secret,
      expires: now() + Math.min(p.ttlMs ?? ttlMs, maxTtlMs), verifiedUntil: old?.verifiedUntil || 0 };
    if (old && old.secret !== sub.secret) { sub.previousSecret = old.secret; sub.rotationUntil = now() + rotationMs; }
    else if (old?.rotationUntil > now()) { sub.previousSecret = old.previousSecret; sub.rotationUntil = old.rotationUntil; }
    if (!old || old.secret !== sub.secret || old.verifiedUntil <= now()) {
      const challenge = randomBytes(32).toString('base64url');
      const response = await signed(sub, JSON.stringify({ type: 'verification', challenge }), 'msg_verification_' + randomBytes(16).toString('hex'));
      let echoed; try { echoed = JSON.parse(response.body).challenge; } catch {}
      if (!Number.isInteger(response.status) || response.status < 200 || response.status >= 300 || typeof echoed !== 'string' || Buffer.byteLength(echoed) !== Buffer.byteLength(challenge) || !timingSafeEqual(Buffer.from(echoed), Buffer.from(challenge))) throw failure('challenge_failed');
      sub.verifiedUntil = now() + verificationTtlMs;
    }
    return sub;
  }
  function validatePage(page, filter, cursor) {
    requireValue(page?.server_id === filter.server_id && Array.isArray(page.items) && page.items.length <= 10 &&
      (page.next_cursor === null || typeof page.next_cursor === 'string' && page.next_cursor.length > 0 && page.next_cursor.length <= 4096 && page.next_cursor !== cursor), 'invalid_observation');
    for (const item of page.items) requireValue(sessionId(item.session_id) && (!filter.session_id || item.session_id === filter.session_id) &&
      ['succeeded', 'failed', 'interrupted', 'needs_input', 'unknown', 'running', 'retrying', 'idle'].includes(item.state) && Array.isArray(item.decisions) && item.decisions.length <= 1000 && item.decisions.every(id => /^per[A-Za-z0-9_-]{1,160}$/.test(id)), 'invalid_observation');
  }
  const resultFor = sub => ({ id: sub.id, refreshBefore: new Date(sub.expires).toISOString(), cursor: null, truncated: false });
  function recoverPending(state, sub) {
    if (sub.managedPending?.deadline <= Date.now()) {
      if (sub.managedPending.isNew) { drop(state, sub.id); return false; }
      delete sub.managedPending;
    }
    return true;
  }
  function applyManagedPage(state, sub, page) {
    for (const item of page.items) {
      const observed = { ...item, state: item.decisions.length ? 'needs_input' : item.state };
      const native = sub.nativeEvents?.[item.session_id]?.terminal;
      const fingerprint = createHash('sha256').update(JSON.stringify([observed.state, observed.state === 'needs_input' ? [...observed.decisions].sort() : [], native?.event_id ?? null])).digest('hex');
      const previous = sub.observations[item.session_id];
      if (previous?.fingerprint === fingerprint) continue;
      requireValue(previous || Object.values(state.subscriptions).reduce((sum, subscription) => sum + Object.keys(subscription.observations ?? {}).length, 0) < 8192, 'observation_limit');
      const generation = (previous?.generation ?? 0) + 1;
      const terminal = ['succeeded', 'failed', 'interrupted'].includes(observed.state);
      const nativeState = { 'session.execution.succeeded': 'succeeded', 'session.execution.failed': 'failed', 'session.execution.interrupted': 'interrupted' }[native?.kind];
      const freshNative = terminal && nativeState === observed.state && native.event_id !== previous?.terminalEventId && native.created >= (sub.createdAt ?? 0);
      const changedTerminal = previous && Object.hasOwn(previous, 'lastTerminal') && previous.lastTerminal !== 'unobserved' && previous.lastTerminal !== observed.state;
      const underlyingTerminal = ['succeeded', 'failed', 'interrupted'].includes(item.state) ? item.state : 'unobserved';
      const lastTerminal = terminal ? observed.state : ['unknown', 'running', 'retrying'].includes(observed.state) ? null : previous && Object.hasOwn(previous, 'lastTerminal') ? previous.lastTerminal : underlyingTerminal;
      sub.observations[item.session_id] = { fingerprint, generation, lastTerminal, terminalEventId: native?.event_id ?? previous?.terminalEventId ?? null };
      if (terminal && !freshNative && !changedTerminal) continue;
      const name = observed.state === 'needs_input' ? 'session.needs_input' : observed.state === 'failed' ? 'session.failed' : ['succeeded', 'interrupted'].includes(observed.state) ? 'session.completed' : ['running', 'retrying', 'idle'].includes(observed.state) ? 'session.progress' : null;
      if (name !== sub.name) continue;
      requireValue(state.queue.length < MAX_QUEUE, 'queue_limit');
      const eventId = 'evt_' + createHash('sha256').update(JSON.stringify([principal, sub.id, item.session_id, fingerprint, generation])).digest('hex');
      state.queue.push({ subscriptionId: sub.id, event: { eventId, name, timestamp: new Date(freshNative ? native.created : now()).toISOString(), data: { ...sub.filter, session_id: item.session_id, state: observed.state, summary: `Managed session observed ${observed.state}; inspect workrelay_server_read. Runtime idle is not task completion. Native approvals remain required.` }, cursor: null }, attempts: 0, due: now() });
    }
  }
  return {
    principal,
    async list() { return { events: structuredClone(definitions.filter(d => !sessionName(d.name) || typeof observeManaged === 'function')) }; },
    async subscriptions({ filter, limit = 20, cursor = null }) {
      managedFilter(filter); requireValue(Number.isInteger(limit) && limit >= 1 && limit <= 50 && (cursor === null || /^sub_[a-f0-9]{64}$/.test(cursor)), 'invalid_page');
      return locked(async state => {
        const candidates = Object.values(state.subscriptions).filter(sub => matchesFilter(sub, filter) && (!cursor || sub.id > cursor)).sort((a, b) => a.id.localeCompare(b.id));
        const visible = [];
        for (const sub of candidates) if (await allowed(principal, sub.task, sub.name, sub.filter)) { visible.push(publicSubscription(state, sub)); if (visible.length > limit) break; }
        return { subscriptions: visible.slice(0, limit), next_cursor: visible.length > limit ? visible[limit - 1].id : null };
      });
    },
    async subscriptionStatus({ id, filter }) {
      managedFilter(filter); requireValue(/^sub_[a-f0-9]{64}$/.test(id), 'invalid_subscription_id');
      return locked(async state => { const sub = state.subscriptions[id]; return { subscription: sub && matchesFilter(sub, filter) && await allowed(principal, sub.task, sub.name, sub.filter) ? publicSubscription(state, sub) : null }; });
    },
    async unsubscribeById({ id, filter }) {
      managedFilter(filter); requireValue(/^sub_[a-f0-9]{64}$/.test(id), 'invalid_subscription_id');
      await stop(sub => sub.id === id && matchesFilter(sub, filter));
      return { subscription_id: id, status: 'stopped_or_absent' };
    },
    async subscribe(p) {
      const { task, filter, url, id } = params(p, true);
      requireValue(p.ttlMs == null || (Number.isSafeInteger(p.ttlMs) && p.ttlMs > 0), 'invalid_ttl');
      if (!await allowed(principal, task, p.name, filter)) throw failure('not_authorized', -32001);
      return locked(async state => {
        if (state.subscriptions[id]?.managedPending) throw failure('subscription_pending', -32000);
        for (const sub of Object.values(state.subscriptions)) if (sub.expires <= now()) drop(state, sub.id);
        requireValue(Object.keys(state.subscriptions).length < 256 || state.subscriptions[id], 'subscription_limit');
        const old = state.subscriptions[id];
        const sub = { id, principal, task, name: p.name, createdAt: old?.createdAt ?? now(), ...(filter ? { filter, observations: old?.observations ?? {}, nativeEvents: old?.nativeEvents ?? {}, scanCursor: old?.scanCursor ?? null } : {}), ...(old?.delivery ? { delivery: old.delivery } : {}), url, secret: p.delivery.secret, expires: now() + Math.min(p.ttlMs ?? ttlMs, maxTtlMs), verifiedUntil: old?.verifiedUntil || 0 };
        if (old && old.secret !== sub.secret) { sub.previousSecret = old.secret; sub.rotationUntil = now() + rotationMs; }
        else if (old?.rotationUntil > now()) { sub.previousSecret = old.previousSecret; sub.rotationUntil = old.rotationUntil; }
        if (!old || old.secret !== sub.secret || old.verifiedUntil <= now()) {
          const challenge = randomBytes(32).toString('base64url');
          const response = await signed(sub, JSON.stringify({ type: 'verification', challenge }), 'msg_verification_' + randomBytes(16).toString('hex'));
          let echoed; try { echoed = JSON.parse(response.body).challenge; } catch { /* fail below */ }
          if (!Number.isInteger(response.status) || response.status < 200 || response.status >= 300 || typeof echoed !== 'string' || Buffer.byteLength(echoed) !== Buffer.byteLength(challenge) || !timingSafeEqual(Buffer.from(echoed), Buffer.from(challenge))) throw failure('challenge_failed');
          sub.verifiedUntil = now() + verificationTtlMs;
        }
        if (!await allowed(principal, task, p.name, filter)) throw failure('not_authorized', -32001);
        state.subscriptions[id] = sub;
        return { id, refreshBefore: new Date(sub.expires).toISOString(), cursor: null, truncated: false };
      });
    },
    /** MGR-EVT-READY-01: ready({subscription_id,attempt_id,signal}) must await
     * connection only; no Events lock is held while it or the fresh scan runs.
     * A complete empty scan is valid. Old observations never prove readiness. */
    async subscribeManagedReady(p, { attemptId, ready, timeoutMs = 8000 } = {}) {
      const details = params(p, true), { id, task, filter } = details;
      requireValue(filter && typeof ready === 'function' && typeof attemptId === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(attemptId) && Number.isInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= 60000 && (p.ttlMs == null || Number.isSafeInteger(p.ttlMs) && p.ttlMs > 0), 'invalid_readiness_attempt');
      const digest = createHash('sha256').update(JSON.stringify([p.name, p.arguments, p.delivery.secret, p.ttlMs ?? ttlMs])).digest('hex');
      const token = randomBytes(16).toString('hex'), deadline = Date.now() + timeoutMs, controller = new AbortController();
      let timer, staged = false;
      const expired = new Promise((_, reject) => { timer = setTimeout(() => { controller.abort(); reject(failure('source_not_ready', -32000)); }, timeoutMs); });
      const within = promise => Promise.race([promise, expired]);
      const check = async () => {
        if (controller.signal.aborted || Date.now() >= deadline) throw failure('source_not_ready', -32000);
        if (!await within(allowed(principal, task, p.name, filter))) throw failure('not_authorized', -32001);
      };
      try {
        let proposed;
        for (;;) {
          await check();
          const admission = await within(locked(async state => {
            if (controller.signal.aborted) throw failure('source_not_ready', -32000);
            let old = state.subscriptions[id];
            if (old?.managedPending?.deadline <= Date.now()) {
              if (old.managedPending.isNew) { drop(state, id); old = undefined; }
              else delete old.managedPending;
            }
            if (old?.managedPending) return { busy: true };
            if (old?.managedReady?.attempt_id === attemptId) {
              requireValue(old.managedReady.digest === digest, 'readiness_attempt_conflict');
              if (old.expires > now()) return { done: { result: resultFor(old), observation: old.managedReady.observation } };
            }
            const sub = await candidate(state, p, details);
            await check();
            // New staging is source-visible but cannot be polled/delivered yet.
            // Renewal staging does not change any existing renewal fields.
            const target = old ?? sub;
            target.managedPending = { token, attempt_id: attemptId, deadline, isNew: !old };
            state.subscriptions[id] = target; staged = true;
            return { sub };
          }));
          if (admission.done) return admission.done;
          if (!admission.busy) { proposed = admission.sub; break; }
          await within(new Promise(resolve => setTimeout(resolve, 10)));
        }
        await within(Promise.resolve().then(() => ready({ subscription_id: id, attempt_id: attemptId, signal: controller.signal })));
        await check();
        const pages = [], cursors = new Set(); let cursor = null, items = 0;
        do {
          await check();
          const page = await within(Promise.resolve().then(() => observeManaged(filter, cursor, { signal: controller.signal })));
          validatePage(page, filter, cursor); await check();
          pages.push(structuredClone(page)); items += page.items.length;
          requireValue(pages.length <= 128 && items <= 1000 && !cursors.has(page.next_cursor), 'observation_limit');
          cursor = page.next_cursor; if (cursor !== null) cursors.add(cursor);
        } while (cursor !== null);
        const observation = { attempt_id: attemptId, subscription_id: id, complete: true, pages: pages.length, items };
        return await locked(async state => {
          await check();
          const current = state.subscriptions[id];
          if (current?.managedPending?.token !== token) throw failure('source_not_ready', -32000);
          // Commit linearizes here before the deadline; never race a durable
          // commit against timeout and report failure after renewal was saved.
          clearTimeout(timer);
          // Retain native markers and concurrent ordinary observation/outbox work.
          proposed.observations = current.observations ?? {};
          proposed.nativeEvents = current.nativeEvents ?? {};
          if (current.delivery) proposed.delivery = current.delivery;
          for (const page of pages) applyManagedPage(state, proposed, page);
          proposed.scanCursor = null;
          proposed.managedReady = { attempt_id: attemptId, digest, observation };
          delete proposed.managedPending;
          state.subscriptions[id] = proposed;
          return { result: resultFor(proposed), observation };
        });
      } finally {
        clearTimeout(timer); controller.abort();
        if (staged) await locked(state => {
          const sub = state.subscriptions[id];
          if (sub?.managedPending?.token === token) {
            if (sub.managedPending.isNew) drop(state, id); else delete sub.managedPending;
          }
        });
      }
    },
    async unsubscribe(p) { const { id } = params(p, false); return stop(sub => sub.id === id); },
    async revoke(taskId) { return stop(sub => sub.principal === principal && (!taskId || sub.task === taskId)); },
    async noteNativeEvent({ server_id, session_id, kind, event_id, created }) {
      requireValue(/^srv_[a-f0-9]{64}$/.test(server_id) && sessionId(session_id) && /^evt_[A-Za-z0-9_-]{1,150}$/.test(event_id) && Number.isFinite(created) && created > 0 && created <= now() + 30000, 'invalid_native_event');
      if (!['session.execution.started', 'session.execution.succeeded', 'session.execution.failed', 'session.execution.interrupted'].includes(kind)) return;
      return locked(async state => {
        for (const sub of Object.values(state.subscriptions)) {
          if (!matchesFilter(sub, { server_id }) || sub.filter.session_id && sub.filter.session_id !== session_id || sub.expires <= now() || created < (sub.createdAt ?? 0)) continue;
          if (!await allowed(principal, sub.task, sub.name, sub.filter)) continue;
          sub.nativeEvents ??= {}; const previous = sub.nativeEvents[session_id];
          if (previous?.last?.created > created || previous?.last?.event_id === event_id) continue;
          if (!previous && Object.keys(sub.nativeEvents).length >= 1000) { skipped('native_event_limit'); continue; }
          const marker = { event_id, kind, created };
          sub.nativeEvents[session_id] = { last: marker, terminal: kind === 'session.execution.started' ? previous?.terminal ?? null : marker };
        }
      });
    },
    async pollManaged() {
      if (typeof observeManaged !== 'function') return;
      return locked(async state => {
        let pages = 0;
        const subscriptions = Object.values(state.subscriptions);
        const offset = state.managedScanOffset ?? 0;
        for (let index = 0; index < subscriptions.length; index++) {
          const sub = subscriptions[(offset + index) % subscriptions.length];
          if (sub.principal !== principal || !sessionName(sub.name)) continue;
          if (!recoverPending(state, sub)) continue;
          if (sub.managedPending) continue;
          if (sub.expires <= now() || !await allowed(principal, sub.task, sub.name, sub.filter)) { drop(state, sub.id); continue; }
          if (pages++ >= 8 || state.queue.length > MAX_QUEUE - 10) { state.managedScanOffset = (offset + index) % subscriptions.length; break; }
          let page; try { page = await observeManaged(sub.filter, sub.scanCursor); }
          catch {
            // Once may be a brief outage; twice in a row, the saved position may be what failed.
            if (sub.scanCursor == null || sub.scanFailed) { sub.scanCursor = null; delete sub.scanFailed; }
            else sub.scanFailed = true;
            continue;
          }
          delete sub.scanFailed;
          // Checked as a whole first, so an invalid page is never partly applied.
          try { validatePage(page, sub.filter, sub.scanCursor); } catch { sub.scanCursor = null; skipped('invalid_observation'); continue; }
          if (!await allowed(principal, sub.task, sub.name, sub.filter)) { drop(state, sub.id); continue; }
          for (const item of page.items) {
            // A live native permission gate wins over a previous turn's outcome.
            // This changes neither permission policy nor any approval decision.
            const observed = { ...item, state: item.decisions.length ? 'needs_input' : item.state };
            const native = sub.nativeEvents?.[item.session_id]?.terminal;
            const fingerprint = createHash('sha256').update(JSON.stringify([observed.state, observed.state === 'needs_input' ? [...observed.decisions].sort() : [], native?.event_id ?? null])).digest('hex');
            const previous = sub.observations[item.session_id];
            if (previous?.fingerprint === fingerprint) continue;
            if (!previous && Object.values(state.subscriptions).reduce((sum, subscription) => sum + Object.keys(subscription.observations ?? {}).length, 0) >= 8192) { skipped('observation_limit'); continue; }
            const generation = (previous?.generation ?? 0) + 1;
            const terminal = ['succeeded', 'failed', 'interrupted'].includes(observed.state);
            const nativeState = { 'session.execution.succeeded': 'succeeded', 'session.execution.failed': 'failed', 'session.execution.interrupted': 'interrupted' }[native?.kind];
            const freshNative = terminal && nativeState === observed.state && native.event_id !== previous?.terminalEventId && native.created >= (sub.createdAt ?? 0);
            const changedTerminal = previous && Object.hasOwn(previous, 'lastTerminal') && previous.lastTerminal !== 'unobserved' && previous.lastTerminal !== observed.state;
            const underlyingTerminal = ['succeeded', 'failed', 'interrupted'].includes(item.state) ? item.state : 'unobserved';
            const lastTerminal = terminal ? observed.state : ['unknown', 'running', 'retrying'].includes(observed.state) ? null : previous && Object.hasOwn(previous, 'lastTerminal') ? previous.lastTerminal : underlyingTerminal;
            sub.observations[item.session_id] = { fingerprint, generation, lastTerminal, terminalEventId: native?.event_id ?? previous?.terminalEventId ?? null };
            if (terminal && !freshNative && !changedTerminal) continue; // no stale baseline or permission-clear pseudo-completion
            const name = observed.state === 'needs_input' ? 'session.needs_input' : observed.state === 'failed' ? 'session.failed' : ['succeeded', 'interrupted'].includes(observed.state) ? 'session.completed' : ['running', 'retrying', 'idle'].includes(observed.state) ? 'session.progress' : null;
            if (name !== sub.name) continue;
            const eventId = 'evt_' + createHash('sha256').update(JSON.stringify([principal, sub.id, item.session_id, fingerprint, generation])).digest('hex');
            state.queue.push({ subscriptionId: sub.id, event: { eventId, name, timestamp: new Date(freshNative ? native.created : now()).toISOString(), data: { ...sub.filter, session_id: item.session_id, state: observed.state, summary: `Managed session observed ${observed.state}; inspect workrelay_server_read. Runtime idle is not task completion. Native approvals remain required.` }, cursor: null }, attempts: 0, due: now() });
          }
          sub.scanCursor = page.next_cursor;
        }
      });
    },
    async publish({ name, task_id, summary, eventId, timestamp = new Date(now()).toISOString() }) {
      requireValue(NAMES.includes(name) && !sessionName(name) && identifier(task_id) && identifier(eventId) && typeof summary === 'string' && summary.length <= 2000 && typeof timestamp === 'string' && /^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(timestamp) && Number.isFinite(Date.parse(timestamp)), 'invalid_event');
      if (!await allowed(principal, task_id, name)) throw failure('not_authorized', -32001);
      return locked(async state => {
        const seen = createHash('sha256').update(JSON.stringify([principal, eventId])).digest('hex');
        state.seen = state.seen.filter(entry => entry.expires > now());
        if (state.seen.some(entry => entry.id === seen)) return { eventId, queued: 0 };
        requireValue(state.seen.length < 8192, 'dedupe_limit');
        const subscriptions = Object.values(state.subscriptions).filter(s => s.principal === principal && s.task === task_id && s.name === name && s.expires > now());
        requireValue(state.queue.length + subscriptions.length <= MAX_QUEUE, 'queue_limit');
        for (const sub of subscriptions) state.queue.push({ subscriptionId: sub.id, event: { eventId, name, timestamp, data: { task_id, summary }, cursor: null }, attempts: 0, due: now() });
        state.seen.push({ id: seen, expires: now() + maxTtlMs * 2 });
        return { eventId, queued: subscriptions.length };
      });
    },
    async deliverDue() {
      return locked(async (state, persist, owner, live) => {
        const counts = { delivered: 0, retried: 0, dropped: 0 };
        for (const sub of Object.values(state.subscriptions)) if (sub.principal === principal) {
          if (!recoverPending(state, sub)) continue;
          if (sub.expires <= now() || !await allowed(sub.principal, sub.task, sub.name, sub.filter)) drop(state, sub.id);
        }
        let sent = 0;
        const remove = item => { state.queue = state.queue.filter(x => x !== item); };
        for (const item of [...state.queue]) {
          const sub = state.subscriptions[item.subscriptionId];
          if (!sub) { remove(item); counts.dropped++; continue; }
          if (sub.managedPending?.isNew) continue;
          if (item.claim) {
            if (live.has(item.claim.token)) continue;
            delete item.claim; // only a proven dead/changed owner may be recovered
            if (item.attempts >= maxAttempts) { remove(item); counts.dropped++; continue; }
          }
          if (sub.principal !== principal || item.due > now() || sent >= batchSize) continue;
          if (sub.expires <= now() || !await allowed(sub.principal, sub.task, sub.name, sub.filter)) { drop(state, sub.id); counts.dropped++; continue; }
          if (sub.rotationUntil <= now()) { delete sub.previousSecret; delete sub.rotationUntil; }
          sent++;
          item.attempts++;
          sub.delivery ??= { delivered: 0, dropped: 0 };
          sub.delivery.last_attempt_at = new Date(now()).toISOString();
          item.claim = { pid: process.pid, start: owner, token: randomBytes(16).toString('hex') };
          await persist(); // claim and attempt count MUST reach disk before any outbound data
          if (!await allowed(sub.principal, sub.task, sub.name, sub.filter)) { drop(state, sub.id); counts.dropped++; await persist(); continue; }
          let response; try { response = await signed(sub, JSON.stringify(item.event), item.event.eventId); } catch { response = { status: 0 }; }
          delete item.claim;
          sub.delivery.last_http_status = Number.isInteger(response.status) && response.status >= 100 && response.status <= 599 ? response.status : null;
          if (response.status >= 200 && response.status < 300) { remove(item); counts.delivered++; sub.delivery.delivered++; sub.delivery.last_ack_at = new Date(now()).toISOString(); }
          else if (response.status === 410) { drop(state, sub.id); counts.dropped++; }
          else if (response.status === 413 || (response.status >= 400 && response.status < 500 && ![408, 429].includes(response.status)) || item.attempts >= maxAttempts) { remove(item); counts.dropped++; sub.delivery.dropped++; }
          else { item.due = now() + Math.min(1000 * 2 ** (item.attempts - 1), 300000); counts.retried++; }
          await persist(); // commit ACK/retry before claiming the next event
        }
        return counts;
      });
    },
  };
}
