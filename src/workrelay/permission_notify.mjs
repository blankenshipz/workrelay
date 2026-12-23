// Optional operator notification for NEW pending native permission requests.
// Fire-and-forget: never awaited by tool calls, never throws, never approves.
// Payload is a fixed set of non-secret summary fields; command/resource text
// from the native request is deliberately excluded.
import { spawn } from 'node:child_process';
import { constants } from 'node:os';
import { TLS_CERT_FAILURE_REASONS } from './events.mjs';

const validCommand = value => value === undefined || Array.isArray(value) && value.length >= 1 && value.length <= 32 &&
  value.every(arg => typeof arg === 'string' && arg.length <= 4096 && !/[\x00]/.test(arg)) && value[0].startsWith('/');
// https, or http on loopback; no credentials in the URL.
function validWebhookUrl(value) {
  if (value === undefined) return true;
  let url;
  try { url = new URL(value); } catch { return false; }
  return (url.protocol === 'https:' || url.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)) &&
    !url.username && !url.password;
}

export function validateNotifySettings(value) {
  if (value === undefined) return;
  const ok = value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).every(key => ['enabled', 'directories', 'notify_command', 'notify_webhook_url', 'poll_interval_ms', 'local_listen'].includes(key)) &&
    value.enabled === true &&
    (value.directories === undefined || Array.isArray(value.directories) && value.directories.length >= 1 && value.directories.length <= 100 &&
      value.directories.every(dir => typeof dir === 'string' && dir.startsWith('/') && dir !== '/' && !dir.endsWith('/') && !dir.split('/').some(part => part === '.' || part === '..'))) &&
    validCommand(value.notify_command) &&
    (value.poll_interval_ms === undefined || Number.isSafeInteger(value.poll_interval_ms) && value.poll_interval_ms >= 5000 && value.poll_interval_ms <= 3600000) &&
    // Optional loopback-only operator page listener: exactly { port }, off by default.
    (value.local_listen === undefined || value.local_listen !== null && typeof value.local_listen === 'object' && !Array.isArray(value.local_listen) &&
      Object.keys(value.local_listen).length === 1 && Number.isSafeInteger(value.local_listen.port) &&
      value.local_listen.port >= 1024 && value.local_listen.port <= 65535);
  if (!ok || !validWebhookUrl(value.notify_webhook_url)) throw Error('invalid operator_approvals configuration');
}

// Optional top-level operator_alerts: the alert channel on its own, without
// operator approvals. Same command and URL rules as operator_approvals.
export function validateOperatorAlerts(value) {
  if (value === undefined) return;
  const ok = value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).every(key => ['notify_command', 'notify_webhook_url'].includes(key)) &&
    validCommand(value.notify_command) && validWebhookUrl(value.notify_webhook_url);
  if (!ok) throw Error('invalid operator_alerts configuration');
}

// Delivered like an operator alert (webhook retried, command once, a lost one
// logged), but without a queue: asks do not supersede each other, so a burst
// must not drop any.
export function createPermissionNotifier({ command, webhookUrl, approvalUrl, spawnImpl = spawn, fetchImpl = fetch, maxTracked = 5000,
  log, retryDelaysMs = ALERT_RETRY_DELAYS_MS, sleep = unrefSleep } = {}) {
  if (!command && !webhookUrl) return null;
  const type = 'workrelay.permission.pending';
  const notified = new Set();
  return function notify(items) {
    for (const item of Array.isArray(items) ? items : []) {
      try {
        if (typeof item?.permission_id !== 'string' || notified.has(item.permission_id)) continue;
        notified.add(item.permission_id);
        if (notified.size > maxTracked) notified.delete(notified.values().next().value);
        const payload = JSON.stringify({ event: type, permission_id: item.permission_id,
          session_id: item.session_id, action: item.action, first_seen_at: item.first_seen_at,
          ...(approvalUrl ? { approval_url: approvalUrl } : {}),
          guidance: 'A human operator must approve or deny this request; the requesting agent cannot.' });
        // Neither promise rejects.
        if (command) void runAlertCommand({ type, command, payload, spawnImpl, log });
        if (webhookUrl) void deliverWithRetry({ type, channel: 'webhook', log, retryDelaysMs, sleep, send: () => postWebhook(fetchImpl, webhookUrl, payload) });
      } catch { /* notification failure never affects reads or approvals */ }
    }
  };
}

export const ALERT_RETRY_DELAYS_MS = Object.freeze([5000, 30000]);
// Just past the command's own 10 s limit (SIGTERM), for a child that ignores it.
const COMMAND_OUTCOME_MS = 11000;
// Unref'd: a pending retry never keeps the gateway running.
const unrefSleep = ms => new Promise(done => { setTimeout(done, ms).unref?.(); });

// One gateway.log line per lost alert. Never the URL, argv or body.
function logUndelivered(log, type, { channel, reason, attempts }) {
  try { log?.(`operator alert not delivered: type=${type} channel=${channel} reason=${reason} attempts=${attempts}`); } catch { /* ignored */ }
}

// Why an attempt threw. The pinned transport names its failures in
// error.data.reason: only network_error and timeout may pass on another try;
// redirect, non_public_address, payload_too_large and the rest will not. Nor
// will a network_error whose native code is a certificate failure or a request
// that could not be built. An error without a reason (fetch) counts as a network
// error unless it is the webhook's own timeout or its cause is a certificate
// failure. Only fixed names reach the log: never a native code or message, nor
// a reason that is not a plain code.
const certFailure = code => typeof code === 'string' && Object.hasOwn(TLS_CERT_FAILURE_REASONS, code) ? TLS_CERT_FAILURE_REASONS[code] : undefined;
function thrownFailure(error) {
  const reason = error?.data?.reason;
  if (reason === undefined || reason === null || reason === 'network_error') {
    const native = error?.data?.native_code;
    if (native === 'REQUEST_INVALID') return { reason: 'request_invalid', retry: false };
    const cert = certFailure(native) ?? certFailure(error?.cause?.code);
    if (cert) return { reason: cert, retry: false };
    return { reason: reason !== 'network_error' && error?.name === 'TimeoutError' ? 'timeout' : 'network', retry: true };
  }
  return { reason: typeof reason === 'string' && /^[a-z][a-z_]{0,39}$/.test(reason) ? reason : 'other', retry: reason === 'timeout' };
}

// Sends one alert over an HTTP channel. `send` makes one attempt and resolves to
// the response status; anything but a number counts as delivered. A network
// error, timeout, 408, 429 or 5xx is tried again after each delay; any other
// failure is final. response_too_large means the receiver answered, so the
// status it answered with decides (2xx is delivered); if that is unknown the
// failure is final, because the alert may have arrived. Never rejects:
// { channel, outcome: 'delivered' | 'failed', reason?, attempts }.
export async function deliverWithRetry({ type, channel, send, log, retryDelaysMs = ALERT_RETRY_DELAYS_MS, sleep = unrefSleep }) {
  for (let attempts = 1; ; attempts++) {
    let reason, retry;
    try {
      let status;
      try { status = await send(); }
      catch (error) {
        if (error?.data?.reason !== 'response_too_large' || typeof error.status !== 'number') throw error;
        status = error.status;
      }
      if (typeof status !== 'number' || status >= 200 && status < 300) return { channel, outcome: 'delivered', attempts };
      reason = `http_${status}`;
      retry = status === 408 || status === 429 || status >= 500;
    } catch (error) { ({ reason, retry } = thrownFailure(error)); }
    if (retry && attempts <= retryDelaysMs.length) {
      try { await sleep(retryDelaysMs[attempts - 1]); continue; } catch { /* no way to wait: give up */ }
    }
    const result = { channel, outcome: 'failed', reason, attempts };
    logUndelivered(log, type, result);
    return result;
  }
}

// One webhook attempt; resolves to the response status. 'manual' does not follow
// a redirect either, but reports it as its 3xx status (final); 'error' would look
// like a network error.
async function postWebhook(fetchImpl, url, payload) {
  const response = await fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: payload,
    redirect: 'manual', signal: AbortSignal.timeout(5000) });
  try { void Promise.resolve(response?.body?.cancel?.()).catch(() => {}); } catch { /* the status is what counts */ }
  return response?.status;
}

// One attempt: a command may have acted before it failed. A command ended by a
// signal is reported like a shell does (exit_143 for the 10 s SIGTERM). One that
// is still running at 11 s is killed and reported as timeout, so it neither
// leaks nor runs beside the next alert of its stream. Only the direct child is
// killed: a process-group kill could hit a reused pid.
async function runAlertCommand({ type, command, payload, spawnImpl, log }) {
  const channel = 'command';
  const result = await new Promise(done => {
    let child;
    const timer = setTimeout(() => {
      settle('timeout'); // first: the kill may itself report an exit or error
      try { child?.kill?.('SIGKILL'); } catch { /* already gone */ }
    }, COMMAND_OUTCOME_MS);
    timer.unref?.();
    const settle = reason => { clearTimeout(timer); done({ channel, outcome: reason ? 'failed' : 'delivered', ...(reason ? { reason } : {}), attempts: 1 }); };
    try {
      child = spawnImpl(command[0], command.slice(1), { stdio: ['pipe', 'ignore', 'ignore'], env: { PATH: '/usr/bin:/bin' }, timeout: 10000 });
      child.on?.('error', () => settle('spawn_failed'));
      child.on?.('exit', (code, signal) => settle(code === 0 ? null : `exit_${code ?? 128 + (constants.signals[signal] ?? 0)}`));
      child.stdin?.on?.('error', () => {}); // a command need not read its input
      child.stdin?.end(payload);
    } catch { settle('spawn_failed'); }
  });
  if (result.outcome === 'failed') logUndelivered(log, type, result);
  return result;
}

// Alerts that must arrive in order share a stream: one health check and
// subject, or one kind of expiry warning for one chain. The chain is `scope`,
// passed beside the event because its key must not reach a receiver or the log.
export const alertStream = (event, scope) => JSON.stringify([event.type, event.check ?? event.kind, event.subject,
  ...(typeof scope === 'string' && scope ? [scope] : [])]);

// Delivers the alerts of one channel. Those of one stream go one at a time, in
// the order they were raised, so a retried failure cannot arrive after its own
// recovery; different streams do not wait for each other. Memory is bounded: at
// most `streams` alerts are in flight and `limit` wait. Past that (the receiver
// is down) one waiting alert is dropped and logged as queue_full: the oldest of
// the new alert's own stream, else the oldest that a later one in its stream
// supersedes, else the oldest. So the new alert, which may be a recovery that is
// never raised again, is kept, and one in flight is never dropped.
// Tasks must not reject; one that does cannot block the queue.
export function alertQueue({ limit = 16, streams = 16 } = {}) {
  const inFlight = new Set(), waiting = []; // stream names; alerts, oldest first
  function run({ stream, task, resolve, reject }) {
    inFlight.add(stream);
    const done = () => { inFlight.delete(stream); startReady(); };
    const current = (async () => task())();
    current.then(resolve, reject);
    current.then(done, done);
  }
  function startReady() {
    while (inFlight.size < streams) {
      const index = waiting.findIndex(entry => !inFlight.has(entry.stream));
      if (index < 0) return;
      run(waiting.splice(index, 1)[0]);
    }
  }
  function dropOne(newest) {
    let index = waiting.findIndex(entry => entry !== newest && entry.stream === newest.stream);
    if (index < 0) index = waiting.findIndex((entry, n) => waiting.some((later, m) => m > n && later.stream === entry.stream));
    const [{ type, channel, log, resolve }] = waiting.splice(Math.max(index, 0), 1);
    const result = { channel, outcome: 'failed', reason: 'queue_full', attempts: 0 };
    logUndelivered(log, type, result);
    resolve(result);
  }
  return function enqueue({ type, channel, stream, log }, task) {
    return new Promise((resolve, reject) => {
      const entry = { type, channel, stream, log, task, resolve, reject };
      waiting.push(entry);
      startReady();
      if (waiting.length > limit) dropOne(entry);
    });
  };
}

// Operator alert over a notify command and/or webhook (operator_alerts, else
// operator_approvals). The event is a fixed, non-secret JSON object built by
// the caller (e.g. workrelay.oauth.expiring). Returns a promise of one outcome
// per channel that never rejects, so callers may ignore it. Retries send the
// same body, so receivers can de-duplicate on event_id. Each channel has its
// own queue: alerts of one stream arrive in order, and neither a slow channel nor
// another stream delays them. hint.scope narrows the stream (alertStream).
export function createOperatorAlert({ command, webhookUrl, spawnImpl = spawn, fetchImpl = fetch, log, retryDelaysMs = ALERT_RETRY_DELAYS_MS, sleep = unrefSleep } = {}) {
  if (!command && !webhookUrl) return null;
  const commandQueue = alertQueue(), webhookQueue = alertQueue();
  return async function alert(event, hint) {
    try {
      const payload = JSON.stringify(event), type = event.type, stream = alertStream(event, hint?.scope);
      return await Promise.all([
        ...(command ? [commandQueue({ type, channel: 'command', stream, log }, () => runAlertCommand({ type, command, payload, spawnImpl, log }))] : []),
        ...(webhookUrl ? [webhookQueue({ type, channel: 'webhook', stream, log }, () => deliverWithRetry({ type, channel: 'webhook', log, retryDelaysMs, sleep, send: () => postWebhook(fetchImpl, webhookUrl, payload) }))] : []),
      ]);
    } catch { return []; /* alert failure never affects the gateway */ }
  };
}
