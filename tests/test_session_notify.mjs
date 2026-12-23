import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { privateTmpdir as tmpdir } from './support/private_tmp.mjs';
import { createSessionNotifier, createDefaultTargets, lostResume, readPrivateJSON, writePrivateJSON, RESUME_CUT_OFF_WINDOW_MS, resumeOperationID, validateNotifyTarget, validateSessionNotifySettings } from '../src/workrelay/session_notify.mjs';

const S = 'ses_root000000000000000001';
const C = 'ses_child00000000000000001';
const URL_OK = 'https://hooks.grok.example.com/routines/abc/trigger';

async function privateDir(t) {
  const dir = await fs.mkdtemp(join(tmpdir(), 'workrelay-notify-')); await fs.chmod(dir, 0o700);
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  return dir;
}

function harness(t, { statePath, settings = {}, fail = false } = {}) {
  let clock = 1_000_000;
  const view = { session_id: S, title: 'fix things', directory: '/work/dd', runtime_status: 'idle', aggregate_status: 'idle', last_activity_at: 1, idle_at: null,
    running_children: 0, failed_children: [], task_outcome: 'no_task_intent', pending: [] };
  const sent = [];
  let watchFails = false;
  const notifier = createSessionNotifier({ settings, statePath, approvalUrl: 'http://127.0.0.1:49381/operator/permissions', now: () => clock,
    watch: async id => { assert.equal(id, S); if (watchFails) throw Error('down'); return structuredClone(view); },
    transport: async (url, { body, headers }) => {
      if (fail) throw Object.assign(Error('x'), { data: { reason: 'network_error' } });
      sent.push({ url, headers, event: JSON.parse(body) }); return { status: 200, body: '' };
    } });
  return { notifier, view, sent, advance: ms => { clock += ms; }, now: () => clock, setWatchFails: v => { watchFails = v; } };
}

test('notify target validation: public HTTPS only, optional secret header pair', () => {
  assert.deepEqual(validateNotifyTarget({ url: URL_OK }), { url: URL_OK });
  assert.deepEqual(validateNotifyTarget({ url: URL_OK, header_name: 'X-Routine-Secret', header_value: 's3cret', stall_minutes: 15 }),
    { url: URL_OK, header_name: 'X-Routine-Secret', header_value: 's3cret', stall_minutes: 15 });
  for (const url of ['http://hooks.grok.example.com/x', 'https://127.0.0.1/x', 'https://[::1]/x', 'https://10.0.0.5/x', 'https://localhost/x',
    'https://box.local/x', 'https://svc.internal/x', 'https://user:pw@hooks.example.com/x', 'https://hooks.example.com:8443/x',
    'https://hooks.example.com/x#frag', 'https://intranet/x', 'file:///etc/passwd', 'not a url', 'https://a.test/x', 'https://' + 'a'.repeat(2050) + '.com'])
    assert.throws(() => validateNotifyTarget({ url }), /invalid notify target/, url);
  for (const extra of [{ header_name: 'X-A' }, { header_value: 'v' }, { header_name: 'Host', header_value: 'v' }, { header_name: 'Content-Type', header_value: 'v' },
    { header_name: 'X-Workrelay-Event', header_value: 'v' }, { header_name: 'X-A', header_value: 'a\r\nInjected: 1' }, { header_name: 'bad name', header_value: 'v' },
    { header_name: 'X-A', header_value: 'v'.repeat(1025) }, { header_name: 'X-A', header_value: 'caf\u00e9\u2603' }, { stall_minutes: 0 }, { stall_minutes: 2.5 }, { other: 1 }])
    assert.throws(() => validateNotifyTarget({ url: URL_OK, ...extra }), /invalid notify target/, JSON.stringify(extra));
  validateSessionNotifySettings({ enabled: true, stall_minutes: 10, min_interval_ms: 120000, poll_interval_ms: 30000 });
  for (const bad of [{}, { enabled: false }, { enabled: true, stall_minutes: 0 }, { enabled: true, min_interval_ms: 1000 }, { enabled: true, state_file: 'rel.json' }, { enabled: true, x: 1 }])
    assert.throws(() => validateSessionNotifySettings(bad), /session_notify/, JSON.stringify(bad));
});

test('permission asks are sent immediately, once, with preview and directory; no secrets in the payload', async t => {
  const h = harness(t);
  const status = h.notifier.set(S, { url: URL_OK, header_name: 'X-Routine-Secret', header_value: 'top-secret-value' });
  assert.equal(status.url_host, 'hooks.grok.example.com'); assert.equal(status.secret_header, 'X-Routine-Secret');
  assert.ok(!JSON.stringify(status).includes('top-secret-value') && !JSON.stringify(status).includes('/routines/'));
  Object.assign(h.view, { aggregate_status: 'blocked_on_permission', runtime_status: 'running', pending: [
    { permission_id: 'per_1', session_id: C, action: 'shell', resource_preview: ['docker compose --env-file ../.env up -d'], resources_omitted: 0, directory: '/work/dd/app' }] });
  await h.notifier.tick();
  assert.equal(h.sent.length, 1);
  const { event, headers, url } = h.sent[0];
  assert.equal(url, URL_OK);
  assert.equal(headers['X-Routine-Secret'], 'top-secret-value');
  assert.equal(headers['X-Workrelay-Event'], 'workrelay.session.permission_asked');
  assert.equal(event.type, 'workrelay.session.permission_asked');
  assert.deepEqual(event.asks, [{ permission_id: 'per_1', child_session_id: C, action: 'shell', resource_preview: ['docker compose --env-file ../.env up -d'], resources_omitted: 0, directory: '/work/dd/app' }]);
  assert.equal(event.session_id, S); assert.equal(event.directory, '/work/dd'); assert.equal(event.decision, 'human_operator_only');
  assert.ok(!JSON.stringify(event).includes('top-secret-value') && !JSON.stringify(event).includes(URL_OK));
  // Same ask again: nothing. A second ask inside 2 minutes: sent anyway (asks are never rate limited).
  await h.notifier.tick(); assert.equal(h.sent.length, 1);
  h.view.pending.push({ permission_id: 'per_2', session_id: C, action: 'edit', resource_preview: ['x.py'], resources_omitted: 0, directory: '/work/dd' });
  h.advance(5000); await h.notifier.tick();
  assert.equal(h.sent.length, 2); assert.deepEqual(h.sent[1].event.asks.map(ask => ask.permission_id), ['per_2']);
});

test('completion fires once per run; a queued-but-not-started message never looks finished', async t => {
  const h = harness(t);
  h.notifier.set(S, { url: URL_OK });
  h.notifier.armed(S); // message queued; native still reports idle from before
  h.view.idle_at = h.now() - 1000;
  await h.notifier.tick(); assert.equal(h.sent.length, 0, 'not finished before it started');
  Object.assign(h.view, { aggregate_status: 'running', runtime_status: 'running', last_activity_at: 2 });
  h.advance(30000); await h.notifier.tick(); assert.equal(h.sent.length, 0, 'no per-step events');
  h.view.last_activity_at = 3; h.advance(30000); await h.notifier.tick(); assert.equal(h.sent.length, 0);
  Object.assign(h.view, { aggregate_status: 'succeeded', runtime_status: 'succeeded', idle_at: h.now() });
  h.advance(30000); await h.notifier.tick();
  assert.equal(h.sent.length, 1); assert.equal(h.sent[0].event.type, 'workrelay.session.finished'); assert.equal(h.sent[0].event.outcome, 'succeeded');
  await h.notifier.tick(); assert.equal(h.sent.length, 1, 'completion deduped');
  // Next run finished between two polls: detected via idle_at after arming.
  h.notifier.armed(S); h.advance(10000);
  Object.assign(h.view, { idle_at: h.now(), runtime_status: 'failed', aggregate_status: 'failed' });
  h.advance(20000); await h.notifier.tick();
  assert.equal(h.sent.length, 2); assert.equal(h.sent[1].event.type, 'workrelay.session.failed');
});

test('stall after N minutes, once per episode; non-ask events limited to one per 2 minutes and coalesced', async t => {
  const h = harness(t, { settings: { stall_minutes: 10 } });
  h.notifier.set(S, { url: URL_OK });
  Object.assign(h.view, { aggregate_status: 'running', runtime_status: 'running', last_activity_at: 5 });
  await h.notifier.tick();
  h.advance(9 * 60000); await h.notifier.tick(); assert.equal(h.sent.length, 0);
  h.advance(60000); await h.notifier.tick();
  assert.equal(h.sent.length, 1); assert.equal(h.sent[0].event.type, 'workrelay.session.stalled'); assert.equal(h.sent[0].event.idle_minutes, 10);
  h.advance(60000); await h.notifier.tick(); assert.equal(h.sent.length, 1, 'one stall per episode');
  // A child fails 1 minute after the stall event: deferred, then sent when the window opens.
  h.view.failed_children = [C]; h.view.last_activity_at = 6;
  h.advance(10000); await h.notifier.tick(); assert.equal(h.sent.length, 1, 'rate limited');
  h.advance(60000); await h.notifier.tick();
  assert.equal(h.sent.length, 2); assert.equal(h.sent[1].event.type, 'workrelay.session.child_failed'); assert.deepEqual(h.sent[1].event.child_session_ids, [C]);
  // Permission ask and completion bypass the limit even right after.
  h.view.pending = [{ permission_id: 'per_9', session_id: C, action: 'shell', resource_preview: [], resources_omitted: 0, directory: '/work/dd' }];
  h.view.aggregate_status = 'blocked_on_permission';
  h.advance(1000); await h.notifier.tick();
  Object.assign(h.view, { pending: [], aggregate_status: 'succeeded', runtime_status: 'succeeded' });
  h.advance(1000); await h.notifier.tick();
  assert.deepEqual(h.sent.slice(2).map(item => item.event.type), ['workrelay.session.permission_asked', 'workrelay.session.finished']);
  // Per-target stall_minutes override.
  h.notifier.set(S, { url: URL_OK, stall_minutes: 2 }); assert.equal(h.notifier.get(S).stall_minutes, 2);
});

test('delivery failures and watch failures never throw; retries are bounded', async t => {
  const h = harness(t, { fail: true });
  h.notifier.set(S, { url: URL_OK });
  h.view.pending = [{ permission_id: 'per_1', session_id: S, action: 'shell', resource_preview: [], resources_omitted: 0, directory: '/work/dd' }];
  h.view.aggregate_status = 'blocked_on_permission';
  for (let i = 0; i < 9; i++) { await h.notifier.tick(); h.advance(300000); }
  assert.equal(h.notifier.get(S).failed, 0, 'asks and completion keep retrying (10 attempts, ~25 min)');
  for (let i = 0; i < 3; i++) { await h.notifier.tick(); h.advance(300000); }
  const status = h.notifier.get(S);
  assert.equal(status.failed, 1); assert.equal(status.delivered, 0); assert.equal(status.last_delivery.ok, false); assert.equal(status.last_delivery.error, 'network_error');
  h.setWatchFails(true);
  for (let i = 0; i < 12; i++) await h.notifier.tick();
  assert.equal(h.notifier.get(S).enabled, true);
});

test('targets persist privately (0600) with dedupe state; clear and expiry remove them', async t => {
  const dir = await privateDir(t);
  const statePath = join(dir, 'session-notify.json');
  const h = harness(t, { statePath });
  h.notifier.set(S, { url: URL_OK, header_name: 'X-Routine-Secret', header_value: 'v' });
  assert.equal((await fs.stat(statePath)).mode & 0o777, 0o600);
  h.view.pending = [{ permission_id: 'per_1', session_id: S, action: 'shell', resource_preview: [], resources_omitted: 0, directory: '/work/dd' }];
  h.view.aggregate_status = 'blocked_on_permission';
  await h.notifier.tick(); assert.equal(h.sent.length, 1);
  const again = harness(t, { statePath });
  Object.assign(again.view, h.view);
  await again.notifier.tick();
  assert.equal(again.sent.length, 0, 'restart does not re-send an already notified ask');
  assert.equal(again.notifier.get(S).enabled, true);
  assert.deepEqual(again.notifier.clear(S), { session_id: S, enabled: false, cleared: true, opted_out: true });
  assert.equal(harness(t, { statePath }).notifier.get(S).enabled, false);
  const expiring = harness(t, { statePath, settings: { ttl_hours: 1 } });
  expiring.notifier.set(S, { url: URL_OK }); expiring.advance(3600001); await expiring.notifier.tick();
  assert.equal(expiring.notifier.get(S).enabled, false);
  // Non-private directory: state is not written, notifier still works in memory.
  const open = join(dir, 'open'); await fs.mkdir(open); await fs.chmod(open, 0o755);
  const loose = harness(t, { statePath: join(open, 'state.json') });
  assert.equal(loose.notifier.set(S, { url: URL_OK }).enabled, true);
  assert.deepEqual(await fs.readdir(open), []);
});

// Flexible multi-session harness for the review regressions.
function multi({ settings = {}, transportImpl } = {}) {
  let clock = 5_000_000;
  const views = {}, sent = [];
  const view = id => (views[id] ??= { session_id: id, title: 't', directory: '/work/dd', runtime_status: 'idle', aggregate_status: 'idle', root_active: false,
    tree_truncated: false, last_activity_at: 1, idle_at: null, running_children: 0, failed_children: [], task_outcome: 'no_task_intent', pending: [] });
  let onWatch;
  const notifier = createSessionNotifier({ settings, now: () => clock,
    watch: async id => { const v = structuredClone(view(id)); await onWatch?.(id); return v; },
    transport: transportImpl ?? (async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200 }; }) });
  return { notifier, view, sent, advance: ms => { clock += ms; }, now: () => clock, setOnWatch: fn => { onWatch = fn; } };
}
const ask = (id, session = C) => ({ permission_id: id, session_id: session, action: 'shell', resource_preview: ['x'], resources_omitted: 0, directory: '/work/dd' });

test('review: truncated tree still reports completion when the root and visible children are not running', async () => {
  const h = multi();
  h.notifier.set(S, { url: URL_OK });
  Object.assign(h.view(S), { aggregate_status: 'running', runtime_status: 'running', root_active: true });
  await h.notifier.tick();
  Object.assign(h.view(S), { aggregate_status: 'unknown', runtime_status: 'succeeded', root_active: false, tree_truncated: true, idle_at: h.now() });
  h.advance(30000); await h.notifier.tick();
  assert.equal(h.sent.length, 1); assert.equal(h.sent[0].type, 'workrelay.session.finished'); assert.equal(h.sent[0].tree_truncated, true);
});

test('review: a second run without re-arming (native UI, late queued message) is reported again', async () => {
  const h = multi();
  h.notifier.set(S, { url: URL_OK });
  for (const n of [1, 2]) {
    Object.assign(h.view(S), { aggregate_status: 'running', runtime_status: 'running', root_active: true, last_activity_at: n * 10 });
    h.advance(150000); await h.notifier.tick();
    Object.assign(h.view(S), { aggregate_status: 'succeeded', runtime_status: 'succeeded', root_active: false, idle_at: h.now() });
    h.advance(150000); await h.notifier.tick();
  }
  assert.deepEqual(h.sent.map(event => event.type), ['workrelay.session.finished', 'workrelay.session.finished']);
});

test('review: a run that ends before the tool returns is reported (armed with the pre-request time)', async () => {
  const h = multi();
  h.notifier.set(S, { url: URL_OK });
  const before = h.now(); h.advance(500);
  Object.assign(h.view(S), { runtime_status: 'failed', aggregate_status: 'failed', idle_at: h.now() }); // failed instantly
  h.advance(500); h.notifier.armed(S, before);
  await h.notifier.tick();
  assert.equal(h.sent.length, 0, 'idle seen once, 1 s ago: not yet confirmed (M2)');
  h.advance(30000); await h.notifier.tick();
  assert.deepEqual(h.sent.map(event => event.type), ['workrelay.session.failed']);
  // Registering on an idle session that already finished earlier sends nothing.
  const g = multi();
  Object.assign(g.view(S), { runtime_status: 'succeeded', aggregate_status: 'succeeded', idle_at: g.now() - 60000 });
  g.notifier.set(S, { url: URL_OK }); await g.notifier.tick();
  assert.equal(g.sent.length, 0);
});

test('review: re-registering during a tick keeps dedupe state (no duplicate ask)', async () => {
  const h = multi();
  h.notifier.set(S, { url: URL_OK });
  Object.assign(h.view(S), { aggregate_status: 'blocked_on_permission', pending: [ask('per_1')] });
  h.setOnWatch(async () => { h.notifier.set(S, { url: URL_OK, header_name: 'X-Routine-Secret', header_value: 'v2' }); });
  await h.notifier.tick(); h.setOnWatch(undefined);
  await h.notifier.tick();
  assert.equal(h.sent.filter(event => event.type === 'workrelay.session.permission_asked').length, 1);
  assert.equal(h.notifier.get(S).secret_header, 'X-Routine-Secret');
});

test('review: a slow receiver does not hold back another session; at most 3 sends per target per tick', async () => {
  const S2 = 'ses_root000000000000000002';
  const order = []; let release;
  const gate = new Promise(resolve => { release = resolve; });
  const h = multi({ transportImpl: async (url, { body }) => {
    const event = JSON.parse(body); order.push('start:' + event.session_id);
    if (url.includes('slow')) await gate;
    order.push('end:' + event.session_id); return { status: 200 };
  } });
  h.notifier.set(S, { url: 'https://slow.example.com/h' }); h.notifier.set(S2, { url: URL_OK });
  for (const id of [S, S2]) Object.assign(h.view(id), { aggregate_status: 'blocked_on_permission', pending: [ask('per_' + id.slice(-1), id)] });
  const tick = h.notifier.tick();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(order.includes('end:' + S2), 'fast receiver delivered while the slow one is pending');
  release(); await tick;
});

test('review: unobservable is flushed on the failure path; child failures merge; a deferred stall is dropped on progress', async () => {
  const h = multi({ settings: { stall_minutes: 1 } });
  h.notifier.set(S, { url: URL_OK });
  Object.assign(h.view(S), { aggregate_status: 'running', runtime_status: 'running', root_active: true, last_activity_at: 2 });
  await h.notifier.tick();
  h.advance(61000); await h.notifier.tick(); // stalled (opens the 2-minute window)
  h.view(S).failed_children = ['ses_c1']; h.advance(1000); await h.notifier.tick();
  h.view(S).failed_children = ['ses_c1', 'ses_c2']; h.advance(1000); await h.notifier.tick();
  h.advance(120000); await h.notifier.tick();
  const childEvents = h.sent.filter(event => event.type === 'workrelay.session.child_failed');
  assert.equal(childEvents.length, 1); assert.deepEqual(childEvents[0].child_session_ids, ['ses_c1', 'ses_c2']);
  // A stall deferred inside the window is dropped when progress resumes.
  const k = multi({ settings: { stall_minutes: 1 } });
  k.notifier.set(S, { url: URL_OK });
  Object.assign(k.view(S), { aggregate_status: 'running', runtime_status: 'running', root_active: true, last_activity_at: 2 });
  await k.notifier.tick();
  k.view(S).failed_children = ['ses_c9']; k.advance(30000); await k.notifier.tick(); // child_failed sent, window opens
  k.advance(31000); await k.notifier.tick(); // 61s without progress: stall deferred (window)
  k.view(S).last_activity_at = 3; k.advance(1000); await k.notifier.tick(); // progress: deferred stall dropped
  k.view(S).last_activity_at = 4; k.advance(58000); await k.notifier.tick();
  k.view(S).last_activity_at = 5; k.advance(40000); await k.notifier.tick(); // window open again; nothing pending
  assert.deepEqual(k.sent.map(event => event.type), ['workrelay.session.child_failed']);
  // Watch failures: the 10th failure's unobservable event is sent even though the watch keeps failing.
  const g = multi({ settings: { min_interval_ms: 30000 } });
  g.notifier.set(S, { url: URL_OK });
  g.setOnWatch(async () => { throw Error('down'); });
  for (let i = 0; i < 14; i++) { g.advance(30000); await g.notifier.tick(); }
  assert.deepEqual(g.sent.map(event => event.type), ['workrelay.session.unobservable']);
});

// 0.5.0: wait detection, schema 2 task detail and size cap.
import { detectWaitEvent, taskFields, capEvent, EVENT_SCHEMA_VERSION } from '../src/workrelay/session_notify.mjs';
import { harnessTaskExtras } from '../src/workrelay/managed_server.mjs';

test('detectWaitEvent: ask, child failure, finished after work, idle grace, stall, until filter', () => {
  const view = over => ({ session_id: S, title: 't', aggregate_status: 'running', runtime_status: 'running', root_active: true, running_children: 0, failed_children: [], pending: [], ...over });
  const ask = detectWaitEvent(view({ aggregate_status: 'blocked_on_permission', pending: [{ permission_id: 'per_1', session_id: C, action: 'bash', resource_preview: ['ls'] }] }), {}, { now: 0 });
  assert.equal(ask.event, 'permission_asked'); assert.equal(ask.asks[0].permission_id, 'per_1');
  assert.equal(detectWaitEvent(view({ failed_children: [C] }), { initial_failed: new Set() }, { now: 0 }).event, 'child_failed');
  assert.equal(detectWaitEvent(view({ failed_children: [C] }), { initial_failed: new Set([C]) }, { now: 0 }), null);
  const state = {};
  assert.equal(detectWaitEvent(view(), state, { now: 0 }), null);
  const doneView = view({ aggregate_status: 'idle', runtime_status: 'succeeded', root_active: false, task_detail: { status: 'completed', verification: 'harness_self_reported', tasks: [{ task_id: 'T1', status: 'completed', checks: [], checks_passed: 1, checks_total: 1, review_verdict: 'approved', head_after: 'abcdef1' }] } });
  // M2: a fresh idle is not finished until confirmed (20 s idle, or quiet since idle_at/last activity).
  assert.equal(detectWaitEvent(doneView, state, { now: 1000 }), null);
  assert.equal(detectWaitEvent({ ...doneView, idle_at: 500 }, { saw_work: true }, { now: 15000 }), null);
  assert.equal(detectWaitEvent({ ...doneView, idle_at: 500 }, { saw_work: true }, { now: 20500 }).event, 'finished');
  const done = detectWaitEvent(doneView, state, { now: 21000 });
  assert.equal(done.event, 'finished'); assert.equal(done.task.tasks[0].review_verdict, 'approved'); assert.equal(done.task.tasks[0].head_after, 'abcdef1');
  // Already idle at first look: only after the grace period.
  const idle = view({ aggregate_status: 'idle', runtime_status: 'failed', root_active: false }), fresh = {};
  assert.equal(detectWaitEvent(idle, fresh, { now: 0 }), null);
  assert.equal(detectWaitEvent(idle, fresh, { now: 6000 }), null);
  assert.equal(detectWaitEvent(idle, fresh, { now: 20000 }).event, 'failed');
  assert.equal(detectWaitEvent(idle, {}, { now: 0, idleGraceMs: 0, until: ['permission_asked'] }), null);
  const stall = detectWaitEvent(view({ last_activity_at: 1 }), {}, { now: 11 * 60000 });
  assert.equal(stall.event, 'stalled'); assert.equal(stall.idle_minutes, 10); assert.equal(stall.tool_running, null);
  // M3: a running tool call is activity: no stall.
  assert.equal(detectWaitEvent(view({ last_activity_at: 1, tool_running: true }), {}, { now: 11 * 60000 }), null);
});

test('schema 2 task fields are bounded and the event size cap drops detail first', () => {
  assert.equal(EVENT_SCHEMA_VERSION, 2);
  assert.deepEqual(taskFields(undefined), {});
  const tasks = Array.from({ length: 5 }, (_, i) => ({ task_id: 'T' + i, status: 'in_progress', checks: Array.from({ length: 12 }, (_, j) => ({ check_id: 'c'.repeat(120) + j, status: 'passed' })), checks_passed: 12, checks_total: 12, blocker: 'x'.repeat(240) }));
  const fields = taskFields({ status: 'in_progress', verification: 'harness_self_reported', tasks });
  assert.equal(fields.task.tasks.length, 3); assert.equal(fields.task.tasks_omitted, 2);
  const capped = capEvent({ type: 'workrelay.session.finished', ...fields }, 2048);
  assert.ok(Buffer.byteLength(JSON.stringify(capped)) <= 2048); assert.equal(capped.truncated, true); assert.equal(capped.task.status, 'in_progress');
  const small = { type: 'x', ...taskFields({ status: 'completed' }) };
  assert.equal(capEvent(small), small);
});

test('harnessTaskExtras keeps only well-formed self-reported fields', () => {
  assert.deepEqual(harnessTaskExtras(undefined), {});
  const extras = harnessTaskExtras({ review: { verdict: 'needs_fixes', tree: 'a'.repeat(40) }, headBefore: 'b'.repeat(40), headAfter: 'not a sha', blocker: 'waiting on api key', nextAction: 'rerun tests', usage: { input_tokens: 10, cost: 'x', bad_key$: 1 } });
  assert.deepEqual(extras, { review_verdict: 'needs_fixes', reviewed_tree: 'a'.repeat(40), head_before: 'b'.repeat(40), blocker: 'waiting on api key', next_action: 'rerun tests', usage: { input_tokens: 10 } });
});

test('permission_auto_denied: harness park-log auto-deny is reported as rejected, redacted, once', async t => {
  const { mkdtempSync, writeFileSync, appendFileSync } = await import('node:fs');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'park-')); t.after(() => import('node:fs').then(fs => fs.rmSync(dir, { recursive: true, force: true })));
  const parkLogPath = join(dir, 'permission-park.jsonl');
  writeFileSync(parkLogPath, '');
  let clock = 1_000_000;
  const view = { session_id: S, title: 't', directory: '/work/dd', runtime_status: 'running', aggregate_status: 'blocked_on_permission', last_activity_at: 1,
    running_children: 0, failed_children: [], pending: [{ permission_id: 'per_9', session_id: C, action: 'shell', resource_preview: ['x'], resources_omitted: 0 }] };
  const sent = [];
  const notifier = createSessionNotifier({ settings: {}, now: () => clock, parkLogPath, watch: async () => structuredClone(view),
    transport: async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200, body: '' }; } });
  notifier.set(S, { url: URL_OK });
  await notifier.tick();
  assert.deepEqual(sent.map(e => e.type), ['workrelay.session.permission_asked']);
  appendFileSync(parkLogPath, JSON.stringify({ event: 'ask_hard_denied', permission_id: 'per_9', session_id: C, rule: 'shell:rm -rf', reason: 'blocked; token=supersecretvalue' }) + '\nnot json\n' +
    JSON.stringify({ event: 'ask_timeout_denied', permission_id: 'per_other', session_id: 'ses_unrelated', rule: 'r', reason: 'timeout' }) + '\n');
  view.pending = []; clock += 60000;
  await notifier.tick();
  assert.equal(sent.length, 2);
  const event = sent[1];
  assert.equal(event.type, 'workrelay.session.permission_auto_denied');
  assert.equal(event.decision, 'rejected');
  assert.equal(event.denials.length, 1);
  assert.equal(event.denials[0].permission_id, 'per_9');
  assert.equal(event.denials[0].rule, 'shell:rm -rf');
  assert.equal(event.denials[0].approved, false); assert.equal(event.denials[0].pending, false);
  assert.ok(!JSON.stringify(event).includes('supersecretvalue'));
  assert.match(event.summary, /REJECTED/);
  clock += 60000; await notifier.tick();
  assert.equal(sent.length, 2, 'not re-sent');
});

test('permission_auto_denied: native reject reply for a notified ask', async () => {
  const { parseAutoDenials } = await import('../src/workrelay/session_notify.mjs');
  assert.deepEqual(parseAutoDenials('{"type":"ask_timeout_denied","permission_id":"per_1","rule":"r"}\n{"type":"ask_parked","permission_id":"per_2"}').map(d => [d.permission_id, d.reason, d.decision]),
    [['per_1', 'ask_timeout_denied', 'rejected']]);
  let clock = 0;
  const view = { session_id: S, title: 't', directory: '/w', runtime_status: 'running', aggregate_status: 'running', last_activity_at: 1, running_children: 0, failed_children: [],
    pending: [{ permission_id: 'per_5', session_id: C, action: 'edit', resource_preview: [], resources_omitted: 0 }] };
  const sent = [];
  const notifier = createSessionNotifier({ settings: {}, now: () => clock, watch: async () => structuredClone(view),
    transport: async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200, body: '' }; } });
  notifier.set(S, { url: URL_OK });
  await notifier.tick();
  view.pending = []; view.replied = [{ permission_id: 'per_5', session_id: C, reply: 'reject', reason: 'auto' }, { permission_id: 'per_6', reply: 'once' }];
  clock += 60000; await notifier.tick();
  const denied = sent.filter(e => e.type === 'workrelay.session.permission_auto_denied');
  assert.equal(denied.length, 1); assert.deepEqual(denied[0].denials.map(d => d.permission_id), ['per_5']);
});

// 0.6.0 (Fable H3, harness M3): hook / shell-guard hard denies.
test('parseAutoDenials: denyID / callID identify id-less hard denies; one call is one key', async () => {
  const { parseAutoDenials } = await import('../src/workrelay/session_notify.mjs');
  const lines = [
    { event: 'ask_hard_denied', permissionID: null, callID: 'call_1', sessionID: C, rule: 'git-history', action: 'shell', ts: 2000 },
    { event: 'ask_hard_denied', permissionID: null, denyID: 'call_1', callID: 'call_1', sessionID: C, parentSessionID: S, rule: 'git-history', action: 'shell', ts: '1970-01-01T00:00:02.000Z' },
    { event: 'ask_hard_denied', permissionID: null, denyID: 'deny_7', sessionID: C, rule: 'secrets', action: 'read', ts: 3000 },
    { event: 'ask_hard_denied', permissionID: null, sessionID: C, rule: 'no id at all' },
  ].map(line => JSON.stringify(line)).join('\n');
  const out = parseAutoDenials(lines);
  assert.deepEqual(out.map(d => [d.key, d.permission_id, d.call_id ?? null, d.deny_id ?? null, d.at]),
    [['call:call_1', null, 'call_1', null, 2000], ['call:call_1', null, 'call_1', 'call_1', 2000], ['deny:deny_7', null, null, 'deny_7', 3000]]);
  assert.equal(out[1].parent_session_id, S);
  assert.equal(out[2].action, 'read');
  assert.equal(out[0].denied_at, new Date(2000).toISOString());
  assert.ok(!('key' in JSON.parse(JSON.stringify(out[0]))), 'internal key is not serialized');
});

test('permission_auto_denied: hook hard deny in a child session fires once; old records are not replayed', async t => {
  const { mkdtempSync, writeFileSync, appendFileSync, rmSync } = await import('node:fs');
  const dir = mkdtempSync(join(tmpdir(), 'park-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const parkLogPath = join(dir, 'permission-park.jsonl');
  let clock = 1_000_000;
  const GRAND = 'ses_grand0000000000000001';
  // A deny recorded before the target existed (replay guard).
  writeFileSync(parkLogPath, JSON.stringify({ event: 'ask_hard_denied', permissionID: null, callID: 'call_old', sessionID: C, rule: 'r', action: 'shell', ts: clock - 60_000 }) + '\n');
  const view = { session_id: S, title: 't', directory: '/w', runtime_status: 'running', aggregate_status: 'running', root_active: true, last_activity_at: 1,
    running_children: 1, failed_children: [], pending: [], tree_session_ids: [S, C] };
  const sent = [];
  const notifier = createSessionNotifier({ settings: {}, now: () => clock, parkLogPath, watch: async () => structuredClone(view),
    transport: async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200, body: '' }; } });
  notifier.set(S, { url: URL_OK });
  await notifier.tick();
  assert.equal(sent.length, 0, 'old deny not replayed');
  clock += 1000;
  appendFileSync(parkLogPath, [
    { event: 'ask_hard_denied', permissionID: null, callID: 'call_9', sessionID: C, rule: 'force-push', action: 'shell', ts: clock },
    { event: 'ask_hard_denied', permissionID: null, denyID: 'call_9', callID: 'call_9', sessionID: C, rule: 'force-push', action: 'shell', ts: clock },
    { event: 'ask_hard_denied', permissionID: null, denyID: 'deny_g', sessionID: GRAND, parentSessionID: C, rule: 'secrets', action: 'read', ts: clock },
    { event: 'ask_hard_denied', permissionID: null, callID: 'call_x', sessionID: 'ses_unrelated00000000001', rule: 'r', action: 'shell', ts: clock },
  ].map(line => JSON.stringify(line)).join('\n') + '\n');
  clock += 30_000; await notifier.tick();
  const denied = sent.filter(e => e.type === 'workrelay.session.permission_auto_denied');
  assert.equal(denied.length, 1);
  assert.deepEqual(denied[0].denials.map(d => [d.permission_id, d.call_id ?? null, d.deny_id ?? null, d.child_session_id]),
    [[null, 'call_9', null, C], [null, null, 'deny_g', GRAND]]);
  assert.equal(denied[0].denials[1].parent_session_id, C);
  assert.equal(denied[0].decision, 'rejected');
  clock += 30_000; await notifier.tick();
  assert.equal(sent.filter(e => e.type === 'workrelay.session.permission_auto_denied').length, 1, 'deduped on the id');
});

test('finished event names interrupted children with resume guidance', async () => {
  let clock = 0;
  const view = { session_id: S, title: 't', directory: '/w', runtime_status: 'running', aggregate_status: 'running', root_active: true, last_activity_at: 1,
    running_children: 1, failed_children: [], pending: [] };
  const sent = [];
  const notifier = createSessionNotifier({ settings: {}, now: () => clock, watch: async () => structuredClone(view),
    transport: async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200, body: '' }; } });
  notifier.set(S, { url: URL_OK });
  await notifier.tick();
  Object.assign(view, { runtime_status: 'interrupted', aggregate_status: 'interrupted', root_active: false, running_children: 0, interrupted_children: [C] });
  clock += 60_000; await notifier.tick();
  const finished = sent.find(e => e.type === 'workrelay.session.finished');
  assert.deepEqual(finished.interrupted_child_session_ids, [C]);
  assert.match(finished.resume_guidance, /workrelay_server_resume/);
  assert.match(finished.resume_operation_id, /^resume-[0-9a-f]{24}$/);
  assert.match(finished.resume_cli, /workrelay resume-interrupted .*--root ses_root/);
  // M3: the agent resumes; the next run finishes with the same stale child in
  // the tree. It is not reported (or re-suggested) a second time.
  Object.assign(view, { runtime_status: 'running', aggregate_status: 'running', root_active: true, last_activity_at: 2, tree_session_ids: [S, C] });
  clock += 180_000; await notifier.tick();
  Object.assign(view, { runtime_status: 'idle', aggregate_status: 'idle', root_active: false, last_activity_at: 3 });
  clock += 180_000; await notifier.tick();
  const finishes = sent.filter(e => e.type === 'workrelay.session.finished');
  assert.equal(finishes.length, 2);
  assert.equal(finishes[1].interrupted_child_session_ids, undefined);
  assert.equal(finishes[1].resume_guidance, undefined);
  // A new interrupted child is reported alone, with an id for that set.
  const C2 = 'ses_child00000000000000002';
  Object.assign(view, { runtime_status: 'running', aggregate_status: 'running', root_active: true, last_activity_at: 4 });
  clock += 180_000; await notifier.tick();
  Object.assign(view, { runtime_status: 'interrupted', aggregate_status: 'interrupted', root_active: false, last_activity_at: 5,
    interrupted_children: [C, C2], tree_session_ids: [S, C, C2] });
  clock += 180_000; await notifier.tick();
  const third = sent.filter(e => e.type === 'workrelay.session.finished')[2];
  assert.deepEqual(third.interrupted_child_session_ids, [C2]);
  assert.notEqual(third.resume_operation_id, finished.resume_operation_id);
});

test('interrupted children already resumed by the resume CLI are not suggested again', async t => {
  const dir = await privateDir(t);
  const stateFile = join(dir, 'resume-after-restart.json');
  await fs.writeFile(stateFile, JSON.stringify({ sent: {}, resumed: { [S]: { [C]: 1 } } }), { mode: 0o600 });
  let clock = 0;
  const C2 = 'ses_child00000000000000002';
  const view = { session_id: S, title: 't', directory: '/w', runtime_status: 'running', aggregate_status: 'running', root_active: true, last_activity_at: 1,
    running_children: 1, failed_children: [], pending: [] };
  const sent = [];
  assert.doesNotThrow(() => validateSessionNotifySettings({ enabled: true, resume_state_file: stateFile }));
  assert.throws(() => validateSessionNotifySettings({ enabled: true, resume_state_file: 'relative.json' }));
  const notifier = createSessionNotifier({ settings: { resume_state_file: stateFile }, now: () => clock, watch: async () => structuredClone(view),
    transport: async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200, body: '' }; } });
  notifier.set(S, { url: URL_OK });
  await notifier.tick();
  Object.assign(view, { runtime_status: 'interrupted', aggregate_status: 'interrupted', root_active: false, running_children: 0, interrupted_children: [C, C2] });
  clock += 60_000; await notifier.tick();
  const finished = sent.find(e => e.type === 'workrelay.session.finished');
  assert.deepEqual(finished.interrupted_child_session_ids, [C2]);
});


// 0.6.2 review fixes (Dec 8 a4 review: M1-M4).
function notifierWith({ settings = {}, statePath, dropLogPath, resumeStatePath, status = () => 200 } = {}) {
  let clock = 10_000_000;
  const view = { session_id: S, title: 't', directory: '/w', runtime_status: 'idle', aggregate_status: 'idle', root_active: false, last_activity_at: 1,
    idle_at: null, running_children: 0, failed_children: [], pending: [] };
  const sent = [];
  const notifier = createSessionNotifier({ settings, statePath, dropLogPath, resumeStatePath, now: () => clock, watch: async () => structuredClone(view),
    transport: async (url, { body, headers }) => { const code = status(JSON.parse(body)); if (code === 'throw') throw Object.assign(Error('x'), { data: { reason: 'network_error' } });
      sent.push({ event: JSON.parse(body), headers, code }); return { status: code, body: '' }; } });
  return { notifier, view, sent, advance: ms => { clock += ms; }, now: () => clock };
}
const run = v => Object.assign(v, { runtime_status: 'running', aggregate_status: 'running', root_active: true });
const idle = (v, at, extra = {}) => Object.assign(v, { runtime_status: 'idle', aggregate_status: 'idle', root_active: false, idle_at: at, ...extra });

test('M2: the idle gap before the harness re-wakes the root is not finished; one finished per real end', async () => {
  const h = notifierWith();
  h.notifier.set(S, { url: URL_OK });
  run(h.view); await h.notifier.tick();
  // Dec 7: child stopped, root idle at T, result delivery re-wakes the root at T+8 s.
  h.advance(30000); idle(h.view, h.now() - 6000, { last_activity_at: h.now() - 6000 }); await h.notifier.tick();
  assert.equal(h.sent.length, 0, 'idle 6 s, seen once: not finished');
  h.advance(30000); run(h.view); await h.notifier.tick();
  h.advance(4 * 60000); await h.notifier.tick();
  idle(h.view, h.now() - 1000, { last_activity_at: h.now() - 1000 }); await h.notifier.tick();
  assert.equal(h.sent.length, 0);
  h.advance(30000); await h.notifier.tick();
  assert.deepEqual(h.sent.map(item => item.event.type), ['workrelay.session.finished'], 'idle on two consecutive ticks');
  // Quiet for >= 20 s at the first idle look: finished at once.
  const g = notifierWith();
  g.notifier.set(S, { url: URL_OK }); run(g.view); await g.notifier.tick();
  g.advance(30000); idle(g.view, g.now() - 25000, { last_activity_at: g.now() - 25000 }); await g.notifier.tick();
  assert.equal(g.sent.length, 1);
});

test('M3: a running tool call is activity; stalled wording says whether a tool may be running', async () => {
  const h = notifierWith({ settings: { stall_minutes: 10 } });
  h.notifier.set(S, { url: URL_OK });
  Object.assign(run(h.view), { last_activity_at: 5, tool_running: true });
  for (let i = 0; i < 30; i++) { h.advance(60000); await h.notifier.tick(); }
  assert.equal(h.sent.length, 0, 'a 30-minute tool call is not a stall');
  h.view.tool_running = false;
  for (let i = 0; i < 11; i++) { h.advance(60000); await h.notifier.tick(); }
  assert.equal(h.sent.length, 1);
  assert.equal(h.sent[0].event.type, 'workrelay.session.stalled'); assert.equal(h.sent[0].event.tool_running, false);
  assert.match(h.sent[0].event.summary, /no new output for 10 minutes and no tool call is running/);
  const g = notifierWith({ settings: { stall_minutes: 10 } });
  g.notifier.set(S, { url: URL_OK }); Object.assign(run(g.view), { last_activity_at: 5, tool_running: null });
  for (let i = 0; i < 11; i++) { g.advance(60000); await g.notifier.tick(); }
  assert.match(g.sent[0].event.summary, /\(a tool may be running\)/);
});

test('M1: default resume state path is used; interruptions older than the arming are not re-reported', async t => {
  const dir = await privateDir(t);
  const stateFile = join(dir, 'resume-after-restart.json');
  const C2 = 'ses_child00000000000000002', C3 = 'ses_child00000000000000003';
  const h = notifierWith({ resumeStatePath: () => stateFile });
  h.notifier.set(S, { url: URL_OK });
  const armedAt = h.now();
  // C3's marker is its idle time when the CLI resumed it (this interruption).
  await fs.writeFile(stateFile, JSON.stringify({ sent: {}, resumed: { [S]: { [C3]: armedAt + 600 } } }), { mode: 0o600 });
  h.notifier.armed(S, armedAt);
  run(h.view); h.advance(1000); await h.notifier.tick();
  h.advance(60000);
  // C: interrupted 19 days before this run was armed; C2 during it; C3 resumed by the CLI.
  idle(h.view, h.now() - 30000, { runtime_status: 'interrupted', aggregate_status: 'interrupted', interrupted_children: [C, C2, C3],
    interrupted_idle_at: { [C]: armedAt - 19 * 86400000, [C2]: armedAt + 500, [C3]: armedAt + 600 } });
  await h.notifier.tick();
  const finished = h.sent.find(item => item.event.type === 'workrelay.session.finished').event;
  assert.deepEqual(finished.interrupted_child_session_ids, [C2]);
});

test('M4: undelivered important events are kept, exposed, logged and re-sent after the next success; 401 retries', async t => {
  const dir = await privateDir(t);
  const dropLogPath = join(dir, 'drops.jsonl');
  let mode = 401;
  const h = notifierWith({ dropLogPath, status: () => mode });
  h.notifier.set(S, { url: URL_OK, header_name: 'X-Routine-Secret', header_value: 'rotated-secret-value' });
  h.view.pending = [{ permission_id: 'per_1', session_id: C, action: 'shell', resource_preview: ['ls'], resources_omitted: 0, directory: '/w' }];
  h.view.aggregate_status = 'blocked_on_permission';
  await h.notifier.tick();
  assert.equal(h.sent.length, 1); assert.equal(h.notifier.get(S).failed, 0, 'a 401 on an ask is retried, not dropped');
  for (let i = 0; i < 12; i++) { h.advance(300000); await h.notifier.tick(); }
  const status = h.notifier.get(S);
  assert.equal(status.failed, 1);
  assert.equal(status.undelivered.event, 'workrelay.session.permission_asked'); assert.equal(status.undelivered.reason, 'retries_exhausted');
  assert.equal(status.undelivered.status, 401);
  assert.equal(h.notifier.undelivered(S).event_id, h.sent[0].event.event_id);
  const log = (await fs.readFile(dropLogPath, 'utf8')).trim().split('\n').map(line => JSON.parse(line));
  assert.equal(log.length, 1); assert.equal(log[0].event_id, h.sent[0].event.event_id); assert.equal(log[0].important, true);
  assert.equal(log[0].url_host, 'hooks.grok.example.com');
  assert.doesNotMatch(await fs.readFile(dropLogPath, 'utf8'), /rotated-secret-value|routines|X-Routine-Secret/);
  assert.equal((await fs.stat(dropLogPath)).mode & 0o777, 0o600);
  // Listener fixed: the next event is delivered and the missed ask re-sent (same event_id).
  mode = 200; h.view.pending = []; h.view.aggregate_status = 'running'; h.view.failed_children = [C];
  const before = h.sent.length;
  h.advance(60000); await h.notifier.tick(); await h.notifier.tick();
  const after = h.sent.slice(before).map(item => item.event);
  assert.deepEqual(after.map(event => event.type), ['workrelay.session.child_failed', 'workrelay.session.permission_asked']);
  assert.equal(after[1].event_id, h.sent[0].event.event_id);
  assert.equal(h.notifier.get(S).undelivered, null);
  // A non-important event on a final 4xx is dropped (and logged) but not kept.
  const g = notifierWith({ dropLogPath, status: () => 410 });
  g.notifier.set(S, { url: URL_OK }); Object.assign(run(g.view), { failed_children: [C] }); await g.notifier.tick();
  assert.equal(g.notifier.get(S).failed, 1); assert.equal(g.notifier.get(S).undelivered, null);
  assert.equal((await fs.readFile(dropLogPath, 'utf8')).trim().split('\n').length, 2);
  // A successful test event re-queues the missed event too.
  const k = notifierWith({ status: event => event.type === 'workrelay.test' || mode === 200 ? 200 : 404 });
  mode = 404;
  k.notifier.set(S, { url: URL_OK }); run(k.view); await k.notifier.tick();
  k.advance(30000); idle(k.view, k.now() - 25000); await k.notifier.tick();
  for (let i = 0; i < 12; i++) { k.advance(300000); await k.notifier.tick(); }
  assert.equal(k.notifier.get(S).undelivered.event, 'workrelay.session.finished');
  const tested = await k.notifier.test({ session_id: S });
  assert.equal(tested.ok, true); assert.equal(tested.undelivered_requeued, 1);
  mode = 200; await k.notifier.tick();
  assert.equal(k.sent.at(-1).event.type, 'workrelay.session.finished'); assert.equal(k.notifier.get(S).undelivered, null);
});

test('an event that cannot be built is dropped once as build_failed, not retried', async t => {
  const dir = await privateDir(t);
  const statePath = join(dir, 'state.json'), dropLogPath = join(dir, 'drops.jsonl');
  // A stored secret that is not a string makes signing throw.
  notifierWith({ statePath }).notifier.set(S, { url: URL_OK });
  const state = JSON.parse(await fs.readFile(statePath, 'utf8'));
  state.targets[S].hmac_secret = 12345;
  await fs.writeFile(statePath, JSON.stringify(state), { mode: 0o600 });
  const h = notifierWith({ statePath, dropLogPath });
  h.view.pending = [{ permission_id: 'per_1', session_id: C, action: 'shell', resource_preview: ['ls'], resources_omitted: 0, directory: '/w' }];
  h.view.aggregate_status = 'blocked_on_permission';
  await h.notifier.tick();
  for (let i = 0; i < 12; i++) { h.advance(300000); await h.notifier.tick(); }
  assert.equal(h.sent.length, 0);
  const status = h.notifier.get(S);
  assert.equal(status.failed, 1); assert.equal(status.last_delivery.error, 'build_failed'); assert.equal(status.undelivered.reason, 'build_failed');
  const log = (await fs.readFile(dropLogPath, 'utf8')).trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(log.map(entry => [entry.reason, entry.attempts]), [['build_failed', 1]]);
});

test('M4: a full outbox evicts unimportant events first and keeps an evicted important one', async () => {
  const h = notifierWith({ settings: { min_interval_ms: 30000 }, status: () => 'throw' });
  h.notifier.set(S, { url: URL_OK });
  h.view.pending = [{ permission_id: 'per_1', session_id: C, action: 'shell', resource_preview: [], resources_omitted: 0, directory: '/w' }];
  h.view.aggregate_status = 'blocked_on_permission'; await h.notifier.tick();
  for (let i = 2; i < 30; i++) {
    h.view.pending = [{ permission_id: 'per_' + i, session_id: C, action: 'shell', resource_preview: [], resources_omitted: 0, directory: '/w' }];
    h.advance(1000); await h.notifier.tick();
  }
  const status = h.notifier.get(S);
  assert.equal(status.undelivered.event, 'workrelay.session.permission_asked'); assert.equal(status.undelivered.reason, 'outbox_full');
});


// Dec 10 fw10 review: M4 (resumed markers compared by idle time), M5 (hung
// tool call), Low (undelivered re-send age limit).
test('fw10 M4: a child resumed once and interrupted again later is reported again; older or undated interruptions stay suppressed', async t => {
  const dir = await privateDir(t);
  const stateFile = join(dir, 'resume-after-restart.json');
  const C2 = 'ses_child00000000000000002', C3 = 'ses_child00000000000000003', C4 = 'ses_child00000000000000004';
  const h = notifierWith({ resumeStatePath: stateFile });
  h.notifier.set(S, { url: URL_OK });
  const armedAt = h.now();
  h.notifier.armed(S, armedAt);
  // C: resumed at idle armedAt+100, interrupted again at armedAt+900 (newer: report).
  // C2: marker equals its idle (same interruption: suppress). C3: null marker (suppress).
  // C4: marker present, idle time unknown (conservative, like the CLI: suppress).
  await fs.writeFile(stateFile, JSON.stringify({ sent: {}, resumed: { [S]: { [C]: armedAt + 100, [C2]: armedAt + 700, [C3]: null, [C4]: armedAt + 100 } } }), { mode: 0o600 });
  run(h.view); h.advance(1000); await h.notifier.tick();
  h.advance(60000);
  idle(h.view, h.now() - 30000, { runtime_status: 'interrupted', aggregate_status: 'interrupted', interrupted_children: [C, C2, C3, C4],
    interrupted_idle_at: { [C]: armedAt + 900, [C2]: armedAt + 700, [C3]: armedAt + 800, [C4]: null } });
  await h.notifier.tick();
  const finished = h.sent.find(item => item.event.type === 'workrelay.session.finished').event;
  assert.deepEqual(finished.interrupted_child_session_ids, [C]);
});

test('fw10 M5: a hung tool call yields stalled with tool_running true after tool_stall_minutes (default 30), once', async () => {
  assert.doesNotThrow(() => validateSessionNotifySettings({ enabled: true, tool_stall_minutes: 45, undelivered_max_age_hours: 12 }));
  for (const bad of [{ tool_stall_minutes: 0 }, { tool_stall_minutes: 1441 }, { tool_stall_minutes: 2.5 }, { undelivered_max_age_hours: 0 }, { undelivered_max_age_hours: 721 }])
    assert.throws(() => validateSessionNotifySettings({ enabled: true, ...bad }));
  const h = notifierWith({ settings: { stall_minutes: 10 } });
  h.notifier.set(S, { url: URL_OK });
  Object.assign(run(h.view), { last_activity_at: 5, tool_running: true });
  for (let i = 0; i < 29; i++) { h.advance(60000); await h.notifier.tick(); }
  assert.equal(h.sent.length, 0, 'under 30 minutes a running tool is activity');
  for (let i = 0; i < 2; i++) { h.advance(60000); await h.notifier.tick(); }
  assert.equal(h.sent.length, 1);
  assert.equal(h.sent[0].event.type, 'workrelay.session.stalled'); assert.equal(h.sent[0].event.tool_running, true);
  assert.equal(h.sent[0].event.idle_minutes, 30);
  assert.match(h.sent[0].event.summary, /while one tool call keeps running \(it may be hung\)/);
  for (let i = 0; i < 60; i++) { h.advance(60000); await h.notifier.tick(); }
  assert.equal(h.sent.length, 1, 'one tool stall per episode');
  // Progress re-arms it; a configured limit applies.
  const g = notifierWith({ settings: { stall_minutes: 10, tool_stall_minutes: 15 } });
  g.notifier.set(S, { url: URL_OK }); Object.assign(run(g.view), { last_activity_at: 5, tool_running: true });
  for (let i = 0; i < 16; i++) { g.advance(60000); await g.notifier.tick(); }
  assert.equal(g.sent.length, 1); assert.equal(g.sent[0].event.tool_running, true);
  g.view.last_activity_at = 6; g.advance(60000); await g.notifier.tick();
  for (let i = 0; i < 16; i++) { g.advance(60000); await g.notifier.tick(); }
  assert.equal(g.sent.length, 2, 'a new episode after progress');
  // Wait path: same limit.
  const view = { session_id: S, aggregate_status: 'running', root_active: true, running_children: 0, pending: [], last_activity_at: 1, tool_running: true };
  assert.equal(detectWaitEvent(view, {}, { now: 29 * 60000 }), null);
  const stall = detectWaitEvent(view, {}, { now: 31 * 60000 });
  assert.equal(stall.event, 'stalled'); assert.equal(stall.tool_running, true); assert.equal(stall.idle_minutes, 30);
  assert.equal(detectWaitEvent(view, {}, { now: 16 * 60000, toolStallMs: 15 * 60000 }).tool_running, true);
});

test('fw10 Low: a kept undelivered event older than undelivered_max_age_hours is dropped and logged, not re-sent', async t => {
  const dir = await privateDir(t);
  const dropLogPath = join(dir, 'drops.jsonl');
  let mode = 410;
  const h = notifierWith({ dropLogPath, settings: { undelivered_max_age_hours: 1 }, status: () => mode });
  h.notifier.set(S, { url: URL_OK });
  h.view.pending = [{ permission_id: 'per_1', session_id: C, action: 'shell', resource_preview: ['ls'], resources_omitted: 0, directory: '/w' }];
  h.view.aggregate_status = 'blocked_on_permission';
  await h.notifier.tick();
  assert.equal(h.notifier.get(S).undelivered.reason, 'http_410');
  const askID = h.sent[0].event.event_id;
  // Within the limit it is still kept; past it, it is dropped with a logged reason.
  h.advance(30 * 60000); await h.notifier.tick();
  assert.equal(h.notifier.get(S).undelivered.event_id, askID);
  h.advance(31 * 60000); await h.notifier.tick();
  assert.equal(h.notifier.get(S).undelivered, null);
  const log = (await fs.readFile(dropLogPath, 'utf8')).trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(log.map(entry => entry.reason), ['http_410', 'undelivered_expired']);
  assert.equal(log[1].event_id, askID); assert.equal(log[1].important, true);
  // The listener comes back: the next event is delivered, the stale ask is not re-sent.
  mode = 200; h.view.pending = []; h.view.aggregate_status = 'running'; h.view.failed_children = [C];
  const before = h.sent.length;
  h.advance(60000); await h.notifier.tick(); await h.notifier.tick();
  assert.deepEqual(h.sent.slice(before).map(item => item.event.type), ['workrelay.session.child_failed']);
  // Expiry is also checked at the re-send itself (a test event, default 6 hours).
  const k = notifierWith({ dropLogPath, status: event => event.type === 'workrelay.test' ? 200 : 410 });
  k.notifier.set(S, { url: URL_OK });
  k.view.pending = [{ permission_id: 'per_2', session_id: C, action: 'shell', resource_preview: [], resources_omitted: 0, directory: '/w' }];
  k.view.aggregate_status = 'blocked_on_permission'; await k.notifier.tick();
  assert.equal(k.notifier.get(S).undelivered.event, 'workrelay.session.permission_asked');
  k.advance(6 * 3600000 + 60000);
  const tested = await k.notifier.test({ session_id: S });
  assert.equal(tested.ok, true); assert.equal(tested.undelivered_requeued, undefined);
  assert.equal(k.notifier.get(S).undelivered, null);
});

// Dec 22 review: M1 (lost resume), M4 (long outage).
test('dec22 M1: children of a lost resume are suggested again, with an attempt-numbered operation id', async t => {
  const dir = await privateDir(t);
  const stateFile = join(dir, 'resume-after-restart.json');
  const finish = async ({ age, rootIdle, attempt, outcome = 'interrupted' }) => {
    const h = notifierWith({ resumeStatePath: stateFile });
    h.notifier.set(S, { url: URL_OK }); h.notifier.armed(S, h.now());
    const childIdle = h.now() + 500;
    run(h.view); h.advance(3600000); await h.notifier.tick(); h.advance(60000);
    const sentAt = h.now() - age;
    await fs.writeFile(stateFile, JSON.stringify({ sent: { ['boot:' + S]: { message_id: 'm', children: [C], sent_at: sentAt, ...(attempt ? { attempt } : {}) } },
      resumed: { [S]: { [C]: childIdle } } }), { mode: 0o600 });
    idle(h.view, rootIdle === 'consumed' ? sentAt + 1 : sentAt - 1, { runtime_status: outcome, aggregate_status: outcome, interrupted_children: [C], interrupted_idle_at: { [C]: childIdle } });
    await h.notifier.tick(); h.advance(30000); await h.notifier.tick();
    return h.sent.find(item => item.event.type === 'workrelay.session.finished').event;
  };
  const lost = await finish({ age: 16 * 60000 });
  assert.deepEqual(lost.interrupted_child_session_ids, [C]);
  assert.equal(lost.resume_operation_id, resumeOperationID([C], 2)); assert.notEqual(lost.resume_operation_id, resumeOperationID([C]));
  assert.equal((await finish({ age: 16 * 60000, attempt: 2 })).resume_operation_id, resumeOperationID([C], 3));
  assert.equal((await finish({ age: 5 * 60000 })).interrupted_child_session_ids, undefined, 'still pending');
  for (const outcome of ['succeeded', 'idle'])
    assert.equal((await finish({ age: 16 * 60000, rootIdle: 'consumed', outcome })).interrupted_child_session_ids, undefined, 'consumed');
  const cutOff = await finish({ age: 16 * 60000, rootIdle: 'consumed' });
  assert.deepEqual(cutOff.interrupted_child_session_ids, [C], 'the root itself was interrupted after the send');
  assert.equal(cutOff.resume_operation_id, resumeOperationID([C], 2));
  const cutOffNow = await finish({ age: 5 * 60000, rootIdle: 'consumed' });
  assert.deepEqual(cutOffNow.interrupted_child_session_ids, [C], 'cut off: lost without the 15-minute wait');
  assert.equal(cutOffNow.resume_operation_id, resumeOperationID([C], 2));
});

test('dec22 N1/N2: lostResume treats an interrupted root as cut off only within 6 hours of the send', () => {
  const sent = 5_000_000, window = RESUME_CUT_OFF_WINDOW_MS, soon = sent + 900_000, late = soon + 1; // the 15-minute limit and just past it
  assert.equal(window, 6 * 3600 * 1000);
  const state = { sent: { ['boot:' + S]: { message_id: 'm', children: [C], sent_at: sent, attempt: 2 } } };
  for (const [idle, outcome, atSoon, atLate] of [
    [sent - 1, 'interrupted', false, true],
    [sent, 'interrupted', true, true],
    [sent + window, 'interrupted', true, true],
    [sent + window + 1, 'interrupted', false, false],
    [sent + 3 * 86400000, 'interrupted', false, false],
    [sent, 'succeeded', false, false],
    [undefined, 'interrupted', false, true],
    ['5000000', 'interrupted', false, true],
  ]) for (const [now, lost] of [[soon, atSoon], [late, atLate]])
    assert.deepEqual(lostResume(state, S, { idle, outcome }, now), lost ? { children: new Set([C]), attempt: 2 } : null, `${idle} ${outcome} ${now}`);
});

// A notifier state file as left behind by a gateway that went down, reloaded `hours` later.
async function outage(t, { hours, change = {}, view = {}, watch, status = () => 200, settings, clients }) {
  const dir = await privateDir(t), statePath = join(dir, 'session-notify.json'), dropLogPath = join(dir, 'drops.jsonl');
  const armed = 10_000_000;
  let clock = armed + hours * 3600000;
  const target = { url: URL_OK, notified: [], saw_work: true, outbox: [], armed_at: armed, denials_since: armed, registered_at: armed, expires_at: armed + 72 * 3600000, ...change };
  await fs.writeFile(statePath, JSON.stringify({ version: 1, targets: { [S]: target }, opt_out: {}, agents: {} }), { mode: 0o600 });
  const current = { session_id: S, title: 't', directory: '/w', runtime_status: 'succeeded', aggregate_status: 'idle', root_active: false, last_activity_at: 1,
    idle_at: armed + 3600000, running_children: 0, failed_children: [], pending: [], ...view };
  const sent = [];
  const notifier = createSessionNotifier({ settings, clients, statePath, dropLogPath, now: () => clock, watch: async () => { await watch?.(); return structuredClone(current); },
    transport: async (url, { body }) => { const event = JSON.parse(body), code = status(event); sent.push(event); return { status: code, body: '' }; } });
  assert.equal(notifier.size(), 1, 'state restored');
  return { notifier, sent, view: current, advance: ms => { clock += ms; },
    drops: async () => (await fs.readFile(dropLogPath, 'utf8').catch(() => '')).trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) };
}
const kept = (type, at) => ({ event: { type: 'workrelay.session.' + type, event_id: 'evt_kept', session_id: S, at: new Date(at).toISOString() }, dropped_at: at, reason: 'retries_exhausted' });

test('dec22 M4: after an outage past the TTL the first tick still observes and delivers, then expires the target with a drop line', async t => {
  const h = await outage(t, { hours: 100 });
  await h.notifier.tick();
  assert.deepEqual(h.sent.map(event => event.type), ['workrelay.session.finished']);
  assert.equal(h.notifier.get(S).enabled, false, 'expired after the one round');
  const drops = await h.drops();
  assert.equal(drops.length, 1); assert.equal(drops[0].reason, 'target_expired'); assert.equal(drops[0].session_id, S); assert.equal(drops[0].event, null);
  // A run that is still going keeps its target.
  const busy = await outage(t, { hours: 100, view: { runtime_status: 'running', aggregate_status: 'running', root_active: true } });
  await busy.notifier.tick(); await busy.notifier.tick();
  assert.equal(busy.notifier.get(S).enabled, true); assert.deepEqual(await busy.drops(), []);
});

test('dec22 M4: an overdue target waits for a readable session and a retried delivery, both bounded', async t => {
  let down = true, code = 503;
  const h = await outage(t, { hours: 100, watch: () => { if (down) throw Error('starting'); }, status: () => code });
  await h.notifier.tick(); h.advance(30000); await h.notifier.tick();
  assert.equal(h.notifier.get(S).enabled, true, 'the service is still starting');
  down = false; h.advance(30000); await h.notifier.tick();
  assert.equal(h.sent.length, 1); assert.equal(h.notifier.get(S).enabled, true, 'delivery failed: retried, not lost');
  code = 200; h.advance(60000); await h.notifier.tick();
  assert.equal(h.sent.length, 2); assert.equal(h.sent[1].event_id, h.sent[0].event_id);
  assert.equal(h.notifier.get(S).enabled, false);
  // Never readable / never deliverable: it still expires, and the event is logged.
  const gone = await outage(t, { hours: 100, watch: () => { throw Error('gone'); } });
  for (let i = 0; i < 10; i++) { await gone.notifier.tick(); gone.advance(30000); }
  assert.equal(gone.notifier.get(S).enabled, false);
  const dead = await outage(t, { hours: 100, status: () => 503 });
  for (let i = 0; i < 12; i++) { await dead.notifier.tick(); dead.advance(300000); }
  assert.equal(dead.notifier.get(S).enabled, false); assert.equal(dead.sent.length, 10);
  assert.deepEqual((await dead.drops()).map(drop => [drop.event, drop.reason]),
    [['workrelay.session.finished', 'retries_exhausted'], ['workrelay.session.finished', 'target_expired']]);
  // A root that went idle only just now gets its confirming second look.
  const fresh = await outage(t, { hours: 100, view: { idle_at: 10_000_000 + 100 * 3600000 - 1000 } });
  await fresh.notifier.tick(); assert.equal(fresh.sent.length, 0); assert.equal(fresh.notifier.get(S).enabled, true);
  fresh.advance(30000); await fresh.notifier.tick();
  assert.equal(fresh.sent[0].type, 'workrelay.session.finished'); assert.equal(fresh.notifier.get(S).enabled, false);
});

test('dec22 M4: only asks expire after 6 hours; finished and failed are kept for 72', async t => {
  const settledTarget = at => ({ saw_work: false, finished_sent: true, armed_at: undefined, expires_at: at + 400 * 3600000 });
  const start = 10_000_000;
  for (const type of ['finished', 'failed']) {
    const h = await outage(t, { hours: 48, change: { ...settledTarget(start), undelivered: kept(type, start) } });
    await h.notifier.tick();
    assert.equal(h.notifier.get(S).undelivered.event, 'workrelay.session.' + type, type + ' kept past 6 hours');
    Object.assign(h.view, { runtime_status: 'running', aggregate_status: 'running', root_active: true, failed_children: [C] });
    h.advance(180000); await h.notifier.tick(); await h.notifier.tick();
    assert.deepEqual(h.sent.map(event => event.type), ['workrelay.session.child_failed', 'workrelay.session.' + type]);
    const old = await outage(t, { hours: 73, change: { ...settledTarget(start), undelivered: kept(type, start) } });
    await old.notifier.tick();
    assert.equal(old.notifier.get(S).undelivered, null); assert.deepEqual((await old.drops()).map(drop => drop.reason), ['undelivered_expired']);
  }
  const ask = await outage(t, { hours: 7, change: { ...settledTarget(start), undelivered: kept('permission_asked', start) } });
  await ask.notifier.tick();
  assert.equal(ask.notifier.get(S).undelivered, null); assert.deepEqual((await ask.drops()).map(drop => drop.reason), ['undelivered_expired']);
  // Target past its TTL: a given-up completion is sent once more, but not one
  // older than 72 hours, nor a stale ask.
  for (const type of ['finished', 'failed', 'permission_auto_denied']) for (const [age, resent] of [[71, true], [72, true], [73, false]]) {
    const last = await outage(t, { hours: 100, change: { ...settledTarget(start), expires_at: start + 72 * 3600000, undelivered: kept(type, start + (100 - age) * 3600000) } });
    await last.notifier.tick();
    assert.deepEqual(last.sent.map(event => event.event_id), resent ? ['evt_kept'] : [], `${type} ${age}h`);
    assert.equal(last.notifier.get(S).enabled, false);
    assert.deepEqual((await last.drops()).map(drop => drop.reason), resent ? ['target_expired'] : ['undelivered_expired', 'target_expired']);
  }
  const stale = await outage(t, { hours: 100, change: { ...settledTarget(start), expires_at: start + 72 * 3600000, undelivered: kept('permission_asked', start) } });
  await stale.notifier.tick();
  assert.equal(stale.sent.length, 0); assert.deepEqual((await stale.drops()).map(drop => drop.reason), ['undelivered_expired', 'target_expired']);
});

// Dec 22 wave 5, B1: state that could not be read at start is never overwritten.
const S2 = 'ses_root000000000000000002', S3 = 'ses_root000000000000000003';
function plainNotifier(statePath, { now = () => 1_000_000, sent = [], settings, defaults } = {}) {
  const logs = [];
  const notifier = createSessionNotifier({ statePath, now, settings, defaults, log: line => logs.push(line),
    watch: async id => ({ session_id: id, title: 'x', directory: '/work/dd', runtime_status: 'running', aggregate_status: 'running', last_activity_at: 1, idle_at: null,
      running_children: 0, failed_children: [], task_outcome: 'no_task_intent', pending: [] }),
    transport: async (url, { body }) => { sent.push(JSON.parse(body)); return { status: 200, body: '' }; } });
  return { notifier, logs, sent };
}
const saved = async path => JSON.parse(await fs.readFile(path, 'utf8'));

test('dec22 w5 B1: unreadable state is kept, then merged once the directory is private again', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  const seed = plainNotifier(statePath).notifier;
  seed.set(S, { url: URL_OK }); seed.clear(S3); seed.rememberAgent(S, 'agent-one', 'client-1');
  const before = await fs.readFile(statePath, 'utf8');
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath);
  h.notifier.set(S2, { url: URL_OK }); h.notifier.armed(S2); await h.notifier.tick();
  assert.equal(await fs.readFile(statePath, 'utf8'), before, 'file untouched while unreadable');
  assert.deepEqual(h.logs, ['session notify state not saved: existing state unreadable']);
  await fs.chmod(dir, 0o700);
  h.notifier.armed(S2);
  const state = await saved(statePath);
  assert.deepEqual(Object.keys(state.targets).sort(), [S, S2]); assert.equal(h.notifier.size(), 2);
  assert.deepEqual(Object.keys(state.opt_out), [S3]); assert.equal(state.agents[S].agent, 'agent-one');
  assert.equal(h.logs.length, 1);
});

test('dec22 w5 B1: an idle notifier recovers on its next tick, without any registration', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  plainNotifier(statePath).notifier.set(S, { url: URL_OK });
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath);
  await h.notifier.tick(); assert.equal(h.notifier.size(), 0);
  await fs.chmod(dir, 0o700);
  await h.notifier.tick(); assert.equal(h.notifier.get(S).enabled, true);
});

test('dec22 w5 B1: what was set or cleared while the state was unreadable wins the merge', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  const seed = plainNotifier(statePath).notifier;
  seed.set(S, { url: URL_OK }); seed.set(S2, { url: URL_OK }); seed.clear(S3);
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath);
  h.notifier.clear(S); h.notifier.set(S2, { url: 'https://other.example.com/x' }); h.notifier.set(S3, { url: URL_OK });
  await fs.chmod(dir, 0o700); await h.notifier.tick();
  const state = await saved(statePath);
  assert.deepEqual(Object.keys(state.targets).sort(), [S2, S3]); assert.equal(state.targets[S2].url, 'https://other.example.com/x');
  assert.deepEqual(Object.keys(state.opt_out), [S]);
});

// An operator default for every session, attached automatically by create/message.
const everySession = () => createDefaultTargets({ env: { WR_URL: 'https://default.example.com/x' }, entries: [{ name: 'ops', env: { url: 'WR_URL' } }] });

test('dec22 w5 review: a saved opt-out beats a default attached automatically while the state was unreadable', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  const seed = plainNotifier(statePath).notifier;
  seed.clear(S); seed.clear(S2); seed.clear(S3);
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath, { defaults: everySession() });
  for (const id of [S2, S3]) assert.equal((await h.notifier.attachDefault(id)).default_target, 'ops');
  await h.notifier.attachDefault(S2, { explicit: true }); // asked for by the caller: wins
  await fs.chmod(dir, 0o700);
  assert.equal(await h.notifier.attachDefault(S), null, 'an attach whose own save recovers the state reports the opt-out');
  const state = await saved(statePath);
  assert.deepEqual(Object.keys(state.targets), [S2]); assert.deepEqual(Object.keys(state.opt_out).sort(), [S, S3]);
  assert.equal(h.notifier.get(S3).opted_out, true);
});

test('dec22 w5 review: a saved per-call target beats a default attached automatically while the state was unreadable', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  let clock = 1_000_000;
  const now = () => clock;
  const seed = plainNotifier(statePath, { now }).notifier;
  seed.set(S, { url: URL_OK }); seed.set(S2, { url: URL_OK });
  await fs.chmod(dir, 0o755); clock += 100 * 3600_000; // past the saved TTL
  const h = plainNotifier(statePath, { now, defaults: everySession() });
  await h.notifier.attachDefault(S); h.notifier.armed(S);
  await h.notifier.attachDefault(S2); await h.notifier.attachDefault(S2, { explicit: true });
  const { expires_at } = h.notifier.get(S);
  await fs.chmod(dir, 0o700); await h.notifier.tick();
  const { targets } = await saved(statePath);
  assert.equal(targets[S].url, URL_OK); assert.equal(targets[S].default_name, undefined);
  assert.equal(targets[S].armed_at, clock, 'the work started meanwhile is still watched');
  assert.equal(h.notifier.get(S).expires_at, expires_at);
  assert.equal(targets[S2].default_name, 'ops', 'an explicit attach wins');
});

test('dec22 w5 review: a merge keeps max_targets and the agent limit, newest first', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  let clock = 1_000_000;
  const now = () => clock++, settings = { max_targets: 2 };
  const seed = plainNotifier(statePath, { now, settings }).notifier;
  seed.set(S, { url: URL_OK }); seed.set(S2, { url: URL_OK });
  const state = await saved(statePath);
  state.agents = Object.fromEntries(Array.from({ length: 1000 }, (_, i) => ['ses_agent' + String(i).padStart(17, '0'), { agent: 'old', until: clock + 3600_000 }]));
  await fs.writeFile(statePath, JSON.stringify(state));
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath, { now, settings });
  h.notifier.set(S3, { url: URL_OK }); h.notifier.rememberAgent(S3, 'new');
  await fs.chmod(dir, 0o700); await h.notifier.tick();
  const merged = await saved(statePath);
  assert.deepEqual(Object.keys(merged.targets).sort(), [S2, S3]);
  assert.equal(Object.keys(merged.agents).length, 1000); assert.equal(merged.agents[S3].agent, 'new');
});

test('dec22 w5 review: unreadable state is logged once at start, and flush says whether it saved', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  assert.equal(plainNotifier(statePath).notifier.flush(), 'nothing_to_save');
  plainNotifier(statePath).notifier.set(S, { url: URL_OK });
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath);
  assert.deepEqual(h.logs, ['session notify state not saved: existing state unreadable']);
  h.notifier.set(S2, { url: URL_OK });
  assert.equal(h.notifier.flush(), 'blocked'); assert.equal(h.logs.length, 1);
  await fs.chmod(dir, 0o700);
  assert.equal(h.notifier.flush(), 'flushed');
  assert.deepEqual(Object.keys((await saved(statePath)).targets).sort(), [S, S2]);
  await fs.chmod(dir, 0o755);
  assert.equal(h.notifier.flush(), 'failed');
});

test('dec22 w5 B1: a target merged after its TTL still gets its one last look', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  plainNotifier(statePath).notifier.set(S, { url: URL_OK });
  const state = await saved(statePath);
  Object.assign(state.targets[S], { undelivered: { event: { type: 'workrelay.session.finished', event_id: 'evt_kept', at: new Date(1_000_000).toISOString() }, dropped_at: 1_000_000, reason: 'http_500' } });
  await fs.writeFile(statePath, JSON.stringify(state));
  await fs.chmod(dir, 0o755);
  const late = state.targets[S].expires_at, h = plainNotifier(statePath, { now: () => late });
  await h.notifier.tick();
  await fs.chmod(dir, 0o700); await h.notifier.tick();
  assert.deepEqual(h.sent.map(event => event.event_id), ['evt_kept']);
});

test('dec22 w5 B1: corrupt or missing state starts empty and is saved, as before', async t => {
  const dir = await privateDir(t);
  await fs.writeFile(join(dir, 'corrupt.json'), '{"version":1,', { mode: 0o600 });
  for (const name of ['corrupt.json', 'missing.json']) {
    const h = plainNotifier(join(dir, name));
    assert.equal(h.notifier.size(), 0); h.notifier.set(S, { url: URL_OK });
    assert.deepEqual(Object.keys((await saved(join(dir, name))).targets), [S]); assert.deepEqual(h.logs, []);
  }
});

// Dec 23 wave 6, A1-A3: saved targets without times, trimmed state, failed checks.
test('dec23 w6 A1: a saved target without an expiry time merges, reports status and expires', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  let clock = 1_000_000;
  const now = () => clock;
  plainNotifier(statePath, { now }).notifier.set(S, { url: URL_OK });
  const state = await saved(statePath);
  delete state.targets[S].expires_at; Object.assign(state.targets[S], { outbox: null, notified: 'x' });
  await fs.writeFile(statePath, JSON.stringify(state));
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath, { now, defaults: everySession() });
  await h.notifier.attachDefault(S);
  await fs.chmod(dir, 0o700); await h.notifier.tick();
  const status = h.notifier.get(S);
  assert.equal(status.source, 'per_call'); assert.equal(Date.parse(status.expires_at), clock + 72 * 3600_000);
  clock += 72 * 3600_000; await h.notifier.tick();
  assert.equal(h.notifier.get(S).enabled, false); assert.deepEqual(h.logs.slice(1), ['session notify state repaired: targets=1']);
});

test('dec23 w6 A1: missing times are filled in at startup; a valid past expiry is kept', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  const seed = plainNotifier(statePath).notifier;
  for (const id of [S, S2, S3]) seed.set(id, { url: URL_OK });
  const state = await saved(statePath);
  delete state.targets[S].registered_at; delete state.targets[S].expires_at;
  state.targets[S2].expires_at = null; // how NaN is saved
  state.targets[S3].expires_at = 1_500_000;
  await fs.writeFile(statePath, JSON.stringify(state));
  const { notifier } = plainNotifier(statePath, { now: () => 2_000_000 });
  const times = id => { const { registered_at, expires_at } = notifier.get(id); return [Date.parse(registered_at), Date.parse(expires_at)]; };
  assert.deepEqual(times(S), [2_000_000, 2_000_000 + 72 * 3600_000]);
  assert.deepEqual(times(S2), [1_000_000, 1_000_000 + 72 * 3600_000]);
  assert.deepEqual(times(S3), [1_000_000, 1_500_000]);
});

const sid = i => 'ses_many' + String(i).padStart(18, '0');
test('dec23 w6 A2: a trim to max_targets is logged once with counts only, at startup and on a later merge', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  let clock = 1_000_000;
  const now = () => clock++, seed = plainNotifier(statePath, { now }).notifier;
  for (let i = 0; i < 5; i++) seed.set(sid(i), { url: URL_OK });
  assert.deepEqual(plainNotifier(statePath, { now, settings: { max_targets: 5 } }).logs, []);
  const line = 'session notify state merged: targets_evicted=2 max_targets=3';
  const h = plainNotifier(statePath, { now, settings: { max_targets: 3 } });
  assert.deepEqual(h.logs, [line]); assert.equal(h.notifier.size(), 3);
  h.notifier.set(S, { url: URL_OK }); // steady-state eviction is not logged
  assert.equal(h.notifier.size(), 3); assert.deepEqual(h.logs, [line]);
  h.notifier.clear(S); h.notifier.set(sid(0), { url: URL_OK }); // three targets saved
  await fs.chmod(dir, 0o755);
  const late = plainNotifier(statePath, { now, settings: { max_targets: 3 } });
  late.notifier.set(S2, { url: URL_OK }); late.notifier.set(S3, { url: URL_OK });
  await fs.chmod(dir, 0o700); await late.notifier.tick(); await late.notifier.tick();
  assert.deepEqual(late.logs, ['session notify state not saved: existing state unreadable', line]);
  assert.equal(late.notifier.size(), 3);
});

test('dec23 w6 A2: sessions auto-attached and evicted while blocked stay gone; a saved per-call target still wins', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  let clock = 1_000_000;
  const now = () => clock++, settings = { max_targets: 2 };
  plainNotifier(statePath, { now }).notifier.set(sid(5), { url: URL_OK });
  await fs.chmod(dir, 0o755);
  const h = plainNotifier(statePath, { now, settings, defaults: everySession() });
  for (let i = 0; i < 6; i++) await h.notifier.attachDefault(sid(i));
  assert.equal(h.notifier.size(), 2);
  await fs.chmod(dir, 0o700); await h.notifier.tick();
  assert.deepEqual(Object.keys((await saved(statePath)).targets).sort(), [sid(4), sid(5)]);
  assert.equal(h.notifier.get(sid(5)).source, 'per_call'); assert.equal(h.notifier.get(sid(4)).source, 'gateway_default');
});

test('dec23 w6 A2: a target evicted or cleared after loading is not treated as restored when registered again', async t => {
  for (const drop of ['evict', 'clear']) {
    const dir = await privateDir(t), statePath = join(dir, 'state.json');
    let clock = 1_000_000, reads = 0;
    const seed = plainNotifier(statePath, { now: () => clock++ }).notifier;
    seed.set(S, { url: URL_OK }); if (drop === 'evict') seed.set(S2, { url: URL_OK });
    const notifier = createSessionNotifier({ statePath, now: () => clock, settings: { max_targets: 1 }, watch: async () => { reads++; throw Error('down'); } });
    if (drop === 'evict') assert.equal(notifier.get(S).enabled, false); else notifier.clear(S);
    notifier.set(S, { url: URL_OK });
    clock += 73 * 3600_000; await notifier.tick();
    assert.equal(notifier.get(S).enabled, false, drop); assert.equal(reads, 0, `${drop}: no restored last look`);
  }
});

test('dec23 w6 A3: a check that throws is logged once without details, and again only after a clean tick', async () => {
  const logs = [];
  let clock = 1_000_000, mode = 'throw', error = new TypeError(`token=hunter2 ${S} ${URL_OK}`);
  const notifier = createSessionNotifier({ now: () => clock, log: line => logs.push(line), watch: async id => {
    if (mode === 'down') throw Error('down');
    return { session_id: id, title: 'x', directory: '/work/dd', runtime_status: 'running', aggregate_status: 'running', last_activity_at: 1, idle_at: null,
      running_children: 0, failed_children: [], get pending() { if (mode === 'throw') throw error; return []; } };
  } });
  notifier.set(S, { url: URL_OK }); notifier.set(S2, { url: URL_OK });
  const line = 'session notify check failed: error=TypeError code=none targets=2';
  for (let i = 0; i < 3; i++) { await notifier.tick(); clock += 30000; }
  assert.deepEqual(logs, [line]);
  mode = 'down'; await notifier.tick(); // service down is not a failed check
  assert.deepEqual(logs, [line]);
  mode = 'throw'; error = Object.assign(Error('x'), { name: 'Bad name: hunter2', code: 'EACCES' });
  await notifier.tick(); await notifier.tick();
  assert.deepEqual(logs, [line, 'session notify check failed: error=unknown code=EACCES targets=2']);
  mode = 'ok'; await notifier.tick();
  mode = 'throw'; error = Object.assign(Error('x'), { code: 'lower case secret' });
  await notifier.tick();
  assert.equal(logs.length, 3); assert.equal(logs[2], 'session notify check failed: error=Error code=none targets=2');
});

test('dec23 w6 A3: a throw outside a target check is logged and still rejects the tick', async () => {
  let broken = false;
  const h = plainNotifier(undefined, { now: () => { if (broken) throw new RangeError('hunter2'); return 1_000_000; } });
  h.notifier.set(S, { url: URL_OK });
  broken = true;
  for (let i = 0; i < 2; i++) await assert.rejects(h.notifier.tick(), RangeError);
  assert.deepEqual(h.logs, ['session notify check failed: error=RangeError code=none targets=0']);
  broken = false; await h.notifier.tick(); // the notifier keeps working, and the line re-arms
  broken = true; await assert.rejects(h.notifier.tick(), RangeError);
  assert.equal(h.logs.length, 2);
});

test('dec23 w6 A3: a delivery that throws is logged and does not stop another session', async t => {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  const seed = plainNotifier(statePath).notifier;
  seed.set(S, { url: URL_OK }); seed.set(S2, { url: URL_OK });
  const state = await saved(statePath);
  delete state.targets[S].url;
  Object.assign(state.targets[S], { default_name: 'ops', outbox: [{ event: { type: 'workrelay.session.finished', event_id: 'evt_bad' }, attempts: 0, next_at: 0 }] });
  state.targets[S2].outbox = [{ event: { type: 'workrelay.session.finished', event_id: 'evt_ok' }, attempts: 0, next_at: 0 }];
  await fs.writeFile(statePath, JSON.stringify(state));
  const defaults = { size: 1, has: () => true, mayMatch: () => true, match: () => undefined, resolve: () => { throw new TypeError('hunter2'); } };
  const h = plainNotifier(statePath, { defaults });
  await h.notifier.tick(); await h.notifier.tick();
  assert.deepEqual(h.sent.map(event => event.event_id), ['evt_ok']);
  assert.deepEqual(h.logs, ['session notify check failed: error=TypeError code=none targets=1']);
});

// Dec 23 wave 7, A2-A4: broken saved targets, saving after a repair, later failures.
const repairedLine = n => `session notify state repaired: targets=${n}`;
// A state file with `changes` (session -> fields) applied to otherwise valid targets.
async function savedState(t, changes, options) {
  const dir = await privateDir(t), statePath = join(dir, 'state.json');
  const seed = plainNotifier(statePath, options).notifier;
  for (const id of Object.keys(changes)) seed.set(id, { url: URL_OK });
  const state = await saved(statePath);
  for (const [id, change] of Object.entries(changes)) Object.assign(state.targets[id], change);
  await fs.writeFile(statePath, JSON.stringify(state));
  return { dir, statePath };
}

test('dec23 w7 A2: times out of range are repaired, so status works and the target expires', async t => {
  const TTL = 72 * 3600_000;
  for (const change of [{ expires_at: 9e15 }, { registered_at: 1e300 }, { registered_at: 8.64e15, expires_at: 9e15 }, { registered_at: -1, expires_at: 1.5 }]) {
    let clock = 1_000_000;
    const now = () => clock, { statePath } = await savedState(t, { [S]: change }, { now });
    const h = plainNotifier(statePath, { now });
    const status = h.notifier.get(S);
    assert.equal(Date.parse(status.expires_at), clock + TTL, JSON.stringify(change));
    assert.ok(Number.isFinite(Date.parse(status.registered_at)));
    assert.deepEqual(h.logs, [repairedLine(1)]);
    await h.notifier.tick(); // no longer "restored", so it gets no last look
    clock += TTL; await h.notifier.tick();
    assert.equal(h.notifier.get(S).enabled, false);
  }
});

test('dec23 w7 A2: malformed queued events are removed and the valid one is delivered on the first tick', async t => {
  const event = { type: 'workrelay.session.finished', event_id: 'evt_ok' };
  const { statePath } = await savedState(t, { [S]: { outbox: [null, {}, { event: [] }, 7, { event }] }, [S2]: {} });
  const h = plainNotifier(statePath);
  await h.notifier.tick(); await h.notifier.tick();
  assert.deepEqual(h.sent.map(item => item.event_id), ['evt_ok']);
  assert.equal(h.notifier.get(S).delivered, 1);
  assert.deepEqual(h.logs, [repairedLine(1)]);
  // Without a valid attempt count an event would be retried for good; at most 20 are kept.
  const many = await savedState(t, { [S]: { outbox: Array.from({ length: 25 }, (_, i) => ({ event: { ...event, event_id: 'evt_' + i }, attempts: i % 2 ? -1 : 'x', next_at: null })) } });
  plainNotifier(many.statePath);
  const { outbox } = (await saved(many.statePath)).targets[S];
  assert.deepEqual([outbox.length, outbox[0].event.event_id, outbox.at(-1).event.event_id], [20, 'evt_5', 'evt_24']);
  assert.ok(outbox.every(item => item.attempts === 0 && item.next_at === 1_000_000));
});

test('dec23 w7 A2: a malformed undelivered or deferred event breaks neither status nor a check', async t => {
  const event = { type: 'workrelay.session.finished', event_id: 'evt_kept', at: new Date(1_000_000).toISOString() };
  for (const change of [{ undelivered: {}, deferred: 5 }, { undelivered: null, deferred: { type: 'stalled' } }, { undelivered: { event: 'x' }, deferred: { type: 'child_failed', fields: {} } }]) {
    const { statePath } = await savedState(t, { [S]: change });
    const h = plainNotifier(statePath);
    assert.equal(h.notifier.get(S).undelivered, null);
    await h.notifier.tick(); await h.notifier.tick();
    assert.deepEqual([h.logs, h.sent], [[repairedLine(1)], []], JSON.stringify(change));
  }
  const { statePath } = await savedState(t, { [S]: { undelivered: { event, dropped_at: 9e15, reason: 'http_500' } } });
  assert.equal(plainNotifier(statePath).notifier.get(S).undelivered.dropped_at, new Date(1_000_000).toISOString());
});

test('dec23 w7 A3: a startup trim or repair is saved at once, so a restart does not log it again', async t => {
  let clock = 1_000_000;
  const now = () => clock++, settings = { max_targets: 3 };
  const trim = await savedState(t, Object.fromEntries(Array.from({ length: 5 }, (_, i) => [sid(i), {}])), { now });
  const evicted = 'session notify state merged: targets_evicted=2 max_targets=3';
  assert.deepEqual(plainNotifier(trim.statePath, { now, settings }).logs, [evicted]);
  assert.deepEqual(Object.keys((await saved(trim.statePath)).targets).sort(), [sid(2), sid(3), sid(4)]);
  assert.deepEqual(plainNotifier(trim.statePath, { now, settings }).logs, []);
  const repair = await savedState(t, { [S]: { expires_at: 9e15 } }, { now });
  assert.deepEqual(plainNotifier(repair.statePath, { now }).logs, [repairedLine(1)]);
  // A clean load neither logs nor writes.
  const identity = async () => { const { ino, mtimeNs } = await fs.stat(repair.statePath, { bigint: true }); return [ino, mtimeNs]; };
  const before = await identity();
  assert.deepEqual(plainNotifier(repair.statePath, { now }).logs, []);
  assert.deepEqual(await identity(), before);
});

test('dec23 w7 A3: a repair that cannot be saved is logged once as not saved', { skip: process.getuid() === 0 }, async t => {
  const { dir, statePath } = await savedState(t, { [S]: { expires_at: 9e15 } });
  await fs.chmod(dir, 0o500);
  try {
    const h = plainNotifier(statePath);
    assert.deepEqual(h.logs, [repairedLine(1), 'session notify state not saved']);
    assert.equal(h.notifier.get(S).enabled, true);
  } finally { await fs.chmod(dir, 0o700); }
});

// `errors`: session -> the error its check throws (none: the check works).
function failingNotifier(errors, ids = [S, S2, S3]) {
  const logs = [];
  let clock = 1_000_000;
  const notifier = createSessionNotifier({ now: () => clock, log: line => logs.push(line), watch: async id => ({ session_id: id, title: 'x', directory: '/work/dd',
    runtime_status: 'running', aggregate_status: 'running', last_activity_at: 1, idle_at: null, running_children: 0, failed_children: [],
    get pending() { if (errors[id]) throw errors[id]; return []; } }) });
  for (const id of ids) notifier.set(id, { url: URL_OK });
  return { logs, tick: async (times = 1) => { for (let i = 0; i < times; i++) { clock += 30000; await notifier.tick(); } }, advance: ms => { clock += ms; },
    armed: () => { for (const id of ids) notifier.armed(id); } };
}
const failure = (name, targets, code = 'none') => `session notify check failed: error=${name} code=${code} targets=${targets}`;

test('dec23 w7 A4: a new kind of failure or more failing sessions are logged; a flapping count is not', async () => {
  const errors = { [S]: new TypeError('hunter2') }, h = failingNotifier(errors);
  await h.tick(3);
  const expected = [failure('TypeError', 1)];
  assert.deepEqual(h.logs, expected);
  errors[S2] = new RangeError('hunter2'); await h.tick(3);
  expected.push(failure('RangeError', 2)); assert.deepEqual(h.logs, expected);
  for (let i = 0; i < 3; i++) { delete errors[S2]; await h.tick(); errors[S2] = new RangeError('x'); await h.tick(); }
  assert.deepEqual(h.logs, expected, 'a count going 1, 2, 1 is not news');
  errors[S3] = new TypeError('x'); await h.tick(2);
  expected.push(failure('TypeError', 3)); assert.deepEqual(h.logs, expected, 'more sessions than before');
  for (const id of [S, S2, S3]) delete errors[id];
  await h.tick(); errors[S] = new TypeError('x'); await h.tick(2);
  expected.push(failure('TypeError', 1)); assert.deepEqual(h.logs, expected, 'logged again after a clean tick');
});

test('dec23 w7 A4: a lasting failure is logged once a day, and at most 8 kinds are logged on their own', async () => {
  const errors = { [S]: new TypeError('hunter2') }, h = failingNotifier(errors);
  await h.tick(2); assert.equal(h.logs.length, 1);
  h.advance(23 * 3600_000); h.armed(); await h.tick(); assert.equal(h.logs.length, 1);
  h.advance(3600_000); await h.tick(2);
  assert.deepEqual(h.logs, [failure('TypeError', 1), failure('TypeError', 1)]);
  for (let i = 0; i < 12; i++) { errors[S] = Object.assign(Error('x'), { code: 'E_KIND_' + i }); await h.tick(); }
  assert.equal(h.logs.length, 2 + 7); assert.equal(h.logs.at(-1), failure('Error', 1, 'E_KIND_6'));
  h.advance(24 * 3600_000); await h.tick(2);
  assert.equal(h.logs.length, 10); assert.equal(h.logs.at(-1), failure('Error', 1, 'E_KIND_11'));
});

// Dec 23 wave 8, L1-L3 and L7: saved values that are valid but impossible, and several new kinds at once.
test('dec23 w8 L1: an expiry further ahead than any TTL is replaced; a year or a longer ttl_hours is kept', async t => {
  const HOUR = 3600_000, TTL = 72 * HOUR, YEAR = 365 * 24 * HOUR;
  let clock = 1_000_000;
  const now = () => clock;
  const far = await savedState(t, { [S]: { expires_at: 8e15 } }, { now });
  const h = plainNotifier(far.statePath, { now });
  assert.equal(Date.parse(h.notifier.get(S).expires_at), clock + TTL);
  assert.deepEqual(h.logs, [repairedLine(1)]);
  await h.notifier.tick();
  clock += TTL; await h.notifier.tick();
  assert.equal(h.notifier.get(S).enabled, false);
  const long = { ttl_hours: 2 * 365 * 24 };
  for (const [ahead, settings, repaired] of [[400 * HOUR, undefined, false], [YEAR, undefined, false], [YEAR + 1, undefined, true],
    [2 * YEAR, long, false], [2 * YEAR + 1, long, true]]) {
    const { statePath } = await savedState(t, { [S]: { expires_at: clock + ahead } }, { now, settings });
    const n = plainNotifier(statePath, { now, settings });
    assert.deepEqual(n.logs, repaired ? [repairedLine(1)] : [], `${ahead}`);
    if (!repaired) assert.equal(Date.parse(n.notifier.get(S).expires_at), clock + ahead);
  }
});

test('dec23 w8 L2: a queued event with a retry time past the longest delay is sent on the first tick', async t => {
  let clock = 1_000_000;
  const now = () => clock, event = { type: 'workrelay.session.finished', event_id: 'evt_ok' };
  const load = async next_at => {
    const { statePath } = await savedState(t, { [S]: { outbox: [{ event, attempts: 1, next_at }] } }, { now });
    return plainNotifier(statePath, { now });
  };
  for (const next_at of [1e300, clock + 300_001]) {
    const h = await load(next_at); await h.notifier.tick();
    assert.deepEqual([h.sent.map(item => item.event_id), h.logs], [['evt_ok'], [repairedLine(1)]], `${next_at}`);
  }
  for (const ahead of [60_000, 300_000]) { // a real retry time is waited for
    const h = await load(clock + ahead); await h.notifier.tick();
    assert.deepEqual([h.sent, h.logs], [[], []], `${ahead}`);
    clock += ahead; await h.notifier.tick();
    assert.deepEqual(h.sent.map(item => item.event_id), ['evt_ok']);
  }
});

test('dec23 w8 L3: a saved deferred event of a type that is never deferred is removed; a real one is sent', async t => {
  let clock = 1_000_000;
  const now = () => clock;
  for (const type of ['permission_asked', 'finished']) {
    const { statePath } = await savedState(t, { [S]: { deferred: { type, fields: {} } } }, { now });
    const h = plainNotifier(statePath, { now });
    await h.notifier.tick(); await h.notifier.tick();
    assert.deepEqual([h.logs, h.sent], [[repairedLine(1)], []], type);
  }
  // The signature is that of plainNotifier's view: progress would drop a deferred stall.
  const { statePath } = await savedState(t, { [S]: { deferred: { type: 'stalled', fields: { title: 'x', idle_minutes: 12 } }, last_limited_at: clock,
    signature: JSON.stringify([1, 'running', 0, 0]), last_progress_at: clock, output_at: clock, stall_sent: true } }, { now });
  const h = plainNotifier(statePath, { now });
  await h.notifier.tick(); assert.deepEqual(h.sent, [], 'inside the interval');
  clock += 120_000; await h.notifier.tick(); await h.notifier.tick();
  assert.deepEqual(h.sent.map(item => [item.type, item.idle_minutes]), [['workrelay.session.stalled', 12]]);
  assert.deepEqual(h.logs, []);
});

test('dec23 w8 L7: each new kind of failure in one tick gets its own line, at most 8', async () => {
  const coded = code => Object.assign(Error('hunter2'), { code });
  const h = failingNotifier({ [S]: new TypeError('hunter2'), [S2]: coded('EACCES') });
  await h.tick();
  const expected = [failure('TypeError', 2), failure('Error', 2, 'EACCES')];
  assert.deepEqual(h.logs, expected);
  await h.tick(); assert.deepEqual(h.logs, expected);
  h.advance(24 * 3600_000); h.armed(); await h.tick();
  assert.deepEqual(h.logs, [...expected, failure('TypeError', 2)], 'the daily line stays single');
  const ids = Array.from({ length: 10 }, (_, i) => sid(i));
  const many = failingNotifier(Object.fromEntries(ids.map((id, i) => [id, coded('E_KIND_' + i)])), ids);
  await many.tick(2);
  assert.deepEqual(many.logs, ids.slice(0, 8).map((_, i) => failure('Error', 10, 'E_KIND_' + i)));
});

// Dec 22 wave 5, B2: private JSON helpers.
test('dec22 w5 B2: a failed save leaves no temporary file and keeps the old content', async t => {
  const dir = await privateDir(t), path = join(dir, 'state.json');
  writePrivateJSON(path, { ok: 1 });
  const circular = {}; circular.self = circular;
  assert.throws(() => writePrivateJSON(path, circular), TypeError);
  assert.deepEqual(await fs.readdir(dir), ['state.json']); assert.deepEqual(readPrivateJSON(path), { ok: 1 });
  // A write cut short part way (file size limit, like a full disk).
  const script = `process.on('SIGXFSZ', () => {}); const m = await import(process.argv[1]);
    try { m.writePrivateJSON(process.argv[2], { big: 'x'.repeat(100000) }); console.log('saved'); } catch (error) { console.log(error.code); }`;
  const out = execFileSync('bash', ['-c', 'ulimit -f 8; exec "$0" --input-type=module -e "$1" "$2" "$3"', process.execPath, script,
    new URL('../src/workrelay/session_notify.mjs', import.meta.url).href, path], { encoding: 'utf8', timeout: 20000 });
  assert.equal(out.trim(), 'EFBIG');
  assert.deepEqual(await fs.readdir(dir), ['state.json']); assert.deepEqual(readPrivateJSON(path), { ok: 1 });
});

test('dec22 w5 B2: readers do not block on a FIFO; oversized and missing files keep their error shape', async t => {
  const dir = await privateDir(t), fifo = join(dir, 'fifo'), path = join(dir, 'big.json');
  execFileSync('mkfifo', ['-m', '600', fifo]);
  // In a child: a blocking open would hang this process past any test timeout.
  const script = `const m = await import(process.argv[1]);
    try { m.readPrivateJSON(process.argv[2]); } catch (error) { console.log(error.reason); }
    console.log(m.createSessionNotifier({ statePath: process.argv[2], watch: async () => null }).size());`;
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script, new URL('../src/workrelay/session_notify.mjs', import.meta.url).href, fifo], { encoding: 'utf8', timeout: 20000 });
  assert.deepEqual(out.trim().split('\n'), ['secrets_file_not_private', '0']);
  writePrivateJSON(path, 'x'.repeat(98)); // 100 bytes with the quotes
  assert.equal(readPrivateJSON(path, 100).length, 98);
  assert.throws(() => readPrivateJSON(path, 99), { reason: 'secrets_file_not_private' });
  assert.throws(() => readPrivateJSON(join(dir, 'missing.json')), { code: 'ENOENT' });
  await fs.writeFile(path, '{'); assert.throws(() => readPrivateJSON(path), SyntaxError);
});
