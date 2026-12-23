import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, chmod, symlink, link, readFile, stat, readdir, rm } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { privateTmpdir as tmpdir } from './support/private_tmp.mjs';
import { sessionNotifyPaths } from '../src/workrelay/session_notify.mjs';
import { privateFileReason, privateDirReason, privateFilePreflight, reportPreflight, createHealthReporter, configFailureReason, installExitHandlers } from '../src/workrelay/gateway_health.mjs';
import { createToolAudit } from '../src/workrelay/tool_audit.mjs';
import { createExpiryWatch } from '../src/workrelay/issuer_expiry.mjs';
import { EventEmitter } from 'node:events';
import { issuerChainExpiry, createIssuerAdapter } from '../src/workrelay/oidc_adapter.mjs';
import { createGateway } from '../src/workrelay/mcp.mjs';

const SECRET = 'SECRET-VALUE-never-logged';
const MCP = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'workrelay', 'mcp.mjs');
// Removed after the whole file, once every gateway using them is closed (t.after
// hooks run in registration order, so a per-test one would run before the close).
const privateDirs = [];
const privateDir = async () => { const dir = await mkdtemp(join(tmpdir(), 'wr-health-')); privateDirs.push(dir); await chmod(dir, 0o700); return dir; };
after(() => Promise.all(privateDirs.map(dir => rm(dir, { recursive: true, force: true }))));
const file = async (path, mode, body = JSON.stringify({ secret: SECRET })) => { await writeFile(path, body); await chmod(path, mode); return path; };

test('privateFileReason: closed reasons for mode, owner type, links and absence', async () => {
  const dir = await privateDir();
  assert.equal(privateFileReason(await file(join(dir, 'ok.json'), 0o600)), null);
  assert.equal(privateFileReason(await file(join(dir, 'open.json'), 0o644)), 'group_or_other_access');
  assert.equal(privateFileReason(await file(join(dir, 'group.json'), 0o640)), 'group_or_other_access');
  await symlink(join(dir, 'ok.json'), join(dir, 'link.json'));
  assert.equal(privateFileReason(join(dir, 'link.json')), 'symlink');
  await mkdir(join(dir, 'sub'), { mode: 0o700 });
  assert.equal(privateFileReason(join(dir, 'sub')), 'not_regular_file');
  await link(join(dir, 'ok.json'), join(dir, 'hard.json'));
  assert.equal(privateFileReason(join(dir, 'hard.json')), 'hardlinked');
  assert.equal(privateFileReason(join(dir, 'absent.json')), 'missing');
  assert.equal(privateFileReason(join(dir, 'absent.json'), { optional: true }), null);
});

test('privateFilePreflight covers bridge json, capability, revocation, notify secrets and the issuer store, names only', async () => {
  const dir = await privateDir();
  const issuer = join(dir, 'issuer'); await mkdir(issuer, { mode: 0o700 });
  await file(join(issuer, 'issuer.json'), 0o600);
  await file(join(issuer, 'human.json'), 0o644);
  await file(join(issuer, 'oidc.sqlite'), 0o644);
  await file(join(issuer, 'notes.txt'), 0o644); // not a sensitive name: ignored
  const config = {
    bridge_config: await file(join(dir, 'workrelay-bridge.json'), 0o644),
    managed_supervisor_file: await file(join(dir, 'capability.json'), 0o600),
    revocation_file: join(dir, 'revocation.json'),
    session_notify: { enabled: true, secrets_file: await file(join(dir, 'notify-secrets.json'), 0o604) },
    issuer_mode: 'self-hosted', issuer_state_dir: issuer,
  };
  const failures = privateFilePreflight(config, { configPath: await file(join(dir, 'mcp.json'), 0o600),
    sessionNotifyPaths: () => ({ statePath: join(dir, 'session-notify.json'), clientsPath: join(dir, 'notify-clients.json') }) });
  assert.deepEqual(failures, [
    { key: 'bridge_config', file: 'workrelay-bridge.json', reason: 'group_or_other_access' },
    { key: 'revocation_file', file: 'revocation.json', reason: 'missing' },
    { key: 'session_notify.secrets_file', file: 'notify-secrets.json', reason: 'group_or_other_access' },
    { key: 'issuer_state_dir', file: 'human.json', reason: 'group_or_other_access' },
    { key: 'issuer_state_dir', file: 'oidc.sqlite', reason: 'group_or_other_access' },
  ]);
  assert.ok(!JSON.stringify(failures).includes(SECRET));
});

test('preflight covers the events state file, its lock and markers, and the notifier drop log with its rotated copy', async () => {
  const dir = await privateDir();
  const events = join(dir, 'events.json'), drops = join(dir, 'drops.jsonl');
  const config = { bridge_config: await file(join(dir, 'bridge.json'), 0o600), managed_supervisor_file: await file(join(dir, 'capability.json'), 0o600),
    revocation_file: await file(join(dir, 'revocation.json'), 0o600), events_enabled: true, events_state_path: events,
    session_notify: { enabled: true, secrets_file: await file(join(dir, 'notify-secrets.json'), 0o600), drop_log: drops } };
  const options = { configPath: await file(join(dir, 'mcp.json'), 0o600), sessionNotifyPaths };
  assert.deepEqual(privateFilePreflight(config, options), [], 'absent files are fine');
  const loose = [events, `${events}.lock`, `${events}.revoke`, `${events}.auth`, drops, `${drops}.1`];
  for (const path of loose) await file(path, 0o644);
  const reason = 'group_or_other_access';
  assert.deepEqual(privateFilePreflight(config, options), [
    { key: 'events_state_path', file: 'events.json', reason },
    { key: 'events_state_path', file: 'events.json.lock', reason },
    { key: 'events_state_path', file: 'events.json.revoke', reason },
    { key: 'events_state_path', file: 'events.json.auth', reason },
    { key: 'session_notify.drop_log', file: 'drops.jsonl', reason },
    { key: 'session_notify.drop_log', file: 'drops.jsonl.1', reason },
  ]);
  assert.deepEqual(privateFilePreflight({ ...config, events_enabled: false, session_notify: { ...config.session_notify, enabled: false } }, options), [],
    'files of a disabled feature are not checked');
  const { drop_log: _, ...defaults } = config.session_notify;
  await file(join(dir, 'session-notify-drops.jsonl'), 0o640);
  assert.deepEqual(privateFilePreflight({ ...config, events_enabled: false, session_notify: defaults }, options), [
    { key: 'session_notify.drop_log', file: 'session-notify-drops.jsonl', reason }], 'the default drop log is covered');
  const alerts = [];
  const health = createHealthReporter({ alert: event => alerts.push(`${event.recovered} ${event.subject}`) });
  reportPreflight(health, config, options);
  const subjects = ['events_state_path:events.json', 'events_state_path:events.json.lock', 'events_state_path:events.json.revoke',
    'events_state_path:events.json.auth', 'session_notify.drop_log:drops.jsonl', 'session_notify.drop_log:drops.jsonl.1'];
  assert.deepEqual(alerts.splice(0), subjects.map(subject => `false ${subject}`));
  for (const path of loose) await chmod(path, 0o600);
  reportPreflight(health, config, options); reportPreflight(health, config, options);
  assert.deepEqual(alerts, subjects.map(subject => `true ${subject}`), 'one recovery each');
});

test('health reporter: one log line and one alert per distinct failure, re-armed by recovery', () => {
  const logs = [], alerts = [];
  const health = createHealthReporter({ log: line => logs.push(line), alert: event => alerts.push(event), now: () => Date.UTC(2026, 11, 10) });
  assert.equal(health.report('tool_audit', 'unsafe_file'), true);
  assert.equal(health.report('tool_audit', 'unsafe_file'), false);
  assert.equal(health.report('tool_audit', 'write_failed'), true, 'a new reason is reported');
  assert.equal(health.report('private_file', 'group_or_other_access', 'bridge_config:workrelay-bridge.json'), true);
  assert.equal(health.report('not_a_check', 'x'), false);
  assert.equal(health.clear('tool_audit'), true);
  assert.equal(health.clear('tool_audit'), false);
  assert.equal(health.report('tool_audit', 'unsafe_file'), true, 'recurs after recovery');
  assert.deepEqual(logs, [
    'gateway health: check=tool_audit reason=unsafe_file',
    'gateway health: check=tool_audit reason=write_failed',
    'gateway health: check=private_file bridge_config:workrelay-bridge.json reason=group_or_other_access',
    'gateway health: check=tool_audit recovered',
    'gateway health: check=tool_audit reason=unsafe_file',
  ]);
  assert.equal(alerts.length, 5);
  assert.deepEqual(alerts.map(event => event.recovered), [false, false, false, true, false]);
  assert.equal(alerts[3].check, 'tool_audit');
  assert.equal(alerts[3].reason, 'write_failed');
  assert.match(alerts[3].summary, /recovered: tool_audit \(was write_failed\)/);
  assert.equal(alerts[2].type, 'workrelay.gateway.health');
  assert.equal(alerts[2].check, 'private_file');
  assert.equal(alerts[2].subject, 'bridge_config:workrelay-bridge.json');
  assert.equal(alerts[2].at, '2026-12-10T00:00:00.000Z');
  assert.match(alerts[2].event_id, /^evt_[a-f0-9]{24}$/);
});

test('tool audit reports write failures with closed reasons and recovers', async () => {
  const dir = await privateDir();
  const seen = [];
  const hooks = { onFailure: reason => seen.push(reason), onSuccess: () => seen.push('ok') };
  const shared = join(dir, 'shared'); await mkdir(shared); await chmod(shared, 0o755);
  assert.equal(createToolAudit({ path: join(shared, 'a.jsonl'), ...hooks }).record({ tool: 'workrelay_server_read' }), false);
  const loose = await file(join(dir, 'loose.jsonl'), 0o644, '');
  assert.equal(createToolAudit({ path: loose, ...hooks }).record({ tool: 'workrelay_server_read' }), false);
  await symlink(loose, join(dir, 'link.jsonl'));
  assert.equal(createToolAudit({ path: join(dir, 'link.jsonl'), ...hooks }).record({ tool: 'workrelay_server_read' }), false);
  assert.equal(createToolAudit({ path: join(dir, 'good.jsonl'), ...hooks }).record({ tool: 'workrelay_server_read' }), true);
  assert.deepEqual(seen, ['unsafe_directory', 'unsafe_file', 'unsafe_file', 'ok']);
  assert.equal(await readFile(loose, 'utf8'), '');
});

test('expiry watch reports store query failure and success', async () => {
  const seen = [];
  let fail = true;
  const watch = createExpiryWatch({ query: async () => { if (fail) throw Error('store ' + SECRET); return {}; }, warnSeconds: 3600, retryMs: 1, onQuery: ok => seen.push(ok) });
  assert.equal(await watch.check(), null);
  fail = false;
  assert.equal(await watch.check(), null);
  assert.deepEqual(seen, [false, true]);
});

test('gateway preflight and store check report through gateway health, without secret values', async () => {
  const dir = await privateDir();
  const bridge = await file(join(dir, 'workrelay-bridge.json'), 0o644);
  const stderr = [];
  const write = process.stderr.write;
  process.stderr.write = chunk => { stderr.push(String(chunk)); return true; };
  let gateway;
  try {
    gateway = createGateway({ public_origin: 'https://workrelay.example', issuer: 'https://issuer.example', jwks_uri: 'https://issuer.example/jwks',
      audience: 'https://workrelay.example/mcp', principal: 'person-1', owner: 'person-1', bridge_config: bridge, port: 1 },
    { testIssuer: true, privatePreflight: true, configPath: join(dir, 'mcp.json') });
  } finally { process.stderr.write = write; }
  assert.deepEqual(gateway.health.active().map(entry => `${entry.check} ${entry.subject} ${entry.reason}`).sort(), [
    'private_file bridge_config:workrelay-bridge.json group_or_other_access',
    'private_file config:mcp.json missing',
  ]);
  assert.ok(stderr.some(line => line.includes('gateway health: check=private_file bridge_config:workrelay-bridge.json reason=group_or_other_access')));
  assert.ok(!stderr.join('').includes(SECRET));
});

test('gateway entry point names a closed reason when the private config cannot be read', async () => {
  const dir = await privateDir();
  const config = await file(join(dir, 'mcp.json'), 0o644);
  const run = spawnSync(process.execPath, [MCP, config], { encoding: 'utf8', timeout: 20000 });
  assert.equal(run.status, 2);
  assert.match(run.stderr, /private MCP configuration unavailable: reason=config_group_or_other_access/);
  assert.ok(!run.stderr.includes(SECRET));
  assert.equal(configFailureReason(join(dir, 'absent.json')), 'config_missing');
});

test('health reporter: reasons that take turns alert once each until recovery', () => {
  const alerts = [];
  const health = createHealthReporter({ alert: event => alerts.push(`${event.reason}${event.recovered ? ' recovered' : ''}`) });
  for (let i = 0; i < 3; i++) for (const code of ['busy', 'timeout']) health.report('issuer_store', `expiry_query_failed:${code}`);
  assert.equal(health.active()[0].reason, 'expiry_query_failed:timeout', 'the latest reason is the current one');
  health.clear('issuer_store'); health.clear('issuer_store');
  assert.deepEqual(alerts, ['expiry_query_failed:busy', 'expiry_query_failed:timeout', 'expiry_query_failed:timeout recovered']);
});

test('preflight covers parent directories and gateway.log, and clears what was fixed', async () => {
  const dir = await privateDir();
  const issuer = join(dir, 'issuer'); await mkdir(issuer, { mode: 0o700 });
  for (const name of ['issuer.json', 'human.json']) await file(join(issuer, name), 0o600);
  const config = { bridge_config: await file(join(dir, 'bridge.json'), 0o600), managed_supervisor_file: await file(join(dir, 'capability.json'), 0o600),
    revocation_file: await file(join(dir, 'revocation.json'), 0o600), issuer_mode: 'self-hosted', issuer_state_dir: issuer };
  const options = { configPath: await file(join(dir, 'mcp.json'), 0o600) };
  assert.deepEqual(privateFilePreflight(config, options), [], 'an absent gateway.log is fine');
  await file(join(dir, 'gateway.log'), 0o644);
  await chmod(dir, 0o755); await chmod(issuer, 0o750);
  const parent = dir.split('/').at(-1);
  assert.deepEqual(privateFilePreflight(config, options), [
    { key: 'config', file: `${parent}/`, reason: 'dir_group_or_other_access' },
    { key: 'issuer_state_dir', file: 'issuer/', reason: 'dir_group_or_other_access' },
    { key: 'gateway_log', file: 'gateway.log', reason: 'group_or_other_access' },
  ]);
  const alerts = [];
  const health = createHealthReporter({ alert: event => alerts.push(`${event.recovered} ${event.subject}`) });
  health.report('tool_audit', 'write_failed');
  alerts.length = 0;
  reportPreflight(health, config, options); reportPreflight(health, config, options);
  assert.equal(alerts.length, 3, 'a repeated run does not alert again');
  await chmod(issuer, 0o700); await chmod(join(dir, 'gateway.log'), 0o600);
  reportPreflight(health, config, options);
  assert.deepEqual(alerts.slice(3).sort(), ['true gateway_log:gateway.log', 'true issuer_state_dir:issuer/']);
  assert.deepEqual(health.active().map(entry => entry.check), ['tool_audit', 'private_file'], 'other checks are untouched');
  await symlink(issuer, join(dir, 'alias'));
  assert.equal(privateDirReason(join(dir, 'alias')), 'dir_symlink');
  assert.equal(privateDirReason(options.configPath), 'dir_not_directory');
  assert.equal(privateDirReason(join(dir, 'absent')), null);
});

const until = async (condition, what, ms = 10000) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise(done => setTimeout(done, 20))) if (await condition()) return;
  assert.fail(`timed out: ${what}`);
};
const baseConfig = (dir, port) => ({ public_origin: 'https://workrelay.example', issuer: 'https://issuer.example', jwks_uri: 'https://issuer.example/jwks',
  audience: 'https://workrelay.example/mcp', principal: 'person-1', owner: 'person-1', bridge_config: join(dir, 'bridge.json'), port });

test('gateway re-runs the preflight on a timer and says once that no alert channel is configured', async t => {
  const dir = await privateDir();
  await file(join(dir, 'bridge.json'), 0o600); await file(join(dir, 'mcp.json'), 0o600);
  const lines = [], write = process.stderr.write;
  process.stderr.write = function (chunk, ...rest) { lines.push(String(chunk)); return write.call(this, chunk, ...rest); };
  t.after(() => { process.stderr.write = write; });
  const gateway = createGateway(baseConfig(dir, 1), { testIssuer: true, configPath: join(dir, 'mcp.json'), healthIntervalMs: 20 });
  await new Promise(resolve => gateway.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  assert.deepEqual(gateway.health.active(), []);
  assert.equal(lines.filter(line => /^\d{4}-\d\d-\d\dT[\d:.]+Z gateway health: no operator alert channel configured/.test(line)).length, 1);
  await chmod(dir, 0o755);
  await until(() => gateway.health.active().length === 1, 'directory failure seen while running');
  assert.equal(gateway.health.active()[0].reason, 'dir_group_or_other_access');
  await chmod(dir, 0o700);
  await until(() => gateway.health.active().length === 0, 'recovery seen while running');
  assert.equal(lines.filter(line => line.includes('recovered')).length, 1);
});

// A gateway with stubbed alert channels; health.report() triggers one alert.
async function alertGateway(t, extra, options = {}) {
  const dir = await privateDir();
  const lines = [], write = process.stderr.write;
  process.stderr.write = function (chunk, ...rest) { lines.push(String(chunk)); return write.call(this, chunk, ...rest); };
  t.after(() => { process.stderr.write = write; });
  const posts = [];
  const gateway = createGateway({ ...baseConfig(dir, 1), managed_supervisor_file: join(dir, 'capability.json'), ...extra }, { testIssuer: true,
    alertSleep: async () => {}, operatorAlertFetch: async (url, init) => { posts.push({ url, event: JSON.parse(init.body) }); return { status: 200 }; }, ...options });
  await new Promise(resolve => gateway.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  return { gateway, lines, posts };
}
const wideTarget = { managed_server: { server: 'http://127.0.0.1:9' }, session_notify: { enabled: true, default_targets: [{ name: 'ops', env: { url: 'WR_TEST_ALERT_URL' } }] } };

test('a failing default target is retried, then logged by name only', async t => {
  const url = 'https://alerts.example.com/SECRET-PATH', ids = [];
  const { gateway, lines } = await alertGateway(t, wideTarget, { notifyEnv: { WR_TEST_ALERT_URL: url },
    notifyTransport: async (_url, { headers }) => { ids.push(headers['X-Workrelay-Event-Id']); return { status: 503 }; } });
  gateway.health.report('tool_audit', 'write_failed');
  const lost = () => lines.filter(line => line.includes('operator alert not delivered'));
  await until(() => lost().length, 'undelivered line');
  assert.equal(ids.length, 3); assert.equal(new Set(ids).size, 1, 'same event_id on every attempt');
  assert.equal(lost().length, 1);
  assert.match(lost()[0], /^\S+Z operator alert not delivered: type=workrelay\.gateway\.health channel=target:ops reason=http_503 attempts=3\n$/);
  assert.doesNotMatch(lines.join(''), /SECRET-PATH/);
});

test('a default target gets a failure before its recovery, resolved when its turn comes', async t => {
  const notifyEnv = { WR_TEST_ALERT_URL: 'https://old.example.com/hook' }, sent = [];
  let release;
  const gate = new Promise(done => { release = done; });
  const { gateway } = await alertGateway(t, wideTarget, { notifyEnv, alertSleep: () => gate,
    notifyTransport: async (url, { body }) => { sent.push([new URL(url).hostname, JSON.parse(body).recovered]); return { status: sent.length === 1 ? 503 : 200 }; } });
  gateway.health.report('tool_audit', 'write_failed');
  gateway.health.clear('tool_audit');
  await until(() => sent.length, 'first attempt');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(sent.length, 1, 'the recovery waits for the failure');
  notifyEnv.WR_TEST_ALERT_URL = 'https://new.example.com/hook';
  release();
  await until(() => sent.length === 3, 'retry and recovery');
  assert.deepEqual(sent, [['old.example.com', false], ['old.example.com', false], ['new.example.com', true]]);
});

test('a default target: another check is not held behind retries, and a full queue keeps the last recovery', async t => {
  const sent = [];
  let release;
  const gate = new Promise(done => { release = done; });
  const { gateway, lines } = await alertGateway(t, wideTarget, { notifyEnv: { WR_TEST_ALERT_URL: 'https://alerts.example.com/hook' }, alertSleep: () => gate,
    notifyTransport: async (_url, { body }) => { const event = JSON.parse(body); sent.push([event.check, event.recovered]); return { status: sent.length === 1 ? 503 : 200 }; } });
  for (let n = 0; n < 9; n++) { gateway.health.report('tool_audit', 'write_failed'); gateway.health.clear('tool_audit'); }
  await until(() => sent.length, 'first attempt');
  gateway.health.report('issuer_store', 'expiry_query_failed:timeout');
  await until(() => sent.length === 2, 'the other check is sent during the retry wait');
  assert.deepEqual(sent, [['tool_audit', false], ['issuer_store', false]]);
  assert.deepEqual(lines.filter(line => line.includes('operator alert not delivered')).map(line => line.replace(/^\S+ /, '')),
    ['operator alert not delivered: type=workrelay.gateway.health channel=target:ops reason=queue_full attempts=0\n']);
  release();
  await until(() => sent.length === 19, 'retry and the 16 kept alerts');
  assert.deepEqual(sent.at(-1), ['tool_audit', true]);
});

test('operator_alerts replaces the operator_approvals channel for alerts only', async t => {
  const approvals = { enabled: true, directories: ['/work/dd'], notify_webhook_url: 'https://approvals.example.test/hook' };
  const alerts = { notify_webhook_url: 'https://alerts.example.test/hook' };
  const targeted = [];
  const both = await alertGateway(t, { operator_approvals: approvals, operator_alerts: alerts, ...wideTarget },
    { notifyEnv: { WR_TEST_ALERT_URL: 'https://target.example.com/hook' }, notifyTransport: async url => { targeted.push(String(url)); return { status: 200 }; } });
  both.gateway.health.report('tool_audit', 'write_failed');
  await until(() => both.posts.length && targeted.length, 'alert on both channels');
  assert.deepEqual(both.posts.map(post => post.url), [alerts.notify_webhook_url]);
  assert.deepEqual(targeted, ['https://target.example.com/hook'], 'default targets still get alerts');

  const fallback = await alertGateway(t, { operator_approvals: approvals });
  fallback.gateway.health.report('tool_audit', 'write_failed');
  await until(() => fallback.posts.length, 'alert over operator_approvals');
  assert.equal(fallback.posts[0].url, approvals.notify_webhook_url);

  const alone = await alertGateway(t, { managed_supervisor_file: undefined, operator_alerts: alerts });
  assert.equal(alone.lines.some(line => line.includes('no operator alert channel')), false);
  const none = await alertGateway(t, { operator_approvals: approvals, operator_alerts: {} });
  assert.equal(none.lines.filter(line => line.includes('no operator alert channel configured (operator_alerts or')).length, 1);
});

test('store failures keep their closed reason; timeout and spawn_failed are ours', async () => {
  const dir = await privateDir();
  const reasonOf = promise => promise.then(() => 'resolved', error => {
    assert.equal(error.message, 'private issuer storage unavailable');
    return error.reason;
  });
  const Adapter = createIssuerAdapter(dir);
  await new Adapter('Grant').find('g');
  await chmod(join(dir, 'issuer.sqlite'), 0o644);
  assert.equal(await reasonOf(issuerChainExpiry(dir)), 'file_not_private');
  await chmod(dir, 0o755);
  assert.equal(await reasonOf(issuerChainExpiry(dir)), 'dir_not_private');
  await chmod(dir, 0o700);
  assert.equal(await reasonOf(issuerChainExpiry(dir, join(dir, 'no-python'))), 'spawn_failed');
  const script = async (name, body) => file(join(dir, name), 0o700, `#!/bin/sh\n${body}\n`);
  assert.equal(await reasonOf(issuerChainExpiry(dir, await script('slow', 'exec sleep 20'), { killMs: 100 })), 'timeout');
  assert.equal(await reasonOf(issuerChainExpiry(dir, await script('odd', `echo '{"reason":"${SECRET}"}' >&2; exit 2`))), 'invalid');
  assert.equal(await reasonOf(issuerChainExpiry(dir, await script('garbled', 'echo nonsense'))), 'invalid');
});

test('expiry watch: one failure is retried quietly, two are reported with the reason, then it checks more often', async t => {
  const seen = [];
  let failures = 1, calls = 0;
  const watch = createExpiryWatch({ warnSeconds: 3600, retryMs: 1, intervalMs: 3600000, unhealthyIntervalMs: 5,
    query: async () => { calls++; if (failures-- > 0) throw Object.assign(Error(SECRET), { reason: 'busy' }); return {}; },
    onQuery: (ok, reason) => seen.push(ok ? 'ok' : reason) });
  t.after(() => watch.stop());
  await watch.check();
  assert.deepEqual([calls, seen], [2, ['ok']]);
  failures = 4; // both tries of the first check, then two of the frequent checks
  watch.start();
  await until(() => seen.length === 5, 'recovery at the unhealthy interval');
  assert.deepEqual(seen, ['ok', 'busy', 'busy', 'busy', 'ok']);
  const settled = calls;
  await new Promise(done => setTimeout(done, 60));
  assert.equal(calls, settled, 'healthy again: back to the long interval');
});

test('expiry watch: stop() ends a pending retry without reporting a failure', async () => {
  const seen = [];
  const watch = createExpiryWatch({ warnSeconds: 3600, retryMs: 60000, query: async () => { throw Error('down'); }, onQuery: ok => seen.push(ok) });
  const checking = watch.check();
  await new Promise(done => setTimeout(done, 10));
  watch.stop();
  assert.equal(await checking, null);
  assert.deepEqual(seen, []);
});

const HOUR = 3600, DAY = 24 * HOUR;
async function watchFixture() {
  const dir = await privateDir();
  const f = { dir, statePath: join(dir, 'expiry-watch.json'), sec: 1_800_000_000, answer: {}, alerts: [], logs: [], failing: false };
  // Each call is a new gateway process: only the state file is shared.
  f.boot = async () => {
    let first;
    const checked = new Promise(done => { first = done; });
    const watch = createExpiryWatch({ warnSeconds: 72 * HOUR, statePath: f.statePath, now: () => f.sec * 1000, retryMs: 1,
      query: async () => { if (f.failing) throw Error('down'); return f.answer; }, log: line => f.logs.push(line),
      alert: event => f.alerts.push(`${event.kind} ${event.band}`), onQuery: () => setImmediate(first) });
    watch.start();
    await checked;
    watch.stop();
    return watch;
  };
  f.chain = (chain, left, grant = 80 * DAY) => ({ chain, refresh_expires: f.sec + left, grant_expires: f.sec + grant });
  return f;
}
const GONE = { chain: null, refresh_expires: null, grant_expires: null };

test('expiry state: a restart does not repeat a band, and the file is private and holds metadata only', async () => {
  const f = await watchFixture();
  f.answer = f.chain('aa11', 48 * HOUR);
  await f.boot(); await f.boot();
  assert.deepEqual(f.alerts, ['refresh_chain 72h']);
  assert.equal((await stat(f.statePath)).mode & 0o777, 0o600);
  assert.deepEqual(JSON.parse(await readFile(f.statePath, 'utf8')), { version: 1, current: 'aa11',
    chains: [{ chain: 'aa11', band: 72 * HOUR, kind: 'refresh_chain', expires: f.sec + 48 * HOUR }] });
  f.sec += 30 * HOUR;
  await f.boot(); await f.boot();
  assert.deepEqual(f.alerts, ['refresh_chain 72h', 'refresh_chain 24h']);
  assert.deepEqual(await readdir(f.dir), ['expiry-watch.json'], 'no temporary files left');
});

test('expiry state: a chain that expired while the gateway was down is announced once', async () => {
  for (const left of [48 * HOUR, 10 * DAY]) { // already warned about, and still healthy at shutdown
    const f = await watchFixture();
    f.answer = f.chain('aa11', left);
    await f.boot();
    f.alerts.length = 0;
    f.sec += left + DAY; f.answer = GONE;
    await f.boot(); await f.boot();
    assert.deepEqual(f.alerts, ['refresh_chain expired'], `left=${left}`);
  }
});

test('expiry state: a healthy chain that was revoked or replaced is never called expired', async () => {
  const f = await watchFixture();
  f.answer = f.chain('aa11', 10 * DAY);
  await f.boot();
  f.answer = GONE; // revoked with days left
  await f.boot();
  f.sec += 20 * DAY;
  await f.boot();
  f.answer = f.chain('bb22', 10 * DAY);
  await f.boot();
  f.sec += 11 * DAY; f.answer = f.chain('cc33', 14 * DAY); // re-authorized while we were down
  await f.boot();
  assert.deepEqual(f.alerts, []);
});

test('expiry watch: a chain announced as expired and then renewed inside the window is warned about again', async () => {
  const f = await watchFixture(), expires = f.sec + 48 * HOUR;
  f.answer = { chain: 'aa11', refresh_expires: expires, grant_expires: expires };
  await f.boot();
  f.sec = expires + HOUR; // still listed, but past its expiry
  await f.boot(); await f.boot();
  assert.deepEqual(f.alerts, ['refresh_chain 72h', 'refresh_chain expired']);
  f.alerts.length = 0;
  const renewed = f.sec + 40 * HOUR;
  f.answer = { chain: 'aa11', refresh_expires: renewed, grant_expires: renewed };
  await f.boot(); await f.boot();
  assert.deepEqual(f.alerts, ['refresh_chain 72h'], 'valid again: the current band, once');
  for (const left of [20 * HOUR, HOUR / 2, 0]) { f.sec = renewed - left; await f.boot(); await f.boot(); }
  assert.deepEqual(f.alerts, ['refresh_chain 72h', 'refresh_chain 24h', 'refresh_chain 1h', 'refresh_chain expired']);
});

test('expiry watch: two live chains taking turns as the head alert once each per band', async () => {
  const f = await watchFixture();
  for (let turn = 0; turn < 6; turn++) {
    f.answer = turn % 2 ? f.chain('aa11', 48 * HOUR) : f.chain('bb22', 40 * HOUR);
    await f.boot();
  }
  assert.equal(f.alerts.length, 2, String(f.alerts));
});

test('expiry state: unsafe or damaged files are not trusted, and a directory repaired later still counts', async () => {
  const f = await watchFixture();
  f.answer = f.chain('aa11', 48 * HOUR);
  await f.boot();
  f.alerts.length = 0;
  // Restored as 755: the store query fails too. Fixed while the gateway runs.
  await chmod(f.dir, 0o755);
  f.failing = true;
  const watch = createExpiryWatch({ warnSeconds: 72 * HOUR, statePath: f.statePath, now: () => f.sec * 1000, retryMs: 1, intervalMs: 5,
    query: async () => { if (f.failing) throw Error('down'); return f.answer; }, alert: event => f.alerts.push(event.band),
    onQuery: ok => { f.last = ok; } });
  watch.start();
  await until(() => f.last === false, 'failure');
  await chmod(f.dir, 0o700); f.failing = false;
  await until(() => f.last === true, 'recovery');
  watch.stop();
  assert.deepEqual(f.alerts, [], 'the band announced before the restore is remembered');
  for (const body of ['{', '[]', '{"version":1,"chains":[{"chain":"../x","band":null,"kind":"grant","expires":1}],"current":"../x"}']) {
    await file(f.statePath, 0o600, body);
    f.alerts.length = 0;
    await f.boot();
    assert.deepEqual(f.alerts, ['refresh_chain 72h'], body);
  }
});

test('exit handlers save the notifier state, log one line without error text and exit', async () => {
  const run = async (event, args, notifier, options) => {
    const proc = new EventEmitter(), lines = [];
    const exited = new Promise(resolve => { proc.exit = resolve; });
    let stopped = 0;
    installExitHandlers({ expiryWatch: { stop: () => { stopped++; } }, sessionNotifier: notifier }, { proc, log: line => lines.push(line), ...options });
    proc.emit(event, ...args); proc.emit('SIGTERM');
    const status = await exited;
    assert.equal(stopped, 1);
    assert.equal(lines.length, 1);
    return [status, lines[0]];
  };
  let saved = 0;
  assert.deepEqual(await run('SIGTERM', [], { flush: async () => { saved++; } }), [143, 'gateway exit: signal=SIGTERM notifier_state=flushed']);
  assert.deepEqual(await run('SIGINT', [], { flush: () => { saved++; return 'flushed'; } }), [130, 'gateway exit: signal=SIGINT notifier_state=flushed']);
  assert.equal(saved, 2);
  for (const outcome of ['blocked', 'failed', 'nothing_to_save'])
    assert.deepEqual(await run('SIGTERM', [], { flush: () => outcome }), [143, `gateway exit: signal=SIGTERM notifier_state=${outcome}`]);
  assert.deepEqual(await run('SIGTERM', [], undefined), [143, 'gateway exit: signal=SIGTERM notifier_state=none']);
  assert.match((await run('SIGTERM', [], { flush: () => new Promise(() => {}) }, { flushMs: 10 }))[1], /notifier_state=timeout$/);
  assert.match((await run('SIGTERM', [], { flush: () => { throw Error(SECRET); } }))[1], /notifier_state=failed$/);
  const [status, line] = await run('uncaughtException', [Object.assign(TypeError(SECRET), { code: 'EADDRINUSE' }), 'uncaughtException'], undefined);
  assert.equal(status, 1);
  assert.match(line, /^gateway exit: uncaughtException error=TypeError code=EADDRINUSE at=test_gateway_health\.mjs:\d+/);
  assert.ok(!line.includes(SECRET) && !line.includes('/'));
  assert.match((await run('uncaughtException', ['text', 'unhandledRejection'], undefined))[1], /unhandledRejection error=unknown code=none at=unknown/);
});

test('gateway process: SIGTERM and a taken port both leave a timestamped exit line', async t => {
  const dir = await privateDir();
  await file(join(dir, 'bridge.json'), 0o600);
  const holder = (await import('node:net')).createServer().listen(0, '127.0.0.1');
  await new Promise(done => holder.once('listening', done));
  const { port } = holder.address();
  await file(join(dir, 'mcp.json'), 0o600, JSON.stringify(baseConfig(dir, port)));
  const start = () => {
    const child = spawn(process.execPath, [MCP, join(dir, 'mcp.json')], { stdio: ['ignore', 'ignore', 'pipe'] });
    t.after(() => child.kill('SIGKILL'));
    const run = { child, text: '', exit: new Promise(done => child.once('close', code => done(code))) };
    child.stderr.on('data', chunk => { run.text += chunk; });
    return run;
  };
  const refused = start();
  assert.equal(await refused.exit, 1);
  assert.match(refused.text, /^\d{4}-\S+Z gateway exit: uncaughtException error=Error code=EADDRINUSE /m);
  await new Promise(done => holder.close(done));
  const running = start();
  await until(() => running.text.includes('no operator alert channel'), 'listening', 60000);
  running.child.kill('SIGTERM');
  assert.equal(await running.exit, 143);
  assert.match(running.text, /^\d{4}-\S+Z gateway exit: signal=SIGTERM notifier_state=none$/m);
});
