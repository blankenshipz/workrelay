import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, chmod, symlink, link, readFile } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { privateTmpdir as tmpdir } from './support/private_tmp.mjs';
import { privateFileReason, privateFilePreflight, createHealthReporter, configFailureReason } from '../src/workrelay/gateway_health.mjs';
import { createToolAudit } from '../src/workrelay/tool_audit.mjs';
import { createExpiryWatch } from '../src/workrelay/issuer_expiry.mjs';
import { createGateway } from '../src/workrelay/mcp.mjs';

const SECRET = 'SECRET-VALUE-never-logged';
const MCP = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'workrelay', 'mcp.mjs');
const privateDir = async () => { const dir = await mkdtemp(join(tmpdir(), 'wr-health-')); await chmod(dir, 0o700); return dir; };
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
  assert.equal(alerts.length, 4);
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
  const watch = createExpiryWatch({ query: async () => { if (fail) throw Error('store ' + SECRET); return {}; }, warnSeconds: 3600, onQuery: ok => seen.push(ok) });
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
