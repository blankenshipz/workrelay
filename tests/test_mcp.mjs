import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest } from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import { SignJWT, exportJWK } from 'jose';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createGateway, validateConfig } from '../src/workrelay/mcp.mjs';

const listen = server => new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const close = server => new Promise(resolve => server.close(resolve));
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...await exportJWK(publicKey), kid: 'test-key', alg: 'RS256', use: 'sig' };

test('preapproval observation config requires exact explicit public-proxy opt-in', () => {
  const config = { issuer_mode: 'self-hosted', issuer_exposure: 'public-proxy',
    public_origin: 'https://workrelay.example', audience: 'https://workrelay.example/mcp',
    issuer_state_dir: '/synthetic-private', revocation_file: '/synthetic-private/revocations',
    issuer_public_proxy: { origin: 'https://workrelay.example', acknowledge_tls_terminator_and_loopback_exclusivity: true },
    principal: 'person1', owner: 'person1', bridge_config: '/synthetic-private/bridge', port: 12345,
    clientRegistration: 'chatgpt-cimd', issuer_preapprove_chatgpt: true };
  assert.equal(validateConfig(config).issuer_preapproval_observation, undefined);
  const option = { enabled: true, arm_file: '/synthetic-private/preapproval-next.arm' };
  assert.deepEqual(validateConfig({ ...config, issuer_preapproval_observation: option }).issuer_preapproval_observation, option);
  for (const bad of [null, false, { ...option, enabled: false }, { ...option, arm_file: '/wrong' }])
    assert.throws(() => validateConfig({ ...config, issuer_preapproval_observation: bad }), /preapproval observation/);
  assert.throws(() => validateConfig({ ...config, issuer_preapprove_chatgpt: false, issuer_preapproval_observation: option }), /preapproval observation/);
});

test('signed OAuth JWT, strict boundary, and real MCP2 client handshake/tools', async () => {
  const issuerServer = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  await listen(issuerServer);
  const issuer = `http://127.0.0.1:${issuerServer.address().port}`;
  const portServer = createServer();
  await listen(portServer);
  const port = portServer.address().port;
  await close(portServer);
  const config = { public_origin: 'https://workrelay.example', issuer, jwks_uri: `${issuer}/jwks`,
    audience: 'https://workrelay.example/mcp', principal: 'person-1', owner: 'person-1',
    bridge_config: '/nonexistent-private-config', port };
  assert.throws(() => validateConfig(config), /canonical HTTPS/);
  assert.throws(() => validateConfig({ ...config, principal: '' }, { testIssuer: true }));
  let invoked = 0;
  const gateway = createGateway(config, { testIssuer: true, invoke: async (_config, command, input) => {
    invoked++;
    assert.equal(input.owner, undefined);
    if (command === 'enrolled_result') return input.grant_id === 'grant_' + 'a'.repeat(32) ?
      { grant_id: input.grant_id, access: 'enrolled_read_only', capabilities: ['read'], owner: 'person-1' } :
      { error: 'enrollment missing or revoked' };
    return { command, key: input.key, phase: 'running' };
  } });
  await new Promise(resolve => gateway.listen(port, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${gateway.address().port}`;
  // This test allocates port 0; request Host must match configured canonical local port.
  const url = `${base}/mcp`;
  const token = async (overrides = {}) => new SignJWT({ scope: 'workrelay:tasks', ...overrides })
    .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
    .setIssuer(issuer).setAudience(config.audience).setSubject(overrides.sub ?? 'person-1')
    .setIssuedAt().setExpirationTime(overrides.exp ?? '5m').sign(privateKey);
  const request = async (jwt, headers = {}, path = '/mcp', method = 'tools/list', params = {}) => fetch(base + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${jwt}`,
      'MCP-Protocol-Version': '2025-11-25', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  try {
    const metadata = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
    assert.equal(metadata.status, 200);
    assert.deepEqual((await metadata.json()).authorization_servers, [issuer]);
    const missing = await fetch(url, { method: 'POST' });
    assert.equal(missing.status, 401);
    assert.match(missing.headers.get('www-authenticate'), /resource_metadata=/);
    assert.equal((await request(await token({ sub: 'other' }))).status, 403);
    assert.equal((await request(await token({ scope: 'wrong' }))).status, 403);
    assert.equal((await request(await token({ exp: 1 }))).status, 401);
    const alien = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const forged = await new SignJWT({ scope: 'workrelay:tasks' }).setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(issuer).setAudience(config.audience).setSubject('person-1')
      .setIssuedAt().setExpirationTime('5m').sign(alien.privateKey);
    assert.equal((await request(forged)).status, 401);
    const wrongAudience = await new SignJWT({ scope: 'workrelay:tasks' }).setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(issuer).setAudience('different-resource').setSubject('person-1')
      .setIssuedAt().setExpirationTime('5m').sign(privateKey);
    assert.equal((await request(wrongAudience)).status, 401);
    const wrongHost = await new Promise((resolve, reject) => {
      const req = httpRequest(url, { method: 'POST', headers: { Host: 'evil.example' } }, res => {
        res.resume(); res.on('end', () => resolve(res.statusCode));
      });
      req.on('error', reject); req.end();
    });
    assert.equal(wrongHost, 400);
    assert.equal((await request(await token(), { Origin: 'https://evil.example' })).status, 400);
    assert.equal((await request(await token(), { 'X-Forwarded-Host': 'evil.example' })).status, 400);
    assert.equal((await request(await token(), { 'X-Forwarded-Proto': 'https' })).status, 200,
      'external issuer retains its existing forwarded-proto handling');
    assert.equal((await request(await token(), { 'X-Forwarded-Proto': 'http' })).status, 400);
    const oversizedToken = await token();
    const oversized = await new Promise((resolve, reject) => {
      const req = httpRequest(url, { method: 'POST', headers: {
        Authorization: `Bearer ${oversizedToken}`, 'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream', 'Transfer-Encoding': 'chunked',
      } }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
      req.on('error', reject);
      req.write('x'.repeat(60000));
      req.end('x'.repeat(60000));
    });
    assert.equal(oversized, 413);
    assert.equal(invoked, 0);
    const transport = new StreamableHTTPClientTransport(new URL(url), { authProvider: { token: async () => token() } });
    const client = new Client({ name: 'workrelay-local-test', version: '1.0.0' });
    await client.connect(transport);
    const tools = await client.listTools();
    assert.deepEqual(tools.tools.map(tool => tool.name).sort(),
      ['workrelay_cancel', 'workrelay_discover', 'workrelay_enrolled_result', 'workrelay_profile', 'workrelay_respond', 'workrelay_result', 'workrelay_start', 'workrelay_status']);
    const discovery = tools.tools.find(tool => tool.name === 'workrelay_discover');
    assert.equal(discovery.annotations.readOnlyHint, true);
    assert.deepEqual(discovery.inputSchema.required ?? [], []);
    assert.match(discovery.description, /No IDs required/);
    assert.equal((await client.callTool({ name: 'workrelay_discover', arguments: {} })).structuredContent.command, 'discover');
    for (const args of [{ owner: 'other' }, { limit: 51 }, { offset: -1 }])
      assert.equal((await client.callTool({ name: 'workrelay_discover', arguments: args })).isError, true);
    assert.equal((await request(await token({ sub: 'other' }), {}, '/mcp', 'tools/call',
      { name: 'workrelay_discover', arguments: {} })).status, 403);
    assert.equal(tools.tools.find(tool => tool.name === 'workrelay_enrolled_result').annotations.readOnlyHint, true);
    const result = await client.callTool({ name: 'workrelay_status', arguments: { key: 'task1' } });
    assert.equal(result.structuredContent.key, 'task1');
    const final = await client.callTool({ name: 'workrelay_result', arguments: { key: 'task1' } });
    assert.equal(final.structuredContent.command, 'result');
    const grant = 'grant_' + 'a'.repeat(32);
    const enrolled = await client.callTool({ name: 'workrelay_enrolled_result', arguments: { grant_id: grant } });
    assert.equal(enrolled.structuredContent.access, 'enrolled_read_only');
    assert.equal(enrolled.structuredContent.grant_id, grant);
    const revoked = await client.callTool({ name: 'workrelay_enrolled_result', arguments: { grant_id: 'grant_' + 'f'.repeat(32) } });
    assert.equal(revoked.isError, true);
    assert.equal((await request(await token({ sub: 'other' }), {}, '/mcp', 'tools/call',
      { name: 'workrelay_enrolled_result', arguments: { grant_id: grant } })).status, 403);
    const forgedGrant = await client.callTool({ name: 'workrelay_enrolled_result', arguments: { grant_id: 'ses_bridge_' + 'a'.repeat(32) } });
    assert.equal(forgedGrant.isError, true);
    const extraOwner = await client.callTool({ name: 'workrelay_enrolled_result', arguments: { grant_id: grant, owner: 'other' } });
    assert.equal(extraOwner.isError, true);
    assert.equal(invoked, 5);
    const rejected = await client.callTool({ name: 'workrelay_start', arguments: { key: 'task2', text: 'hi', owner: 'other' } });
    assert.equal(rejected.isError, true);
    assert.equal(invoked, 5);
    await client.close();
  } finally { await close(gateway); await close(issuerServer); }
});

test('SDK SSE streams incrementally, aborts on client disconnect, and bounds output', async () => {
  const issuerServer = createServer((_, res) => res.end(JSON.stringify({ keys: [jwk] })));
  await listen(issuerServer);
  const reserve = createServer();
  await listen(reserve);
  const port = reserve.address().port;
  await close(reserve);
  const issuer = `http://127.0.0.1:${issuerServer.address().port}`;
  const config = { public_origin: 'https://workrelay.example', issuer, jwks_uri: `${issuer}/jwks`,
    audience: 'https://workrelay.example/mcp', principal: 'person-1', owner: 'person-1',
    bridge_config: '/nonexistent-private', port };
  let aborted = false;
  let big = false;
  const sdkHandler = { fetch: async request => big ? new Response(new ReadableStream({
    start(controller) { controller.enqueue(Buffer.alloc(2_100_000)); controller.close(); },
  }), { headers: { 'Content-Type': 'application/json' } }) : new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('data: first\n\n'));
      request.signal.addEventListener('abort', () => { aborted = true; controller.close(); });
    },
  }), { headers: { 'Content-Type': 'text/event-stream' } }) };
  const gateway = createGateway(config, { testIssuer: true, sdkHandler });
  await new Promise(resolve => gateway.listen(port, '127.0.0.1', resolve));
  const token = await new SignJWT({ scope: 'workrelay:tasks' }).setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
    .setIssuer(issuer).setAudience(config.audience).setSubject('person-1')
    .setIssuedAt().setExpirationTime('5m').sign(privateKey);
  const url = `http://127.0.0.1:${port}/mcp`;
  try {
    const controller = new AbortController();
    const stream = await fetch(url, { method: 'GET', signal: controller.signal,
      headers: { Authorization: `Bearer ${token}`, Accept: 'text/event-stream' } });
    assert.equal(stream.status, 200);
    const reader = stream.body.getReader();
    assert.match(new TextDecoder().decode((await reader.read()).value), /data: first/);
    controller.abort();
    await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(aborted, true);
    big = true;
    await assert.rejects(async () => {
      const response = await fetch(url, { method: 'GET', headers: { Authorization: `Bearer ${token}` } });
      await response.arrayBuffer();
    });
  } finally { await close(gateway); await close(issuerServer); }
});

// 0.5.0: read `since` cursor and the blocking wait loop.
import { readRevision, unchangedRead, waitForSessionEvent, waitViewFromRead, WAIT_MAX_SECONDS, AGENT_WARNING } from '../src/workrelay/mcp.mjs';

test('read revision ignores message context and yields a compact unchanged result', () => {
  const base = { session_id: 'ses_a', aggregate_status: 'running', pending_permissions: { count: 0, items: [] } };
  assert.equal(readRevision({ ...base, context: { page: 1 } }), readRevision({ ...base, context: { page: 2 } }));
  assert.notEqual(readRevision(base), readRevision({ ...base, aggregate_status: 'idle' }));
  assert.match(readRevision(base), /^rev_[a-f0-9]{24}$/);
  const unchanged = unchangedRead('ses_a', readRevision(base));
  assert.equal(unchanged.status, 'unchanged'); assert.ok(unchanged.retry_after_seconds > 0);
  assert.match(AGENT_WARNING, /agent/);
});

test('waitForSessionEvent returns the event, or times out within the 50 s cap', async () => {
  let clock = 0;
  const now = () => clock, sleep = async ms => { clock += ms; };
  const running = { session_id: 'ses_a', aggregate_status: 'running', runtime_status: 'running', children: { running_count: 1, items: [] }, pending_permissions: { items: [] } };
  const done = { ...running, aggregate_status: 'idle', runtime_status: 'succeeded', children: { running_count: 0, items: [] }, task_outcome: { status: 'completed', verification: 'harness_self_reported' } };
  const reads = [running, running, done];
  const finished = await waitForSessionEvent(async () => reads.shift() ?? done, { sessionID: 'ses_a', now, sleep });
  assert.equal(finished.status, 'event'); assert.equal(finished.event, 'finished'); assert.equal(finished.task.status, 'completed');
  clock = 0;
  const timeout = await waitForSessionEvent(async () => running, { sessionID: 'ses_a', timeoutSeconds: 999, now, sleep });
  assert.equal(timeout.status, 'timeout'); assert.ok(timeout.waited_seconds <= WAIT_MAX_SECONDS); assert.ok(timeout.retry_after_seconds > 0);
  const view = waitViewFromRead({ ...running, children: { running_count: 0, items: [{ session_id: 'ses_c', status: 'failed' }] } });
  assert.deepEqual(view.failed_children, ['ses_c']);
});

// 0.6.0 (Fable M1/M2/M4/M5)
test('read revision changes on a new turn with the same status (activity marker)', () => {
  const base = { session_id: 'ses_a', aggregate_status: 'idle', runtime_status: 'idle', last_activity_at: 1000 };
  assert.notEqual(readRevision(base), readRevision({ ...base, last_activity_at: 2000 }));
  assert.equal(waitViewFromRead({ ...base, idle_at: 5 }).idle_at, 5);
  assert.equal(waitViewFromRead(base).last_activity_at, 1000);
});

test('wait: stalled is reachable from the read activity marker', async () => {
  let clock = 20 * 60_000;
  const now = () => clock, sleep = async ms => { clock += ms; };
  const busy = { session_id: 'ses_a', aggregate_status: 'running', runtime_status: 'running', last_activity_at: 1,
    children: { running_count: 1, items: [] }, pending_permissions: { items: [] } };
  const out = await waitForSessionEvent(async () => busy, { sessionID: 'ses_a', now, sleep });
  assert.equal(out.event, 'stalled');
  assert.ok(out.idle_minutes >= 10);
});

test('wait: tool_stall_minutes sets the hung-tool limit of the wait path', async () => {
  const at = 20 * 60_000;
  const busy = { session_id: 'ses_a', aggregate_status: 'running', runtime_status: 'running', last_activity_at: 1, tool_running: true,
    children: { running_count: 1, items: [] }, pending_permissions: { items: [] } };
  const wait = async toolStallMs => { let clock = at; return waitForSessionEvent(async () => busy, { sessionID: 'ses_a', toolStallMs, now: () => clock, sleep: async ms => { clock += ms; } }); };
  assert.equal((await wait(undefined)).status, 'timeout', 'default 30 minutes');
  const out = await wait(15 * 60_000);
  assert.equal(out.event, 'stalled'); assert.equal(out.tool_running, true);
});

test('wait: a slow read returns the timeout result inside the budget; read errors are tolerated twice', async () => {
  const started = Date.now();
  const slow = await waitForSessionEvent(() => new Promise(() => {}), { sessionID: 'ses_a', timeoutSeconds: 1 });
  assert.equal(slow.status, 'timeout');
  assert.ok(Date.now() - started < 3000);
  let clock = 0, calls = 0;
  const now = () => clock, sleep = async ms => { clock += ms; };
  const done = { session_id: 'ses_a', aggregate_status: 'idle', runtime_status: 'succeeded', children: { running_count: 0, items: [] }, pending_permissions: { items: [] } };
  const flaky = await waitForSessionEvent(async () => { calls++; if (calls <= 2) throw Error('read failed'); return done; },
    { sessionID: 'ses_a', now, sleep, intervalMs: 10 });
  assert.equal(flaky.event, 'finished');
  calls = 0;
  await assert.rejects(waitForSessionEvent(async () => { calls++; throw Error('down'); }, { sessionID: 'ses_a', now, sleep, intervalMs: 10 }));
  assert.equal(calls, 3);
});

test('wait: with `after`, an idle root from the previous run is not reported finished', async () => {
  let clock = 1_000_000;
  const now = () => clock, sleep = async ms => { clock += ms; };
  const stale = { session_id: 'ses_a', aggregate_status: 'idle', runtime_status: 'idle', idle_at: 900_000,
    children: { running_count: 0, items: [] }, pending_permissions: { items: [] } };
  const out = await waitForSessionEvent(async () => stale, { sessionID: 'ses_a', now, sleep, timeoutSeconds: 20, after: 950_000 });
  assert.equal(out.status, 'timeout');
  clock = 1_000_000;
  const reads = [stale, stale, { ...stale, idle_at: 1_000_500 }];
  const finished = await waitForSessionEvent(async () => reads.shift() ?? reads.at(-1) ?? { ...stale, idle_at: 1_000_500 },
    { sessionID: 'ses_a', now, sleep, timeoutSeconds: 40, after: 950_000 });
  assert.equal(finished.event, 'finished');
  assert.ok(finished.waited_seconds >= 20, 'a fresh idle is confirmed for 20 s first (M2)');
  clock = 1_000_000;
  const legacy = await waitForSessionEvent(async () => stale, { sessionID: 'ses_a', now, sleep, timeoutSeconds: 20 });
  assert.equal(legacy.event, 'finished', 'without after, the 5 s grace still applies');
});
