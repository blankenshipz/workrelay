// H1: sliding refresh-chain lifetime with an absolute cap, grant TTL, and the
// pre-expiry operator warning. Fake clock throughout; no real config or tokens.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { createUnexposedIssuerPolicy, tokenLifetime, refreshTokenTTL, renewGrantExpiry,
  TOKEN_LIFETIME_DEFAULTS } from '../src/workrelay/issuer_policy.mjs';
import { createExpiryWatch } from '../src/workrelay/issuer_expiry.mjs';
import { createOperatorAlert, deliverWithRetry, alertQueue, alertStream } from '../src/workrelay/permission_notify.mjs';
import { TLS_CERT_FAILURE_REASONS } from '../src/workrelay/events.mjs';
import { postNotifyEvent } from '../src/workrelay/session_notify.mjs';
import { validateConfig } from '../src/workrelay/mcp.mjs';

const DAY = 86400;

test('token lifetime settings: defaults, bounds and warning inside the sliding window', () => {
  assert.deepEqual(TOKEN_LIFETIME_DEFAULTS, { refresh_days: 14, absolute_days: 90, warn_hours: 72 });
  assert.deepEqual({ ...tokenLifetime() }, { refreshSeconds: 14 * DAY, absoluteSeconds: 90 * DAY, warnSeconds: 72 * 3600 });
  assert.equal(tokenLifetime({ absolute_days: 30 }).absoluteSeconds, 30 * DAY);
  for (const bad of [{ refresh_days: 0 }, { absolute_days: 7 }, { absolute_days: 366 }, { warn_hours: 0 },
    { warn_hours: 14 * 24 }, { refresh_days: 2, warn_hours: 72 }, { other: 1 }, { refresh_days: '14' }, []])
    assert.throws(() => tokenLifetime(bad), /invalid issuer token lifetime/, JSON.stringify(bad));
});

test('refresh TTL slides per rotation, bounded by the absolute cap and the grant', () => {
  const life = tokenLifetime();
  const now = 2_000_000_000;
  assert.equal(refreshTokenTTL({}, { iiat: now }, life, now), 14 * DAY);
  // 13 days into a chain the default provider would give 1 day; we give 14.
  assert.equal(refreshTokenTTL({}, { iiat: now - 13 * DAY }, life, now), 14 * DAY);
  assert.equal(refreshTokenTTL({}, { iiat: now - 80 * DAY }, life, now), 10 * DAY);
  assert.equal(refreshTokenTTL({}, { iiat: now - 95 * DAY }, life, now), 1);
  const ctx = { oidc: { entities: { Grant: { exp: now + 2 * DAY } } } };
  assert.equal(refreshTokenTTL(ctx, { iiat: now }, life, now), 2 * DAY);
  // Future/missing iiat counts from now.
  assert.equal(refreshTokenTTL({}, { iiat: now + 50 }, life, now), 14 * DAY);
  assert.equal(refreshTokenTTL({}, {}, life, now), 14 * DAY);
  const grant = { exp: now + DAY };
  renewGrantExpiry(grant, life, now);
  assert.equal(grant.exp, now + 90 * DAY);
  renewGrantExpiry(grant, undefined, now + 5);
  assert.equal(grant.exp, now + 90 * DAY);
});

test('self-hosted config accepts issuer_token_lifetime and rejects it elsewhere', () => {
  const base = { issuer_mode: 'self-hosted', issuer_exposure: 'local-only', issuer_state_dir: '/private/issuer',
    public_origin: 'https://issuer.example.test', audience: 'https://issuer.example.test/mcp', principal: 'person',
    owner: 'owner', bridge_config: '/private/bridge.json', port: 49380 };
  assert.doesNotThrow(() => validateConfig({ ...base, issuer_token_lifetime: { absolute_days: 60 } }));
  assert.throws(() => validateConfig({ ...base, issuer_token_lifetime: { absolute_days: 3 } }), /lifetime/);
  const external = { ...base, issuer_mode: 'external', issuer: 'https://issuer.example.test', jwks_uri: 'https://issuer.example.test/jwks' };
  delete external.issuer_exposure;
  assert.throws(() => validateConfig({ ...external, issuer_token_lifetime: {} }), /self-hosted/);
});

// In-memory adapter whose expiry follows the (fake) Date.now.
function memoryAdapter(store) {
  return class MemoryAdapter {
    constructor(model) { this.model = model; }
    key(id) { return `${this.model}:${id}`; }
    async upsert(id, payload, expiresIn) { store.set(this.key(id), { payload: structuredClone(payload), expiresIn, expiresAt: expiresIn ? Date.now() + expiresIn * 1000 : Infinity }); }
    async find(id) { const row = store.get(this.key(id)); return row && row.expiresAt > Date.now() ? structuredClone(row.payload) : undefined; }
    async findByUid() { return undefined; }
    async findByUserCode() { return undefined; }
    async consume(id) { const row = store.get(this.key(id)); if (row) row.payload.consumed = Math.floor(Date.now() / 1000); }
    async destroy(id) { store.delete(this.key(id)); }
    async revokeByGrantId(grantId) { for (const [key, row] of store) if (row.payload.grantId === grantId) store.delete(key); }
  };
}

test('actual provider: a refreshing chain slides past 14 days and stops at the absolute cap', async t => {
  // Frozen between steps: a ticking clock could cross a second mid-test and make
  // the capped lifetimes one second shorter.
  const realNow = Date.now, start = realNow();
  let offset = 0;
  Date.now = () => start + offset;
  t.after(() => { Date.now = realNow; });
  const store = new Map();
  const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
  const issuer = 'https://issuer.example.test', resource = `${issuer}/mcp`, clientId = 'approved-client';
  const redirect = 'https://client.example.test/callback';
  const provider = createUnexposedIssuerPolicy({ origin: issuer, principal: 'person1',
    jwks: { keys: [{ ...key, kid: 'lifetime-test', alg: 'RS256', use: 'sig' }] },
    cookieKeys: [randomBytes(32).toString('base64url')], clientId, redirectUris: [redirect],
    adapter: memoryAdapter(store), tokenLifetime: { refresh_days: 14, absolute_days: 40 },
    findAccount: async (_ctx, id) => ({ accountId: id, claims: async () => ({ sub: id }) }) });
  provider.on('server_error', () => {});
  const server = createServer(provider.callback());
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const tokenEndpoint = `http://127.0.0.1:${server.address().port}/token`;
  const client = await provider.Client.find(clientId);
  const verifier = randomBytes(32).toString('base64url');
  const grant = new provider.Grant({ accountId: 'person1', clientId });
  grant.addResourceScope(resource, 'workrelay:tasks');
  const grantId = await grant.save();
  assert.equal(store.get(`Grant:${grantId}`).expiresIn, 40 * DAY, 'grant lives for the absolute cap');
  const code = await new provider.AuthorizationCode({ client, accountId: 'person1', grantId,
    codeChallenge: createHash('sha256').update(verifier).digest('base64url'), codeChallengeMethod: 'S256',
    redirectUri: redirect, resource, scope: 'workrelay:tasks', claims: {} }).save();
  const post = async fields => {
    const response = await fetch(tokenEndpoint, { method: 'POST', body: new URLSearchParams({ client_id: clientId, resource, ...fields }) });
    return { status: response.status, body: await response.json() };
  };
  const first = await post({ grant_type: 'authorization_code', code, redirect_uri: redirect, code_verifier: verifier });
  assert.equal(first.status, 200);
  const storedTTL = () => [...store.entries()].filter(([k, row]) => k.startsWith('RefreshToken:') && !row.payload.consumed)
    .map(([, row]) => row.expiresIn);
  assert.deepEqual(storedTTL(), [14 * DAY]);
  let refresh = first.body.refresh_token;
  // Rotate every 10 days: each rotation gets a fresh 14-day window (the
  // provider default would have shrunk it to 4 days and died at day 14).
  for (const [day, expected] of [[10, 14], [20, 14], [30, 10], [39, 1]]) {
    offset = day * DAY * 1000;
    const next = await post({ grant_type: 'refresh_token', refresh_token: refresh });
    assert.equal(next.status, 200, `refresh on day ${day}`);
    refresh = next.body.refresh_token;
    assert.deepEqual(storedTTL(), [expected * DAY], `day ${day}`);
  }
  offset = 40 * DAY * 1000 + 1000;
  const capped = await post({ grant_type: 'refresh_token', refresh_token: refresh });
  assert.equal(capped.status, 400);
  assert.equal(capped.body.error, 'invalid_grant');
});

test('expiry watch logs one line and alerts once per band, without token values', async () => {
  let now = 1_800_000_000_000;
  let answer = { refresh_expires: now / 1000 + 10 * DAY, grant_expires: now / 1000 + 80 * DAY };
  const lines = [], alerts = [];
  const watch = createExpiryWatch({ query: async () => answer, warnSeconds: 72 * 3600, now: () => now,
    log: line => lines.push(line), alert: event => alerts.push(event) });
  assert.equal(await watch.check(), null);
  // Client stopped refreshing: 8 days later the head is 48h from expiry.
  now += 8 * DAY * 1000;
  const event = await watch.check();
  assert.equal(event.type, 'workrelay.oauth.expiring');
  assert.equal(event.kind, 'refresh_chain');
  assert.equal(event.hours_left, 48);
  assert.equal(event.expires_at, new Date(answer.refresh_expires * 1000).toISOString());
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^issuer expiry warning: refresh_chain expires_at=\S+ hours_left=48 band=72h;/);
  assert.equal(event.band, '72h');
  assert.equal(event.expired, false);
  assert.equal(alerts.length, 1);
  now += 3600 * 1000;
  assert.equal(await watch.check(), null, 'same expiry is not re-announced');
  assert.equal(lines.length, 1);
  // A rotation slides the chain out of the window but the grant dominates in
  // the same band: the same chain is not re-announced.
  answer = { refresh_expires: now / 1000 + 14 * DAY, grant_expires: now / 1000 + 50 * 3600 };
  assert.equal(await watch.check(), null);
  // The grant reaches the 24 h band: announced once.
  now += 30 * 3600 * 1000;
  const grantEvent = await watch.check();
  assert.equal(grantEvent.kind, 'grant');
  assert.equal(grantEvent.hours_left, 20);
  assert.equal(grantEvent.band, '24h');
  assert.equal(lines.length, 2);
  // Healthy again, then nearing again: announced afresh.
  answer = { refresh_expires: now / 1000 + 14 * DAY, grant_expires: now / 1000 + 80 * DAY };
  assert.equal(await watch.check(), null);
  answer = { refresh_expires: null, grant_expires: null };
  assert.equal(await watch.check(), null);
  const text = JSON.stringify([lines, alerts]);
  assert.doesNotMatch(text, /token\b|eyJ|Bearer/i);
  // No alert sink configured: log only. Store failures are silent.
  const logOnly = [];
  const quiet = createExpiryWatch({ query: async () => ({ refresh_expires: now / 1000 + 3600, grant_expires: null }), warnSeconds: 72 * 3600,
    now: () => now, log: line => logOnly.push(line) });
  assert.equal((await quiet.check()).hours_left, 1);
  assert.equal(logOnly.length, 1);
  const failing = createExpiryWatch({ query: async () => { throw Error('private issuer storage unavailable'); }, warnSeconds: 3600, retryMs: 1, log: line => logOnly.push(line) });
  assert.equal(await failing.check(), null);
  assert.equal(logOnly.length, 1);
});

test('expiry watch tolerates store jitter: one alert per chain and band, then one "expired" (fw10 M2)', async () => {
  let now = 1_800_000_000_000;
  const sec = () => Math.floor(now / 1000);
  const capAt = sec() + 70 * 3600; // a capped chain: head expiry = grant expiry, +-1 s per rotation
  let answer;
  const lines = [], alerts = [];
  const watch = createExpiryWatch({ query: async () => answer, warnSeconds: 72 * 3600, now: () => now,
    log: line => lines.push(line), alert: event => alerts.push(event) });
  // Rotating every 5 minutes for the whole window, the store's own clock puts
  // the head one second either side of the grant; kinds trade places too.
  for (let tick = 0; sec() < capAt - 60; tick++) {
    const jitter = tick % 3 === 0 ? 1 : tick % 3 === 1 ? -1 : 0;
    answer = { refresh_expires: capAt + jitter, grant_expires: capAt, chain: 'aa11' };
    await watch.check();
    now += 300 * 1000;
  }
  assert.deepEqual(alerts.map(event => event.band), ['72h', '24h', '1h'], 'one alert per band, not per expiry second');
  assert.equal(lines.length, 3);
  // The chain expires and the store stops listing it: one "expired" message.
  now = (capAt + 5) * 1000;
  answer = { refresh_expires: null, grant_expires: null, chain: null };
  const expired = await watch.check();
  assert.equal(expired.expired, true);
  assert.equal(expired.band, 'expired');
  assert.equal(expired.hours_left, 0);
  assert.match(expired.summary, /expired at/);
  assert.match(lines.at(-1), /^issuer expiry warning: (grant|refresh_chain) expired_at=/);
  now += 3600 * 1000;
  assert.equal(await watch.check(), null, 'expired is sent once');
  assert.equal(alerts.length, 4);
  // A re-authorized client starts a different, healthy chain: nothing to say;
  // a later warning on it is new.
  answer = { refresh_expires: sec() + 14 * DAY, grant_expires: sec() + 90 * DAY, chain: 'bb22' };
  assert.equal(await watch.check(), null);
  answer = { refresh_expires: sec() + 2 * 3600, grant_expires: sec() + 90 * DAY, chain: 'bb22' };
  assert.equal((await watch.check()).band, '24h');
  // Replacing a warned chain before it expires is not reported as expired.
  answer = { refresh_expires: sec() + 14 * DAY, grant_expires: sec() + 90 * DAY, chain: 'cc33' };
  assert.equal(await watch.check(), null);
  now += 3 * 3600 * 1000;
  answer = { refresh_expires: null, grant_expires: null, chain: null };
  assert.equal(await watch.check(), null, 'no expired for a chain we stopped tracking');
  // A listed chain whose grant is already gone (store reports grant = now) is expired once.
  const grantGone = createExpiryWatch({ query: async () => ({ refresh_expires: sec() + DAY, grant_expires: sec(), chain: 'dd44' }),
    warnSeconds: 72 * 3600, now: () => now });
  assert.equal((await grantGone.check()).band, 'expired');
  now += 1000;
  assert.equal(await grantGone.check(), null);
});

test('operator alert delivers the fixed event over the operator notify command and webhook', async () => {
  const spawned = [], posted = [];
  const alert = createOperatorAlert({ command: ['/usr/bin/true', 'arg'], webhookUrl: 'https://alerts.example.test/hook',
    spawnImpl: (file, args) => { const entry = { file, args, input: '' }; spawned.push(entry);
      return { on() {}, stdin: { on() {}, end(text) { entry.input = text; } } }; },
    fetchImpl: async (url, init) => { posted.push({ url, body: init.body }); return {}; } });
  alert({ type: 'workrelay.oauth.expiring', kind: 'grant', hours_left: 3 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(spawned[0].file, '/usr/bin/true');
  assert.equal(JSON.parse(spawned[0].input).kind, 'grant');
  assert.equal(posted[0].url, 'https://alerts.example.test/hook');
  assert.equal(createOperatorAlert({}), null);
});

const HOOK = 'https://alerts.example.test/hook-SECRET-PATH';
const EXPIRING = { type: 'workrelay.oauth.expiring', event_id: 'evt_1', summary: 'SECRET-BODY' };
// One scripted answer per post: a status, or an Error to throw.
function webhookAlert(answers) {
  const bodies = [], lines = [], waits = [];
  const alert = createOperatorAlert({ webhookUrl: HOOK, log: line => lines.push(line), sleep: async ms => { waits.push(ms); },
    fetchImpl: async (_url, init) => { bodies.push(init.body); const answer = answers[bodies.length - 1];
      if (answer instanceof Error) throw answer; return { status: answer }; } });
  return { alert, bodies, lines, waits };
}

test('operator alert webhook: transient failures are retried with the same event', async () => {
  const { alert, bodies, lines, waits } = webhookAlert([503, 503, 200]);
  assert.deepEqual(await alert(EXPIRING), [{ channel: 'webhook', outcome: 'delivered', attempts: 3 }]);
  assert.deepEqual(waits, [5000, 30000]);
  assert.equal(bodies.length, 3);
  assert.deepEqual([...new Set(bodies)], [JSON.stringify(EXPIRING)], 'same event_id on every attempt');
  assert.deepEqual(lines, []);
  for (const status of [408, 429]) {
    const once = webhookAlert([status, 204]);
    assert.equal((await once.alert(EXPIRING))[0].attempts, 2, `${status} is retried`);
  }
  const noStatus = webhookAlert([undefined]);
  assert.equal((await noStatus.alert(EXPIRING))[0].outcome, 'delivered');
});

test('operator alert webhook: a lost alert writes one line without URL or body', async () => {
  const down = webhookAlert([1, 2, 3].map(() => new Error(`connect failed ${HOOK}`)));
  assert.deepEqual(await down.alert(EXPIRING), [{ channel: 'webhook', outcome: 'failed', reason: 'network', attempts: 3 }]);
  assert.deepEqual(down.lines, ['operator alert not delivered: type=workrelay.oauth.expiring channel=webhook reason=network attempts=3']);
  const refused = webhookAlert([400]);
  assert.equal((await refused.alert(EXPIRING))[0].reason, 'http_400');
  assert.equal(refused.bodies.length, 1, 'other 4xx are not retried');
  assert.deepEqual(refused.lines, ['operator alert not delivered: type=workrelay.oauth.expiring channel=webhook reason=http_400 attempts=1']);
  const busy = webhookAlert([500, 502, 503]);
  assert.equal((await busy.alert(EXPIRING))[0].reason, 'http_503');
  assert.equal(busy.lines.length, 1);
});

// A failure as the pinned default-target transport throws it.
const transportError = (reason, status) => Object.assign(new Error(`rejected ${HOOK}`), { code: -32015, data: { reason }, ...(status ? { status } : {}) });
async function deliverAll(answers) {
  const lines = []; let sends = 0;
  const outcome = await deliverWithRetry({ type: 'workrelay.oauth.expiring', channel: 'target:ops', log: line => lines.push(line), sleep: async () => {},
    send: async () => { const answer = answers[Math.min(sends++, answers.length - 1)]; if (answer instanceof Error) throw answer; return answer; } });
  return { outcome, lines, sends };
}
const lostLine = (reason, attempts) => [`operator alert not delivered: type=workrelay.oauth.expiring channel=target:ops reason=${reason} attempts=${attempts}`];

test('operator alert: permanent transport failures are final and keep their own reason', async () => {
  for (const reason of ['redirect', 'non_public_address', 'payload_too_large', 'invalid_url', 'response_too_large']) {
    const { outcome, lines, sends } = await deliverAll([transportError(reason)]);
    assert.equal(sends, 1, `${reason} is not retried`);
    assert.deepEqual(outcome, { channel: 'target:ops', outcome: 'failed', reason, attempts: 1 });
    assert.deepEqual(lines, lostLine(reason, 1));
  }
  // A reason that is not a plain code is never logged as is.
  for (const reason of [HOOK, 'a\nb', { url: HOOK }]) assert.deepEqual((await deliverAll([transportError(reason)])).lines, lostLine('other', 1));
});

test('operator alert: transport network errors and timeouts are retried', async () => {
  for (const [reason, logged] of [['network_error', 'network'], ['timeout', 'timeout'], [undefined, 'network']]) {
    assert.deepEqual((await deliverAll([transportError(reason), 200])).outcome, { channel: 'target:ops', outcome: 'delivered', attempts: 2 });
    assert.deepEqual((await deliverAll([transportError(reason)])).lines, lostLine(logged, 3));
  }
});

const CERT_CODES = [['CERT_HAS_EXPIRED', 'tls_cert_expired'], ['ERR_TLS_CERT_ALTNAME_INVALID', 'tls_cert_name_mismatch'],
  ['DEPTH_ZERO_SELF_SIGNED_CERT', 'tls_cert_self_signed'], ['SELF_SIGNED_CERT_IN_CHAIN', 'tls_cert_self_signed'],
  ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'tls_cert_untrusted'], ['UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'tls_cert_untrusted']];
const nativeError = native_code => Object.assign(transportError('network_error'), { data: { reason: 'network_error', phase: 'tls', native_code } });

test('operator alert: certificate failures are final with their own reason', async () => {
  assert.deepEqual(Object.entries(TLS_CERT_FAILURE_REASONS), CERT_CODES);
  for (const [code, reason] of CERT_CODES)
    assert.deepEqual(await deliverAll([nativeError(code)]), { outcome: { channel: 'target:ops', outcome: 'failed', reason, attempts: 1 }, lines: lostLine(reason, 1), sends: 1 });
  for (const code of ['ECONNRESET', 'OTHER_NETWORK_ERROR', 'constructor', ['CERT_HAS_EXPIRED'], undefined])
    assert.deepEqual((await deliverAll([nativeError(code)])).lines, lostLine('network', 3), String(code));
});

test('operator alert: a request that could not be made is final', async () => {
  const { lines, sends } = await deliverAll([nativeError('REQUEST_INVALID')]);
  assert.equal(sends, 1); assert.deepEqual(lines, lostLine('request_invalid', 1));
});

test('operator alert: an event that cannot be built is final and never reaches the transport', async () => {
  const lines = []; let attempts = 0;
  const outcome = await deliverWithRetry({ type: EXPIRING.type, channel: 'target:ops', log: line => lines.push(line), sleep: async () => {},
    send: () => { attempts++; return postNotifyEvent({ url: HOOK, hmac_secret: { value: 'SECRET' } }, EXPIRING, { transport: () => assert.fail('nothing to send') }); } });
  assert.deepEqual(outcome, { channel: 'target:ops', outcome: 'failed', reason: 'build_failed', attempts: 1 });
  assert.equal(attempts, 1); assert.deepEqual(lines, lostLine('build_failed', 1));
  await assert.rejects(postNotifyEvent({ url: HOOK, hmac_secret: 1 }, EXPIRING, { transport: async () => ({ status: 200 }) }),
    error => error.message === 'notify event could not be built' && error.cause === undefined);
});

test('operator alert webhook: certificate failures are final, timeouts are named, other causes stay network', async () => {
  const line = (reason, attempts) => [`operator alert not delivered: type=workrelay.oauth.expiring channel=webhook reason=${reason} attempts=${attempts}`];
  const fetchFailed = code => Object.assign(new TypeError('fetch failed'), { cause: { code } });
  const expired = webhookAlert([fetchFailed('CERT_HAS_EXPIRED')]);
  await expired.alert(EXPIRING);
  assert.equal(expired.bodies.length, 1); assert.deepEqual(expired.lines, line('tls_cert_expired', 1));
  const slow = webhookAlert([1, 2, 3].map(() => new DOMException('x', 'TimeoutError')));
  await slow.alert(EXPIRING);
  assert.equal(slow.bodies.length, 3); assert.deepEqual(slow.lines, line('timeout', 3));
  for (const code of [42, { url: HOOK }, ['CERT_HAS_EXPIRED'], HOOK, `CERT_HAS_EXPIRED ${HOOK}`]) {
    const other = webhookAlert([1, 2, 3].map(() => fetchFailed(code)));
    await other.alert(EXPIRING);
    assert.deepEqual(other.lines, line('network', 3));
  }
});

test('operator alert reasons are documented', () => {
  const doc = readFileSync(new URL('../docs/mcp-local.md', import.meta.url), 'utf8');
  for (const reason of [...Object.values(TLS_CERT_FAILURE_REASONS), 'build_failed', 'request_invalid', 'queue_full'])
    assert.ok(doc.includes('`' + reason + '`'), reason);
});

test('operator alert: after an oversized response the status decides', async () => {
  const accepted = await deliverAll([transportError('response_too_large', 200)]);
  assert.deepEqual(accepted, { outcome: { channel: 'target:ops', outcome: 'delivered', attempts: 1 }, lines: [], sends: 1 });
  assert.deepEqual((await deliverAll([transportError('response_too_large', 400)])).lines, lostLine('http_400', 1));
  assert.equal((await deliverAll([transportError('response_too_large', 503), 200])).outcome.attempts, 2);
});

test('operator alert webhook: a redirect is not followed and not retried', async t => {
  const paths = [];
  const server = createServer((req, res) => { paths.push(req.url); res.writeHead(302, { location: '/elsewhere' }).end(); });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const lines = [];
  const alert = createOperatorAlert({ webhookUrl: `http://127.0.0.1:${server.address().port}/hook`, log: line => lines.push(line), sleep: async () => {} });
  assert.deepEqual(await alert(EXPIRING), [{ channel: 'webhook', outcome: 'failed', reason: 'http_302', attempts: 1 }]);
  assert.deepEqual(paths, ['/hook']);
  assert.equal(lines.length, 1);
});

test('operator alert command: one attempt, outcome from its exit', async () => {
  const run = async command => {
    const lines = [];
    const [outcome] = await createOperatorAlert({ command, log: line => lines.push(line) })(EXPIRING);
    return { outcome, lines };
  };
  assert.deepEqual(await run(['/bin/sh', '-c', 'cat >/dev/null']), { outcome: { channel: 'command', outcome: 'delivered', attempts: 1 }, lines: [] });
  const line = reason => [`operator alert not delivered: type=workrelay.oauth.expiring channel=command reason=${reason} attempts=1`];
  assert.deepEqual((await run(['/bin/sh', '-c', 'exit 1 # SECRET-ARG'])).lines, line('exit_1'));
  assert.deepEqual((await run(['/bin/sh', '-c', 'kill -TERM $$'])).lines, line('exit_143'));
  assert.deepEqual((await run(['/nonexistent/SECRET-ARG'])).lines, line('spawn_failed'));
});

const commandLine = reason => [`operator alert not delivered: type=workrelay.oauth.expiring channel=command reason=${reason} attempts=1`];

test('operator alert command: one still running after 11 s is killed and logged as timeout', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const timedOut = [{ channel: 'command', outcome: 'failed', reason: 'timeout', attempts: 1 }];
  const run = async child => {
    const lines = [];
    const pending = createOperatorAlert({ command: ['/usr/bin/true'], log: line => lines.push(line), spawnImpl: () => child })(EXPIRING);
    t.mock.timers.tick(10999); assert.deepEqual(lines, []);
    t.mock.timers.tick(1);
    assert.deepEqual(await pending, timedOut);
    assert.deepEqual(lines, commandLine('timeout'));
  };
  const stdin = { on() {}, end() {} }, kills = [];
  // The exit the kill causes does not change the reason.
  let onExit;
  await run({ stdin, on(name, done) { if (name === 'exit') onExit = done; }, kill(signal) { kills.push(signal); onExit(null, signal); } });
  assert.deepEqual(kills, ['SIGKILL']);
  await run({ stdin, on() {} });
  await run({ stdin, on() {}, kill() { throw Error('gone'); } });
});

test('operator alert command: a real process that ignores SIGTERM is gone afterwards', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let child, ready;
  const started = new Promise(done => { ready = done; });
  const pending = createOperatorAlert({ command: ['/bin/sh', '-c', 'trap "" TERM; echo ready; while :; do read x </dev/zero; done'],
    spawnImpl: (file, args, options) => { child = spawn(file, args, { ...options, stdio: ['pipe', 'pipe', 'ignore'] }); child.stdout.once('data', ready); return child; } })(EXPIRING);
  t.after(() => child?.kill('SIGKILL'));
  await started;
  const exited = new Promise(done => child.once('exit', (_code, signal) => done(signal)));
  child.kill('SIGTERM');
  t.mock.timers.tick(11000);
  assert.equal((await pending)[0].reason, 'timeout');
  assert.equal(await exited, 'SIGKILL');
  assert.throws(() => process.kill(child.pid, 0), { code: 'ESRCH' });
});

test('operator alert never rejects, and one failing channel does not affect the other', async () => {
  const alert = createOperatorAlert({ command: ['/usr/bin/true'], webhookUrl: HOOK, log() { throw Error('log'); }, sleep: async () => {},
    spawnImpl() { throw Error('spawn'); }, fetchImpl: async () => ({ status: 200, body: { cancel: async () => { throw Error('cancel'); } } }) });
  assert.deepEqual(await alert(EXPIRING), [{ channel: 'command', outcome: 'failed', reason: 'spawn_failed', attempts: 1 },
    { channel: 'webhook', outcome: 'delivered', attempts: 1 }]);
  const loop = {}; loop.self = loop;
  assert.deepEqual(await alert(loop), []);
});

// A webhook whose first answer is 503 and whose retry waits for release().
function blockedAlert(extra = {}) {
  const bodies = [], lines = [];
  let release;
  const gate = new Promise(done => { release = done; });
  const alert = createOperatorAlert({ webhookUrl: HOOK, log: line => lines.push(line), sleep: () => gate,
    fetchImpl: async (_url, init) => { bodies.push(JSON.parse(init.body).event_id); return { status: bodies.length === 1 ? 503 : 200 }; }, ...extra });
  return { alert, bodies, lines, release };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
const numbered = n => ({ ...EXPIRING, event_id: `e${n}` });

test('operator alert webhook: a later alert waits for the retries of an earlier one', async () => {
  const { alert, bodies, lines, release } = blockedAlert();
  const first = alert(numbered(1)); await settle();
  const second = alert(numbered(2)); await settle();
  assert.deepEqual(bodies, ['e1'], 'the second alert is not sent while the first one waits');
  release();
  assert.deepEqual(await Promise.all([first, second]), [[{ channel: 'webhook', outcome: 'delivered', attempts: 2 }], [{ channel: 'webhook', outcome: 'delivered', attempts: 1 }]]);
  assert.deepEqual(bodies, ['e1', 'e1', 'e2']);
  await alert(numbered(3));
  assert.equal(bodies.at(-1), 'e3', 'an emptied queue takes new alerts');
  assert.deepEqual(lines, []);
});

test('operator alert: a waiting webhook does not delay the command', async () => {
  const commands = [];
  const { alert, bodies, release } = blockedAlert({ command: ['/usr/bin/true'], spawnImpl: () => ({
    on(name, done) { if (name === 'exit') setImmediate(done, 0); }, stdin: { on() {}, end(text) { commands.push(JSON.parse(text).event_id); } } }) });
  const all = [alert(numbered(1)), alert(numbered(2))];
  await settle(); await settle(); await settle();
  assert.deepEqual(commands, ['e1', 'e2']); assert.deepEqual(bodies, ['e1']);
  release(); await Promise.all(all);
});

const QUEUE_FULL = type => `operator alert not delivered: type=${type} channel=webhook reason=queue_full attempts=0`;
const health = (subject, n, recovered = false) => ({ type: 'workrelay.gateway.health', check: 'private_file', subject, recovered, event_id: `${subject}${n}` });

test('operator alert: past 16 waiting alerts the oldest waiting one is dropped and logged, not the newest', async () => {
  const { alert, bodies, lines, release } = blockedAlert();
  // a1 fails, a2 recovers, ... a18 is the last recovery and is never raised again.
  const all = Array.from({ length: 18 }, (_, n) => alert(health('a', n + 1, n % 2 === 1)));
  assert.deepEqual(await all[1], [{ channel: 'webhook', outcome: 'failed', reason: 'queue_full', attempts: 0 }]);
  assert.deepEqual(lines, [QUEUE_FULL('workrelay.gateway.health')]);
  release();
  const outcomes = (await Promise.all(all)).map(([outcome]) => outcome.outcome);
  assert.deepEqual(outcomes, outcomes.map((_, n) => n === 1 ? 'failed' : 'delivered'));
  assert.deepEqual(bodies, ['a1', 'a1', ...Array.from({ length: 16 }, (_, n) => `a${n + 3}`)], 'in order, the last recovery last');
  assert.equal(lines.length, 1);
});

test('operator alert webhook: an unrelated alert is not held behind the retries of another subject', async () => {
  const { alert, bodies, release } = blockedAlert();
  const first = alert(health('a', 1)), recovery = alert(health('a', 2, true));
  await settle();
  const others = [alert(EXPIRING), alert(health('b', 1)), alert({ ...EXPIRING, kind: 'grant', event_id: 'grant' })];
  assert.ok((await Promise.all(others)).every(([outcome]) => outcome.outcome === 'delivered'), 'sent while the first alert still waits');
  assert.deepEqual(bodies, ['a1', EXPIRING.event_id, 'b1', 'grant']);
  release();
  await Promise.all([first, recovery]);
  assert.deepEqual(bodies.slice(4), ['a1', 'a2'], 'the same subject stays in order');
});

test('alert queue: a full queue drops a superseded alert of another stream before a latest one', async () => {
  const lines = [], ran = [], gates = [];
  const enqueue = alertQueue({ limit: 3 });
  const add = (stream, name) => enqueue({ type: name, channel: 'webhook', stream, log: line => lines.push(line) },
    () => new Promise(done => { ran.push(name); gates.push(done); }));
  const all = [add('a', 'a1'), add('b', 'b1'), add('c', 'c1'), add('a', 'a2'), add('b', 'b2'), add('b', 'b3'), add('c', 'c2')];
  assert.deepEqual(lines, [QUEUE_FULL('b2')], 'a2 is older, but is the latest of its stream');
  for (let n = 0; n < 6; n++) { await settle(); gates[n](); }
  await Promise.all(all);
  assert.deepEqual(ran, ['a1', 'b1', 'c1', 'a2', 'b3', 'c2']);
});

test('alert queue: alerts in flight are bounded too, and a freed place goes to the oldest waiting alert', async () => {
  const lines = [], ran = [], gates = [];
  const enqueue = alertQueue({ limit: 2, streams: 2 });
  const all = ['a', 'b', 'c', 'd', 'e'].map(name => enqueue({ type: name, channel: 'webhook', stream: name, log: line => lines.push(line) },
    () => new Promise(done => { ran.push(name); gates.push(done); })));
  assert.deepEqual(ran, ['a', 'b']);
  assert.deepEqual(lines, [QUEUE_FULL('c')], 'nothing is superseded: the oldest waiting one goes, never one in flight');
  for (let n = 0; n < 4; n++) { await settle(); gates[n](); }
  await Promise.all(all);
  assert.deepEqual(ran, ['a', 'b', 'd', 'e']);
});

test('alert queue: a task that throws or rejects does not block the next one', async () => {
  const enqueue = alertQueue(), at = { type: 'x', channel: 'webhook' };
  const results = await Promise.allSettled([enqueue(at, () => { throw Error('sync'); }), enqueue(at, async () => { throw Error('async'); }), enqueue(at, () => 'ran')]);
  assert.deepEqual(results.map(result => result.status), ['rejected', 'rejected', 'fulfilled']);
});

test('alert stream: a scope separates expiry warnings per chain; health streams are unchanged', () => {
  const warning = { type: 'workrelay.oauth.expiring', kind: 'grant' };
  assert.equal(alertStream(health('a', 1)), '["workrelay.gateway.health","private_file","a"]');
  assert.equal(alertStream(warning), '["workrelay.oauth.expiring","grant",null]');
  for (const none of [undefined, null, '', 7, {}]) assert.equal(alertStream(warning, none), alertStream(warning));
  assert.equal(alertStream(warning, 'aa11'), '["workrelay.oauth.expiring","grant",null,"aa11"]');
  assert.notEqual(alertStream(warning, 'aa11'), alertStream(warning, 'bb22'));
});

test('alert queue: an expiry warning is replaced by a later one for its own chain, not for another', async () => {
  const waitingAfter = async (...added) => {
    const enqueue = alertQueue({ limit: 1, streams: 1 }), ran = [];
    let open;
    const all = [enqueue({ type: 'x', channel: 'webhook', stream: 'busy' }, () => new Promise(done => { open = done; }))];
    for (const [chain, band] of added) all.push(enqueue({ type: EXPIRING.type, channel: 'webhook', stream: alertStream({ ...EXPIRING, kind: 'grant' }, chain) }, () => { ran.push(`${chain} ${band}`); }));
    open(); await Promise.all(all);
    return ran;
  };
  assert.deepEqual(await waitingAfter(['aa11', '24h'], ['aa11', '1h']), ['aa11 1h']);
  // With room for two, the superseded warning goes and the other chain's stays, although it is older.
  const lines = [], ran = [];
  const enqueue = alertQueue({ limit: 2, streams: 1 });
  let open;
  const all = [enqueue({ type: 'x', channel: 'webhook', stream: 'busy' }, () => new Promise(done => { open = done; }))];
  for (const [chain, band] of [['aa11', '1h'], ['bb22', '24h'], ['bb22', '1h']])
    all.push(enqueue({ type: EXPIRING.type, channel: 'webhook', log: line => lines.push(line), stream: alertStream({ ...EXPIRING, kind: 'grant' }, chain) }, () => { ran.push(`${chain} ${band}`); }));
  open(); await Promise.all(all);
  assert.deepEqual(ran, ['aa11 1h', 'bb22 1h']);
  assert.deepEqual(lines, [QUEUE_FULL(EXPIRING.type)]);
});

test('expiry watch: the chain key goes to the alert as a hint, never into the event, body or log', async () => {
  let sec = 1_800_000_000, answer = { refresh_expires: sec + 2 * 3600, grant_expires: null, chain: 'aa11bb22cc33dd44' };
  const lines = [], calls = [], bodies = [];
  const send = createOperatorAlert({ webhookUrl: HOOK, log: line => lines.push(line), fetchImpl: async (_url, init) => { bodies.push(init.body); return { status: 404 }; } });
  const watch = createExpiryWatch({ query: async () => answer, warnSeconds: 72 * 3600, now: () => sec * 1000, log: line => lines.push(line),
    alert: (event, hint) => { calls.push([event.band, hint]); void send(event, hint); } });
  await watch.check();
  sec += 3 * 3600; answer = { refresh_expires: null, grant_expires: null, chain: null };
  await watch.check(); await settle();
  assert.deepEqual(calls, [['24h', { scope: 'aa11bb22cc33dd44' }], ['expired', { scope: 'aa11bb22cc33dd44' }]]);
  assert.equal(bodies.length, 2); assert.equal(lines.length, 4);
  assert.doesNotMatch(JSON.stringify([bodies, lines]), /aa11bb22cc33dd44/);
});

test('operator alert webhook: a warning for another chain does not wait for the retries of the first', async () => {
  const { alert, bodies, release } = blockedAlert();
  const first = alert(numbered(1), { scope: 'aa11' }); await settle();
  const same = alert(numbered(2), { scope: 'aa11' });
  await alert(numbered(3), { scope: 'bb22' });
  assert.deepEqual(bodies, ['e1', 'e3']);
  release(); await Promise.all([first, same]);
  assert.deepEqual(bodies, ['e1', 'e3', 'e1', 'e2']);
});

test('operator_alerts: optional, same command and URL rules as operator_approvals', () => {
  const base = { public_origin: 'https://workrelay.test', issuer: 'https://issuer.test', jwks_uri: 'https://issuer.test/jwks',
    audience: 'https://workrelay.test/mcp', principal: 'p', owner: 'p', bridge_config: '/unused', port: 9000 };
  for (const good of [undefined, {}, { notify_command: ['/usr/bin/true', 'x'] }, { notify_webhook_url: 'https://alerts.example.test/hook' },
    { notify_webhook_url: 'http://127.0.0.1:9/hook' }])
    assert.deepEqual(validateConfig({ ...base, operator_alerts: good }).operator_alerts, good);
  for (const bad of [null, [], 'x', { enabled: true }, { notify_command: ['true'] }, { notify_command: [] }, { notify_command: '/usr/bin/true' },
    { notify_webhook_url: 'http://alerts.example.test/hook' }, { notify_webhook_url: 'not a url' }, { notify_webhook_url: 'https://u:p@alerts.example.test/' }])
    assert.throws(() => validateConfig({ ...base, operator_alerts: bad }), /^Error: invalid operator_alerts configuration$/, JSON.stringify(bad));
});
