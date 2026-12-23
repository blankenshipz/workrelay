import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import argon2 from 'argon2';
import { DatabaseSync } from 'node:sqlite';
import { privateTmpdir as tmpdir } from './support/private_tmp.mjs';
import { createGateway, validateConfig } from '../src/workrelay/mcp.mjs';
import { createVerifyQueue } from '../src/workrelay/issuer_interactions.mjs';
import { issuerChainExpiry } from '../src/workrelay/oidc_adapter.mjs';
import { validateNotifySettings } from '../src/workrelay/permission_notify.mjs';
import { CHATGPT_CIMD_ID, CHATGPT_CIMD_REDIRECT } from '../src/workrelay/issuer_policy.mjs';

const origin = 'https://workrelay.test';
const password = 'correct horse battery staple';

async function freePort() {
  const reserve = createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const { port } = reserve.address();
  await new Promise(resolve => reserve.close(resolve));
  return port;
}

// Raw HTTP so the test controls Host/Origin exactly like a browser behind
// `ssh -L <port>:127.0.0.1:<port>` would send them.
function call(port, { path = '/operator/permissions', method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, path, method, setHost: false,
      headers: { host: `127.0.0.1:${port}`, ...headers, ...(body !== undefined ? { 'content-length': Buffer.byteLength(body) } : {}) } }, res => {
      let text = ''; res.setEncoding('utf8'); res.on('data', part => { text += part; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on('error', reject); req.end(body);
  });
}

function baseConfig(directory, port) {
  return { public_origin: origin, issuer_mode: 'self-hosted', issuer_exposure: 'local-only', issuer_state_dir: directory,
    audience: origin + '/mcp', principal: 'person1', owner: 'person1', clientId: CHATGPT_CIMD_ID,
    redirectUris: [CHATGPT_CIMD_REDIRECT], clientRegistration: 'chatgpt-cimd', bridge_config: '/unused-fixture',
    managed_supervisor_file: '/unused-fixture/managed.json', port };
}

async function issuerState(t) {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-operator-loopback-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await fs.writeFile(join(directory, 'issuer.json'), JSON.stringify({ version: 1, accountId: 'person1', origin,
    jwks: { keys: [{ ...privateKey.export({ format: 'jwk' }), kid: 'test', alg: 'RS256', use: 'sig' }] },
    cookieKeys: [randomBytes(32).toString('hex')], clientId: CHATGPT_CIMD_ID, redirectUris: [CHATGPT_CIMD_REDIRECT],
    clientRegistration: 'chatgpt-cimd' }), { mode: 0o600 });
  await fs.writeFile(join(directory, 'human.json'), JSON.stringify({ accountId: 'person1',
    verifier: await argon2.hash(password, { type: argon2.argon2id }) }), { mode: 0o600 });
  return directory;
}

async function start(t, config) {
  const gateway = createGateway(config);
  await new Promise(resolve => gateway.listen(config.port, '127.0.0.1', resolve));
  if (gateway.operatorServer && !gateway.operatorServer.listening)
    await new Promise(resolve => gateway.operatorServer.once('listening', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  return gateway;
}

test('local_listen is an exact opt-in loopback port, off by default', () => {
  const config = baseConfig('/private/issuer', 9000);
  assert.equal(validateConfig({ ...config, operator_approvals: { enabled: true } }).operator_approvals.local_listen, undefined);
  validateConfig({ ...config, operator_approvals: { enabled: true, local_listen: { port: 9001 } } });
  for (const local_listen of [null, {}, [], { port: '9001' }, { port: 80 }, { port: 70000 }, { port: 9001, host: '0.0.0.0' }, { port: 9001.5 }])
    assert.throws(() => validateNotifySettings({ enabled: true, local_listen }), /operator_approvals/);
  assert.throws(() => validateConfig({ ...config, operator_approvals: { enabled: true, local_listen: { port: 9000 } } }), /local_listen/);
  const external = { public_origin: origin, issuer: 'https://issuer.test', jwks_uri: 'https://issuer.test/jwks', audience: origin + '/mcp',
    principal: 'person1', owner: 'person1', bridge_config: '/b', managed_supervisor_file: '/m.json', port: 9000 };
  assert.throws(() => validateConfig({ ...external, operator_approvals: { enabled: true, local_listen: { port: 9001 } } }), /local_listen/);
});

test('loopback listener serves only the password/CSRF-protected operator page', async t => {
  const directory = await issuerState(t);
  const [mainPort, operatorPort] = [await freePort(), await freePort()];
  const gateway = await start(t, validateConfig({ ...baseConfig(directory, mainPort),
    operator_approvals: { enabled: true, directories: ['/work/dd'], local_listen: { port: operatorPort } } }));
  assert.deepEqual(gateway.operatorServer.address(), { address: '127.0.0.1', family: 'IPv4', port: operatorPort });

  // Never MCP, OIDC, OAuth interaction, metadata or JWKS routes.
  for (const path of ['/mcp', '/.well-known/oauth-protected-resource/mcp', '/.well-known/openid-configuration',
    '/.well-known/oauth-authorization-server', '/jwks', '/auth', '/token', '/token/revocation', '/interaction/abc',
    '/operator/permissions?x=1', '/operator/permissions/', '/operator', '/']) {
    for (const method of ['GET', 'POST']) {
      const response = await call(operatorPort, { path, method, ...(method === 'POST' ? { body: '' } : {}) });
      assert.equal(response.status, 404, `${method} ${path}`);
      assert.equal(response.headers['set-cookie'], undefined);
    }
  }
  assert.equal((await call(operatorPort, { method: 'DELETE' })).status, 405);
  // Exact loopback Host only; never forwarded identity.
  for (const headers of [{ host: 'workrelay.test' }, { host: `127.0.0.1:${mainPort}` }, { host: `evil.test:${operatorPort}` },
    { host: '127.0.0.1' }, { 'x-forwarded-for': '203.0.113.1' }, { 'x-forwarded-proto': 'https' }, { 'x-forwarded-host': 'workrelay.test' },
    { forwarded: 'for=203.0.113.1' }, { 'x-real-ip': '203.0.113.1' }])
    assert.equal((await call(operatorPort, { headers })).status, 400, JSON.stringify(headers));
  assert.equal((await call(operatorPort, { headers: { host: `localhost:${operatorPort}` } })).status, 200);

  const local = `http://127.0.0.1:${operatorPort}`;
  const jar = new Map();
  const send = async (form, { originHeader = local, cookies = jar } = {}) => {
    const body = form ? new URLSearchParams(form).toString() : undefined;
    const response = await call(operatorPort, { method: form ? 'POST' : 'GET', body,
      headers: { ...(form ? { 'content-type': 'application/x-www-form-urlencoded', origin: originHeader } : {}),
        cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join('; ') } });
    for (const set of [response.headers['set-cookie'] ?? []].flat()) {
      // Plain-HTTP loopback origin: host-only, path-scoped, HttpOnly, Strict, never __Host-/Secure.
      assert.match(set, /^workrelay-operator-(flow|session)=[^;]*; Path=\/operator; HttpOnly; SameSite=Strict; Max-Age=\d+$/);
      const [pair] = set.split(';'); const [name, value] = pair.split('=');
      if (/Max-Age=0/.test(set)) jar.delete(name); else jar.set(name, value);
    }
    return response;
  };
  const tokens = text => ({ flow: /name="flow" value="([^"]+)"/.exec(text)?.[1], csrf: /name="csrf" value="([^"]+)"/.exec(text)?.[1] });

  const login = await send();
  assert.equal(login.status, 200);
  assert.match(login.text, /type="password"/);
  assert.match(login.headers['content-security-policy'], /form-action 'self'/);
  let form = tokens(login.text);
  assert.equal((await send({ ...form, password: 'wrong password for operator' })).status, 403);
  assert.equal((await send({ ...form, password })).status, 403, 'login CSRF is single-use');
  for (const originHeader of [origin, 'https://evil.test', `http://127.0.0.1:${mainPort}`, 'null']) {
    form = tokens((await send()).text);
    assert.equal((await send({ ...form, password }, { originHeader })).status, 403, `origin ${originHeader} denied`);
  }
  form = tokens((await send()).text);
  assert.equal((await send({ ...form, password }, { cookies: new Map() })).status, 403, 'login requires the flow cookie');
  form = tokens((await send()).text);
  const listed = await send({ ...form, password });
  assert.equal(listed.status, 200);
  assert.ok(jar.has('workrelay-operator-session'));
  assert.match(listed.text, /Workrelay pending permissions/);
  assert.match(listed.text, /unavailable/, 'fixture has no native server; nothing is fabricated');

  // A decision still needs the operator session cookie plus a fresh single-use CSRF.
  const page = tokens(listed.text);
  const decide = { ...page, session_id: 'ses_example', permission_id: 'per_example', decision: 'once' };
  assert.equal((await send(decide, { cookies: new Map() })).status, 403);
  const session = jar.get('workrelay-operator-session');
  assert.equal((await send(decide, { cookies: new Map([['__Host-workrelay-operator', session]]) })).status, 403,
    'public-origin cookie name is not accepted on the loopback page');
  const refreshed = await send(page);
  assert.equal(refreshed.status, 200);
  assert.equal((await send(page)).status, 403, 'page CSRF is single-use');

  // The main gateway port is unchanged: same page, public-origin Secure cookies, MCP still bearer-only.
  const main = await call(mainPort);
  assert.equal(main.status, 200);
  assert.match([main.headers['set-cookie']].flat()[0], /^__Host-workrelay-flow=[^;]+; Path=\/; Secure; HttpOnly; SameSite=Strict/);
  assert.equal((await call(mainPort, { path: '/mcp', method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 401);

  // Live activity view: loopback only, same operator session.
  for (const path of ['/operator/activity', '/operator/activity/feed'])
    assert.equal((await call(mainPort, { path, headers: { cookie: `workrelay-operator-session=${session}` } })).status, 404, `public ${path}`);
  const cookie = `workrelay-operator-session=${session}`;
  const signedOut = await call(operatorPort, { path: '/operator/activity' });
  assert.equal(signedOut.status, 200); assert.doesNotMatch(signedOut.text, /<script/); assert.match(signedOut.text, /Sign in/);
  const live = await call(operatorPort, { path: '/operator/activity', headers: { cookie } });
  assert.equal(live.status, 200);
  const nonce = /script-src 'nonce-([^']+)'/.exec(live.headers['content-security-policy'])?.[1];
  assert.ok(nonce); assert.match(live.headers['content-security-policy'], /default-src 'none'/); assert.match(live.headers['content-security-policy'], /connect-src 'self'/);
  assert.ok(live.text.includes(`<script nonce="${nonce}">`)); assert.doesNotMatch(live.text, /innerHTML/);
  const csrf = /const csrf = "([a-f0-9]{64})"/.exec(live.text)?.[1]; assert.ok(csrf);
  assert.equal((await call(operatorPort, { path: '/operator/activity/feed', headers: { cookie } })).status, 403, 'feed needs the custom header');
  assert.equal((await call(operatorPort, { path: '/operator/activity/feed', headers: { 'x-workrelay-operator': 'feed' } })).status, 401);
  assert.equal((await call(operatorPort, { path: '/operator/activity/feed', headers: { 'x-workrelay-operator': 'feed', cookie: 'workrelay-operator-session=' + 'A'.repeat(43) } })).status, 401);
  const feed = await call(operatorPort, { path: '/operator/activity/feed', headers: { 'x-workrelay-operator': 'feed', cookie } });
  assert.equal(feed.status, 200); assert.match(feed.headers['content-type'], /application\/json/);
  assert.deepEqual(JSON.parse(feed.text), { error: 'unavailable' }, 'fixture has no native server; nothing is fabricated');
  assert.equal((await call(operatorPort, { path: '/operator/activity/feed', method: 'POST', body: '', headers: { cookie } })).status, 405);
  const reply = (form, headers = {}) => call(operatorPort, { path: '/operator/activity/reply', method: 'POST', body: new URLSearchParams(form).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie, ...headers } });
  const decision = { csrf, session_id: 'ses_example', permission_id: 'per_example', decision: 'once' };
  assert.equal((await reply(decision, { origin: 'https://evil.test' })).status, 403);
  assert.equal((await reply(decision, { cookie: '' })).status, 403);
  assert.equal((await reply({ ...decision, csrf: 'f'.repeat(64) })).status, 403);
  assert.equal((await reply({ ...decision, decision: 'yolo' })).status, 403);
  assert.equal((await reply({ ...decision, extra: '1' })).status, 403);
  const accepted = await reply(decision);
  assert.equal(accepted.status, 200); assert.match(JSON.parse(accepted.text).notice, /Could not record/);
  assert.equal((await call(operatorPort, { path: '/operator/activity/reply', headers: { cookie } })).status, 405);
  assert.match(refreshed.text, /href="\/operator\/activity"/, 'loopback permissions page links the live view');
  assert.match(refreshed.text, /up to two hours after sign-in/);
  // Unauthenticated floods (e.g. a web page firing no-cors GETs) cannot exhaust the operator's budget.
  let limited = 0;
  for (let i = 0; i < 65; i++) if ((await call(operatorPort, { path: '/operator/activity' })).status === 429) limited++;
  assert.ok(limited >= 5, 'anonymous requests are limited');
  assert.equal((await call(operatorPort, { path: '/operator/activity/feed', headers: { 'x-workrelay-operator': 'feed', cookie } })).status, 200);
  assert.equal((await reply(decision)).status, 200);
  // Sign out: needs Origin + CSRF; afterwards the feed is signed out.
  const signout = (form, headers = {}) => call(operatorPort, { path: '/operator/activity/signout', method: 'POST', body: new URLSearchParams(form).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie, ...headers } });
  assert.equal((await signout({ csrf: 'f'.repeat(64) })).status, 403);
  assert.equal((await signout({ csrf }, { origin: 'https://evil.test' })).status, 403);
  const out = await signout({ csrf });
  assert.equal(out.status, 200); assert.match([out.headers['set-cookie']].flat()[0], /^workrelay-operator-session=; Path=\/operator; HttpOnly; SameSite=Strict; Max-Age=0$/);
  assert.equal((await call(operatorPort, { path: '/operator/activity/feed', headers: { 'x-workrelay-operator': 'feed', cookie } })).status, 401);
  assert.equal((await reply(decision)).status, 403);
  assert.doesNotMatch((await call(mainPort)).text, /operator\/activity/);

  await new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); });
  assert.equal(gateway.operatorServer.listening, false, 'operator listener shares the gateway lifetime');
});

test('without local_listen no operator listener is opened', async t => {
  const directory = await issuerState(t);
  const [mainPort, unusedPort] = [await freePort(), await freePort()];
  const gateway = await start(t, validateConfig({ ...baseConfig(directory, mainPort), operator_approvals: { enabled: true, directories: ['/work/dd'] } }));
  assert.equal(gateway.operatorServer, undefined);
  await assert.rejects(call(unusedPort), /ECONNREFUSED/);
});

test('gateway expiry watch: one gateway.log line and one operator alert when the chain nears expiry', async t => {
  const directory = await issuerState(t);
  const mainPort = await freePort();
  const now = 1_900_000_000_000;
  const spawned = [], logged = [];
  const write = process.stderr.write;
  process.stderr.write = function (chunk, ...rest) { logged.push(String(chunk)); return write.call(this, chunk, ...rest); };
  t.after(() => { process.stderr.write = write; });
  const config = validateConfig({ ...baseConfig(directory, mainPort), issuer_token_lifetime: { warn_hours: 72 },
    operator_approvals: { enabled: true, directories: ['/work/dd'], notify_command: ['/usr/bin/true'] } });
  const gateway = createGateway(config, { now: () => now,
    issuerExpiryQuery: async () => ({ refresh_expires: now / 1000 + 30 * 3600, grant_expires: now / 1000 + 80 * 86400 }),
    operatorAlertSpawn: (file, args) => { const entry = { file, args, input: '' }; spawned.push(entry);
      return { on() {}, stdin: { on() {}, end(text) { entry.input = text; } } }; } });
  await new Promise(resolve => gateway.listen(mainPort, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  for (let i = 0; i < 50 && !spawned.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(spawned.length, 1);
  const event = JSON.parse(spawned[0].input);
  assert.equal(event.type, 'workrelay.oauth.expiring');
  assert.equal(event.kind, 'refresh_chain');
  assert.equal(event.hours_left, 30);
  assert.equal(logged.filter(line => /^\d{4}-\d\d-\d\dT[\d:.]+Z issuer expiry warning:/.test(line)).length, 1);
  assert.equal(await gateway.expiryWatch.check(), null, 'announced once per expiry');
  assert.equal(spawned.length, 1);
});

test('gateway expiry watch: operator_alerts alone delivers the expiry event', async t => {
  const directory = await issuerState(t);
  const mainPort = await freePort();
  const now = 1_900_000_000_000, posts = [];
  const gateway = createGateway(validateConfig({ ...baseConfig(directory, mainPort), managed_supervisor_file: undefined,
    operator_alerts: { notify_webhook_url: 'https://alerts.example.test/hook' } }), { now: () => now,
    issuerExpiryQuery: async () => ({ refresh_expires: now / 1000 + 30 * 3600, grant_expires: now / 1000 + 80 * 86400 }),
    operatorAlertFetch: async (url, init) => { posts.push({ url, event: JSON.parse(init.body) }); return { status: 200 }; } });
  await new Promise(resolve => gateway.listen(mainPort, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  for (let i = 0; i < 50 && !posts.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(posts.map(post => [post.url, post.event.type]), [['https://alerts.example.test/hook', 'workrelay.oauth.expiring']]);
});

test('gateway expiry watch without an operator notify target logs only, and real store yields no warning', async t => {
  const directory = await issuerState(t);
  const mainPort = await freePort();
  const gateway = createGateway(validateConfig(baseConfig(directory, mainPort)));
  assert.ok(gateway.expiryWatch);
  // Empty private store: the real metadata query answers, with no active chain.
  assert.deepEqual(await issuerChainExpiry(directory), { refresh_expires: null, grant_expires: null, chain: null });
  assert.equal(await gateway.expiryWatch.check(), null);
});

test('loopback operator sign-in: exponential delay instead of a hard lock, separate from the account lock and OAuth CSRF budget', async t => {
  const directory = await issuerState(t);
  const [mainPort, operatorPort] = [await freePort(), await freePort()];
  const slept = [];
  const gateway = createGateway(validateConfig({ ...baseConfig(directory, mainPort),
    operator_approvals: { enabled: true, directories: ['/work/dd'], local_listen: { port: operatorPort } } }),
  { loopbackSignInDelay: { free: 3, baseMs: 1000, maxMs: 8000 }, operatorSleep: async ms => { slept.push(ms); } });
  await new Promise(resolve => gateway.listen(mainPort, '127.0.0.1', resolve));
  if (!gateway.operatorServer.listening) await new Promise(resolve => gateway.operatorServer.once('listening', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  const tokens = text => ({ flow: /name="flow" value="([^"]+)"/.exec(text)?.[1], csrf: /name="csrf" value="([^"]+)"/.exec(text)?.[1] });
  const local = `http://127.0.0.1:${operatorPort}`;
  async function attempt(secret, { port = operatorPort, originHeader = local, cookieName = 'workrelay-operator-flow' } = {}) {
    const page = await call(port);
    if (page.status !== 200) return page;
    const flowCookie = [page.headers['set-cookie']].flat()[0].split(';')[0].split('=')[1];
    return call(port, { method: 'POST', body: new URLSearchParams({ ...tokens(page.text), password: secret }).toString(),
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: originHeader, cookie: `${cookieName}=${flowCookie}` } });
  }
  // Another local process hammers the loopback sign-in with wrong passwords.
  for (let i = 0; i < 8; i++) assert.equal((await attempt('wrong password from another process')).status, 403, `attempt ${i}`);
  assert.deepEqual(slept, [1000, 2000, 4000, 8000, 8000], 'first 3 free, then doubling up to the cap');
  // Never 429: the operator still signs in (after the capped delay).
  const ok = await attempt(password);
  assert.equal(ok.status, 200);
  assert.match(ok.text, /Workrelay pending permissions/);
  assert.equal(slept.at(-1), 8000);
  // A successful sign-in clears the loopback counter.
  slept.length = 0;
  assert.equal((await attempt('wrong again')).status, 403);
  assert.deepEqual(slept, []);
  // Loopback failures did not touch the account lock used by OAuth and the public page.
  const db = new DatabaseSync(join(directory, 'interactions.sqlite'));
  t.after(() => db.close());
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM attempts WHERE account='person1'").get().n, 0);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM attempts WHERE account='person1' AND locked>0").get().n, 0);
  // (The account hard lock used by OAuth login and the public page is covered
  // in test_issuer_interactions.mjs; the public page needs public-proxy mode.)
  assert.equal((await attempt(password)).status, 200, 'loopback sign-in still available');

  // Separate CSRF budgets: OAuth interaction nonces filling their 128 rows do not block operator sign-in.
  const insert = db.prepare('INSERT INTO csrf(uid,bound,expires,used) VALUES(?,?,?,0)');
  for (let i = 0; i < 128; i++) insert.run(`oauthuid${i}`, 'x', Date.now() + 300000);
  assert.equal((await call(operatorPort)).status, 200, 'operator GET unaffected by a full OAuth CSRF table');
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM csrf WHERE uid LIKE 'oauthuid%'").get().n, 128, 'OAuth rows untouched');
});

test('fw10 M6: local GET floods and the public page budget cannot lock the loopback operator out', async t => {
  const directory = await issuerState(t);
  const [mainPort, operatorPort] = [await freePort(), await freePort()];
  const gateway = createGateway(validateConfig({ ...baseConfig(directory, mainPort),
    operator_approvals: { enabled: true, directories: ['/work/dd'], local_listen: { port: operatorPort } } }),
  { loopbackSignInDelay: { free: 3, baseMs: 1, maxMs: 1 }, operatorSleep: async () => {} });
  await new Promise(resolve => gateway.listen(mainPort, '127.0.0.1', resolve));
  if (!gateway.operatorServer.listening) await new Promise(resolve => gateway.operatorServer.once('listening', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  const tokens = text => ({ flow: /name="flow" value="([^"]+)"/.exec(text)?.[1], csrf: /name="csrf" value="([^"]+)"/.exec(text)?.[1] });
  const local = `http://127.0.0.1:${operatorPort}`;
  const db = new DatabaseSync(join(directory, 'interactions.sqlite'));
  t.after(() => db.close());
  const rows = () => db.prepare('SELECT COUNT(*) AS n FROM csrf').get().n + db.prepare('SELECT COUNT(*) AS n FROM admission').get().n;
  // The operator opens the sign-in form first...
  const form = await call(operatorPort);
  assert.equal(form.status, 200);
  assert.match(tokens(form.text).flow, /^in_/);
  const flowCookie = [form.headers['set-cookie']].flat()[0].split(';')[0].split('=')[1];
  // ...then another local process floods GETs (0.7.0: 429 after 40, 503 after 64 nonces).
  const before = rows();
  const statuses = [];
  for (let n = 0; n < 200; n += 20)
    statuses.push(...(await Promise.all(Array.from({ length: 20 }, () => call(operatorPort)))).map(r => r.status));
  assert.deepEqual([...new Set(statuses)], [200], 'anonymous sign-in GETs are never refused');
  assert.equal(rows(), before, 'an anonymous GET writes no nonce or admission row');
  // The operator's earlier form still works, once.
  const signin = fields => call(operatorPort, { method: 'POST', body: new URLSearchParams(fields).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie: `workrelay-operator-flow=${flowCookie}` } });
  const ok = await signin({ ...tokens(form.text), password });
  assert.equal(ok.status, 200);
  assert.match(ok.text, /Workrelay pending permissions/);
  assert.equal((await signin({ ...tokens(form.text), password })).status, 403, 'a sign-in nonce is single-use');
  const forged = { ...tokens(form.text) }; forged.csrf = forged.csrf.slice(0, -1) + (forged.csrf.endsWith('A') ? 'B' : 'A');
  assert.equal((await signin({ ...forged, password })).status, 403, 'a forged sign-in nonce is refused');
  const session = [ok.headers['set-cookie']].flat().find(c => c.startsWith('workrelay-operator-session=')).split(';')[0];
  const page = tokens(ok.text);
  assert.match(page.flow, /^lo_/, 'loopback decision nonces have their own prefix');
  // The public page's nonce budget (op_) is full: the loopback page is unaffected.
  const insert = db.prepare('INSERT INTO csrf(uid,bound,expires,used) VALUES(?,?,?,0)');
  for (let i = 0; i < 64; i++) insert.run(`op_${String(i).padStart(32, 'x')}`, 'x', Date.now() + 300000);
  // The sign-in budget is used up by "another process".
  db.prepare('INSERT OR REPLACE INTO admission(subject,count,expires) VALUES(?,?,?)').run('lo:post:signin', 300, Date.now() + 300000);
  const late = await call(operatorPort);
  assert.equal((await call(operatorPort, { method: 'POST', body: new URLSearchParams({ ...tokens(late.text), password }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie: [late.headers['set-cookie']].flat()[0].split(';')[0] } })).status, 429, 'valid sign-ins are limited');
  // The signed-in operator is admitted on the session's own budget.
  const refreshed = await call(operatorPort, { method: 'POST', body: new URLSearchParams(page).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie: session } });
  assert.equal(refreshed.status, 200, 'session-admitted refresh despite the anonymous flood and a full public budget');
  // Its own budget (64 lo_ rows) is separate and still enforced.
  const live = db.prepare("SELECT COUNT(*) AS n FROM csrf WHERE uid LIKE 'lo\\_%' ESCAPE '\\'").get().n;
  // +1: the nonce this POST spends is freed before the new one is issued.
  for (let i = live; i < 65; i++) insert.run(`lo_${String(i).padStart(32, 'x')}`, 'x', Date.now() + 300000);
  const full = await call(operatorPort, { method: 'POST', body: new URLSearchParams(tokens(refreshed.text)).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie: session } });
  assert.equal(full.status, 503, 'loopback decision budget exhausted');
  assert.equal((await call(operatorPort)).status, 200, 'sign-in page still served');
});

test('dec22 M2: junk POSTs get 403 without charging the sign-in budget; the operator still signs in', async t => {
  const directory = await issuerState(t);
  const [mainPort, operatorPort] = [await freePort(), await freePort()];
  const gateway = createGateway(validateConfig({ ...baseConfig(directory, mainPort),
    operator_approvals: { enabled: true, directories: ['/work/dd'], local_listen: { port: operatorPort } } }), { operatorSleep: async () => {} });
  await new Promise(resolve => gateway.listen(mainPort, '127.0.0.1', resolve));
  if (!gateway.operatorServer.listening) await new Promise(resolve => gateway.operatorServer.once('listening', resolve));
  t.after(() => new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }));
  const tokens = text => ({ flow: /name="flow" value="([^"]+)"/.exec(text)?.[1], csrf: /name="csrf" value="([^"]+)"/.exec(text)?.[1] });
  const local = `http://127.0.0.1:${operatorPort}`;
  const db = new DatabaseSync(join(directory, 'interactions.sqlite'));
  t.after(() => db.close());
  const count = table => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;
  const post = (fields, { origin: from = local, cookie = '' } = {}) => call(operatorPort, { method: 'POST',
    body: new URLSearchParams(fields).toString(), headers: { 'content-type': 'application/x-www-form-urlencoded', origin: from, ...(cookie ? { cookie } : {}) } });
  const open = async () => { const page = await call(operatorPort); return { fields: tokens(page.text), cookie: [page.headers['set-cookie']].flat()[0].split(';')[0] }; };
  const form = await open(), other = await open();
  const forged = { ...form.fields, csrf: 'A'.repeat(43) };
  // Each kind alone exceeds every budget (0.7.1: 429 for the operator after 120).
  const junk = [
    () => post({ ...form.fields, password }, { origin: 'https://evil.test', cookie: form.cookie }), // wrong Origin, valid nonce
    () => post({ flow: 'x', csrf: 'y' }), // no nonce, no password
    () => post({ ...forged, password }, { cookie: form.cookie }), // forged nonce
    () => post({ ...form.fields, password }, { cookie: other.cookie }), // another flow's cookie
    () => post({ ...form.fields, password, decision: 'once' }, { cookie: form.cookie }), // valid nonce, never spent
    () => post({ ...forged, password }, { cookie: `workrelay-operator-session=${'A'.repeat(43)}` }), // bogus session
    () => post({ ...form.fields, password: 'x'.repeat(4096) }, { cookie: form.cookie }), // over 2 KB
  ];
  for (const send of junk) {
    const statuses = [];
    for (let n = 0; n < 310; n += 31) statuses.push(...(await Promise.all(Array.from({ length: 31 }, send))).map(r => r.status));
    assert.deepEqual([...new Set(statuses)], [403], String(send));
  }
  assert.equal(count('admission'), 0, 'junk is never charged');
  assert.equal(count('operator_spent'), 0); assert.equal(count('attempts'), 0, 'no password was checked');
  assert.equal((await post({ ...form.fields, password }, { cookie: form.cookie })).status, 200, 'the operator signs in');
  assert.deepEqual(db.prepare('SELECT subject,count FROM admission').all().map(row => ({ ...row })), [{ subject: 'lo:post:signin', count: 1 }]);
  // Replays of the spent form are junk too.
  for (let i = 0; i < 5; i++) assert.equal((await post({ ...form.fields, password }, { cookie: form.cookie })).status, 403);
  assert.equal(db.prepare("SELECT count FROM admission WHERE subject='lo:post:signin'").get().count, 1);
});

test('dec22 M2: password verification runs one at a time with a bounded queue', async () => {
  let running = 0, peak = 0; const release = [];
  const verify = createVerifyQueue(async value => { running++; peak = Math.max(peak, running); await new Promise(done => release.push(done)); running--;
    if (value === 'throw') throw Error('bad verifier'); return value === 'right'; }, 2);
  const results = ['wrong', 'throw', 'right', 'right'].map(value => verify(value).catch(() => 'threw'));
  assert.equal(await results[3], null, 'one running and two waiting: the fourth is refused, not queued');
  for (let i = 0; i < 3; i++) { while (!release.length) await new Promise(setImmediate); release.shift()(); await results[i]; }
  assert.deepEqual(await Promise.all(results), [false, 'threw', true, null]);
  assert.equal(peak, 1);
  const next = verify('right'); while (!release.length) await new Promise(setImmediate); release.shift()();
  assert.equal(await next, true, 'the queue drains');
});

test('operator approve/deny decisions are audited to tool-audit.jsonl without secrets (L1)', async t => {
  const directory = await issuerState(t);
  const [mainPort, operatorPort] = [await freePort(), await freePort()];
  const gateway = await start(t, validateConfig({ ...baseConfig(directory, mainPort),
    operator_approvals: { enabled: true, directories: ['/work/dd'], local_listen: { port: operatorPort } } }));
  const local = `http://127.0.0.1:${operatorPort}`;
  const tokens = text => ({ flow: /name="flow" value="([^"]+)"/.exec(text)?.[1], csrf: /name="csrf" value="([^"]+)"/.exec(text)?.[1] });
  const page = await call(operatorPort);
  const flowCookie = [page.headers['set-cookie']].flat()[0].split(';')[0];
  const form = (fields, cookie) => call(operatorPort, { method: 'POST', body: new URLSearchParams(fields).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie } });
  const signedIn = await form({ ...tokens(page.text), password }, flowCookie);
  assert.equal(signedIn.status, 200);
  const session = [signedIn.headers['set-cookie']].flat().find(c => c.startsWith('workrelay-operator-session=')).split(';')[0];
  const decided = await form({ ...tokens(signedIn.text), session_id: 'ses_audit1', permission_id: 'per_audit1', decision: 'always' }, session);
  assert.equal(decided.status, 200);
  const live = await call(operatorPort, { path: '/operator/activity', headers: { cookie: session } });
  const csrf = /const csrf = "([a-f0-9]{64})"/.exec(live.text)[1];
  const reply = await call(operatorPort, { path: '/operator/activity/reply', method: 'POST',
    body: new URLSearchParams({ csrf, session_id: 'ses_audit2', permission_id: 'per_audit2', decision: 'reject' }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: local, cookie: session } });
  assert.equal(reply.status, 200);
  // Rejected before reaching permission_reply (bad CSRF): not a decision, not audited.
  await form({ flow: 'op_' + 'x'.repeat(32), csrf: 'y'.repeat(43), session_id: 'ses_audit3', permission_id: 'per_audit3', decision: 'once' }, session);
  const text = await fs.readFile(join(directory, 'tool-audit.jsonl'), 'utf8');
  const decisions = text.trim().split('\n').map(line => JSON.parse(line)).filter(entry => entry.event === 'operator_decision');
  // The fixture has no native server, so replies fail closed: outcome "error".
  assert.deepEqual(decisions.map(({ ts, ...rest }) => rest), [
    { event: 'operator_decision', session_id: 'ses_audit1', permission_id: 'per_audit1', decision: 'always', listener: 'loopback', outcome: 'error' },
    { event: 'operator_decision', session_id: 'ses_audit2', permission_id: 'per_audit2', decision: 'reject', listener: 'loopback_activity', outcome: 'error' },
  ]);
  for (const secret of [password, session.split('=')[1], csrf, flowCookie.split('=')[1]]) assert.ok(!text.includes(secret), 'no secret values');
  assert.equal((await fs.stat(join(directory, 'tool-audit.jsonl'))).mode & 0o777, 0o600);
});
