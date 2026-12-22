// M1 (v0.7.1): re-authorizing renews a reused grant even when no consent form
// is posted (default grant loader, live issuer browser session). Fake clock,
// synthetic credentials, private temp directory; no runtime config read.
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { createServer, request as httpsRequest } from 'node:https';
import { execFileSync } from 'node:child_process';
import { randomBytes, generateKeyPairSync, createHash } from 'node:crypto';
import argon2 from 'argon2';
import { createLocalInteractions } from '../src/workrelay/issuer_interactions.mjs';
import { createUnexposedIssuerPolicy } from '../src/workrelay/issuer_policy.mjs';

const DAY = 86400;
function memoryAdapter(store) {
  return class MemoryAdapter {
    constructor(model) { this.model = model; }
    key(id) { return `${this.model}:${id}`; }
    async upsert(id, payload, expiresIn) { store.set(this.key(id), { payload: structuredClone(payload), expiresIn, expiresAt: expiresIn ? Date.now() + expiresIn * 1000 : Infinity }); }
    async find(id) { const row = store.get(this.key(id)); return row && row.expiresAt > Date.now() ? structuredClone(row.payload) : undefined; }
    async findByUid(uid) { for (const row of store.values()) if (row.payload.uid === uid && row.expiresAt > Date.now()) return structuredClone(row.payload); return undefined; }
    async findByUserCode() { return undefined; }
    async consume(id) { const row = store.get(this.key(id)); if (row) row.payload.consumed = Math.floor(Date.now() / 1000); }
    async destroy(id) { store.delete(this.key(id)); }
    async revokeByGrantId(grantId) { for (const [key, row] of store) if (row.payload.grantId === grantId) store.delete(key); }
  };
}

test('re-authorization with a live browser session and no consent form renews an old 14-day grant', { timeout: 60000 }, async t => {
  const realNow = Date.now;
  let offset = 0;
  Date.now = () => realNow() + offset;
  t.after(() => { Date.now = realNow; });
  const base = fileURLToPath(new URL('.private-tmp', import.meta.url));
  await fs.mkdir(base, { recursive: true, mode: 0o700 }); await fs.chmod(base, 0o700);
  const directory = await fs.mkdtemp(join(base, 'grant-renewal-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const origin = 'https://issuer.renew.test', resource = origin + '/mcp', clientId = 'renew-client';
  const redirect = 'https://client.renew.test/callback', principal = 'renew-person';
  const password = randomBytes(24).toString('base64url');
  await fs.writeFile(join(directory, 'human.json'), JSON.stringify({ accountId: principal,
    verifier: await argon2.hash(password, { type: argon2.argon2id }) }), { mode: 0o600 });
  const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
  const store = new Map();
  const notices = [], renewals = [], info = console.info;
  console.info = (...args) => { notices.push(args.join(' ')); };
  t.after(() => { console.info = info; });
  const provider = createUnexposedIssuerPolicy({ origin, principal, jwks: { keys: [{ ...key, kid: 'renew', alg: 'RS256', use: 'sig' }] },
    cookieKeys: [randomBytes(32).toString('base64url')], clientId, redirectUris: [redirect], adapter: memoryAdapter(store),
    onGrantRenewed: renewal => renewals.push(renewal),
    findAccount: async (_ctx, id) => ({ accountId: id, claims: async () => ({ sub: id }) }) });
  provider.on('server_error', () => {});
  const life = provider.workrelayTokenLifetime;
  const interactions = createLocalInteractions({ provider, directory, origin, clientId, resource });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=localhost',
    '-keyout', join(directory, 'tls.key'), '-out', join(directory, 'tls.crt'), '-days', '1'], { stdio: 'ignore' });
  const server = createServer({ key: await fs.readFile(join(directory, 'tls.key')), cert: await fs.readFile(join(directory, 'tls.crt')) },
    async (req, res) => { if (!await interactions(req, res)) provider.callback()(req, res); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  const port = server.address().port;
  const jar = new Map();
  async function request(path, { body, headers = {}, method = body ? 'POST' : 'GET', cookies = true } = {}) {
    const pathname = new URL(path, origin).pathname;
    const cookie = [...jar.values()].filter(c => pathname.startsWith(c.path)).map(c => c.pair).join('; ');
    const response = await new Promise((resolve, reject) => {
      const req = httpsRequest({ hostname: '127.0.0.1', port, path, method, rejectUnauthorized: false, agent: false,
        headers: { ...(cookies ? { cookie } : {}), ...headers } }, res => {
        let text = ''; res.on('data', part => { text += part; }); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      }); req.on('error', reject); req.end(body?.toString());
    });
    if (cookies) for (const set of response.headers['set-cookie'] ?? []) {
      const [pair, ...attributes] = set.split(';'), name = pair.slice(0, pair.indexOf('='));
      const cookiePath = attributes.find(s => s.trim().toLowerCase().startsWith('path='))?.trim().slice(5) ?? '/';
      if (pair.endsWith('=') || attributes.some(s => s.trim().toLowerCase() === 'max-age=0')) jar.delete(name + cookiePath);
      else jar.set(name + cookiePath, { pair, path: cookiePath });
    }
    return response;
  }
  async function authorize() {
    let forms = 0;
    const verifier = randomBytes(32).toString('base64url'), challenge = createHash('sha256').update(verifier).digest('base64url');
    let response = await request('/auth?' + new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: redirect,
      scope: 'workrelay:tasks', resource, code_challenge: challenge, code_challenge_method: 'S256', state: 'renew' }));
    for (let step = 0; step < 12; step++) {
      const location = response.headers.location;
      if (location?.startsWith(redirect)) {
        const code = new URL(location).searchParams.get('code');
        const exchanged = await request('/token', { cookies: false, headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirect, code, code_verifier: verifier, resource }) });
        assert.equal(exchanged.status, 200, exchanged.text);
        return { forms, tokens: JSON.parse(exchanged.text) };
      }
      if (location) { const next = new URL(location, origin); response = await request(next.pathname + next.search); continue; }
      assert.equal(response.status, 200, response.text);
      const csrf = response.text.match(/name="csrf" value="([^"]+)"/)?.[1];
      const action = response.text.match(/<form[^>]*action="([^"]+)"/)?.[1];
      forms++;
      response = await request(new URL(action, origin).pathname, { headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ csrf, ...(response.text.includes('type="password"') ? { password } : { decision: 'approve' }) }) });
    }
    throw Error('authorization did not complete');
  }
  const grantRows = () => [...store.entries()].filter(([k]) => k.startsWith('Grant:'));
  const liveRefreshTTL = () => [...store.entries()].filter(([k, row]) => k.startsWith('RefreshToken:') && !row.payload.consumed)
    .map(([, row]) => row.expiresIn);

  const first = await authorize();
  assert.equal(first.forms, 2, 'first authorization: sign-in and consent forms');
  assert.equal(grantRows().length, 1);
  assert.deepEqual(renewals, [], 'a grant the human just consented to is not a silent renewal');
  const grantId = grantRows()[0][0].slice('Grant:'.length);
  // A grant saved by 0.6.x: 14-day expiry.
  const legacy = await provider.Grant.find(grantId);
  legacy.exp = Math.floor(Date.now() / 1000) + 14 * DAY;
  await legacy.save();
  assert.equal(store.get(`Grant:${grantId}`).expiresIn, 14 * DAY);

  offset = 10 * DAY * 1000; // the issuer browser session (14 days) is still live
  const again = await authorize();
  assert.equal(again.forms, 0, 'default grant loader reused the grant with no prompt');
  assert.equal(grantRows().length, 1, 'same grant reused, not replaced');
  const now = Math.floor(Date.now() / 1000);
  const renewed = await provider.Grant.find(grantId);
  assert.ok(renewed.exp >= now + life.absoluteSeconds - 5, 'grant renewed to the full grant TTL');
  assert.ok(store.get(`Grant:${grantId}`).expiresIn >= life.absoluteSeconds - 5);
  assert.equal(renewals.length, 1, 'one report per silent renewal');
  assert.equal(renewals[0].previous, legacy.exp);
  assert.equal(renewals[0].expires, renewed.exp);
  // The chain started by this authorization gets the full sliding window, not
  // the 4 days left on the old grant.
  const ttls = liveRefreshTTL();
  assert.ok(ttls.includes(life.refreshSeconds), JSON.stringify(ttls));
  // A renewed grant is never shortened by a later authorization.
  offset += DAY * 1000;
  await authorize();
  assert.ok((await provider.Grant.find(grantId)).exp >= renewed.exp);
  assert.equal(renewals.length, 2);
  // An unusable request ends on our own error page.
  const failed = await request('/auth?' + new URLSearchParams({ response_type: 'code', client_id: '<b>nobody</b>', redirect_uri: redirect }));
  assert.equal(failed.status, 400);
  assert.match(failed.text, /<h1>Sign-in error<\/h1><p>error: invalid_/);
  assert.doesNotMatch(failed.text, /<b>nobody/);
  assert.match(failed.headers['content-security-policy'], /default-src 'none'/);
  assert.deepEqual(notices.filter(line => line.includes('NOTICE')), [], 'no provider default is in use');
});
