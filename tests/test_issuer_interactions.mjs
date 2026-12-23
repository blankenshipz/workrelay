import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, createHash, createPublicKey } from 'node:crypto';
import { createServer, request as httpsRequest } from 'node:https';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import { promises as fs } from 'node:fs';
import { privateTmpdir as tmpdir } from './support/private_tmp.mjs';
import { join } from 'node:path';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import argon2 from 'argon2';
import { importJWK, jwtVerify } from 'jose';
import { createIssuerAdapter } from '../src/workrelay/oidc_adapter.mjs';
import { createGateway } from '../src/workrelay/mcp.mjs';
import { createUnexposedIssuerPolicy, loadPreapprovedChatGPTGrant, createPreapprovalDiagnostic, createAuthorizationOutcomeDiagnostic, CHATGPT_CIMD_ID, CHATGPT_CIMD_REDIRECT } from '../src/workrelay/issuer_policy.mjs';

test('authorization outcome recorder is finite, private, exclusive, expiring and nonthrowing', async t => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'workrelay-auth-outcome-')); await fs.chmod(dir, 0o700);
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const arm = join(dir, 'authorization-outcome.arm'), receipt = join(dir, 'authorization-outcome.receipt.json');
  const now = 1000000, attemptId = randomBytes(16).toString('hex');
  const data = { target: 'authorization-outcome', attemptId, issuedAt: now, expiresAt: now + 1800000 };
  const record = createAuthorizationOutcomeDiagnostic(dir, { now: () => now });
  for (const invalid of [{ ...data, expiresAt: now }, { ...data, expiresAt: now + 1800001 }, { ...data, issuedAt: now + 1 }, { ...data, extra: 'PRIVATE' }]) {
    await fs.writeFile(arm, JSON.stringify(invalid), { mode: 0o600 }); record('success_response_prepared');
    await assert.rejects(fs.access(receipt));
  }
  await fs.writeFile(arm, JSON.stringify(data), { mode: 0o600 });
  record('malicious PRIVATE'); await assert.rejects(fs.access(receipt));
  await fs.chmod(arm, 0o644); assert.doesNotThrow(() => record('other')); await assert.rejects(fs.access(receipt));
  await fs.chmod(arm, 0o600);
  const url = new URL('../src/workrelay/issuer_policy.mjs', import.meta.url).href;
  const script = `import {createAuthorizationOutcomeDiagnostic} from ${JSON.stringify(url)}; createAuthorizationOutcomeDiagnostic(process.argv[1],{now:()=>${now}})('other');`;
  await Promise.all([1, 2].map(() => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script, dir], { stdio: 'ignore' });
    child.once('error', reject); child.once('exit', code => code === 0 ? resolve() : reject(Error('recorder failed')));
  })));
  const captured = await fs.readFile(receipt, 'utf8');
  assert.deepEqual(JSON.parse(captured), { attemptId, stage: 'authorization', outcome: 'authorization_error', errorClass: 'other' });
  assert.equal((await fs.stat(receipt)).mode & 0o777, 0o600);
  await fs.writeFile(arm, JSON.stringify(data), { mode: 0o600 }); record('success_response_prepared');
  assert.equal(await fs.readFile(receipt, 'utf8'), captured);
});

test('preapproval next-denial mode has absolute 30-minute bounds and independent exclusive restart-safe files', async t => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'workrelay-next-denial-'));
  await fs.chmod(dir, 0o700);
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const arm = join(dir, 'preapproval-next.arm'), used = join(dir, 'preapproval-next.used');
  const receipt = join(dir, 'preapproval-next.receipt.json');
  const start = 1000000, attemptId = randomBytes(16).toString('hex');
  const data = { target: 'preapproval', attemptId, issuedAt: start, expiresAt: start + 1800000 };
  const present = file => fs.access(file).then(() => true, () => false);
  const write = value => fs.writeFile(arm, JSON.stringify(value), { mode: 0o600 });
  for (const [value, instant] of [
    [{ ...data, expiresAt: start + 1800001 }, start],
    [{ ...data, issuedAt: start + 1 }, start],
    [data, data.expiresAt], [data, data.expiresAt + 1],
    [{ ...data, issuedAt: undefined }, start],
    [{ ...data, extra: 'PRIVATE_MARKER' }, start],
    [{ ...data, attemptId: 'invalid' }, start],
  ]) {
    await write(value);
    createPreapprovalDiagnostic(dir, { nextDenial: true, now: () => instant })('scope_other');
    assert.equal(await present(used), false);
    assert.equal(await present(receipt), false);
  }
  await write(data);
  const record = createPreapprovalDiagnostic(dir, { nextDenial: true, now: () => start });
  record('scope_other PRIVATE_MARKER'); record({ reason: 'scope_other' });
  assert.equal(await present(used), false, 'only fixed primitive enum accepted');
  await fs.rename(arm, arm + '.saved'); await fs.symlink(arm + '.saved', arm);
  record('scope_other');
  assert.equal(await present(used), false, 'symlink refused');
  await fs.unlink(arm); await fs.rename(arm + '.saved', arm);
  await fs.writeFile(receipt, '{}', { mode: 0o600 });
  record('scope_other');
  assert.equal(await present(used), false, 'stale receipt alone refuses capture');
  await fs.unlink(receipt);
  createPreapprovalDiagnostic(dir, { now: () => start + 300000 })('scope_other');
  assert.equal(await present(used), false, 'default mode never reads longer-mode arm');
  const legacy = join(dir, 'origin-post.arm');
  await fs.writeFile(legacy, JSON.stringify({ target: 'preapproval', attemptId, expiresAt: start + 120001 }), { mode: 0o600 });
  createPreapprovalDiagnostic(dir, { now: () => start })('scope_other');
  assert.equal(await present(join(dir, 'origin-post.used')), false, 'legacy120s cap unchanged');
  await fs.chmod(arm, 0o644);
  createPreapprovalDiagnostic(dir, { nextDenial: true, now: () => start })('scope_other');
  assert.equal(await present(used), false);
  await fs.chmod(arm, 0o600);
  await fs.chmod(dir, 0o755);
  assert.doesNotThrow(() => createPreapprovalDiagnostic(dir, { nextDenial: true, now: () => start })('scope_other'));
  assert.equal(await present(used), false, 'diagnostic errors never escape');
  await fs.chmod(dir, 0o700);
  const url = new URL('../src/workrelay/issuer_policy.mjs', import.meta.url).href;
  const script = `import { createPreapprovalDiagnostic } from ${JSON.stringify(url)};
    createPreapprovalDiagnostic(process.argv[1], { nextDenial:true, now:()=>${data.expiresAt - 1} })('scope_other');`;
  await Promise.all(Array.from({ length: 2 }, () => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script, dir], { stdio: 'ignore' });
    child.once('error', reject); child.once('exit', code => code === 0 ? resolve() : reject(Error('diagnostic child failed')));
  })));
  const captured = await fs.readFile(receipt, 'utf8');
  assert.deepEqual(JSON.parse(captured), { attemptId, stage: 'preapproval', rejectionClass: 'scope_other' });
  assert.equal((await fs.stat(receipt)).mode & 0o777, 0o600);
  assert.equal(await present(arm), false);
  await write(data); // a reconstructed recorder cannot overwrite old evidence
  createPreapprovalDiagnostic(dir, { nextDenial: true, now: () => start + 300000 })('account');
  assert.equal(await fs.readFile(receipt, 'utf8'), captured);
  await fs.unlink(receipt);
  createPreapprovalDiagnostic(dir, { nextDenial: true, now: () => start + 300000 })('account');
  assert.equal(await present(receipt), false, 'used marker blocks restart even if receipt removed');
});

test('preapproval denial recorder is bounded, exclusive, categorical and target-specific', async t => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'workrelay-preauth-diagnostic-'));
  await fs.chmod(dir, 0o700);
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const arm = join(dir, 'origin-post.arm'), used = join(dir, 'origin-post.used');
  const receipt = join(dir, 'origin-post.receipt.json');
  const record = createPreapprovalDiagnostic(dir);
  const attemptId = randomBytes(16).toString('hex');
  const prepare = (target, expiresAt = Date.now() + 60000) => fs.writeFile(arm,
    JSON.stringify({ target, attemptId, expiresAt }), { mode: 0o600 });
  await prepare('consent'); record('scope_other');
  assert.equal(await fs.access(used).then(() => true, () => false), false);
  await prepare('preapproval', Date.now() - 1); record('scope_other');
  assert.equal(await fs.access(used).then(() => true, () => false), false);
  await prepare('preapproval'); await fs.chmod(arm, 0o644); record('scope_other');
  assert.equal(await fs.access(used).then(() => true, () => false), false);
  await fs.chmod(arm, 0o600); record('PRIVATE_MARKER');
  assert.equal(await fs.access(used).then(() => true, () => false), false);
  await assert.rejects(loadPreapprovedChatGPTGrant({ oidc: {
    account: { accountId: 'synthetic' }, session: { accountId: 'synthetic' },
    client: { clientId: CHATGPT_CIMD_ID }, params: { client_id: CHATGPT_CIMD_ID,
      redirect_uri: CHATGPT_CIMD_REDIRECT, resource: 'https://issuer.example.test/mcp',
      scope: 'openid PRIVATE_MARKER', response_type: 'code' },
  } }, { principal: 'synthetic', resource: 'https://issuer.example.test/mcp', onDenied: record }),
  error => error.error === 'access_denied');
  assert.deepEqual(JSON.parse(await fs.readFile(receipt, 'utf8')),
    { attemptId, stage: 'preapproval', rejectionClass: 'scope_other', scopeClass: 'valid-2-1-2' });
  assert.equal((await fs.stat(receipt)).mode & 0o777, 0o600);
  await prepare('preapproval'); record('account');
  assert.equal(JSON.parse(await fs.readFile(receipt, 'utf8')).rejectionClass, 'scope_other');
});

test('scope mismatch classification is finite and never persists unknown scope text', async t => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'workrelay-scope-class-'));
  await fs.chmod(dir, 0o700);
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const resource = 'https://issuer.example.test/mcp';
  for (const [scope, expected] of [
    ['openid', 'valid-2-0-1'], ['offline_access', 'valid-4-0-1'],
    ['workrelay:tasks offline_access profile email openid', 'valid-31-0-5'],
    ['PRIVATE_UNKNOWN_MARKER', 'valid-0-1-1'],
    ['workrelay:tasks PRIVATE_UNKNOWN_MARKER', 'valid-1-1-2'],
    ['workrelay:tasks workrelay:tasks', 'valid-1-0-2'],
    [Array(9).fill('openid').join(' '), 'valid-2-0-many'],
    [' workrelay:tasks', 'invalid'], ['workrelay:tasks  openid', 'invalid'],
    ['workrelay:tasks\topenid', 'invalid'], [['openid'], 'nonstring'],
    ['X'.repeat(4097), 'overlong'],
  ]) {
    const attemptId = randomBytes(16).toString('hex'), issuedAt = Date.now();
    await fs.writeFile(join(dir, 'preapproval-next.arm'), JSON.stringify({ target: 'preapproval',
      attemptId, issuedAt, expiresAt: issuedAt + 1800000 }), { mode: 0o600, flag: 'wx' });
    await assert.rejects(loadPreapprovedChatGPTGrant({ oidc: {
      account: { accountId: 'synthetic' }, session: { accountId: 'synthetic' },
      client: { clientId: CHATGPT_CIMD_ID }, params: { client_id: CHATGPT_CIMD_ID,
        redirect_uri: CHATGPT_CIMD_REDIRECT, resource, scope, response_type: 'code' },
    } }, { principal: 'synthetic', resource, onDenied: createPreapprovalDiagnostic(dir, { nextDenial: true }) }),
    error => error.error === 'access_denied');
    const text = await fs.readFile(join(dir, 'preapproval-next.receipt.json'), 'utf8');
    assert.deepEqual(JSON.parse(text), { attemptId, stage: 'preapproval', rejectionClass: 'scope_other', scopeClass: expected });
    assert.equal(text.includes('PRIVATE_UNKNOWN_MARKER'), false);
    // Independent synthetic cases, not a production rearm mechanism.
    await fs.unlink(join(dir, 'preapproval-next.receipt.json'));
    await fs.unlink(join(dir, 'preapproval-next.used'));
  }
});

test('scope recorder refuses caller-supplied nonfinite classifications', async t => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'workrelay-scope-output-'));
  await fs.chmod(dir, 0o700); t.after(() => fs.rm(dir, { recursive: true, force: true }));
  for (const classification of ['PRIVATE_UNKNOWN_MARKER', 'valid-32-0-1', 'valid-1-0-1\n', { raw: 'PRIVATE_UNKNOWN_MARKER' }]) {
    const attemptId = randomBytes(16).toString('hex');
    await fs.writeFile(join(dir, 'origin-post.arm'), JSON.stringify({ target: 'preapproval', attemptId,
      expiresAt: Date.now() + 60000 }), { mode: 0o600 });
    createPreapprovalDiagnostic(dir)('scope_other', classification);
    assert.deepEqual(JSON.parse(await fs.readFile(join(dir, 'origin-post.receipt.json'), 'utf8')),
      { attemptId, stage: 'preapproval', rejectionClass: 'scope_other' });
    await fs.unlink(join(dir, 'origin-post.receipt.json')); await fs.unlink(join(dir, 'origin-post.used'));
  }
});

test('preapproval hook rejects account and capability escalation and cannot resurrect referenced revoked grants', async () => {
  let created = 0;
  const principal = 'synthetic-account', resource = 'https://issuer.example.test/mcp';
  const context = () => ({ oidc: { account: { accountId: principal },
    session: { accountId: principal, grantIdFor: () => undefined }, client: { clientId: CHATGPT_CIMD_ID },
    params: { client_id: CHATGPT_CIMD_ID, redirect_uri: CHATGPT_CIMD_REDIRECT, resource,
      scope: 'workrelay:tasks', response_type: 'code' },
    provider: { Grant: class { constructor() { created++; } static async find() { return undefined; } } } } });
  for (const mutate of [
    c => { c.account.accountId = 'wrong'; }, c => { c.session.accountId = 'wrong'; },
    c => { c.account = undefined; }, c => { c.client.clientId = 'wrong'; },
    c => { c.params.client_id = 'wrong'; }, c => { c.params.resource += '/wrong'; },
    c => { c.params.redirect_uri = 'https://wrong.example.test'; },
    c => { c.params.scope += ' profile'; }, c => { c.params.scope = ''; },
    c => { c.params.resource = [resource, 'https://wrong.example.test']; },
  ]) {
    const ctx = context(); mutate(ctx.oidc);
    await assert.rejects(loadPreapprovedChatGPTGrant(ctx, { principal, resource }),
      error => error.error === 'access_denied');
  }
  assert.equal(created, 0, 'denied requests never create a grant');
  const revokedContext = context(); revokedContext.oidc.session.grantIdFor = () => 'synthetic-revoked';
  assert.equal(await loadPreapprovedChatGPTGrant(revokedContext, { principal, resource }), undefined);
  assert.equal(created, 0, 'missing revoked grant requires provider consent, not automatic replacement');
  const cases = [
    ['account', c => { c.account = undefined; }],
    ['session', c => { c.session.accountId = 'wrong'; }],
    ['client', c => { c.client.clientId = 'wrong'; }],
    ['client', c => { c.params.client_id = 'wrong'; }],
    ['redirect', c => { c.params.redirect_uri += '/wrong'; }],
    ['resource_absent', c => { delete c.params.resource; }],
    ['resource_array', c => { c.params.resource = []; }],
    ['resource_array', c => { c.params.resource = Array(1); }],
    ['resource_array', c => { c.params.resource = [resource, , resource]; }],
    ['resource_array', c => { c.params.resource = [new String(resource)]; }],
    ['resource_array', c => { c.params.resource = Array(9).fill(resource); }],
    ['resource_array', c => { c.params.resource = [resource, 'https://wrong.example.test']; }],
    ['resource_other', c => { c.params.resource += '/wrong'; }],
    ['scope_absent', c => { delete c.params.scope; }],
    ['scope_other', c => { c.params.scope = 'openid'; }],
    ['scope_other', c => { c.params.scope = 'workrelay:tasks profile'; }],
    ['response_type', c => { c.params.response_type = 'token'; }],
  ];
  for (const [expected, mutate] of cases) {
    const ctx = context(); mutate(ctx.oidc);
    const observed = [];
    await assert.rejects(loadPreapprovedChatGPTGrant(ctx, { principal, resource,
      onDenied: category => observed.push(category) }), error => error.error === 'access_denied');
    assert.deepEqual(observed, [expected]);
    await assert.rejects(loadPreapprovedChatGPTGrant(ctx, { principal, resource,
      onDenied: createPreapprovalDiagnostic('/nonexistent-diagnostic-directory', { nextDenial: true }) }),
    error => error.error === 'access_denied');
  }
  assert.equal(created, 0);
  for (const resourceValue of [[resource], [resource, resource]]) {
    const ctx = context(); ctx.oidc.params.resource = resourceValue;
    let saved = false, granted;
    ctx.oidc.provider.Grant = class {
      constructor(input) { assert.deepEqual(input, { accountId: principal, clientId: CHATGPT_CIMD_ID }); }
      addResourceScope(target, scope) { granted = [target, scope]; }
      async save() { saved = true; }
    };
    await loadPreapprovedChatGPTGrant(ctx, { principal, resource });
    assert.equal(saved, true);
    assert.deepEqual(granted, [resource, 'workrelay:tasks']);
  }
});
import { createLocalInteractions, createOriginDiagnostic, provisionLocalHuman } from '../src/workrelay/issuer_interactions.mjs';

test('one-shot origin diagnostic persists categories only and does not decide HTTP authorization', async t => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-origin-diag-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const origin = 'https://issuer.example.test', hostname = 'issuer.example.test';
  const capture = createOriginDiagnostic({ directory, origin, hostname });
  const arm = join(directory, 'origin-post.arm'), receipt = join(directory, 'origin-post.receipt.json');
  const used = join(directory, 'origin-post.used');
  const run = async ({ originValue, status, stage, referer, fetchSite, host = hostname }) => {
    const attemptId = randomBytes(16).toString('hex');
    await fs.writeFile(arm, JSON.stringify({ expiresAt: Date.now() + 60000, attemptId }), { mode: 0o600, flag: 'wx' });
    const req = { method: 'POST', url: '/interaction/test',
      rawHeaders: ['Host', host, ...(originValue === undefined ? [] : ['Origin', originValue])],
      headers: { host, ...(originValue === undefined ? {} : { origin: originValue }),
        referer, 'sec-fetch-site': fetchSite, authorization: 'Bearer SYNTHETIC_PRIVATE_MARKER',
        cookie: 'SYNTHETIC_PRIVATE_MARKER' } };
    const res = new EventEmitter(); res.statusCode = status;
    const observed = capture(req, res);
    assert.ok(observed);
    if (stage === 'interaction') observed.reachedInteraction();
    res.emit('finish');
    const data = JSON.parse(await fs.readFile(receipt, 'utf8'));
    assert.equal((await fs.stat(receipt)).mode & 0o777, 0o600);
    assert.deepEqual(Object.keys(data).sort(),
      ['attemptId', 'hostMatch', 'origin', 'refererOriginMatch', 'secFetchSite', 'stage', 'status', 'rejectionClass'].sort());
    assert.equal(data.attemptId, attemptId);
    assert.equal(JSON.stringify(data).includes('SYNTHETIC_PRIVATE_MARKER'), false);
    assert.equal(JSON.stringify(data).includes('other.example.test'), false);
    assert.equal(JSON.stringify(data).includes('/interaction/test'), false);
    assert.equal(capture(req, res), null, 'one POST consumes the arm');
    await fs.unlink(used); await fs.unlink(receipt);
    const { attemptId: _attemptId, ...categories } = data;
    return categories;
  };
  assert.deepEqual(await run({ originValue: undefined, status: 400, stage: 'outer' }),
    { origin: 'absent', refererOriginMatch: false, secFetchSite: 'absent', hostMatch: true,
      status: 400, stage: 'outer', rejectionClass: 'none' });
  assert.equal((await run({ originValue: 'null', status: 400, stage: 'outer', fetchSite: 'cross-site' })).origin, 'null');
  const accepted = await run({ originValue: origin, status: 403, stage: 'interaction',
    referer: origin + '/interaction/test', fetchSite: 'same-origin' });
  assert.equal(accepted.origin, 'equal');
  assert.equal(accepted.refererOriginMatch, true);
  assert.equal(accepted.secFetchSite, 'same-origin');
  assert.equal((await run({ originValue: 'https://other.example.test', status: 400,
    stage: 'outer', host: 'other.example.test', fetchSite: 'attacker-secret' })).origin, 'other');
  await fs.writeFile(arm, JSON.stringify({ expiresAt: Date.now() + 60000,
    attemptId: randomBytes(16).toString('hex') }), { mode: 0o600 });
  await fs.chmod(arm, 0o644);
  assert.equal(capture({ method: 'POST', url: '/interaction/test', rawHeaders: [], headers: {} },
    new EventEmitter()), null, 'insecure arm fails closed');
  assert.equal(await fs.access(used).then(() => true, () => false), false);
  await fs.unlink(arm);
  await fs.writeFile(arm, JSON.stringify({ expiresAt: Date.now() - 1,
    attemptId: randomBytes(16).toString('hex') }), { mode: 0o600 });
  assert.equal(capture({ method: 'POST', url: '/interaction/test', rawHeaders: [], headers: {} },
    new EventEmitter()), null, 'expired arm does not capture');
});

test('diagnostic claim is exclusive; a failed publication or stale receipt cannot masquerade as a fresh attempt', async t => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-origin-atomic-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const arm = join(directory, 'origin-post.arm'), used = join(directory, 'origin-post.used');
  const receipt = join(directory, 'origin-post.receipt.json');
  const request = { method: 'POST', url: '/interaction/synthetic', rawHeaders: ['Host', 'issuer.example.test'],
    headers: { host: 'issuer.example.test', cookie: 'PRIVATE_MARKER' } };
  const response = () => Object.assign(new EventEmitter(), { statusCode: 400 });
  const armAttempt = async () => {
    const id = randomBytes(16).toString('hex');
    await fs.writeFile(arm, JSON.stringify({ attemptId: id, expiresAt: Date.now() + 60000 }),
      { mode: 0o600, flag: 'wx' });
    return id;
  };
  let interrupted = false;
  const capture = createOriginDiagnostic({ directory, origin: 'https://issuer.example.test',
    hostname: 'issuer.example.test', beforePublish: () => {
      if (!interrupted) { interrupted = true; throw Error('synthetic publication interruption'); }
    } });
  const initial = await armAttempt();
  const first = response(), second = response();
  assert.ok(capture(request, first));
  assert.equal(capture(request, second), null, 'only the first simultaneous POST claims this arm');
  first.emit('finish');
  assert.equal(await fs.access(receipt).then(() => true, () => false), false,
    'interrupted temp is not published as partial JSON');
  assert.deepEqual((await fs.readdir(directory)).sort(), ['origin-post.used']);
  const retryId = await armAttempt();
  assert.notEqual(retryId, initial);
  assert.equal(capture(request, response()), null, 'used marker denies re-arm even without a receipt');
  await fs.unlink(arm); await fs.unlink(used); // simulated deliberate offline cleanup
  const successful = await armAttempt();
  const final = response(); assert.ok(capture(request, final)); final.emit('finish');
  assert.equal(JSON.parse(await fs.readFile(receipt, 'utf8')).attemptId, successful);
  assert.equal((await fs.stat(receipt)).mode & 0o777, 0o600);
  await fs.unlink(used); // stale receipt still denies a re-arm after incomplete cleanup
  const later = await armAttempt();
  assert.equal(capture(request, response()), null, 'stale receipt denies new attempt');
  assert.equal(JSON.parse(await fs.readFile(receipt, 'utf8')).attemptId, successful);
  assert.notEqual(later, successful);
});

test('consent-only one-shot records actual rejection branches without values; login cannot consume arm', async t => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-consent-diagnostic-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  await fs.writeFile(join(directory, 'human.json'), JSON.stringify({ accountId: 'synthetic-account',
    verifier: '$argon2id$synthetic-unused' }), { mode: 0o600 });
  const origin = 'https://issuer.example.test', clientId = 'synthetic-client', resource = origin + '/mcp';
  let details, grantFailure = false, throwFailure = false;
  const provider = { interactionDetails: async () => details,
    Grant: class { constructor({ accountId, clientId }) { this.accountId = grantFailure ? 'wrong' : accountId; this.clientId = clientId; }
      addResourceScope() {} async save() { if (throwFailure) throw Error('PRIVATE_MARKER'); return 'synthetic-grant'; } },
    interactionFinished: async (_req, res) => { res.writeHead(303); res.end(); } };
  const capture = createOriginDiagnostic({ directory, origin, hostname: 'issuer.example.test' });
  const handler = createLocalInteractions({ provider, directory, origin, clientId, resource,
    captureConsent: (req, res) => capture(req, res, 'consent') });
  async function call(method, fields = '', headers = {}) {
    const req = Readable.from([fields]);
    Object.assign(req, { method, url: '/interaction/synthetic', socket: { remoteAddress: '127.0.0.1' },
      headers: { host: 'issuer.example.test', origin, 'content-type': 'application/x-www-form-urlencoded', ...headers } });
    req.rawHeaders = Object.entries(req.headers).flat();
    const res = new EventEmitter();
    Object.assign(res, { headers: {}, text: '', statusCode: 200,
      setHeader(name, value) { this.headers[name] = value; },
      writeHead(status, values = {}) { this.statusCode = status; Object.assign(this.headers, values); },
      end(value = '') { this.text += value; this.emit('finish'); } });
    // Same outer invocation as gateway: consent-target arm must not claim here.
    assert.equal(capture(req, res), null);
    await handler(req, res);
    return res;
  }
  for (const category of ['provider_context', 'origin', 'form', 'csrf_session_binding', 'account', 'scope', 'grant', 'caught_failure', 'none']) {
    details = { uid: 'synthetic', params: { client_id: clientId }, prompt: { name: 'consent', details: {} },
      session: { uid: 'synthetic-session', accountId: category === 'account' ? 'wrong' : 'synthetic-account' } };
    grantFailure = category === 'grant'; throwFailure = category === 'caught_failure';
    const page = await call('GET');
    const cookie = page.headers['set-cookie'].split(';')[0];
    const token = page.text.match(/name="csrf" value="([^"]+)"/)[1];
    const attemptId = randomBytes(16).toString('hex');
    await fs.writeFile(join(directory, 'origin-post.arm'), JSON.stringify({ attemptId,
      expiresAt: Date.now() + 60000, target: 'consent' }), { mode: 0o600, flag: 'wx' });
    // A login POST fails Origin but must leave this consent arm available.
    details.prompt.name = 'login';
    assert.equal((await call('POST', '', { origin: 'null' })).statusCode, 403);
    assert.equal(await fs.access(join(directory, 'origin-post.used')).then(() => true, () => false), false);
    details.prompt.name = 'consent';
    if (category === 'provider_context') details.params.client_id = 'wrong';
    if (category === 'scope') details.prompt.details = { missingOIDCScope: ['synthetic-forbidden'] };
    const body = new URLSearchParams({ csrf: category === 'csrf_session_binding' ? 'wrong' : token,
      decision: category === 'form' ? 'invalid' : 'approve' });
    const result = await call('POST', body.toString(), { cookie, origin: category === 'origin' ? 'null' : origin });
    assert.equal(result.statusCode, category === 'none' ? 303 : 403);
    const receipt = JSON.parse(await fs.readFile(join(directory, 'origin-post.receipt.json'), 'utf8'));
    assert.equal(receipt.attemptId, attemptId);
    assert.equal(receipt.consentRejection, category);
    assert.deepEqual(Object.keys(receipt).sort(), ['attemptId','origin','refererOriginMatch','secFetchSite',
      'hostMatch','status','stage','rejectionClass','consentRejection'].sort());
    assert.equal(receipt.stage, 'interaction');
    assert.equal(JSON.stringify(receipt).includes('synthetic'), false);
    assert.equal(JSON.stringify(receipt).includes('PRIVATE_MARKER'), false);
    assert.equal(capture({ method: 'POST', url: '/interaction/synthetic' }, new EventEmitter(), 'consent'), null);
    await fs.unlink(join(directory, 'origin-post.used'));
    await fs.unlink(join(directory, 'origin-post.receipt.json'));
  }
});

for (const registration of ['static', 'chatgpt-cimd', 'chatgpt-preapproved']) test(`${registration}: provisioning refuses non-TTY; actual HTTPS provider interaction requires CSRF, password and consent`, async t => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-interaction-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));
  await assert.rejects(provisionLocalHuman({ directory, accountId: 'person1' }), /local TTY/);
  // Synthetic test fixture, not a production provisioning route or password.
  const fixturePassword = randomBytes(32).toString('base64url');
  await fs.writeFile(join(directory, 'human.json'), JSON.stringify({ accountId: 'person1',
    verifier: await argon2.hash(fixturePassword, { type: argon2.argon2id }) }), { mode: 0o600 });
  const privateKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=localhost',
    '-keyout', join(directory, 'tls.key'), '-out', join(directory, 'tls.crt'), '-days', '1'], { stdio: 'ignore' });
  const origin = 'https://issuer.example.test';
  const preapproveChatGPT = registration === 'chatgpt-preapproved';
  const cimd = registration !== 'static';
  const clientId = cimd ? CHATGPT_CIMD_ID : 'approved-client';
  const redirect = cimd ? CHATGPT_CIMD_REDIRECT : 'https://client.example.test/callback';
  let documentFetches = 0;
  let accountLookups = 0;
  const deniedCategories = [];
  const deniedScopeClasses = [];
  const authorizationOutcomes = [];
  const provider = createUnexposedIssuerPolicy({ origin, principal: 'person1',
    jwks: { keys: [{ ...privateKey, kid: 'test', alg: 'RS256', use: 'sig' }] },
    cookieKeys: [randomBytes(32).toString('base64url')], clientId,
    clientRegistration: cimd ? 'chatgpt-cimd' : 'static', preapproveChatGPT,
    onPreapprovalDenied: (category, classification) => { deniedCategories.push(category); if (classification) deniedScopeClasses.push(classification); },
    onAuthorizationOutcome: category => { authorizationOutcomes.push(category); throw Error('synthetic diagnostic failure'); },
    ...(cimd ? { fetchClientDocument: async (id, options) => {
      assert.equal(id, CHATGPT_CIMD_ID);
      assert.equal(options.redirect, 'manual');
      assert.ok(options.dispatcher, 'maintained provider supplies restricted dispatcher');
      documentFetches++;
      // Official public metadata shape observed 2026-10-16. Only this network
      // fetch is isolated; policy validation and provider client resolution run.
      return new Response(JSON.stringify({ client_id: CHATGPT_CIMD_ID,
        redirect_uris: [CHATGPT_CIMD_REDIRECT], token_endpoint_auth_method: 'private_key_jwt',
        token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
        jwks_uri: 'https://chatgpt.com/oauth/jwks.json' }),
        { headers: { 'content-type': 'application/json' } });
    } } : {}),
    redirectUris: [redirect], adapter: createIssuerAdapter(directory),
    findAccount: async (_ctx, id) => { accountLookups++;
      return id === 'person1' ? { accountId: id, claims: async () => ({ sub: id }) } : undefined; } });
  let originalDiscovery;
  provider.emit('authorization.error', { query: 'PRIVATE' }, { error: 'PRIVATE_UNKNOWN_ERROR', message: 'PRIVATE', stack: 'PRIVATE' });
  assert.equal(authorizationOutcomes.pop(), 'other');
  if (preapproveChatGPT) {
    const grant = new provider.Grant({ accountId: 'person1', clientId });
    grant.addResourceScope(origin + '/mcp', 'workrelay:tasks');
    const id = await grant.save();
    const context = () => ({ oidc: { account: { accountId: 'person1' },
      session: { accountId: 'person1', grantIdFor: () => id }, client: { clientId },
      params: { client_id: clientId, redirect_uri: redirect, resource: origin + '/mcp',
        scope: 'workrelay:tasks openid', response_type: 'code' }, provider } });
    assert.equal((await provider.Grant.find(id)).getOIDCScope(), '');
    await loadPreapprovedChatGPTGrant(context(), { principal: 'person1', resource: origin + '/mcp' });
    const upgraded = await provider.Grant.find(id);
    assert.equal(upgraded.jti, id);
    assert.equal(upgraded.accountId, 'person1'); assert.equal(upgraded.clientId, clientId);
    assert.equal(upgraded.getOIDCScope(), 'openid');
    assert.equal(upgraded.getResourceScope(origin + '/mcp'), 'workrelay:tasks');
    assert.equal(upgraded.getResourceScope('https://wrong.example.test/mcp'), '');
    const wrong = context(); wrong.oidc.account.accountId = 'other';
    await assert.rejects(loadPreapprovedChatGPTGrant(wrong, { principal: 'person1', resource: origin + '/mcp' }));
    await upgraded.destroy();
    assert.equal(await loadPreapprovedChatGPTGrant(context(), { principal: 'person1', resource: origin + '/mcp' }), undefined,
      'revoked reference requires ordinary fresh consent');
    assert.equal(await provider.Grant.find(id), undefined, 'revoked grant not recreated');
  }
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.oidc?.route === 'discovery' && ctx.status === 200) originalDiscovery = JSON.parse(JSON.stringify(ctx.body));
  });
  let handler = createLocalInteractions({ provider, directory, origin, clientId, resource: origin + '/mcp' });
  const server = createServer({ key: await fs.readFile(join(directory, 'tls.key')),
    cert: await fs.readFile(join(directory, 'tls.crt')) }, async (req, res) => {
    if (!(await handler(req, res))) provider.callback()(req, res);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `https://127.0.0.1:${server.address().port}`;
  const jar = new Map();
  async function request(path, opts = {}) {
    const pathname = new URL(path, base).pathname;
    const cookies = [...jar.values()].filter(cookie =>
      pathname === cookie.path || pathname.startsWith(cookie.path.endsWith('/') ? cookie.path : cookie.path + '/'))
      .sort((a, b) => b.path.length - a.path.length)
      .map(cookie => `${cookie.name}=${cookie.value}`).join('; ');
    const response = await new Promise((resolve, reject) => {
      const call = httpsRequest(base + path, { method: opts.method ?? 'GET', rejectUnauthorized: false,
        headers: { cookie: cookies, ...opts.headers } }, result => {
        let text = '';
        result.on('data', chunk => { text += chunk; });
        result.on('end', () => resolve({ status: result.statusCode, headers: {
          get: key => result.headers[key], getSetCookie: () => result.headers['set-cookie'] ?? [] }, text }));
      });
      call.on('error', reject);
      call.end(opts.body?.toString());
    });
    for (const set of response.headers.getSetCookie()) {
      const [pair, ...attributes] = set.split(';');
      const split = pair.indexOf('='), name = pair.slice(0, split), value = pair.slice(split + 1);
      const attrs = new Map(attributes.map(item => {
        const [key, ...parts] = item.trim().split('='); return [key.toLowerCase(), parts.join('=')];
      }));
      const cookiePath = attrs.get('path') || pathname.slice(0, pathname.lastIndexOf('/') + 1);
      const key = name + ':' + cookiePath;
      if (!value || attrs.get('max-age') === '0') jar.delete(key);
      else jar.set(key, { name, value, path: cookiePath });
    }
    return { response, text: response.text };
  }
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  let advertised;
  for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
    const discovery = await request(path);
    assert.equal(discovery.response.status, 200);
    assert.match(discovery.response.headers.get('content-type'), /application\/json/);
    assert.equal(Number(discovery.response.headers.get('content-length')), Buffer.byteLength(discovery.text));
    const metadata = JSON.parse(discovery.text);
    assert.deepEqual(metadata, preapproveChatGPT ? { ...originalDiscovery, scopes_supported: ['workrelay:tasks', 'openid'] } : originalDiscovery,
      'only scopes_supported changes from provider-generated metadata');
    assert.deepEqual(metadata.scopes_supported, preapproveChatGPT ? ['workrelay:tasks', 'openid'] : ['openid', 'offline_access']);
    if (advertised) assert.deepEqual(metadata, advertised, 'both discovery aliases agree');
    advertised = metadata;
    const head = await request(path, { method: 'HEAD' });
    assert.equal(head.response.status, 200);
    assert.equal(head.text, '');
    assert.equal(Number(head.response.headers.get('content-length')), Buffer.byteLength(discovery.text));
  }
  const requestedScope = preapproveChatGPT ? advertised.scopes_supported.join(' ') : 'workrelay:tasks';
  const auth = `/auth?response_type=code&client_id=${clientId}&redirect_uri=${encodeURIComponent(redirect)}` +
    `&scope=${encodeURIComponent(requestedScope)}&resource=${encodeURIComponent(origin + '/mcp')}&code_challenge=${challenge}` +
    '&code_challenge_method=S256&state=test' + (preapproveChatGPT ? '&nonce=synthetic-nonce' : '');
  const withScope = scope => auth.replace(/&scope=[^&]+/, '&scope=' + encodeURIComponent(scope))
    .replace(scope.split(' ').includes('openid') ? /$^/ : /&nonce=synthetic-nonce/, '');
  let next = await request(auth);
  assert.equal(accountLookups, 0, 'fresh no-cookie request has no authenticated account lookup');
  assert.equal(next.response.status, 303, next.text);
  let url = new URL(next.response.headers.get('location'), base);
  assert.equal(url.pathname.startsWith('/interaction/'), true);
  next = await request(url.pathname);
  assert.equal(next.response.status, 200);
  // Fetch's append-request-Origin algorithm serializes non-CORS POST Origin
  // as null with no-referrer. Same-origin preserves the strict form boundary.
  assert.equal(next.response.headers.get('referrer-policy'), 'same-origin');
  assert.equal(next.response.headers.get('content-security-policy'),
    "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
  const hidden = html => html.match(/name="csrf" value="([^"]+)"/)?.[1];
  const first = hidden(next.text);
  assert.ok(first);
  for (const deniedOrigin of [undefined, 'null']) {
    const denied = await request(url.pathname, { method: 'POST', headers: {
      ...(deniedOrigin === undefined ? {} : { origin: deniedOrigin }),
      'sec-fetch-site': 'same-origin', 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf: first, password: 'synthetic-never-accepted' }) });
    assert.equal(denied.response.status, 403, 'missing/null Origin is denied despite same-origin fetch-site');
  }
  assert.doesNotMatch(next.text, new RegExp(fixturePassword));
  const post = async (csrf, fields) => request(url.pathname, { method: 'POST', headers: {
    origin, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ csrf, ...fields }) });
  // Serialize successful controls from the emitted HTML, including only the
  // selected submit button. Never include the unclicked Deny button.
  const emittedForm = (html, password) => {
    const attr = tag => new Map([...tag.matchAll(/([\w-]+)="([^"]*)"/g)].map(match => [match[1], match[2]]));
    const formTag = html.match(/<form\b[^>]*>/)?.[0];
    assert.ok(formTag, 'emitted form exists');
    const form = attr(formTag);
    assert.equal(form.get('method'), 'post');
    const action = new URL(form.get('action'), origin);
    assert.equal(action.origin, origin);
    assert.equal(action.pathname, url.pathname, 'emitted action preserves interaction UID');
    const fields = new URLSearchParams();
    for (const tag of html.match(/<input\b[^>]*>/g) ?? []) {
      const input = attr(tag);
      if (input.get('type') === 'hidden') fields.append(input.get('name'), input.get('value'));
      if (input.get('type') === 'password') fields.append(input.get('name'), password);
    }
    const button = attr((html.match(/<button\b[^>]*>/g) ?? [])[0] ?? '');
    assert.equal(button.get('type'), 'submit');
    if (button.has('name')) fields.append(button.get('name'), button.get('value'));
    return { path: action.pathname, fields };
  };
  const submitForm = form => request(form.path, { method: 'POST', headers: {
    origin, referer: origin + form.path, 'sec-fetch-site': 'same-origin',
    'content-type': 'application/x-www-form-urlencoded' }, body: form.fields });
  assert.equal((await post('wrong', { password: fixturePassword })).response.status, 403);
  assert.equal((await post(first, { password: 'incorrect' })).response.status, 403);
  assert.equal((await post(first, { password: fixturePassword })).response.status, 403, 'nonce cannot be replayed');
  assert.equal((await request(url.pathname, { method: 'POST', headers: {
    origin: 'https://untrusted.example.test', 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ csrf: first, password: fixturePassword }) })).response.status, 403);
  // Failures remain locked after reconstructing the handler over the same private database.
  for (let attempt = 0; attempt < 4; attempt++) {
    next = await request(url.pathname);
    assert.equal((await post(hidden(next.text), { password: 'incorrect' })).response.status, 403);
  }
  handler = createLocalInteractions({ provider, directory, origin, clientId, resource: origin + '/mcp' });
  next = await request(url.pathname);
  assert.equal((await post(hidden(next.text), { password: fixturePassword })).response.status, 429);
  // Reset only the synthetic test's rate row to exercise the success/consent path.
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(join(directory, 'interactions.sqlite'));
  db.prepare('DELETE FROM attempts WHERE account=?').run('person1'); db.close();
  next = await request(url.pathname);
  next = await submitForm(emittedForm(next.text, fixturePassword));
  assert.equal(next.response.status, 303);
  // Resume provider authorization after login, which must prompt for consent.
  url = new URL(next.response.headers.get('location'), base);
  next = await request(url.pathname + url.search);
  assert.equal(next.response.status, 303);
  if (preapproveChatGPT) {
    const callback = new URL(next.response.headers.get('location'));
    assert.equal(callback.origin + callback.pathname, redirect, 'preapproved login goes directly to exact callback');
    assert.equal(callback.searchParams.has('code'), true);
    assert.ok(authorizationOutcomes.includes('success_response_prepared'), 'actual maintained authorization response path emits success despite diagnostic failure');
    assert.equal(callback.searchParams.get('state'), 'test');
    assert.ok(documentFetches > 0);
    const initialExchange = await request('/token', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({
      grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirect,
      code: callback.searchParams.get('code'), code_verifier: verifier, resource: origin + '/mcp' }) });
    assert.equal(initialExchange.response.status, 200, 'discovery-selected scope reaches PKCE token exchange');
    const initialToken = JSON.parse(initialExchange.text);
    const verificationKey = await importJWK(createPublicKey({ key: privateKey, format: 'jwk' }).export({ format: 'jwk' }), 'RS256');
    const verifyIdentity = async token => {
      const { payload } = await jwtVerify(token, verificationKey, { issuer: origin, audience: clientId, algorithms: ['RS256'] });
      assert.equal(payload.sub, 'person1');
      assert.equal(payload.exp - payload.iat, 300);
      assert.equal(payload.nonce, 'synthetic-nonce');
      assert.ok(Object.keys(payload).every(key => ['sub', 'iss', 'aud', 'iat', 'exp', 'nonce', 'sid', 'auth_time'].includes(key)));
      await assert.rejects(jwtVerify(token, verificationKey, { issuer: origin, audience: origin + '/mcp' }));
    };
    await verifyIdentity(initialToken.id_token);
    // Full gateway verification of an actual provider-issued ID token. The
    // private fixture shares only issuer/key identity, not a mocked verifier.
    await fs.writeFile(join(directory, 'issuer.json'), JSON.stringify({ version: 1, accountId: 'person1', origin,
      jwks: { keys: [{ ...privateKey, kid: 'test', alg: 'RS256', use: 'sig' }] },
      cookieKeys: [randomBytes(32).toString('hex')], clientId, redirectUris: [redirect], clientRegistration: 'chatgpt-cimd' }), { mode: 0o600 });
    const reserve = createHttpServer();
    await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
    const gatewayPort = reserve.address().port;
    await new Promise(resolve => reserve.close(resolve));
    const gateway = createGateway({ public_origin: origin, issuer_mode: 'self-hosted', issuer_exposure: 'local-only',
      issuer_state_dir: directory, audience: origin + '/mcp', principal: 'person1', owner: 'person1',
      clientId, redirectUris: [redirect], clientRegistration: 'chatgpt-cimd', issuer_preapprove_chatgpt: true,
      bridge_config: '/unused-fixture', port: gatewayPort });
    try {
      await new Promise(resolve => gateway.listen(gatewayPort, '127.0.0.1', resolve));
      const gatewayStatus = token => new Promise((resolve, reject) => {
        const req = httpRequest({ host: '127.0.0.1', port: gatewayPort, path: '/mcp', method: 'POST',
          headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' } }, res => {
          res.resume(); res.on('end', () => resolve(res.statusCode));
        }); req.on('error', reject); req.end('not-json');
      });
      assert.equal(await gatewayStatus(initialToken.id_token), 401, 'issued ID token rejected before MCP body handling');
      assert.equal(await gatewayStatus(initialToken.access_token), 400, 'issued access token reaches body validation');
    } finally { await new Promise(resolve => { gateway.close(resolve); gateway.closeAllConnections(); }); }
    const refreshed = await request('/token', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'refresh_token',
      client_id: clientId, refresh_token: initialToken.refresh_token, resource: origin + '/mcp' }) });
    assert.equal(refreshed.response.status, 200);
    const refreshedTokens = JSON.parse(refreshed.text);
    await verifyIdentity(refreshedTokens.id_token);
    const refreshedAccess = await jwtVerify(refreshedTokens.access_token, verificationKey, { issuer: origin, audience: origin + '/mcp' });
    assert.equal(refreshedAccess.payload.scope, 'workrelay:tasks');
    const initialClaims = JSON.parse(Buffer.from(initialToken.access_token.split('.')[1], 'base64url').toString());
    assert.equal(initialClaims.aud, origin + '/mcp');
    assert.equal(initialClaims.scope, 'workrelay:tasks');
    assert.equal(initialClaims.sub, 'person1');
    // Real provider normalization, after authentication and with its existing
    // session/grant. Duplicate scope tokens normalize to the same capability.
    const repeatedScope = await request(withScope('workrelay:tasks workrelay:tasks openid'));
    assert.equal(new URL(repeatedScope.response.headers.get('location')).searchParams.has('code'), true);
    // Repeated resource parameters are retained as an array by the provider,
    // even when they name only the same server. Equivalent targets may not
    // introduce a new scope, account or audience.
    deniedCategories.length = 0;
    const repeatedResource = await request(auth + '&resource=' + encodeURIComponent(origin + '/mcp'));
    assert.equal(new URL(repeatedResource.response.headers.get('location')).searchParams.has('code'), true);
    assert.deepEqual(deniedCategories, []);
    const code = new URL(repeatedResource.response.headers.get('location')).searchParams.get('code');
    const tokenBody = new URLSearchParams({ grant_type: 'authorization_code', client_id: clientId,
      redirect_uri: redirect, code, code_verifier: verifier });
    tokenBody.append('resource', origin + '/mcp');
    const duplicateTokenBody = new URLSearchParams(tokenBody);
    duplicateTokenBody.set('code', new URL(repeatedScope.response.headers.get('location')).searchParams.get('code'));
    duplicateTokenBody.append('resource', origin + '/mcp');
    const duplicateExchange = await request('/token', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: duplicateTokenBody });
    assert.equal(duplicateExchange.response.status, 400, 'provider requires a single token resource target');
    const exchanged = await request('/token', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: tokenBody });
    assert.equal(exchanged.response.status, 200, 'real repeated-resource authorization code exchanges with PKCE');
    let token;
    try { token = JSON.parse(exchanged.text).access_token; } catch { assert.fail('token response JSON invalid'); }
    assert.equal(typeof token, 'string', 'access token issued');
    const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    assert.equal(claims.aud, origin + '/mcp');
    assert.equal(claims.scope, 'workrelay:tasks');
    assert.equal(claims.sub, 'person1');
    for (const [scope, expected] of [['workrelay:tasks profile', 'valid-9-0-2'],
      ['workrelay:tasks offline_access', 'valid-5-0-2'],
      ['workrelay:tasks PRIVATE_UNKNOWN_MARKER', 'valid-1-1-2']]) {
      deniedScopeClasses.length = 0;
      deniedCategories.length = 0;
      const rejected = await request(withScope(scope) + '&prompt=consent');
      const failure = new URL(rejected.response.headers.get('location'), base);
      assert.equal(failure.searchParams.has('code'), false);
      assert.equal(failure.searchParams.get('error'), 'access_denied');
      assert.ok(authorizationOutcomes.includes('access_denied'), 'actual maintained authorization rejection emits fixed error category');
      assert.deepEqual(deniedCategories, ['scope_other']);
      assert.deepEqual(deniedScopeClasses, [expected], 'maintained provider rejection supplies only fixed classification');
    }
    for (const invalid of [
      withScope('openid'),
      withScope('offline_access') + '&prompt=consent',
      withScope('workrelay:tasks offline_access') + '&prompt=consent',
      withScope('workrelay:tasks email'),
      withScope('workrelay:tasks arbitrary'),
      auth.replace(encodeURIComponent(origin + '/mcp'), encodeURIComponent('https://wrong.example.test/mcp')),
      auth.replace(encodeURIComponent(redirect), encodeURIComponent('https://wrong.example.test/callback')),
      auth.replace(clientId, 'https://wrong.example.test/client.json'),
      auth.replace(/&code_challenge=[^&]+&code_challenge_method=S256/, ''),
    ]) {
      const rejected = await request(invalid);
      const location = rejected.response.headers.get('location');
      assert.equal(location ? new URL(location, base).searchParams.has('code') : false, false,
        'out-of-policy authorization never issues a code');
      assert.ok([303, 400, 403].includes(rejected.response.status));
    }
    const taskOnly = await request(withScope('workrelay:tasks').replace('&nonce=synthetic-nonce', ''));
    const taskExchange = await request('/token', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code',
      client_id: clientId, redirect_uri: redirect, code: new URL(taskOnly.response.headers.get('location')).searchParams.get('code'),
      code_verifier: verifier, resource: origin + '/mcp' }) });
    assert.equal(taskExchange.response.status, 200);
    assert.equal(JSON.parse(taskExchange.text).id_token, undefined, 'tasks-only request gains no identity token');
    const revoked = await request('/token/revocation', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: clientId,
      token: refreshedTokens.refresh_token, token_type_hint: 'refresh_token' }) });
    assert.equal(revoked.response.status, 200);
    const afterRevoke = await request('/token', { method: 'POST', headers: {
      'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'refresh_token',
      client_id: clientId, refresh_token: refreshedTokens.refresh_token, resource: origin + '/mcp' }) });
    assert.equal(afterRevoke.response.status, 400, 'revoked refresh cannot reissue identity or task token');
    return;
  }
  url = new URL(next.response.headers.get('location'), base);
  next = await request(url.pathname);
  assert.equal(next.response.status, 200);
  assert.match(next.text, /Authorize/);
  assert.equal(next.response.headers.get('referrer-policy'), 'same-origin', 'consent forms use the same policy');
  assert.match(next.text, /renewable access through refresh tokens/);
  assert.match(next.text, /No self-service revoke page exists/);
  assert.match(next.text, /access tokens can remain valid for up to five minutes/);
  const consentNonce = hidden(next.text);
  assert.equal((await post(consentNonce, { decision: 'unexpected' })).response.status, 403);
  next = await request(url.pathname);
  const approveForm = emittedForm(next.text);
  const hostileForm = { ...approveForm, fields: new URLSearchParams(approveForm.fields) };
  hostileForm.fields.set('csrf', 'synthetic-wrong-csrf');
  assert.equal((await submitForm(hostileForm)).response.status, 403, 'emitted consent with hostile CSRF denied');
  next = await submitForm(approveForm);
  assert.equal(next.response.status, 303);
  assert.equal((await submitForm(approveForm)).response.status, 403, 'consent form replay denied');
  url = new URL(next.response.headers.get('location'), base);
  next = await request(url.pathname + url.search);
  assert.equal(next.response.status, 303);
  const callback = new URL(next.response.headers.get('location'));
  assert.equal(callback.origin + callback.pathname, redirect, 'exact allowlisted callback');
  assert.equal(callback.searchParams.has('code'), true, 'callback contains code, never printed');
  if (cimd) assert.ok(documentFetches > 0, 'CIMD dynamic resolution exercised, not static client fallback');
});

test('separate processes reserve at most five concurrent verifications in one private database', async t => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-lockout-'));
  await fs.chmod(directory, 0o700);
  t.after(() => fs.rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));
  const fixturePassword = randomBytes(32).toString('base64url');
  await fs.writeFile(join(directory, 'human.json'), JSON.stringify({ accountId: 'person1',
    verifier: await argon2.hash(fixturePassword, { type: argon2.argon2id }) }), { mode: 0o600 });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=localhost',
    '-keyout', join(directory, 'tls.key'), '-out', join(directory, 'tls.crt'), '-days', '1'], { stdio: 'ignore' });
  const moduleUrl = new URL('../src/workrelay/issuer_interactions.mjs', import.meta.url).href;
  const worker = `import { createLocalInteractions } from ${JSON.stringify(moduleUrl)};
    import { createServer } from 'node:https';
    import { readFileSync } from 'node:fs';
    import { join } from 'node:path';
    const directory = process.argv[1];
    const provider = { interactionDetails: async req => ({ uid: req.url.split('/')[2],
      params: { client_id: 'approved-client' }, session: { uid: 'session' }, prompt: { name: 'login' } }),
      interactionFinished: async (_req, res) => { res.writeHead(303, { location: '/done' }); res.end(); } };
    const handler = createLocalInteractions({ provider, directory, origin: 'https://issuer.example.test',
      clientId: 'approved-client', resource: 'https://issuer.example.test/mcp' });
    const server = createServer({ key: readFileSync(join(directory, 'tls.key')),
      cert: readFileSync(join(directory, 'tls.crt')) }, (req, res) => handler(req, res));
    server.listen(0, '127.0.0.1', () => process.stdout.write(server.address().port + '\\n'));`;
  const children = [];
  t.after(() => { for (const child of children) child.kill(); });
  async function start() {
    const child = spawn(process.execPath, ['--input-type=module', '-e', worker, directory],
      { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'] });
    children.push(child);
    const port = await new Promise((resolve, reject) => {
      let output = '';
      child.stdout.on('data', chunk => {
        output += chunk;
        if (output.includes('\n')) resolve(Number(output.trim()));
      });
      child.once('error', reject);
      child.once('exit', code => reject(Error(`lockout worker exited ${code}`)));
    });
    assert.ok(port > 0);
    return { child, port };
  }
  async function http(port, uid, { method = 'GET', cookie = '', csrf = '' } = {}) {
    const form = new URLSearchParams({ csrf, password: 'incorrect' }).toString();
    return new Promise((resolve, reject) => {
      const req = httpsRequest(`https://127.0.0.1:${port}/interaction/${uid}`, { method,
        rejectUnauthorized: false, headers: method === 'POST' ? { origin: 'https://issuer.example.test',
          cookie, 'content-type': 'application/x-www-form-urlencoded' } : {} }, res => {
        let text = '';
        res.on('data', chunk => { text += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, text, cookie: res.headers['set-cookie']?.[0]?.split(';')[0] }));
      });
      req.on('error', reject);
      req.end(method === 'POST' ? form : undefined);
    });
  }
  const workers = await Promise.all([start(), start()]);
  const forms = await Promise.all(Array.from({ length: 12 }, async (_, index) => {
    const port = workers[index % 2].port;
    const uid = `flow-${index}`;
    const get = await http(port, uid);
    assert.equal(get.status, 200);
    return { port, uid, cookie: get.cookie, csrf: get.text.match(/name="csrf" value="([^"]+)"/)?.[1] };
  }));
  const results = await Promise.all(forms.map(form => http(form.port, form.uid, { method: 'POST', ...form })));
  assert.equal(results.filter(result => result.status === 403).length, 5, 'only five requests reached password verification');
  assert.equal(results.filter(result => result.status === 429).length, 7);
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(join(directory, 'interactions.sqlite'));
  assert.equal(db.prepare('SELECT count FROM attempts WHERE account=?').get('person1').count, 5);
  assert.ok(db.prepare('SELECT COUNT(*) AS total FROM csrf').get().total <= 1,
    'consumed CSRF rows are pruned during subsequent admissions');
  db.close();
  const restarted = await start();
  const retry = await http(restarted.port, 'new-flow');
  const blocked = await http(restarted.port, 'new-flow', { method: 'POST', cookie: retry.cookie,
    csrf: retry.text.match(/name="csrf" value="([^"]+)"/)?.[1] });
  assert.equal(blocked.status, 429, 'durable lockout survives new process');
  // Sustained unauthenticated GET and malformed POST requests hit two distinct
  // OS processes sharing one SQLite admission store; neither can inflate it.
  const gets = await Promise.all(Array.from({ length: 80 }, (_, i) =>
    http(workers[i % 2].port, `flood-${i}`)));
  assert.ok(gets.filter(result => result.status === 200).length <= 27);
  assert.ok(gets.filter(result => result.status === 429 || result.status === 503).length >= 53);
  const posts = await Promise.all(Array.from({ length: 150 }, (_, i) =>
    http(workers[i % 2].port, `invalid-${i}`, { method: 'POST' })));
  assert.ok(posts.filter(result => result.status === 403).length <= 107);
  assert.ok(posts.filter(result => result.status === 429 || result.status === 503).length >= 43);
  const afterRestart = await start();
  assert.equal((await http(afterRestart.port, 'still-limited')).status, 429,
    'GET rate limit survives fresh process');
  const { DatabaseSync: SQLite } = await import('node:sqlite');
  const bounded = new SQLite(join(directory, 'interactions.sqlite'));
  assert.ok(bounded.prepare('SELECT COUNT(*) AS count FROM csrf').get().count <= 40);
  assert.ok(bounded.prepare('PRAGMA page_count').get().page_count *
    bounded.prepare('PRAGMA page_size').get().page_size <= 262144);
  bounded.prepare('UPDATE csrf SET expires=0').run();
  bounded.prepare('UPDATE admission SET expires=0').run();
  bounded.close();
  assert.equal((await http(afterRestart.port, 'after-expiry')).status, 200,
    'expired quota and nonce rows are transactionally pruned');
  const pruned = new SQLite(join(directory, 'interactions.sqlite'));
  assert.equal(pruned.prepare('SELECT COUNT(*) AS count FROM csrf').get().count, 1);
  pruned.close();
});

test('private issuer path rejects writable ancestors, symlink sidecars and swapped directory or human file', async t => {
  const parent = await fs.mkdtemp(join(tmpdir(), 'workrelay-path-'));
  await fs.chmod(parent, 0o700);
  t.after(() => fs.rm(parent, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));
  const directory = join(parent, 'state');
  await fs.mkdir(directory, { mode: 0o700 });
  const origin = 'https://issuer.example.test';
  const provider = { interactionDetails: async req => ({ uid: req.url.split('/')[2],
    params: { client_id: 'approved-client' }, session: { uid: 'session' }, prompt: { name: 'login' } }),
  interactionFinished: async (_req, res) => { res.writeHead(303); res.end(); } };
  const construct = (target = directory) => createLocalInteractions({ provider, directory: target, origin, clientId: 'approved-client',
    resource: origin + '/mcp' });
  await fs.chmod(parent, 0o777);
  assert.throws(construct, /unsafe directory ancestor/);
  await fs.chmod(parent, 0o700);
  const alias = join(parent, 'state-link');
  await fs.symlink(directory, alias);
  assert.throws(() => construct(alias), /private directory required/);
  assert.throws(() => construct(`${alias}/`), /normalized absolute private directory required/);
  const sidecar = join(directory, 'interactions.sqlite-wal');
  await fs.symlink(join(parent, 'victim'), sidecar);
  assert.throws(construct, /private file required/);
  await fs.unlink(sidecar);
  await fs.writeFile(sidecar, '', { mode: 0o644 });
  await fs.chmod(sidecar, 0o644); // ensure unsafe mode even under owner-only umask
  assert.throws(construct, /private file required/);
  await fs.unlink(sidecar);
  const sqlite = join(directory, 'interactions.sqlite');
  await fs.writeFile(sqlite, '', { mode: 0o644 });
  await fs.chmod(sqlite, 0o644);
  assert.throws(construct, /private file required/);
  await fs.chmod(sqlite, 0o600);
  const handler = construct();
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=localhost',
    '-keyout', join(parent, 'tls.key'), '-out', join(parent, 'tls.crt'), '-days', '1'], { stdio: 'ignore' });
  const server = createServer({ key: await fs.readFile(join(parent, 'tls.key')),
    cert: await fs.readFile(join(parent, 'tls.crt')) }, (req, res) => handler(req, res));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const call = (method = 'GET', cookie = '', csrf = '') => new Promise((resolve, reject) => {
    const req = httpsRequest(`https://127.0.0.1:${server.address().port}/interaction/test`, {
      method, rejectUnauthorized: false, headers: method === 'POST' ? { origin,
        cookie, 'content-type': 'application/x-www-form-urlencoded' } : {} }, res => {
      let text = '';
      res.on('data', chunk => { text += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, text, cookie: res.headers['set-cookie']?.[0]?.split(';')[0] }));
    });
    req.on('error', reject);
    req.end(method === 'POST' ? new URLSearchParams({ csrf, password: 'wrong' }).toString() : undefined);
  });
  const first = await call();
  assert.equal(first.status, 200);
  const csrf = first.text.match(/name="csrf" value="([^"]+)"/)?.[1];
  await fs.symlink(join(parent, 'victim'), join(directory, 'human.json'));
  assert.equal((await call('POST', first.cookie, csrf)).status, 403, 'human symlink rejected before reading');
  await fs.unlink(join(directory, 'human.json'));
  await fs.writeFile(join(directory, 'human.json'), '{}', { mode: 0o644 });
  const second = await call();
  assert.equal((await call('POST', second.cookie, second.text.match(/name="csrf" value="([^"]+)"/)?.[1])).status,
    403, 'group/world-readable human state rejected before parsing');
  const moved = join(parent, 'state-old');
  await fs.rename(directory, moved);
  await fs.mkdir(directory, { mode: 0o700 });
  assert.equal((await call()).status, 403, 'replacement directory rejected even though private');
});

// The sign-in handler on a plain HTTP server with a stub provider: the public
// operator page and OAuth login share one account lock.
async function signInFixture(t) {
  const directory = await fs.mkdtemp(join(tmpdir(), 'workrelay-signin-'));
  await fs.chmod(directory, 0o700);
  const password = randomBytes(32).toString('base64url'), issuer = 'https://issuer.example.test';
  await fs.writeFile(join(directory, 'human.json'), JSON.stringify({ accountId: 'person1',
    verifier: await argon2.hash(password, { type: argon2.argon2id }) }), { mode: 0o600 });
  const provider = { interactionDetails: async req => ({ uid: req.url.split('/')[2], params: { client_id: 'approved-client' },
    session: { uid: 'session' }, prompt: { name: 'login' } }),
  interactionFinished: async (_req, res) => { res.writeHead(303, { location: '/done' }); res.end(); } };
  const handler = createLocalInteractions({ provider, directory, origin: issuer, clientId: 'approved-client', resource: issuer + '/mcp',
    operatorApprovals: { list: async () => ({ items: [] }) } });
  const server = createHttpServer((req, res) => handler(req, res));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(join(directory, 'interactions.sqlite'));
  t.after(async () => { db.close(); await new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
    await fs.rm(directory, { recursive: true, force: true }); });
  const call = (path, { method = 'GET', cookie, fields } = {}) => new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port: server.address().port, path, method, headers: { ...(cookie ? { cookie } : {}),
      ...(method === 'POST' ? { origin: issuer, 'content-type': 'application/x-www-form-urlencoded' } : {}) } }, res => {
      let text = ''; res.on('data', chunk => { text += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, text, cookies: [res.headers['set-cookie'] ?? []].flat() }));
    });
    req.on('error', reject); req.end(fields ? new URLSearchParams(fields).toString() : undefined);
  });
  const open = async path => {
    const page = await call(path);
    assert.equal(page.status, 200);
    const value = name => new RegExp(`name="${name}" value="([^"]+)"`).exec(page.text)?.[1];
    const fields = { ...(value('flow') ? { flow: value('flow') } : {}), csrf: value('csrf') };
    const cookie = page.cookies[0].split(';')[0];
    return secret => call(path, { method: 'POST', cookie, fields: { ...fields, password: secret } });
  };
  return { db, call, open, password, OPERATOR: '/operator/permissions',
    failures: () => db.prepare("SELECT count FROM attempts WHERE account='person1'").get()?.count ?? 0,
    budget: () => db.prepare("SELECT count FROM admission WHERE subject='op:post:signin'").get()?.count ?? 0 };
}

test('public operator sign-in: passwords that are never checked are not charged, and a normal sign-in works', async t => {
  const f = await signInFixture(t);
  const submit = await f.open(f.OPERATOR);
  for (let i = 0; i < 10; i++) for (const secret of ['', 'x'.repeat(257)]) assert.equal((await submit(secret)).status, 403);
  assert.deepEqual([f.failures(), f.budget()], [0, 0]);
  const ok = await submit(f.password);
  assert.equal(ok.status, 200, 'the same form still signs in');
  assert.match(ok.text, /Workrelay pending permissions/);
  assert.equal((await submit(f.password)).status, 403, 'single use');
  // OAuth login: same rule, and a normal login completes.
  const before = f.failures();
  for (let i = 0; i < 6; i++) assert.equal((await (await f.open('/interaction/junk' + i))('')).status, 403);
  assert.equal(f.failures(), before);
  assert.equal((await (await f.open('/interaction/login'))(f.password)).status, 303);
});

test('public operator sign-in: the account lock holds, but refused sign-ins use up neither the budget nor the form', async t => {
  const f = await signInFixture(t);
  const signedIn = await (await f.open(f.OPERATOR))(f.password);
  const session = signedIn.cookies.find(cookie => cookie.startsWith('__Host-workrelay-operator=')).split(';')[0];
  const page = { flow: /name="flow" value="([^"]+)"/.exec(signedIn.text)[1], csrf: /name="csrf" value="([^"]+)"/.exec(signedIn.text)[1] };
  // A client that fetches the form first can still lock the account (documented)...
  // (the correct sign-in above does not count, so it takes five wrong ones).
  for (let i = 0; i < 5; i++) assert.equal((await (await f.open(f.OPERATOR))('wrong password ' + i)).status, 403);
  assert.equal(f.failures(), 5);
  const spent = f.budget(), submit = await f.open(f.OPERATOR);
  // ...but not extend that by filling the page's budget (120) meanwhile.
  for (let i = 0; i < 130; i++) assert.equal((await submit(i ? 'wrong again' : f.password)).status, 429);
  assert.deepEqual([f.failures(), f.budget()], [5, spent]);
  assert.equal((await (await f.open('/interaction/locked'))(f.password)).status, 429, 'the lock is shared with OAuth login');
  assert.equal((await f.call(f.OPERATOR, { method: 'POST', cookie: session, fields: page })).status, 200, 'a signed-in operator is unaffected');
  f.db.prepare("UPDATE attempts SET until=1, locked=1 WHERE account='person1'").run(); // 15 minutes later
  assert.equal((await submit(f.password)).status, 200, 'the waiting form signs in once the lock ends');
});

// Dec 23 wave 7, A1: only wrong passwords count toward the account lock.
const locked = f => f.db.prepare("SELECT locked FROM attempts WHERE account='person1'").get()?.locked ?? 0;

test('dec23 w7 A1: correct sign-ins never lock the account, on the public page or OAuth login', async t => {
  const f = await signInFixture(t);
  for (let i = 0; i < 6; i++) assert.equal((await (await f.open(f.OPERATOR))(f.password)).status, 200, `public ${i}`);
  assert.equal(f.failures(), 0);
  for (let i = 0; i < 6; i++) assert.equal((await (await f.open('/interaction/ok' + i))(f.password)).status, 303, `oauth ${i}`);
  assert.equal(f.failures(), 0);
});

test('dec23 w7 A1: a correct sign-in gives back only its own attempt; the fifth wrong password still locks', async t => {
  for (const [path, ok] of [['/operator/permissions', 200], ['/interaction/login', 303]]) {
    const f = await signInFixture(t);
    const attempt = async secret => (await (await f.open(path))(secret)).status;
    for (let i = 0; i < 4; i++) assert.equal(await attempt('wrong ' + i), 403);
    assert.equal(await attempt(f.password), ok);
    assert.deepEqual([f.failures(), locked(f)], [4, 0], path);
    assert.equal(await attempt('wrong again'), 403, 'checked, and sets the lock');
    assert.equal(await attempt(f.password), 429);
    assert.equal(f.failures(), 5);
  }
});

test('dec23 w7 A1: a password that was never checked is not counted, and a failed refund does not fail the sign-in', async t => {
  const f = await signInFixture(t);
  const verify = t.mock.method(argon2, 'verify', async () => null); // as when the verify queue is full
  for (let i = 0; i < 6; i++) for (const path of [f.OPERATOR, '/interaction/full' + i]) assert.equal((await (await f.open(path))(f.password)).status, 503);
  assert.equal(verify.mock.callCount(), 12); assert.equal(f.failures(), 0);
  verify.mock.restore();
  f.db.exec("CREATE TRIGGER keep_attempts BEFORE DELETE ON attempts BEGIN SELECT RAISE(ABORT, 'refused'); END");
  assert.equal((await (await f.open(f.OPERATOR))(f.password)).status, 200);
  assert.equal(f.failures(), 1);
  assert.equal((await (await f.open('/interaction/next'))('wrong')).status, 403, 'no transaction is left open');
});

// Dec 23 wave 7, M1: a correct sign-in does not keep earlier wrong guesses alive.
const MINUTE = 60000;
const attemptRow = f => { const row = f.db.prepare("SELECT count,until FROM attempts WHERE account='person1'").get(); return row && { ...row }; };
function fakeClock(t) {
  const clock = { now: Date.now() };
  t.mock.method(Date, 'now', () => clock.now);
  return clock;
}
// Password checks wait until released, one at a time in arrival order.
function heldVerify(t, password) {
  const held = [];
  t.mock.method(argon2, 'verify', (_hash, secret) => new Promise(resolve => held.push(() => resolve(secret === password))));
  return async () => { await until(() => held.length > 0); held.shift()(); };
}
async function until(done) {
  for (let i = 0; i < 1000; i++) { if (done()) return; await new Promise(resolve => setTimeout(resolve, 5)); }
  assert.fail('condition not reached');
}
const SIGN_INS = [['/operator/permissions', 200], ['/interaction/login', 303]];

test('dec23 w7 M1: correct sign-ins leave the window of earlier wrong guesses unchanged, so they expire on time', async t => {
  const clock = fakeClock(t), start = clock.now;
  for (const [path, ok] of SIGN_INS) {
    clock.now = start;
    const f = await signInFixture(t);
    const attempt = async secret => (await (await f.open(path))(secret)).status;
    for (let i = 0; i < 4; i++) assert.equal(await attempt('wrong ' + i), 403);
    const { until: end } = attemptRow(f);
    assert.ok(end >= start + 15 * MINUTE && end < start + 15 * MINUTE + 10, path);
    for (const minutes of [5, 10, 14]) {
      clock.now = start + minutes * MINUTE;
      assert.equal(await attempt(f.password), ok);
      assert.deepEqual(attemptRow(f), { count: 4, until: end }, `${path} at ${minutes} min`);
    }
    clock.now = end;
    assert.equal(await attempt('a typo'), 403);
    assert.deepEqual([f.failures(), locked(f)], [1, 0], 'the old guesses are gone, so one typo does not lock');
  }
});

test('dec23 w7 M1: guesses that expire while a correct password is checked are removed', async t => {
  const clock = fakeClock(t), start = clock.now;
  for (const [path, ok] of SIGN_INS) {
    clock.now = start;
    const f = await signInFixture(t), release = heldVerify(t, f.password);
    const wrong = (await f.open(path))('wrong');
    await release(); assert.equal((await wrong).status, 403);
    clock.now = start + 15 * MINUTE - 1000;
    const correct = (await f.open(path))(f.password);
    await until(() => f.failures() === 2);
    clock.now = start + 15 * MINUTE + 1000;
    await release(); assert.equal((await correct).status, ok);
    assert.equal(attemptRow(f), undefined, path);
    argon2.verify.mock.restore();
  }
});

test('dec23 w7 M1: a refund does not shorten the window of a later attempt, even one in the same millisecond', async t => {
  const clock = fakeClock(t), start = clock.now;
  for (const [path, ok] of SIGN_INS) for (const gap of [MINUTE, 0]) {
    clock.now = start;
    const f = await signInFixture(t), release = heldVerify(t, f.password);
    const wrong = (await f.open(path))('wrong');
    await release(); assert.equal((await wrong).status, 403);
    clock.now = start + 5 * MINUTE;
    const correct = (await f.open(path))(f.password);
    await until(() => f.failures() === 2);
    clock.now += gap;
    const later = (await f.open(path))('wrong later');
    await until(() => f.failures() === 3);
    const { until: end } = attemptRow(f);
    assert.ok(end >= clock.now + 15 * MINUTE);
    await release(); assert.equal((await correct).status, ok);
    assert.deepEqual(attemptRow(f), { count: 2, until: end }, `${path} gap ${gap}`);
    await release(); assert.equal((await later).status, 403);
    assert.deepEqual(attemptRow(f), { count: 2, until: end });
    argon2.verify.mock.restore();
  }
});

// Dec 23 wave 8, N1/N2: the same holds when sign-ins overlap.
test('dec23 w8 N1: overlapping correct sign-ins restore the window of an earlier wrong guess', async t => {
  const clock = fakeClock(t), start = clock.now;
  for (const [path, ok] of SIGN_INS) {
    clock.now = start;
    const f = await signInFixture(t), release = heldVerify(t, f.password);
    const wrong = (await f.open(path))('wrong');
    await release(); assert.equal((await wrong).status, 403);
    clock.now = start + 5 * MINUTE;
    const first = (await f.open(path))(f.password);
    await until(() => f.failures() === 2);
    clock.now = start + 6 * MINUTE;
    const second = (await f.open(path))(f.password);
    await until(() => f.failures() === 3);
    await release(); assert.equal((await first).status, ok);
    await release(); assert.equal((await second).status, ok);
    assert.deepEqual(attemptRow(f), { count: 1, until: start + 15 * MINUTE }, path);
    argon2.verify.mock.restore();
  }
});

test('dec23 w8 N2: after a clock step, a refund does not take a later attempt for its own', async t => {
  const clock = fakeClock(t), start = clock.now;
  // Only with an earlier wrong guess is there a shorter window to restore by mistake.
  for (const [path, ok] of SIGN_INS) for (const earlier of [0, 1]) {
    clock.now = start;
    const f = await signInFixture(t), release = heldVerify(t, f.password);
    if (earlier) {
      const guess = (await f.open(path))('wrong before');
      await release(); assert.equal((await guess).status, 403);
    }
    clock.now = start + 5 * MINUTE;
    const correct = (await f.open(path))(f.password);
    await until(() => f.failures() === earlier + 1);
    clock.now -= 5000;
    const wrong = (await f.open(path))('wrong');
    await until(() => f.failures() === earlier + 2);
    clock.now += 5000;
    const later = (await f.open(path))('wrong later');
    await until(() => f.failures() === earlier + 3);
    await release(); assert.equal((await correct).status, ok);
    const row = attemptRow(f);
    assert.equal(row.count, earlier + 2, path);
    assert.ok(row.until >= clock.now + 15 * MINUTE, `${path} earlier ${earlier}`);
    await release(); assert.equal((await wrong).status, 403);
    await release(); assert.equal((await later).status, 403);
    assert.deepEqual(attemptRow(f), row, path);
    argon2.verify.mock.restore();
  }
});

test('dec23 w8: a password check that throws stays counted, and a later correct sign-in restores its window', async t => {
  const clock = fakeClock(t), start = clock.now;
  for (const [path, ok] of SIGN_INS) {
    clock.now = start;
    const f = await signInFixture(t);
    const verify = t.mock.method(argon2, 'verify', async () => { throw Error('argon2 failed'); });
    const { status } = await (await f.open(path))(f.password);
    assert.ok(status >= 400, `${path}: ${status}`);
    assert.equal(verify.mock.callCount(), 1);
    verify.mock.restore();
    const row = { count: 1, until: start + 15 * MINUTE };
    assert.deepEqual(attemptRow(f), row, path);
    clock.now = start + 5 * MINUTE;
    assert.equal((await (await f.open(path))(f.password)).status, ok);
    assert.deepEqual(attemptRow(f), row, path);
  }
});

// Dec 23 wave 9, L1: a reservation left behind would push the next window end
// 1 ms later, because no two live reservations may write the same one.
test('dec23 w9 L1: a password check that throws leaves no reservation behind', async t => {
  const clock = fakeClock(t), start = clock.now;
  for (const [path] of SIGN_INS) {
    const f = await signInFixture(t);
    const verify = t.mock.method(argon2, 'verify', async () => { throw Error('argon2 failed'); });
    const { status } = await (await f.open(path))(f.password);
    assert.ok(status >= 400, `${path}: ${status}`);
    assert.equal(verify.mock.callCount(), 1);
    verify.mock.restore();
    const row = { count: 1, until: start + 15 * MINUTE };
    assert.deepEqual(attemptRow(f), row, path);
    f.db.prepare("DELETE FROM attempts WHERE account='person1'").run();
    assert.equal((await (await f.open(path))('wrong')).status, 403);
    assert.deepEqual(attemptRow(f), row, path);
  }
});
