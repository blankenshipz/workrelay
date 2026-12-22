// Unmounted policy prototype for the maintained oidc-provider. Never route
// requests here until private provisioning, login, consent and CSRF are ready.
import Provider, { errors } from 'oidc-provider';
import { openSync, closeSync, fstatSync, lstatSync, readFileSync, writeFileSync,
  linkSync, unlinkSync, fsyncSync, constants } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { privateDirectory } from './issuer_interactions.mjs';

const preapprovalReasons = new Set(['account', 'session', 'client', 'redirect',
  'resource_absent', 'resource_array', 'resource_other', 'scope_absent', 'scope_other', 'response_type']);

// Diagnostic only: never return request text or use this classification to grant.
function scopeClass(value) {
  if (typeof value !== 'string') return 'nonstring';
  if (value.length > 4096) return 'overlong';
  if (!/^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/.test(value)) return 'invalid';
  const tokens = value.split(' ');
  const known = ['workrelay:tasks', 'openid', 'offline_access', 'profile', 'email'];
  let mask = 0, unknown = 0;
  for (const token of tokens) {
    const index = known.indexOf(token);
    if (index < 0) unknown = 1;
    else mask |= 1 << index;
  }
  return `valid-${mask}-${unknown}-${tokens.length > 8 ? 'many' : tokens.length}`;
}
const safeScopeClass = /^(?:nonstring|overlong|invalid|valid-(?:[0-9]|[12][0-9]|3[01])-[01]-(?:[1-8]|many))$(?![\s\S])/;

// Same exclusive private arm/used/receipt protocol as the interaction recorder.
// A separate target prevents a login/consent recorder from consuming this arm.
export function createPreapprovalDiagnostic(directory, options = {}) {
  return createFiniteDiagnostic(directory, options);
}

const authorizationOutcomes = new Set(['success_response_prepared', 'invalid_request', 'invalid_client', 'invalid_scope',
  'invalid_redirect_uri', 'invalid_resource', 'unauthorized_client', 'unsupported_response_type', 'access_denied',
  'login_required', 'consent_required', 'interaction_required', 'other']);
export function createAuthorizationOutcomeDiagnostic(directory, { now = Date.now } = {}) {
  return createFiniteDiagnostic(directory, { nextDenial: true, authorizationOutcome: true, now });
}
const tokenErrorClasses = new Set(['invalid_grant', 'invalid_client', 'invalid_request']);
const grantKinds = new Set(['authcode', 'refresh', 'other', 'unknown']);
export function createTokenErrorDiagnostic(directory, { now = Date.now } = {}) {
  const record = createFiniteDiagnostic(directory, { nextDenial: true, tokenError: true, now });
  return value => {
    try { record(tokenErrorClasses.has(value?.errorClass) ? value.errorClass : 'other',
      grantKinds.has(value?.grantKind) ? value.grantKind : 'other'); } catch { /* diagnostic only */ }
  };
}

function createFiniteDiagnostic(directory, { nextDenial = false, authorizationOutcome = false, tokenError = false, now = Date.now } = {}) {
  const prefix = tokenError ? 'token-error' : authorizationOutcome ? 'authorization-outcome' : nextDenial === true ? 'preapproval-next' : 'origin-post';
  return (reason, classification) => {
    let fd, temporary;
    try {
      if (!(tokenError ? reason === 'other' || tokenErrorClasses.has(reason) : (authorizationOutcome ? authorizationOutcomes : preapprovalReasons).has(reason))) return;
      privateDirectory(directory);
      const arm = join(directory, `${prefix}.arm`), used = join(directory, `${prefix}.used`);
      const receipt = join(directory, `${prefix}.receipt.json`);
      fd = openSync(arm, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const info = fstatSync(fd), pathInfo = lstatSync(arm);
      if (!info.isFile() || info.uid !== process.getuid() || info.mode & 0o077 || info.nlink !== 1 ||
          nextDenial === true && (info.mode & 0o777) !== 0o600 ||
          info.size > (nextDenial === true ? 256 : 160) || info.dev !== pathInfo.dev || info.ino !== pathInfo.ino) return;
      const data = JSON.parse(readFileSync(fd, 'utf8'));
      const { target, attemptId, issuedAt, expiresAt } = data;
      closeSync(fd); fd = undefined;
      const instant = now();
      if (target !== (tokenError ? 'token-error' : authorizationOutcome ? 'authorization-outcome' : 'preapproval') || typeof attemptId !== 'string' || !/^[a-f0-9]{32}$/.test(attemptId) ||
          !Number.isSafeInteger(expiresAt) || expiresAt <= instant) return;
      if (nextDenial === true) {
        if (Object.keys(data).sort().join(',') !== 'attemptId,expiresAt,issuedAt,target' ||
            !Number.isSafeInteger(issuedAt) || issuedAt < 0 || issuedAt > instant || expiresAt <= issuedAt ||
            expiresAt - issuedAt > 1800000) return;
      } else if (expiresAt > instant + 120000) return;
      try { lstatSync(receipt); return; } catch (error) { if (error.code !== 'ENOENT') return; }
      linkSync(arm, used);
      unlinkSync(arm);
      temporary = join(directory, `${prefix}.${randomBytes(16).toString('hex')}.tmp`);
      fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      writeFileSync(fd, JSON.stringify(tokenError ? { attemptId, stage: 'token', outcome: 'grant_error',
        grantKind: grantKinds.has(classification) ? classification : 'other', errorClass: reason } : authorizationOutcome ? { attemptId, stage: 'authorization',
        outcome: reason === 'success_response_prepared' ? 'success_response_prepared' : 'authorization_error',
        ...(reason === 'success_response_prepared' ? {} : { errorClass: reason }) } : { attemptId, stage: 'preapproval', rejectionClass: reason,
        ...(reason === 'scope_other' && typeof classification === 'string' && safeScopeClass.test(classification) ?
          { scopeClass: classification } : {}) }));
      fsyncSync(fd); closeSync(fd); fd = undefined;
      linkSync(temporary, receipt);
      fd = openSync(directory, constants.O_RDONLY | constants.O_NOFOLLOW); fsyncSync(fd);
    } catch { /* Recording cannot affect authorization or disclose an error. */ }
    finally {
      if (fd !== undefined) try { closeSync(fd); } catch { /* ignored */ }
      if (temporary) try { unlinkSync(temporary); } catch { /* ignored */ }
    }
  };
}

// Refresh-chain lifetime. oidc-provider's default gives a rotated token of a
// public web client only the *remaining* TTL of its predecessor, so every chain
// died 14 days after consent however often it refreshed. Here each rotation
// gets a fresh `refreshSeconds` window (sliding), bounded by an absolute cap
// from the chain's first issue (iiat) and by its grant's remaining lifetime.
// New grants live for the absolute cap; a grant reused by a human-authenticated
// consent/authorization is renewed to a full cap, so it never expires underneath
// a chain that is still inside its own cap.
export const TOKEN_LIFETIME_DEFAULTS = Object.freeze({ refresh_days: 14, absolute_days: 90, warn_hours: 72 });
const DAY_SECONDS = 86400;
export function tokenLifetime(value = {}) {
  const settings = { ...TOKEN_LIFETIME_DEFAULTS, ...(value ?? {}) };
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !Object.hasOwn(TOKEN_LIFETIME_DEFAULTS, key)) ||
      !Number.isSafeInteger(settings.refresh_days) || settings.refresh_days < 1 || settings.refresh_days > 90 ||
      !Number.isSafeInteger(settings.absolute_days) || settings.absolute_days < settings.refresh_days || settings.absolute_days > 365 ||
      !Number.isSafeInteger(settings.warn_hours) || settings.warn_hours < 1 || settings.warn_hours > 720 ||
      // A healthy sliding chain must sit outside the warning window.
      settings.warn_hours >= settings.refresh_days * 24)
    throw Error('invalid issuer token lifetime');
  return Object.freeze({ refreshSeconds: settings.refresh_days * DAY_SECONDS,
    absoluteSeconds: settings.absolute_days * DAY_SECONDS, warnSeconds: settings.warn_hours * 3600 });
}
const epochSeconds = () => Math.floor(Date.now() / 1000);
export function refreshTokenTTL(ctx, token, lifetime, now = epochSeconds()) {
  const first = Number.isSafeInteger(token?.iiat) && token.iiat <= now ? token.iiat : now;
  let ttl = Math.min(lifetime.refreshSeconds, first + lifetime.absoluteSeconds - now);
  const grantExp = ctx?.oidc?.entities?.Grant?.exp;
  if (Number.isSafeInteger(grantExp)) ttl = Math.min(ttl, grantExp - now);
  // A positive integer is required; an exhausted chain gets one second (its
  // predecessor, grant or cap check rejects it on the next refresh anyway).
  return Math.max(1, Math.floor(ttl));
}
export function renewGrantExpiry(grant, lifetime, now = epochSeconds()) {
  if (!lifetime || !grant) return;
  if (!Number.isSafeInteger(grant.exp) || grant.exp < now + lifetime.absoluteSeconds) grant.exp = now + lifetime.absoluteSeconds;
}

export const CHATGPT_CIMD_ID = 'https://chatgpt.com/oauth/client.json';
export const CHATGPT_CIMD_REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect';

export async function restrictedClientDocument(url, options, fetchDocument = globalThis.fetch) {
  // The maintained provider supplies a dispatcher that rejects special-use
  // resolved IPs at socket connect (including after DNS changes). Never fall
  // back to an unchecked fetch in the production path.
  if (url !== CHATGPT_CIMD_ID || options.redirect !== 'manual' ||
      (fetchDocument === globalThis.fetch && !options.dispatcher)) throw Error('client document fetch denied');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal;
  try {
  const abort = () => { throw Error('client document timed out'); };
  const within = async promise => {
    if (signal.aborted) abort();
    let rejectTimeout;
    const timeout = new Promise((_, reject) => { rejectTimeout = reject; });
    const onAbort = () => rejectTimeout(Error('client document timed out'));
    signal.addEventListener('abort', onAbort, { once: true });
    try { return await Promise.race([promise, timeout]); }
    finally { signal.removeEventListener('abort', onAbort); }
  };
  const response = await within(fetchDocument(url, { ...options, signal }));
  if (signal.aborted) abort();
  if (response.status !== 200 || response.redirected ||
      (fetchDocument === globalThis.fetch && response.url !== CHATGPT_CIMD_ID) ||
      (response.url && response.url !== CHATGPT_CIMD_ID) ||
      !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(response.headers.get('content-type') ?? '') ||
      (response.headers.has('content-length') &&
        (!/^\d+$/.test(response.headers.get('content-length')) || Number(response.headers.get('content-length')) > 8192)))
    throw Error('client document response denied');
  if (!response.body) throw Error('client document empty');
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await within(reader.read());
      if (done) break;
      size += value.byteLength;
      if (size > 8192) throw Error('client document too large');
      chunks.push(value);
    }
  } catch (error) { void reader.cancel().catch(() => {}); throw error; }
  finally { reader.releaseLock(); }
  if (signal.aborted) abort();
  const doc = JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
  if (doc.client_id !== CHATGPT_CIMD_ID ||
      !Array.isArray(doc.redirect_uris) || doc.redirect_uris.length !== 1 ||
      doc.redirect_uris[0] !== CHATGPT_CIMD_REDIRECT ||
      !Array.isArray(doc.token_endpoint_auth_methods_supported) ||
      !doc.token_endpoint_auth_methods_supported.includes('none') ||
      !['none', 'private_key_jwt'].includes(doc.token_endpoint_auth_method) ||
      !Array.isArray(doc.grant_types) || !doc.grant_types.includes('authorization_code') ||
      !Array.isArray(doc.response_types) || !doc.response_types.includes('code') ||
      'client_secret' in doc || 'jwks' in doc ||
      doc.jwks_uri !== undefined && doc.jwks_uri !== 'https://chatgpt.com/oauth/jwks.json' ||
      ['sector_identifier_uri', 'request_uris', 'initiate_login_uri', 'backchannel_logout_uri',
        'frontchannel_logout_uri', 'authorization_endpoint', 'token_endpoint'].some(field => field in doc))
    throw Error('client document metadata denied');
  // ChatGPT's transitional legacy singular preference is private_key_jwt;
  // select its explicitly published `none` method from the plural set. The
  // issuer only accepts public PKCE clients; no remote signing keys are used.
  return new Response(JSON.stringify({ client_id: CHATGPT_CIMD_ID,
    redirect_uris: [CHATGPT_CIMD_REDIRECT], token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'] }),
    { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'max-age=30' } });
  } finally { clearTimeout(timer); }
}

const exactHttps = (value, allowOrigin = false) => {
  if (typeof value !== 'string' || value.length > 2048) throw Error('invalid issuer policy');
  const uri = new URL(value);
  if (uri.protocol !== 'https:' || uri.username || uri.password || uri.hash ||
      (uri.href !== value && !(allowOrigin && uri.origin === value)) || uri.hostname.includes('*')) throw Error('invalid issuer policy');
  return uri;
};

// RFC8707/provider parameters may retain repeated resource indicators as an
// array. Accept only a bounded repetition of the one locally approved target,
// never a distinct additional audience or a missing/empty resource.
function exactResource(value, resource) {
  if (value === resource) return true;
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) return false;
  for (let index = 0; index < value.length; index++) {
    if (!Object.hasOwn(value, index) || typeof value[index] !== 'string' || value[index] !== resource) return false;
  }
  return true;
}

// Called by the supported findAccount hook before refresh consumption AND replay
// revocation. Consumed records retain accountId/clientId/resource/scope; never
// let an invalid binding turn a stale token into a family-revocation primitive.
export function validateRefreshBinding(ctx, accountId, source, { principal, clientId, resource }) {
  if (ctx.oidc?.route !== 'token' || ctx.oidc.params.grant_type !== 'refresh_token') return;
  if (accountId !== principal || source?.accountId !== principal ||
      source?.clientId !== clientId || ctx.oidc.client?.clientId !== clientId)
    throw new errors.InvalidGrant('refresh binding unavailable');
  // The provider resolves arrays through our denying defaultResource after
  // rotation, so even repeated identical request indicators must fail early.
  if (!exactResource(source.resource, resource) || Array.isArray(ctx.oidc.params.resource) ||
      !exactResource(ctx.oidc.params.resource, resource)) throw new errors.InvalidTarget();
  const granted = typeof source.scope === 'string' ? source.scope.split(' ') : [];
  const requested = ctx.oidc.params.scope === undefined ? granted :
    typeof ctx.oidc.params.scope === 'string' ? ctx.oidc.params.scope.split(' ') : [];
  if (!granted.length || !requested.length ||
      granted.some(scope => !['workrelay:tasks', 'openid'].includes(scope)) ||
      requested.some(scope => !granted.includes(scope))) throw new errors.InvalidScope();
}

// Reports a renewal nobody was asked about. A re-save seconds after consent (or
// after the first renewal in the same request) moves the expiry only by the
// elapsed time and is not one.
function reportRenewal(onGrantRenewed, previous, expires) {
  if (Number.isSafeInteger(previous) && expires - previous <= 60) return;
  try { onGrantRenewed?.({ previous: Number.isSafeInteger(previous) ? previous : null, expires }); } catch { /* reporting only */ }
}

const htmlSafe = value => String(value).replace(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`);
// Plain error page: only the standard OAuth error fields, always escaped.
function renderError(ctx, out) {
  ctx.type = 'html';
  ctx.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  ctx.body = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign-in error</title></head><body><h1>Sign-in error</h1>${
    ['error', 'error_description'].filter(key => out?.[key] !== undefined).map(key => `<p>${key}: ${htmlSafe(out[key])}</p>`).join('')
  }<p>Close this page and start again from the application.</p></body></html>`;
}

export async function loadPreapprovedChatGPTGrant(ctx, { principal, resource, onDenied, onGrantRenewed, lifetime }) {
  const { account, session, client, params, provider } = ctx.oidc;
  const scopes = typeof params.scope === 'string' ? params.scope.split(' ') : [];
  const allowedScope = scopes.includes('workrelay:tasks') && scopes.length <= 2 &&
    new Set(scopes).size === scopes.length && scopes.every(scope => scope === 'workrelay:tasks' || scope === 'openid');
  const reason = account?.accountId !== principal ? 'account' : session?.accountId !== principal ? 'session' :
    client?.clientId !== CHATGPT_CIMD_ID || params.client_id !== CHATGPT_CIMD_ID ? 'client' :
    params.redirect_uri !== CHATGPT_CIMD_REDIRECT ? 'redirect' :
    !exactResource(params.resource, resource) ? (params.resource === undefined ? 'resource_absent' :
      Array.isArray(params.resource) ? 'resource_array' : 'resource_other') :
    !allowedScope ? (params.scope ? 'scope_other' : 'scope_absent') :
    params.response_type !== 'code' ? 'response_type' : null;
  if (reason) {
    try { onDenied?.(reason, reason === 'scope_other' ? scopeClass(params.scope) : undefined); } catch { /* never change the denial */ }
    throw new errors.AccessDenied('request outside locally preapproved grant');
  }
  const grantId = ctx.oidc.result?.consent?.grantId || session.grantIdFor(client.clientId);
  if (grantId) {
    const existing = await provider.Grant.find(grantId);
    // A browser session may retain a revoked/expired grant reference. Returning
    // no grant invokes the provider's ordinary fresh-consent interaction; do
    // not preapprove a replacement or revive the old grant. The authenticated
    // human must explicitly authorize the new grant through the CSRF form.
    if (!existing) return undefined;
    if (existing.accountId !== principal || existing.clientId !== client.clientId)
      throw new errors.AccessDenied('existing grant unavailable');
    let changed = false;
    if (scopes.includes('openid') && !existing.getOIDCScope().split(' ').includes('openid')) {
      existing.addOIDCScope('openid');
      changed = true;
    }
    // This path runs only for an authenticated browser session: renew the
    // grant so a fresh chain is not capped by an old grant's expiry.
    const exp = existing.exp;
    renewGrantExpiry(existing, lifetime);
    if (changed || existing.exp !== exp) await existing.save();
    if (existing.exp !== exp) reportRenewal(onGrantRenewed, exp, existing.exp);
    return existing; // Never recreate a revoked session-bound grant.
  }
  const grant = new provider.Grant({ accountId: principal, clientId: CHATGPT_CIMD_ID });
  grant.addResourceScope(resource, 'workrelay:tasks');
  if (scopes.includes('openid')) grant.addOIDCScope('openid');
  await grant.save();
  return grant;
}

export function createUnexposedIssuerPolicy({ origin, principal, jwks, cookieKeys, clientId,
  redirectUris, adapter, findAccount, clientRegistration = 'static', fetchClientDocument, preapproveChatGPT = false,
  onPreapprovalDenied, onAuthorizationOutcome, onTokenError, onGrantRenewed, tokenLifetime: lifetimeSettings }) {
  const lifetime = tokenLifetime(lifetimeSettings ?? {});
  const issuer = exactHttps(origin, true);
  if (issuer.pathname !== '/' || issuer.search || !principal || typeof principal !== 'string' ||
      !Array.isArray(jwks?.keys) || !jwks.keys.length ||
      !Array.isArray(cookieKeys) || !cookieKeys.length || cookieKeys.some(key => typeof key !== 'string' || key.length < 32) ||
      typeof clientId !== 'string' || !clientId || !Array.isArray(redirectUris) || !redirectUris.length ||
      typeof adapter !== 'function' || typeof findAccount !== 'function') throw Error('invalid issuer policy');
  const allowed = redirectUris.map(uri => exactHttps(uri).href);
  if (new Set(allowed).size !== allowed.length) throw Error('invalid issuer policy');
  const cimd = clientRegistration === 'chatgpt-cimd';
  if (!['static', 'chatgpt-cimd'].includes(clientRegistration) ||
      cimd && (clientId !== CHATGPT_CIMD_ID || allowed.length !== 1 ||
        allowed[0] !== CHATGPT_CIMD_REDIRECT)) throw Error('invalid issuer policy');
  const resource = `${issuer.origin}/mcp`;
  if (typeof preapproveChatGPT !== 'boolean' || preapproveChatGPT && !cimd)
    throw Error('preapproval requires exact ChatGPT CIMD policy');
  const provider = new Provider(issuer.origin, {
    // Every TTL in use is explicit: the provider prints a NOTICE each time one
    // of its default TTL functions (or its default error page) is used.
    ttl: { IdToken: preapproveChatGPT ? 300 : 3600,
      // The resource server's own TTL (300 s, below) for every MCP token.
      AccessToken: (_ctx, token) => token.resourceServer?.accessTokenTTL ?? 300,
      Interaction: 3600,
      RefreshToken: (ctx, token) => refreshTokenTTL(ctx, token, lifetime),
      Grant: lifetime.absoluteSeconds,
      // Browser sign-in session at the issuer only; it does not bound chains.
      Session: lifetime.refreshSeconds },
    // Tokens are bound to their grant (explicitly revocable, capped above), not
    // to the browser session: without offline_access the provider default ties
    // every refresh chain to a session nobody touches after consent.
    expiresWithSession: async () => false,
    renderError,
    ...(preapproveChatGPT ? { loadExistingGrant: ctx => {
      // Supported provider hook, called only after loadAccount. Never invent an
      // authenticated session or expand the single locally approved capability.
      return loadPreapprovedChatGPTGrant(ctx, { principal, resource, onDenied: onPreapprovalDenied, onGrantRenewed, lifetime });
    } } : {}),
    clientAuthMethods: ['none'],
    ...(cimd ? { fetch: (url, options) => restrictedClientDocument(url, options, fetchClientDocument) } : {}),
    adapter, jwks, cookies: { keys: cookieKeys, long: { httpOnly: true, secure: true, sameSite: 'lax' },
      short: { httpOnly: true, secure: true, sameSite: 'lax' } },
    clients: cimd ? [] : [{ client_id: clientId, redirect_uris: allowed,
      token_endpoint_auth_method: 'none', response_types: ['code'],
      grant_types: ['authorization_code', 'refresh_token'] }],
    findAccount: async (ctx, accountId, source) => {
      validateRefreshBinding(ctx, accountId, source, { principal, clientId, resource });
      if (accountId !== principal) return undefined;
      const account = await findAccount(ctx, accountId, source);
      if (account?.accountId !== principal) return undefined;
      return account;
    },
    // Invoked by oidc-provider before saving any access token, including a
    // rotated refresh grant. Never let a code inherit its authorized resource
    // when this token request omitted the RFC 8707 resource parameter.
    extraTokenClaims: async (ctx, token) => {
      if (ctx.oidc.route !== 'token' || !exactResource(ctx.oidc.params.resource, resource) ||
          token.accountId !== principal || ctx.oidc.client?.clientId !== clientId)
        throw new errors.InvalidTarget();
      return undefined;
    },
    pkce: { required: () => true },
    rotateRefreshToken: () => true,
    issueRefreshToken: (_ctx, client) => client.grantTypeAllowed('refresh_token'),
    features: {
      devInteractions: { enabled: false },
      registration: { enabled: false },
      clientIdMetadataDocument: cimd ? { enabled: true, ack: 'draft-02',
        allowFetch: async (_ctx, id) => id === CHATGPT_CIMD_ID,
        allowClient: async (_ctx, client) => client.clientId === CHATGPT_CIMD_ID &&
          client.tokenEndpointAuthMethod === 'none' &&
          client.redirectUris?.length === 1 && client.redirectUris[0] === CHATGPT_CIMD_REDIRECT } : { enabled: false },
      revocation: { enabled: true },
      resourceIndicators: { enabled: true,
        defaultResource: async () => { throw new errors.InvalidTarget(); },
        getResourceServerInfo: async (_ctx, target, client) => {
          if (target !== resource || client.clientId !== clientId) throw new errors.InvalidTarget();
          return { scope: 'workrelay:tasks', audience: resource, accessTokenTTL: 300,
            accessTokenFormat: 'jwt', jwt: { sign: { alg: 'RS256' } } };
        } },
    },
  });
  // A completed authorization (code issued, on /auth directly or on resume
  // after an interactive sign-in/consent) proves the human's issuer session
  // authorized this grant now. Renew the grant to the full grant TTL whatever
  // path loaded it: the default loader silently reuses a grant (live browser
  // session, nothing new to consent to) and would otherwise leave a 0.6.x
  // grant on its 14-day expiry, capping every new chain under it.
  provider.use(async (ctx, next) => {
    await next();
    try {
      if (!['authorization', 'resume'].includes(ctx.oidc?.route)) return;
      const code = ctx.oidc.entities?.AuthorizationCode, grant = ctx.oidc.entities?.Grant;
      if (!code || !grant?.jti || code.grantId !== grant.jti || grant.accountId !== principal ||
          grant.clientId !== clientId || ctx.oidc.session?.accountId !== principal) return;
      const exp = grant.exp;
      renewGrantExpiry(grant, lifetime);
      if (grant.exp !== exp) { await grant.save(); reportRenewal(onGrantRenewed, exp, grant.exp); }
    } catch { /* renewal is best effort; the authorization result stands */ }
  });
  if (preapproveChatGPT) provider.use(async (ctx, next) => {
    await next();
    // Provider.use wraps the maintained router. Change only its successful
    // discovery response, reflecting the exact grant enforced above; internal
    // OIDC support is not additional locally preapproved authority.
    if (ctx.oidc?.route === 'discovery' && ctx.status === 200 &&
        ['GET', 'HEAD'].includes(ctx.method) && ctx.body && typeof ctx.body === 'object') {
      ctx.body = { ...ctx.body, scopes_supported: ['workrelay:tasks', 'openid'] };
      ctx.remove('Content-Length'); // Koa serializes and sizes the new JSON body.
    }
  });
  if (typeof onAuthorizationOutcome === 'function') {
    // oidc-provider respond.js emits before response-mode delivery: this proves
    // preparation, NOT network redirect receipt or a client token exchange.
    const record = category => { try { onAuthorizationOutcome(category); } catch { /* diagnostic only */ } };
    provider.on('authorization.success', () => record('success_response_prepared'));
    provider.on('authorization.error', (_ctx, error) => {
      try { record(authorizationOutcomes.has(error?.error) && error.error !== 'success_response_prepared' ? error.error : 'other'); }
      catch { record('other'); }
    });
  }
  if (typeof onTokenError === 'function') {
    // Maintained token route: error_handler.js emits grant.error(ctx, err).
    // Only assembled grant_type and native structured error code are inspected;
    // descriptions/messages, bodies, credentials and finer causes are not read.
    provider.on('grant.error', (ctx, error) => {
      let grantKind = 'unknown', errorClass = 'other';
      try {
        const type = ctx?.oidc?.params?.grant_type;
        grantKind = type === undefined ? 'unknown' : type === 'authorization_code' ? 'authcode' : type === 'refresh_token' ? 'refresh' : 'other';
        if (error instanceof errors.OIDCProviderError && tokenErrorClasses.has(error.error)) errorClass = error.error;
      } catch { grantKind = 'other'; errorClass = 'other'; }
      try { onTokenError(Object.freeze({ grantKind, errorClass })); } catch { /* cannot alter token response */ }
    });
  }
  // Read by the local consent handler to renew a reused grant.
  Object.defineProperty(provider, 'workrelayTokenLifetime', { value: lifetime });
  return provider;
}
