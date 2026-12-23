// Unmounted local human interaction handler. The caller must mount this BEFORE
// provider.callback(), enforce its public-origin/proxy boundary, and serve HTTPS.
import { randomBytes, createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { openSync, closeSync, readFileSync, readSync, writeFileSync, lstatSync, fstatSync, realpathSync,
  linkSync, unlinkSync, fsyncSync, constants } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, resolve, dirname, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import argon2 from 'argon2';
import { CHATGPT_CIMD_ID, renewGrantExpiry } from './issuer_policy.mjs';

const COOKIE = '__Host-workrelay-flow';
const WINDOW_MS = 300000;
const MAX_CSRF = 128;
// Operator pages (public and loopback, each separately) have their own request
// admission and nonce budget, apart from OAuth login/consent and each other:
// - Sign-in form nonces are stateless (HMAC over flow id, expiry and the flow
//   cookie, key kept in the private database) and one-time via a spent marker
//   written only by a POST, so an anonymous GET writes nothing, needs no
//   budget and is not rate limited: a local GET flood cannot lock the
//   operator out of the sign-in page.
// - Decision/refresh nonces exist only for a signed-in operator: 64 live rows
//   per site (`op_*` public, `lo_*` loopback).
// - A request carrying a live operator session is admitted on that session's
//   own budget.
// - A POST without one must be a sign-in with the exact Origin and an unspent
//   nonce issued here; anything else gets 403 before any budget is charged, so
//   junk POSTs cannot use up the operator's sign-in. Valid sign-ins have their
//   own per-site budget, which also bounds the spent markers.
// - A password that is never checked (empty or over 256 bytes) is refused
//   uncharged, and while the account is locked a public sign-in gets 429
//   without using the budget or its nonce.
// - Not protected: a client that fetches the form and submits five wrong
//   passwords locks OAuth login and the public page for 15 minutes. That is
//   the brute-force limit itself; behind the TLS proxy all callers share one
//   IP, so it cannot be split per caller. Signed-in operators and the loopback
//   page are unaffected. A correct password, or one that was not checked
//   because the verify queue was full, does not count (refundAttempt).
const MAX_OPERATOR_CSRF = 64;
const OPERATOR_PREFIX = Object.freeze({ public: 'op_', loopback: 'lo_' });
const operatorRows = prefix => `uid LIKE '${prefix.replace('_', '\\_')}%' ESCAPE '\\'`;
const OPERATOR_CSRF_ROWS = `(${operatorRows('op_')} OR ${operatorRows('lo_')})`;
const SIGNIN_FLOW = /^in_([A-Za-z0-9_-]{32})$/;
// Loopback operator sign-in is never hard-locked (any local process could keep
// the operator out). After `free` attempts within 15 minutes each further
// attempt waits base * 2^n ms (capped) before the password is checked.
export const LOOPBACK_SIGNIN_DELAY = Object.freeze({ free: 3, baseMs: 1000, maxMs: 30000 });
const SIGNIN_LIMIT = Object.freeze({ public: 120, loopback: 300 }); // per WINDOW_MS
// Argon2 is memory and CPU heavy: one verification at a time per process, with
// at most this many waiting; past that the request gets 503.
export const MAX_VERIFY_WAITING = 8;
export function createVerifyQueue(verify, maxWaiting = MAX_VERIFY_WAITING) {
  let tail = Promise.resolve(), pending = 0;
  // Resolves to the verify result, or null (not run) when the queue is full.
  return (...args) => {
    if (pending > maxWaiting) return Promise.resolve(null); // 1 running + maxWaiting
    pending++;
    const run = tail.then(() => verify(...args)).finally(() => { pending--; });
    tail = run.catch(() => {});
    return run;
  };
}
const MAX_DB_BYTES = 262144;
const digest = value => createHash('sha256').update(value).digest('hex');
const escaped = value => String(value).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
const allowedId = value => typeof value === 'string' && /^[A-Za-z0-9._~-]{1,128}$/.test(value);

export function privateDirectory(path) {
  if (!isAbsolute(path) || path !== resolve(path)) throw Error('normalized absolute private directory required');
  const root = lstatSync(path);
  if (!root.isDirectory() || root.uid !== process.getuid() || (root.mode & 0o077)) throw Error('private directory required');
  // SQLite only accepts a pathname, not a directory fd. Reject any ancestor
  // writable by another principal, checking both the literal and resolved
  // chain. macOS system aliases such as /var -> /private/var are root-owned.
  for (const chain of [path, realpathSync(path)]) {
    for (let node = chain; ; node = dirname(node)) {
      const stat = lstatSync(node);
      if (stat.isSymbolicLink()) {
        if (stat.uid !== 0 || node === path) throw Error('unsafe directory alias');
      } else if (!stat.isDirectory() || ![0, process.getuid()].includes(stat.uid) || (stat.mode & 0o022)) {
        throw Error('unsafe directory ancestor');
      }
      if (node === dirname(node)) break;
    }
  }
  return root;
}
function privateFile(path) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077)) throw Error('private file required');
  return stat;
}
function statePath(directory, name) { privateDirectory(directory); return join(directory, name); }
function sameInode(a, b) { return a.dev === b.dev && a.ino === b.ino; }
function sidecars(path) {
  for (const name of [path, `${path}-journal`, `${path}-wal`, `${path}-shm`]) {
    try { privateFile(name); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

// Explicit private one-shot diagnostic, never an authorization signal. The
// arm file is operator-created mode 0600 and expires within two minutes. A
// hard link with O_EXCL-like semantics admits at most one request across
// processes; failure to record must never change the HTTP decision.
export function createOriginDiagnostic({ directory, origin, hostname, beforePublish }) {
  privateDirectory(directory);
  const arm = join(directory, 'origin-post.arm');
  const used = join(directory, 'origin-post.used');
  const receipt = join(directory, 'origin-post.receipt.json');
  return function capture(req, res, prompt) {
    if (req.method !== 'POST' || !/^\/interaction\/[A-Za-z0-9._~-]{1,128}$/.test(req.url ?? '')) return null;
    try {
      privateDirectory(directory);
      const fd = openSync(arm, constants.O_RDONLY | constants.O_NOFOLLOW);
      let expiry, attemptId, target;
      try {
        const file = fstatSync(fd), link = lstatSync(arm);
        if (!file.isFile() || file.uid !== process.getuid() || file.mode & 0o077 || file.nlink !== 1 ||
            file.size > 128 || file.dev !== link.dev || file.ino !== link.ino) return null;
        const armBytes = Buffer.alloc(file.size);
        if (readSync(fd, armBytes, 0, file.size, 0) !== file.size) return null;
        ({ expiresAt: expiry, attemptId, target } = JSON.parse(armBytes.toString('utf8')));
      } finally { closeSync(fd); }
      const now = Date.now();
      if (target !== undefined && target !== 'consent') return null;
      if (target === 'consent' && prompt !== 'consent') return null;
      if (!Number.isSafeInteger(expiry) || expiry <= now || expiry > now + 120000 ||
          typeof attemptId !== 'string' || !/^[a-f0-9]{32}$/.test(attemptId)) return null;
      try { lstatSync(receipt); return null; }
      catch (error) { if (error.code !== 'ENOENT') return null; }
      linkSync(arm, used); // exclusive: a second process cannot consume it
      unlinkSync(arm);
      const rawOriginCount = req.rawHeaders.filter((_, index) => index % 2 === 0)
        .filter(name => name.toLowerCase() === 'origin').length;
      const value = req.headers.origin;
      const originCategory = rawOriginCount === 0 ? 'absent' : rawOriginCount !== 1 ? 'other' :
        value === 'null' ? 'null' : value === origin ? 'equal' : 'other';
      let refererOriginMatch = false;
      try {
        const parsed = new URL(req.headers.referer);
        refererOriginMatch = parsed.origin === origin && !parsed.username && !parsed.password;
      } catch { /* absent or malformed is only a false diagnostic category */ }
      const fetchSite = req.headers['sec-fetch-site'];
      const secFetchSite = fetchSite === undefined ? 'absent' :
        ['same-origin', 'same-site', 'cross-site', 'none'].includes(fetchSite) ? fetchSite : 'other';
      const hostMatch = req.rawHeaders.filter((_, index) => index % 2 === 0)
        .filter(name => name.toLowerCase() === 'host').length === 1 && req.headers.host === hostname;
      let stage = 'outer', rejectionClass = 'none', consentRejection = 'none';
      res.once('finish', () => {
        let temporary, fd;
        try {
          privateDirectory(directory);
          temporary = join(directory, `origin-post.${randomBytes(16).toString('hex')}.tmp`);
          fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
          writeFileSync(fd, JSON.stringify({ attemptId, origin: originCategory, refererOriginMatch,
            secFetchSite, hostMatch, status: res.statusCode, stage, rejectionClass,
            ...(target === 'consent' ? { consentRejection } : {}) }));
          fsyncSync(fd);
          closeSync(fd); fd = undefined;
          beforePublish?.();
          linkSync(temporary, receipt); // old receipt is never replaced
          const dirFd = openSync(directory, constants.O_RDONLY | constants.O_NOFOLLOW);
          try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
        } catch { /* never change an authentication response for diagnostic I/O */ }
        finally {
          if (fd !== undefined) try { closeSync(fd); } catch { /* ignored */ }
          if (temporary) try { unlinkSync(temporary); } catch { /* ignored */ }
        }
      });
      return { rejectedConsent(reason) {
        if (['provider_context', 'origin', 'form', 'csrf_session_binding', 'account', 'scope', 'grant', 'caught_failure'].includes(reason))
          consentRejection = reason;
      }, reachedInteraction() { stage = 'interaction'; }, rejectedAtGateway(reason) {
        if (['remote', 'forwarding', 'host', 'origin', 'framing', 'other'].includes(reason))
          rejectionClass = reason;
      } };
    } catch { return null; }
  };
}
function send(res, status, body = '') {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
    'content-security-policy': "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    // no-referrer also makes non-CORS form POST Origin serialize as null
    // (Fetch: append a request Origin header). Keep same-origin forms usable
    // without disclosing a referrer to cross-origin destinations.
    'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin' });
  res.end(body);
}

// No programmatic password argument: only an interactive terminal may create
// or rotate the single human verifier. No default password or account ID.
export async function hashLocalHumanPassword(password) {
  if (!Buffer.isBuffer(password) || password.length < 16 || password.length > 256)
    throw Error('password length invalid');
  return argon2.hash(password, { type: argon2.argon2id });
}
export async function provisionLocalHuman({ directory, accountId }) {
  if (!allowedId(accountId) || !process.stdin.isTTY || !process.stdout.isTTY) throw Error('local TTY and explicit account ID required');
  const path = statePath(directory, 'human.json');
  try { privateFile(path); throw Error('credential already provisioned; remove via deliberate offline rotation'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  const tty = openSync('/dev/tty', 'r+');
  const stty = (...args) => {
    const result = spawnSync('stty', args, { stdio: [tty, tty, tty] });
    if (result.status !== 0) throw Error('terminal configuration failed');
  };
  let password = Buffer.alloc(0);
  try {
    stty('-echo');
    writeFileSync(tty, 'New Workrelay password (at least 16 characters): ');
    const byte = Buffer.alloc(1);
    while (true) {
      const n = readSync(tty, byte, 0, 1, null);
      if (!n || byte[0] === 10 || byte[0] === 13) break;
      if (password.length >= 256) throw Error('password length invalid');
      password = Buffer.concat([password, byte]);
    }
  } finally { stty('echo'); writeFileSync(tty, '\n'); closeSync(tty); }
  if (password.length < 16) throw Error('password length invalid');
  let verifier;
  try { verifier = await hashLocalHumanPassword(password); }
  finally { password.fill(0); }
  // exclusive creation prevents accidental credential overwrite
  writeFileSync(path, JSON.stringify({ accountId, verifier }), { flag: 'wx', mode: 0o600 });
  privateDirectory(directory); privateFile(path);
  return accountId;
}

const OPERATOR_COOKIE = '__Host-workrelay-operator';
const OPERATOR_PATH = '/operator/permissions';
const OPERATOR_SESSION_MS = 300000;
// The public HTTPS origin keeps __Host-/Secure cookies. The optional loopback
// listener is a plain-HTTP origin reached through an SSH port-forward: Secure
// (and so __Host-) cookies are not reliably accepted there by every browser,
// so it uses distinct, host-only, path-scoped HttpOnly SameSite=Strict cookies.
// Confidentiality on that path comes from the SSH tunnel and the loopback bind.
const PUBLIC_OPERATOR_SITE = Object.freeze({ flowCookie: COOKIE, sessionCookie: OPERATOR_COOKIE, attributes: 'Path=/; Secure; HttpOnly; SameSite=Strict' });
// Path=/operator so the loopback session also covers the live view
// (/operator/activity*), which exists only on the loopback listener.
const LOOPBACK_OPERATOR_SITE = Object.freeze({ flowCookie: 'workrelay-operator-flow', sessionCookie: 'workrelay-operator-session',
  attributes: 'Path=/operator; HttpOnly; SameSite=Strict' });
export const ACTIVITY_PATHS = Object.freeze(['/operator/activity', '/operator/activity/feed', '/operator/activity/reply', '/operator/activity/signout']);
// The live view polls; it renews the operator session while open, up to an
// absolute lifetime. Per-session in-memory rate limits (checked after the
// session) replace the sign-in limits, so unauthenticated requests cannot
// exhaust an operator's budget.
const OPERATOR_SESSION_MAX_MS = 2 * 3600000;
const LOOPBACK_ORIGIN = /^http:\/\/(?:127\.0\.0\.1|localhost):(?:[1-9][0-9]{0,4})$/;

// Live view page. All data is rendered with textContent (never innerHTML);
// the script is nonce-bound under a strict CSP and only talks to this origin.
function activityPage(nonce, csrf) {
  const script = `
const csrf = ${JSON.stringify(csrf)};
const root = document.getElementById('root'), statusLine = document.getElementById('status');
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
const ago = ms => { if (!ms) return ''; const s = Math.max(0, Math.round((Date.now() - ms) / 1000)); return s < 90 ? s + 's ago' : Math.round(s / 60) + 'm ago'; };
async function decide(sessionID, permissionID, decision, button) {
  if (decision !== 'reject' && !confirm('Send "' + decision + '" for ' + permissionID + '?')) return;
  button.disabled = true;
  try {
    const body = new URLSearchParams({ csrf, session_id: sessionID, permission_id: permissionID, decision });
    const r = await fetch('/operator/activity/reply', { method: 'POST', body, headers: { 'content-type': 'application/x-www-form-urlencoded' }, credentials: 'same-origin' });
    const j = await r.json().catch(() => ({}));
    statusLine.textContent = j.notice || ('Decision failed (HTTP ' + r.status + ')');
  } catch { statusLine.textContent = 'Decision failed.'; }
  poll();
}
function render(view) {
  root.replaceChildren();
  if (!view.projects || !view.projects.length) { root.append(el('p', 'No active or recent sessions in approved directories.')); return; }
  for (const project of view.projects) {
    const section = el('section'); section.append(el('h2', project.directory));
    for (const s of project.sessions) {
      const box = el('div', undefined, 'session ' + s.status);
      const head = el('div', undefined, 'head');
      head.append(el('strong', s.title || s.session_id), el('span', ' ' + s.agent + ' · ' + s.status + ' · ' + ago(s.updated_at), 'meta'),
        el('div', s.session_id + (s.parent_session_id ? ' (child of ' + s.parent_session_id + ')' : ''), 'id'));
      box.append(head);
      for (const p of s.pending) {
        const ask = el('div', undefined, 'ask');
        ask.append(el('div', 'Permission ask: ' + p.action + ' (' + p.permission_id + ')'), el('pre', p.resource_preview.join('\\n') + (p.resources_omitted ? '\\n(+' + p.resources_omitted + ' more)' : '')));
        for (const [decision, label] of [['once', 'Approve once'], ['always', 'Approve always'], ['reject', 'Deny']]) {
          const b = el('button', label); b.type = 'button'; b.addEventListener('click', () => decide(s.session_id, p.permission_id, decision, b)); ask.append(b);
        }
        box.append(ask);
      }
      const list = el('ol', undefined, 'tail');
      for (const e of s.tail) {
        const li = el('li', undefined, e.kind);
        li.textContent = e.kind === 'tool' ? '⚙ ' + e.tool + ' [' + e.status + '] ' + (e.preview || '') : (e.kind === 'user' ? '» ' : '') + e.text;
        list.append(li);
      }
      box.append(list); section.append(box);
    }
    root.append(section);
  }
  if (view.truncated) root.append(el('p', 'More sessions exist; showing the most active.'));
}
let timer;
async function poll() {
  clearTimeout(timer);
  try {
    const r = await fetch('/operator/activity/feed', { headers: { 'x-workrelay-operator': 'feed' }, credentials: 'same-origin', cache: 'no-store' });
    if (r.status === 401) { statusLine.textContent = 'Signed out. Sign in again on /operator/permissions.'; return; }
    const view = await r.json();
    if (view.error) statusLine.textContent = 'Unavailable (' + view.error + '); retrying.';
    else { render(view); statusLine.textContent = 'Updated ' + new Date().toLocaleTimeString(); }
  } catch { statusLine.textContent = 'Feed error; retrying.'; }
  timer = setTimeout(poll, 5000);
}
document.getElementById('signout').addEventListener('click', async () => {
  clearTimeout(timer);
  try { await fetch('/operator/activity/signout', { method: 'POST', body: new URLSearchParams({ csrf }), headers: { 'content-type': 'application/x-www-form-urlencoded' }, credentials: 'same-origin' }); } catch {}
  root.replaceChildren(); statusLine.textContent = 'Signed out.';
});
poll();`;
  const style = 'body{font:14px system-ui,sans-serif;margin:1em}h2{font-size:1em;margin:1.2em 0 .4em}.session{border:1px solid #ccc;border-radius:6px;padding:.5em;margin:.5em 0}' +
    '.session.running{border-color:#2a7}.session.blocked_on_permission{border-color:#d70;background:#fff8ec}.meta{color:#666}.id{color:#999;font-size:.85em}' +
    '.tail{margin:.4em 0 0;padding-left:1.4em;font-family:ui-monospace,monospace;font-size:12px}.tail li{white-space:pre-wrap;word-break:break-word}.tail .tool{color:#345}.tail .user{color:#06c}' +
    '.ask{border-left:3px solid #d70;padding:.3em .6em;margin:.4em 0}.ask pre{white-space:pre-wrap;background:#f4f4f4;padding:.3em}.ask button{margin-right:.4em}';
  return `<!doctype html><html lang="en"><meta charset="utf-8"><title>Workrelay live activity</title><style nonce="${nonce}">${style}</style>` +
    `<h1>Workrelay live activity</h1><p><a href="${OPERATOR_PATH}">Pending permissions page</a> · <button type="button" id="signout">Sign out</button> · <span id="status">Loading…</span></p>` +
    '<p class="meta">Agent text and tool previews are untrusted, redacted and truncated. Decisions here are the same as on the permissions page.</p>' +
    `<div id="root"></div><script nonce="${nonce}">${script}</script></html>`;
}

export function createLocalInteractions({ provider, directory, origin, clientId, resource, captureConsent, operatorApprovals,
  loopbackSignInDelay = LOOPBACK_SIGNIN_DELAY, sleep = ms => new Promise(done => setTimeout(done, ms)) }) {
  if (!provider?.interactionDetails || !provider?.interactionFinished ||
      new URL(origin).origin !== origin || !origin.startsWith('https://') ||
      resource !== `${origin}/mcp` || !clientId) throw Error('invalid interaction configuration');
  const verifyPassword = createVerifyQueue((verifier, password) => argon2.verify(verifier, password));
  const root = privateDirectory(directory);
  const humanPath = statePath(directory, 'human.json');
  const dbPath = statePath(directory, 'interactions.sqlite');
  sidecars(dbPath);
  const fd = openSync(dbPath, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.uid !== process.getuid() || (opened.mode & 0o077) ||
        !sameInode(opened, privateFile(dbPath))) throw Error('unsafe private database');
  } finally { closeSync(fd); }
  const db = new DatabaseSync(dbPath, { timeout: 5000 });
  const dbIdentity = privateFile(dbPath);
  function assertState() {
    if (!sameInode(root, privateDirectory(directory))) throw Error('private directory changed');
    sidecars(dbPath);
    if (!sameInode(dbIdentity, privateFile(dbPath))) throw Error('private database changed');
  }
  assertState();
  db.exec('CREATE TABLE IF NOT EXISTS csrf (uid TEXT PRIMARY KEY, bound TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS attempts (account TEXT PRIMARY KEY, count INTEGER NOT NULL, until INTEGER NOT NULL, locked INTEGER NOT NULL)');
  db.exec('CREATE TABLE IF NOT EXISTS admission (subject TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL); PRAGMA max_page_count=64');
  db.exec('CREATE TABLE IF NOT EXISTS operator_session (token TEXT PRIMARY KEY, expires INTEGER NOT NULL)');
  db.exec('CREATE TABLE IF NOT EXISTS operator_session_start (token TEXT PRIMARY KEY, started INTEGER NOT NULL)');
  db.exec('CREATE TABLE IF NOT EXISTS operator_spent (flow TEXT PRIMARY KEY, expires INTEGER NOT NULL)');
  db.exec('CREATE TABLE IF NOT EXISTS operator_key (id INTEGER PRIMARY KEY CHECK (id = 1), key TEXT NOT NULL)');
  db.prepare('INSERT OR IGNORE INTO operator_key(id,key) VALUES(1,?)').run(randomBytes(32).toString('base64url'));
  const signinKey = Buffer.from(db.prepare('SELECT key FROM operator_key WHERE id=1').get().key, 'base64url');
  assertState();
  function bounded() {
    const pages = db.prepare('PRAGMA page_count').get().page_count;
    const pageSize = db.prepare('PRAGMA page_size').get().page_size;
    return pages * pageSize <= MAX_DB_BYTES && privateFile(dbPath).size <= MAX_DB_BYTES;
  }
  const oauthRows = `SELECT COUNT(*) AS count FROM csrf WHERE NOT ${OPERATOR_CSRF_ROWS}`;
  // scope: 'oauth', or an operator site ('public' | 'loopback') with the digest
  // of a live operator session, or '' for a sign-in whose nonce was verified.
  function admit(req, scope = 'oauth', session = '') {
    // Never trust caller-controlled X-Forwarded-For. At a loopback TLS proxy
    // every remote caller shares its proxy IP, intentionally failing closed.
    // OAuth interactions and each operator page have separate request budgets.
    const operator = scope !== 'oauth';
    const method = req.method === 'GET' ? 'get' : 'post';
    const prefix = operator ? `${scope === 'loopback' ? 'lo' : 'op'}:${method}` : method;
    const ip = typeof req.socket?.remoteAddress === 'string' && req.socket.remoteAddress.length <= 128
      ? req.socket.remoteAddress : 'unknown';
    const subjects = session ? [[`${prefix}:session:${session}`, method === 'get' ? 80 : 120]] :
      operator ? [[`${prefix}:signin`, SIGNIN_LIMIT[scope]]] :
      [[`${prefix}:global`, method === 'get' ? 80 : 300], [`${prefix}:ip:${digest(ip)}`, method === 'get' ? 40 : 120]];
    try {
      db.exec('BEGIN IMMEDIATE');
      const now = Date.now();
      db.prepare('DELETE FROM csrf WHERE expires<=? OR used=1').run(now);
      db.prepare('DELETE FROM admission WHERE expires<=?').run(now);
      db.prepare('DELETE FROM attempts WHERE until<=? AND locked<=?').run(now, now);
      db.prepare('DELETE FROM operator_spent WHERE expires<=?').run(now);
      const rows = subjects.map(([subject]) => db.prepare('SELECT count,expires FROM admission WHERE subject=?').get(subject));
      const pending = subjects.map(([, limit], index) => ({
        count: rows[index]?.expires > now ? rows[index].count + 1 : 1, limit }));
      if (pending.some(({ count, limit }) => count > limit)) { db.exec('COMMIT'); return 429; }
      if (!operator && method === 'get' && db.prepare(oauthRows).get().count >= MAX_CSRF) {
        db.exec('COMMIT'); return 503;
      }
      // The 128-row admission cap bounds OAuth subjects; operator subjects are
      // per site, per session or per IP and bounded by the size check alone.
      if (!operator && db.prepare('SELECT COUNT(*) AS count FROM admission').get().count >= 128 || !bounded()) {
        db.exec('COMMIT'); return 503;
      }
      subjects.forEach(([subject], index) => db.prepare('INSERT INTO admission(subject,count,expires) VALUES(?,?,?) ON CONFLICT(subject) DO UPDATE SET count=excluded.count,expires=excluded.expires')
        .run(subject, pending[index].count, rows[index]?.expires > now ? rows[index].expires : now + WINDOW_MS));
      db.exec('COMMIT'); return 200;
    } catch {
      try { db.exec('ROLLBACK'); } catch { /* no transaction or storage unavailable */ }
      return 503;
    }
  }
  function readHuman() {
    assertState();
    const fd = openSync(humanPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    let text;
    try {
      const opened = fstatSync(fd);
      if (!opened.isFile() || opened.uid !== process.getuid() || (opened.mode & 0o077) ||
          !sameInode(opened, privateFile(humanPath))) throw Error('unsafe human credential');
      text = readFileSync(fd, { encoding: 'utf8' });
    } finally { closeSync(fd); }
    assertState();
    const data = JSON.parse(text);
    if (!allowedId(data.accountId) || typeof data.verifier !== 'string' || !data.verifier.startsWith('$argon2id$')) throw Error('invalid private human state');
    return data;
  }
  const same = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
  const sessionKey = details => JSON.stringify([details.session?.uid ?? '', details.session?.cookie ?? '', details.session?.accountId ?? '']);
  function consume(uid, details, cookie, token) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const row = db.prepare('SELECT bound,expires,used FROM csrf WHERE uid=?').get(uid);
      const bound = digest(JSON.stringify([uid, sessionKey(details), cookie, token]));
      const valid = row && !row.used && row.expires >= Date.now() && same(row.bound, bound);
      if (valid) db.prepare('UPDATE csrf SET used=1 WHERE uid=?').run(uid);
      db.exec('COMMIT'); return Boolean(valid);
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  // Reserve one password verification under a cross-process SQLite write lock.
  // Never await Argon2 before admission: concurrent requests may otherwise all
  // pass a stale lockout check. A successful login does not erase other guesses.
  // Loopback operator sign-in: separate counter, no lock, returns the delay
  // (ms) to wait before verifying. Reserved under the same write lock.
  function reserveLoopbackAttempt(accountId) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const now = Date.now(), key = 'loopback:' + accountId;
      const row = db.prepare('SELECT count,until FROM attempts WHERE account=?').get(key);
      const prior = row && row.until > now ? row.count : 0;
      db.prepare('INSERT INTO attempts(account,count,until,locked) VALUES(?,?,?,0) ON CONFLICT(account) DO UPDATE SET count=excluded.count,until=excluded.until,locked=0')
        .run(key, prior + 1, now + 900000);
      db.exec('COMMIT');
      const { free, baseMs, maxMs } = loopbackSignInDelay;
      return prior < free ? 0 : Math.min(baseMs * 2 ** Math.min(prior - free, 30), maxMs);
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function clearLoopbackAttempts(accountId) {
    try { db.prepare('DELETE FROM attempts WHERE account=?').run('loopback:' + accountId); } catch { /* best effort */ }
  }
  // Read-only; reserveAttempt still decides under the write lock.
  const accountLocked = accountId => db.prepare('SELECT locked FROM attempts WHERE account=?').get(accountId)?.locked > Date.now();
  const checkablePassword = value => Boolean(value) && Buffer.byteLength(value) <= 256;
  // Charge one attempt before its password is checked. Returns null when the
  // account is locked, else what refundAttempt needs to undo the charge: the
  // window end it wrote, and the one it replaced (null if none was active).
  // Reservations whose password is still being checked are also kept here, so
  // that overlapping correct sign-ins restore the earlier window in any order.
  // The list is per process and never saved; the verify queue bounds it. With
  // several processes on one database, overlapping correct sign-ins can keep
  // earlier wrong guesses counted up to 15 minutes longer.
  // Known limit, which only locks sooner or longer, never less: an earlier
  // wrong guess that expires while a correct password is being checked stays
  // counted if another attempt arrives before that check ends.
  const liveAttempts = new Map(); // account -> Set of reservations
  const liveOthers = (accountId, reservation) => [...liveAttempts.get(accountId) ?? []].filter(other => other !== reservation);
  function reserveAttempt(accountId) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const now = Date.now();
      const row = db.prepare('SELECT count,until,locked FROM attempts WHERE account=?').get(accountId);
      if (row?.locked > now) { db.exec('COMMIT'); return null; }
      const prevUntil = row && row.until > now ? row.until : null;
      const count = prevUntil === null ? 1 : row.count + 1;
      // refundAttempt recognizes its own window end by value, so attempts in
      // the same millisecond, or after a clock step, must not write the same one.
      let setUntil = now + 900000;
      if (prevUntil >= setUntil && prevUntil < setUntil + 1000) setUntil = prevUntil + 1;
      const live = liveOthers(accountId);
      while (setUntil === prevUntil || live.some(other => other.setUntil === setUntil)) setUntil++;
      db.prepare('INSERT INTO attempts(account,count,until,locked) VALUES(?,?,?,?) ON CONFLICT(account) DO UPDATE SET count=excluded.count,until=excluded.until,locked=excluded.locked')
        .run(accountId, count, setUntil, count >= 5 ? setUntil : 0);
      db.exec('COMMIT');
      if (count > 5) return null;
      const reservation = { prevUntil, setUntil };
      if (!liveAttempts.has(accountId)) liveAttempts.set(accountId, new Set());
      liveAttempts.get(accountId).add(reservation);
      return reservation;
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  // Give back one reservation whose password was correct or never checked.
  // Only the caller's own reservation: earlier wrong guesses stay counted, and
  // expire when they would have without it. If a later attempt has moved the
  // window end since, that one stands, and an attempt still being checked that
  // would restore this one's end gets the end before it instead. A failed
  // refund hands nothing over: the attempt stays counted and its window stands.
  // Known limit, which only locks sooner or longer, never less: after a
  // backward clock step between overlapping correct sign-ins, the window can
  // end later than the last wrong guess's own.
  // Best effort, never fails a sign-in.
  function refundAttempt(accountId, reservation) {
    const { prevUntil, setUntil } = reservation;
    try {
      let moved = false;
      db.exec('BEGIN IMMEDIATE');
      const now = Date.now();
      const row = db.prepare('SELECT count,until FROM attempts WHERE account=?').get(accountId);
      if (row && row.until > now && row.count > 0) {
        moved = row.until !== setUntil;
        const count = row.count - 1;
        // Never move the end later (prevUntil can be ahead after a clock step).
        const until = prevUntil !== null && row.until === setUntil ? Math.min(prevUntil, setUntil) : row.until;
        if (count === 0 || until <= now) db.prepare('DELETE FROM attempts WHERE account=?').run(accountId);
        else db.prepare('UPDATE attempts SET count=?,until=?,locked=CASE WHEN ?<5 THEN 0 ELSE locked END WHERE account=?').run(count, until, count, accountId);
      }
      db.exec('COMMIT');
      if (moved) for (const other of liveOthers(accountId, reservation)) if (other.prevUntil === setUntil) other.prevUntil = prevUntil;
    } catch { try { db.exec('ROLLBACK'); } catch { /* no transaction or storage unavailable */ } }
  }
  // Every reservation ends here once its password check is over, also when the
  // check threw (not refunded). Never throws; the loopback page has none (null).
  function settleAttempt(accountId, reservation, refund) {
    if (!reservation) return;
    if (refund) refundAttempt(accountId, reservation);
    const live = liveAttempts.get(accountId);
    live?.delete(reservation);
    if (live?.size === 0) liveAttempts.delete(accountId);
  }
  async function body(req, allowed = ['csrf', 'password', 'decision']) {
    if (!/^application\/x-www-form-urlencoded(?:;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '') ||
        Number(req.headers['content-length'] ?? 0) > 2048) throw Error('invalid form');
    let text = '';
    for await (const chunk of req) { text += chunk; if (Buffer.byteLength(text) > 2048) throw Error('oversize form'); }
    const fields = new URLSearchParams(text);
    if ([...fields.keys()].some(key => fields.getAll(key).length !== 1 || !allowed.includes(key))) throw Error('invalid fields');
    return fields;
  }
  const cookieValue = (req, name) => {
    const found = (req.headers.cookie ?? '').split(';').map(item => item.trim()).filter(item => item.startsWith(`${name}=`));
    const value = found.length === 1 ? found[0].slice(name.length + 1) : '';
    return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : '';
  };
  // One-time CSRF nonce bound to a random flow ID and either the pre-login
  // flow cookie or the authenticated operator session (never the OAuth flow).
  const siteKey = site => site?.sessionCookie === LOOPBACK_OPERATOR_SITE.sessionCookie ? 'loopback' : 'public';
  function issueOperatorCsrf(binding, site) {
    const prefix = OPERATOR_PREFIX[siteKey(site)];
    const flow = prefix + randomBytes(24).toString('base64url'), nonce = randomBytes(32).toString('base64url');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('DELETE FROM csrf WHERE expires<=? OR used=1').run(Date.now());
      if (db.prepare(`SELECT COUNT(*) AS count FROM csrf WHERE ${operatorRows(prefix)}`).get().count >= MAX_OPERATOR_CSRF || !bounded()) { db.exec('COMMIT'); return null; }
      db.prepare('INSERT INTO csrf(uid,bound,expires,used) VALUES(?,?,?,0)').run(flow, digest(JSON.stringify([flow, binding, nonce])), Date.now() + WINDOW_MS);
      db.exec('COMMIT'); return { flow, nonce };
    } catch { try { db.exec('ROLLBACK'); } catch { /* unavailable */ } return null; }
  }
  function consumeOperatorCsrf(flow, binding, token, site) {
    const prefix = OPERATOR_PREFIX[siteKey(site)];
    if (typeof flow !== 'string' || !flow.startsWith(prefix) || !/^[A-Za-z0-9_-]{32}$/.test(flow.slice(3)) ||
        !/^[A-Za-z0-9_-]{43}$/.test(token ?? '')) return false;
    db.exec('BEGIN IMMEDIATE');
    try {
      const row = db.prepare('SELECT bound,expires,used FROM csrf WHERE uid=?').get(flow);
      const valid = row && !row.used && row.expires >= Date.now() && same(row.bound, digest(JSON.stringify([flow, binding, token])));
      if (valid) db.prepare('UPDATE csrf SET used=1 WHERE uid=?').run(flow);
      db.exec('COMMIT'); return Boolean(valid);
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  // Stateless sign-in nonce: flow `in_` + base64url(6-byte expiry ms, 18
  // random bytes); nonce = HMAC(key, site, flow, flow cookie). No row is
  // written until a POST spends it.
  const signinMac = (site, flow, cookie) => createHmac('sha256', signinKey)
    .update(JSON.stringify(['operator-signin', siteKey(site), flow, cookie])).digest('base64url');
  function issueSigninCsrf(site, cookie) {
    const raw = Buffer.alloc(24);
    raw.writeUIntBE(Date.now() + WINDOW_MS, 0, 6);
    randomBytes(18).copy(raw, 6);
    const flow = 'in_' + raw.toString('base64url');
    return { flow, nonce: signinMac(site, flow, cookie) };
  }
  // Read-only check of a sign-in nonce: its expiry (ms) when it was issued here
  // for this site and cookie and is not yet spent, else 0. Writes nothing.
  function checkSigninCsrf(flow, cookie, token, site) {
    const match = SIGNIN_FLOW.exec(flow ?? '');
    if (!match || !/^[A-Za-z0-9_-]{43}$/.test(token ?? '') || !cookie) return 0;
    const expires = Buffer.from(match[1], 'base64url').readUIntBE(0, 6), now = Date.now();
    if (!(expires > now && expires <= now + WINDOW_MS) || !same(signinMac(site, flow, cookie), token)) return 0;
    return db.prepare('SELECT 1 FROM operator_spent WHERE flow=?').get(digest(flow)) ? 0 : expires;
  }
  function consumeSigninCsrf(flow, cookie, token, site) {
    const expires = checkSigninCsrf(flow, cookie, token, site);
    if (!expires) return false;
    db.exec('BEGIN IMMEDIATE');
    try {
      if (!bounded()) { db.exec('COMMIT'); return false; }
      const fresh = db.prepare('INSERT OR IGNORE INTO operator_spent(flow,expires) VALUES(?,?)').run(digest(flow), expires).changes === 1;
      db.exec('COMMIT'); return fresh;
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function operatorSession(token) {
    if (!token) return false;
    const row = db.prepare('SELECT expires FROM operator_session WHERE token=?').get(digest(token));
    return Boolean(row && row.expires > Date.now());
  }
  function startOperatorSession() {
    const token = randomBytes(32).toString('base64url');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('DELETE FROM operator_session WHERE expires<=?').run(Date.now());
      if (db.prepare('SELECT COUNT(*) AS count FROM operator_session').get().count >= 16 || !bounded()) { db.exec('COMMIT'); return null; }
      db.prepare('INSERT INTO operator_session(token,expires) VALUES(?,?)').run(digest(token), Date.now() + OPERATOR_SESSION_MS);
      db.prepare('DELETE FROM operator_session_start WHERE token NOT IN (SELECT token FROM operator_session)').run();
      db.prepare('INSERT OR REPLACE INTO operator_session_start(token,started) VALUES(?,?)').run(digest(token), Date.now());
      db.exec('COMMIT'); return token;
    } catch { try { db.exec('ROLLBACK'); } catch { /* unavailable */ } return null; }
  }
  const page = (title, content) => `<!doctype html><html lang="en"><meta charset="utf-8"><title>${escaped(title)}</title><h1>${escaped(title)}</h1>${content}</html>`;
  async function operatorList(res, token, notice = '', site) {
    const liveLink = site?.sessionCookie === LOOPBACK_OPERATOR_SITE.sessionCookie;
    const csrf = issueOperatorCsrf('operator:' + digest(token), site);
    if (!csrf) { send(res, 503); return true; }
    let listing;
    try { listing = await operatorApprovals.list(); } catch { listing = null; }
    const hidden = `<input type="hidden" name="flow" value="${escaped(csrf.flow)}"><input type="hidden" name="csrf" value="${escaped(csrf.nonce)}">`;
    const rows = !listing ? '<p>Pending permission requests are unavailable (native server or managed binding unavailable).</p>' :
      !listing.items.length ? '<p>No pending permission requests in approved directories.</p>' :
      listing.items.map(item => `<section><h2>${escaped(item.action)} &mdash; ${escaped(item.session_title || item.session_id)}</h2>` +
        `<p>Directory: ${escaped(item.directory)}<br>Agent: ${escaped(item.agent)}<br>Session: ${escaped(item.session_id)}<br>Request: ${escaped(item.permission_id)}<br>First seen by workrelay: ${escaped(item.first_seen_at)}</p>` +
        (item.stale ? `<p><strong>Stale request &mdash; session ${escaped(item.session_status || 'stopped')}.</strong> The session is not running, so nothing is waiting on this request: approving would resume nothing (and &quot;always&quot; would still save a project-wide rule), so approval is not offered. Dismissing sends a native deny, which also clears this session's other stale requests. To continue the work, start a new turn instead.</p>` : '') +
        `<pre>${escaped(item.resource_preview.join('\n'))}${item.resources_omitted ? escaped(`\n(+${item.resources_omitted} more)`) : ''}</pre>` +
        `<form method="post" action="${OPERATOR_PATH}">${hidden}<input type="hidden" name="session_id" value="${escaped(item.session_id)}"><input type="hidden" name="permission_id" value="${escaped(item.permission_id)}">` +
        (item.stale ? '<button name="decision" value="reject" type="submit">Dismiss stale request (deny)</button></form></section>' :
          '<button name="decision" value="once" type="submit">Approve once</button><button name="decision" value="always" type="submit">Approve always</button><button name="decision" value="reject" type="submit">Deny</button></form></section>')).join('') +
        (listing.truncated ? '<p>More requests exist; resolve these and refresh.</p>' : '');
    send(res, 200, page('Workrelay pending permissions', `${notice ? `<p><strong>${escaped(notice)}</strong></p>` : ''}${operatorApprovals.activity && liveLink ? '<p><a href="/operator/activity">Live activity view</a></p>' : ''}<p>Requests are untrusted agent-generated text. Command previews are redacted and may be truncated. Each page action is single-use; the operator session expires after five minutes${liveLink ? ' (an open live activity view renews it, up to two hours after sign-in; use its Sign out button when done)' : ''}.</p>${rows}<form method="post" action="${OPERATOR_PATH}">${hidden}<button type="submit">Refresh</button></form>`));
    return true;
  }
  // L1: every operator approve/deny attempt that reached permission_reply is
  // audited (ids, decision, listener, closed outcome). Never alters the reply.
  function auditDecision(sessionID, permissionID, decision, listener, result, failed = false) {
    try {
      operatorApprovals?.recordDecision?.({ session_id: sessionID, permission_id: permissionID, decision, listener,
        outcome: failed ? 'error' : result?.replied ? 'replied' : result?.reason === 'stale_session_stopped' ? 'stale_session_stopped' : 'not_pending' });
    } catch { /* audit is best effort */ }
  }
  async function operatorHandle(req, res, site) {
    if (req.method !== 'GET' && req.method !== 'POST') { send(res, 405); return true; }
    if (!operatorApprovals) { send(res, 404); return true; }
    assertState();
    if (req.method === 'GET') {
      // Anonymous sign-in page: no row written, no budget, no rate limit.
      const cookie = randomBytes(32).toString('base64url');
      const csrf = issueSigninCsrf(site, cookie);
      res.setHeader('set-cookie', `${site.flowCookie}=${cookie}; ${site.attributes}; Max-Age=300`);
      send(res, 200, page('Workrelay operator sign-in', `<p>Sign in as the local Workrelay operator to review pending agent permission requests.</p><form method="post" action="${OPERATOR_PATH}"><input type="hidden" name="flow" value="${escaped(csrf.flow)}"><input type="hidden" name="csrf" value="${escaped(csrf.nonce)}"><label>Password <input name="password" type="password" required autocomplete="current-password"></label><button type="submit">Sign in</button></form>`));
      return true;
    }
    const sessionToken = cookieValue(req, site.sessionCookie);
    const signedIn = operatorSession(sessionToken);
    if (signedIn) {
      const admitted = admit(req, siteKey(site), digest(sessionToken));
      if (admitted !== 200) { send(res, admitted); return true; }
    }
    if (req.headers.origin !== site.origin) { send(res, 403); return true; }
    let fields;
    try { fields = await body(req, ['flow', 'csrf', 'password', 'session_id', 'permission_id', 'decision']); } catch { send(res, 403); return true; }
    // Before any charge: such a form would never spend its nonce.
    if (fields.has('password') && ['session_id', 'permission_id', 'decision'].some(key => fields.has(key))) { send(res, 403); return true; }
    if (fields.has('password') && !checkablePassword(fields.get('password'))) { send(res, 403); return true; }
    const cookie = cookieValue(req, site.flowCookie);
    // Loopback: exponential delay, never a hard lock, and its attempts do not
    // count toward the account lock shared by OAuth and the public page.
    const loopback = site.sessionCookie === LOOPBACK_OPERATOR_SITE.sessionCookie;
    if (!signedIn) {
      // Only a sign-in with a valid nonce is charged; the rest costs a caller
      // nothing but its own 403.
      if (!fields.has('password') || !checkSigninCsrf(fields.get('flow'), cookie, fields.get('csrf'), site)) { send(res, 403); return true; }
      // Sign-ins refused by the lock must not also use up the budget needed
      // once it ends; the form stays usable.
      if (!loopback && accountLocked(readHuman().accountId)) { send(res, 429); return true; }
      const admitted = admit(req, siteKey(site));
      if (admitted !== 200) { send(res, admitted); return true; }
    }
    if (fields.has('password')) {
      if (!cookie || !consumeSigninCsrf(fields.get('flow'), cookie, fields.get('csrf'), site)) { send(res, 403); return true; }
      res.setHeader('set-cookie', `${site.flowCookie}=; ${site.attributes}; Max-Age=0`);
      const human = readHuman();
      let reservation = null;
      if (loopback) {
        const wait = reserveLoopbackAttempt(human.accountId);
        if (wait > 0) await sleep(wait);
      } else if (!(reservation = reserveAttempt(human.accountId))) { send(res, 429); return true; }
      let verified = false;
      try { verified = await verifyPassword(human.verifier, fields.get('password')); }
      finally { settleAttempt(human.accountId, reservation, verified === true || verified === null); }
      if (!verified) { send(res, verified === null ? 503 : 403); return true; }
      if (loopback) clearLoopbackAttempts(human.accountId);
      const token = startOperatorSession();
      if (!token) { send(res, 503); return true; }
      res.setHeader('set-cookie', [`${site.flowCookie}=; ${site.attributes}; Max-Age=0`,
        `${site.sessionCookie}=${token}; ${site.attributes}; Max-Age=${OPERATOR_SESSION_MS / 1000}`]);
      return operatorList(res, token, '', site);
    }
    const token = cookieValue(req, site.sessionCookie);
    const sessionID = fields.get('session_id'), permissionID = fields.get('permission_id'), decision = fields.get('decision');
    const refresh = !fields.has('decision') && !fields.has('session_id') && !fields.has('permission_id');
    if (!refresh && (!/^ses[A-Za-z0-9_-]{1,160}$/.test(sessionID ?? '') || !/^per[A-Za-z0-9_-]{1,160}$/.test(permissionID ?? '') ||
        !['once', 'always', 'reject'].includes(decision))) { send(res, 403); return true; }
    if (!operatorSession(token) || !consumeOperatorCsrf(fields.get('flow'), 'operator:' + digest(token), fields.get('csrf'), site)) { send(res, 403); return true; }
    if (refresh) return operatorList(res, token, '', site);
    let notice;
    const listener = site.sessionCookie === LOOPBACK_OPERATOR_SITE.sessionCookie ? 'loopback' : 'public';
    try {
      const result = await operatorApprovals.reply({ session_id: sessionID, permission_id: permissionID, decision });
      auditDecision(sessionID, permissionID, decision, listener, result);
      notice = result?.replied ? `Recorded "${decision}" for ${permissionID}.` :
        result?.reason === 'stale_session_stopped' ? `${permissionID} belongs to a stopped session; approval would resume nothing, so it was not sent. Dismiss (deny) it instead.` :
        `${permissionID} is no longer pending; nothing was changed.`;
    } catch {
      auditDecision(sessionID, permissionID, decision, listener, null, true);
      notice = `Could not record a decision for ${permissionID}; it was not approved by this page.`;
    }
    return operatorList(res, token, notice, site);
  }
  async function operatorEntry(req, res, site) {
    try { return await operatorHandle(req, res, site); }
    catch { if (!res.headersSent) send(res, 403); else res.destroy(); return true; }
  }
  const publicSite = { ...PUBLIC_OPERATOR_SITE, origin };
  async function handle(req, res) {
    if (req.url === OPERATOR_PATH) return operatorEntry(req, res, publicSite);
    const path = req.url?.match(/^\/interaction\/([A-Za-z0-9._~-]{1,128})$/);
    if (!path) return false;
    const uid = path[1];
    if (req.method !== 'GET' && req.method !== 'POST') { send(res, 405); return true; }
    let diagnostic;
    const deny = reason => { diagnostic?.rejectedConsent(reason); send(res, 403); return true; };
    try {
      assertState();
      const admitted = admit(req);
      if (admitted !== 200) { send(res, admitted); return true; }
      // The provider binds this interaction to its own session cookies.
      const details = await provider.interactionDetails(req, res);
      // A consent arm is claimed only after the provider identifies consent.
      // Login, unknown interactions and failures before this point leave it armed.
      if (req.method === 'POST' && details.prompt?.name === 'consent') {
        diagnostic = captureConsent?.(req, res);
        diagnostic?.reachedInteraction();
      }
      if (details.uid !== uid || details.params?.client_id !== clientId ||
          !['login', 'consent'].includes(details.prompt?.name)) return deny('provider_context');
      const name = details.prompt.name;
      if (req.method === 'GET') {
        const nonce = randomBytes(32).toString('base64url');
        const cookie = randomBytes(32).toString('base64url');
        try {
          db.exec('BEGIN IMMEDIATE');
          db.prepare('DELETE FROM csrf WHERE expires<=? OR used=1').run(Date.now());
          if (db.prepare(oauthRows).get().count >= MAX_CSRF || !bounded()) {
            db.exec('COMMIT'); send(res, 503); return true;
          }
          db.prepare('INSERT INTO csrf(uid,bound,expires,used) VALUES(?,?,?,0) ON CONFLICT(uid) DO UPDATE SET bound=excluded.bound,expires=excluded.expires,used=0')
            .run(uid, digest(JSON.stringify([uid, sessionKey(details), cookie, nonce])), Date.now() + WINDOW_MS);
          db.exec('COMMIT');
        } catch {
          try { db.exec('ROLLBACK'); } catch { /* storage already unavailable */ }
          send(res, 503); return true;
        }
        res.setHeader('set-cookie', `${COOKIE}=${cookie}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300`);
        const client = escaped(details.params.client_id);
        const action = escaped(`/interaction/${uid}`);
        const form = name === 'login' ? '<label>Password <input name="password" type="password" required autocomplete="current-password"></label><button type="submit">Sign in</button>'
          : '<button name="decision" value="approve" type="submit">Authorize</button><button name="decision" value="deny" type="submit">Deny</button>';
        const disclosure = name === 'consent' ? '<p>Approving allows this client to supervise your Workrelay tasks. It may receive renewable access through refresh tokens even after you close this page. No self-service revoke page exists: to revoke access, ask the local Workrelay operator to disable this client and revoke its saved grant and refresh tokens. A client holding its token may use the issuer revocation endpoint. Issued access tokens can remain valid for up to five minutes.</p>' : '';
        send(res, 200, `<!doctype html><html lang="en"><meta charset="utf-8"><title>Workrelay ${name}</title><h1>Workrelay ${name}</h1><p>Client: ${client}</p><p>Access: ${escaped(resource)} (workrelay:tasks)</p>${disclosure}<form method="post" action="${action}"><input type="hidden" name="csrf" value="${escaped(nonce)}">${form}</form></html>`);
        return true;
      }
      if (req.headers.origin !== origin) return deny('origin');
      let fields;
      try { fields = await body(req); } catch { return deny('form'); }
      const cookieHeaders = (req.headers.cookie ?? '').split(';').map(s => s.trim());
      const cookies = cookieHeaders.filter(s => s.startsWith(`${COOKIE}=`));
      const cookie = cookies.length === 1 ? cookies[0].slice(COOKIE.length + 1) : '';
      if (!/^[A-Za-z0-9_-]{43}$/.test(cookie) || !/^[A-Za-z0-9_-]{43}$/.test(fields.get('csrf') ?? '') ||
          !consume(uid, details, cookie, fields.get('csrf'))) return deny('csrf_session_binding');
      res.setHeader('set-cookie', `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`);
      if (name === 'login') {
        if (fields.has('decision') || !checkablePassword(fields.get('password'))) { send(res, 403); return true; }
        const human = readHuman();
        const reservation = reserveAttempt(human.accountId);
        if (!reservation) { send(res, 429); return true; }
        let verified = false;
        try { verified = await verifyPassword(human.verifier, fields.get('password')); }
        finally { settleAttempt(human.accountId, reservation, verified === true || verified === null); }
        if (!verified) { send(res, verified === null ? 503 : 403); return true; }
        await provider.interactionFinished(req, res, { login: { accountId: human.accountId, remember: false, amr: ['pwd'] } }, { mergeWithLastSubmission: false });
        return true;
      }
      if (fields.has('password') || !['approve', 'deny'].includes(fields.get('decision'))) return deny('form');
      if (!details.session?.accountId) return deny('account');
      const human = readHuman();
      if (details.session.accountId !== human.accountId) return deny('account');
      if (fields.get('decision') === 'deny') {
        await provider.interactionFinished(req, res, { error: 'access_denied' }, { mergeWithLastSubmission: false }); return true;
      }
      const missing = details.prompt.details;
       // Only the pinned ChatGPT client may explicitly re-consent to minimal
       // OIDC identity. Never accept profile/email/offline scopes or claims.
       const oidcScopes = missing.missingOIDCScope ?? [];
       const allowOpenid = clientId === CHATGPT_CIMD_ID &&
         details.params?.scope?.split(' ').includes('openid');
       if (oidcScopes.some(scope => scope !== 'openid' || !allowOpenid) || missing.missingOIDCClaims?.length || missing.rar?.length ||
          Object.keys(missing.missingResourceScopes ?? {}).some(key => key !== resource) ||
          (missing.missingResourceScopes?.[resource] ?? []).some(scope => scope !== 'workrelay:tasks')) return deny('scope');
      const grant = details.grantId ? await provider.Grant.find(details.grantId) :
        new provider.Grant({ accountId: human.accountId, clientId });
       if (!grant || grant.accountId !== human.accountId || grant.clientId !== clientId) return deny('grant');
       if (oidcScopes.includes('openid')) grant.addOIDCScope('openid');
      if (missing.missingResourceScopes?.[resource]?.length) grant.addResourceScope(resource, 'workrelay:tasks');
      // Explicit human consent: a reused grant gets a full lifetime again.
      if (details.grantId) renewGrantExpiry(grant, provider.workrelayTokenLifetime);
      const grantId = await grant.save();
      await provider.interactionFinished(req, res, { consent: details.grantId ? {} : { grantId } }, { mergeWithLastSubmission: true });
      return true;
    } catch { diagnostic?.rejectedConsent('caught_failure'); if (!res.headersSent) send(res, 403); else res.destroy(); return true; }
  }
  // Loopback-only operator page (operator_approvals.local_listen). The caller
  // has already verified the socket peer, exact Host and absent forwarding;
  // localOrigin is that validated http://<loopback host>:<port>. Only the
  // operator page is reachable here: never OAuth interactions.
  // ---- Loopback-only live activity view -------------------------------
  // Same operator session (password sign-in on /operator/permissions). Reads
  // are cookie-authenticated GETs that also require a custom header (so a
  // cross-site page cannot trigger them without a CORS preflight, which is
  // never granted). Decisions are POSTs with an exact Origin check and a
  // session-bound CSRF token, and go through the same permission_reply path.
  function renewOperatorSession(token) {
    if (!operatorSession(token)) return false;
    try {
      const started = db.prepare('SELECT started FROM operator_session_start WHERE token=?').get(digest(token))?.started;
      if (!started) return true; // legacy session: no renewal, normal expiry
      const expires = Math.min(Date.now() + OPERATOR_SESSION_MS, started + OPERATOR_SESSION_MAX_MS);
      db.prepare('UPDATE operator_session SET expires=MAX(expires,?) WHERE token=?').run(expires, digest(token));
    } catch { /* renewal is best effort; the session still has its current expiry */ }
    return true;
  }
  const activityCsrf = token => digest('workrelay-activity-csrf:' + token);
  const buckets = new Map();
  const admittedTo = (bucket, limit) => {
    const now = Date.now();
    const hits = (buckets.get(bucket) ?? []).filter(at => at > now - 60000);
    if (hits.length >= limit) { buckets.set(bucket, hits); return false; }
    hits.push(now); buckets.delete(bucket); buckets.set(bucket, hits);
    while (buckets.size > 64) buckets.delete(buckets.keys().next().value);
    return true;
  };
  const sendJSON = (res, status, value) => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'none'; frame-ancestors 'none'", 'referrer-policy': 'same-origin' });
    res.end(JSON.stringify(value));
  };
  async function activityHandle(req, res, site) {
    const path = req.url;
    if (!operatorApprovals?.activity) { send(res, 404); return true; }
    assertState();
    const token = cookieValue(req, site.sessionCookie);
    const sessionBucket = token ? 'session:' + digest(token) : '';
    if (path === '/operator/activity') {
      if (req.method !== 'GET') { send(res, 405); return true; }
      if (!operatorSession(token)) {
        if (!admittedTo('anonymous', 60)) { send(res, 429); return true; }
        send(res, 200, page('Workrelay live activity', `<p>Sign in on <a href="${OPERATOR_PATH}">${OPERATOR_PATH}</a> first, then return here.</p>`));
        return true;
      }
      if (!admittedTo(sessionBucket, 120)) { send(res, 429); return true; }
      renewOperatorSession(token);
      const nonce = randomBytes(16).toString('base64');
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin',
        'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` });
      res.end(activityPage(nonce, activityCsrf(token)));
      return true;
    }
    if (path === '/operator/activity/feed') {
      if (req.method !== 'GET') { send(res, 405); return true; }
      if (req.headers['x-workrelay-operator'] !== 'feed') { sendJSON(res, 403, { error: 'denied' }); return true; }
      if (!operatorSession(token)) { sendJSON(res, 401, { error: 'signed_out' }); return true; }
      if (!admittedTo(sessionBucket, 120)) { sendJSON(res, 429, { error: 'rate_limited' }); return true; }
      renewOperatorSession(token);
      let view;
      try { view = await operatorApprovals.activity(); } catch { view = null; }
      sendJSON(res, 200, view ?? { error: 'unavailable' });
      return true;
    }
    // /operator/activity/reply and /operator/activity/signout
    if (req.method !== 'POST') { send(res, 405); return true; }
    if (req.headers.origin !== site.origin || !operatorSession(token)) { sendJSON(res, 403, { error: 'denied' }); return true; }
    if (!admittedTo('reply:' + sessionBucket, 30)) { sendJSON(res, 429, { error: 'rate_limited' }); return true; }
    let fields;
    try { fields = await body(req, path === '/operator/activity/signout' ? ['csrf'] : ['csrf', 'session_id', 'permission_id', 'decision']); } catch { sendJSON(res, 403, { error: 'denied' }); return true; }
    if (!same(fields.get('csrf') ?? '', activityCsrf(token))) { sendJSON(res, 403, { error: 'denied' }); return true; }
    if (path === '/operator/activity/signout') {
      db.prepare('DELETE FROM operator_session WHERE token=?').run(digest(token));
      db.prepare('DELETE FROM operator_session_start WHERE token=?').run(digest(token));
      res.setHeader('set-cookie', `${site.sessionCookie}=; ${site.attributes}; Max-Age=0`);
      sendJSON(res, 200, { notice: 'Signed out.' });
      return true;
    }
    const sessionID = fields.get('session_id'), permissionID = fields.get('permission_id'), decision = fields.get('decision');
    if (!/^ses[A-Za-z0-9_-]{1,160}$/.test(sessionID ?? '') ||
        !/^per[A-Za-z0-9_-]{1,160}$/.test(permissionID ?? '') || !['once', 'always', 'reject'].includes(decision)) { sendJSON(res, 403, { error: 'denied' }); return true; }
    let notice;
    try {
      const result = await operatorApprovals.reply({ session_id: sessionID, permission_id: permissionID, decision });
      auditDecision(sessionID, permissionID, decision, 'loopback_activity', result);
      notice = result?.replied ? `Recorded "${decision}" for ${permissionID}.` :
        result?.reason === 'stale_session_stopped' ? `${permissionID} belongs to a stopped session; not sent.` : `${permissionID} is no longer pending; nothing changed.`;
    } catch {
      auditDecision(sessionID, permissionID, decision, 'loopback_activity', null, true);
      notice = `Could not record a decision for ${permissionID}.`;
    }
    sendJSON(res, 200, { notice });
    return true;
  }
  handle.operatorLoopback = async (req, res, localOrigin) => {
    if (typeof localOrigin !== 'string' || !LOOPBACK_ORIGIN.test(localOrigin)) { send(res, 404); return true; }
    const site = { ...LOOPBACK_OPERATOR_SITE, origin: localOrigin };
    if (ACTIVITY_PATHS.includes(req.url)) {
      try { return await activityHandle(req, res, site); }
      catch { if (!res.headersSent) send(res, 403); else res.destroy(); return true; }
    }
    if (req.url !== OPERATOR_PATH) { send(res, 404); return true; }
    return operatorEntry(req, res, site);
  };
  return handle;
}

// Explicit local invocation: node issuer_interactions.mjs provision PRIVATE_DIR ACCOUNT_ID
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 5 || process.argv[2] !== 'provision') {
    console.error('Usage: node issuer_interactions.mjs provision PRIVATE_DIR ACCOUNT_ID');
    process.exitCode = 2;
  } else {
    provisionLocalHuman({ directory: process.argv[3], accountId: process.argv[4] })
      .then(() => console.log('Local human credential provisioned.'))
      .catch(() => { console.error('Provisioning failed; check TTY/private directory/account ID.'); process.exitCode = 1; });
  }
}
