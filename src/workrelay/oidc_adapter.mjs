// oidc-provider's documented adapter interface, backed by private SQLite IPC.
// This is storage infrastructure, NOT an enabled authorization server.
import { spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { errors } from 'oidc-provider';

const source = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// Kill timer for one store command. BUDGET_SECONDS in oidc_store.py (8 s) stays
// below it, so lock contention is reported as `busy`, not cut off mid-retry.
export const STORE_KILL_MS = 10000;
// Closed failure reasons: the store's own (its stderr JSON) plus ours.
const STORE_REASONS = Object.freeze(['dir_not_private', 'file_not_private', 'busy', 'too_large', 'invalid']);
export const STORE_FAILURE_REASONS = Object.freeze([...STORE_REASONS, 'timeout', 'spawn_failed']);
const storeError = reason => Object.assign(new Error('private issuer storage unavailable'), { reason });
// Only a known code is taken from the child's stderr; the text is never kept or logged.
function storeReason(text) {
  try { const { reason } = JSON.parse(text); return STORE_REASONS.includes(reason) ? reason : 'invalid'; }
  catch { return 'invalid'; }
}
function storeCall(stateDir, python, command, { killMs = STORE_KILL_MS } = {}) {
    let input;
    try { input = JSON.stringify(command); }
    catch { return Promise.reject(storeError('invalid')); }
    if (typeof input !== 'string' || Buffer.byteLength(input, 'utf8') > 300000)
      return Promise.reject(storeError('invalid'));
    return new Promise((done, reject) => {
      let child;
      try {
        child = spawn(python, ['-m', 'workrelay.oidc_store', stateDir], {
          env: { PATH: '/usr/bin:/bin', PYTHONPATH: source }, stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch { return reject(storeError('spawn_failed')); }
      let output = '', failure = '', timedOut = false;
      const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, killMs);
      child.stdout.on('data', chunk => { output += chunk; if (output.length > 300000) child.kill('SIGKILL'); });
      child.stderr.on('data', chunk => { if (failure.length < 1024) failure += chunk; }); // parsed for a closed code only
      child.on('error', () => { clearTimeout(timer); reject(storeError('spawn_failed')); });
      child.on('close', code => {
        clearTimeout(timer);
        if (code !== 0) return reject(storeError(timedOut ? 'timeout' : storeReason(failure)));
        try { done(JSON.parse(output)); }
        catch { reject(storeError('invalid')); }
      });
      child.stdin.on('error', () => {}); // EPIPE surfaces as nonzero child status
      child.stdin.end(input); // no token, subject, payload, or secret in argv
    });
}

function checkedState(stateDir, python) {
  if (typeof stateDir !== 'string' || !stateDir.startsWith('/') || typeof python !== 'string')
    throw new Error('private issuer state required');
}

// Metadata only: { refresh_expires, grant_expires } epoch seconds (or null) of
// the active refresh chain head and its grant, and `chain`, an opaque 16-hex
// hash of its grant id and first issue time (dedup key). Never token ids, grant
// ids or payloads. A rejection carries `reason`, one of STORE_FAILURE_REASONS.
export function issuerChainExpiry(stateDir, python = '/usr/bin/python3', options = {}) {
  checkedState(stateDir, python);
  return storeCall(stateDir, python, { model: 'RefreshToken', action: 'expiry' }, options);
}

export function createIssuerAdapter(stateDir, python = '/usr/bin/python3') {
  checkedState(stateDir, python);
  const call = command => storeCall(stateDir, python, command);
  return class PrivateIssuerAdapter {
    constructor(model) { this.model = model; }
    upsert(id, payload, expiresIn) { return call({ model: this.model, action: 'upsert', id, payload, expiresIn }); }
    find(id) { return call({ model: this.model, action: 'find', id }); }
    findByUid(id) { return call({ model: this.model, action: 'findByUid', id }); }
    findByUserCode(id) { return call({ model: this.model, action: 'findByUserCode', id }); }
    async consume(id) {
      const result = await call({ model: this.model, action: 'consume', id });
      if (this.model === 'RefreshToken' && result?.error === 'refresh_token_unavailable')
        throw new errors.InvalidGrant('refresh token no longer available');
      return result;
    }
    destroy(id) { return call({ model: this.model, action: 'destroy', id }); }
    revokeByGrantId(grantId) { return call({ model: this.model, action: 'revokeByGrantId', grantId }); }
  };
}
