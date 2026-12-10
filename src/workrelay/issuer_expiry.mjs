// Self-hosted issuer: warn before the active OAuth refresh chain (or its grant)
// expires, so a client does not silently lose access until a human re-consents.
// Reads metadata only (two epoch-second expiries from the private store); never
// token values, ids, subjects or payloads. One gateway.log line and at most one
// operator alert per distinct expiry; failures never affect the gateway.
import { randomBytes } from 'node:crypto';

export const EXPIRY_CHECK_INTERVAL_MS = 15 * 60 * 1000;

// onQuery(ok) reports whether the store query itself worked (gateway health).
export function createExpiryWatch({ query, warnSeconds, now = Date.now, log = () => {}, alert, onQuery, intervalMs = EXPIRY_CHECK_INTERVAL_MS } = {}) {
  if (typeof query !== 'function' || !Number.isSafeInteger(warnSeconds) || warnSeconds < 1) throw Error('invalid expiry watch');
  let warned = null, running = false, timer;
  async function check() {
    if (running) return null;
    running = true;
    try {
      let result;
      try { result = await query(); } catch (error) { try { onQuery?.(false); } catch { /* ignored */ } throw error; }
      try { onQuery?.(true); } catch { /* ignored */ }
      const instant = Math.floor(now() / 1000);
      const candidates = [['refresh_chain', result?.refresh_expires], ['grant', result?.grant_expires]]
        .filter(([, value]) => Number.isSafeInteger(value));
      if (!candidates.length) { warned = null; return null; }
      const [kind, expires] = candidates.reduce((soonest, next) => next[1] < soonest[1] ? next : soonest);
      const left = expires - instant;
      if (left > warnSeconds) { warned = null; return null; }
      const key = `${kind}:${expires}`;
      if (warned === key) return null;
      warned = key;
      const hoursLeft = Math.max(0, Math.floor(left / 3600));
      const expiresAt = new Date(expires * 1000).toISOString();
      const what = kind === 'grant' ? 'OAuth grant' : 'OAuth refresh chain';
      const summary = left > 0 ? `Workrelay ${what} for the connected client expires at ${expiresAt} (about ${hoursLeft}h left).`
        : `Workrelay ${what} for the connected client expired at ${expiresAt}.`;
      try { log(`issuer expiry warning: ${kind} expires_at=${expiresAt} hours_left=${hoursLeft}; re-authorize the client (sign in and consent) before then`); } catch { /* ignored */ }
      const event = { type: 'workrelay.oauth.expiring', schema_version: 2, event_id: 'evt_' + randomBytes(12).toString('hex'), source: 'workrelay',
        at: new Date(now()).toISOString(), kind, expires_at: expiresAt, hours_left: hoursLeft, summary,
        guidance: 'A human must re-authorize the client (sign in on the issuer and consent) to start a fresh chain. Agents cannot do this.' };
      try { alert?.(event); } catch { /* ignored */ }
      return event;
    } catch { return null; } finally { running = false; }
  }
  return {
    check,
    start() {
      if (timer) return;
      void check();
      timer = setInterval(() => { void check(); }, intervalMs);
      timer.unref?.();
    },
    stop() { clearInterval(timer); timer = undefined; },
  };
}
