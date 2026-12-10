// Self-hosted issuer: warn before the active OAuth refresh chain (or its grant)
// expires, so a client does not silently lose access until a human re-consents.
// Reads metadata only (two epoch-second expiries and an opaque chain key from the private store); never
// token values, ids, subjects or payloads. One gateway.log line and at most one
// operator alert per chain and band, plus one when it has expired; failures
// never affect the gateway.
import { randomBytes } from 'node:crypto';

export const EXPIRY_CHECK_INTERVAL_MS = 15 * 60 * 1000;

// Warning bands, most urgent last: the configured window, 24 h, 1 h (those
// inside the window), then "expired". Each band is announced once per chain.
const BAND_SECONDS = [86400, 3600];
function bandsFor(warnSeconds) {
  return [...new Set([warnSeconds, ...BAND_SECONDS.filter(band => band < warnSeconds)])].sort((a, b) => b - a);
}

// onQuery(ok) reports whether the store query itself worked (gateway health).
// Dedup is per chain (the store's opaque `chain` key; one key when absent) and
// band, never the exact expiry second: the store computes expiries as its own
// now + lifetime, so a capped chain's head moves by a second on some rotations
// and its refresh/grant expiries trade places. A chain that slides out of the
// window or is replaced by another chain resets; once the announced chain is
// gone (or its grant is) after its expiry, one "expired" message follows.
export function createExpiryWatch({ query, warnSeconds, now = Date.now, log = () => {}, alert, onQuery, intervalMs = EXPIRY_CHECK_INTERVAL_MS } = {}) {
  if (typeof query !== 'function' || !Number.isSafeInteger(warnSeconds) || warnSeconds < 1) throw Error('invalid expiry watch');
  const bands = bandsFor(warnSeconds);
  let tracked = null, running = false, timer;
  function announce(kind, expires, instant, band) {
    const left = expires - instant;
    const expired = band === 'expired';
    const hoursLeft = expired ? 0 : Math.max(0, Math.floor(left / 3600));
    const expiresAt = new Date(expires * 1000).toISOString();
    const what = kind === 'grant' ? 'OAuth grant' : 'OAuth refresh chain';
    const summary = !expired ? `Workrelay ${what} for the connected client expires at ${expiresAt} (about ${hoursLeft}h left).`
      : `Workrelay ${what} for the connected client expired at ${expiresAt}; the client can no longer refresh.`;
    try {
      log(expired ? `issuer expiry warning: ${kind} expired_at=${expiresAt}; re-authorize the client (sign in and consent)`
        : `issuer expiry warning: ${kind} expires_at=${expiresAt} hours_left=${hoursLeft} band=${band}; re-authorize the client (sign in and consent) before then`);
    } catch { /* ignored */ }
    const event = { type: 'workrelay.oauth.expiring', schema_version: 2, event_id: 'evt_' + randomBytes(12).toString('hex'), source: 'workrelay',
      at: new Date(now()).toISOString(), kind, expires_at: expiresAt, hours_left: hoursLeft, band, expired, summary,
      guidance: 'A human must re-authorize the client (sign in on the issuer and consent) to start a fresh chain. Agents cannot do this.' };
    try { alert?.(event); } catch { /* ignored */ }
    return event;
  }
  async function check() {
    if (running) return null;
    running = true;
    try {
      let result;
      try { result = await query(); } catch (error) { try { onQuery?.(false); } catch { /* ignored */ } throw error; }
      try { onQuery?.(true); } catch { /* ignored */ }
      const instant = Math.floor(now() / 1000);
      const chain = typeof result?.chain === 'string' && /^[0-9a-f]{1,64}$/.test(result.chain) ? result.chain : '';
      const candidates = [['refresh_chain', result?.refresh_expires], ['grant', result?.grant_expires]]
        .filter(([, value]) => Number.isSafeInteger(value));
      if (!candidates.length) {
        // No live chain. If the one we warned about has reached its expiry,
        // say so once; otherwise (revoked early) wait for that time.
        if (!tracked || instant < tracked.expires) return null;
        const { kind, expires, band } = tracked;
        tracked = null;
        if (band === 0) return null; // "expired" already sent
        return announce(kind, expires, instant, 'expired');
      }
      const [kind, expires] = candidates.reduce((soonest, next) => next[1] < soonest[1] ? next : soonest);
      const left = expires - instant;
      if (tracked && tracked.chain !== chain) tracked = null; // re-authorized: a different chain
      if (left > warnSeconds) { tracked = null; return null; }
      tracked ??= { chain, band: Infinity };
      tracked.kind = kind; tracked.expires = expires;
      if (left <= 0) {
        // Same chain still listed but already unusable (grant gone/expired).
        if (tracked.band === 0) return null;
        tracked.band = 0;
        return announce(kind, expires, instant, 'expired');
      }
      const band = bands.filter(limit => left <= limit).at(-1);
      if (band >= tracked.band) return null; // this band (or a more urgent one) already announced
      tracked.band = band;
      return announce(kind, expires, instant, `${Math.round(band / 3600)}h`);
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
