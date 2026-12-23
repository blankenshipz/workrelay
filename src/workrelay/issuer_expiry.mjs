// Self-hosted issuer: warn before the active OAuth refresh chain (or its grant)
// expires, so a client does not silently lose access until a human re-consents.
// Reads metadata only (two epoch-second expiries and an opaque chain key from the private store); never
// token values, ids, subjects or payloads. One gateway.log line and at most one
// operator alert per chain and band, plus one when it has expired; failures
// never affect the gateway.
import { randomBytes } from 'node:crypto';
import { STORE_FAILURE_REASONS } from './oidc_adapter.mjs';
import { readPrivateJSON, writePrivateJSON } from './session_notify.mjs';

export const EXPIRY_CHECK_INTERVAL_MS = 15 * 60 * 1000;
// One failed query is retried after this long before it counts as unhealthy...
export const EXPIRY_RETRY_MS = 5000;
// ...and an unhealthy store is checked again this often instead of every 15 min.
export const EXPIRY_UNHEALTHY_INTERVAL_MS = 60 * 1000;
// Watch state in the issuer state directory (0600), so a restart neither
// repeats a band nor misses a chain that expired while the gateway was down.
export const EXPIRY_STATE_FILE = 'expiry-watch.json';
const MAX_REMEMBERED = 16;

// Warning bands, most urgent last: the configured window, 24 h, 1 h (those
// inside the window), then "expired". Each band is announced once per chain.
const BAND_SECONDS = [86400, 3600];
function bandsFor(warnSeconds) {
  return [...new Set([warnSeconds, ...BAND_SECONDS.filter(band => band < warnSeconds)])].sort((a, b) => b - a);
}

const CHAIN = /^[0-9a-f]{0,64}$/;
// null when the file cannot be read safely right now (directory or file mode).
function readState(path) {
  const entries = new Map();
  try {
    const data = readPrivateJSON(path);
    if (data?.version !== 1 || !Array.isArray(data.chains)) return { entries, current: null };
    for (const row of data.chains.slice(0, MAX_REMEMBERED)) {
      if (!row || typeof row.chain !== 'string' || !CHAIN.test(row.chain) || !['refresh_chain', 'grant'].includes(row.kind) ||
          !Number.isSafeInteger(row.expires) || Math.abs(row.expires) > 8.64e12 ||
          !(row.band === null || Number.isSafeInteger(row.band) && row.band >= 0)) continue;
      entries.set(row.chain, { band: row.band, kind: row.kind, expires: row.expires });
    }
    return { entries, current: entries.has(data.current) ? data.current : null };
  } catch (error) { return error?.code === 'ENOENT' || error instanceof SyntaxError ? { entries: new Map(), current: null } : null; }
}

// onQuery(ok, reason) reports whether the store query itself worked (gateway
// health); reason is a closed code (STORE_FAILURE_REASONS).
// Dedup is per chain (the store's opaque `chain` key; one key when absent) and
// band, never the exact expiry second: the store computes expiries as its own
// now + lifetime, so a capped chain's head moves by a second on some rotations
// and its refresh/grant expiries trade places. Announced bands are remembered
// per chain, so two live chains taking turns as the head do not re-alert. A
// chain that slides out of the window resets; once the current chain is gone
// (or its grant is) after its expiry, one "expired" message follows.
export function createExpiryWatch({ query, warnSeconds, now = Date.now, log = () => {}, alert, onQuery, statePath,
  intervalMs = EXPIRY_CHECK_INTERVAL_MS, retryMs = EXPIRY_RETRY_MS, unhealthyIntervalMs = EXPIRY_UNHEALTHY_INTERVAL_MS } = {}) {
  if (typeof query !== 'function' || !Number.isSafeInteger(warnSeconds) || warnSeconds < 1) throw Error('invalid expiry watch');
  const bands = bandsFor(warnSeconds);
  // chain -> { band, kind, expires }. band: null = nothing announced yet,
  // 0 = "expired" announced, else the most urgent band announced (seconds).
  // current: the chain last seen as the active head.
  let entries = new Map(), current = null, loaded = false, saved, saveFailed = false;
  let running = false, healthy = true, stopped = false, timer, retryTimer, wake;
  // Loaded at start, or, when a restore left the directory unsafe, at the first
  // check whose store query works (`last`: then an unusable file is replaced).
  function load(last) {
    if (loaded) return;
    const state = statePath ? readState(statePath) : { entries, current };
    if (state) ({ entries, current } = state);
    loaded = last || state !== null;
  }
  function save(instant) {
    for (const [chain, entry] of entries) if (chain !== current && entry.expires + warnSeconds < instant) entries.delete(chain);
    const others = [...entries.keys()].filter(chain => chain !== current);
    for (const chain of others.slice(0, Math.max(0, entries.size - MAX_REMEMBERED))) entries.delete(chain);
    if (!statePath) return;
    const state = { version: 1, current, chains: [...entries].map(([chain, entry]) => ({ chain, ...entry })) };
    const text = JSON.stringify(state);
    if (text === saved) return;
    try { writePrivateJSON(statePath, state); saved = text; saveFailed = false; }
    catch {
      if (!saveFailed) try { log('issuer expiry state not saved; a restart may repeat or miss a warning'); } catch { /* ignored */ }
      saveFailed = true; // tried again at the next check
    }
  }
  // The chain key goes to alert() as a hint only, never into the event or the log.
  function announce(chain, kind, expires, instant, band) {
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
    try { alert?.(event, { scope: chain }); } catch { /* ignored */ }
    return event;
  }
  const pause = ms => new Promise(done => { wake = done; retryTimer = setTimeout(done, ms); });
  // A single failure (a busy store, a slow host) is retried once before it is
  // reported; while already unhealthy the next scheduled check is the retry.
  async function readStore() {
    try { return await query(); }
    catch (error) {
      if (!healthy) throw error;
      await pause(retryMs);
      if (stopped) throw error;
      return query();
    }
  }
  function evaluate(result, instant) {
    const chain = typeof result?.chain === 'string' && CHAIN.test(result.chain) ? result.chain : '';
    const candidates = [['refresh_chain', result?.refresh_expires], ['grant', result?.grant_expires]]
      .filter(([, value]) => Number.isSafeInteger(value));
    if (!candidates.length) {
      // No live chain. If the current one has reached its expiry, say so once
      // (also when that happened while the gateway was down). If it is gone
      // earlier it was revoked: a warned chain waits for that time, one that
      // was never near expiry is forgotten.
      const gone = current, entry = gone === null ? undefined : entries.get(gone);
      if (!entry || instant < entry.expires && entry.band !== null) return null;
      entries.delete(gone); current = null;
      return instant < entry.expires || entry.band === 0 ? null : announce(gone, entry.kind, entry.expires, instant, 'expired');
    }
    const [kind, expires] = candidates.reduce((soonest, next) => next[1] < soonest[1] ? next : soonest);
    const left = expires - instant;
    if (current !== null && current !== chain && entries.get(current)?.band === null) entries.delete(current);
    current = chain;
    const entry = { band: entries.get(chain)?.band ?? null, kind, expires };
    entries.set(chain, entry);
    if (left > warnSeconds) { entry.band = null; return null; }
    // Announced as expired but valid again (renewed inside the window): start
    // over, so the bands still ahead are announced.
    if (entry.band === 0 && left > 0) entry.band = null;
    // left <= 0: same chain still listed but already unusable (grant gone/expired).
    const band = left <= 0 ? 0 : bands.filter(limit => left <= limit).at(-1);
    if (entry.band !== null && band >= entry.band) return null; // this band (or a more urgent one) already announced
    entry.band = band;
    return announce(chain, kind, expires, instant, band === 0 ? 'expired' : `${Math.round(band / 3600)}h`);
  }
  async function check() {
    if (running) return null;
    running = true;
    try {
      let result;
      try { result = await readStore(); }
      catch (error) {
        if (stopped) return null; // shutting down, not a store failure
        healthy = false;
        try { onQuery?.(false, STORE_FAILURE_REASONS.includes(error?.reason) ? error.reason : 'invalid'); } catch { /* ignored */ }
        return null;
      }
      healthy = true;
      try { onQuery?.(true); } catch { /* ignored */ }
      load(true);
      const instant = Math.floor(now() / 1000);
      const event = evaluate(result, instant);
      save(instant);
      return event;
    } catch { return null; } finally { running = false; }
  }
  let run = 0;
  return {
    check,
    start() {
      if (run) return;
      const mine = run = Symbol('expiry watch');
      stopped = false;
      load(false);
      const loop = async () => {
        if (run !== mine) return;
        await check();
        if (run !== mine) return;
        timer = setTimeout(loop, healthy ? intervalMs : Math.min(intervalMs, unhealthyIntervalMs));
        timer.unref?.();
      };
      void loop();
    },
    stop() { run = 0; stopped = true; clearTimeout(timer); clearTimeout(retryTimer); wake?.(); },
  };
}
