import { createHmac } from 'node:crypto';
import { TOTP_SEED_DERIVE } from './apc-totp-custody.mjs';

const ALGORITHMS = new Set(['SHA1', 'SHA256', 'SHA512']);
const SECRET_RE = /^[A-Z2-7]+={0,6}$/u;
const fail = () => { throw Object.assign(new Error('invalid TOTP setup'), { code: 'broker_totp_setup_invalid' }); };

function decodeBase32(value) {
  if (typeof value !== 'string' || value.length > 512) fail();
  const text = value.replace(/\s+/gu, '').toUpperCase();
  if (!SECRET_RE.test(text) || text.replace(/=+$/u, '').length < 8) fail();
  const bare = text.replace(/=+$/u, '');
  let bits = 0, count = 0;
  const bytes = [];
  for (const char of bare) {
    const code = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
    if (code < 0) fail();
    bits = (bits << 5) | code;
    count += 5;
    if (count >= 8) {
      count -= 8;
      bytes.push((bits >>> count) & 0xff);
    }
  }
  if (!bytes.length) fail();
  return { secret: bare, bytes: Buffer.from(bytes) };
}

function numberParam(params, name, fallback, min, max) {
  const raw = params.get(name);
  if (raw === null || raw === '') return fallback;
  if (!/^[0-9]+$/u.test(raw)) fail();
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) fail();
  return value;
}

/** Parse a broker-side TOTP setup value. The returned secret is for broker RAM only. */
export function parseTotpSeed(input) {
  if (typeof input !== 'string' || input.length > 8_192) fail();
  let secretText = input;
  let digits = 6, period = 30, algorithm = 'SHA1';
  if (/^otpauth:\/\//iu.test(input.trim())) {
    let uri;
    try { uri = new URL(input.trim()); } catch { fail(); }
    if (uri.protocol.toLowerCase() !== 'otpauth:' || uri.hostname.toLowerCase() !== 'totp' || !uri.searchParams.get('secret')) fail();
    // Steam makes five letters from its seed, by a rule of its own: no code is better than a wrong one.
    if (/^steam$/iu.test(uri.searchParams.get('issuer') ?? '') || uri.searchParams.get('encoder') !== null) fail();
    secretText = uri.searchParams.get('secret');
    digits = numberParam(uri.searchParams, 'digits', 6, 6, 8);
    period = numberParam(uri.searchParams, 'period', 30, 1, 86_400);
    const rawAlgorithm = uri.searchParams.get('algorithm');
    if (rawAlgorithm !== null) {
      algorithm = rawAlgorithm.toUpperCase();
      if (!ALGORITHMS.has(algorithm)) fail();
    }
  }
  const decoded = decodeBase32(secretText);
  decoded.bytes.fill(0);
  return Object.freeze({ secret: decoded.secret, digits, period, algorithm });
}

function configOf(seed, options = {}) {
  const parsed = seed && typeof seed === 'object' ? seed : parseTotpSeed(seed);
  const digits = options.digits ?? parsed.digits ?? 6;
  const period = options.period ?? parsed.period ?? 30;
  const algorithm = String(options.algorithm ?? parsed.algorithm ?? 'SHA1').toUpperCase();
  if (!Number.isSafeInteger(digits) || digits < 6 || digits > 8 || !Number.isSafeInteger(period) || period < 1 || period > 86_400 || !ALGORITHMS.has(algorithm)) fail();
  const secret = typeof parsed.secret === 'string' ? parsed.secret : null;
  if (!secret) fail();
  const decoded = decodeBase32(secret);
  return { ...parsed, digits, period, algorithm, bytes: decoded.bytes };
}

/** RFC 6238 code. This function is broker-internal: callers must not return its result. */
export function totpCode(seed, nowMs = Date.now(), options = {}) {
  if (!Number.isFinite(nowMs) || nowMs < 0) fail();
  const config = configOf(seed, options);
  const counter = Math.floor(nowMs / 1000 / config.period);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac(config.algorithm.toLowerCase(), config.bytes).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  config.bytes.fill(0); message.fill(0); digest.fill(0);
  return String(binary % (10 ** config.digits)).padStart(config.digits, '0');
}

export function secondsRemaining(seed, nowMs = Date.now()) {
  const config = seed && typeof seed === 'object' && Number.isSafeInteger(seed.period)
    ? seed : configOf(seed);
  if (!Number.isFinite(nowMs) || nowMs < 0 || !Number.isSafeInteger(config.period) || config.period < 1) fail();
  const elapsed = (nowMs / 1000) % config.period;
  return config.period - elapsed;
}

// ------------------------------------------------------------------------------------------- the mapped sites' sign-in (T5)
// The same rules as the browser lane's private transfer, for a sign-in made without a browser: the seed is read only under
// the custody mark and dropped at once, and a code is made for the moment it is sent.
/** The protected field of a one-time-code entry that holds the seed, by its label (as the browser lane knows it). */
export const TOTP_SEED_FIELD_RE = /^(?:(?:totp|otp|authenticator)[\s_-]*)?(?:setup[\s_-]*)?(?:seed|secret|key)$/iu;
// A login may hold its own seed: `otp` is what an import and other KeePass programs call it. A login's field called only
// "key" or "secret" is something else.
const LOGIN_SEED_FIELD_RE = /^(?:otp|(?:totp|otp|authenticator)[\s_-]*(?:setup[\s_-]*)?(?:seed|secret|key))$/iu;
export const totpSeedFieldOf = entry => {
  const named = entry?.type === 'totp-seed' ? TOTP_SEED_FIELD_RE : entry?.type === 'login' ? LOGIN_SEED_FIELD_RE : null;
  return named === null ? null : entry.fields?.find(item => item.protected === true && named.test(item.label ?? ''))?.label ?? null;
};
/** The entries that hold a one-time-code seed for exactly this site (the login's own, by origin). */
export const totpEntriesFor = (vault, origin) => (vault?.list?.().entries ?? []).filter(entry => entry.type === 'totp-seed' && entry.origin === origin);
/** Where a login's one-time code comes from: the login's own seed, else the one entry bound to exactly this site. */
export function codeSourceFor(vault, login, origin, { oneLogin = false } = {}) {
  if (totpSeedFieldOf(login) !== null) return { ok: true, entry: login, own: true };
  const entries = totpEntriesFor(vault, origin);
  if (oneLogin && entries.length === 1 && vault.list().entries.filter(entry => entry.type === 'login' && entry.origin === origin).length > 1) return { ok: false, reason: 'otp_ambiguous' };
  return entries.length === 1 ? { ok: true, entry: entries[0], own: false } : { ok: false, reason: entries.length === 0 ? 'otp_absent' : 'otp_ambiguous' };
}
/**
 * A code from an entry's seed, inside the broker. The entry's plain settings are read as the browser lane reads them
 * (TOTP Digits, TOTP Period, TOTP Algorithm), with the seed's own as the defaults. `ok: false` names what is missing, and
 * no code is made. The caller decides when to call (once per window, never in the last seconds of one) and where the code
 * goes: one request, to the site the entry is bound to.
 */
export function deriveTotpCode(vault, entry, { now = Date.now() } = {}) {
  const seedField = totpSeedFieldOf(entry);
  if (!seedField) return { ok: false, reason: 'otp_unconfigured' };
  const meta = name => { try { const value = Number(vault.revealValue(entry.id, name)); return Number.isSafeInteger(value) ? value : null; } catch { return null; } };
  let algorithm = null;
  try { const value = vault.revealValue(entry.id, 'TOTP Algorithm'); if (typeof value === 'string') algorithm = value; } catch { /* the seed's own */ }
  let seed = vault.revealValue(entry.id, seedField, undefined, TOTP_SEED_DERIVE);
  let parsed;
  try { parsed = parseTotpSeed(seed); } catch { return { ok: false, reason: 'otp_unconfigured' }; } finally { seed = null; }
  const config = { digits: meta('TOTP Digits') ?? parsed.digits, period: meta('TOTP Period') ?? parsed.period, algorithm: algorithm ?? parsed.algorithm };
  const code = totpCode(parsed, now, config);
  const width = config.period * 1000;
  return { ok: true, code, periodStart: Math.floor(now / width), period: config.period, secondsLeft: config.period - (now / 1000) % config.period };
}
