// One bounded browser handoff for a mapped site's browser-only sign-in.
// The owner/session callbacks are injected by the ordinary browser path. This
// module owns ordering and cleanup, and never returns cookies, page text, or
// browser state.
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from 'node:fs';
import { createSiteRuntime } from './apc-mapped-site-runtime.mjs';
import { autoMapStateDirectory } from './apc-auto-map-paths.mjs';

const configuredIdleMs = Number(process.env.APC_S2_BROWSER_HANDOFF_IDLE_MS);
export const BROWSER_HANDOFF_IDLE_MS = Number.isSafeInteger(configuredIdleMs) && configuredIdleMs >= 60_000 && configuredIdleMs <= 120_000
  ? configuredIdleMs : 120_000;
const SAFE_REASON = /^[a-z0-9][a-z0-9_.:-]{0,95}$/u;
const HANDOFF_LOCK_STALE_MS = 120_000;
const MAPPED_OUTCOMES = new Set([
  'signed_in', 'challenge', 'mfa', 'locked', 'reset', 'terms',
  'credential_refused', 'rate_limited', 'unavailable', 'unexpected_page',
  'budget', 'login_required', 'refused', 'unknown', 'not_found',
]);

function safeReason(value, fallback) {
  return typeof value === 'string' && SAFE_REASON.test(value) ? value : fallback;
}

function adoptionReasonClass(reply) {
  if (reply?.outcome === 'unexpected_page' && /^probe:403(?::|$)/u.test(reply.reason ?? '')) return 'browser_required';
  if (reply?.outcome === 'unexpected_page' && /^expected_/u.test(reply.reason ?? '')) return 'session_check_failed';
  if (reply?.outcome === 'unavailable' && /^engine_rule:5xx/u.test(reply.reason ?? '')) return 'upstream_unavailable';
  return null;
}

function typedReply(reply, fallbackOutcome = 'unavailable', fallbackReason = 'browser_handoff_failed') {
  if (MAPPED_OUTCOMES.has(reply?.outcome)) {
    return { outcome: reply.outcome,
      ...(reply.reason ? { reason: safeReason(reply.reason, fallbackReason) } : {}),
      ...(adoptionReasonClass(reply) ? { reasonClass: adoptionReasonClass(reply) } : {}) };
  }
  if (reply?.state === 'code_needed') return { outcome: 'mfa', reason: 'code_needed', keepOpen: true };
  if (reply?.state === 'rejected' && reply.code === 'code_refused') return { outcome: 'mfa', reason: 'code_refused', keepOpen: true };
  if (reply?.state === 'rejected') return { outcome: 'credential_refused', reason: 'credential_refused' };
  if (['person_needed', 'choose_method', 'passkey', 'waiting'].includes(reply?.state)) {
    return { outcome: 'person_needed', reason: safeReason(reply.state, 'person_needed'), keepOpen: true };
  }
  if (reply?.state === 'unknown') return { outcome: 'unexpected_page', reason: 'sign_in_incomplete' };
  if (typeof reply?.code === 'string') return { outcome: 'refused', reason: safeReason(reply.code, 'browser_command_refused') };
  return { outcome: fallbackOutcome, reason: fallbackReason };
}

function cancelled(signal) {
  return signal?.aborted === true;
}

const BROWSER_UNAVAILABLE_ERROR = 'No Chrome executable is available. Run apc setup (it downloads the pinned browsers), install Chrome, or configure the engine browser; use apc status --json.';

function output(result, browserMs, browserClosed, { label = null, continuation = null, openForMs = null } = {}) {
  const next = typeof continuation === 'function' ? continuation() : continuation;
  return {
    ok: result.outcome === 'signed_in',
    outcome: result.outcome,
    ...(result.reason ? { reason: result.reason } : {}),
    ...(result.error ? { error: result.error } : {}),
    ...(result.reasonClass ? { reasonClass: result.reasonClass } : {}),
    browserMs,
    browserClosed,
    ...(result.keepOpen ? { browserKept: true, browserLabel: label, openForMs, ...(next ? { next } : {}) } : {}),
  };
}

/** Return the installed operation's kind without opening a browser or making a request. */
function mappedSiteStateDir(env) {
  return autoMapStateDirectory({ env });
}

export function mappedSiteOperationKind(command, { env = process.env } = {}) {
  const runtime = createSiteRuntime({ stateDir: mappedSiteStateDir(env), environment: env });
  try { return runtime.preflight(command.site, command.operation, command.input ?? {}, { login: command.login }).operation.kind; }
  finally { runtime.close?.(); }
}

export function mappedSiteSessionState(command, { env = process.env } = {}) {
  const runtime = createSiteRuntime({ stateDir: mappedSiteStateDir(env), environment: env });
  try { return runtime.status(command.site, { login: command.login }).state; }
  finally { runtime.close?.(); }
}

/** Serialize browser sign-in across front-door processes for one installed site/login. */
export async function withMappedSiteBrowserHandoffLock({ site, login = null, env = process.env, work, waitMs = HANDOFF_LOCK_STALE_MS } = {}) {
  if (typeof work !== 'function') return { ok: false, outcome: 'refused', reason: 'invalid_handoff_lock' };
  const stateDir = mappedSiteStateDir(env);
  const directory = path.join(stateDir, 'browser-handoff-locks');
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const key = createHash('sha256').update(`${site}\u0000${login ?? ''}`).digest('hex').slice(0, 32);
  const file = path.join(directory, `${site}~${key}.lock`);
  const token = randomBytes(8).toString('hex');
  const started = Date.now();
  const mine = () => { try { return readFileSync(file, 'utf8').split(' ')[2] === token; } catch { return false; } };
  for (;;) {
    try {
      const fd = openSync(file, 'wx', 0o600);
      try { writeSync(fd, `${process.pid} ${Date.now()} ${token}`); } finally { closeSync(fd); }
      break;
    } catch (error) {
      if (error?.code !== 'EEXIST') return { ok: false, outcome: 'unavailable', reason: 'handoff_lock_failed' };
      let stale = false;
      try {
        const [pidText, atText] = readFileSync(file, 'utf8').split(' ');
        const pid = Number(pidText), at = Number(atText);
        if (!Number.isInteger(pid) || !Number.isFinite(at) || Date.now() - at > HANDOFF_LOCK_STALE_MS) stale = true;
        else { try { process.kill(pid, 0); } catch (probe) { stale = probe?.code === 'ESRCH'; } }
      } catch { stale = true; }
      if (stale) { try { unlinkSync(file); } catch { /* another waiter owns it */ } continue; }
      if (Date.now() - started >= waitMs) return { ok: false, outcome: 'budget', reason: 'login_busy', browserClosed: true, browserMs: 0 };
      await new Promise(resolve => setTimeout(resolve, 200));
    }
  }
  let result;
  try { result = await work(); return result; }
  finally {
    // A code/passkey stop deliberately leaves the owner open for the person;
    // the stale bound matches that owner's idle close, so another caller does
    // not start a second browser while the same sign-in is pending.
    if (!result?.browserKept && mine()) { try { unlinkSync(file); } catch { /* already reclaimed */ } }
  }
}

/**
 * Run the browser-only mapped-site sign-in sequence exactly once.
 * `start`, `request`, and `close` are injected so this helper uses the
 * existing ordinary-session owner and its existing `siteAdopt` operation.
 */
/**
 * Apply the one-way front-door policy around a completed handoff. Reads are
 * retried once without browser sign-in; writes are deliberately not sent.
 */
export async function runMappedSiteAfterHandoff({ command, initial, operationKind, runSiteOperation, runHandoff } = {}) {
  const eligible = initial?.ok === false && initial.outcome === 'login_required' && initial.reason === 'browser_sign_in'
    && typeof initial.browserStart === 'string' && initial.browserStart.length > 0 && initial.requests === 0;
  if (!eligible || typeof runSiteOperation !== 'function' || typeof runHandoff !== 'function') return initial;
  const firstFailure = { outcome: initial.outcome, reason: initial.reason, requests: initial.requests };
  if (!['read', 'write'].includes(operationKind)) {
    return { ok: false, outcome: 'refused', reason: 'operation_kind_unavailable', requests: 0, initial: firstFailure };
  }
  const handoff = await runHandoff();
  if (handoff?.browserKept || handoff?.outcome !== 'signed_in' || handoff.browserClosed !== true) {
    return { ...handoff, site: command?.site, initial: firstFailure };
  }
  const signIn = { browser: true, openForMs: handoff.browserMs };
  if (operationKind === 'write') {
    return { ok: true, outcome: 'signed_in', site: command.site, operation: command.operation, sent: 'no', signIn,
      next: { ...command, autoSignIn: false } };
  }
  const read = await runSiteOperation({ ...command, autoSignIn: false });
  return { ...read, signIn };
}

export async function runMappedSiteBrowserHandoff({
  site, login = null, signInLogin = login, adoptLogin = login, browserStart, start, request, close, signal,
  label = null, continuation = null, openForMs = BROWSER_HANDOFF_IDLE_MS, now = Date.now,
} = {}) {
  if (typeof site !== 'string' || !/^[a-z][a-z0-9-]{0,39}$/u.test(site)
    || typeof browserStart !== 'string' || !browserStart
    || typeof start !== 'function' || typeof request !== 'function' || typeof close !== 'function') {
    return output({ outcome: 'refused', reason: 'invalid_handoff' }, 0, false, { label, continuation, openForMs });
  }

  const began = now();
  let result = null;
  let closeAttempted = false;
  let browserClosed = false;
  const stopIfCancelled = () => cancelled(signal);

  // The page alone does not always say whether a sign-in went through. The map's own session.check does: it names the
  // account. So an unclear sign-in is offered to it, and only when it refuses is the first answer given.
  let unclear = null;
  try {
    closeAttempted = true;
    if (stopIfCancelled()) result = { outcome: 'login_required', reason: 'cancelled' };
    else {
      await start();
      if (stopIfCancelled()) result = { outcome: 'login_required', reason: 'cancelled' };
    }

    if (!result) {
      const navigated = await request({ op: 'navigate', url: browserStart });
      result = stopIfCancelled() ? { outcome: 'login_required', reason: 'cancelled' }
        : navigated?.ok === true ? null : typedReply(navigated, 'unavailable', 'browser_navigation_failed');
    }

    if (!result) {
      const selectedSignInLogin = typeof signInLogin === 'function' ? signInLogin() : signInLogin;
      const signIn = await request({ op: 'signIn', ...(typeof selectedSignInLogin === 'string' && selectedSignInLogin ? { login: selectedSignInLogin } : {}) });
      result = stopIfCancelled() ? { outcome: 'login_required', reason: 'cancelled' }
        : signIn?.ok === true && signIn.state === 'signed_in' ? null
          : signIn?.state === 'unknown' ? (unclear = typedReply(signIn, 'unavailable', 'browser_sign_in_failed'), null)
            : typedReply(signIn, 'unavailable', 'browser_sign_in_failed');
    }

    if (!result) {
      const adopted = await request({ op: 'siteAdopt', site, ...(typeof adoptLogin === 'string' && adoptLogin ? { login: adoptLogin } : {}) });
      result = stopIfCancelled() ? { outcome: 'login_required', reason: 'cancelled' }
        : adopted?.ok === true && adopted.outcome === 'signed_in' ? { outcome: 'signed_in' }
          : unclear ?? typedReply(adopted, 'unavailable', 'site_adopt_failed');
    }
  } catch (error) {
    if (error?.code === 'browser_binary_unavailable') {
      result ??= { outcome: 'unavailable', reason: 'browser_unavailable', error: BROWSER_UNAVAILABLE_ERROR };
    } else {
      result ??= { outcome: 'unavailable', reason: 'browser_crash' };
    }
  } finally {
    if (closeAttempted && !result?.keepOpen) {
      try {
        await close();
        browserClosed = true;
      } catch {
        // A close failure is safe to report, but never exposes the owner error.
        if (result?.outcome === 'signed_in') result = { outcome: 'unavailable', reason: 'browser_close_failed' };
      }
    }
  }

  return output(result ?? { outcome: 'unavailable', reason: 'browser_handoff_failed' }, Math.max(0, now() - began), browserClosed,
    { label, continuation, openForMs });
}
