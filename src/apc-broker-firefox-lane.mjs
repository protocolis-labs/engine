// Headless sign-in for providers that refuse headless Chromium (a provider's
// "this browser or app may not be secure"), on the ONE Firefox kernel.
//
// This module used to carry its own copy of the Firefox lane: a second warm
// singleton that nothing ever launched (so its "reuse the warm session" branch
// was unreachable and every login launched a cold, unsupervised Firefox with a
// device of its own), a second wall pattern, recovery that matched error text
// the driver never emits, and a jar merged across kernels in both directions.
// Now the login borrows a page on the kernel's supervised browser:
//   - the device that signs in is the device that reads, which is what a
//     provider that binds a session to a device requires;
//   - the login's cookies land in that device's own jar and are restored only
//     into it — never into the Chrome kernel, which is a different device;
//   - a browser that dies drops its pending sessions, and the next call
//     relaunches rather than reusing a dead page.
// Visual-less by mandate: headless throughout, never auto-shown.
//
// Passkeys (D-526): the kernel's browser is headless, so a page that asks for
// a passkey is declined at once (its launch selects Firefox's software token
// with no authenticator attached) and the site offers its other ways in. A
// step {passkey: {action: "sign-in" | "register", entryId?}} arms the broker's
// own passkey for this page's site through `passkey(page, spec)` (the owner's:
// the same release rules and gate as brokerPasskey), and the next click
// presses the site's passkey button.
import { randomUUID } from 'node:crypto';
import { createBlindFillGuard } from './apc-broker-blind-fill-guard.mjs';
import { pinPrivateBrokerDocument } from './apc-broker-browser-port.mjs';
import {
  BrowserKernelFirefoxLaneError, FIREFOX_KERNEL_LANE_SCHEMA, openFirefoxKernelPage, resolveWarmSessionStatePaths,
} from './browser-kernel-firefox-lane.mjs';

export {
  BrowserKernelFirefoxLaneError, closeWarmFirefox, FIREFOX_KERNEL_LANE_SCHEMA, FIREFOX_LANE_SESSION_ID,
  firefoxKernelHealth, readThroughFirefoxKernel, readThroughFirefoxKernelWarm, startFirefoxRead,
} from './browser-kernel-firefox-lane.mjs';

function fail(code, message) {
  throw new BrowserKernelFirefoxLaneError(code, message);
}

const LOGIN_OPEN_MS = 60_000;
const LOOK_MS = 5_000; // one look at the page's text, bounded
const HOLD_MAX_MS = 300_000;
const WAIT_MAX_MS = 300_000;
const sleep = ms => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));

// A look at the page that cannot outlive LOOK_MS, and that never leaves an
// unhandled rejection behind when the page stops answering.
function readText(page) {
  const looked = Promise.resolve().then(() => page.evaluate(() => `${document.body?.innerText ?? ''}`));
  looked.catch(() => {});
  let timer = null;
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('the page did not answer')), LOOK_MS);
  });
  return Promise.race([looked, expired]).finally(() => clearTimeout(timer));
}

// Pending sessions (a second factor waiting on the person). A session lives as
// long as its page: the page closes when the browser dies, and the session goes.
const loginSessions = new Map();
const loginStates = new WeakMap();
// A bounded receipt window prevents an uncertain/expired private continuation
// from silently opening a new page and repeating its effects.
const terminalSessions = new Map();
const RECEIPT_MS = 15 * 60_000;
const SESSION_LIMIT = 256;
function terminalReceipt(sessionId, result) {
  terminalSessions.set(sessionId, { expiresAt: Date.now() + RECEIPT_MS, result: Object.freeze({ ...result, sessionId }) });
  return terminalSessions.get(sessionId).result;
}
const unknownReceipt = (sessionId, code = 'broker_headless_outcome_unknown') => terminalReceipt(sessionId,
  { ok: false, code, outcome: 'unknown', retrySafe: false, secretExposed: false });
function keepSession(sessionId, lease) {
  if (loginSessions.get(sessionId) === lease) return;
  loginSessions.set(sessionId, lease);
  lease.page.once('close', () => {
    if (loginSessions.get(sessionId) === lease) loginSessions.delete(sessionId);
    const state = loginStates.get(lease);
    if (state?.privateStarted && !state.closing) unknownReceipt(sessionId, state.pending ? 'broker_headless_session_expired' : 'broker_headless_outcome_unknown');
    clearTimeout(state?.expiry);
    void loginStates.get(lease)?.guard.dispose();
  });
}

export async function firefoxHeadlessLogin(input, { openPage = openFirefoxKernelPage, fillPrivate, completePrivate,
  pinDocument = pinPrivateBrokerDocument, secretForPrivate = () => true, passkey } = {}) {
  const { url, steps, sessionId, holdMs, proxyServer, persistPath, hostProfile } = input ?? {};
  if (typeof url !== 'string' || !/^https:\/\//u.test(url)) {
    fail('firefox_lane_url_invalid', 'login serves exact https urls');
  }
  if (!Array.isArray(steps) || steps.length === 0 || steps.length > 16) {
    fail('firefox_lane_input_invalid', 'steps is a bounded array');
  }
  if (sessionId !== undefined && (typeof sessionId !== 'string' || sessionId.length === 0 || sessionId.length > 64)) {
    fail('firefox_lane_input_invalid', 'sessionId is a short string when given');
  }
  for (const [id, receipt] of terminalSessions) if (receipt.expiresAt <= Date.now()) terminalSessions.delete(id);
  if (sessionId !== undefined && terminalSessions.has(sessionId)) return terminalSessions.get(sessionId).result;
  const hold = Number.isSafeInteger(holdMs) && holdMs > 0 && holdMs <= HOLD_MAX_MS ? holdMs : 0;

  // A live session from a prior call (a challenge continuation) resumes on its
  // own page; otherwise the login opens a page on the kernel's browser — the
  // same device every read presents.
  let lease = sessionId === undefined ? null : loginSessions.get(sessionId) ?? null;
  if (lease !== null && lease.page.isClosed()) {
    loginSessions.delete(sessionId);
    if (loginStates.get(lease)?.privateStarted) return unknownReceipt(sessionId, 'broker_headless_session_expired');
    lease = null;
  }
  const resumed = lease !== null;
  if (!resumed) {
    if (terminalSessions.size + loginSessions.size >= SESSION_LIMIT) fail('broker_headless_capacity', 'Sign-in continuation capacity is full.');
    lease = await openPage({
      proxyServer, hostProfile, timeoutMs: LOGIN_OPEN_MS,
      persistPath: persistPath ?? resolveWarmSessionStatePaths().firefoxJarPath,
    });
  }
  const { page } = lease;
  const state = loginStates.get(lease) ?? { guard: createBlindFillGuard({ pinDocument: () => pinDocument(page), currentUrl: () => page.url() }),
    hadPrivate: false, pending: null, index: 0, busy: false };
  loginStates.set(lease, state);
  const plan = JSON.stringify({ url, steps });
  if (state.busy) fail('broker_headless_busy', 'This sign-in session is already running.');
  if (state.pending && state.plan !== plan) fail('broker_headless_plan_changed', 'Resume the exact pending sign-in steps.');
  if (!state.pending && (!state.privateStarted || state.plan !== plan)) { state.plan = plan; state.index = 0; }
  state.busy = true;
  const activeId = sessionId ?? randomUUID();
  const closeLease = async () => { state.closing = true; clearTimeout(state.expiry); loginSessions.delete(activeId); await state.guard.dispose(); await lease.close(); };
  const pendingResult = result => {
    state.pending = { ...state.pending, ...result }; keepSession(activeId, lease); clearTimeout(state.expiry);
    const until = Date.parse(state.pending.expiresAt);
    state.expiry = setTimeout(() => { unknownReceipt(activeId, 'broker_headless_session_expired'); void closeLease().catch(() => {}); }, Math.max(1, Math.min(180_000, Number.isFinite(until) ? until - Date.now() : 180_000)));
    state.expiry.unref?.();
    return { ...state.pending, sessionId: activeId, headless: true, kernel: 'firefox-camoufox' };
  };
  const preserveRefusal = result => {
    keepSession(activeId, lease);
    clearTimeout(state.expiry);
    state.expiry = setTimeout(() => { void closeLease().catch(() => {}); }, RECEIPT_MS);
    state.expiry.unref?.();
    return { ...result, sessionId: activeId, outcome: 'not_sent', retrySafe: true };
  };
  const trace = [];
  try {
    if (!resumed) {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45_000 });
      await page.waitForLoadState('networkidle', { timeout: 15_000 }).catch(() => {});
    }
    for (; state.index < steps.length; state.index++) {
      const step = steps[state.index];
      if (step.fill) {
        await page.waitForSelector(step.fill.selector, { state: 'attached', timeout: 15_000 });
        const privateRef = typeof step.fill.value === 'string' && /^(?:broker|broker-personal|oauth):\/\//u.test(step.fill.value);
        if (privateRef) {
          state.hadPrivate = true;
          let result;
          if (state.pending) {
            if (typeof completePrivate !== 'function') fail('broker_headless_gate_unavailable', 'Private completion is unavailable.');
            result = await completePrivate(state.pending);
          } else {
            if (typeof fillPrivate !== 'function') fail('broker_headless_gate_unavailable', 'Private fill is unavailable.');
            state.guardContext = await state.guard.prepare({ op: 'brokerPrivateFill' });
            state.privateStarted = true;
            result = await fillPrivate(page, { ...step.fill });
          }
          await state.guard.after(result, { writeStarted: result?.ok === true, secret: result?.ok === true ? await secretForPrivate(page, step.fill) : true, context: state.guardContext });
          if (result?.ok !== true) {
            if (result?.transferId && ['broker_approval_pending', 'broker_approval_required', 'broker_relay_required'].includes(result.code)) return pendingResult(result);
            if (result?.outcome === 'unknown' || result?.retrySafe === false) {
              const terminal = terminalReceipt(activeId, { ...result, outcome: 'unknown', retrySafe: false });
              await closeLease(); return terminal;
            }
            await closeLease();
            return result ?? { ok: false, code: 'broker_private_delivery_failed' };
          }
          state.pending = null; clearTimeout(state.expiry);
        } else {
          const refused = await state.guard.before({ op: 'fill' });
          if (refused) return preserveRefusal(refused);
          await page.fill(step.fill.selector, step.fill.value);
        }
        trace.push(`fill:${step.fill.selector.slice(0, 30)}`);
      } else if (step.passkey) {
        let result;
        if (state.pending) {
          if (typeof completePrivate !== 'function') fail('broker_headless_gate_unavailable', 'Private completion is unavailable.');
          result = await completePrivate(state.pending);
        } else {
          if (typeof passkey !== 'function') fail('broker_headless_gate_unavailable', 'Passkey sign-in is unavailable.');
          result = await passkey(page, step.passkey);
        }
        if (result?.ok !== true) {
          if (result?.transferId && ['broker_approval_pending', 'broker_approval_required', 'broker_relay_required'].includes(result.code)) return pendingResult(result);
          await closeLease();
          return result ?? { ok: false, code: 'broker_passkey_engine_unavailable' };
        }
        state.pending = null; clearTimeout(state.expiry);
        trace.push(`passkey:${result.armed === 'register' ? 'register' : 'sign-in'}`);
      } else if (step.click) {
        const target = step.click.selector ?? `text=${step.click.text}`;
        const refused = await state.guard.before({ op: 'clickPhrase' });
        if (refused) return preserveRefusal(refused);
        await page.click(target, { timeout: 10_000 });
        trace.push(`click:${(step.click.text ?? step.click.selector ?? '?').slice(0, 24)}`);
      } else if (step.holdFor) {
        // Hold open: poll for the page to leave the challenge state (the
        // person confirmed on their phone) or the budget to expire. The page
        // stays open throughout — never auto-closed, never shown.
        const deadline = Date.now() + Math.min(HOLD_MAX_MS, Number(step.holdFor) || 0);
        let cleared = false;
        while (Date.now() < deadline) {
          await sleep(Math.min(3_000, deadline - Date.now()));
          try {
            const text = await readText(page);
            if (!/2-step verification|verify it.?s you|number.*(matching|select)/iu.test(text.slice(0, 600))
              && /welcome|inbox|myaccount|accounts\.google\.com\/signout/iu.test(text.slice(0, 800))) {
              cleared = true;
              break;
            }
          } catch {
            if (page.isClosed()) throw new Error('the sign-in page closed while holding');
            // a page that did not answer this time is looked at again
          }
        }
        trace.push(cleared ? 'hold:challenge-cleared' : 'hold:expired');
      } else if (step.wait) {
        const waitMs = Math.min(WAIT_MAX_MS, Math.max(0, Number(step.wait) || 0));
        await sleep(waitMs);
        trace.push(`wait:${waitMs}`);
      }
    }
    // The login's cookies live in the kernel's context: they are saved to this
    // device's jar, durably, because a sign-in is exactly what must survive.
    const jarCookies = await lease.saveJar({ durable: true }).catch(() => null);
    const text = await readText(page).catch(() => '');
    const result = Object.freeze({
      schema: FIREFOX_KERNEL_LANE_SCHEMA,
      kernel: 'firefox-camoufox', headless: true,
      trace: Object.freeze(trace),
      jarCookies: jarCookies ?? 0,
      identity: lease.identity,
      landedOn: state.hadPrivate ? new URL(page.url()).origin : page.url().slice(0, 120),
      blocked: /may not be secure|couldn.t sign you in/iu.test(text.slice(0, 500)),
      challenge: /2-step verification|verify it.?s you|number.*(matching|select)/iu.test(text.slice(0, 600)),
      ...(state.hadPrivate ? {} : { textHead: text.normalize('NFKC').replace(/\s+/gu, ' ').slice(0, 500) }),
    });
    // A session ends ONLY when the challenge is cleared or blocked — the login
    // succeeded (or definitively failed). A pending challenge stays open for a
    // continuation call. Ending a session closes its page, never the browser.
    if (!result.challenge || result.blocked) {
      if (sessionId !== undefined) loginSessions.delete(sessionId);
      await closeLease();
    } else if (sessionId !== undefined) {
      keepSession(sessionId, lease);
    } else {
      // No session id and still challenged: hold briefly for an immediate
      // continuation, then close the page so nothing is left behind.
      const deadline = Date.now() + (hold || 90_000);
      while (Date.now() < deadline && !page.isClosed()) {
        await sleep(Math.min(4_000, deadline - Date.now()));
        try {
          const now = await readText(page);
          if (/welcome|inbox|myaccount/iu.test(now.slice(0, 500))) break;
        } catch { break; }
      }
      await lease.saveJar({ durable: true }).catch(() => null);
      await closeLease();
    }
    return result;
  } catch (error) {
    if (state.privateStarted) {
      const result = unknownReceipt(activeId);
      await closeLease().catch(() => {});
      return result;
    }
    // A page that is still open may still complete the challenge on the next
    // call; a closed one (its browser died, or it crashed) is dropped. Nothing
    // without a session id can be continued, so its page is closed.
    if (sessionId !== undefined && !page.isClosed()) {
      keepSession(sessionId, lease);
    } else {
      if (sessionId !== undefined) loginSessions.delete(sessionId);
      await closeLease();
    }
    throw error;
  } finally { state.busy = false; }
}
