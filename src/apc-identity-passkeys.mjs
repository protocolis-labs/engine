// The identity kernel's side of passkeys (D-526): each account's headless
// Firefox answers WebAuthn with its software token (declined by default), and
// the session owner arms the broker's passkey there for one ceremony.
//
// The browser lives in this daemon, and so does the Marionette session the
// lane holds on it (browser-kernel-firefox-passkeys.mjs): the WebAuthn
// environment (apc-passkey-firefox.mjs) runs here, one per account browser,
// and the owner drives it through `passkey` commands (apc-passkey-identity.mjs).
// Key material crosses the socket only sealed (apc-broker-sealed-capture.mjs):
// the credential to arm, to a one-use key this daemon made for that window; a
// registration's new credential (or a sign-in's new sign count), to the
// owner's one-use key for that window. Neither is logged or kept past it.
//
// passkey {identityId, action}:
//   open         → whether the account's browser runs and can take a passkey;
//                  its key, state, armedFor and the ceremonies answered (metadata).
//                  Never waits for the browser's Marionette session: until the
//                  lane holds it, `available: false, ready: false` at once
//   step         → {budgetMs?}: the account page's passkey step
//                  (apc-passkey-step.mjs surface), read within the budget
//   recipient    → {windowId, rpId}: a one-use key to seal a credential to
//   arm          → {windowId, rpId, register, sealed?, result:{recipient, binding}}
//   events       → {windowId}: state, and the window's sealed answer once
//   disarm       → the authenticator and its credential leave the browser
//   pin / review / reviewText / reviewValidate / unpin
//                → the account page pinned for the transfer gate's review
//                  (the document the Chrome page pins with pinPrivateBrokerDocument)
// None of them queues behind the account's ops, launches a browser or navigates.
import { randomUUID } from 'node:crypto';
import { firefoxPasskeyPort } from './browser-kernel-firefox-lane.mjs';
import { openFirefoxPasskeyEnvironment } from './apc-passkey-firefox.mjs';
import { passkeyStepSurface } from './apc-passkey-step.mjs';
import { pinPrivateBrokerDocument } from './apc-broker-browser-port.mjs';
import { captureRecipient, createCaptureRecipient, sealCapture } from './apc-broker-sealed-capture.mjs';

export const IDENTITY_PASSKEY_WINDOW_MS = 90_000; // past the broker's own 60 s window
const PIN_MS = 240_000;
const PINS_MAX = 16;
const STEP_READ_MS = 800;
const UUID = /^[a-f0-9-]{36}$/u;
const RP_ID = /^[a-z0-9.-]{1,253}$/u;

const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };
// The binding both sides seal under: this account, this relying party, this window.
export const passkeyCaptureScope = (identityId, rpId, windowId, purpose) => ({
  identityId, origin: rpId, selector: 'passkey', mode: 'field', purpose, targetId: windowId,
});

export function createIdentityPasskeys({ entryOf, pageOf, portOf = (entry, page) => firefoxPasskeyPort(entry.context, page),
  openEnvironment = openFirefoxPasskeyEnvironment, pinDocument = pinPrivateBrokerDocument, clock = Date.now,
  log = () => {}, windowMs = IDENTITY_PASSKEY_WINDOW_MS } = {}) {
  const lanes = new Map(); // account id → { environment, pageKey, window, armKey, opening }
  const pins = new Map(); // pinId → { id, document, review, timer }

  async function dropLane(id) {
    const lane = lanes.get(id);
    if (!lane) return;
    lanes.delete(id);
    clearTimeout(lane.window?.timer);
    lane.armKey?.recipient.dispose();
    await lane.environment?.dispose().catch(() => {});
  }

  // The account's live browser and its environment (opened on first use; a
  // relaunched browser gets a new one). Browser-wide: no page is held.
  // `wait: false`: a browser whose Marionette session the lane does not hold
  // yet gets no environment now (the claim goes on; a later call opens it).
  async function laneFor(id, { wait = true } = {}) {
    const entry = entryOf(id);
    if (!entry) { await dropLane(id); return { running: false }; }
    const port = portOf(entry, null);
    if (!port) { await dropLane(id); return { running: true, entry, lane: null }; }
    let lane = lanes.get(id);
    if (lane && (lane.pageKey !== port.pageKey || !lane.environment.live())) { await dropLane(id); lane = undefined; }
    if (!lane && !wait && port.ready?.() === false) {
      port.prepare?.();
      return { running: true, entry, lane: null, ready: false };
    }
    if (!lane) {
      lane = { environment: null, pageKey: port.pageKey, window: null, armKey: null };
      lanes.set(id, lane);
      try { lane.environment = await openEnvironment(port, { clock }); }
      catch (error) { lanes.delete(id); log(`IDENTITY ${id} passkeys unavailable (${String(error?.code ?? 'error').slice(0, 60)})`); return { running: true, entry, lane: null }; }
      if (!lane.environment) { lanes.delete(id); return { running: true, entry, lane: null }; }
      lane.environment.onCredential((kind, payload) => {
        const window = lane.window;
        if (!window || window.result !== null) return;
        try {
          window.result = sealCapture(JSON.stringify({ kind, credential: payload?.credential ?? {} }), window.resultKey);
        } catch { log(`IDENTITY ${id} passkey answer could not be sealed`); }
      });
    }
    return { running: true, entry, lane };
  }

  const view = lane => ({ pageKey: lane.pageKey, kernel: 'firefox', state: lane.environment.state,
    armedFor: lane.environment.armedFor, answered: lane.environment.answeredSince(0) });

  // True when the browser shows the key gone (or nothing was armed).
  async function disarm(id, windowId = null) {
    const lane = lanes.get(id);
    if (!lane || (windowId !== null && lane.window?.id !== windowId)) return true;
    clearTimeout(lane.window?.timer);
    lane.window = null;
    lane.armKey?.recipient.dispose();
    lane.armKey = null;
    return (await lane.environment.disarm().catch(() => false)) !== false;
  }

  function windowOf(command) {
    if (typeof command.windowId !== 'string' || !UUID.test(command.windowId)) fail('broker_passkey_action_invalid', 'windowId is a uuid');
    if (typeof command.rpId !== 'string' || !RP_ID.test(command.rpId)) fail('broker_passkey_action_invalid', 'rpId is a host');
    return { windowId: command.windowId, rpId: command.rpId };
  }

  function pinOf(id, command) {
    const row = typeof command.pinId === 'string' ? pins.get(command.pinId) : undefined;
    if (!row || row.id !== id) fail('broker_passkey_page_changed', 'the pinned page is gone');
    return row;
  }
  async function unpin(pinId) {
    const row = pins.get(pinId);
    if (!row) return;
    pins.delete(pinId);
    clearTimeout(row.timer);
    await row.document.dispose().catch(() => {});
  }

  async function handle(id, command) {
    const action = command.action;
    if (action === 'open') {
      const { running, lane, ready } = await laneFor(id, { wait: false });
      return { ok: true, running, available: Boolean(lane), ...(ready === false ? { ready } : {}), ...(lane ? view(lane) : {}) };
    }
    if (action === 'step') {
      const entry = entryOf(id);
      const page = entry ? pageOf(entry) : null;
      const port = page ? portOf(entry, page) : null;
      const budgetMs = Number.isFinite(command.budgetMs) ? Math.max(0, Math.min(STEP_READ_MS, command.budgetMs)) : STEP_READ_MS;
      let step = null;
      if (port && budgetMs > 0) { try { step = await port.read(passkeyStepSurface, null, clock() + budgetMs); } catch { step = null; } }
      return { ok: true, running: Boolean(entry), step };
    }
    if (action === 'recipient') {
      const { windowId, rpId } = windowOf(command);
      const { lane } = await laneFor(id);
      if (!lane) fail('broker_passkey_engine_unavailable', 'this account browser has no virtual authenticator');
      lane.armKey?.recipient.dispose();
      const recipient = createCaptureRecipient(passkeyCaptureScope(id, rpId, windowId, 'passkey-arm'));
      lane.armKey = { windowId, rpId, recipient };
      return { ok: true, recipient: recipient.recipient, binding: recipient.binding };
    }
    if (action === 'arm') {
      const { windowId, rpId } = windowOf(command);
      const register = command.register === true;
      const { lane } = await laneFor(id);
      if (!lane) fail('broker_passkey_engine_unavailable', 'this account browser has no virtual authenticator');
      let resultKey;
      try { resultKey = captureRecipient(command.result?.recipient, command.result?.binding, passkeyCaptureScope(id, rpId, windowId, 'passkey-result')); }
      catch { fail('broker_passkey_action_invalid', 'the answer key is invalid'); }
      let credential = null;
      if (!register) {
        const key = lane.armKey;
        lane.armKey = null;
        if (!key || key.windowId !== windowId || key.rpId !== rpId) fail('broker_passkey_action_invalid', 'no key was made for this window');
        try { credential = JSON.parse(key.recipient.open(command.sealed)); }
        catch { fail('broker_passkey_action_invalid', 'the sealed credential did not open'); }
        finally { key.recipient.dispose(); }
      }
      await disarm(id);
      try {
        const armed = await lane.environment.arm(register ? { rpId, register: true }
          : { rpId, credentialId: credential.credentialId, privateKey: credential.privateKey,
            userHandle: credential.userHandle ?? undefined, signCount: credential.signCount ?? 0 });
        if (!armed) return { ok: false, code: 'broker_passkey_page_changed', ...view(lane) };
      } catch (error) {
        return { ok: false, code: typeof error?.code === 'string' && error.code.startsWith('broker_') ? error.code : 'broker_passkey_engine_unavailable',
          ...view(lane) };
      } finally { credential = null; }
      const window = { id: windowId, resultKey, result: null, timer: null };
      window.timer = setTimeout(() => { void disarm(id, windowId); }, windowMs);
      window.timer.unref?.();
      lane.window = window;
      return { ok: true, ...view(lane) };
    }
    if (action === 'events') {
      const lane = lanes.get(id);
      if (!lane) return { ok: true, state: 'declined', armedFor: null, answered: [], result: null };
      const window = lane.window;
      const result = window && window.id === command.windowId && window.result !== null ? window.result : null;
      if (result !== null) window.result = false; // handed once
      return { ok: true, ...view(lane), result };
    }
    if (action === 'disarm') {
      const removed = await disarm(id, typeof command.windowId === 'string' ? command.windowId : null);
      const lane = lanes.get(id);
      return { ok: removed, ...(removed ? {} : { code: 'broker_passkey_disarm_unverified' }),
        ...(lane ? view(lane) : { state: 'declined', armedFor: null, answered: [] }) };
    }
    if (action === 'pin') {
      const entry = entryOf(id);
      const page = entry ? pageOf(entry) : null;
      if (!page) fail('identity_page_absent', 'no account page is open');
      if (pins.size >= PINS_MAX) fail('broker_passkey_action_invalid', 'too many pinned pages');
      const document = await pinDocument(page);
      const pinId = randomUUID();
      const timer = setTimeout(() => { void unpin(pinId); }, PIN_MS);
      timer.unref?.();
      pins.set(pinId, { id, document, review: null, timer });
      return { ok: true, pinId, origin: document.origin };
    }
    if (action === 'review') {
      const row = pinOf(id, command);
      row.review = await row.document.captureReview({ redactValues: [] });
      return { ok: true, pageText: row.review.pageText, documentText: row.review.documentText,
        documentFingerprint: row.review.documentFingerprint };
    }
    if (action === 'validate') {
      const row = pinOf(id, command);
      await row.document.validate();
      return { ok: true };
    }
    if (action === 'reviewText') {
      const row = pinOf(id, command);
      if (!row.review) fail('broker_passkey_page_changed', 'the page was not reviewed');
      return { ok: true, pageText: row.review.getPageText ? await row.review.getPageText() : row.review.pageText };
    }
    if (action === 'reviewValidate') {
      const row = pinOf(id, command);
      if (!row.review) fail('broker_passkey_page_changed', 'the page was not reviewed');
      await row.review.validate({ reviewText: command.reviewText === true });
      return { ok: true };
    }
    if (action === 'unpin') {
      if (typeof command.pinId === 'string' && pins.get(command.pinId)?.id === id) await unpin(command.pinId);
      return { ok: true };
    }
    fail('broker_passkey_action_invalid', 'unknown passkey action');
  }

  return {
    handle,
    // An account's browser closed or the daemon stops.
    async drop(id) { await dropLane(id); },
    // Every environment and pinned page, waited for at most `withinMs` (the
    // daemon's shutdown: its browsers close next, and an armed key goes with
    // its browser's process).
    async dispose({ withinMs = null } = {}) {
      const work = (async () => {
        await Promise.allSettled([...lanes.keys()].map(dropLane));
        await Promise.allSettled([...pins.keys()].map(unpin));
      })();
      if (!Number.isFinite(withinMs)) return work;
      let timer = null;
      await Promise.race([work, new Promise(resolve => { timer = setTimeout(resolve, withinMs); })])
        .finally(() => clearTimeout(timer));
    },
  };
}
