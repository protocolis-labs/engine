// The session owner's side of an account page's passkeys (D-526): the account
// browser runs in the identity kernel, and so does its WebAuthn environment
// (apc-identity-passkeys.mjs); here it answers to the same interface as the
// Chrome and Firefox environments, over the kernel's `passkey` commands, so the
// passkey steps and the broker's passkey do not care where the page runs.
//
// Key material crosses the socket sealed: the credential to arm, to the
// daemon's one-use key for that window; the window's answer (a registration's
// new credential, or a sign-in's sign count) back to this owner's one-use key.
import { randomUUID } from 'node:crypto';
import { captureRecipient, createCaptureRecipient, sealCapture } from './apc-broker-sealed-capture.mjs';
import { passkeyStepSurface } from './apc-passkey-step.mjs';

export const IDENTITY_PASSKEY_POLL_MS = 200;
const OPEN_MS = 2_000;
const STEP_MS = 1_500;
const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };
// A request the caller stops waiting for at `ms` (the socket's own timeout is
// whole seconds, at least one: identity kernel requests).
const within = (pending, ms) => {
  let timer = null;
  return Promise.race([Promise.resolve(pending).catch(() => null), new Promise(resolve => { timer = setTimeout(resolve, ms, null); })])
    .finally(() => clearTimeout(timer));
};
const socketMs = ms => Math.max(1_000, Math.ceil(ms));
const scope = (identityId, rpId, windowId, purpose) => ({
  identityId, origin: rpId, selector: 'passkey', mode: 'field', purpose, targetId: windowId,
});
const answeredRows = rows => (Array.isArray(rows) ? rows : []).filter(row => row && typeof row.kind === 'string'
  && Number.isFinite(row.atMs)).slice(-32).map(row => Object.freeze({ kind: row.kind, atMs: row.atMs,
  rpId: typeof row.rpId === 'string' ? row.rpId : null }));

/**
 * The port of an account page: null unless the account's browser runs (and
 * within `deadlineAtMs`, the op's own budget: no open is asked past it).
 * `available` says whether its environment stands: false while the lane does
 * not hold the browser's Marionette session yet (the daemon answers at once;
 * the step is still read, and the reply says the ceremony is not bounded).
 * `request(command, options)` is the identity kernel's.
 */
export async function identityPasskeyPort({ identityId, request, deadlineAtMs = Date.now() + OPEN_MS }) {
  if (typeof identityId !== 'string' || !identityId) return null;
  const until = Number.isFinite(deadlineAtMs) ? deadlineAtMs : Date.now() + OPEN_MS;
  const ask = (action, extra = {}, options = {}) => request({ op: 'passkey', action, identityId, ...extra }, options);
  const openMs = Math.min(OPEN_MS, until - Date.now());
  if (openMs <= 0) return null;
  const opened = await within(ask('open', {}, { timeoutMs: socketMs(openMs) }), openMs);
  if (opened?.ok !== true || opened.running !== true) return null;
  const available = opened.available === true && typeof opened.pageKey === 'string';
  return Object.freeze({
    pageKey: `identity:${identityId}:${available ? opened.pageKey : 'unavailable'}`,
    kernel: 'firefox',
    headless: true,
    remote: true,
    identityId,
    available,
    opened,
    ask,
    current: () => true,
    // The account page's passkey step, read in the daemon (only that surface),
    // within what is left of the caller's deadline.
    read: async (fn, _arg, deadline) => {
      if (fn !== passkeyStepSurface) return null;
      const timeoutMs = Math.min(STEP_MS, (Number.isFinite(deadline) ? deadline : Date.now() + STEP_MS) - Date.now());
      if (timeoutMs <= 0) return null;
      const reply = await within(ask('step', { budgetMs: Math.max(0, timeoutMs - 100) }, { timeoutMs: socketMs(timeoutMs) }), timeoutMs);
      return reply?.ok === true ? reply.step ?? null : null;
    },
    afterDetach: () => () => {},
  });
}

export async function openRemotePasskeyEnvironment(port, { clock = Date.now, pollMs = IDENTITY_PASSKEY_POLL_MS,
  setTimer = setInterval, clearTimer = clearInterval } = {}) {
  if (!port?.remote || typeof port.ask !== 'function' || port.available !== true) return null;
  const { identityId } = port;
  let state = port.opened?.state ?? 'declined';
  let armedFor = port.opened?.armedFor ?? null;
  let answered = answeredRows(port.opened?.answered);
  let disposed = false;
  let window = null; // { id, rpId, resultKey, poll, busy }
  const listeners = new Set();
  const absorb = reply => {
    if (reply?.ok !== true) return reply;
    if (typeof reply.state === 'string') state = reply.state;
    if (reply.armedFor !== undefined) armedFor = reply.armedFor ?? null;
    if (Array.isArray(reply.answered)) answered = answeredRows(reply.answered);
    return reply;
  };
  const ask = (action, extra = {}, options = {}) => port.ask(action, extra, options).then(absorb);

  function endWindow() {
    const current = window;
    window = null;
    if (!current) return;
    if (current.poll) clearTimer(current.poll);
    current.resultKey.dispose();
  }

  async function poll(current) {
    if (current.busy || window !== current) return;
    current.busy = true;
    try {
      const reply = await ask('events', { windowId: current.id }, { timeoutMs: 2_000 });
      if (window !== current || !reply?.result) return;
      clearTimer(current.poll);
      current.poll = null;
      const { kind, credential } = JSON.parse(current.resultKey.open(reply.result));
      for (const listener of listeners) {
        try { listener(kind, { credential }); } catch { /* a listener never breaks the environment */ }
      }
    } catch { /* the next tick looks again; disarm ends the window */ }
    finally { current.busy = false; }
  }

  const environment = {
    pageKey: port.pageKey,
    kernel: 'firefox',
    remote: true,
    get state() { return disposed ? 'off' : state; },
    get armedFor() { return armedFor; },
    live: () => !disposed,
    // Nothing to put back from here: the daemon keeps the environment, and the
    // port's own open (each op's) says whether it stands.
    async rearm() { return false; },
    answeredSince(sinceMs, { kind = null, rpId = null } = {}) {
      return answered.filter(row => row.atMs >= sinceMs && (kind === null || row.kind === kind)
        && (rpId === null || row.rpId === rpId));
    },
    onCredential(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    async decline() { return environment.disarm(); },
    async arm({ rpId, credentialId, privateKey, userHandle = undefined, signCount = 0, register = false }, { beforeRelease } = {}) {
      if (disposed) return false;
      endWindow();
      const windowId = randomUUID();
      const resultKey = createCaptureRecipient(scope(identityId, rpId, windowId, 'passkey-result'));
      try {
        let sealed;
        if (!register) {
          const made = await port.ask('recipient', { windowId, rpId }, { timeoutMs: 5_000 });
          if (made?.ok !== true) fail(made?.error?.code ?? made?.code ?? 'broker_passkey_engine_unavailable', 'the account browser made no key');
          const key = captureRecipient(made.recipient, made.binding, scope(identityId, rpId, windowId, 'passkey-arm'));
          beforeRelease?.();
          sealed = sealCapture(JSON.stringify({ credentialId, privateKey, userHandle: userHandle ?? null, signCount }), key);
        }
        if (register) beforeRelease?.();
        const reply = await ask('arm', { windowId, rpId, register, ...(sealed ? { sealed } : {}),
          result: { recipient: resultKey.recipient, binding: resultKey.binding } }, { timeoutMs: 10_000 });
        if (reply?.ok !== true) {
          const code = reply?.code ?? reply?.error?.code;
          if (code === 'broker_passkey_page_changed' || !code) return false;
          fail(code, code === 'broker_passkey_algorithm_unsupported'
            ? "this passkey's key type is one the Firefox lane cannot sign with (ES256 only)" : 'the account browser could not arm the passkey');
        }
      } catch (error) { resultKey.dispose(); throw error; }
      window = { id: windowId, rpId, resultKey, poll: null, busy: false };
      const current = window;
      current.poll = setTimer(() => { void poll(current); }, pollMs);
      return true;
    },
    // True when the account browser showed the key gone.
    async disarm() {
      const current = window;
      endWindow();
      const reply = await ask('disarm', current ? { windowId: current.id } : {}, { timeoutMs: 5_000 }).catch(() => null);
      return reply?.ok === true;
    },
    async credentials() { return []; },
    async dispose() {
      if (disposed) return;
      if (window) await environment.disarm().catch(() => {});
      disposed = true;
      listeners.clear();
    },
  };
  return environment;
}

// The account page pinned for the transfer gate's review: the same interface as
// the runtime's pinPrivateBrokerDocument (origin, captureReview, dispose).
export async function identityPasskeyDocument({ identityId, request }) {
  const ask = (action, extra = {}) => request({ op: 'passkey', action, identityId, ...extra }, { timeoutMs: 15_000 });
  const pinned = await ask('pin');
  if (pinned?.ok !== true || typeof pinned.pinId !== 'string' || typeof pinned.origin !== 'string') {
    fail(pinned?.error?.code === 'identity_page_absent' ? 'identity_page_absent' : 'broker_passkey_page_changed', 'the account page could not be pinned');
  }
  const { pinId } = pinned;
  const must = reply => {
    if (reply?.ok !== true) fail('broker_review_context_changed', 'the account page changed');
    return reply;
  };
  return Object.freeze({
    origin: pinned.origin,
    // The page is still the pinned document (the remembered sign-in checks it before arming).
    validate: async () => { must(await ask('validate', { pinId })); },
    async captureReview() {
      const review = must(await ask('review', { pinId }));
      return Object.freeze({ pageText: review.pageText, documentText: review.documentText,
        documentFingerprint: review.documentFingerprint,
        getPageText: async () => must(await ask('reviewText', { pinId })).pageText,
        validate: async ({ reviewText = false } = {}) => { must(await ask('reviewValidate', { pinId, reviewText })); } });
    },
    dispose: async () => { await ask('unpin', { pinId }).catch(() => null); },
  });
}
