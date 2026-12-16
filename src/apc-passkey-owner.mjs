// The session owner's passkey steps (D-526): the ceremony environment on the
// page APC drives, and the reply a page asking for a passkey gets.
//
// ensure() puts the kernel's environment on the current page before an op
// acts on it (a new page — a recovered one, an adopted window — gets its own);
// decorate() looks at the page after a page op and, when it asks for a
// passkey, adds `challenge`, `alternatives` and `handoff` to the reply
// (apc-passkey-step.mjs). Both are bounded and never fail an op: a page that
// cannot be read or an environment that cannot be opened leaves the reply as
// it was.
//
// Two kinds of page: the runtime's own (Chrome: CDP's virtual authenticator,
// apc-passkey-chrome.mjs) and an account's page in the identity kernel
// (`identityId`; Firefox: Marionette's, run in that daemon and driven from here,
// apc-passkey-identity.mjs). The environment is picked by the page's kernel.
import { openChromePasskeyEnvironment } from './apc-passkey-chrome.mjs';
import { openFirefoxReleaseEnvironment } from './apc-passkey-firefox-release.mjs';
import { openRemotePasskeyEnvironment } from './apc-passkey-identity.mjs';
import { checkedPasskeyPage, checkedPasskeyStep, createPasskeyStepTracker, passkeyReplyFields, passkeyStepSurface } from './apc-passkey-step.mjs';
import { rpIdMatches } from './apc-passkey-broker.mjs';
import { CAPTURE_ACTING_OPS } from './apc-passkey-capture.mjs';

// The page ops after which the page is looked at: those that land on, act on
// or look at a page (the ones an agent meets a passkey prompt through).
export const PASSKEY_REPLY_OPS = Object.freeze(new Set(['navigate', 'back', 'forward', 'clickPhrase', 'submit', 'press',
  'describe', 'read', 'find', 'waitFor', 'dismiss', 'settle', 'advance', 'search', 'observe', 'challengeResolve']));
// The same, on an account's page (the owner's identity ops).
export const PASSKEY_IDENTITY_ACTIONS = Object.freeze(new Set(['click', 'submit', 'press', 'describe', 'text', 'find']));
export function passkeyReplyOp(command) {
  if (command?.identityId === undefined) return PASSKEY_REPLY_OPS.has(command?.op);
  return command.op === 'identityNavigate' || command.op === 'identityObserve'
    || (command.op === 'identityPage' && PASSKEY_IDENTITY_ACTIONS.has(command.action));
}

// The environment a page's kernel answers with.
export function openPasskeyEnvironment(port, options) {
  if (port?.remote === true) return openRemotePasskeyEnvironment(port, options);
  if (port?.kernel === 'firefox') return openFirefoxReleaseEnvironment(port, options);
  return openChromePasskeyEnvironment(port, options);
}

// The reply keeps its identity (marks the owner keeps on it, symbol-keyed
// journal names): fields go onto it in place; a frozen reply is copied with
// its own symbol properties.
function withFields(response, fields) {
  if (Object.isExtensible(response) && !Object.isFrozen(response)) return Object.assign(response, fields);
  const copy = { ...response, ...fields };
  for (const symbol of Object.getOwnPropertySymbols(response)) {
    const descriptor = Object.getOwnPropertyDescriptor(response, symbol);
    if (descriptor && !descriptor.enumerable) Object.defineProperty(copy, symbol, descriptor);
  }
  return copy;
}

// The ceremonies that answer a step: its own kind (a registration's new
// credential, a sign-in's assertion) for its own page's site. A credential made
// during a sign-in is an unexpected registration: the step failed.
const CEREMONY_OF = Object.freeze({ register: 'added', 'sign-in': 'asserted' });
// PASSKEYREG01015 round 2: how long after a broker window ended a press on the same site and kind is told so (and to arm again).
const ENDED_NOTE_MS = 10 * 60_000;
const hostOf = origin => { try { return new URL(origin).hostname; } catch { return null; } };
function answersFor(environment, sinceMs, purpose, origin) {
  const rows = (environment?.answeredSince(sinceMs) ?? [])
    .filter(row => typeof row.rpId === 'string' && typeof origin === 'string' && rpIdMatches(row.rpId, origin));
  return { matched: rows.some(row => row.kind === (CEREMONY_OF[purpose] ?? 'asserted')),
    unexpected: purpose !== 'register' && rows.some(row => row.kind === 'added') ? 'unexpected_registration' : null };
}

// `personAtWindow(port)`: a person is at a visible window of this page (an
// operator's headed session, or a local handoff shown), so the page keeps the
// person's own authenticator; by default, a headed browser.
// `identityPort(identityId, { deadlineAtMs })`: an account page's port
// (apc-passkey-identity.mjs), asked within the op's own deadline.
// PASSKEYCAPTURE0108: `capture` (apc-passkey-capture.mjs) is told what each reply's page showed, and, when the setting
// says "automatic" (`captureMode()`), asked to start the broker's own registration where a page offers one, through
// `captureHooks` ({ status(identityId), register(identityId, entryId, abandoned), savedHost(entryId) }). Without them,
// nothing changes.
export function createPasskeySteps({ getRuntime, identityPort = async () => null, clock = Date.now, log = () => {},
  handoff = () => null, openEnvironment = openPasskeyEnvironment, personAtWindow = port => port.headless === false,
  capture = null, captureMode = () => 'on-request', captureHooks = null } = {}) {
  const tracker = createPasskeyStepTracker({ clock });
  // One per kind of page: the runtime's ('page') and each account's.
  // `reported` is the step the last reply reported, so the reply after it can
  // say the broker's passkey answered (the page has usually moved on by then).
  const lanes = new Map();
  const keyOf = identityId => (identityId === undefined ? 'page' : `identity:${identityId}`);
  const laneOf = identityId => {
    const key = keyOf(identityId);
    if (!lanes.has(key)) lanes.set(key, { environment: null, opening: null, reported: null });
    return lanes.get(key);
  };

  async function portOf(identityId, deadlineAtMs) {
    try {
      if (identityId === undefined) return getRuntime()?.passkeyPort?.() ?? null;
      return (await identityPort(identityId, { deadlineAtMs })) ?? null;
    } catch { return null; }
  }

  async function ensureOn(lane, port, deadlineAtMs) {
    if (personAtWindow(port)) return null;
    if (lane.environment && lane.environment.pageKey === port.pageKey && lane.environment.live()) {
      // Chrome drops the environment when any session on the page detaches;
      // put back here too (one cheap read when it stands).
      await lane.environment.rearm?.().catch(() => false);
      return lane.environment;
    }
    if (lane.opening?.pageKey === port.pageKey) return lane.opening.promise;
    const previous = lane.environment;
    lane.environment = null;
    if (previous) previous.dispose().catch(() => {});
    const promise = Promise.resolve().then(() => openEnvironment(port, { deadlineAtMs, clock }))
      .then(next => {
        if (next && lane.opening?.promise === promise) lane.environment = next;
        else if (next) next.dispose().catch(() => {});
        return lane.environment;
      }, error => {
        log(`passkey environment unavailable: ${String(error?.code ?? error?.message ?? error).slice(0, 80)}`);
        return null;
      })
      .finally(() => { if (lane.opening?.promise === promise) lane.opening = null; });
    lane.opening = { pageKey: port.pageKey, promise };
    return promise;
  }

  async function ensure({ deadlineAtMs = clock() + 1_500, identityId = undefined } = {}) {
    const port = await portOf(identityId, deadlineAtMs);
    if (!port) return null;
    return ensureOn(laneOf(identityId), port, deadlineAtMs);
  }

  // The kernel's word on this page's ceremonies, for the reply.
  function ceremonyFor(lane, port, sinceMs, step) {
    if (personAtWindow(port)) return { state: 'person' };
    const { environment } = lane;
    if (!environment || environment.pageKey !== port.pageKey || !environment.live()) return { state: 'unavailable' };
    // (PASSKEYREG01015: the broker's window ended by its timer and nothing armed since: said with when and for what.)
    // (Round 2, the verify's M1: only for a step of the SAME site and the same kind, and only for a short time after the
    // window ended; any other step, on this site or another, gets its ordinary needs: arming again could not answer it.)
    const ended = environment.ended;
    const endedHere = ended && typeof ended.at === 'number' && typeof ended.rpId === 'string'
      && (ended.kind === 'register') === (step.purpose === 'register')
      // (a registration was armed for its page's own host: another host, a subdomain too, is another site's step)
      && (ended.kind === 'register' ? hostOf(step.origin) === ended.rpId : rpIdMatches(ended.rpId, step.origin))
      && clock() - ended.at <= ENDED_NOTE_MS;
    if (environment.state !== 'armed' && endedHere) {
      const { matched, unexpected } = answersFor(environment, sinceMs, step.purpose, step.origin);
      if (!matched && !unexpected) return { state: 'ended', endedAt: environment.ended.at, endedKind: environment.ended.kind };
    }
    const { matched, unexpected } = answersFor(environment, sinceMs, step.purpose, step.origin);
    return { state: environment.state, rpId: environment.armedFor, answered: matched, ...(unexpected ? { unexpected } : {}) };
  }

  async function decorate(command, response, options = {}) {
    // (PASSKEYCAPTURE0108, review 2 C: an acting op this decorate did not get to observe is reported as an unseen act)
    const looked = { observed: false };
    try { return await decorateOnce(command, response, options, looked); }
    finally {
      const op = command?.op === 'identityPage' ? command.action : command?.op;
      if (capture && !looked.observed && passkeyReplyOp(command) && CAPTURE_ACTING_OPS.has(op)) {
        try { capture.acted({ lane: keyOf(command.identityId) }); } catch { /* records only */ }
      }
    }
  }
  async function decorateOnce(command, response, { deadlineAtMs = clock() + 1_000, documentKey = null } = {}, looked = { observed: false }) {
    if (!passkeyReplyOp(command) || !response || typeof response !== 'object' || Array.isArray(response)) return response;
    const identityId = command.identityId;
    const port = await portOf(identityId, deadlineAtMs);
    if (!port) return response;
    const lane = laneOf(identityId);
    // (a person at a visible window of this page: what they do there cannot be seen, so this lane's sign-in records end)
    if (capture && personAtWindow(port)) { try { capture.forgetLane(keyOf(identityId)); } catch { /* records only */ } }
    await ensureOn(lane, port, Math.min(deadlineAtMs, clock() + 1_500));
    let raw = null;
    // (while the broker's own sign-in is on record in this lane, the same read also says whether a password box is shown)
    const laneKey = keyOf(identityId), watching = capture?.watching(laneKey) === true;
    try { raw = await port.read(passkeyStepSurface, watching ? { password: true } : null, Math.min(deadlineAtMs, clock() + 800)); } catch { raw = null; }
    const pageStep = checkedPasskeyStep(raw);
    // 0.10.14 item 9: while the broker is armed to REGISTER for this page's site, the step IS a registration, whatever the
    // page's words read as (Stripe's "Add passkey" reads as a sign-in): the new credential then answers it.
    const registering = lane.environment?.pageKey === port.pageKey ? lane.environment.registeringFor ?? null : null;
    const step = pageStep && pageStep.purpose !== 'register' && typeof registering === 'string'
      && typeof pageStep.origin === 'string' && rpIdMatches(registering, pageStep.origin)
      ? Object.freeze({ ...pageStep, purpose: 'register' }) : pageStep;
    const documentValue = typeof documentKey === 'function' ? documentKey() : documentKey ?? '';
    const key = `${port.pageKey}|${documentValue}`;
    if (capture) {
      try { capture.observe({ lane: laneKey, op: command.op === 'identityPage' ? command.action : command.op, docKey: documentValue, page: checkedPasskeyPage(raw) }); looked.observed = true; }
      catch { /* the record only: never the reply */ }
    }
    if (step === null) {
      // The page no longer asks: the step the last reply reported ended. Said
      // once: succeeded when the broker's passkey answered that step's own
      // ceremony for its site; failed when the page made a credential during a
      // sign-in.
      const ended = lane.reported;
      lane.reported = null;
      if (ended && lane.environment) {
        const { matched, unexpected } = answersFor(lane.environment, ended.firstAtMs, ended.purpose, ended.origin);
        const since = Math.max(0, clock() - ended.firstAtMs);
        if (unexpected) return withFields(response, { challenge: { kind: 'passkey', purpose: ended.purpose, status: 'failed', reason: unexpected, since } });
        if (matched) return withFields(response, { challenge: { kind: 'passkey', purpose: ended.purpose, status: 'succeeded', since } });
      }
      return response;
    }
    // PASSKEYCAPTURE0108: a page offering to add a passkey, with the setting "automatic": the broker's own registration is
    // started here, within this reply's time (see apc-passkey-capture.mjs for when, and what is said when it is not).
    let captured = null;
    if (pageStep.purpose === 'register' && capture && captureHooks && typeof step.origin === 'string') {
      let mode = 'on-request';
      try { mode = captureMode(); } catch { mode = 'on-request'; }
      if (mode === 'automatic') {
        try {
          captured = await capture.offer({ lane: laneKey, origin: step.origin, deadlineAtMs,
            status: () => captureHooks.status(identityId),
            register: ({ entryId, abandoned, origin }) => captureHooks.register(identityId, entryId, abandoned, origin),
            savedHost: entryId => captureHooks.savedHost(entryId),
            cancel: transferSession => captureHooks.cancel?.(transferSession) });
        } catch { captured = null; }
      }
    }
    const seen = tracker.see(key);
    lane.reported = { firstAtMs: seen.firstAtMs, purpose: step.purpose, origin: step.origin };
    const fields = passkeyReplyFields(step, { ceremony: ceremonyFor(lane, port, seen.firstAtMs, step),
      sinceMs: clock() - seen.firstAtMs, handoff: handoff(step, { identityId }) });
    if (fields.challenge.status === 'succeeded') lane.reported = null;
    return withFields(response, captured ? { ...fields, ...captured } : fields);
  }

  return {
    ensure,
    // COLLECT32 (fix round 3): whether a virtual authenticator stands on the page (an environment open, or opening): while it
    // does, the engine can answer a ceremony with no op and no receipt. Creates nothing; never throws.
    attached: identityId => { try { const lane = lanes.get(keyOf(identityId)); return Boolean(lane && (lane.environment || lane.opening)); } catch { return true; } },
    decorate,
    replyOp: passkeyReplyOp,
    // One kind of page's environment (by default the runtime's: the local
    // handoff steps it aside); disposeAll, every one (the owner's shutdown).
    async dispose({ identityId = undefined } = {}) {
      const lane = lanes.get(keyOf(identityId));
      lanes.delete(keyOf(identityId));
      await lane?.environment?.dispose();
    },
    async disposeAll() {
      const current = [...lanes.values()].map(lane => lane.environment).filter(Boolean);
      lanes.clear();
      await Promise.allSettled(current.map(environment => environment.dispose()));
    },
  };
}
