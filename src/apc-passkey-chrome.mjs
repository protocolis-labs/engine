// Chrome's WebAuthn virtual environment on APC's own page (D-526).
//
// A headless session must never reach the person's own authenticator. On this
// Mac a headless Google Chrome reports a user-verifying platform authenticator
// (Touch ID / iCloud Keychain): measured 13 Oct 2026, Chrome 154,
// isUserVerifyingPlatformAuthenticatorAvailable() is true. A page's passkey
// ceremony in a session no one can see could therefore raise the operating
// system's biometric prompt. CDP's WebAuthn domain replaces every real
// authenticator of the page target, its frames included, with APC's own.
// Nothing runs in the page.
//
// The page's capability answers stay the host's own (D-526 review): what the
// host's Chrome answers is measured once per browser, on its first secure page
// and before the WebAuthn domain is first enabled there, in a world of APC's
// own on the page; the declined authenticators are then chosen to present as
// the host does:
//   a user-verifying platform authenticator reported (this Mac's Chrome):
//     one internal, user-verifying authenticator — the three answers
//     (isUserVerifyingPlatformAuthenticatorAvailable,
//     isConditionalMediationAvailable, getClientCapabilities) identical;
//   none reported (Chrome for Testing here, Chrome on Linux): roaming ones
//     only (usb and hybrid), user-verifying — the platform answer stays
//     false. Conditional mediation then reads false where the host reads true:
//     under a virtual environment Chrome answers it with the virtual platform
//     authenticator's presence (AuthenticatorCommonImpl, measured on Chrome
//     for Testing 148 across 22 authenticator configurations), so no virtual
//     environment keeps both answers on such a host, and no environment at all
//     leaves every ceremony waiting in a headless browser past the page's own
//     timeout (measured: over 199 s against a 3 s timeout).
// Every declined authenticator verifies users and refuses to: one that cannot
// verify lets a registration that does not ask for verification succeed on
// presence alone (measured). A ceremony meant only for a kind of
// authenticator not standing (a registration asking for the other
// attachment, a sign-in listing only transports none of them has) is not
// answered at once: it ends at the page's own timeout (measured, every such
// case on both sets), as on a person's browser with no such authenticator.
// Until the first secure page of a browser is measured no environment opens
// (nothing on a page that is not a secure context can hold a ceremony); the
// owner opens it at its next op there.
//
// A ceremony is answered at once, never held: Chrome consults presence when a
// request arrives, and a request that waited on presence cannot be answered or
// cancelled later from here (measured: neither setAutomaticPresenceSimulation,
// removeVirtualAuthenticator nor WebAuthn.disable ends it; it waits for the
// page's own timeout). So the page's state is set BEFORE its ceremony:
//   declined  (the default) presence given, user verification refused, no
//             credential: every ceremony ends at once with NotAllowedError and
//             the page shows its other ways in (D-526 piece 1: no hang). A
//             conditional (autofill) request ends too, where a real browser
//             with no passkey for the site would leave it pending — the one
//             difference from a person's browser, and the price of no hang;
//   armed     the declined authenticators leave and one internal,
//             user-verifying authenticator stands for one window, the broker's
//             credential for one relying party on it and user verification
//             given (D-526 piece 3, apc-passkey-broker.mjs): the page's next
//             ceremony for that relying party succeeds; at disarm the
//             credential is shown gone and the declined authenticators stand
//             again (only one authenticator stands while armed: with a
//             declined one beside it, the sign-in ends with NotAllowedError —
//             measured, every time).
// A person at a visible window gets no environment (apc-passkey-owner.mjs
// decides): the person's own authenticator answers there.
//
// Chrome turns the environment off for the page whenever any DevTools session
// on it detaches (measured: the runtime's short-lived history read did it;
// 2-5 ms after a verification too), never when another page's does.
// The environment therefore checks itself (alive) and puts itself back
// (rearm) — after every session on its page the runtime closes (the port's
// afterDetach) and before and after every page op (apc-passkey-owner.mjs) —
// with the state it had, an armed credential included. A detach while a
// re-arm runs gets one more check after it.
//
// Private keys reach this module only to be handed to the browser for one
// armed window (WebAuthn.addCredential) and are dropped with it; the
// credentialAdded event of a registration goes to its listener and is never
// retained here.
//
// Arming and disarming are transactional and verified (D-526 review): a window
// counts as armed only once every step succeeded, and a failed step rolls the
// authenticator back; disarm reads the browser afterwards (getCredentials, up
// to three tries) and, when the key cannot be shown gone, turns the WebAuthn
// domain off for the page (Chrome drops the virtual authenticator with its
// credentials) and the environment stands `stuck`: it arms nothing more and
// the owner opens a fresh one. The same holds when the window's authenticator
// cannot be taken away again after its key was shown gone.
import { randomUUID } from 'node:crypto';

// The armed window's authenticator; on a host whose Chrome reports a
// user-verifying platform authenticator, the declined one too.
export const PASSKEY_AUTHENTICATOR_OPTIONS = Object.freeze({
  protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal',
  hasResidentKey: true, hasUserVerification: true, isUserVerified: false,
  automaticPresenceSimulation: true,
});
const ROAMING_BASELINE = Object.freeze(['usb', 'hybrid']
  .map(transport => Object.freeze({ ...PASSKEY_AUTHENTICATOR_OPTIONS, transport })));
// The declined authenticators for what the host's Chrome answers ({ uvpaa,
// conditional }, below).
export function passkeyBaselineOptions(host) {
  return host?.uvpaa === true ? Object.freeze([PASSKEY_AUTHENTICATOR_OPTIONS]) : ROAMING_BASELINE;
}

// What the host's own Chrome answers, once per browser (`port.browserKey`, an
// object the runtime keeps per browser): read in a world of APC's own on the
// page, never the page's; null where the page is not a secure context.
const hostAnswersByBrowser = new WeakMap();
const HOST_ANSWERS = `(async () => {
  if (globalThis.isSecureContext !== true || typeof PublicKeyCredential !== 'function') return null;
  const uvpaa = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  const conditional = typeof PublicKeyCredential.isConditionalMediationAvailable === 'function'
    ? await PublicKeyCredential.isConditionalMediationAvailable() : false;
  return { uvpaa: uvpaa === true, conditional: conditional === true };
})()`;
async function measureHost(send, deadline) {
  const { frameTree } = await send('Page.getFrameTree', {}, deadline);
  const { executionContextId } = await send('Page.createIsolatedWorld', { frameId: frameTree?.frame?.id,
    worldName: `apc-passkey-${randomUUID()}`, grantUniveralAccess: false }, deadline);
  const reply = await send('Runtime.evaluate', { expression: HOST_ANSWERS, contextId: executionContextId,
    awaitPromise: true, returnByValue: true, silent: true }, deadline);
  const value = reply?.result?.value;
  return value !== null && typeof value === 'object' && typeof value.uvpaa === 'boolean'
    ? Object.freeze({ uvpaa: value.uvpaa, conditional: value.conditional === true }) : null;
}

const bounded = async (work, deadlineAtMs, what) => {
  let timer = null;
  const pending = Promise.resolve().then(work);
  pending.catch(() => {});
  try {
    return await Promise.race([pending, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`${what} timed out`), { code: 'passkey_environment_timeout' })),
        Math.max(1, deadlineAtMs - Date.now()));
    })]);
  } finally { clearTimeout(timer); }
};

// One environment per page. `port` is the runtime's passkeyPort(). Resolves to
// null when the page cannot carry one (no CDP, a page gone, no secure page yet
// to measure the host's answers on). Whether a person is at a visible window
// (no environment then) is the caller's to decide.
export async function openChromePasskeyEnvironment(port, { deadlineAtMs = Date.now() + 3_000, clock = Date.now } = {}) {
  if (!port || typeof port.openSession !== 'function') return null;
  const session = await bounded(() => port.openSession(), deadlineAtMs, 'passkey session');
  const send = (method, params, deadline = clock() + 2_000, beforeRelease) => bounded(() => {
    beforeRelease?.();
    return session.send(method, params);
  }, deadline, method);
  const browserKey = port.browserKey !== null && typeof port.browserKey === 'object' ? port.browserKey : null;
  let host = browserKey === null ? null : hostAnswersByBrowser.get(browserKey) ?? null;
  if (host === null) {
    host = await measureHost(send, deadlineAtMs).catch(() => null);
    if (host === null) {
      await Promise.resolve().then(() => session.detach?.()).catch(() => {});
      return null;
    }
    if (browserKey !== null) hostAnswersByBrowser.set(browserKey, host);
  }
  const baseline = passkeyBaselineOptions(host);
  // The authenticators standing now: the declined ones, or the window's one.
  let authenticators = [];
  let state = 'declined';
  let disposed = false;
  // The armed credential, kept only while armed: Chrome may drop the
  // environment mid-window, and the credential goes back with it.
  let armed = null;
  let lastRegisterArm = null; // 0.10.14 item 9: the last arm that was a registration ({rpId, atMs}), cleared by a sign-in arm
  const add = async (options, deadline = clock() + 2_000) => {
    const { authenticatorId } = await send('WebAuthn.addVirtualAuthenticator', { options: { ...options } }, deadline);
    authenticators.push(authenticatorId);
    return authenticatorId;
  };
  // The environment as it should stand: enabled, the state's authenticators,
  // the armed credential and user verification if any.
  async function install(deadline) {
    await send('WebAuthn.enable', { enableUI: false }, deadline);
    authenticators = [];
    if (armed === null) {
      for (const options of baseline) await add(options, deadline);
      return;
    }
    const authenticatorId = await add(PASSKEY_AUTHENTICATOR_OPTIONS, deadline);
    if (!armed.register) await send('WebAuthn.addCredential', { authenticatorId, credential: { ...armed.credential } }, deadline, armed.beforeRelease);
    await send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true }, deadline, armed.register ? armed.beforeRelease : undefined);
  }
  try {
    await install(deadlineAtMs);
  } catch (error) {
    await Promise.resolve().then(() => session.detach?.()).catch(() => {});
    throw error;
  }
  // What the authenticator answered, newest last, bounded: the time, the
  // relying party, and the kind. Never a key, never a credential id's bytes.
  const answered = [];
  const listeners = new Set();
  const note = kind => payload => {
    const credential = payload?.credential ?? {};
    const row = Object.freeze({ kind, atMs: clock(), rpId: typeof credential.rpId === 'string' ? credential.rpId : null });
    answered.push(row);
    while (answered.length > 32) answered.shift();
    for (const listener of listeners) {
      try { listener(kind, payload); } catch { /* a listener never breaks the environment */ }
    }
  };
  session.on?.('WebAuthn.credentialAsserted', note('asserted'));
  session.on?.('WebAuthn.credentialAdded', note('added'));
  const presence = (authenticatorId, enabled) => send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled });
  const verified = (authenticatorId, isUserVerified) => send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified });
  let stuck = false;
  const live = () => !disposed && !stuck && (typeof port.current !== 'function' || port.current());
  // Whether Chrome still holds the environment (a cheap read of an
  // authenticator; an environment Chrome dropped refuses it).
  async function alive() {
    if (!live() || authenticators.length === 0) return false;
    try { await send('WebAuthn.getCredentials', { authenticatorId: authenticators[0] }); return true; } catch { return false; }
  }
  // One re-arm at a time; a detach while one runs (which may drop what it
  // just put back) gets one more check after it, so the last word is read
  // after the last detach.
  let rearming = null;
  let again = false;
  async function rearm() {
    if (!live()) return false;
    if (rearming) { again = true; return rearming; }
    rearming = (async () => {
      let put = false;
      do {
        again = false;
        if (!(await alive())) { await install(clock() + 2_000); put = true; }
      } while (again && live());
      return put;
    })().catch(async error => {
      if (['broker_site_locked', 'broker_entry_absent', 'broker_locked'].includes(error?.code)) {
        // A revoked broker release cannot survive as a cached replay window.
        armed = null;
        if (!(await settleDeclined())) await stick();
        else if (await standDeclined()) state = 'declined';
      }
      return false;
    }).finally(() => { rearming = null; });
    return rearming;
  }
  const unwatch = typeof port.afterDetach === 'function' ? port.afterDetach(() => rearm()) : () => {};

  // The authenticators standing now leave; these stand instead.
  async function standing(list) {
    for (const authenticatorId of [...authenticators]) {
      await send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
      authenticators = authenticators.filter(other => other !== authenticatorId);
    }
    for (const options of list) await add(options);
  }
  // Every authenticator standing holds no credential and refuses user
  // verification: tried up to three times, read back from the browser each time.
  async function settleDeclined() {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        let held = 0;
        for (const authenticatorId of authenticators) {
          await send('WebAuthn.clearCredentials', { authenticatorId });
          await verified(authenticatorId, false).catch(() => {});
          const { credentials = [] } = await send('WebAuthn.getCredentials', { authenticatorId });
          held += credentials.length;
        }
        if (held === 0) return true;
      } catch { /* the next try reads again */ }
    }
    return false;
  }
  // The key could not be shown gone, or the window's authenticator could not
  // be taken away: the domain goes off for the page (Chrome drops the virtual
  // authenticators, their credentials with them) and this environment arms
  // nothing more.
  async function stick() {
    stuck = true;
    state = 'stuck';
    await Promise.resolve().then(() => session.send('WebAuthn.disable')).catch(() => {});
  }
  // The declined authenticators stand again (up to three tries), or the
  // environment sticks.
  async function standDeclined() {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try { await standing(baseline); return true; } catch { /* again */ }
    }
    await stick();
    return false;
  }

  const environment = {
    pageKey: port.pageKey,
    kernel: 'chrome',
    get state() { return disposed ? 'off' : state; },
    get armedFor() { return armed?.rpId ?? null; },
    // 0.10.14 item 9: the relying party the broker is armed to REGISTER a passkey for, or null (armed to sign in, or not).
    // Once that registration made its credential the broker disarms at once; the step that made it is still a registration
    // for its replies, so the last register arm counts while the credential it made is recent (30 s).
    get registeringFor() {
      if (armed?.register === true) return armed.rpId ?? null;
      if (armed !== null || lastRegisterArm === null) return null;
      const since = clock() - 30_000;
      return answered.some(row => row.kind === 'added' && row.rpId === lastRegisterArm.rpId && row.atMs >= Math.max(since, lastRegisterArm.atMs))
        ? lastRegisterArm.rpId : null;
    },
    live,
    alive,
    rearm,
    // Ceremonies answered since a time (ms), optionally for one relying party.
    answeredSince(sinceMs, { kind = null, rpId = null } = {}) {
      return answered.filter(row => row.atMs >= sinceMs && (kind === null || row.kind === kind)
        && (rpId === null || row.rpId === rpId));
    },
    onCredential(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    // Every ceremony on the page ends at once: no credential is on an
    // authenticator and user verification is refused (the default state).
    async decline() {
      if (!live()) return false;
      if (armed !== null) return environment.disarm();
      for (const authenticatorId of authenticators) {
        await verified(authenticatorId, false);
        await presence(authenticatorId, true);
      }
      state = 'declined';
      return true;
    },
    // The broker's credential for one relying party, for one window, on the
    // window's own authenticator. The private key is handed to the browser
    // here; this module keeps it only while armed (to put it back if Chrome
    // drops the environment) and lets it go at disarm.
    async arm({ rpId, credentialId, privateKey, userHandle = undefined, signCount = 0, register = false }, { beforeRelease } = {}) {
      if (!live()) return false;
      const credential = register ? null : { credentialId, isResidentCredential: true, rpId, privateKey,
        ...(userHandle ? { userHandle } : {}), signCount };
      try {
        await standing([PASSKEY_AUTHENTICATOR_OPTIONS]);
        const [authenticatorId] = authenticators;
        if (!register) await send('WebAuthn.addCredential', { authenticatorId, credential }, undefined, beforeRelease);
        if (register) await send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true }, undefined, beforeRelease);
        else await verified(authenticatorId, true);
        await presence(authenticatorId, true);
      } catch (error) {
        // Nothing of the window stays: the credential goes and user
        // verification is refused again, read back from the browser; then the
        // declined authenticators stand again.
        if (!(await settleDeclined())) await stick();
        else await standDeclined();
        throw error;
      }
      armed = { rpId, register, credential, beforeRelease };
      lastRegisterArm = register ? { rpId, atMs: clock() } : null; // 0.10.14 item 9
      state = 'armed';
      return true;
    },
    // The credential leaves the browser, read back to be sure, and the
    // declined authenticators stand again (a second ceremony is a new
    // release). False when the key could not be shown gone (the environment
    // is stuck: see above).
    async disarm() {
      if (disposed) return false;
      armed = null;
      if (stuck) return false;
      if (!(await settleDeclined())) { await stick(); return false; }
      if (await standDeclined()) state = 'declined';
      return true;
    },
    // What the browser's authenticators hold now (a sign count after an
    // assertion; nothing after disarm), read from the browser. Never logged.
    async credentials() {
      if (disposed) return [];
      const rows = [];
      for (const authenticatorId of authenticators) {
        const { credentials = [] } = await send('WebAuthn.getCredentials', { authenticatorId });
        rows.push(...credentials);
      }
      return rows;
    },
    async dispose() {
      if (disposed) return;
      disposed = true;
      armed = null;
      listeners.clear();
      unwatch();
      await Promise.resolve().then(() => session.send('WebAuthn.disable')).catch(() => {});
      await Promise.resolve().then(() => session.detach?.()).catch(() => {});
    },
  };
  return environment;
}
