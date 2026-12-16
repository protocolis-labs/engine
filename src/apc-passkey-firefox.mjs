// The Firefox lane's WebAuthn environment (D-526): the same interface as
// Chrome's (apc-passkey-chrome.mjs), so the passkey steps and the broker's
// passkey do not care which engine a page runs on.
//
// Measured in the lane's own Camoufox 152, headless (the main session's probes,
// Project Support/delivery-2026-10-02/passkey-broker-2026-10-13/
// firefox-marionette-probes): with the lane's launch prefs selecting Firefox's
// software token (security.webauth.webauthn_enable_softtoken true, usbtoken
// false), a page's passkey request with NO authenticator attached ends at once
// with NotAllowedError (1 ms) — that is `declined`, the default, and it needs no
// connection at all; nothing reaches the operating system. Arming attaches one
// internal, user-verifying virtual authenticator through Marionette's W3C
// commands (browser-wide, nsIWebAuthnService) with the broker's credential
// for one ceremony window. Marionette sends no events, so the window polls
// WebAuthn:GetCredentials (~150 ms): a sign count that rose is an assertion, a
// new credential is a registration — handed to the listener exactly as
// Chrome's CDP events are (base64), then the authenticator is removed.
//
// Firefox's software token signs ES256 only; a key of another algorithm is
// refused with broker_passkey_algorithm_unsupported before anything is sent.
//
// Arming and disarming are transactional and verified (D-526 review): a window
// counts as armed only once its authenticator, credential and verification are
// in place, and a failed step removes the authenticator again; disarm removes
// the authenticator and reads the browser back (a dropped connection is opened
// again; three tries, then every credential and the authenticator once more).
// A key that cannot be shown gone taints the browser: the lane closes it (the
// key goes with the process) and its owner launches a new one.
// Key material reaches this module only for the armed window, and is never
// logged or kept after it.
import { createPrivateKey } from 'node:crypto';

export const FIREFOX_AUTHENTICATOR_OPTIONS = Object.freeze({
  protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
  isUserConsenting: true, isUserVerified: true,
});
export const FIREFOX_POLL_MS = 150;

const toUrl = value => `${value ?? ''}`.replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '');
const toStd = value => {
  const text = `${value ?? ''}`.replace(/-/gu, '+').replace(/_/gu, '/');
  return text + '='.repeat((4 - (text.length % 4)) % 4);
};
const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };

// The key's algorithm, read from its PKCS#8 bytes (never shown anywhere).
export function passkeyKeyAlgorithm(privateKeyBase64) {
  try {
    const key = createPrivateKey({ key: Buffer.from(toStd(privateKeyBase64), 'base64'), format: 'der', type: 'pkcs8' });
    if (key.asymmetricKeyType === 'ec') return key.asymmetricKeyDetails?.namedCurve === 'prime256v1' ? 'ES256' : 'EC';
    if (key.asymmetricKeyType === 'ed25519') return 'EdDSA';
    if (key.asymmetricKeyType === 'rsa') return 'RS256';
    return key.asymmetricKeyType ?? 'unknown';
  } catch { return 'unknown'; }
}

// One environment per Firefox browser (its authenticator is browser-wide).
// `port` is the lane's passkey port: { pageKey, headless, openSession() →
// a Marionette client with its session (apc-marionette-client.mjs), current(),
// read(fn, arg, deadlineAtMs) }.
export async function openFirefoxPasskeyEnvironment(port, { clock = Date.now, pollMs = FIREFOX_POLL_MS,
  setTimer = setInterval, clearTimer = clearInterval } = {}) {
  if (!port || typeof port.openSession !== 'function') return null;
  let client = await port.openSession();
  let state = 'declined';
  let disposed = false;
  let tainted = false;
  // The last authenticator this environment attached: what credentials() reads.
  let lastAuthenticatorId = null;
  let armed = null; // { rpId, register, credential (Marionette shape), authenticatorId, baseline, poll }
  const answered = [];
  const listeners = new Set();
  const live = () => !disposed && !tainted && (typeof port.current !== 'function' || port.current());
  const send = (name, params) => client.send(name, params);

  function emit(kind, credential) {
    answered.push(Object.freeze({ kind, atMs: clock(), rpId: typeof credential.rpId === 'string' ? credential.rpId : null }));
    while (answered.length > 32) answered.shift();
    const payload = { credential: { rpId: credential.rpId, credentialId: toStd(credential.credentialId),
      ...(kind === 'added' ? { privateKey: toStd(credential.privateKey) } : {}),
      ...(credential.userHandle ? { userHandle: toStd(credential.userHandle) } : {}),
      signCount: Number.isSafeInteger(credential.signCount) ? credential.signCount : 0,
      isResidentCredential: credential.isResidentCredential !== false } };
    for (const listener of listeners) {
      try { listener(kind, payload); } catch { /* a listener never breaks the environment */ }
    }
  }

  // The window's watch: what the authenticator holds now, against what it held
  // when armed. Stops at the first answer.
  async function watch(window) {
    if (window.busy || armed !== window) return;
    window.busy = true;
    try {
      const { value: held = [] } = await send('WebAuthn:GetCredentials', { authenticatorId: window.authenticatorId });
      if (armed !== window) return;
      // A new credential is a registration (expected in a register window,
      // unexpected in a sign-in window: the listener disarms); a risen sign
      // count on the armed credential is the sign-in's assertion.
      const made = held.find(row => !window.baseline.has(row.credentialId));
      const used = window.register ? null : held.find(row => row.credentialId === window.credential.credentialId
        && Number.isSafeInteger(row.signCount) && row.signCount > window.credential.signCount);
      if (made) { clearTimer(window.poll); window.poll = null; emit('added', made); }
      else if (used) { clearTimer(window.poll); window.poll = null; emit('asserted', used); }
    } catch { /* the next tick looks again; disarm ends the window */ }
    finally { window.busy = false; }
  }

  async function attach(window) {
    const { value: authenticatorId } = await send('WebAuthn:AddVirtualAuthenticator', { ...FIREFOX_AUTHENTICATOR_OPTIONS });
    window.authenticatorId = authenticatorId;
    lastAuthenticatorId = authenticatorId;
    if (!window.register) {
      await send('WebAuthn:AddCredential', { authenticatorId, credentials: { ...window.credential } });
    }
    await send('WebAuthn:SetUserVerified', { authenticatorId, isUserVerified: true });
    const { value: held = [] } = await send('WebAuthn:GetCredentials', { authenticatorId });
    window.baseline = new Set(held.map(row => row.credentialId));
  }

  const reconnect = async () => { if (client.closed === true) client = await port.openSession(); };
  // An authenticator Marionette no longer knows is gone; a connection that
  // fails proves nothing.
  async function gone(authenticatorId) {
    try { await send('WebAuthn:GetCredentials', { authenticatorId }); return false; }
    catch (error) { return error?.code === 'marionette_command_failed'; }
  }
  async function removeAuthenticator(authenticatorId) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        await reconnect();
        await send('WebAuthn:RemoveVirtualAuthenticator', { authenticatorId }).catch(() => {});
        if (await gone(authenticatorId)) return true;
      } catch { /* the next try opens the connection again */ }
    }
    try {
      await reconnect();
      await send('WebAuthn:RemoveAllCredentials', { authenticatorId }).catch(() => {});
      await send('WebAuthn:RemoveVirtualAuthenticator', { authenticatorId }).catch(() => {});
      return await gone(authenticatorId);
    } catch { return false; }
  }
  // The key could not be shown gone: the browser is tainted, and the lane closes it.
  async function taint() {
    tainted = true;
    state = 'tainted';
    await Promise.resolve().then(() => port.taint?.('passkey_credential_not_removed')).catch(() => {});
  }

  const environment = {
    pageKey: port.pageKey,
    kernel: 'firefox',
    get state() { return disposed ? 'off' : state; },
    get armedFor() { return armed?.rpId ?? null; },
    live,
    async alive() { return live() && client.closed !== true; },
    // A dropped connection is opened again; an armed window gets its
    // authenticator back (the browser removed nothing on its own).
    async rearm() {
      if (!live() || client.closed !== true) return false;
      client = await port.openSession();
      // The authenticator is browser-wide: it is still there unless the browser
      // removed it; attached again only then.
      if (armed !== null && await gone(armed.authenticatorId)) await attach(armed);
      return true;
    },
    answeredSince(sinceMs, { kind = null, rpId = null } = {}) {
      return answered.filter(row => row.atMs >= sinceMs && (kind === null || row.kind === kind)
        && (rpId === null || row.rpId === rpId));
    },
    onCredential(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    // No authenticator attached: every ceremony ends at once (the lane's prefs).
    async decline() {
      if (!live()) return false;
      if (armed !== null) return environment.disarm();
      state = 'declined';
      return true;
    },
    async arm({ rpId, credentialId, privateKey, userHandle = undefined, signCount = 0, register = false }) {
      if (!live()) return false;
      if (!register) {
        const algorithm = passkeyKeyAlgorithm(privateKey);
        if (algorithm !== 'ES256') {
          fail('broker_passkey_algorithm_unsupported', `this passkey is ${algorithm}; the Firefox lane's authenticator signs ES256 only`);
        }
      }
      if (armed !== null && !(await environment.disarm())) return false;
      const window = { rpId, register,
        credential: register ? null : { credentialId: toUrl(credentialId), isResidentCredential: true, rpId,
          privateKey: toUrl(privateKey), ...(userHandle ? { userHandle: toUrl(userHandle) } : {}),
          signCount: Number.isSafeInteger(signCount) ? signCount : 0 },
        authenticatorId: null, baseline: new Set(), poll: null, busy: false };
      try {
        await attach(window);
      } catch (error) {
        // Nothing of the window stays: its authenticator is removed, read back.
        if (window.authenticatorId && !(await removeAuthenticator(window.authenticatorId))) await taint();
        window.credential = null;
        throw error;
      }
      armed = window;
      window.poll = setTimer(() => { void watch(window); }, pollMs);
      state = 'armed';
      return true;
    },
    // The authenticator, and the credential with it, leave the browser, read
    // back. False when that cannot be shown: the browser is tainted (closed).
    async disarm() {
      if (disposed && armed === null) return false;
      const window = armed;
      armed = null;
      if (!tainted) state = 'declined';
      if (!window) return !tainted;
      if (window.poll) clearTimer(window.poll);
      window.credential = null;
      if (!window.authenticatorId || await removeAuthenticator(window.authenticatorId)) return true;
      await taint();
      return false;
    },
    // What the browser holds on the last authenticator this environment
    // attached, read from the browser (an authenticator already removed holds
    // nothing). Never logged.
    async credentials() {
      const authenticatorId = armed?.authenticatorId ?? lastAuthenticatorId;
      if (disposed || !authenticatorId) return [];
      await reconnect();
      try {
        const { value: held = [] } = await send('WebAuthn:GetCredentials', { authenticatorId });
        return held;
      } catch (error) {
        if (error?.code === 'marionette_command_failed') return [];
        throw error;
      }
    },
    async dispose() {
      if (disposed) return;
      await environment.disarm().catch(() => {});
      disposed = true;
      listeners.clear();
      await Promise.resolve().then(() => client.send('WebDriver:DeleteSession', {})).catch(() => {});
      client.close();
    },
  };
  return environment;
}
