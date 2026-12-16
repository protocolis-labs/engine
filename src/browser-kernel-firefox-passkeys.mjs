// What a headless launch of the Firefox lane adds (D-526), installed into the
// lane's default launcher (browser-kernel-firefox-lane.mjs) — a window a person
// sits at (the broker's sign-in window) launches exactly as before.
//
// Passkeys (measured in the lane's own Camoufox 152, headless; the main
// session's probes: Project Support/delivery-2026-10-02/passkey-broker-2026-10-13/
// firefox-marionette-probes, and probe-marionette-guard.mjs beside them):
//   - Firefox's software token answers a page's WebAuthn request
//     (security.webauth.webauthn_enable_softtoken, usbtoken off): with no
//     authenticator attached a request ends at once with NotAllowedError (1 ms),
//     so a page never waits on the operating system's own passkey service
//     (without these prefs it went there and timed out);
//   - Marionette runs on a port of its own, so the broker's passkey can attach
//     a virtual authenticator for one ceremony (apc-passkey-firefox.mjs) —
//     Juggler, the lane's own protocol, has no WebAuthn command. It is started by
//     environment (MOZ_MARIONETTE), its port in the one variable it reads
//     before it listens (a user pref arrives after; a port it cannot bind
//     makes Firefox quit). navigator.webdriver stays false (Camoufox masks it);
//   - Marionette applies its "recommended" automation prefs at start; the ones a
//     page or the network can feel are put back by the launch's own prefs
//     (probe-marionette-prefs-delta.mjs);
//   - the lane holds Marionette's one session from launch to close: Marionette
//     closes every other connection before its hello while a session is held
//     (measured), so no other local client drives the browser through the port.
//     The passkey environment borrows that session and never ends it.
// APC_FIREFOX_PASSKEYS=off (exactly) launches without any of it (comparison arms).
//
// Muted: a headless browser has no one listening, and a page's sound would
// play on the host's speakers (media.volume_scale 0.0).
import { createServer } from 'node:net';
import { connectMarionette } from './apc-marionette-client.mjs';

export const FIREFOX_PASSKEY_PREFS = Object.freeze({
  'security.webauth.webauthn_enable_softtoken': true,
  'security.webauth.webauthn_enable_usbtoken': false,
});
export const FIREFOX_MARIONETTE_RESTORED_PREFS = Object.freeze({
  'dom.permissions.testing.enabled': false,
  'dom.successive_dialog_time_limit': 3,
  'dom.navigation.navigationRateLimit.count': 200,
  'mousewheel.allow_scrolling_more_than_one_page': false,
  'browser.http.blank_page_with_error_response.enabled': false,
  'privacy.trackingprotection.pbmode.enabled': true,
  'security.remote_settings.intermediates.enabled': true,
  'services.settings.server': 'https://firefox.settings.services.mozilla.com/v1',
});
export const FIREFOX_MUTED_PREFS = Object.freeze({ 'media.volume_scale': '0.0' });
// A browser that starts slowly (a loaded host, a first page that hangs) opens
// Marionette late: measured over 20 s under load. The claim keeps asking every
// 25 ms for up to two minutes; the launch waits for the hold up to 5 s.
export const MARIONETTE_CLAIM_MS = 120_000;
export const MARIONETTE_CLAIM_RETRY_MS = 25;
export const MARIONETTE_HOLD_WAIT_MS = 5_000;
const READ_MS = 1_000;

const log = line => { try { process.stderr.write(`${line}\n`); } catch { /* a log line never fails a launch */ } };

export function freeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

export const marionetteEnvironment = port => Object.freeze({
  MOZ_MARIONETTE: '1',
  MOZ_MARIONETTE_PREF_STATE_ACROSS_RESTARTS: JSON.stringify({ 'marionette.port': port }),
});

// Each headless browser (or persistent context) the lane launched: its port and
// the session the lane holds on it.
const marionetteSessions = new WeakMap();

// The claim starts at launch, before the browser, any context or any page
// exists, asking every 25 ms (up to two minutes) until Marionette answers; the
// launch returns once the session request reached Marionette (bounded:
// MARIONETTE_HOLD_WAIT_MS), so no page op runs on the browser before the guard
// is up. From that request on, Marionette closes every other connection before
// its hello (its rule: one connection with a session); until then the port is a
// loopback TCP port any local process can reach (other users included). The
// session itself answers once the browser has its first page (measured: a
// plain launch with no page holds NewSession until one exists). A claim that
// gives up is made again when the passkey environment asks for the session.
function startHold(port, { connect = connectMarionette, claimMs = MARIONETTE_CLAIM_MS, retryMs = MARIONETTE_CLAIM_RETRY_MS } = {}) {
  const held = { port, client: null, claiming: null, stopped: false, tainted: false, controller: new AbortController() };
  // The guard is up once the session request reached Marionette (it refuses every
  // other connection from then on); the session itself answers once the browser
  // has its first page.
  let guarded;
  held.guarded = new Promise(resolve => { guarded = resolve; });
  held.claim = () => {
    held.claiming ??= connect({ port, deadlineAtMs: Date.now() + claimMs, retryMs, signal: held.controller.signal,
      onRequested: () => guarded(true) })
      .then(client => {
        if (held.stopped) { client.close(); return null; }
        held.client = client;
        return client;
      }, error => {
        // Fixed words from the client (its code and the last cause): no value.
        if (!held.stopped) log(`APC Firefox passkeys not ready for this browser: ${`${error?.message ?? error?.code ?? 'Marionette unreachable'}`.slice(0, 120)}`);
        return null;
      })
      .finally(() => { held.claiming = null; });
    return held.claiming;
  };
  held.stop = () => {
    held.stopped = true;
    held.controller.abort();
    held.client?.close();
    held.client = null;
  };
  // The launched browser (or persistent context): its close stops the hold; the
  // launch waits for the hold, bounded.
  held.attach = async (owner, { waitMs = MARIONETTE_HOLD_WAIT_MS } = {}) => {
    if (!owner) { held.stop(); return; }
    // A Browser says 'disconnected'; a persistent BrowserContext says 'close'.
    try { owner.once?.(typeof owner.isConnected === 'function' ? 'disconnected' : 'close', held.stop); } catch { /* no events */ }
    marionetteSessions.set(owner, held);
    if (held.client !== null || held.stopped || waitMs <= 0) return;
    let timer = null;
    await Promise.race([held.guarded, held.claiming ?? held.claim(), new Promise(resolve => { timer = setTimeout(resolve, waitMs); })])
      .finally(() => clearTimeout(timer));
  };
  void held.claim();
  return held;
}

// A browser this lane launched, held from now (tests; the launch uses startHold).
export function holdMarionette(owner, port, options = {}) {
  const held = startHold(port, options);
  void held.attach(owner, { waitMs: 0 });
  return held;
}

// The held session, lent: ending it would open the port to any client.
const borrowedSession = client => Object.freeze({
  get closed() { return client.closed; },
  get hello() { return client.hello; },
  send: (name, params, options) => (name === 'WebDriver:DeleteSession' ? Promise.resolve({ value: null })
    : client.send(name, params, options)),
  close() {},
});

/** The Marionette port of a browser or persistent context the lane launched headless, or null. */
export function firefoxMarionettePort(owner) {
  return (owner && marionetteSessions.get(owner)?.port) ?? null;
}

function bounded(work, deadlineAtMs) {
  const settled = Promise.resolve(work);
  settled.catch(() => {});
  const remaining = (Number.isFinite(deadlineAtMs) ? deadlineAtMs : Date.now() + READ_MS) - Date.now();
  if (remaining <= 0) return Promise.resolve(null);
  let timer = null;
  const expired = new Promise(resolve => { timer = setTimeout(() => resolve(null), remaining); });
  return Promise.race([settled, expired]).catch(() => null).finally(() => clearTimeout(timer));
}

/**
 * What the passkey environment needs of a Firefox browser (the shape of the
 * Chrome runtime's passkeyPort): an opaque key (the browser: its authenticator
 * is browser-wide), headless, the lane's Marionette session, whether the page
 * is still there, and one bounded read of a page function. null for a browser
 * the lane did not launch headless, or one already gone.
 */
export function firefoxPasskeyPort(owner, page = null) {
  const held = owner ? marionetteSessions.get(owner) : undefined;
  if (!held || held.stopped) return null;
  return Object.freeze({
    pageKey: `firefox:${held.port}`,
    kernel: 'firefox',
    headless: true,
    openSession: async () => {
      const client = held.client !== null && held.client.closed !== true ? held.client : await held.claim();
      if (!client) throw Object.assign(new Error('this browser has no Marionette session'), { code: 'marionette_unavailable' });
      return borrowedSession(client);
    },
    // Whether the session is held now (no wait), and the claim kept going in
    // the background for a caller that does not wait for it (D-526 review).
    ready: () => held.client !== null && held.client.closed !== true,
    prepare: () => { if (held.client === null || held.client.closed === true) void held.claim(); },
    current: () => !held.stopped && held.tainted !== true && (page === null || page.isClosed?.() !== true),
    // A passkey credential the environment could not show gone (D-526 review):
    // the browser is closed (the key goes with the process); its owner — the
    // warm kernel, the identity kernel — launches a new one at its next op.
    taint: async reason => {
      if (held.tainted) return;
      held.tainted = true;
      log(`APC Firefox: closing this browser (${`${reason ?? 'tainted'}`.slice(0, 60)}): a passkey credential could not be shown removed`);
      await bounded(Promise.resolve().then(() => owner.close?.()), Date.now() + 10_000);
    },
    read: async (fn, arg, deadlineAtMs) => {
      if (page === null || page.isClosed?.() === true) return null;
      return bounded(Promise.resolve().then(() => page.evaluate(fn, arg ?? null)), deadlineAtMs);
    },
    afterDetach: () => () => {},
  });
}

// The lane's default launcher asks before each headless launch: the
// environment and prefs to add, what to do with the browser it got (the launch
// awaits it: the session is held before any page op), and what to do when the
// launch failed (the claim stops).
export async function headlessLaunchAdditions({ env = process.env, holdWaitMs = MARIONETTE_HOLD_WAIT_MS } = {}) {
  const port = env.APC_FIREFOX_PASSKEYS === 'off' ? null : await freeLoopbackPort();
  // The claim starts now: before the browser, any context or any page exists.
  const held = port === null ? null : startHold(port);
  return Object.freeze({
    env: port === null ? {} : marionetteEnvironment(port),
    prefs: Object.freeze({ ...FIREFOX_MUTED_PREFS,
      ...(port === null ? {} : { ...FIREFOX_PASSKEY_PREFS, ...FIREFOX_MARIONETTE_RESTORED_PREFS }) }),
    launched: async owner => { if (held) await held.attach(owner, { waitMs: holdWaitMs }); },
    abandon: () => { held?.stop(); },
  });
}
