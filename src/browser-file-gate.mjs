// ENROLL-OWNSTORE H8 (attacker finding, VERIFY-ENROLL-OWNSTORE-RESULT.md section 1): a file:// page the agent
// opened can send itself, a frame or a popup to the broker's own files (a link, location=, a meta refresh, eval,
// an iframe, window.open), and the browser then holds the key as a download or renders a JSON record as text: none
// of that passes an op. So the browser itself refuses those loads: ONE browser-level CDP Fetch gate per Chromium
// browser, matching file:// requests only, covers every page, frame, popup and download of every context of that
// browser from its first request. A request the one refuse list (apc-protected-paths.mjs fileUrlRefused: a
// protected path by real path or inode, or a folder holding one) refuses fails as BlockedByClient; every other
// file:// request continues untouched, and http(s) is never paused (no Playwright route: it would intercept every
// request).
import { fileAddress, fileUrlRefused } from './apc-protected-paths.mjs';

const gates = new WeakMap();
// FAIL CLOSED: the answer of the most recent install in this process (the owner builds its runtime, and so its gate,
// before it takes any command, and again on every rebuild). While it is not 'browser', no file:// address is opened
// or read at all: the browser could not refuse the page's own loads into the broker's files.
let lastAnswer = null;
export const FILE_GATE_UNAVAILABLE_WORDS = 'file:// addresses are refused in this session: its browser offers no file gate, so APC cannot keep a local page away from its own key files; use an http(s) address';

/** The answer the most recent install gave in this process: 'browser', 'unavailable', or null (none yet). */
export const fileGateAnswer = () => lastAnswer;

/** Why an op must not open or read `address`: 'gate' (a file:// address while the gate is unavailable), 'protected'
 *  (the one refuse list refuses it), or null (any other address, an ordinary file:// one with the gate in place). */
export function fileLoadRefusal(address) {
  if (!fileAddress(address)) return null;
  if (lastAnswer === 'unavailable') return 'gate';
  return fileUrlRefused(address) ? 'protected' : null;
}

function onPaused(session) {
  return event => {
    let refused = true;
    try { refused = fileUrlRefused(event?.request?.url); } catch { refused = true; }
    const answer = refused
      ? session.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'BlockedByClient' })
      : session.send('Fetch.continueRequest', { requestId: event.requestId });
    Promise.resolve(answer).catch(() => {});
  };
}

async function enable(session) {
  session.on('Fetch.requestPaused', onPaused(session));
  await session.send('Fetch.enable', { patterns: [{ urlPattern: 'file://*' }] });
  return session;
}

/** Install the gate on `browser` (once; later calls share it). Both drivers offer a browser session for a launched and
 *  for a persistent Chromium context (measured on the pinned Chrome). Resolves to 'browser', or 'unavailable' where the
 *  driver offers none (no page session is opened instead: the page's own sessions are counted by the presentation);
 *  never throws. */
export async function gateFileRequests(browser) {
  if (typeof browser?.newBrowserCDPSession !== 'function') { lastAnswer = 'unavailable'; return lastAnswer; }
  if (!gates.has(browser)) {
    gates.set(browser, Promise.resolve().then(() => browser.newBrowserCDPSession()).then(enable).then(() => 'browser',
      () => { gates.delete(browser); return 'unavailable'; }));
  }
  lastAnswer = await gates.get(browser);
  return lastAnswer;
}
