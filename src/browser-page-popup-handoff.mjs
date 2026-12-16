import { randomUUID } from 'node:crypto';

// Read at each foreground operation, including turns already awaiting a port.
// The warm owner supplies its current concealment state without changing the runtime.
let popupForegroundGate = () => true;
export function setPopupForegroundGate(gate) {
  if (typeof gate !== 'function') throw new TypeError('popup foreground gate must be a function');
  popupForegroundGate = gate;
}
const mayForeground = () => {
  try { return popupForegroundGate() === true; } catch { return false; }
};

const POPUP_CLEANUP_MS = 250;
async function cleanupWithin(work, timeoutMs) {
  let timer;
  try {
    await Promise.race([Promise.resolve().then(work).catch(() => {}),
      new Promise(resolve => { timer = setTimeout(resolve, timeoutMs); })]);
  } finally { clearTimeout(timer); }
}

// Only the occurrence of a real child-window message is retained. Its data,
// origin, and credential payload never cross the browser/kernel boundary.
// Run in an isolated world where the driver supplies one.
export function popupMessageProbe({ action, key }) {
  const stateKey = `__apcPopupHandoff_${key}`;
  if (action === 'arm') {
    const old = globalThis[stateKey];
    if (old) removeEventListener('message', old.listener);
    const state = { seen: false, listener: null };
    state.listener = event => {
      if (event.isTrusted !== true || !event.source || event.source === globalThis) return;
      try { if (event.source.opener === globalThis) state.seen = true; } catch { /* not this page's child */ }
    };
    globalThis[stateKey] = state;
    addEventListener('message', state.listener);
    return true;
  }
  const state = globalThis[stateKey];
  if (action === 'clear') {
    if (state) removeEventListener('message', state.listener);
    delete globalThis[stateKey];
    return true;
  }
  return state?.seen === true;
}

// One private, short-lived reader on the opener, rather than a fresh CDP
// session on every servicing turn. There is no provider or URL recognition.
// POPUP0104: `frames` also arms one reader in each of the opener's child frames (at most 16; a cross-origin frame
// through its own session), so a result a pop-up posts to the frame that opened it hands back as one posted to the
// page does. Without it (FIELDFIX20's follow) only the top document is read, exactly as before.
export async function openPopupMessagePort(page, context = page.context?.(), { cleanupTimeoutMs = POPUP_CLEANUP_MS, frames = false } = {}) {
  const top = await openTopPopupMessagePort(page, context, { cleanupTimeoutMs });
  if (!frames) return top;
  const children = await openFramePopupMessagePorts(page, context, { cleanupTimeoutMs });
  const ports = [top, ...children];
  return { read: async () => {
    for (const port of ports) if (await port.read().catch(() => false) === true) return true;
    return false;
  }, async close() { for (const port of ports) await port.close().catch(() => {}); } };
}

async function openTopPopupMessagePort(page, context, { cleanupTimeoutMs }) {
  const key = randomUUID().replaceAll('-', '');
  let session = null, contextId = null;
  if (typeof context?.newCDPSession === 'function') {
    try {
      session = await context.newCDPSession(page);
      const { frameTree } = await session.send('Page.getFrameTree');
      const world = await session.send('Page.createIsolatedWorld', {
        frameId: frameTree.frame.id, worldName: 'apc-popup-handoff', grantUniveralAccess: false,
      });
      contextId = world.executionContextId;
    } catch (error) {
      await cleanupWithin(() => session?.detach?.(), cleanupTimeoutMs);
      // A Chromium driver that exposes CDP keeps observation isolated even
      // when that channel fails. Only a driver without CDP uses evaluate.
      throw error;
    }
  }
  const probe = async action => {
    if (session !== null) {
      const result = await session.send('Runtime.evaluate', {
        expression: `(${popupMessageProbe})(${JSON.stringify({ action, key })})`,
        contextId, returnByValue: true, awaitPromise: false,
      });
      if (result.exceptionDetails) throw new Error('popup message probe unavailable');
      return result.result?.value === true;
    }
    return page.evaluate(popupMessageProbe, { action, key });
  };
  try { await probe('arm'); } catch (error) {
    await cleanupWithin(() => session?.detach?.(), cleanupTimeoutMs);
    throw error;
  }
  return { read: () => probe('read'), async close() {
    await cleanupWithin(() => probe('clear'), cleanupTimeoutMs);
    await cleanupWithin(() => session?.detach?.(), cleanupTimeoutMs);
  } };
}

// POPUP0104: one isolated-world reader in one frame of a session (the probe above, never the frame's main world).
async function armFrameReader(session, frameId, key, cleanupTimeoutMs, detach) {
  const world = await session.send('Page.createIsolatedWorld', { frameId, worldName: 'apc-popup-handoff', grantUniveralAccess: false });
  const contextId = world.executionContextId;
  const probe = async action => {
    const result = await session.send('Runtime.evaluate', {
      expression: `(${popupMessageProbe})(${JSON.stringify({ action, key })})`, contextId, returnByValue: true, awaitPromise: false,
    });
    if (result.exceptionDetails) throw new Error('popup message probe unavailable');
    return result.result?.value === true;
  };
  await probe('arm');
  return { read: () => probe('read'), async close() {
    await cleanupWithin(() => probe('clear'), cleanupTimeoutMs);
    if (detach) await cleanupWithin(() => session.detach?.(), cleanupTimeoutMs);
  } };
}

// POPUP0104: the opener's child frames, each read where it lives: a same-process frame in the page's own session, a
// cross-origin (out-of-process) frame in a session of its own. A frame that cannot be read is passed over: its pop-up
// still hands back when it closes. Bounded to 16 frames; Chromium only (a driver without CDP sessions reads none).
const FRAME_READERS = 16;
async function openFramePopupMessagePorts(page, context, { cleanupTimeoutMs }) {
  if (typeof context?.newCDPSession !== 'function' || typeof page?.frames !== 'function') return [];
  const key = randomUUID().replaceAll('-', '');
  const ports = [];
  let pageSession = null;
  try {
    pageSession = await context.newCDPSession(page);
    const { frameTree } = await pageSession.send('Page.getFrameTree');
    const childIds = [];
    const walk = node => { for (const child of node?.childFrames ?? []) { childIds.push(child.frame.id); walk(child); } };
    walk(frameTree);
    for (const frameId of childIds.slice(0, FRAME_READERS)) {
      const port = await armFrameReader(pageSession, frameId, key, cleanupTimeoutMs, false).catch(() => null);
      if (port) ports.push(port);
    }
  } catch { /* no same-process frame is read */ }
  const shared = pageSession;
  if (shared) ports.push({ read: async () => false, close: () => cleanupWithin(() => shared.detach?.(), cleanupTimeoutMs) });
  for (const frame of page.frames().slice(1, 1 + FRAME_READERS)) {
    let session = null;
    try {
      // Only an out-of-process frame has a session of its own; any other frame throws here and was read above.
      session = await context.newCDPSession(frame);
      const { frameTree } = await session.send('Page.getFrameTree');
      ports.push(await armFrameReader(session, frameTree.frame.id, key, cleanupTimeoutMs, true));
    } catch { await cleanupWithin(() => session?.detach?.(), cleanupTimeoutMs); }
  }
  return ports;
}

const closed = page => !page || page.isClosed();

// A followed popup keeps its real opener. Servicing is dormant until a popup
// with that opener is retained, so ordinary actions acquire no timer or wait.
// onHandoff must bind the opener synchronously: a popup's close listener then
// cannot mistake an expected close for the current working page dying.
export class PopupHandoff {
  constructor({ openPort = openPopupMessagePort, onHandoff = () => {}, automatic = true,
    schedule = setTimeout, cancel = clearTimeout, intervalMs = 75, cleanupTimeoutMs = POPUP_CLEANUP_MS * 2 + 50 } = {}) {
    this.openPort = openPort;
    this.onHandoff = onHandoff;
    this.automatic = automatic;
    this.schedule = schedule;
    this.cancel = cancel;
    this.intervalMs = intervalMs;
    this.cleanupTimeoutMs = cleanupTimeoutMs;
    this.generation = 0;
    this.opener = null;
    this.popup = null;
    this.port = null;
    this.timer = null;
    this.pending = null;
    this.handoff = null;
    this.returned = false;
    this.closedListener = null;
  }

  async arm(opener) {
    await this.dispose();
    if (closed(opener)) return false;
    const generation = this.generation;
    this.opener = opener;
    this.returned = false;
    this.handoff = null;
    const port = await this.openPort(opener).catch(() => null);
    if (generation !== this.generation || this.opener !== opener) {
      await cleanupWithin(() => port?.close(), this.cleanupTimeoutMs);
      return false;
    }
    this.port = port;
    return true;
  }

  // POPUP0104: `linked` — the caller saw the window open from the opener or one of its frames and the browser says
  // it keeps its link back (a window a cross-origin frame opened can name no opener page); no opener comparison then.
  async retain(popup, { linked = false } = {}) {
    if (!this.opener || this.popup) return false;
    const generation = this.generation;
    // A noopener link retains the existing close-and-navigate path.
    const actualOpener = linked ? this.opener : await popup.opener?.().catch(() => null);
    if (generation !== this.generation || actualOpener !== this.opener || this.popup) return false;
    this.popup = popup;
    this.closedListener = () => this.handBack('closed', popup);
    popup.on?.('close', this.closedListener);
    if (closed(popup)) this.handBack('closed');
    else this.queue();
    return true;
  }

  retains(page) { return this.popup === page; }
  held() { return this.popup !== null && !this.returned && !closed(this.popup); }

  handBack(reason, expected = this.popup) {
    if (expected !== this.popup || this.returned || !this.popup || closed(this.opener)) return false;
    this.returned = true;
    this.handoff = { handedBack: true, reason };
    this.onHandoff(this.opener, { ...this.handoff });
    return true;
  }

  queue() {
    if (!this.automatic || this.timer !== null || !this.popup || closed(this.popup) || closed(this.opener)) return;
    const generation = this.generation;
    this.timer = this.schedule(() => {
      if (generation !== this.generation) return;
      this.timer = null;
      this.service().catch(() => {}).finally(() => { if (generation === this.generation) this.queue(); });
    }, this.intervalMs);
    this.timer?.unref?.();
  }

  async service() {
    if (this.pending) return this.pending;
    if (!this.popup) return false;
    const popup = this.popup, opener = this.opener, port = this.port, generation = this.generation;
    const current = () => generation === this.generation && this.popup === popup && this.opener === opener;
    const work = async () => {
      if (closed(popup)) return this.handBack('closed', popup);
      if (closed(opener)) return false;
      // Foreground the opener first, then give its event loop a round trip
      // before returning to the popup. A posted result can now receive the
      // acknowledgement for which the popup is waiting.
      if (mayForeground()) await opener.bringToFront?.().catch(() => {});
      if (!current()) return false;
      const messaged = await port?.read().catch(() => false);
      if (!current()) return false;
      if (messaged === true) this.handBack('message', popup);
      if (closed(popup)) this.handBack('closed', popup);
      else if (mayForeground()) await popup.bringToFront?.().catch(() => {});
      if (!current()) return false;
      // A message hands the working page back immediately. The short popup
      // foreground turn still lets its acknowledgement/close handler run.
      if (this.returned && this.popup === popup && !closed(opener) && mayForeground()) await opener.bringToFront?.().catch(() => {});
      return this.returned && this.popup === popup;
    };
    const pending = work().finally(() => { if (this.pending === pending) this.pending = null; });
    this.pending = pending;
    return this.pending;
  }

  takeHandoff() {
    const handoff = this.handoff;
    this.handoff = null;
    return handoff;
  }

  async dispose() {
    this.generation += 1;
    if (this.timer !== null) this.cancel(this.timer);
    this.timer = null;
    this.popup?.off?.('close', this.closedListener);
    this.popup = null;
    this.opener = null;
    this.pending = null;
    const port = this.port;
    this.port = null;
    await cleanupWithin(() => port?.close(), this.cleanupTimeoutMs);
  }
}
