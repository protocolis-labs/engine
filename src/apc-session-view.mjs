// LIVEVIEW1112 (design sections 2 to 5; Advisor rulings 181 to 197): one live view of one session's page.
// The session's own browser is never restarted, resized or focused: the view is the browser's own screencast of the
// page, served to ONE engine page (src/pure/session-view-page.mjs) by the live-view core of CAPTCHAHANDOFF1112
// (src/apc-live-view.mjs). Watching sends nothing to the page. Control is the owner's lease (src/apc-view-control.mjs):
// this file only passes the person's presses to it, and drops every input event unless the lease says "control".
//
// Start, stop and state are the operator channel's (ruling 191): nothing here is an agent operation. A start under
// window consent `ask` needs the person's yes with it, once a session (ruling 190). Frames go to the view's own
// connection and nowhere else (ruling 196); what the person types is counted, never kept.
import { randomBytes } from 'node:crypto';
import { createLiveView } from './apc-live-view.mjs';
import { LIVE_VIEW_CONTROL, liveViewAction, liveViewCounts } from './pure/live-view.mjs';
import { SESSION_VIEW_REASONS, sessionViewPage } from './pure/session-view-page.mjs';
import { windowConsentRefusal } from './pure/window-consent.mjs';

export const SESSION_VIEW_LIVENESS_MS = 10_000;   // ruling 186: the connection, not a page timer
export const SESSION_VIEW_LOAD_MS = 60_000;       // a window that never loads its page is not a view
const END_GRACE_MS = 1_500;                       // the page is told why before its server goes

const PAGE_STEP = 1_000_000; // more documents than one page of a view ever commits
const originOf = address => { try { const url = new URL(String(address ?? '')); return ['http:', 'https:'].includes(url.protocol) ? url.origin : url.protocol; } catch { return ''; } };
const embedOriginOf = value => {
  if (value === undefined || value === null) return null;
  try { const url = new URL(String(value)); return ['http:', 'https:'].includes(url.protocol) && url.origin === String(value).replace(/\/$/u, '') ? url.origin : false; } catch { return false; }
};

export function createSessionView({ stateDirectory, control, runtime, consent, viewerExecutable = null,
  resolveDisplay = async () => ({ ok: true, env: {} }), journal = () => {}, liveViewFactory = createLiveView, now = Date.now,
  setTimer = setTimeout, clearTimer = clearTimeout,
  random = () => randomBytes(12).toString('hex') } = {}) {
  let live = null, viewId = null, region = null, startedAt = null, checker = null, ending = null, opening = null;
  let counts = { pointer: 0, wheel: 0, keys: 0, texts: 0, dropped: 0 };
  let lastOrigin = '';
  let aim = 0, stopCast = null, moving = Promise.resolve();

  const model = origin => {
    if (origin) lastOrigin = originOf(origin) || lastOrigin;
    const view = control.view(lastOrigin);
    if (view === null) return { state: 'ended', reason: '' };
    return view.state === 'ended' ? { state: 'ended', reason: SESSION_VIEW_REASONS[view.reason] ?? '' } : view;
  };
  // The person's input, straight to the page and in order; dropped here, on the server, in every state but control.
  async function input(events) {
    if (control.state !== 'control' || live === null) { counts.dropped += events.length; return; }
    control.input();
    // Each event is mapped through the frame he was looking at (the core names its CSS size on the event: R02).
    // ... and carries that frame's document, which the runtime checks against the live document at dispatch.
    // A frame of another page (the view has since moved to a window he opened, or back) delivers nothing.
    if (events.some(event => Number.isSafeInteger(event.document) && Math.floor(event.document / PAGE_STEP) !== aim)) { counts.dropped += events.length; await Promise.resolve().then(() => runtime.release?.()).catch(() => {}); return; }
    try {
      await runtime.liveInput(region, events.map(event => ({ ...liveViewAction(event,
        event.css ? { x: 0, y: 0, width: event.css.width, height: event.css.height } : region.box),
      ...(Number.isSafeInteger(event.document) ? { document: event.document % PAGE_STEP } : {}) })));
    } catch {
      // The page moved under the view (a navigation he caused, a document that is no longer the live one): this input
      // is dropped, never sent twice, and the region is measured again for what he does next.
      counts.dropped += events.length;
      if (live !== null) region = await runtime.viewport().catch(() => region);
      return;
    }
    const added = liveViewCounts(events);
    for (const key of Object.keys(added)) counts[key] += added[key];
  }
  // The page's stream. Each aim of the view (the page it starts on, a window he opened, the return) numbers its frames'
  // documents in a range of its own, so a frame of one page can never pass for a frame of another.
  async function cast(onFrame) {
    const mine = aim += 1;
    stopCast = await runtime.screencast((bytes, css, shows) => {
      const frameOrigin = originOf(shows?.url);
      if (mine === aim && frameOrigin !== '') onFrame(bytes, css, { origin: frameOrigin, document: mine * PAGE_STEP + (Number.isSafeInteger(shows.document) ? shows.document : 0) });
    });
  }
  async function retarget(onFrame) {
    const stop = stopCast; stopCast = null; aim += 1;
    await stop?.();
    region = await runtime.viewport();
    await cast(onFrame);
    live?.poke?.();
  }
  async function action(name) {
    if (name === 'take') control.press();
    else if (name === 'give') control.giveBack('button');
    else if (name === 'stay') control.stay();
    live?.poke();
  }
  // Every end, by any route: the lease first (the agent's door opens at once), then the page is told, then the server,
  // the screencast, the window and its profile go.
  function end(reason = 'closed') {
    if (live === null) return ending ?? Promise.resolve(false);
    const closing = live, id = viewId, took = { ...counts }, since = startedAt;
    live = null; viewId = null; region = null; startedAt = null;
    if (checker !== null) { clearTimer(checker); checker = null; }
    control.end(reason);
    closing.poke();
    ending = new Promise(resolve => {
      const timer = setTimer(async () => { try { await closing.close(); } catch { /* already gone */ } resolve(true); }, reason === 'closed' || reason === 'connection_lost' ? 0 : END_GRACE_MS);
      timer?.unref?.();
    }).finally(() => { ending = null; });
    try { journal('view', { action: 'ended', viewId: id, reason, seconds: Math.round((now() - since) / 1000), input: took }); } catch { /* a receipt never holds an end */ }
    return ending;
  }
  // The connection's bound, kept AT the bound (row 18; Packaging on 31c97c031): one timer set for the moment the view's
  // last contact turns ten seconds old (sixty for a page that never loaded), and set again at every contact (the core's
  // `onSeen`). When it fires with no contact since, the view ends then. No repeating check that can overshoot.
  const check = () => {
    if (checker !== null) clearTimer(checker);
    checker = null;
    if (live === null) return;
    const due = live.seenAt === null ? startedAt + SESSION_VIEW_LOAD_MS : live.seenAt + SESSION_VIEW_LIVENESS_MS, left = due - now();
    if (left <= 0) { end('connection_lost'); return; }
    checker = setTimer(check, left); checker?.unref?.();
  };

  async function start({ personSaidYes = false, embedOrigin = undefined } = {}) {
    if (live !== null || opening !== null) return { ok: false, code: 'view_open', viewId, error: 'A view of this session is already open. Stop it before starting another.' };
    if (ending !== null) await ending;
    const embed = embedOriginOf(embedOrigin);
    if (embed === false) return { ok: false, code: 'view_origin_invalid', error: 'embedOrigin is one http or https origin, such as https://app.example' };
    // Ruling 190: today's rule and no new prompt. The yes travels with the call and is remembered for the session.
    if (consent.setting() !== 'auto' && personSaidYes !== true && !consent.remembered()) return windowConsentRefusal();
    opening = (async () => {
      // The window goes on HIS screen, resolved now for the viewer process only (ruling 159): never the session's browser.
      const display = embed === null ? await Promise.resolve().then(resolveDisplay).catch(() => null) : null;
      if (embed === null && display?.ok !== true) return { ok: false, code: 'view_unavailable', reason: 'no_display', error: 'No screen was found on this computer to open the view on.' };
      if (!control.open()) return { ok: false, code: 'view_open', error: 'A view of this session is already open.' };
      try {
        if (personSaidYes === true) consent.remember();
        region = await runtime.viewport();
        viewId = `view-${random()}`; startedAt = now(); counts = { pointer: 0, wheel: 0, keys: 0, texts: 0, dropped: 0 };
        lastOrigin = originOf(runtime.address?.() ?? '');
        const created = liveViewFactory({ stateDirectory, features: LIVE_VIEW_CONTROL, page: sessionViewPage,
          viewerExecutable: embed === null ? viewerExecutable : null, displayEnv: embed === null ? { ...(display.env ?? {}) } : {},
          // An embedding host frames the page itself: nothing is opened on this computer's screen for it.
          ...(embed === null ? {} : { embedded: true, frameAncestors: [embed] }),
          // One view, one holder (ruling 194): frames and control answer only the page that redeemed the address.
          holder: true, onSeen: () => { if (live === created) check(); },
          origin: () => runtime.address?.() ?? '', size: () => region?.box ?? null,
          // Each frame is labelled with the document it was taken from, as the core's own attribution gives it (step 2,
          // R01/A03): the bar has one writer, the frame being drawn. A frame that names no document is dropped.
          // (LIVEVIEW1112 fix 4: a lane with no screencast, the account browser, gives no pushed stream at all.)
          ...(typeof runtime.screencast !== 'function' ? {} : { frames: async onFrame => {
            await cast(onFrame);
            // Ruling 188: the view follows the session's working page (a window he opens while in control, and back).
            const unfollow = runtime.follow?.(() => { moving = moving.then(() => (live === created ? retarget(onFrame) : null)).catch(() => {}); },
              { when: () => control.state === 'control' });
            return async () => { unfollow?.(); const stop = stopCast; stopCast = null; aim += 1; await moving.catch(() => {}); await stop?.(); };
          } }),
          // A lane with no screencast is watched by capture: a capture whose page changed under it is dropped.
          // (Fix 4: where capture is the only stream, each picture is of the page the lane works on NOW, a sign-in window
          // it opened included, so the region is measured again for it and the picture carries its own CSS size.)
          ...(typeof runtime.capture === 'function' ? { frame: async () => {
            const count = () => (typeof runtime.document === 'function' ? runtime.document() : null);
            const only = typeof runtime.screencast !== 'function';
            const before = runtime.address?.() ?? '', documentBefore = count();
            // (A page that cannot be measured or pictured, its browser lost or the view ending, is no frame: the reply
            // still carries the view's state, so a viewer that is still there is told why it ended.)
            let shot = region, bytes = null;
            if (only) { try { region = await runtime.viewport(); shot = region; bytes = await runtime.capture(shot); } catch { return null; } }
            else bytes = await runtime.capture(shot);
            return bytes && before !== '' && before === (runtime.address?.() ?? '') && documentBefore === count()
              ? { bytes, origin: originOf(before), document: aim * PAGE_STEP + (documentBefore ?? 0),
                ...(only && shot?.box ? { css: { width: shot.box.width, height: shot.box.height } } : {}) } : null;
          } } : {}),
          input, onAction: action, status: model,
          // The core's one release (step 2): every refused batch and the close let go of whatever is held down in the page.
          release: async () => { await runtime.release?.(); },
          onDone: async () => { end('closed'); }, onViewerExit: () => { end('closed'); } });
        live = created;
        const shown = await created.show();
        if (!shown.ok) { live = created; await end('closed'); return { ok: false, code: 'view_unavailable', reason: shown.reason, error: 'The view could not be opened on this computer.' }; }
        check();
        try { journal('view', { action: 'started', viewId, how: embed === null ? shown.how : 'embedded' }); } catch { /* as above */ }
        return { ok: true, viewId, state: control.state, ...(embed === null ? { how: shown.how } : { address: created.address, embedOrigin: embed }) };
      } catch (error) {
        if (live !== null) await end('closed'); else control.end('closed');
        return { ok: false, code: 'view_unavailable', error: 'The view could not be started for this page.' };
      }
    })().finally(() => { opening = null; });
    return opening;
  }
  async function stop(id) {
    if (live === null || (id !== undefined && id !== viewId)) return { ok: false, code: 'view_not_found', error: 'No such view is open for this session.' };
    await end('stopped');
    return { ok: true, stopped: true };
  }
  const state = () => {
    const status = live === null ? null : control.view(lastOrigin);
    return { ok: true, view: status === null || status.state === 'ended' ? 'none' : status.state,
      ...(live !== null ? { viewId, since: new Date(startedAt).toISOString(), origin: lastOrigin } : {}) };
  };
  // The lease changed (the owner's queue granted control, a timeout gave it back, the session or the page ended): the
  // bar learns at once; a lease ended from outside ends the view with its reason.
  const changed = () => {
    if (live === null) return;
    const view = control.view(lastOrigin);
    if (view === null || view.state === 'ended') end(view?.reason ?? 'closed'); else live.poke();
  };
  return { start, stop, state, end, changed,
    get open() { return live !== null; }, get viewId() { return viewId; } };
}
