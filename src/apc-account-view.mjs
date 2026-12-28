// LIVEVIEW1112 fix 4 (qa/liveview1112/ACCOUNT-ROWS.md, A1 to A14; a reviewer's 15:36Z order): the live view of an
// ACCOUNT session. An account's browser lives in the identity kernel (the Camoufox driver, one operation queue per
// account); this file gives it the view a browser session has, with nothing of its own in the page: the same session
// view (src/apc-session-view.mjs), the same lease rules (src/apc-view-control.mjs, src/pure/view-lease.mjs), the same
// one holder. What is the lane's own:
//
//   frames   the lane has no screencast, so a frame is the driver's picture of the account's active page (its newest
//            open sign-in window, else its root page). Nothing is injected to take it.
//   input    in control, the person's pointer, wheel, keys and text go through the driver's own mouse and keyboard.
//   custody  linked provider accounts share one browser and one queue: they share one view and one lease.
//   release  when control ends, by any route, the kernel first re-reads the provider account on the page and commits
//            the session checkpoint (PROVIDERKEEP1112 part B), and only then is the lease released: until then the
//            door still says "control" and page operations are still refused (the Advisor's row, A6). A save that
//            fails is tried once more; after two failures control ends anyway, said as NOT saved (A8): a person's page
//            never keeps the agent out for ever.
//
// Start, stop and state are the operator's (ruling 191): the kernel's operation socket has no word for a view.
import { createSessionView } from './apc-session-view.mjs';
import { createViewControl } from './apc-view-control.mjs';
import { personInControlRefusal, VIEW_BAR } from './pure/view-lease.mjs';

export const ACCOUNT_VIEW_SAVE_TRIES = 2;          // A8: exactly one retry
export const ACCOUNT_VIEW_CAPTURE_EVERY_MS = 150;  // a picture at most this often: the driver is asked, not flooded
export const ACCOUNT_VIEW_STEP_MS = 8_000;         // the bound of the re-read and of each save at a release
export const ACCOUNT_VIEW_SAVING_NOTE = 'Saving this account\'s session before the agent continues.';
export const ACCOUNT_VIEW_REFUSALS = Object.freeze({
  account_stopped: 'This account\'s browser is not running. A view never starts one.',
  account_external: 'This account\'s profile is open in a sign-in window of your own. Close that window first.',
  account_unknown: 'No such account.',
  hosted: 'A live view of an account is not offered on the hosted service.',
  changed: 'This account\'s session changed. Refresh before acting.',
});
const NAMED_KEYS = new Set(['Enter', 'Backspace', 'Delete', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End', 'Escape', 'Tab']);

const refusal = () => { const answer = personInControlRefusal(); return { ...answer, error: answer.message }; };
const bounded = (work, ms, setTimer, clearTimer) => new Promise((resolve, reject) => {
  const timer = setTimer(() => reject(new Error('deadline')), ms); timer?.unref?.();
  Promise.resolve().then(work).then(value => { clearTimer(timer); resolve(value); }, error => { clearTimer(timer); reject(error); });
});

/**
 * The views of one kernel's accounts.
 * - `groupOf(identityId)`: the custody group (the account whose browser it is), or null for an unknown identity.
 * - `browserOf(group)`: 'running' | 'external' | 'stopped'.
 * - `pageOf(group)`: the account's active page (a driver page), or null.
 * - `reread(group, page)`: re-reads the provider account in this browser; the account's row follows it. It may answer
 *   `{ reread }` (authenticated | not_authenticated | no_account_name | no_browser), which the receipt carries.
 * - `save(group)`: commits the session checkpoint: 'written' | 'unchanged' | 'none' | 'failed'.
 * - `onRelease(group, receipt)`: the kernel notes the release on the account's row.
 * - `hooks.beforeReread(group)`, `hooks.beforeSave(group, attempt)`: fixture barriers (awaited); never set in a product run.
 */
export function createAccountViews({ stateDirectory, viewerExecutable = () => null, resolveDisplay = async () => ({ ok: true, env: {} }),
  consentSetting = () => 'ask', hosted = () => false, kernelPid = null, groupOf, browserOf, pageOf, onControl = () => {}, reread = async () => {}, save = async () => 'none',
  onRelease = () => {}, onView = () => {}, journal = () => {}, hooks = {}, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout,
  sessionViewFactory = createSessionView, controlFactory = createViewControl, liveViewFactory = undefined } = {}) {
  const lanes = new Map(); // group -> its lane: one view, one lease, for every identity on that browser
  // The kernel's queue, per group, whether or not a view exists yet: how many page operations are running (one, the
  // queue is serial) and which admitted ones still wait. A view that opens in the middle of an operation knows it.
  const busy = new Map(), queued = new Map();
  const releases = new Map(); // group -> how its last release went: it outlives the lane (a closed or lost browser)
  const refuseQueued = group => { const all = [...(queued.get(group) ?? [])]; queued.delete(group); for (const ticket of all) ticket.refuse(refusal()); };

  function laneOf(group) {
    const known = lanes.get(group);
    if (known) return known;
    const lane = { group, control: null, view: null, settling: null, lastRelease: null, said: false, before: 'none',
      page: null, serial: 0, seen: new WeakSet(), held: false, shotAt: 0, controlView: null, viewId: null };
    // The page's identity for a frame and for an input event: it moves when the active page is another one (a sign-in
    // window opened or closed) and when the active page commits a new document.
    const active = () => {
      let page = null; try { page = pageOf(group) ?? null; } catch { page = null; }
      if (page !== lane.page) { lane.page = page; lane.serial += 1; }
      if (page !== null && !lane.seen.has(page)) {
        lane.seen.add(page);
        try { page.on('framenavigated', frame => { try { if (frame === page.mainFrame()) lane.serial += 1; } catch { /* a page that is gone */ } }); } catch { /* as above */ }
      }
      return page;
    };
    const letGo = async () => { if (!lane.held) return; lane.held = false; const page = lane.page; try { await page?.mouse.up(); } catch { /* the page is gone: nothing is held */ } };
    const runtime = {
      address: () => { const page = active(); try { return page ? page.url() : ''; } catch { return ''; } },
      document: () => { active(); return lane.serial; },
      async viewport() {
        const page = active();
        if (page === null) throw new Error('no page');
        let size = null; try { size = page.viewportSize?.() ?? null; } catch { size = null; }
        if (!size || !(size.width > 0) || !(size.height > 0)) size = await page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
        return { id: `account-${lane.serial}`, page, serial: lane.serial, box: { x: 0, y: 0, width: size.width, height: size.height } };
      },
      // The driver's own picture, CSS-sized, with nothing put into the page to take it (no caret style, no animation
      // freeze): watching changes nothing a page can see.
      async capture(region) {
        const wait = lane.shotAt + ACCOUNT_VIEW_CAPTURE_EVERY_MS - now();
        if (wait > 0) await new Promise(resolve => { setTimer(resolve, wait)?.unref?.(); });
        lane.shotAt = now();
        const page = region?.page ?? null;
        if (page === null || page !== active() || region.serial !== lane.serial) return null;
        return page.screenshot({ type: 'jpeg', quality: 70, caret: 'initial', animations: 'allow', scale: 'css' });
      },
      // His input, through the driver's own mouse and keyboard (trusted events), only on the page and the document of
      // the frame he was looking at. A refused batch sends nothing; whatever is held down is let go on every way out.
      async liveInput(region, actions) {
        const page = active();
        if (lane.settling !== null || page === null || region?.page !== page) { await letGo(); throw new Error('view moved'); }
        const box = region.box, within = p => Number.isFinite(p.x) && Number.isFinite(p.y) && p.x >= box.x && p.y >= box.y && p.x < box.x + box.width && p.y < box.y + box.height;
        const stale = action => action.document !== undefined && action.document !== lane.serial;
        if (actions.some(action => stale(action) || (['down', 'move', 'up', 'wheel'].includes(action.kind) && !within(action)))) { await letGo(); throw new Error('view moved'); }
        try {
          for (const action of actions) {
            if (stale(action) || lane.settling !== null) throw new Error('view moved');
            if (action.kind === 'move') await page.mouse.move(action.x, action.y);
            else if (action.kind === 'down') { await page.mouse.move(action.x, action.y); lane.held = true; await page.mouse.down(); }
            else if (action.kind === 'up') { await page.mouse.move(action.x, action.y); await page.mouse.up(); lane.held = false; }
            else if (action.kind === 'wheel') { await page.mouse.move(action.x, action.y); await page.mouse.wheel(action.dx, action.dy); }
            else if (action.kind === 'key') {
              const key = String(action.key);
              if (NAMED_KEYS.has(key)) await page.keyboard.press(action.shift && key === 'Tab' ? 'Shift+Tab' : key);
              else if (/^[\x20-\x7e]$/u.test(key)) await page.keyboard.press(key === ' ' ? 'Space' : key);
              else await page.keyboard.insertText(key);
            } else if (action.kind === 'insert') await page.keyboard.insertText(String(action.text));
            else if (action.kind === 'release') await letGo();
          }
        } catch (error) { await letGo(); throw error; }
      },
      release: letGo,
    };
    // The lease, as the session view and the kernel's queue see it. While a release is being saved (and the view is
    // still open) it still reads "control": the page shows that the session is being saved, and no press takes it.
    const real = controlFactory({ now, setTimer, clearTimer, onChange: state => changed(lane, state) });
    const saving = () => lane.settling !== null && real.state === 'watching';
    lane.control = real;
    lane.facade = {
      get state() { return saving() ? 'control' : real.state; },
      get viewSerial() { return real.viewSerial; },
      // A view that opens while an operation runs: the lease knows, so a press waits for that operation's end.
      open() { const opened = real.open(); if (opened && (busy.get(group) ?? 0) > 0) real.began(); return opened; },
      press: () => (lane.settling !== null ? null : real.press()),
      input: () => (lane.settling !== null ? false : real.input()),
      stay: () => (lane.settling !== null ? false : real.stay()),
      giveBack: reason => real.giveBack(reason),
      end: reason => real.end(reason),
      view(origin) {
        const model = real.view(origin);
        if (model !== null && model.state === 'control') lane.controlView = { ...model };
        if (!saving() || model === null) return model;
        return { ...(lane.controlView ?? { state: 'control', bar: VIEW_BAR.control(origin), border: 'solid' }), state: 'control',
          note: ACCOUNT_VIEW_SAVING_NOTE, warning: '', takeControl: false, giveBack: false, stay: false };
      },
      takePersonActed: () => real.takePersonActed(),
    };
    lane.view = sessionViewFactory({ stateDirectory, control: lane.facade, runtime, resolveDisplay,
      viewerExecutable: (() => { try { return typeof viewerExecutable === 'function' ? viewerExecutable() : viewerExecutable; } catch { return null; } })(),
      consent: { setting: consentSetting, remembered: () => lane.said, remember: () => { lane.said = true; } },
      journal: (op, fields) => { try { journal(op, { account: group, ...fields }); } catch { /* a receipt never holds a view */ } },
      now, setTimer, clearTimer, ...(liveViewFactory ? { liveViewFactory } : {}) });
    lanes.set(group, lane);
    return lane;
  }

  // The lease changed. Leaving control, by any route, starts the release: re-read, save, and only then released.
  function changed(lane, state) {
    const before = lane.before; lane.before = state;
    // The view a release belongs to: named while it is open (a stop has taken the name off the view by the time it settles).
    if (lane.view?.viewId) lane.viewId = lane.view.viewId;
    // Ruling 181: the press, not the grant, closes the door. Every admitted operation that has not begun is answered now.
    if (state === 'asked' || state === 'control') refuseQueued(lane.group);
    if (before !== 'control' && state === 'control') onControl(lane.group);
    if (before === 'control' && state !== 'control' && lane.settling === null) settle(lane, state);
    try { lane.view?.changed(); } catch { /* the view's own trouble never reaches the queue */ }
  }
  function settle(lane, to) {
    const began = now(), viewId = lane.view?.viewId ?? lane.viewId ?? null;
    lane.settling = (async () => {
      let reread_ = 'none', saved = 'failed', tries = 0, verifiedIds = null;
      try {
        await hooks.beforeReread?.(lane.group);
        const page = (() => { try { return pageOf(lane.group) ?? null; } catch { return null; } })();
        if (page !== null) { const read = await bounded(() => reread(lane.group, page), ACCOUNT_VIEW_STEP_MS, setTimer, clearTimer); reread_ = typeof read?.reread === 'string' ? read.reread : 'done'; verifiedIds = Array.isArray(read?.verifiedIds) ? read.verifiedIds : null; }
      } catch { reread_ = 'failed'; }
      while (tries < ACCOUNT_VIEW_SAVE_TRIES) {
        tries += 1;
        try { await hooks.beforeSave?.(lane.group, tries); saved = await bounded(() => save(lane.group), ACCOUNT_VIEW_STEP_MS, setTimer, clearTimer); } catch { saved = 'failed'; }
        // 'none': no browser is left to save from. Leaving control with nothing saved is not a saved session (A12).
        if (saved === 'written' || saved === 'unchanged') break;
      }
      const ok = saved === 'written' || saved === 'unchanged';
      const receipt = Object.freeze({ viewId, at: new Date(now()).toISOString(), to: to === 'watching' ? 'watching' : 'ended',
        sessionSaved: ok, saves: tries, reread: reread_, ms: now() - began,
        // GOOGLESIGNIN1212 part 1: set up = the selected account re-read signed in AND its session saved; neither alone.
        // (finding 4) and for the identity the person opened: its own chosen account verified, not merely someone signed in.
        setUp: reread_ === 'authenticated' && ok && (verifiedIds === null || verifiedIds.includes(lane.openedBy ?? lane.group)),
        ...(ok ? {} : { code: 'session_not_saved', error: 'The account\'s session could not be saved when control ended. A restart before the next save may not have what was done by hand.' }) });
      lane.lastRelease = receipt; releases.set(lane.group, receipt);
      try { onRelease(lane.group, receipt); } catch { /* the row's note never holds a release */ }
      try { journal('view', { account: lane.group, action: 'released', ...receipt }); } catch { /* as above */ }
      return receipt;
    })().finally(() => {
      lane.settling = null;
      try { lane.view?.changed(); } catch { /* as above */ }
    });
    return lane.settling;
  }

  const views = {
    /**
     * The kernel's queue asks, for a page operation that arrives: null where nothing holds the account's page (no
     * view, or one that only watches); else `{ refusal }` (answered now), or a ticket: `refused` settles with the
     * refusal if the person presses while the operation waits, `begin()` is false then (it never runs), `end()` says
     * the operation is over.
     */
    admit(identityId) {
      const group = groupOf(identityId);
      const held = () => { const lane = lanes.get(group); return !lane ? null : lane.settling !== null ? refusal() : lane.control.gate('page'); };
      const first = held();
      if (first !== null) return { refusal: first };
      let answer = null, tell = null, began = false;
      const ticket = { refuse(reply) { if (answer === null && !began) { answer = reply; tell(reply); } } };
      const leave = () => { const set = queued.get(group); if (set) { set.delete(ticket); if (set.size === 0) queued.delete(group); } };
      if (!queued.has(group)) queued.set(group, new Set());
      queued.get(group).add(ticket);
      return { refusal: null, refused: new Promise(resolve => { tell = resolve; }),
        // Its turn in the queue: false where the person pressed while it waited, or holds the page now (it never runs).
        begin() {
          leave();
          if (answer === null) { const now_ = held(); if (now_ !== null) ticket.refuse(now_); }
          if (answer !== null) return false;
          began = true; busy.set(group, (busy.get(group) ?? 0) + 1); lanes.get(group)?.control.began();
          return true;
        },
        get answer() { return answer; },
        end() {
          leave();
          if (!began) return;
          began = false;
          const left = (busy.get(group) ?? 1) - 1;
          if (left > 0) busy.set(group, left); else { busy.delete(group); lanes.get(group)?.control.ended(); }
        } };
    },
    /** For an operation that arrives: the refusal while a person has asked for, has, or is being saved out of the page; else null. */
    refusalFor(identityId) { const lane = lanes.get(groupOf(identityId)); return !lane ? null : lane.settling !== null ? refusal() : lane.control.gate('page'); },
    /** The operator's door: { view: 'start' | 'stop' | 'state', identityId, ... }. */
    async handle(request) {
      if (hosted()) return { ok: false, code: 'view_unavailable', reason: 'hosted', error: ACCOUNT_VIEW_REFUSALS.hosted };
      // A13: the row the caller acted on was read from one kernel. Another one starts, stops and shows nothing for it.
      if (request?.kernelPid !== undefined && request.kernelPid !== kernelPid) return { ok: false, code: 'session_changed', error: ACCOUNT_VIEW_REFUSALS.changed };
      const group = typeof request?.identityId === 'string' ? groupOf(request.identityId) : null;
      if (group === null || group === undefined) return { ok: false, code: 'view_not_found', reason: 'account_unknown', error: ACCOUNT_VIEW_REFUSALS.account_unknown };
      const lane = lanes.get(group) ?? null;
      if (request.view === 'state') {
        const state = lane === null ? { ok: true, view: 'none' } : lane.view.state();
        return { ...state, ...(lane?.settling != null ? { view: 'control', releasing: true } : {}), ...(releases.has(group) ? { lastRelease: releases.get(group) } : {}) };
      }
      if (request.view === 'stop') {
        if (lane === null) return { ok: false, code: 'view_not_found', error: 'No such view is open for this account.' };
        // The stop ends the lease at once; where that left control, its release (re-read, save) is this answer's too.
        const stopping = lane.view.stop(request.viewId), settling = lane.settling;
        const stopped = await stopping;
        if (stopped.ok !== true) return stopped;
        const receipt = await settling;
        return { ...stopped, ...(receipt ? { release: receipt } : {}) };
      }
      const browser = browserOf(group);
      if (browser !== 'running') {
        const reason = browser === 'external' ? 'account_external' : 'account_stopped';
        return { ok: false, code: 'view_unavailable', reason, error: ACCOUNT_VIEW_REFUSALS[reason] };
      }
      if (lane?.settling != null) await lane.settling;
      const opening = laneOf(group);
      try { onView(request.identityId); } catch { /* activity tracking never blocks a view */ }
      const started = await opening.view.start({ ...(request.personSaidYes === true ? { personSaidYes: true } : {}), ...(request.embedOrigin !== undefined ? { embedOrigin: request.embedOrigin } : {}) });
      // GOOGLESIGNIN1212 finding 4: the set-up receipt is the identity the person opened, recorded only once that opening
      // started (a refused second opening changes nothing).
      if (started?.ok !== false) opening.openedBy = request.identityId;
      return started;
    },
    /**
     * The account's browser is going or gone (closed, forgotten, lost, the kernel shutting down): the lease ends
     * first, with its reason; what a person did by hand is saved while there is still a browser to save from; then
     * the view goes. Resolves when nothing of the view is left. `forget`: the lane itself goes too.
     */
    async end(identityId, reason = 'session_ended', { forget = true } = {}) {
      const group = groupOf(identityId), lane = lanes.get(group);
      if (!lane) return null;
      const ending = lane.view.end(reason);
      const receipt = await (lane.settling ?? null);
      await ending;
      if (forget) lanes.delete(group);
      return receipt;
    },
    async endAll(reason = 'session_ended') { await Promise.all([...lanes.keys()].map(group => views.end(group, reason))); },
    /** For the account's row: its view, and how its last release went. */
    row(identityId) {
      const group = groupOf(identityId), lane = lanes.get(group), last = releases.get(group);
      const state = !lane ? 'none' : lane.settling !== null ? 'control' : lane.control.state;
      return { ...(state !== 'none' ? { view: state } : {}), ...(last ? { viewRelease: last } : {}) };
    },
    get open() { return [...lanes.values()].filter(lane => lane.view.open).length; },
  };
  return views;
}
