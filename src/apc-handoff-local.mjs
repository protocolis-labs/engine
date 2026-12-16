// CONSENT27 local handoff: the person's window policy admits launch and show.
// CDP uses the handoff's existing page session; no runtime launch contract changes.
import { loadEngineSettings } from './apc-settings.mjs';
import { windowConsent } from './pure/window-consent.mjs';
import { HIDE_STILL_ON_SCREEN_NEXT, HIDE_STILL_ON_SCREEN_WHY, reopenAllowed, RESTART_CONFIRM_IN_WORDS, RESTART_DEVICE_WHY, RESTART_DONE_SAYS,
  RESTART_WOULD_LOSE_WHY, windowClosedByPersonReply, windowConsentRefusal } from './pure/window-consent.mjs';

// The window as Chrome reports it: its state and where it stands.
const windowOf = bounds => ({ state: bounds.windowState ?? null,
  ...(Number.isSafeInteger(bounds.left) ? { left: bounds.left, top: bounds.top, width: bounds.width, height: bounds.height } : {}) });

// Whether this machine can show a window to a person at all.
export function hostHasDisplay({ platform = process.platform, env = process.env } = {}) {
  if (platform === 'darwin' || platform === 'win32') return env.SSH_CONNECTION === undefined || env.DISPLAY !== undefined;
  return Boolean(env.DISPLAY || env.WAYLAND_DISPLAY);
}

// Read once at owner start: whether the session runs a hidden headed window.
export function localHandoffRequested({ setting = 'off', platform = process.platform, env = process.env } = {}) {
  if (setting !== 'local') return { enabled: false, reason: 'setting_off' };
  if (!hostHasDisplay({ platform, env })) return { enabled: false, reason: 'no_display' };
  return { enabled: true, reason: null };
}

const UNAVAILABLE = {
  setting_off: 'this session\'s browser has no window: set engine.handoff to "local" in the APC settings of a machine with a display, then start the session again',
  no_display: 'this machine has no display a person could use',
  operator_headed: 'this session already runs a visible browser for a person (APC_HEADED_LOGIN=1)',
};

// WINDOWS01013 W9: the bound on concealing a page a recovery replaced (the browser command may never answer).
export const CONCEAL_BOUND_MS = 5_000;
export const WINDOW_NOT_CONCEALED_WHY = 'the page the engine replaced could not be concealed in time: its window\'s state is unknown and may be on screen';
// WINDOWS01013 W6: the window states a person can see.
const ON_SCREEN = new Set(['normal', 'maximized', 'fullscreen']);
const offScreen = bounds => Number.isSafeInteger(bounds?.left) && Number.isSafeInteger(bounds?.width) && Number.isSafeInteger(bounds?.top)
  && Number.isSafeInteger(bounds?.height) && (bounds.left + bounds.width <= 0 || bounds.top + bounds.height <= 0);
// Unknown (no state read) is not "on screen": only a state that says it is.
export const windowOnScreen = bounds => Boolean(bounds) && ON_SCREEN.has(bounds.windowState) && !offScreen(bounds);

export const existingWindowUnavailable = () => ({ ok: true, handoff: 'local', shown: false, status: 'idle', code: 'handoff_window_unavailable',
  why: 'This session has no headed window. To show this page, the next command opens a window and reloads the page. Unsaved page state will be lost.'
    + ' From a shell: apc challenge show --restart.',
  next: '{"op":"handoff","mode":"local","action":"show","restart":true}' });
// FRICTION01431 (round 4): a window that is open but could not be confirmed on screen (on Hyprland, the compositor did not
// confirm it on the active workspace) is concealed again; the person can bring it forward, and a show then confirms it.
export const WINDOW_NOT_VISIBLE_NEXT = 'ask the person to bring the browser window forward (on Hyprland it may sit on a hidden '
  + 'special workspace), then {"op":"handoff","mode":"local","action":"show"} again, so APC confirms it on screen before the person acts';

export function createLocalHandoff({ requested, operatorHeaded = false, getRuntime, passkeySteps, readStep, clock = Date.now,
  authorizedHeaded = () => false, initiallyShown = false, readSettings = loadEngineSettings,
  authorize = async () => ({}), recordShown = () => {}, journal = () => {}, presentWindow = null,
  // H7 (the routing seat, 19 Nov 2026): the step pending on the person's device, from state the engine already keeps
  // (approve_on_device, enter_code), or null. Absent: none known.
  deviceStep = () => null,
  // WINDOWS01013 (WINDOWS-BUILD-BRIEF.md). The session's window-consent store (src/apc-window-consent.mjs): W1, whether
  // this session holds the person's yes for its own window; W5, the person's close of it ({ at, kind }) and its clearing
  // once the person asked again. Each can be given alone instead.
  consentStore = null,
  remembered = () => consentStore?.read?.(undefined, { kind: 'session' }) != null,
  closedMark = () => consentStore?.closedByPerson?.({ kind: 'session' }) ?? null,
  clearClosedMark = () => consentStore?.clearClosed?.({ kind: 'session' }),
  // W8: the window is gone (the kernel lost its page or browser) as a show ends.
  windowGone = () => false,
  // W7: what else a restart without a window would lose (the owner's checks), and that restart. Without restartHeadless
  // the confirmed restart is asked of authorize (the owner's), with the hide command.
  wouldLose = async () => [], restartHeadless = null,
  // W6: the platform (a Mac holds a window at the screen's edge) and the bounded waits' pace.
  platform = process.platform, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  hideTiming = { normalMs: 1_500, minimizeMs: 600, pollMs: 100 },
  windowBounds = { left: 60, top: 40, width: 1400, height: 860 } } = {}) {
  let shown = initiallyShown && authorizedHeaded();
  let concealed = !shown;
  let shownAt = shown ? clock() : null;
  let concealWork = Promise.resolve();
  // W9 (the routing seat, after the verifier): every show and every newer conceal takes a new generation. A conceal acts
  // only while its own generation is current, so one abandoned at its bound and answering late never minimises a window a
  // show has since put on screen.
  let generation = 0;
  const consentNow = () => { try { return windowConsent(readSettings()); } catch { return 'ask'; } };
  const rememberedNow = () => { try { return remembered() === true; } catch { return false; } };
  const markNow = () => { try { return closedMark() ?? null; } catch { return null; } };
  const goneNow = () => { try { return windowGone() === true; } catch { return false; } };
  // W1: the person's yes, in this call or remembered for this session's window.
  const needsYes = command => consentNow() === 'ask' && command.personSaidYes !== true && !rememberedNow();
  // W2: the refusal never hands the yes over.
  const consentRefusal = () => windowConsentRefusal();
  const operatorWindow = () => operatorHeaded && authorizedHeaded() && consentNow() === 'auto';
  const portOf = () => {
    try { return getRuntime()?.passkeyPort?.() ?? null; } catch { return null; }
  };
  // SHOWONCE01015 round 2 (the verify's M1, the routing seat's ruling: no show may hang on any path). The window's
  // protocol session, and every question put through it, has a bound. A browser that is gone answers nothing (a kill a
  // moment before the show: its death is not noticed yet): the session then never opened and a send never returned, and
  // the show, with every op queued behind it, waited for ever. A session that opens after its bound is detached.
  // ROUND 5 (the routing seat, on the re-check's R4-N2): past the bound only this is KNOWN: the browser stopped
  // answering. Whether it is gone is not. So the bound ends as `handoff_browser_not_answering`, and the reply says
  // that and no more; `handoff_window_gone` ("nothing is on screen") is said only where there is evidence (the
  // window's close was recorded, or the kernel says the window is gone, or the browser answered that it has none).
  const WINDOW_ANSWER_MS = 3_000;
  const answered = (promise, late = null) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      Promise.resolve(promise).then(value => late?.(value), () => {});
      reject(Object.assign(new Error('the browser stopped answering'), { code: 'handoff_browser_not_answering' }));
    }, WINDOW_ANSWER_MS);
    Promise.resolve(promise).then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error); });
  });
  async function withSession(work) {
    const port = portOf();
    if (!port) throw Object.assign(new Error('no page'), { code: 'handoff_page_unavailable' });
    const opened = await answered(Promise.resolve().then(() => port.openSession()), late => Promise.resolve().then(() => late?.detach?.()).catch(() => {}));
    const session = { send: (method, params) => answered(Promise.resolve().then(() => opened.send(method, params))), detach: () => opened.detach?.() };
    try { return await work(session); }
    finally {
      // (Round 3, the re-verify's R2-M1: the detach has a share of its own, a quarter of a second. A page whose script
      // keeps its renderer busy answers it only when the script stops, about two minutes in the measured case; past
      // its share the detach is left to finish by itself and the session is dropped, never awaited.)
      await new Promise(resolve => {
        const left = setTimeout(resolve, 250);
        Promise.resolve().then(() => opened.detach?.()).catch(() => {}).then(() => { clearTimeout(left); resolve(); });
      });
    }
  }
  async function withWindow(work) {
    return withSession(async session => {
      const { windowId, bounds } = await session.send('Browser.getWindowForTarget');
      return work({ session, windowId, bounds });
    });
  }
  const readBounds = (session, windowId) => Promise.resolve().then(() => session.send('Browser.getWindowBounds', { windowId }))
    .then(reply => reply?.bounds ?? null, () => null);
  // W6: one window off the screen, or the truth that it is not. Every wait is bounded by a count of polls.
  async function hideOne(session, windowId, { isCurrent = () => true, sent = {} } = {}) {
    const tried = [];
    const stale = () => !isCurrent();
    // Brief point 10: the state is read first, from the window itself (a state that cannot be read is unknown: it is
    // minimised, as before).
    let bounds = await readBounds(session, windowId);
    const polls = ms => Math.max(1, Math.ceil(ms / Math.max(1, hideTiming.pollMs)));
    // Brief point 10: the window's state is read first. Already minimised: nothing is sent. Normal: minimise only.
    if (bounds?.windowState === 'minimized') return { windowId, bounds, tried, onScreen: false };
    if (stale()) return { windowId, bounds, tried, onScreen: windowOnScreen(bounds), stale: true };
    // 1. Full screen or maximised: normal first, and wait for it; such a window does not minimise directly.
    if (bounds?.windowState === 'fullscreen' || bounds?.windowState === 'maximized') {
      if (stale()) return { windowId, bounds, tried, onScreen: windowOnScreen(bounds), stale: true };
      tried.push('normal');
      await session.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'normal' } }).catch(() => {});
      for (let left = polls(hideTiming.normalMs); left > 0; left -= 1) {
        bounds = await readBounds(session, windowId);
        if (bounds?.windowState !== 'fullscreen' && bounds?.windowState !== 'maximized') break;
        await sleep(hideTiming.pollMs);
      }
    }
    // 2. Minimise. 3. Read the state again for a while: minimising is not instant.
    if (stale()) return { windowId, bounds, tried, onScreen: windowOnScreen(bounds), stale: true };
    tried.push('minimize'); sent.minimize = true;
    await session.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'minimized' } });
    let after = await readBounds(session, windowId);
    for (let left = polls(hideTiming.minimizeMs); left > 0 && windowOnScreen(after); left -= 1) {
      await sleep(hideTiming.pollMs);
      after = await readBounds(session, windowId);
    }
    // 4. Still on screen, on Linux and Windows: off the screen (a Mac holds a window at the edge).
    if (windowOnScreen(after) && platform !== 'darwin' && !stale()) {
      tried.push('off_screen');
      await session.send('Browser.setWindowBounds', { windowId, bounds: { left: -32_000, top: -32_000 } }).catch(() => {});
      after = await readBounds(session, windowId);
    }
    return { windowId, bounds: after, tried, onScreen: windowOnScreen(after) };
  }
  async function minimizeWindows({ verify = false, isCurrent = () => true, sent = {} } = {}) {
    if (!authorizedHeaded()) return false;
    return withSession(async session => {
      const { targetInfos = [] } = await session.send('Target.getTargets');
      const windows = new Set();
      const hidden = [];
      let failed = false;
      for (const target of targetInfos) {
        if (target.type !== 'page') continue;
        // A target can disappear between enumeration and its window lookup.
        let windowId, bounds;
        try {
          ({ windowId, bounds } = await session.send('Browser.getWindowForTarget', { targetId: target.targetId }));
        } catch (error) {
          if (!/no target with given id|target closed|no web contents/iu.test(String(error?.message ?? ''))) {
            failed = true;
            // W6: a hide that cannot reach a window says so; it is never taken for hidden.
            if (verify) hidden.push({ windowId: null, bounds: null, tried: ['minimize'], onScreen: true });
          }
          continue;
        }
        if (windows.has(windowId)) continue;
        windows.add(windowId);
        try {
          // A stale conceal (a show or a newer conceal came since) sends nothing more.
          if (!isCurrent()) break;
          if (verify) hidden.push(await hideOne(session, windowId, { isCurrent, sent }));
          else { sent.minimize = true; await session.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'minimized' } }); }
        } catch {
          failed = true;
          if (verify) hidden.push({ windowId, bounds: bounds ?? null, tried: ['minimize'], onScreen: true });
        }
      }
      // W6: a hide answers what it could not do (window_still_on_screen) instead of failing; concealment by itself
      // (a new page, a recovery) still reports a failure as before.
      if (failed && !verify) throw Object.assign(new Error('not every browser window could be concealed'), { code: 'handoff_conceal_failed' });
      return verify ? hidden : true;
    });
  }
  function conceal({ force = false, verify = false, sent = {} } = {}) {
    if (operatorWindow()) return Promise.resolve(false);
    // Main keeps an admitted operator window visible across browser recovery.
    if (!force && initiallyShown && shown && authorizedHeaded()) return Promise.resolve(false);
    // Flip the gate before awaiting CDP: existing popup services stop immediately.
    if (!concealed || shown) recordShown(false);
    concealed = true;
    const mine = ++generation;
    const isCurrent = () => generation === mine;
    concealWork = concealWork.catch(() => {}).then(() => (isCurrent() ? minimizeWindows({ verify, isCurrent, sent }) : false)).then(hidden => {
      if (isCurrent()) { shown = false; shownAt = null; }
      return hidden;
    });
    return concealWork;
  }
  async function pageStatus(visible = shown) {
    const step = await readStep().catch(() => null);
    if (step === null) return { status: visible ? 'succeeded' : 'idle' };
    return { status: step.failed ? 'failed' : 'waiting', says: step.says ?? null };
  }
  function unavailable() {
    const reason = operatorWindow() ? 'operator_headed' : requested?.reason ?? 'setting_off';
    return { ok: true, handoff: 'unavailable', reason, why: UNAVAILABLE[reason] ?? UNAVAILABLE.setting_off,
      broker: '{"op":"brokerPasskey","action":"status"}: a passkey of the broker\'s own answers without a person' };
  }
  const devicePendingReply = (pendingStep, what) => ({ ok: true, handoff: 'local', shown: what === 'restart' ? shown : false, needed: false,
    pendingAction: pendingStep,
    why: what === 'restart'
      ? RESTART_DEVICE_WHY
      : 'no window: a sign-in step is waiting on the person\'s device. Showing this browser would relaunch it, reload this page and end the pending sign-in: approve on your device first, then ask again.',
    next: 'once the person approved, {"op":"observe"} reads the page again; then ask again' });
  // W7: hide with restart, a separate step an agent asks for knowingly (in the help, never in a next step).
  async function hideWithRestart(command) {
    if (!authorizedHeaded()) {
      return { ok: true, handoff: 'local', shown: false, restarted: false, why: 'this session\'s browser has no window: there is nothing to restart' };
    }
    // Written for a browser that HAS a window: show's guard fires only without one.
    const pendingStep = deviceStep();
    if (pendingStep) return devicePendingReply(pendingStep, 'restart');
    if (command.confirm !== true) {
      let more;
      try { more = await wouldLose(); } catch { more = ['unknown']; }
      const step = await readStep().catch(() => null);
      const loses = [...new Set([...(step !== null ? ['passkey_step'] : []), ...(Array.isArray(more) ? more : ['unknown']), 'page_state'])];
      return { ok: false, code: 'restart_would_lose', loses,
        why: RESTART_WOULD_LOSE_WHY, confirm: RESTART_CONFIRM_IN_WORDS };
    }
    const restarted = typeof restartHeadless === 'function' ? await restartHeadless() : await authorize(command);
    if (!restarted || restarted.ok === false) {
      return { ok: false, code: 'handoff_restart_failed', error: 'the browser could not restart without a window', ...(restarted?.why ? { why: restarted.why } : {}) };
    }
    shown = false; shownAt = null; concealed = true;
    await passkeySteps?.ensure?.().catch(() => null);
    return { ok: true, handoff: 'local', shown: false, restarted: true, window: 'none',
      reloaded: true, ...(restarted.url ? { url: restarted.url } : {}),
      says: RESTART_DONE_SAYS };
  }
  return {
    get shown() { return shown; },
    concealed: () => concealed,
    personAtWindow: () => authorizedHeaded() && shown,
    enabled: () => requested?.enabled === true && !operatorWindow(),
    conceal,
    windowsChanged: () => concealed ? conceal() : Promise.resolve(false),
    // W9 inside a recovery: conceal, bounded. A browser command that never answers holds nothing: past the bound the page
    // stays as it is, later concealment no longer waits on the stuck one, and the answer (for the next reply) says the
    // window could not be concealed, in hide's still-on-screen shape. null: concealed (or nothing to conceal).
    async concealWithin(ms = CONCEAL_BOUND_MS) {
      let timer;
      const bound = new Promise(resolve => { timer = setTimeout(() => resolve('timeout'), ms); timer.unref?.(); });
      const sent = { minimize: false };
      const work = conceal({ sent });
      const outcome = await Promise.race([work.then(() => 'done', () => 'failed'), bound]);
      clearTimeout(timer);
      if (outcome === 'done') return null;
      if (outcome === 'timeout' && concealWork === work) concealWork = Promise.resolve();
      // Truthful: what was sent, and no claim about the window's state that nothing read (shown: null, unknown).
      return { ok: true, shown: null, state: 'unknown', concealed: false, code: 'window_still_on_screen',
        tried: sent.minimize ? ['minimize'] : [], ...(outcome === 'timeout' ? { timedOutMs: ms } : {}),
        why: WINDOW_NOT_CONCEALED_WHY, next: HIDE_STILL_ON_SCREEN_NEXT };
    },
    // W4: the person closed the window; nothing of it remains on screen.
    forgetWindow() { shown = false; shownAt = null; concealed = true; },
    async handle(command) {
      const action = command?.action ?? 'status';
      if (!['show', 'hide', 'status'].includes(action)) {
        return { ok: false, code: 'handoff_action_invalid', error: 'handoff takes action show, hide or status' };
      }
      // Under auto the operator owns the visible window, exactly as on main.
      if (operatorWindow()) return { ...unavailable(), ...(action === 'status' ? await pageStatus(false) : {}) };
      if (!requested?.enabled) return { ...unavailable(), ...(action === 'status' ? await pageStatus() : {}) };
      // W5: after the person's close, an agent's yes by itself opens nothing.
      const markAtStart = action === 'show' ? markNow() : null;
      if (markAtStart && !reopenAllowed({ command, consent: consentNow() })) return windowClosedByPersonReply({ mark: markAtStart });
      // H7 (the routing seat, 19 Nov 2026): a window never cuts a pending sign-in on the person's device. Showing a browser
      // not yet headed relaunches it, which reloads this page: with such a step pending it is refused, as the account
      // lane refuses, and nothing relaunches. Already headed, showing reloads nothing.
      const pendingStep = action === 'show' && !authorizedHeaded() ? deviceStep() : null;
      if (pendingStep) return devicePendingReply(pendingStep, 'show');
      // A plain show preserves the document. Only an explicit restart can create a missing window.
      if (action === 'show' && !authorizedHeaded() && command.restart !== true) return existingWindowUnavailable();
      if (action === 'show' && needsYes(command)) return consentRefusal();
      if (action === 'show') {
        const asYes = command.personSaidYes === true || (consentNow() === 'ask' && rememberedNow());
        const admission = await authorize(command);
        if (admission?.ok === false || admission?.code === 'handoff_window_unavailable') return admission;
        if (!authorizedHeaded()) return existingWindowUnavailable();
        // D-526: disarm BEFORE the person's own authenticator can answer.
        await passkeySteps?.dispose?.();
        await concealWork.catch(() => {});
        if (needsYes(command)) {
          await passkeySteps?.ensure?.().catch(() => null);
          return consentRefusal();
        }
        // Drain earlier concealment before intentional placement; a new page
        // event during this show must not minimize the window being shown.
        concealed = false;
        const mine = ++generation;
        let compositorWhy = null;
        // W8: a close recorded while this show ran (its recovery comes first), or a window gone, is never answered shown.
        const closedMeanwhile = () => { const mark = markNow(); return mark && mark.at !== markAtStart?.at ? mark : null; };
        const checkPlacement = () => {
          if (mine !== generation) throw Object.assign(new Error('window request superseded'), { code: 'handoff_superseded' });
          if (needsYes(command)) throw Object.assign(new Error('window consent changed'), { code: 'window_consent_required' });
          if (closedMeanwhile() || goneNow()) throw Object.assign(new Error('window gone'), { code: 'handoff_window_gone' });
        };
        try {
          const placed = await withWindow(async ({ session, windowId }) => {
            checkPlacement();
            await session.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'normal' } });
            checkPlacement();
            await session.send('Browser.setWindowBounds', { windowId, bounds: { ...windowBounds } });
            checkPlacement();
            await session.send('Page.bringToFront');
            const bounds = (await session.send('Browser.getWindowBounds', { windowId }))?.bounds ?? null;
            checkPlacement();
            if (bounds && bounds.windowState === 'normal' && windowOnScreen(bounds)) {
              if (presentWindow) {
                // Chrome can report normal while the compositor keeps the window on special:minimized.
                let visible = false;
                try { visible = await presentWindow(checkPlacement); }
                catch (error) { compositorWhy = typeof error?.why === 'string' ? error.why : null; /* unreadable compositor */ }
                checkPlacement();
                if (!visible) return null;
              }
              // Mark presence before detaching the CDP session. The detach hook may re-arm APC's authenticator.
              recordShown(true);
              shown = true; shownAt = clock();
            }
            return bounds;
          });
          checkPlacement();
          if (!placed || placed.windowState !== 'normal' || !windowOnScreen(placed)) {
            if (presentWindow) await conceal({ force: true }).catch(() => {});
            recordShown(false);
            concealed = true;
            shown = false;
            shownAt = null;
            await passkeySteps?.ensure?.().catch(() => null);
            return { ok: true, handoff: 'local', shown: false, code: 'handoff_window_not_visible',
              ...(placed ? { window: windowOf(placed) } : {}), ...(await pageStatus(false)),
              why: compositorWhy ?? 'The browser window could not be confirmed visible on the desktop.', next: WINDOW_NOT_VISIBLE_NEXT };
          }
          if (markAtStart) { try { clearClosedMark(); } catch { /* the reopen stands; the mark is the store's */ } }
          const consent = asYes ? 'person_said_yes' : 'auto';
          journal('window.shown', { consent, ...(consent === 'person_said_yes' ? { assertedBy: 'agent' } : {}) });
          return { ok: true, handoff: 'local', shown: true, ...(placed ? { window: windowOf(placed) } : {}), ...(await pageStatus()),
            ...(admission?.ceremony ? { ceremony: admission.ceremony } : {}),
            // W5 (ruling 3): a window opened after the person's close says when the earlier one was closed.
            ...(markAtStart ? { closedAt: markAtStart.at } : {}),
            next: 'the person acts in the browser window now on screen (their passkey, their device); look with {"op":"handoff","action":"status"}, then hide' };
        } catch (error) {
          if (generation !== mine) return { ok: false, code: 'handoff_superseded', why: 'A newer window request took precedence.' };
          // (round 5: a question that ran into its bound is not evidence that the window is gone)
          const silent = error?.code === 'handoff_browser_not_answering' && closedMeanwhile() === null && !goneNow();
          const gone = silent || error?.code === 'handoff_window_gone' || closedMeanwhile() !== null || goneNow()
            || /no target with given id|target closed|no web contents|no window with given id/iu.test(String(error?.message ?? ''));
          if (!gone) await conceal({ force: true }).catch(() => {});
          else { shown = false; shownAt = null; concealed = true; }
          await passkeySteps?.ensure?.().catch(() => null);
          if (error?.code === 'window_consent_required') return consentRefusal();
          if (silent) {
            return { ok: false, code: 'handoff_browser_not_answering',
              why: 'the browser stopped answering while the window was being shown (no answer in 3 s). Whether the window is on screen is not known. Nothing was closed.',
              next: 'wait a moment, then look: {"op":"handoff","mode":"local","action":"status"}; show again if the window is not on screen' };
          }
          if (gone) {
            const mark = closedMeanwhile();
            return mark ? windowClosedByPersonReply({ mark })
              : { ok: false, code: 'handoff_window_gone', shown: false, opened: false,
                why: 'the browser window went away while it was being shown; nothing is on screen',
                next: 'carry on: the next op recovers the session without a window' };
          }
          throw error;
        }
      }
      if (action === 'hide') {
        if (command.restart === true) return hideWithRestart(command);
        const wasShown = shown;
        const hiding = conceal({ force: true, verify: true }); // Close the foreground gate before any awaited page read.
        const [status, hidden] = await Promise.all([pageStatus(wasShown), hiding]);
        const placed = authorizedHeaded() ? await withWindow(async ({ session, windowId }) => readBounds(session, windowId)) : null;
        // W6 step 5: a window still on screen is said, with what was tried. Hide never restarts the browser by itself, and
        // APC's authenticator is not re-armed while the person may still act at a visible window.
        const still = (Array.isArray(hidden) ? hidden : []).filter(row => row.onScreen);
        if (still.length || windowOnScreen(placed)) {
          shown = true; shownAt ??= clock();
          const tried = [...new Set((Array.isArray(hidden) ? hidden : []).flatMap(row => row.tried))];
          journal('window.hide', { ok: false, code: 'window_still_on_screen' });
          return { ok: true, handoff: 'local', shown: true, code: 'window_still_on_screen', tried,
            ...(placed ? { window: windowOf(placed) } : {}), ...status,
            why: HIDE_STILL_ON_SCREEN_WHY, next: HIDE_STILL_ON_SCREEN_NEXT };
        }
        await passkeySteps?.ensure?.().catch(() => null);
        // Ruling 6: hidden means minimised or off the screen, read back; the reply says which (unread: as before).
        const rows = Array.isArray(hidden) ? hidden : [];
        const hiddenBy = rows.some(row => offScreen(row.bounds)) || (placed && offScreen(placed)) ? 'off_screen'
          : rows.some(row => row.bounds?.windowState === 'minimized') || placed?.windowState === 'minimized' ? 'minimised' : null;
        return { ok: true, handoff: 'local', shown: false, ...(hiddenBy ? { hiddenBy } : {}), ...(placed ? { window: windowOf(placed) } : {}), ...status };
      }
      const mark = markNow();
      return { ok: true, handoff: 'local', shown, ...(shownAt !== null ? { since: Math.max(0, clock() - shownAt) } : {}),
        ...(mark && !shown ? { closedByPerson: { at: mark.at } } : {}),
        ...(await pageStatus()) };
    },
  };
}
