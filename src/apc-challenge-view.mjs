// The sole external-window opener. All activity is behind the opted-in, active-gate factory.
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { writeFile, unlink } from 'node:fs/promises';
import path from 'node:path';
import { hostHasDisplay } from './apc-handoff-local.mjs';
import { windowConsent, WINDOW_CONSENT_PROMPT } from './pure/window-consent.mjs';
import { availability, challengePolicy, qualifies, complexRegion, expired, viewKind, answerForms, parseAnswer, answerCounts, guideSvg } from './pure/challenge-view.mjs';
import { createLiveView, sweepLiveViewProfiles } from './apc-live-view.mjs';
import { NO_SCREEN_WHY, resolveUserDisplay } from './apc-user-display.mjs';
import { LIVE_VIEW_STEP2, liveViewAction, liveViewCounts } from './pure/live-view.mjs';
import { CAPTCHA_WIDGET_RESPONSE_FIELDS } from './pure/captcha-widget.mjs';

const CHALLENGE_WINDOW_CONSENT_PROMPT = Object.freeze({ ...WINDOW_CONSENT_PROMPT,
  next: '{"op":"handoff","mode":"challenge","action":"show","window":true,"personSaidYes":true}',
});
const NO_PENDING = { ok: false, handoff: 'challenge', code: 'challenge_view_none', error: 'no verification step is waiting for a person' };
const REF_UNAVAILABLE = { ok: false, handoff: 'challenge', code: 'typed_check_ref_unavailable', error: 'That verification check is unavailable. Describe the page for its current checks.' };
function chooseCheck(choices) {
  const listed = choices.map(({ label, ref }) => label ? `${label} (${ref})` : ref).join(', ');
  return { ok: false, handoff: 'challenge', code: 'typed_check_choice_required', choices,
    error: `Choose a verification check for challenge show or answer with --ref REF. Available checks: ${listed}` };
}
const NOTHING_PENDING = 'no challenge pending; showing the page';
// CAPTCHAHANDOFF1112: what the agent is told while the person has the page, and after a check the person solved.
const WINDOW_SHOWN = 'the whole page is on this computer\'s screen for the person; the session\'s page actions wait until the view closes; challenge status says when it clears';
// ENGINEGAPS1215: each step of closing a view is bounded and timed. A viewer that will not let go, or a runtime release
// that does not return, never holds the session's challenge queue (status, polls, page actions) past these bounds; the
// closed receipt says which step was slow and whether it finished.
export const CHALLENGE_CLOSE_VIEWER_MS = 12_000;
export const CHALLENGE_CLOSE_RELEASE_MS = 5_000;
// ENGINEGAPS1215: how long a status call waits for its turn in the queue (its poll) before it answers from the
// current state and says the queue was busy.
export const CHALLENGE_STATUS_WAIT_MS = 1_500;
export async function boundedStep(step, ms, clock = Date.now) {
  const started = clock();
  let timer;
  const outcome = await Promise.race([
    Promise.resolve().then(step).then(() => 'done', () => 'failed'),
    new Promise(resolve => { timer = setTimeout(() => resolve('timed_out'), ms); timer.unref?.(); }),
  ]);
  clearTimeout(timer);
  return { outcome, ms: Math.max(0, clock() - started) };
}
const SUBMIT_NOW = 'the person completed the check: submit the form now, its answer expires in about two minutes';
const TYPED_ANSWERED = 'the person\'s answer is typed into the check\'s box; submit the form as usual';
export function createChallengeView(options = {}) {
  const { person = 'off' } = options;
  const passive = options.passive === true || process.env.APC_GATE_MODE === 'passive';
  const available = availability({ person, challenge: options.challenge, passive });
  // Refuse before allocating mutable state, a timer, a runtime port or any I/O.
  if (!available.available) return Object.freeze({ available: false, reason: available.reason,
    handle: async () => ({ ok: true, handoff: 'unavailable', reason: available.reason, why: available.reason === 'passive_gate'
      ? 'person verification is unavailable under APC_GATE_MODE=passive' : available.reason === 'invalid_setting'
        ? 'verification help settings are invalid' : 'verification help is off' }),
    afterGate: async () => null, offer: async () => null, hint: () => null, poll: async () => null, close: async () => {} });
  const policy = challengePolicy(options.challenge ?? { person });
  // Method selection belongs to the session; window consent belongs to the person now.
  const readSettings = options.readSettings ?? (() => ({ engine: { challenge: policy } }));
  const currentConsent = () => { try { return windowConsent(readSettings()); } catch { return 'ask'; } };
  const { runtime, stateDirectory, journal = () => {}, clock = Date.now, opener = null,
    recordConsent = async () => {},
    serverFactory = http.createServer, random = () => randomBytes(24).toString('hex'),
    write = (file, bytes) => writeFile(file, bytes, { flag: 'wx', mode: 0o600 }), remove = file => unlink(file).catch(() => {}),
    every = (f, ms) => { const t = setInterval(f, ms); t.unref?.(); return () => clearInterval(t); },
    readWall,
    // CAPTCHAHANDOFF1112: the person's whole-page live view (src/apc-live-view.mjs), opened as the pinned Chrome's app
    // window (`viewerExecutable`, Linux) or by the platform's opener on a private start file; `features` by release step.
    viewerExecutable = null, liveViewFactory = createLiveView, features = LIVE_VIEW_STEP2, viewerSpawn, viewerSettleMs,
    // LIVEVIEW1112 (ruling 189): the owner hears that the person's window is about to open, has opened and has closed.
    beforeWindow = null, onWindow = null,
    // ENGINEGAPS1215: the close and status bounds (tests shorten them).
    closeViewerMs = CHALLENGE_CLOSE_VIEWER_MS, closeReleaseMs = CHALLENGE_CLOSE_RELEASE_MS, statusWaitMs = CHALLENGE_STATUS_WAIT_MS,
    // ENGINEGAPS1215 (review 1, finding 3): the picture file's removal gets the release's time.
    closePictureMs = closeReleaseMs } = options;
  // CAPTCHAHANDOFF1112 (HANDOFFDISPLAY1112, ruling 159): the screen is resolved for the viewer process on every show (the
  // session's own, the user manager's, or the one socket in its runtime folder); `display` keeps the last answer for
  // hints. A boolean `display` option fixes it (tests). The session's browser never gets these values.
  const fixedDisplay = typeof options.display === 'boolean';
  let display = fixedDisplay ? options.display : hostHasDisplay(), displayEnv = {};
  const refreshDisplay = async () => {
    if (fixedDisplay) return display;
    const resolved = await Promise.resolve().then(() => (options.resolveDisplay ?? resolveUserDisplay)()).catch(() => null);
    display = resolved?.ok === true; displayEnv = display ? { ...(resolved.env ?? {}) } : {};
    return display;
  };
  if (!fixedDisplay) refreshDisplay().catch(() => {});
  if (stateDirectory) sweepLiveViewProfiles(stateDirectory);
  let pending = null, last = 'none', live = null, view = null, stopTimer = null, shown = null, picture = null, cleared = null;
  let dismissed = null, windowFailure = null;
  // ENGINEGAPS1215: set while a close is in progress (a status that cannot take its turn in time says so).
  let closingSince = null;
  let statusInFlight = null;
  let deferredWindowRelease = false;
  let engaging = false;
  let expiredCheckKey = null;
  let chain = Promise.resolve();
  const serial = fn => { const next = chain.then(fn); chain = next.catch(() => {}); return next; };
  async function duringEngagement(fn) {
    engaging = true;
    try { return await fn(); } finally { engaging = false; }
  }
  const receipt = (op, fields) => journal(`challengeView.${op}`, fields);
  const status = () => ({ ok: true, handoff: 'challenge', status: pending ? shown ? 'shown' : 'pending' : last,
    methods: [...policy.methods], preferred: policy.methods[0], windowPermission: currentConsent(),
    seconds: pending ? Math.max(0, Math.floor((clock() - pending.at) / 1000)) : 0,
    // CAPTCHAHANDOFF1112 (review point 6): a check the person solved in the view expires in about two minutes.
    ...(!pending && last === 'cleared' && cleared === 'widget' ? { next: SUBMIT_NOW } : {}),
    // Two widgets and no working form to tell them apart: which one filled (its place and form; never its value).
    ...(shown === 'window' && view?.filled ? { filled: { widget: view.filled.index, form: view.filled.form } } : {}) });
  const refusedMethod = reason => ({ ...status(), ok: false, code: 'challenge_method_unavailable', reason,
    error: reason === 'no_display' ? 'No screen is available to this session and chat help is not selected: start the session from the desktop.'
      : reason === 'opener_failed' ? 'the verification window could not open and chat help is not selected'
        : reason === 'choose_one_method' ? 'choose one verification method per request'
          : 'this verification method is not selected; use one of the allowed methods',
    next: 'Explain the limitation to the person. Do not change their settings or keep retrying.' });
  async function closeView(why, clear = false, passive = false, retireKey) {
    if (!pending && !live && !picture && !shown && !deferredWindowRelease) return;
    const hadView = shown !== null;
    deferredWindowRelease = passive && (deferredWindowRelease || shown === 'window');
    const closing = live, counts = view?.counts ?? null, hadWindow = shown === 'window'; live = null; view = null; shown = null;
    // ENGINEGAPS1215: what the close was asked for is settled first, so a status read during the close already says it.
    const releaseId = clear && pending?.typed ? pending.region.id : undefined;
    if (clear) { pending = null; stopTimer?.(); stopTimer = null; }
    closingSince = clock();
    if (hadWindow) { try { onWindow?.(false); } catch { /* the owner's trouble never holds the close */ } }
    try {
      // The viewer process group, its profile, the capture stream and the port end before anything else is released.
      // Each wait is bounded and timed (ENGINEGAPS1215); a step that runs past its bound goes on in the background.
      const viewer = closing ? await boundedStep(() => closing.close(), closeViewerMs) : null;
      const release = typeof runtime.release === 'function'
        ? await boundedStep(() => runtime.release(releaseId, { passive, retireKey }), closeReleaseMs) : null;
      // ENGINEGAPS1215 (review 1, finding 3): the picture file's removal is bounded and timed too; one that runs past its
      // bound goes on (the file is still removed when it can be) and the receipt says it had not finished. Its step is
      // `cleanup`: the journal names no picture (receipt privacy, CHALLENGEVIEW20) and holds no path.
      const file = picture; picture = null;
      const cleanup = file ? await boundedStep(() => remove(file), closePictureMs) : null;
      const steps = {
        ...(viewer ? { viewer: { ...viewer, ...(closing.closeSteps ? { parts: closing.closeSteps } : {}) } } : {}),
        ...(release ? { release } : {}),
        ...(cleanup ? { cleanup } : {}),
      };
      if (hadView || clear) receipt('closed', { why, ...(counts ? { input: counts } : {}), ...(Object.keys(steps).length ? { steps } : {}) });
    } finally { closingSince = null; }
  }
  // CAPTCHAHANDOFF1112 (rulings 160-161; review points 5-6): the whole-page view's own close rules. True when this poll is
  // done (closed, followed a new document, or could not read the page this tick).
  const workingWidget = read => {
    const working = read.widgets.find(widget => widget.working);
    if (working) return working.index;
    const withPassword = read.widgets.filter(widget => widget.password);
    return withPassword.length === 1 ? withPassword[0].index : null;
  };
  // A new top-level document is followed while its check is unresolved, on whatever site (R05: a check's redirect may
  // leave the site). The bar is exact on every frame (each frame carries its own origin), so following never shows a
  // site under another's name (A03).
  const reanchor = async () => {
    const region = await runtime.viewport().catch(() => null);
    if (!region) return false;
    view.region = region; view.pageUrl = region.pageUrl; pending.pageUrl = region.pageUrl;
    if (!pending.typed) pending.region = region;
    return true;
  };
  async function windowPoll(passive) {
    const now = await runtime.widgets(CAPTCHA_WIDGET_RESPONSE_FIELDS).catch(() => null);
    if (!now || !view?.baseline) return true;
    const at = clock(), msPending = Math.max(0, at - pending.at);
    if (now.document !== view.baseline.document) {
      // A new top-level document: an interstitial reloads mid-check, a redirect keeps the widget unsolved. Follow it
      // while a wall or an unsolved widget remains; close as cleared only when the recheck finds neither.
      const wall = await readWall().catch(() => null);
      if (wall?.walled === true || now.widgets.some(widget => widget.length === 0)) {
        if (!await reanchor()) { last = 'none'; await closeView('region_lost', true, passive); return true; }
        view.baseline = now; view.working = workingWidget(now); view.filled = null;
        receipt('followed', { at });
        return true;
      }
      cleared = 'navigation'; last = 'cleared'; receipt('cleared', { at, msPending });
      await closeView('cleared', true, passive); return true;
    }
    // The same document: a same-document address change only re-anchors the view.
    if (now.url !== view.pageUrl && !await reanchor()) { last = 'none'; await closeView('region_lost', true, passive); return true; }
    // A widget's response field turning from empty to filled after the show (never "is filled": 160).
    const before = new Map(view.baseline.widgets.map(widget => [widget.index, widget.length]));
    const filled = now.widgets.filter(widget => widget.length > 0 && !(before.get(widget.index) > 0));
    if (filled.length) {
      const single = now.widgets.length === 1;
      if (filled.some(widget => single || widget.index === view.working)) {
        cleared = 'widget'; last = 'cleared'; receipt('cleared', { at, msPending });
        await closeView('cleared', true, passive); return true;
      }
      view.filled = filled[0];
    }
    return false;
  }
  async function finishTyped(region, passive = false) {
    if (region && !region.answered && !region.filled) return false;
    last = region?.answered ? 'answered' : region?.filled ? 'filled' : 'none';
    await closeView(region ? last : 'region_lost', true, passive, region?.checkKey);
    return true;
  }
  async function poll(passive = false, checkTyped = true) {
    if (!pending) {
      if (dismissed) {
        const wall = await readWall().catch(() => null);
        if (wall?.walled === false || (wall?.url && wall.url !== dismissed.pageUrl)) dismissed = null;
      }
      return status();
    }
    if (expired(pending.at, clock())) {
      expiredCheckKey = pending.checkKey ?? null;
      last = 'none'; await closeView('timeout', true, passive); return status();
    }
    if (shown === 'window' && view && typeof runtime.widgets === 'function' && await windowPoll(passive)) return status();
    const wall = await readWall().catch(() => null);
    // (The page's own view, H7: a page that is no wall is not a challenge cleared; it closes on hide, timeout or leaving.)
    // (TYPEDCHECK0105: nor is a typed check's form, which is never a wall: it closes on its answer, leaving, region lost,
    // hide, skip or timeout.)
    if (wall?.walled === false && pending.page !== true && pending.typed !== true) {
      receipt('cleared', { at: clock(), msPending: Math.max(0, clock() - pending.at) });
      last = 'cleared'; await closeView('cleared', true, passive);
    } else if (wall?.url && wall.url !== pending.pageUrl) {
      last = 'none'; await closeView('navigation', true, passive);
    } else if (pending.typed && checkTyped) {
      const region = await runtime.measure(pending.region.id);
      await finishTyped(region, passive);
    }
    return status();
  }
  async function measure(reveal = false) {
    if (!pending) throw new Error(NO_PENDING.error);
    const region = reveal && pending.typed
      ? await runtime.measure(pending.region.id, { reveal: true, engage: true })
      : await runtime.measure(pending.region.id);
    if (pending.typed && await finishTyped(region)) throw new Error(NO_PENDING.error);
    if (!region || region.pageUrl !== pending.pageUrl || region.origin !== pending.region.origin) {
      last = 'none'; await closeView('region_lost', true); throw new Error(NO_PENDING.error);
    }
    pending.region = region;
    if (region.offscreen) throw new Error('verification region is outside the viewport');
    return region;
  }
  async function makePicture(fallback) {
    if (!policy.methods.includes('chat')) return refusedMethod('method_not_allowed');
    if (live) await closeView('switch');
    const region = await measure();
    // TYPEDCHECK0105: a typed check's picture carries no grid over its characters; its answer is the person's text.
    const typed = pending.typed === true;
    const bytes = await runtime.capture(region, 'png', typed ? null : guideSvg(region));
    const file = path.join(stateDirectory, `challenge-${random()}.png`);
    await write(file, bytes);
    if (picture) await remove(picture); picture = file; shown = 'picture';
    receipt('shown', { kind: 'picture' });
    return { ...status(), kind: 'picture', path: file, width: region.box.width, height: region.box.height,
      answerForms: typed ? ['text: xk7p2'] : answerForms(region), instructions: region.instructions ?? '', ...(fallback ? { fallback, why: fallback === 'no_display' ? NO_SCREEN_WHY : 'the local window could not open; give this picture to the person in chat' } : {}) };
  }
  // CAPTCHAHANDOFF1112 (review point 1): the person's input goes straight to the page, in order, outside the view's
  // serial queue: no poll and no measure per event. Counts only are kept, for the closing receipt.
  async function liveInput(events) {
    const current = view;
    if (!current || shown !== 'window') throw new Error(NO_PENDING.error);
    // Each event through the frame the person was looking at (R02): its CSS size (step 2's pushed frames) or the region.
    // ... and carries that frame's document, which the runtime checks against the live document at dispatch (R02/W03).
    const actions = events.map(event => ({ ...liveViewAction(event, event.css ? { x: 0, y: 0, width: event.css.width, height: event.css.height } : current.region.box),
      ...(Number.isSafeInteger(event.document) ? { document: event.document } : {}) }));
    if (typeof runtime.liveInput === 'function') await runtime.liveInput(current.region, actions);
    else await runtime.input(current.region, actions);
    const counts = liveViewCounts(events);
    for (const key of Object.keys(counts)) current.counts[key] = (current.counts[key] ?? 0) + counts[key];
  }
  // The whole page as one JPEG (step 1's capture stream, ruling 170), with the origin of the page it was taken from (ruling
  // 156: the bar shows each frame's own top-level origin, read here, outside the page). A capture whose page changed under
  // it is dropped: the measure before and after must name the same page.
  async function wholeFrame() {
    const current = view;
    if (!current) return null;
    const documentBefore = typeof runtime.document === 'function' ? runtime.document() : null;
    const region = await runtime.measure(current.region.id);
    if (!region || view !== current) return null;
    current.region = region;
    const bytes = await runtime.capture(region, 'jpeg');
    const after = await runtime.measure(current.region.id);
    if (!after || after.pageUrl !== region.pageUrl || view !== current) return null;
    // A commit during the capture (a reload at the same address included) leaves it unattributable: dropped.
    const documentAfter = typeof runtime.document === 'function' ? runtime.document() : null;
    if (documentBefore !== documentAfter) return null;
    let origin = '';
    try { origin = new URL(region.pageUrl).origin; } catch { return null; }
    return { bytes, origin, document: documentAfter, css: { width: region.box.width, height: region.box.height } };
  }
  // CAPTCHAHANDOFF1112 (rulings 154-162): a person's yes opens the session's WHOLE page, live, in the person's own window
  // on this computer's screen, whatever is pending: a wall (its reader still decides clearance), a typed check (the
  // person types into the page's own box; no APC answer form), or nothing (H7's page view). Consent is unchanged.
  async function makeWindow(command = {}) {
    const choice = viewKind({ challenge: policy, window: true, picture: command.picture === true, display });
    if (!choice.kind) return refusedMethod(choice.reason);
    if (choice.kind === 'picture') return makePicture(choice.fallback);
    const consent = currentConsent();
    if (consent !== 'auto' && command.personSaidYes !== true) {
      return { ok: false, code: 'window_consent_required', ...CHALLENGE_WINDOW_CONSENT_PROMPT };
    }
    if (live) return { ...status(), kind: 'window', next: WINDOW_SHOWN };
    if (picture) await closeView('switch');
    // The whole viewport. A wall's pending region becomes the page (its reader decides clearance); a typed check keeps
    // its own region (the runtime holds it apart) and closes when the person's answer is in its box.
    // (A runtime with no whole-page view, as in unit fixtures, shows the pending region instead.)
    const region = pending?.page || typeof runtime.viewport !== 'function' ? await runtime.measure(pending.region.id)
      : await runtime.viewport().catch(() => null);
    if (!region) { last = 'none'; await closeView('region_lost', true); return NO_PENDING; }
    if (!pending.typed) { pending.region = region; pending.pageUrl = region.pageUrl; }
    const baseline = typeof runtime.widgets === 'function' ? await runtime.widgets(CAPTCHA_WIDGET_RESPONSE_FIELDS).catch(() => null) : null;
    view = { region, pageUrl: region.pageUrl, baseline, working: baseline ? workingWidget(baseline) : null, filled: null,
      counts: { pointer: 0, wheel: 0, keys: 0, texts: 0 } };
    // Region measurement awaits; recheck consent before anything reaches the screen.
    if (currentConsent() !== 'auto' && command.personSaidYes !== true) {
      await closeView('consent_changed');
      return { ok: false, code: 'window_consent_required', ...CHALLENGE_WINDOW_CONSENT_PROMPT };
    }
    if (command.personSaidYes === true) {
      // Verification consent never admits a session browser launch.
      try { await recordConsent({ kind: 'verification' }); }
      catch {
        await closeView('consent_unrecorded');
        return { ok: false, code: 'window_consent_record_failed', error: 'the session could not record the window consent; no window was opened' };
      }
    }
    const current = view;
    await beforeWindow?.();
    live = liveViewFactory({ stateDirectory, features, viewerExecutable, displayEnv, serverFactory, random,
      ...(viewerSpawn ? { spawn: viewerSpawn } : {}), ...(Number.isFinite(viewerSettleMs) ? { settleMs: viewerSettleMs } : {}),
      // A test's opener gets the address directly; the platform opener only ever gets the private start file (155).
      ...(opener ? { open: async (file, address) => opener(address) } : {}),
      origin: () => { try { return new URL(view?.pageUrl ?? current.pageUrl).origin; } catch { return ''; } },
      size: () => current.region.box, frame: wholeFrame, input: liveInput,
      // Lets go of anything held down in the page: every refused batch and the close call it.
      release: async () => { if (typeof runtime.liveRelease === 'function') await runtime.liveRelease(); },
      // Step 2 (ruling 170): frames pushed by the browser, acknowledged as they arrive; the capture stays the fallback.
      ...(typeof runtime.screencast === 'function'
        // Each pushed frame is labelled with its own top-level origin, read as it arrives (A03: the bar's only writer).
        ? { frames: onFrame => runtime.screencast((bytes, css, shows) => {
          if (!view || !shows) return;
          let frameOrigin = null; try { frameOrigin = new URL(shows.url).origin; } catch { return; }
          onFrame(bytes, css, { origin: frameOrigin, document: shows.document ?? null });
        }, { maxWidth: current.region.box.width * 2, maxHeight: current.region.box.height * 2 }) } : {}),
      onDone: () => serial(() => handleInner({ action: 'hide' })),
      onViewerExit: () => { serial(() => (view === current ? handleInner({ action: 'hide' }) : null)).catch(() => {}); } });
    const opened = await live.show().catch(() => ({ ok: false }));
    if (!opened.ok) {
      windowFailure = 'opener_failed';
      await closeView('opener_failed');
      return policy.methods.includes('chat') ? makePicture('opener_failed') : refusedMethod('opener_failed');
    }
    windowFailure = null;
    shown = 'window'; try { onWindow?.(true); } catch { /* the owner's trouble never holds the window */ }
    receipt('shown', { kind: 'window',
      consent: command.personSaidYes === true ? 'person_said_yes' : 'auto',
      ...(command.personSaidYes === true ? { assertedBy: 'agent' } : {}) });
    return { ...status(), kind: 'window', next: WINDOW_SHOWN };
  }
  // ENGINEGAPS1215: status takes its turn in the queue as before (its poll keeps it fresh), but waits at most
  // `statusWaitMs`. A queue held by a slow step answers from the current state, marked `queueBusy` (and `closing`, with
  // its seconds, while a close is in progress). One queued status at a time: later calls share it. A status whose own
  // turn failed is refused as before (review 1, finding 2): a failure is never shown as a busy queue.
  const TIMED_OUT = Symbol('status wait');
  async function statusNow() {
    const queued = statusInFlight ??= serial(() => handleInner({ action: 'status' })).finally(() => { statusInFlight = null; });
    let timer;
    const waited = new Promise(resolve => { timer = setTimeout(() => resolve(TIMED_OUT), statusWaitMs); timer.unref?.(); });
    try {
      const answer = await Promise.race([queued, waited]);
      if (answer !== TIMED_OUT) return answer;
    } finally { clearTimeout(timer); }
    return { ...status(), queueBusy: true,
      ...(closingSince !== null ? { closing: true, closingSeconds: Math.max(0, Math.floor((clock() - closingSince) / 1000)) } : {}) };
  }
  async function handleInner(command = {}) {
    const action = command.action ?? 'status';
    const keyed = pending?.checkKey;
    await poll(false, action !== 'answer' && action !== 'show');
    if (action === 'status') return status();
    if (action === 'hide' || action === 'skip') {
      // (The page's own view is no puzzle: skipping it dismisses nothing, and hiding it leaves nothing waiting.)
      let retireKey;
      if (action === 'skip') {
        if (pending?.typed) {
          // Bind dismissal to the current picture without revealing an offscreen box.
          const current = await runtime.measure(pending.region.id, { engage: true }).catch(() => null);
          if (current?.checkKey === pending.checkKey) retireKey = pending.checkKey;
        } else if (expiredCheckKey) {
          // Timeout already released the handles. Retire just the saved ref.
          await runtime.release?.(undefined, { passive: true, retireKey: expiredCheckKey });
        } else if (pending && pending.page !== true) dismissed = { pageUrl: pending.pageUrl };
        expiredCheckKey = null;
        last = 'none';
      }
      await closeView(action, action === 'skip' || pending?.page === true, false, retireKey); return status();
    }
    // H7 (the owner: "they should have that ability"; the routing seat's decision 1, 19 Nov 2026): a window show with
    // nothing pending is never refused for that. The view streams its region set to the WHOLE VIEWPORT (the runtime's
    // `viewport`), in the same window under the same consent, and says so. Not shown (consent, a failed opener): nothing
    // is left pending. A picture is of a challenge region, never the page; with no viewport, the refusal stays as it was.
    // TYPEDCHECK0105: a show with nothing pending takes a typed check on the page first (the person's route for it, as an
    // offer gives it); with none, everything below is as it was.
    if (action === 'show' || action === 'answer') {
      if (keyed && !pending) return NO_PENDING;
      if (command.ref !== undefined && (typeof command.ref !== 'string' || !command.ref
        || (pending && pending.checkKey !== command.ref))) return REF_UNAVAILABLE;
    }
    // CAPTCHAHANDOFF1112 (ruling 159): the screen is resolved again on every show.
    if (action === 'show') await refreshDisplay();
    if (!pending && (action === 'show' || action === 'answer')) {
      if (action === 'answer' && !policy.methods.includes('chat')) return refusedMethod('method_not_allowed');
      // An explicit, permitted show can distinguish a redrawn canvas from one
      // previously skipped. Describe never reads pixels to make that decision.
      const choice = viewKind({ challenge: policy, window: command.window === true, picture: command.picture === true, display });
      // CAPTCHAHANDOFF1112 (ruling 154; the regression of 21 Nov): a window shows the whole page, so it never runs the typed
      // scan first. The typed route stays for picture/chat and for an explicit ref.
      const wholePage = action === 'show' && choice.kind === 'window' && command.ref === undefined;
      if (!wholePage) {
        const engage = action === 'show' && (choice.kind === 'picture'
          || (choice.kind === 'window' && (currentConsent() === 'auto' || command.personSaidYes === true)));
        const result = await offerTyped({ open: false, engage, ref: command.ref, choicesOnly: action === 'answer' && command.ref === undefined });
        if (result?.choices) return result;
        if (command.ref !== undefined && !pending) return REF_UNAVAILABLE;
      }
    }
    if (!pending && action === 'show' && typeof runtime.viewport === 'function'
      && viewKind({ challenge: policy, window: command.window === true, picture: command.picture === true, display }).kind === 'window') {
      const region = await runtime.viewport().catch(() => null);
      if (region) {
        expiredCheckKey = null;
        pending = { at: clock(), pageUrl: region.pageUrl, region, page: true }; last = 'none';
        receipt('pending', { origin: region.origin, width: region.box?.width, height: region.box?.height, at: pending.at, page: true });
        stopTimer = every(() => { serial(poll).catch(() => {}); }, 1000);
        const viewed = await makeWindow(command);
        if (viewed?.ok !== false && shown !== null) return { ...viewed, detected: NOTHING_PENDING };
        if (pending?.page === true && shown === null) { pending = null; stopTimer?.(); stopTimer = null; }
        return viewed;
      }
    }
    // CAPTCHAHANDOFF1112 (W05): a window asked for with no screen to put it on says so in one line, with the way out.
    if (!pending && action === 'show' && command.window === true && policy.methods.includes('window') && !display) {
      return { ...status(), ok: false, code: 'challenge_method_unavailable', reason: 'no_display', fallback: 'no_display', why: NO_SCREEN_WHY,
        error: NO_SCREEN_WHY };
    }
    if (!pending) return NO_PENDING;
    if (action === 'show') {
      // Keep method/conflict/display refusals and permitted picture fallback first.
      const choice = viewKind({ challenge: policy, window: command.window === true, picture: command.picture === true, display });
      if (!choice.kind) return refusedMethod(choice.reason);
      // A typed check's box is revealed for its picture; a window shows the whole page as it is.
      if (pending.typed && choice.kind === 'picture') await measure(true);
      return choice.kind === 'window' ? makeWindow(command) : makePicture(choice.fallback);
    }
    if (action === 'answer') {
      if (!policy.methods.includes('chat')) return refusedMethod('method_not_allowed');
      const region = await measure(true);
      if (pending.typed) return typeAnswer(region, command.text);
      const actions = parseAnswer(command.text, region);
      await runtime.input(region, actions); receipt('answer', answerCounts(actions));
      await poll(); return pending ? makePicture() : status();
    }
    return { ok: false, code: 'challenge_action_invalid', error: 'challenge takes show, answer, hide, skip or status' };
  }
  async function typeAnswer(region, text) {
    const actions = parseAnswer(text, region);
    if (actions.length !== 1 || actions[0].kind !== 'text') throw new Error('the verification box takes text');
    const retained = await runtime.input(region, actions);
    receipt('answer', answerCounts(actions));
    if (retained !== true) return { ...status(), ok: false, code: 'typed_answer_not_retained',
      error: 'the verification box did not keep the typed answer; check the picture and try again' };
    last = 'answered'; await closeView('answered', true, false, region.checkKey); return { ...status(), next: TYPED_ANSWERED };
  }
  // The person's route for a region: pending, its receipt and its poll, and, where the person's settings open a window
  // without asking and window comes first, the view at once; then the hint. afterGate's body (a stood wall's region,
  // discovered) and the typed check's (TYPEDCHECK0105: its region from the runtime's typed setter) alike. (`open: false`:
  // an explicit show is taking the view itself.)
  async function hold(region, typed = false, { open = true } = {}) {
    dismissed = null; expiredCheckKey = null; windowFailure = null;
    pending = { at: clock(), pageUrl: region.pageUrl, region, ...(typed ? { typed: true, checkKey: region.checkKey } : {}) }; last = 'none';
    receipt('pending', { origin: region.origin, width: region.box?.width, height: region.box?.height, at: pending.at, ...(typed ? { typed: true } : {}) });
    stopTimer = every(() => { serial(poll).catch(() => {}); }, 1000);
    if (open && !region.offscreen && currentConsent() === 'auto' && policy.methods[0] === 'window') {
      const choice = viewKind({ challenge: policy, display });
      if (choice.kind === 'window') await duringEngagement(() => makeWindow());
      else if (choice.kind === 'picture') await duringEngagement(() => makePicture(choice.fallback));
    }
    return hint();
  }
  // TYPEDCHECK0105 (0.10.5.1, F3): a typed image check (src/browser-page-typed-check.mjs) is offered to the person through
  // the same route. Revalidate the pending box, picture and form before repeating its hint.
  async function offerTyped({ open = true, engage = false, ref, choicesOnly = false } = {}) {
    if (dismissed || typeof runtime.typed !== 'function') return null;
    if (pending?.typed) return hint();
    const region = await runtime.typed({ engage, offerOnly: open, ref, choicesOnly }).catch(() => null);
    if (region?.choices) {
      const choice = chooseCheck(region.choices);
      return open ? choice.error : choice;
    }
    if (choicesOnly || (ref !== undefined && region?.checkKey !== ref)) return null;
    if (region === 'weak') return 'A verification picture may need the person. ' + offerInstruction();
    if ((!region?.textbox && !region?.offscreen) || !region.checkKey) return null;
    return hold(region, true, { open });
  }
  const hint = () => {
    if (!pending) return null;
    if (shown === 'window') return WINDOW_SHOWN;
    if (windowFailure && !policy.methods.includes('chat')) return 'the verification window could not open and chat help is not selected; explain the limitation to the person and wait';
    return offerInstruction(true);
  };
  const offerInstruction = (canSkip = false) => {
    const choice = viewKind({ challenge: policy, display });
    if (!choice.kind) return 'a verification puzzle needs the person, but no selected method is available; explain that a window needs a display and chat help is not selected';
    const preference = policy.methods.length > 1
      ? ` Preferred order: ${policy.methods.join(', ')}. Use another selected method when better suited, explaining why. Order is a preference, not a retry sequence.` : '';
    const consent = currentConsent() === 'ask' && policy.methods.includes('window')
      ? ` Before opening a window, ask the person and wait for their yes. Ask: ${CHALLENGE_WINDOW_CONSENT_PROMPT.ask} On yes: ${CHALLENGE_WINDOW_CONSENT_PROMPT.next}. Choosing window as a preference is not permission to open it.` : '';
    const instruction = picture ? 'a picture is available; give the file from challenge show --picture to the person, then relay their words with challenge answer'
      : choice.kind === 'picture' ? 'offer the person this verification puzzle in chat; on yes run challenge show --picture and give them its file without inspecting the image; relay their words with challenge answer'
        : currentConsent() === 'ask' ? "On the person's yes run apc challenge show --window --person-said-yes"
          : 'a verification window is allowed without asking; use challenge show --window when the person is needed';
    return instruction + preference + consent
      + (canSkip ? ' If the person declines, use challenge skip; silence is not permission to switch methods.' : '');
  };
  return { available: true, hint,
    // Ordinary views hold their region from discovery. A typed check holds
    // its region while opening a view, displaying it, or processing an answer.
    busy: () => closingSince !== null || (pending !== null && (!pending.typed || shown !== null || engaging)),
    hasPendingOffer: () => pending?.typed === true && shown === null,
    // CAPTCHAHANDOFF1112 (review point 4): the person has the session's page in a live view; the agent's page actions wait.
    personHasPage: () => shown === 'window' && live !== null,
    // ENGINEGAPS1215: a status (an omitted action is one, as in handleInner: review 1, finding 1) waits for its turn at
    // most `statusWaitMs`, behind a poll, a close or another command, then answers from the current state.
    handle: command => (command !== null && (command?.action ?? 'status') === 'status' ? statusNow()
      : serial(() => command?.action === 'show' || command?.action === 'answer'
        ? duringEngagement(() => handleInner(command)) : handleInner(command)))
      .catch(() => ({ ok: false, code: 'challenge_view_refused', error: 'verification region or answer is unavailable; use status or show again' })),
    poll: () => serial(poll), close: () => serial(async () => { last = 'none'; await closeView('shutdown', true); }),
    afterGate: gate => serial(async () => {
      if (!qualifies(gate)) return null;
      await poll();
      if (pending && !pending.typed) return hint();
      const region = await runtime.discover();
      if (!complexRegion(region)) return hint();
      // Discovery assigns a fresh id on every call. Dismiss the page until we
      // observe it cleared or navigated, rather than treating a new id as consent.
      if (dismissed?.pageUrl === region.pageUrl) return null;
      if (pending?.typed) await closeView('superseded', true);
      return hold(region);
    }),
    // TYPEDCHECK0105: the owner's describe found a field whose words name a typed check: the person's route is offered
    // when the page holds one (a held region answers its hint, as afterGate's does). Null otherwise.
    offer: () => serial(async () => {
      // The person's page window owns the runtime region and its stream.
      if (pending?.page) {
        const present = await runtime.typed?.({ probeOnly: true });
        return present ? hint() : null;
      }
      if (pending && !pending.typed) return hint();
      await poll(true); return offerTyped();
    }),
  };
}
