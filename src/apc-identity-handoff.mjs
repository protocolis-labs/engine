// OAUTH16 part 2 (the owner, 16 Nov 2026): the identity hand-off. When the person is to act on an account-lane page (a
// captcha, a challenge), the engine shows THAT account's own profile, signed in, at its current page, and hands the
// profile back to the identity kernel afterwards, so the agent continues on the account lane with what the person did
// (cookies, a cleared challenge) kept. It reuses the broker's one headed launcher (src/apc-broker-signin-window.mjs):
// kernel custody (acquireProfile: checkpoint and close the headless browser, write the lease), the account's Camoufox
// profile launched headed, releaseProfile on close. It never shows another browser in its place: a window that cannot
// open is said, with the reason. Consent is the session's window consent (ask: the person's yes, personSaidYes).
// Relay is a separate feature and plays no part here. No cost on any other op: it runs only for a handoff with identityId.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { openBrokerSignInWindow, killProfileProcesses } from './apc-broker-signin-window.mjs';
import { publicUrl } from './apc-receipt-projection.mjs';
import { reopenAllowed, windowClosedByPersonReply, windowConsentRefusal } from './pure/window-consent.mjs';
import { hostHasDisplay } from './apc-handoff-local.mjs';
import { classifyWallText, isWallTitle } from './browser-kernel-wall-vocabulary.mjs';
import { challengeFrameSeen } from './pure/challenge-frame.mjs';

const WHY = Object.freeze({
  no_display: 'this machine has no display a person could use',
  not_https: 'the account\'s page is not an HTTPS page, so it is not shown in a window',
  identity_profile_in_use: 'the account\'s profile is held by another local client (another window has it open)',
  broker_window_timeout: 'the account\'s window did not open in time',
  identity_custody_invalid: 'the account\'s profile could not be handed over',
  identity_custody_unreadable: 'the account\'s profile custody could not be read; its profile was preserved',
  identity_close_failed: 'the account\'s headless browser could not be checkpointed and closed; its profile was preserved',
  identity_account_required: 'this is not a saved account\'s identityId',
  identity_url_invalid: 'the account\'s page is not an HTTPS page, so it is not shown in a window',
});
const NEVER = 'No other browser window was shown in its place.';
const words = code => WHY[code] ?? 'the account\'s window could not open';
const sameAddress = (a, b) => { try { const x = new URL(a), y = new URL(b); return x.origin === y.origin && x.pathname === y.pathname; } catch { return false; } };

// The owner (16 Nov 2026): the window is for the most complex challenges only, a puzzle the engine's own handling did
// not clear (drag, select), or a person-only step (passkey, phone prompt); never a routine check the engine handles.
// H7 (the owner, 19 Nov 2026): that is what the engine REPORTS; it never refuses an explicit show for it. Nothing opens
// the window but an explicit show the session's window consent allows.
// Steps done in THIS browser open the window (a passkey or method choice, a consent screen). Steps done on another
// device (a phone prompt, a number match) or relayed (a code) never do: taking the profile closes the headless page and
// would end the pending sign-in; the person approves on their device while the agent waits on the account lane.
const PERSON_STEPS = new Set(['verify', 'consent', 'passkey']);
const ELSEWHERE_STEPS = Object.freeze({
  approve_on_device: 'approve the sign-in on your device (the prompt it sent)',
  number_match: 'match the number on your device',
  enter_code: 'give the code: the agent enters it with identityRespondChallenge',
});
function profileProcesses(profileDir) {
  const found = [];
  killProfileProcesses(profileDir, { kill: pid => found.push(pid) });
  return found;
}
const alive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error?.code === 'EPERM'; } };
// The account lane's own recognition, reused as it stands: its wall rule over the page's text, frames included
// (classifyWallText with the lane's first-2,000-characters reach, and a wall title), and describe's verification note
// on a checkbox inside a captcha container. Read only when a hand-off is asked for.
// H7 rule 2 (19 Nov 2026): then a challenge widget hosted in a frame, from the same two reads (each frame's own text
// under its name, describe's frame and frameName; src/pure/challenge-frame.mjs), past the 2,000 characters the page's
// own text may fill. The text is read whole (the lane's own bound), so a long page's frames are in it.
async function recognizedChallenge(request, identityId, observed) {
  if (typeof observed?.title === 'string' && isWallTitle(observed.title)) return { by: 'title' };
  const read = await request({ op: 'page', identityId, action: 'text', limit: 64_000 }, { timeoutMs: 20_000 }).catch(() => null);
  if (typeof read?.text === 'string' && classifyWallText(read.text, { requireNoForm: false, maxChars: Infinity, scanChars: 2_000 }).kind === 'challenge') return { by: 'wording' };
  const described = await request({ op: 'page', identityId, action: 'describe' }, { timeoutMs: 20_000 }).catch(() => null);
  const fields = Array.isArray(described?.model?.fields) ? described.model.fields : [];
  if (fields.some(field => typeof field?.verificationNote === 'string')) return { by: 'captcha_widget' };
  const framed = challengeFrameSeen({ read: typeof read?.text === 'string' ? read.text : null, model: described?.model ?? null });
  if (framed !== null) return { by: 'challenge_frame' };
  // A CROSS-ORIGIN frame's own document is in neither read above (the W5 real run, 20 Nov 2026); its ELEMENT is, in the
  // page's own document: one more read of that document only, asked only when nothing above was seen.
  const owners = await request({ op: 'frameOwners', identityId }, { timeoutMs: 10_000 }).catch(() => null);
  return challengeFrameSeen({ elements: Array.isArray(owners?.frames) ? owners.frames : [] }) !== null ? { by: 'challenge_frame' } : null;
}
// H7 rule 1 (the owner, 19 Nov 2026: "If the user asks the agent to show me the window, they should show the window from
// their current step"): an explicit show is never vetoed by detection. What detection found is reported.
const NO_CHALLENGE = 'no challenge recognised on this page';
const SITE_BLOCKED_SIGN_IN = 'the site blocked the sign-in; a window does not change that';
export function createIdentityHandoff({ request, openWindow = openBrokerSignInWindow, consent = () => 'ask', wallOf = () => null,
  patienceMs = 15_000, pollMs = 3_000, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  challengeOn = (identityId, observed) => recognizedChallenge(request, identityId, observed),
  grant = () => {}, hasDisplay = () => hostHasDisplay(), journal = () => {}, clock = Date.now, stateRoot = null,
  // WINDOWS01013 (WINDOWS-BUILD-BRIEF.md). W1: this account's own remembered yes (no fallback to the session's).
  remembered = () => false,
  // W3a/W5: the person's close of this account's window, kept BESIDE the account's row (the hand-off replaces that row
  // at every show), here in memory and, through these, in the session's record file: the mark ({ at }) with the drop of
  // that account's yes, read back, and cleared when the person asked again.
  markClosed = () => null, closedMark = () => null, clearClosedMark = () => {},
  isAlive = alive, readLease = file => readFileSync(file, 'utf8'), profileInUse = profileDir => profileProcesses(profileDir).length > 0 } = {}) {
  const windows = new Map();
  // A previous owner that died holding the profile (its lease names a holder process that is gone, and no browser runs
  // on the profile) is released with that lease, under the kernel's own rule; a live holder is never touched.
  async function releaseStale(identityId, profileIdentityId) {
    if (typeof stateRoot !== 'string') return false;
    const dir = path.join(stateRoot, 'identities', profileIdentityId ?? identityId);
    let lease;
    try { lease = JSON.parse(readLease(path.join(dir, 'custody.json'))); } catch { return false; }
    if (!Number.isSafeInteger(lease?.holderPid) || typeof lease.leaseId !== 'string' || isAlive(lease.holderPid)) return false;
    if (profileInUse(path.join(dir, 'profile'))) return false;
    const released = await request({ op: 'releaseProfile', identityId, leaseId: lease.leaseId, holderPid: lease.holderPid, closed: true },
      { timeoutMs: 30_000 }).catch(() => null);
    if (released?.ok === true) journal('identity.window.staleReleased', { ok: true });
    return released?.ok === true;
  }
  const continueWith = (identityId, url) => url
    ? `continue with ops carrying "identityId":${JSON.stringify(identityId)}: its page reopens headless on the same profile (what the person did there is kept); {"op":"navigate","url":${JSON.stringify(url)},"identityId":${JSON.stringify(identityId)}} returns to where the window was left`
    : `continue with ops carrying "identityId":${JSON.stringify(identityId)}: its page reopens headless on the same profile`;
  const closedReply = (identityId, row) => ({ ok: true, handoff: 'identity', identityId, shown: false,
    ...(row?.closedBy ? { closedBy: row.closedBy } : {}), released: row?.released !== false,
    ...(row?.lastUrl ? { url: publicUrl(row.lastUrl) } : {}),
    ...(row?.released === false ? { custodyHeld: true, error: 'the account\'s profile is still held: hide again, or check its status' }
      : { next: continueWith(identityId, row?.lastUrl ? publicUrl(row.lastUrl) : null) }) });

  const closedMarks = new Map();
  const markOf = identityId => {
    let stored = null;
    try { stored = closedMark(identityId) ?? null; } catch { stored = null; }
    return stored ?? closedMarks.get(identityId) ?? null;
  };
  const rememberedFor = identityId => { try { return remembered(identityId) === true; } catch { return false; } };
  // W3a: the close the hand-off notices writes the mark for that account and drops that account's yes.
  function personClosed(identityId) {
    let mark = null;
    try { mark = markClosed(identityId) ?? null; } catch { mark = null; }
    closedMarks.set(identityId, { at: mark?.at ?? new Date(clock()).toISOString(), kind: 'account', identityId });
  }
  async function show(command, identityId) {
    const open = windows.get(identityId);
    if (open?.window && !open.window.isClosed()) {
      return { ok: true, handoff: 'identity', identityId, shown: true, already: true, url: publicUrl(open.window.url() ?? open.lastUrl),
        since: Math.max(0, clock() - open.openedAt) };
    }
    // W5: after the person's close, an agent's yes by itself opens nothing.
    const markAtStart = markOf(identityId);
    if (markAtStart && !reopenAllowed({ command, consent: consent() })) return windowClosedByPersonReply({ mark: markAtStart, identityId });
    if (!hasDisplay()) return { ok: false, code: 'identity_window_unavailable', reason: 'no_display', identityId, error: `${WHY.no_display}. ${NEVER}` };
    let observed;
    try { observed = await request({ op: 'observe', identityId }, { timeoutMs: 20_000 }); }
    catch (error) {
      const code = typeof error?.code === 'string' ? error.code : 'identity_page_unavailable';
      return { ok: false, code: 'identity_page_unavailable', reason: code, identityId,
        error: `the account's page could not be read (${code}). ${NEVER}` };
    }
    // Another local client (a broker sign-in window, another owner) holds the profile: say so, launch nothing.
    if (observed?.identity?.browser === 'external') {
      if (!await releaseStale(identityId, observed.identity.profileIdentityId)) {
        return { ok: false, code: 'identity_window_unavailable', reason: 'identity_profile_in_use', identityId, error: `${WHY.identity_profile_in_use}. ${NEVER}` };
      }
      try { observed = await request({ op: 'observe', identityId }, { timeoutMs: 20_000 }); } catch { observed = null; }
    }
    const noPage = () => ({ ok: false, code: 'identity_page_unavailable', reason: 'no_page', identityId,
      error: `the account has no open page to show: open it with {"op":"navigate","url":…,"identityId":${JSON.stringify(identityId)}} first. ${NEVER}` });
    let url = typeof observed?.page === 'string' && observed.page ? observed.page : null;
    if (!url) return noPage();
    // What the engine's own handling left is REPORTED (H7 rule 1): a challenge still standing on the page now, or a
    // person-only step the kernel reports. A challenge a navigate already waited on is taken as left; one seen now (after
    // a click, say) is given the same chance the account lane's navigate gives a wall (its passive wait) before it counts.
    // A person step on another device: the window would end it (a safety stop, not a detection veto; the routing seat's
    // decision 2, 19 Nov 2026). Say what the person does; the agent waits, then asks again.
    const deviceStep = page => {
      if (!(page?.challenge === true && Object.hasOwn(ELSEWHERE_STEPS, page.pendingAction))) return null;
      // A number match carries its number, worded as the broker's sign-in flow words it; unread, it is never guessed.
      const number = page.pendingAction === 'number_match' && /^\d{1,3}$/u.test(page.humanStep?.number ?? '') ? page.humanStep.number : null;
      const step = page.pendingAction !== 'number_match' ? ELSEWHERE_STEPS[page.pendingAction]
        : number ? `select this number on your device: ${number} (Select this number on your device.)`
          : 'a number match is required, but the target could not be read. Do not guess';
      return { ok: true, handoff: 'identity', identityId, shown: false, needed: false, url, pendingAction: page.pendingAction,
        ...(number ? { number } : {}),
        why: `no window: ${step}. Opening the account's window would close its page and end the pending sign-in: approve on your device first, then ask again.`,
        next: `wait on the account lane: {"op":"identityObserve","identityId":${JSON.stringify(identityId)}} until the sign-in moves on` };
    };
    const personStepOf = page => (page?.challenge === true && PERSON_STEPS.has(page.pendingAction) ? page.pendingAction : null);
    let refused = deviceStep(observed);
    if (refused) return refused;
    // A record that a navigate's wait left a wall only spares this page a second wait; what is reported is what the
    // CURRENT page shows.
    const wall = wallOf(identityId);
    const waited = wall?.kind === 'challenge' && wall.cleared === false && (!wall.url || sameAddress(wall.url, url));
    let personStep = personStepOf(observed);
    let seen = personStep ? null : await challengeOn(identityId, observed);
    if (seen && !waited) {
      const until = clock() + patienceMs;
      while (seen && clock() < until) {
        await sleep(Math.min(pollMs, Math.max(0, until - clock())));
        const again = await request({ op: 'observe', identityId }, { timeoutMs: 20_000 }).catch(() => null);
        // EVERY read in the wait is the observation that decides (the reader's C1 and R1, 19-20 Nov 2026), whether the
        // page moved or kept its address (a one-page sign-in keeps its path from step to step). No page: the no-page
        // refusal. A step on the person's device or a person step ends the wait, decided below. A page that moved is
        // read now, with no second wait.
        if (typeof again?.page !== 'string' || !again.page) return noPage();
        const moved = !sameAddress(again.page, url);
        url = again.page; observed = again;
        if (deviceStep(observed) || personStepOf(observed)) break;
        seen = await challengeOn(identityId, observed);
        if (moved) break;
      }
      // One decision on the last observation, in the base's order: a step on the person's device (refused), a person step,
      // a challenge seen there, else asked.
      refused = deviceStep(observed);
      if (refused) return refused;
      personStep = personStepOf(observed);
      if (personStep) seen = null;
    }
    const left = seen;
    // H7 rule 1: nothing seen and no person step is reported, never a refusal: the person asked for the window.
    const asked = !left && !personStep;
    let target;
    try { target = new URL(url); } catch { target = null; }
    if (target?.protocol !== 'https:') return { ok: false, code: 'identity_window_unavailable', reason: 'not_https', identityId, url, error: `${WHY.not_https}. ${NEVER}` };
    // The session's window consent, as for every window (ask: the person's yes; auto: as the person set it).
    // W1: this account's own yes, in this call or remembered. W2: the refusal never hands the yes over; its next step is
    // the route with no window where one exists (a passkey step: the broker's own passkey), then the question.
    const remembers = consent() === 'ask' && rememberedFor(identityId);
    if (consent() === 'ask' && command.personSaidYes !== true && !remembers) {
      return windowConsentRefusal();
    }
    if (command.personSaidYes === true) { try { grant(identityId); } catch { /* consent is recorded best-effort, as the local hand-off's */ } }
    // The window opens at the page's full address (query included: a challenge, phone or authorize page needs it); it
    // goes to the launcher only. Replies keep the public form.
    const raw = await request({ op: 'currentAddress', identityId }, { timeoutMs: 10_000 }).catch(() => null);
    const launchAt = typeof raw?.url === 'string' && sameAddress(raw.url, url) ? raw.url : url;
    const row = { window: null, openedAt: clock(), lastUrl: launchAt, closedBy: null, released: true };
    windows.set(identityId, row);
    try {
      row.window = await openWindow({ request, identityId, url: launchAt, launchTimeoutMs: 30_000,
        // The person closed the window: the launcher already released the profile (or says it could not).
        onClosed: ({ custodyHeld = false } = {}) => {
          const byPerson = row.closedBy === null;
          row.closedBy ??= 'person'; row.released = !custodyHeld;
          if (byPerson) personClosed(identityId);
          journal('identity.window.closed', { by: 'person', released: !custodyHeld });
        } });
    } catch (error) {
      windows.delete(identityId);
      // The launcher already ended a window that would not close (by its profile) and released it. A release that still
      // failed is retried once here; no handle without a page is ever kept.
      let custodyHeld = false;
      if (error?.windowHandle) { try { await error.windowHandle.close(); } catch { custodyHeld = true; } }
      const code = typeof error?.code === 'string' ? error.code : 'broker_window_failed';
      journal('identity.window.failed', { reason: code });
      return { ok: false, code: 'identity_window_failed', reason: code, identityId, error: `${words(code)}. ${NEVER}`,
        ...(custodyHeld ? { custodyHeld: true } : {}) };
    }
    if (markAtStart) { closedMarks.delete(identityId); try { clearClosedMark(identityId); } catch { /* the reopen stands */ } }
    const earlier = markAtStart ? { closedAt: markAtStart.at } : {};
    const asYes = command.personSaidYes === true || remembers;
    journal('identity.window.shown', { consent: asYes ? 'person_said_yes' : 'auto',
      ...(asYes ? { assertedBy: 'agent' } : {}) });
    const next = `the person acts in their own account window now on screen; look with {"op":"handoff","action":"status","identityId":${JSON.stringify(identityId)}}, then hide it (or the person closes it)`;
    if (asked) {
      return { ok: true, handoff: 'identity', identityId, shown: true, url, for: 'asked', detected: NO_CHALLENGE, ...earlier,
        ...(observed?.blocked === true ? { note: SITE_BLOCKED_SIGN_IN } : {}),
        window: 'the account\'s own browser profile, signed in, at its current page, shown as asked', next };
    }
    return { ok: true, handoff: 'identity', identityId, shown: true, url, ...earlier,
      for: left ? 'challenge_left' : 'person_step', ...(left?.by ? { seenBy: left.by } : {}), ...(personStep ? { pendingAction: personStep } : {}),
      window: `the account's own browser profile, signed in, at its current page: for ${left ? 'the challenge the engine\'s own handling did not clear' : 'the person\'s own step'}, never a routine check`,
      next };
  }

  async function hide(identityId) {
    const row = windows.get(identityId);
    if (!row?.window) {
      // Not ours: a lease a dead owner left is released (a live holder's never).
      const observed = await request({ op: 'observe', identityId }, { timeoutMs: 20_000 }).catch(() => null);
      if (observed?.identity?.browser === 'external' && !await releaseStale(identityId, observed.identity.profileIdentityId)) {
        return { ok: false, code: 'identity_window_unavailable', reason: 'identity_profile_in_use', identityId, error: `${WHY.identity_profile_in_use}.` };
      }
      return { ok: true, handoff: 'identity', identityId, shown: false, released: true, next: continueWith(identityId, null) };
    }
    if (!row.window.isClosed()) row.lastUrl = row.window.url() ?? row.lastUrl;
    try {
      await row.window.close();
      row.closedBy ??= 'agent'; row.released = true;
    } catch (error) {
      row.released = false;
      return { ok: false, code: 'identity_window_close_failed', identityId, custodyHeld: true,
        error: `the account's window could not be closed and its profile is still held (${typeof error?.code === 'string' ? error.code : 'close_failed'}); hide again` };
    }
    windows.delete(identityId);
    journal('identity.window.closed', { by: row.closedBy, released: true });
    return closedReply(identityId, row);
  }

  async function status(identityId) {
    const row = windows.get(identityId);
    if (!row?.window) {
      // No window: whether the account's page shows a challenge now (the same recognition, no waiting).
      let observed = await request({ op: 'observe', identityId }, { timeoutMs: 20_000 }).catch(() => null);
      if (observed?.identity?.browser === 'external' && await releaseStale(identityId, observed.identity.profileIdentityId)) {
        observed = await request({ op: 'observe', identityId }, { timeoutMs: 20_000 }).catch(() => null);
      }
      if (observed?.identity?.browser === 'external') {
        return { ok: true, handoff: 'identity', identityId, shown: false, held: true, why: `${WHY.identity_profile_in_use}.` };
      }
      const seen = observed?.page ? await challengeOn(identityId, observed) : null;
      return { ok: true, handoff: 'identity', identityId, shown: false, ...(observed?.page ? { url: observed.page, challenge: seen !== null } : {}),
        ...(observed?.challenge === true && observed.pendingAction ? { pendingAction: observed.pendingAction } : {}) };
    }
    if (!row.window.isClosed()) {
      row.lastUrl = row.window.url() ?? row.lastUrl;
      return { ok: true, handoff: 'identity', identityId, shown: true, url: publicUrl(row.lastUrl), since: Math.max(0, clock() - row.openedAt) };
    }
    return closedReply(identityId, row);
  }

  return {
    async handle(command) {
      const action = command?.action ?? 'status';
      const identityId = command?.identityId;
      if (typeof identityId !== 'string' || !identityId) return { ok: false, code: 'identity_account_required', error: 'handoff with an account needs its identityId' };
      if (!['show', 'hide', 'status'].includes(action)) return { ok: false, code: 'handoff_action_invalid', error: 'handoff takes action show, hide or status' };
      if (action === 'show') return show(command, identityId);
      if (action === 'hide') return hide(identityId);
      return status(identityId);
    },
    // The owner stops: every account window it holds closes and its profile goes back (bounded by the launcher's own).
    async dispose() {
      await Promise.all([...windows.values()].map(row => row.window && !row.window.isClosed() ? row.window.close().catch(() => {}) : null));
      windows.clear();
    },
    open: () => [...windows.entries()].filter(([, row]) => row.window && !row.window.isClosed()).map(([id]) => id),
  };
}

// A plain-session hand-off on a sign-in page that offered a saved account: one line pointing at the identity hand-off.
export function identityHandoffHint(reply, signIn) {
  if (!reply || typeof reply !== 'object' || reply.ok !== true || !Array.isArray(signIn?.identityIds) || !signIn.identityIds.length) return reply;
  const example = signIn.identityIds[0];
  // (ROUTEORDER01015 #41: signing in with the saved account, headless, through the sign-in reply's own next, comes first; showing
  // its window is the alternative.)
  return { ...reply, identityHandoff: `This is a sign-in page with a saved account: sign in with it headless through the sign-in reply's own next for it (identityId ${JSON.stringify(example)}). To show the account's own signed-in browser instead of this session's, hand off with its identityId: {"op":"handoff","action":"show","identityId":${JSON.stringify(example)}}.` };
}
