// CONSENT27: one fail-closed rule for every window on the person's screen.
import { challengePolicy } from './challenge-view.mjs';

// WINDOWS01013 (WINDOWS-BUILD-BRIEF.md, a reviewer 1 Dec 2026): a window the person closes stays closed, and a yes is
// never handed out. The owner: "Why do we need to open the window every 5 minutes? It is the whole point of the engine."
// Pure rules shared by the session's own window and an account's window: what counts as the person's close (W3), the
// reply after it (W4 step 4, W5), and the consent refusal that never carries the yes ready-made (W2).

// W3: a browser started with a window exits and the engine did not end it. The answer depends only on the window
// consent and on the evidence of a crash ('yes' | 'no' | 'unknown'). Until the fact run (brief section 7) names a source
// of that evidence, the owner passes 'unknown'.
//   'person'     the person's answer: the window stays closed (W4);
//   'as_it_was'  the browser comes back as it was (today's rule).
export const WINDOW_EXIT_TABLE = Object.freeze({
  ask: Object.freeze({ yes: 'as_it_was', no: 'person', unknown: 'person' }),
  // An explicit always-open setting (consent auto, an operator's window).
  auto: Object.freeze({ yes: 'as_it_was', no: 'person', unknown: 'as_it_was' }),
});
const crashInput = crash => (crash === 'yes' || crash === 'no' ? crash : 'unknown');
export function classifyBrowserExit({ consent = 'ask', crash = 'unknown' } = {}) {
  return WINDOW_EXIT_TABLE[consent === 'auto' ? 'auto' : 'ask'][crashInput(crash)];
}

const PAGE_LOSS = new Set(['page_closed', 'page_crashed', 'renderer_unresponsive']);
const BROWSER_LOSS = new Set(['context_closed', 'browser_disconnected']);
// W3 for the session's own browser. headed: the browser was started with a window (an explicit window setting). state:
// the kernel's loss. openedByPage: the lost page was one another page opened (a sign-in pop-up closing itself).
// endedByEngine: the engine itself ended or abandoned the browser or page (its watchdog, a stalled rotation, a close).
export function classifyWindowLoss({ headed = false, state = null, openedByPage = false, consent = 'ask', crash = 'unknown',
  endedByEngine = false } = {}) {
  // A browser with no window: a site closing its own page changes nothing.
  if (headed !== true) return { byPerson: false, reason: 'no_window' };
  if (endedByEngine === true) return { byPerson: false, reason: 'ended_by_engine' };
  if (state === 'page_closed') {
    return openedByPage === true ? { byPerson: false, reason: 'opened_by_page' } : { byPerson: true, reason: 'top_page_closed' };
  }
  if (PAGE_LOSS.has(state)) return { byPerson: false, reason: 'page_crashed' };
  if (BROWSER_LOSS.has(state)) {
    const answer = classifyBrowserExit({ consent, crash });
    return { byPerson: answer === 'person', reason: answer === 'person' ? 'browser_exited' : 'browser_comes_back', crash: crashInput(crash) };
  }
  return { byPerson: false, reason: 'not_a_loss' };
}

// The kinds of window a yes and a close mark belong to (W1).
export const WINDOW_KINDS = Object.freeze(['session', 'verification', 'account']);

// Each wording below is ONE exported constant (the a reviewer seat's ruling 9): a change of words is one listed move.
export const WINDOW_QUESTION = 'This needs your help on your screen. Would you like me to open a browser window for it?';
// W2 (ruling 4): the next step is words only: the question, and that the same call with the person's yes opens it.
export const WINDOW_CONSENT_NEXT = `ask the person: "${WINDOW_QUESTION}" If they say yes, the same show with their yes opens the window.`;
// The help's sentence (AGENT-REFERENCE.md carries it word for word).
export const WINDOW_YES_RULE = 'An agent sends the yes with its first call only when the person asked for the window in that conversation.';
// W5: the engine says plainly that it cannot check an agent's word.
export const AGENT_WORD_UNCHECKED = 'The engine cannot check an agent\'s word: it relies on the agent saying only what the person said.';

// W2: the refusal that asks for the person's yes, in the base's shape: its next step says, in words, that the same call
// with the person's yes opens the window (the help names the field).
export function windowConsentRefusal() {
  return { ok: false, code: 'window_consent_required', ask: WINDOW_QUESTION, next: WINDOW_CONSENT_NEXT };
}

export const WINDOW_REOPEN_IN_WORDS = 'It opens again only if the person asked again, after that moment, for the window: the same '
  + 'show with the field personAskedAfterClose set to true beside the yes (apc help handoff).';
export const WINDOW_CLOSED_NEXT = 'carry on without the window';
export const windowClosedWhy = at => `the person closed this window${at ? ` at ${at}` : ''}; nothing was opened`;

// W5 (ruling 2): every plain show after the person's close opens nothing and says so, and when.
export function windowClosedByPersonReply({ mark, identityId } = {}) {
  return { ok: false, code: 'window_closed_by_person', closedAt: mark?.at ?? null, shown: false, opened: false,
    ...(typeof identityId === 'string' ? { identityId } : {}),
    why: windowClosedWhy(mark?.at), next: WINDOW_CLOSED_NEXT, reopen: WINDOW_REOPEN_IN_WORDS, unchecked: AGENT_WORD_UNCHECKED };
}
// W5: the distinct statement that the person asked again after the close.
export const personAskedAgain = command => command?.personAskedAfterClose === true;
// W5 (rulings 2 and 3): whether a show may open after the person's close: with the distinct statement, or under the
// explicit always-open setting (he chose that windows open without asking; the reply says when the earlier one closed).
export const reopenAllowed = ({ command, consent }) => personAskedAgain(command) || consent === 'auto';

export const WINDOW_CLOSED_NOTICE = 'the person closed the browser window; the session carries on without one, and the window stays closed';
// W4 step 4: what the next reply says after the person's close of the session's window.
export function windowClosedNotice(mark) {
  return { closedByPerson: { at: mark?.at ?? null, kind: mark?.kind ?? 'session' }, says: WINDOW_CLOSED_NOTICE };
}

// W6 (ruling 6) and W7 wordings.
export const HIDE_STILL_ON_SCREEN_WHY = 'the browser window is still on screen: the system did not let it be minimised or moved away';
export const HIDE_STILL_ON_SCREEN_NEXT = 'carry on: the session works the same with the window on screen; the person can minimise it';
export const RESTART_WOULD_LOSE_WHY = 'a restart ends this browser and starts it again without a window: the page reloads, and what is listed in loses goes with it';
export const RESTART_CONFIRM_IN_WORDS = 'to restart anyway, send this same hide with restart and confirm both set to true';
export const RESTART_DONE_SAYS = 'the browser restarted without a window and the page reloaded: what was typed on it is gone';
export const RESTART_DEVICE_WHY = 'no restart: a sign-in step is waiting on the person\'s device. Restarting this browser would reload this page and end the pending sign-in: approve on your device first, then ask again.';

// WINDOWS01013 W2 (ruling 4): the question, and a next step in words only. The call that carries the yes is described
// in the help and in the refusal's text (`yes`); it is never given ready-made.
export const WINDOW_CONSENT_PROMPT = Object.freeze({
  ask: WINDOW_QUESTION,
  next: WINDOW_CONSENT_NEXT,
});

export function windowConsent(settings) {
  try { return challengePolicy(settings?.engine?.challenge).window; }
  catch { return 'ask'; }
}

// record is already bound to this session and settings revision by the owner.
export function headedAdmission({ requested = false, consent = 'ask', record = null } = {}) {
  if (requested !== true) return { headed: false, reason: 'not_requested' };
  if (consent === 'auto') return { headed: true, reason: 'auto' };
  if (consent === 'ask' && record?.kind === 'session' && record.assertedBy === 'agent' && record.setting === 'ask') return { headed: true, reason: 'person_said_yes' };
  return { headed: false, reason: 'window_consent_required' };
}

// SIGNINPORTABLE (the owner, 18 Nov 2026): "Unless I explicitly request it to open, it shouldn't." Whether a launch asks for
// a window at all (headedAdmission then admits it by consent, as before). A handoff show asks for its own (forWindow). A
// fresh start asks as the session's start request says (APC_HEADED_LOGIN=1, or engine.handoff "local", as the person set
// them). A launch the engine makes by itself (a kernel recovery, an owner restart) asks only as the browser it replaces was
// launched: a headless one never comes back headed.
// WINDOWS01013 ruling 1 (a reviewer, 1 Dec 2026), which replaces part of the rule above, decided by the owner's words of
// 18 Nov: under consent "ask", a program restarted while its window is hidden comes back with NO window; one whose window
// was on screen comes back with it. Under the explicit always-open setting (consent auto) it comes back as it was, its
// window concealed if it was concealed. After the person closed the window, nothing the engine launches by itself has one.
// (The owner decides wasHeaded: headedAsked in owner.mjs, from the record's shown state and the person's close mark.)
export function windowRequested({ forWindow = false, launch = 'start', requested = false, wasHeaded = false } = {}) {
  if (forWindow === true) return true;
  return launch === 'start' ? requested === true : wasHeaded === true;
}

// The only effect in this module is on the explicitly supplied environment.
// Keep the runtime's frozen launch contract unchanged.
export function admitHeadedLaunch({ env = process.env, requested = env.APC_HEADED_LOGIN === '1', consent = 'ask', record = null } = {}) {
  const admission = headedAdmission({ requested, consent, record });
  if (admission.headed) env.APC_HEADED_LOGIN = '1';
  else delete env.APC_HEADED_LOGIN;
  return admission;
}
