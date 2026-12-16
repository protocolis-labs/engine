// H7 THE PERSON'S WINDOW, rule 3 (the owner, 19 Nov 2026: "next time we hit a complex captcha, the engine tells the agent
// ... recommend the human to open this to solve"): a reply that reports a challenge or wall the engine's own handling
// could not clear carries ONE plain line for the agent, on the kernel lane and the account lane alike. It is a
// suggestion to ASK the person; the engine opens nothing and window consent is unchanged. It replaces the 0.10.4 words
// "stop and tell the person" for challenges and walls only.
// A hard block is not a challenge (the vocabulary: nothing on it can be waited out or answered): it carries NO
// suggestion; its reply says plainly that the site blocked it (the routing seat's decision 5, 19 Nov 2026).
import { isWalledState } from '../browser-kernel-wall-vocabulary.mjs';
import { routeNext } from './route-order.mjs';

export const PERSON_CAN_SOLVE = 'A person can solve this. Ask the person whether they want the window opened to solve it (`handoff show`); do not open it yourself.';
export const SITE_BLOCKED = 'The site blocked this page; a window does not change that.';
// ROUTEORDER01015 (0.10.15 item 2; census #10-#12): what the agent can do itself comes before the person. The page's other way in
// (a provider button such as "Continue with Google", "Try another way", a password sign-in) is often beside a check; the engine's
// own handling can run once more. The person line stays, last.
// (Round 2, the verify's N3: describe, not observe: observe's controls carry no words to choose by.)
export const CHALLENGE_OWN_WAY = 'The page\'s other way in comes first: describe lists its controls (a provider button such as "Continue with Google", "Try another way", a password sign-in); take one with clickPhrase.';
export const CHALLENGE_NEXT = routeNext([{ needs: 'agent', say: CHALLENGE_OWN_WAY },
  { needs: 'agent', say: 'Or let the engine try once more: {"op":"challengeResolve"}.' },
  { needs: 'person', say: PERSON_CAN_SOLVE }]);
// Round 2 (the verify's M6): where the engine's gate already ran on this document (the reply of challengeResolve itself, an
// observe or a flow whose gate settled), "try once more" would run the same handling on the same page and answer the same: a
// loop. There the page's other way in, then the person.
export const CHALLENGE_NEXT_AFTER_GATE = routeNext([{ needs: 'agent', say: CHALLENGE_OWN_WAY },
  { needs: 'person', say: PERSON_CAN_SOLVE }]);
// The account lane: its own wait can be longer (wallPatienceMs, at most 45 s), and the page's other way in is read there with identityId.
export const ACCOUNT_WALL_NEXT = routeNext([{ needs: 'agent', say: 'navigate again with a longer wallPatienceMs (at most 45000) waits it out longer;' },
  { needs: 'agent', say: 'or take the page\'s other way in (describe with identityId lists its controls: a provider button, "Try another way"; clickPhrase takes one).' },
  { needs: 'person', say: PERSON_CAN_SOLVE }]);
// (Round 2, the verify's N1: a wait that already reached the cap is not offered again.)
export const ACCOUNT_WALL_NEXT_AT_CAP = routeNext([{ needs: 'agent', say: 'Take the page\'s other way in (describe with identityId lists its controls: a provider button, "Try another way"; clickPhrase takes one).' },
  { needs: 'person', say: PERSON_CAN_SOLVE }]);
// (Round 3: the page's other way in only where the wall's own words show one; otherwise the longer wait below the cap, then
// the person; at the cap, the person line alone.)
export const ACCOUNT_WALL_WAIT_NEXT = routeNext([{ needs: 'agent', say: 'navigate again with a longer wallPatienceMs (at most 45000) waits it out longer.' },
  { needs: 'person', say: PERSON_CAN_SOLVE }]);
/** Whether a page's own words show another way in: a provider sign-in, "Try another way", a password sign-in. */
export const wordsShowOwnWay = text => typeof text === 'string'
  && /\b(?:continue|sign in|log in|login|signin) with (?:google|microsoft|github|apple)\b|\b(?:try|use|choose) (?:another|a different) (?:way|method)\b|\b(?:use|with|enter) (?:your |a )?password\b|\bpassword instead\b/iu.test(text.slice(0, 20_000));

/**
 * Whether a challenge still stands on the task's own browser after the engine's handling: the page's state now is a
 * wall (a captcha or a bot challenge; a hard block is not one) and the gate, when one ran, did not stop on a block, a
 * rate limit or a lost browser.
 */
export function challengeLeft(gate, state) {
  if (!isWalledState(state)) return false;
  if (gate === null || gate === undefined || typeof gate !== 'object') return true;
  return gate.barrier !== 'block' && gate.barrier !== 'rate_limit' && gate.stoppedBecause !== 'kernel_lost';
}

// Round 3 (the routing seat's ruling, 6 Dec 23:30Z: each route's condition is computed where the reply is built, and a
// route whose condition is false is not said): the page's other way in only where the page's last look SHOWS one; the
// engine's try only where its gate did not run on this page; the person always, last. With neither agent route, the
// person line alone (as before this build).
export const CHALLENGE_TRY_NEXT = routeNext([{ needs: 'agent', say: 'Let the engine try once more: {"op":"challengeResolve"}.' },
  { needs: 'person', say: PERSON_CAN_SOLVE }]);
/** The challenge line for what is known here: `ownWay` (the page's last look shows another way in), `gateRan`. */
export function challengeNext({ ownWay = false, gateRan = false } = {}) {
  if (ownWay === true) return gateRan === true ? CHALLENGE_NEXT_AFTER_GATE : CHALLENGE_NEXT;
  return gateRan === true ? PERSON_CAN_SOLVE : CHALLENGE_TRY_NEXT;
}
/** Whether a kernel observation shows another way in: a password sign-in (a password or username box, a credentials submit). */
export const observationShowsOwnWay = observation => Array.isArray(observation?.controls)
  && observation.controls.some(control => ['password', 'username', 'submit_credentials'].includes(control?.purpose));

/** The kernel lane's gate replies (observe, challengeResolve, runFlow, holdChallenge): the line, spread at reply level. A gate
 *  that ran (an object) means the engine's own handling already ran on this page: challengeResolve is not offered again.
 *  `observation`, the page's last look: the page's other way in is said only where it shows one. */
export const personCanSolveLine = (gate, state, observation = null) => (challengeLeft(gate, state)
  ? { next: challengeNext({ ownWay: observationShowsOwnWay(observation), gateRan: gate !== null && typeof gate === 'object' }) } : {});

/** The account lane's navigate: a wall its own wait left standing. A challenge: the line; a block: said plainly. */
export function accountWallLine(wall, { ownWay = false } = {}) {
  if (!wall || typeof wall !== 'object' || wall.cleared !== false) return {};
  if (wall.kind === 'block' || wall.now === 'block') return { next: SITE_BLOCKED };
  if (wall.kind !== 'challenge') return {};
  const atCap = Number(wall.waitedMs) >= 45_000;
  return { next: ownWay === true ? (atCap ? ACCOUNT_WALL_NEXT_AT_CAP : ACCOUNT_WALL_NEXT) : (atCap ? PERSON_CAN_SOLVE : ACCOUNT_WALL_WAIT_NEXT) };
}

/** signIn's `person_needed`, by the classifier's state: a captcha or a wall, the line; a hard block, said plainly. */
export function signInPersonNext(state, { ownWay = false } = {}) {
  if (isWalledState(state)) return challengeNext({ ownWay });
  if (state === 'automation_blocked') return `${SITE_BLOCKED} Stop and tell the person.`;
  return null;
}

// VERIFYSAY01428 (the owner's ask of 4 Dec 2026, its reply half; no click, no solver, no gate): a reply names the
// verification check that stands beside what it reports, and ranks what needs no person first. Two real replies made
// the rule (learning-loop/CHALLENGE-SAY-REAL-REPLIES.md):
// 1. A press refused because the control is disabled, on a page where the engine's own form confirmation found a
//    verification checkbox and did not see it confirmed: {"ok":false,"activated":false,"matched":1,"disabled":true,...,
//    "formConfirmation":{"performed":false,"confirmed":false}} said "disabled" and not one word about the checkbox.
// 2. signIn's person_needed on a captcha said "A person can solve this" without saying what "this" is.
// It reads only what the reply already holds (formConfirmation is the runtime's own receipt, in product words, never a
// vendor's), asks nothing of the page, presses nothing, and returns every other reply as the same object. It speaks on
// the delivered copy only (src/apc-agent-presentation.mjs): the reply the owner keeps, journals and records for replay
// is as it was. The words say only what the reply shows (the attack of 4 Dec): the runtime's look is page-wide and by
// the checkbox's wording, so the line names "a verification checkbox on this page", claims no cause, and puts a second
// look and the task's own fields before any person; signIn's state covers bot walls too, so its line says how the page
// reads. The second sentence names only this form's fields and only values the task gives: it never asks for the
// verification checkbox to be ticked, nor for a box elsewhere on the page to be filled. `verification` is the field a later attempt by the engine reports in; it is the last key, after the words,
// so a reader that cuts a long reply short keeps the words.
export const VERIFICATION_UNCONFIRMED = 'This control is disabled and a verification checkbox on this page is not confirmed.';
export const VERIFICATION_FIRST = 'First describe again: fill this form\'s empty fields from the task, then press this control if enabled.';
export const VERIFICATION_LAST = 'Last resort:';
export const VERIFICATION_PAGE = 'This page reads as a verification challenge or a bot wall.';
const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const saidWords = value => typeof value === 'string' && value.length > 0;
// "Has a next of its own", as the model rules read it (src/apc-capability-model-rules.mjs replyHasNext): a structured next counts.
const hasNext = reply => reply.next !== undefined && reply.next !== null && reply.next !== '';

/** The delivered reply, with the verification line where one of the two rules holds; otherwise the reply itself. */
export function verificationSay(command, reply) {
  if (!plainObject(reply) || Object.hasOwn(reply, 'verification')) return reply;
  if (reply.ok === false && reply.activated === false && reply.disabled === true
    && plainObject(reply.formConfirmation) && reply.formConfirmation.confirmed === false) {
    const verification = { checkbox: 'unconfirmed' };
    // Never over a next the reply already has: the fact is still said, in `verification`.
    return hasNext(reply) ? { ...reply, verification }
      : { ...reply, next: `${VERIFICATION_UNCONFIRMED} ${VERIFICATION_FIRST} ${VERIFICATION_LAST} ${PERSON_CAN_SOLVE}`, verification };
  }
  // signIn says the person line only for a state the vocabulary calls walled (signInPersonNext above): that line is the evidence.
  if (command?.op === 'signIn' && reply.state === 'person_needed' && saidWords(reply.next) && (reply.next.startsWith(CHALLENGE_NEXT) || reply.next.startsWith(CHALLENGE_TRY_NEXT) || reply.next.startsWith(PERSON_CAN_SOLVE))) { // (ROUTEORDER01015: the line signIn says now begins with the agent's own routes; a reply recorded before it, with the person line)
    return { ...reply, verification: { page: 'challenge_or_wall' }, next: `${VERIFICATION_PAGE} ${reply.next}` };
  }
  return reply;
}
