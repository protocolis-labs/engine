import { onlyTravelTimes, requestsRoutePlan, routePlanAnswer } from './route-plan-answer.mjs';
import { createWarmDrive, warmRouteFields, wholeWarmLook } from './apc-warm-drive.mjs';
import { warmDriveCandidate } from './apc-warm-drive-transport.mjs';
import { typedFinish } from './pure/typed-finish.mjs';
import { searchSent } from './pure/search-sent.mjs';
import { actionKey, closesCycle, leftAddressLine } from './pure/landing-cycle.mjs';
// AGENTEFFORT36 BEGIN
import { agentEffortReceipt } from './pure/gearbox.mjs';
// AGENTEFFORT36 END
// UF24 (APC Ultra Fast Mode, 24 Oct 2026): `apc drive` — a fast chooser model runs the steps of a task on APC's
// compiled page, APC runs and verifies each one, and the agent gets back what ran and the page it left. Off unless
// the host names a chooser (apc-fast-provider.mjs fastConfig); no existing op changes.
//
// One step = one chooser question over the page (fast-surface: numbered fields, buttons, links, options, facts, the
// first lines of read) and one APC invocation running the chosen operation with describe and read appended (the next
// step's page). APC's refusals (ok:false) are never guessed past. "Several match": the chooser picks among APC's own
// candidates once. On DONE the chooser names the answer's words and APC's finish brings them on screen, `shown: true`
// only when a person would see them; the agent writes the answer. The drive stops (hands over) on DONE, BLOCKED, low
// confidence, a refusal, a repeated step, the step cap or a chooser error. The chooser never writes the answer and is
// never offered a secret, payment or personal field, a word that commits beyond the page, or a link off the site.
// A task whose compiled count asks for several values (navigate's firm `listCount` / `answer-count`, the count APC's
// finish will demand: listCountOf) and whose answer names fewer (the pick is one line) takes them from the list the
// answer belongs to, read by one extract (listValues; a ranked task's list only when the page is in that order), and
// finish shows them; a list that holds fewer is finished with those it holds and the drive hands over saying so
// (ULTRALIST28, FC-0180). No such count — the task ignored, no navigate — runs as before.
//
// runFastDrive({task, url?, send, chooser, writer?, ...}) — send(commands) runs APC commands in one invocation and
// answers {replies, ms, exit}; with url the drive navigates first, else it starts from the page the session shows.
import { createHash } from 'node:crypto';
import { recordedModel } from './apc-capability-profile.mjs';
import { sameRoute } from './pure/route-provenance.mjs';
import { commandOf, elementsOf, operationsOf, stateOf, actSummary as surfaceActSummary, rankElements, clip, guardTaskWordClick, temporalTask } from './pure/fast-surface.mjs';
import { chatQuestion, readChatAnswer, typeSafeQuestions, readTypeSafeAnswer, pickQuestion, readPick, writerQuestion,
  readWriter, compactReplyReason, typeSafePick, readTypeSafePick, typeSafeActionQuestions, readTypeSafeAction, actionCandidates, compactHandbackPage, stepClassOf, loadCompactDestinations,
  taskShapeQuestion, taskShapeChatQuestion, readTaskShape, readTaskShapeMulti, routeWords, firstJson,
  taskConditionsQuestion, readTaskConditions, plainMarked, conditionedMarked, answerLineCut, writerNotEnded } from './pure/fast-choice.mjs';
import { taskPhrases, pageLines, valueFor, listCountOf, taskRanking, listValues } from './pure/fast-phrases.mjs';
// REFUSEDUP0104: which check a refused finish spent the task's one correction on (null: it spent nothing).
import { finishRefusalCheck, WALL_CORRECTION, CHECK_HOLD_WORDS, ownerTextRead, finishReplyFacts, ownerFinishAnswer, ownerFinishVerified, sentRepeated } from './pure/finish-push.mjs';
import { openingStep } from './pure/fast-opening.mjs';
import { gearStart, gearSignal, gearStep, gearSummary, inferredComplexity, gearDoneConfirm, gearCompactConfirm, gearCompactHandback, gearArrivalAnswer, compactHandbackTable, validDriveState, gearHandUp, gearAgree, gearHandUpRoute, statedReportParts } from './pure/gearbox.mjs';
import { createDriveObservations } from './apc-drive-observations.mjs';
import { planLook, assessLook, lookSummary, fullLookAvailable, documentIdentityOf, sameDocumentIdentity, documentGate } from './pure/look-skip.mjs';
import { inheritedSince } from './apc-drive-handshake.mjs';
import { TIME_LIMIT_HANDOFF, replyWall } from './pure/drive-time-limit.mjs'; // DRIVEDEADLINE0104
import { verificationCandidates, pageVerificationCandidates, confirmFromPick, candidateKey, chooserListing, verificationControlKey, historyAdmitted } from './pure/verify-candidates.mjs';
import { chooserFaultWord, chooserFaultSaid } from './pure/chooser-fault-words.mjs'; // DRIVESAYSWHY

// ENUM29 (29 Oct 2026): the acts whose `confirm` the engine's contract takes (PAIR29); the chooser's pick rides on the
// last such act of a step (a SEARCH on a field is a fill then Enter: the press turns the page).
const ENUMERATED_WAIT_MS = 4_000;
const ENUMERATED_BUDGET_MS = 12_000;
const CONFIRM_OPS = new Set(['clickPhrase', 'check', 'fill', 'submit', 'press', 'drag']);

const READ_LINES = 60;
// The drive's own look asks for up to LOOK_LINKS links (a page's compact describe lists a few and counts the rest, so a
// task's link far down an article was never among the chooser's options; rankElements keeps the task's own words first).
// Measured 24 Oct on 48 first steps (TypeSafe, bar 0.5): compact 28 right / 7 wrong / 13 handed over, 300 links 32 / 4 / 12.
// The look printed for the agent afterwards stays compact (AGENT_LOOK).
const LOOK_LINKS = 300;
export const LOOK = Object.freeze([{ op: 'describe', full: true, links: LOOK_LINKS }, { op: 'read', limit: READ_LINES }]);
export const AGENT_LOOK = Object.freeze([{ op: 'describe', full: true }, { op: 'read', limit: READ_LINES }]);
export const HANDOFF = Object.freeze({
  done_shown: "the chooser judged the task done and APC's finish showed the answer's words on screen (the last line above)",
  done: 'the chooser judged the task done (DONE); check that the page shows it',
  blocked: 'the chooser found nothing on the page that moves the task forward (BLOCKED)',
  low_confidence: 'the chooser was not sure of the next step',
  refused: "APC refused the last step (its reply is the last line above)",
  repeat: 'the chooser asked for a step it had already run on this page',
  max_steps: 'the drive reached its step cap',
  chooser_error: 'the fast chooser did not answer',
  chooser_invalid: 'the fast chooser gave an answer the page cannot run',
  no_value: 'no value for the step was found in the task',
  no_page: 'APC returned no page description',
  navigate_failed: 'the first navigate did not succeed',
  listed_short: "the page's list holds fewer values than the task asks for; APC's finish listed those it holds (the last line above)",
  repeat_click_same_address: 'the chooser chose the same click a third time and it landed on the same address each time',
  // H12 (0.10.5 local candidate): the engine's own verdict on a standing automatic check (its words are the line above).
  automatic_check: "the page is a site's automatic check that may clear by itself; navigate to the task's address again, or wait (the engine's line above)",
});
// DRIVESAYSWHY (0.10.15, a reviewer's ruling 1 Dec 17:01Z and 17:37Z; the words in src/pure/chooser-fault-words.mjs): a drive
// that ends `chooser_error` says WHY the chooser did not answer. The closed word rides BESIDE the closed tokens, never instead
// of them (`handoff` and the step record's `end` stay `chooser_error`):
//   - the record's top-level `chooserError` (fixed and Auto alike, only on a `chooser_error` end; an engine's-agent stage
//     that follows carries it on, src/apc-drive-cli.mjs);
//   - the record's `words` (and so the text reply's head, and the hand-back the engine's own agent reads), plain words;
//   - Auto's step record: the `chooser_error` row's `chooserError`, the same word.
// Not in `lines`, the trace or the saved drive state (an owner one release older refuses a driveState key it does not read).
// CLICKCAP36: a lower gear never sends a fourth identical click onto one address. The drive keeps its last click and landing
// (clickLanding): the step's own commands as the repeat check keys them (a retarget's pick in, the bound confirm read out)
// and the drive's own full address after the step's look (state.url, query and fragment included). Two such landings are
// allowed (a menu opened, then its item chosen); the third landing of the same click on the same full address ends the
// drive with this closed word; the gear tables (pinned) take it as their `repeat` end. A WAIT or a FIND between leaves the
// count standing while the address is still that landing; any other step that ran, an address that moved, or a followed
// window starts it again. An Auto record that ends so names the capped click as `cappedClick: {click, at}` (this key and
// that address), so the agent stage's gear 1 can refuse that one pick there (src/apc-breakdown-gears.mjs). A click
// retargeted by its pick (ENUM29) also names the control APC listed for that pick: `target: {label, type, href?}`, the
// candidate's own label (not the request's words, which stay in the key) and its address when APC listed one.
const CLICK_REPEAT = 'repeat_click_same_address', CLICK_LANDINGS = 3;
// H12 (0.10.5 local candidate): a hand-back's label is the code of the same verdict whose words it carries. An automatic
// check that stands (the CHECKHOLD0101 class: its words say it may clear by itself) hands back as AUTOMATIC_CHECK, never
// 'blocked' (the chooser's BLOCKED verdict and the wall line). As with CLICK_REPEAT, the gear table and the hand-up see
// the wall's own end ('blocked'): the gears' moves are unchanged; only the label the agent reads follows the words.
const AUTOMATIC_CHECK = 'automatic_check';
// M4: the one bounded wait a gear's search step gets before it is called NOT SENT (a slow search lands after the look's own settle).
const SEARCH_WAIT_MS = 2000;
export const clickKey = commands => JSON.stringify(commands.map(({ documentIdentity, confirm, ...operation }) => operation));
const clickLanding = (op, commands, reply, url) => op === 'CLICK' && actRan(reply) && typeof url === 'string' && url
  ? { click: clickKey(commands), at: url } : null;

// Invocation-private progress: no drive-local queue/count or mutable state escapes this closure.
// credit is the only progress writer; drain replays through it after the existing lazy-load boundary.
function createDestinationLedger({ compactOn, task }) {
  let destinationModules = null, destinations = [], destinationCompleted = 0;
  const navigationProgress = [];
  const credit = step => {
    if (!compactOn || !step?.action || stepClassOf(step.action, step.listed) !== 'navigate') return;
    if (!destinationModules) {
      // Retain values, not caller-owned action/listing objects, across the deferred boundary.
      navigationProgress.push({ action: { ...step.action }, listed: step.listed?.map(element => ({ ...element, ops: element.ops?.slice() })),
        fromUrl: step.fromUrl, url: step.url });
      return;
    }
    // Preserve scanned paths observed at the dispatched navigation's origin.
    const { completed } = destinationModules[1].taskDestinationFacts({ task, url: step.fromUrl,
      destinations, completed: destinationCompleted });
    destinationCompleted = destinationModules[1].advanceDestination({ destinations,
      completed, task, words: step.action.words, url: step.url });
  };
  return Object.freeze({
    credit,
    completed: () => destinationCompleted,
    ready: () => destinationModules !== null,
    drain(modules) {
      if (destinationModules || !compactOn) return;
      destinationModules = modules;
      destinations = destinationModules[0].taskDestinations(task);
      for (const step of navigationProgress.splice(0)) credit(step);
    },
    facts({ url, phrases, actions, elements }) {
      const { completed, namedLinks, ...facts } = destinationModules[1].taskDestinationFacts({
        task, url, destinations, completed: destinationCompleted, phrases, actions, elements });
      return Object.freeze(facts);
    },
  });
}

// NEWTAB36 B / N1: a window or a dialog the act raised is named on its step line, so every hand-back carries the fact.
// An empty (or absent) opened/dialogs list leaves the line exactly as the shared renderer writes it.
const noteCut = (text, max) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);
function raisedNotes(reply) {
  if (!reply || typeof reply !== 'object') return [];
  const windows = (Array.isArray(reply.opened) ? reply.opened : [])
    .filter(win => win && typeof win === 'object' && win.earlier !== true && typeof win.url === 'string' && win.url);
  const dialogs = (Array.isArray(reply.dialogs) ? reply.dialogs : []).filter(dialog => dialog && typeof dialog === 'object');
  return [...windows.map(win => {
    let shown = win.url;
    try { const url = new URL(win.url); if (url.protocol === 'http:' || url.protocol === 'https:') shown = url.origin + url.pathname; } catch { /* as given */ }
    return `opened window: ${noteCut(shown, 120)}`;
  }), ...dialogs.map(dialog => `dialog ${noteCut(String(dialog.type ?? 'dialog'), 20)}: ${JSON.stringify(noteCut(String(dialog.message ?? ''), 120))}`)];
}
// FINISHNOTE (0.10.4, main's ruling on the R11 review): a correction the owner produced on a finish reaches whoever acts
// next. The finish's line keeps its head and verdict as before, with the owner's whole error in the verdict's place when
// the 120-character verdict would cut it, then the final-finish observation (every unmet condition and its ready call),
// on a refused or an accepted finish alike. Nothing is added when the owner said no more than the line shows.
// ONE line always (REVIEW-2 R3): every run of white space in the owner's words, line breaks, tabs and U+2028 included,
// becomes one space, so the numbered list an outside agent reads cannot be split. An error the 120-character verdict
// would cut is printed once, whole, in the verdict's own place.
const oneLine = text => text.replace(/\s+/gu, ' ').trim();
const FULL_ERROR = '\u0001apc-full-error\u0001';
function actSummary(given) {
  const { command, reply } = given;
  if (command?.op !== 'finish' || !reply || typeof reply !== 'object') return actSummaryLine(given);
  const cut = !reply.ok && typeof reply.error === 'string' && Array.from(oneLine(reply.error)).length > 120;   // clip()'s own measure
  const line = cut ? actSummaryLine({ ...given, reply: { ...reply, error: FULL_ERROR } }).replace(FULL_ERROR, () => oneLine(reply.error))
    : actSummaryLine(given);
  const observation = typeof reply.finalFinishObservation === 'string' && oneLine(reply.finalFinishObservation)
    ? oneLine(reply.finalFinishObservation) : null;
  return line + (observation ? ` — final finish: ${observation}` : '');
}
function actSummaryLine({ command, ...rest }) {
  const { documentIdentity, ...operation } = command;
  const notes = raisedNotes(rest.reply);
  if (!notes.length) return surfaceActSummary({ command: operation, ...rest });
  const note = notes.join('; '), reply = rest.reply;
  if (!reply.ok) return `${surfaceActSummary({ command: operation, ...rest })} (${note})`;
  const effect = reply.effect && typeof reply.effect === 'object' ? reply.effect : {};
  const said = effect.why || effect.reading || '';
  return surfaceActSummary({ command: operation, ...rest,
    reply: { ...reply, effect: { ...effect, why: said && said !== 'nothing' ? `${said}; ${note}` : note } } });
}
// NEWTAB36 A: the one ordinary window this act opened, when the page itself did not move and the clicked element was a link
// whose href resolves to exactly that url (an ad or tracking popup does not match). Anything else: null (today's path).
// The listed link a phrase-form CLICK (no element) names: route consolidation's rule (src/pure/fast-choice.mjs routeLink) —
// exactly one listed clickable element whose label meets the phrase under routeWords, a link with a non-empty href, not
// flagged duplicate. Anything else names no single link: null.
function phraseLink(phrase, elements) {
  const words = routeWords(phrase);
  if (!words || !Array.isArray(elements)) return null;
  const same = elements.filter(e => Array.isArray(e?.ops) && e.ops.includes('CLICK') && routeWords(e.label) === words);
  if (same.length !== 1) return null;
  const [link] = same;
  return link.kind === 'link' && typeof link.href === 'string' && link.href.trim() && link.duplicate !== true ? link : null;
}
// `here` (the act's own document is still current) already excludes a self-made change; the digest excludes any other.
export function followedWindow({ op, command, reply, element, elements, pageUrl, digestBefore, digestAfter, here } = {}) {
  if (!['CLICK', 'PRESS'].includes(op) || reply?.ok !== true || here !== true || command?.follow === true) return null;
  if (digestBefore === null || digestBefore === undefined || digestAfter !== digestBefore) return null;
  const windows = (Array.isArray(reply.opened) ? reply.opened : []).filter(win => win && typeof win === 'object' && win.earlier !== true);
  // POPUP0104: a pop-up APC kept open is never followed by navigating the page that opened it.
  if (windows.some(win => win.kept === true)) return null;
  if (windows.length !== 1 || typeof windows[0].url !== 'string') return null;
  let opened, target;
  try { opened = new URL(windows[0].url); } catch { return null; }
  if (opened.protocol !== 'http:' && opened.protocol !== 'https:') return null;
  const link = element ?? (command?.op === 'clickPhrase' ? phraseLink(command.phrase, elements) : null);
  if (link?.kind !== 'link' || typeof link.href !== 'string' || !link.href) return null;
  try { target = new URL(link.href, pageUrl); } catch { return null; }
  return target.href === opened.href ? opened.href : null;
}
// ERRPAGE36: the browser's own network-error page. Chrome commits it in place of a page whose load failed at the network (the
// site dropped, refused or timed out the connection); the owner gives a non-web address no document, so Auto's LOOK of it is
// never fresh. The address test is the runtime's navigate reset's and the frame rule's (src/pure/frame-admission.mjs).
const NETWORK_ERROR_PAGE = /^(?:chrome-error:\/\/|chrome:\/\/error(?:\/|$))/iu;
const onNetworkErrorPage = replies => (Array.isArray(replies) ? replies : []).some(reply => reply && typeof reply === 'object'
  && [reply.model?.url, reply.view?.model?.url, reply.page?.url, reply.url].some(url => typeof url === 'string' && NETWORK_ERROR_PAGE.test(url)));
// ERRPAGE36: where a CLICK was going, when the engine knows it: the listed link it named (the chosen element, or the one listed
// link a phrase-form CLICK names) with an http(s) href, never a duplicate label or a click retargeted to a picked candidate.
// A listed link never says a commit word (fast-surface's COMMIT), so loading its address again is a plain load. Else null.
function clickAddress({ op, command, element, elements, pageUrl }) {
  if (op !== 'CLICK' || command?.op !== 'clickPhrase' || Number.isInteger(command.pick)) return null;
  const link = element ?? phraseLink(command.phrase, elements);
  if (link?.kind !== 'link' || link.duplicate === true || typeof link.href !== 'string' || !link.href.trim()) return null;
  try {
    const target = new URL(link.href, pageUrl);
    return target.protocol === 'http:' || target.protocol === 'https:' ? target.href : null;
  } catch { return null; }
}
// WAYBACKLEFT0104: an http(s) address written whole, as the URL parser writes it (a relative one against the page's); else null.
const wholeAddress = (href, pageUrl) => {
  try { const target = new URL(href, pageUrl ?? undefined); return target.protocol === 'http:' || target.protocol === 'https:' ? target.href : null; }
  catch { return null; }
};
// WAYBACKLEFT0104: where a chosen CLICK leads, when the engine knows it before the act: the listed link the chooser named (that
// row's own address, a same-named twin or not) or the one listed link a click by its words names (phraseLink). Else null.
function stepAddress({ op, commands, element, elements, pageUrl }) {
  if (op !== 'CLICK' || commands.length !== 1 || commands[0]?.op !== 'clickPhrase') return null;
  const link = element ?? phraseLink(commands[0].phrase, elements);
  return link?.kind === 'link' && typeof link.href === 'string' && link.href.trim() ? wholeAddress(link.href, pageUrl) : null;
}

// AUTOPARITY35 (FC-0322) r3: Auto's history is data, recorded when the act happens: { op, ok, moved, line }. op: the act's
// engine command ops (closed set below, else `act`); ok: its deciding reply's ok === true; moved: the change is self-made (r4:
// the act ran and its own reply shows the new document); line: the full line the fixed gears render, held only while the entry is on the document
// it acted on (dropped when the entry crosses). A crossed entry's line is rendered from op/ok/moved alone: never from text.
const REDACTED_OPS = new Set(['check', 'clickPhrase', 'dismiss', 'drag', 'fill', 'find', 'press', 'search', 'submit', 'waitFor']);
const closedOps = op => { const names = (Array.isArray(op) ? op : []).map(o => (REDACTED_OPS.has(o) ? o : 'act')); return names.length ? names : ['act']; };
// The act ran: the dispatch path's own test (`unconfirmed` below the history push): an ok reply, or a delivered act whose
// enumerated read was not observed. Any other reply is handed back refused there. r4: necessary for a self-made page
// change, not sufficient (the act's own reply must show the change: selfMade at the history push).
export const actRan = reply => reply.ok === true || (reply.ok === false && reply.reason === 'confirmation_not_observed'
      && [reply.activated, reply.pressed, reply.toggled, reply.filled, reply.dragged].includes(true));
export const historyEntry = ({ op, ok, moved, line } = {}) => ({ op: closedOps(op), ok: ok === true, moved: moved === true,
  ...(typeof line === 'string' ? { line } : {}) });
// ARRIVEANSWER36: whether the hand-back read is bound to the arrival, as a closed word (never an address): `bound` when
// the read was taken at the arrival look's address (compared whole: origin, path, query and fragment) and the drive's own
// document and address are still that look's; `moved` when any of them differs; `unknown` when the read carries no
// address (the owner's bracket saw it change during the read, or gave none).
export const arrivalBinding = ({ arrivalAt, documentIdentity, url, readAddress }) => {
  if (!arrivalAt || !sameDocumentIdentity(arrivalAt.document, documentIdentity) || arrivalAt.url !== url) return 'moved';
  if (typeof readAddress !== 'string') return 'unknown';
  return readAddress === arrivalAt.url ? 'bound' : 'moved';
};
export const redactedActLine = ({ op, ok, moved } = {}) => `${closedOps(op).join('; ')} → ${ok === true ? 'ok' : 'NOT DONE'}${moved === true ? ', moved to a new page' : ''}`;

function add(stats, usage) {
  stats.promptTokens += usage.promptTokens ?? 0;
  stats.completionTokens += usage.completionTokens ?? 0;
  stats.costTicks += usage.costTicks ?? 0;
}

// The command that decides a step and its reply: the first command APC refused (the client stops there), else the last.
function outcome(commands, replies, exit) {
  for (let k = 0; k < commands.length; k++) {
    const reply = replies[k] ?? { ok: false, error: `no reply (exit ${exit})` };
    if (!reply.ok) return { at: k, command: commands[k], reply };
  }
  return { at: commands.length - 1, command: commands.at(-1), reply: replies[commands.length - 1] };
}

// pickCandidate({chooser, task, command, candidates}) → {pick, confidence, ms, …usage}: which of APC's candidates
// performs a step (also what the offline bench calls, so it scores the shipped questions).
export async function pickCandidate({ chooser, task, command, candidates = [] }) {
  if (chooser.kind === 'typesafe') {
    const r = await chooser.systemOne({ ...typeSafePick({ task, command, candidates }), ...(command?.documentIdentity ? { documentIdentity: command.documentIdentity } : {}) });
    return r.error ? { pick: null, confidence: 0, ms: r.ms, error: r.error } : { ...readTypeSafePick({ answers: r.answers, candidates }), ms: r.ms,
      promptTokens: r.promptTokens, completionTokens: r.completionTokens };
  }
  const r = await chooser.ask(pickQuestion({ task, command, candidates }), { maxTokens: 20, ...(command?.documentIdentity ? { documentIdentity: command.documentIdentity } : {}) });
  return r.error ? { pick: null, confidence: 0, ms: r.ms, error: r.error } : { ...readPick({ text: r.text, candidates }), ms: r.ms,
    promptTokens: r.promptTokens, completionTokens: r.completionTokens, costTicks: r.costTicks };
}

// minConfidence: the bar for a TypeSafe pick among APC's candidates and for a text/answer pick. A TypeSafe whole-action
// choice (the summed probability of its equivalent options) has a bar by what a wrong one costs: doneConfidence for DONE
// and BLOCKED (a premature DONE shows a guess and costs the agent a clean-up), actionConfidence for every other step
// (a wrong read, click or search is a detour APC reports). Measured 24 Oct on 28 first steps: one bar 0.8 = 11 right /
// 1 wrong / 16 handed over; 0.9 for DONE and 0.5 for the rest = 16 / 4 / 8.
// TASKSTATEJOINS B (F12): finish answers `shown` as the words it brought into view (or true); ok:true means a person would see
// them. A BOUNDED finish (the task's one turn-back spent: the owner lets it stand with its reason) claims nothing shown,
// though its `covered` and `refs` forms keep the words in `shown`: it is never reported as verified (`done_shown`).
const finishShown = reply => reply?.ok === true && reply.bounded !== true
  && (reply.shown === true || (Array.isArray(reply.shown) && reply.shown.length > 0));
// GEARVERDICT0105 (record only): the owner's verdict on a finish the DRIVE sent and the owner accepted (ok:true), its facts
// (finishReplyFacts, the confirm rule's own) and `verified`: gear 3's own test on that reply (ownerFinishVerified of the
// accepted values, ownerFinishAnswer: src/pure/finish-push.mjs, the functions the agent loop reads), and (review C2) every SENT
// line within the owner's read bound: a gear-ended run delivers the sent text, and the owner computes its verdict on the sent
// words. No page text.
// `finishVerdict.verified: true` means the owner verified the words sent against the task as it read it, with anything already
// stated for the task; it does not mean the answer was checked against statements an agent might have added.
// (G1, second review) A value sent twice that the owner's list finish saw once (sentRepeated, its own coalescing form) is not
// verified as a whole: the owner did not attest how many there are. `repeated: true` says so (present only then); the answer
// delivered is what was sent, unchanged.
const gearFinishVerdict = ({ command, reply, shown }) => { const facts = finishReplyFacts({ reply, text: command.text, shown });
  const repeated = sentRepeated(command.text);
  return { ...facts, ...(repeated ? { repeated: true } : {}),
    verified: !repeated && facts.withinVerifiedLength && ownerFinishVerified(reply, ownerFinishAnswer(command, reply)) }; };

// STEPRECORD0105 (0.10.5, 17 Nov 2026): the lower gears' decisions of ONE Auto drive invocation, in the drive's own record
// (the gears block's `stepRecord`), so that a routing rule can be COUNTED on recorded runs: which picker decided a step,
// and the chooser's confidence for it, were in no record (only in the side file of a run started with APC_GEARBOX_FILE).
// One row per decision, in order: step (the drive's step number), gear (Auto's gear when it was decided), by (chooser |
// gear2: the compact writer's step or answer | engine: the drive's own ready call | opening: the task's stated first move,
// no model), op (the choice's name; REFINE for the ready call), conf (the chooser's own confidence for that choice, two
// decimals; null where no model gave one), and on a chooser's DONE alone ans (its answer pick's own confidence, closed
// the same way: the pick the finish-alone rule reads against its bar). Then, for a decision the drive SENT: newDoc (the
// document after the step is not the one it was decided on) and ok (its deciding reply; false too for a search the drive
// judged not sent). For one it did NOT send: acted false and end, the drive's own closed end token for it (retry: the
// gear tables asked the chooser again). Numbers and closed tokens only: a value outside its list is written other /
// OTHER, a confidence outside 0..1 null. At most STEP_RECORD_MAX rows: past that, the first ones and the LAST one (the
// decision at the hand-up, the one a routing rule keys on); `left` counts the rest. An invocation's own decisions only:
// a re-entry starts its own list and nothing is saved with the continuation. NOTHING reads it: no gate, route, gear,
// timing or reply (tests/steprecord0105.test.mjs: the drive is byte-identical with the recorder switched off).
const STEP_RECORD_MAX = 64;
const STEP_TOKENS = Object.freeze({ gear: ['ultrafast', 'fast', 'standard'], by: ['chooser', 'gear2', 'engine', 'opening'],
  op: ['DONE', 'BLOCKED', 'WAIT', 'FIND', 'CLICK', 'FILL', 'SEARCH', 'SELECT', 'CHECK', 'DISMISS', 'INVALID', 'REFINE'],
  end: [...Object.keys(HANDOFF), 'look_unavailable', 'document_changed', 'owner_revoked', 'error', 'retry'] });
export function stepRecordOf(rows) {
  const token = (key, value, other = 'other') => (STEP_TOKENS[key].includes(value) ? value : other);
  const unit = value => (typeof value === 'number' && value >= 0 && value <= 1 ? Math.round(value * 100) / 100 : null);
  const kept = rows.length > STEP_RECORD_MAX ? [...rows.slice(0, STEP_RECORD_MAX - 1), rows.at(-1)] : rows;
  const shaped = kept.map(row => ({ step: Number.isSafeInteger(row.step) && row.step >= 0 ? row.step : null,
    gear: token('gear', row.gear), by: token('by', row.by), op: token('op', row.op, 'OTHER'), conf: unit(row.conf),
    ...(row.by === 'chooser' && row.op === 'DONE' ? { ans: unit(row.ans) } : {}),
    ...(typeof row.ok === 'boolean' ? { newDoc: row.newDoc === true, ok: row.ok } : { acted: false, end: token('end', row.end),
      // DRIVESAYSWHY: the chooser's closed error word on the row that ended chooser_error (only there)
      ...(row.end === 'chooser_error' && typeof row.fault === 'string' ? { chooserError: chooserFaultWord(row.fault) } : {}) }) }));
  return { rows: shaped, ...(rows.length > STEP_RECORD_MAX ? { left: rows.length - STEP_RECORD_MAX } : {}) };
}

// RELOOK0105 (0.10.5, 20 Nov 2026). Measured on real runs: on some pages the first look after a navigation ran 9 to 12 ms
// after the navigate's reply, before the page's own scripts had ENABLED its controls; the describe listed the search field
// and several buttons `disabled`, elementsOf left them out of the chooser's list, and the chooser, asked without the one
// action that solved the task, answered at 0.29 to 0.31 (0.63 to 0.68 with the controls enabled). Auto only: when the look
// that fed a choice is the FIRST look of its document in this invocation (after the navigate, or after a step that brought a
// new document; never the start look of a run that did not navigate), that look's model holds a disabled field or
// activation, and the gear tables' decision on the choice is one that does not run as it is (`retry` or `agent`, the one
// point where today the drive asks again or hands up), the drive takes ONE more full look (fullLook through invoke, as any
// drive look), once per document. Same document with another set of ENABLED controls: the first decision is dropped (no
// step, no doubt, no step-record row) and the step's top runs again on the new look, an ordinary choice there (the task's
// shape and mark questions are not asked again: they were consumed by the first request). Another document, an
// unavailable look or the same enabled set: every piece of drive state that look touched is put back and the run goes on
// with the first decision, as without the rule. Recorded: `gears.firstLookDisabled` (a count) whenever such a look fed a
// choice; `gears.relook` when the extra look was taken. Counts and closed tokens only, never a page word.
const relookRows = (model, key) => (model && typeof model === 'object' && Array.isArray(model[key]) ? model[key] : [])
  .filter(row => row && typeof row === 'object');
const relookText = value => (typeof value === 'string' ? value : value == null ? '' : String(value));
export const disabledCount = model => relookRows(model, 'fields').filter(f => f.disabled).length
  + relookRows(model, 'activations').filter(a => a.disabled).length;
// The model's DISABLED (`disabled` true) or ENABLED fields and activations, as opaque sorted keys built one way (a multiset),
// compared, never recorded.
export const controlKeys = (model, disabled) => [
  ...relookRows(model, 'fields').filter(f => Boolean(f.disabled) === disabled).map(f => JSON.stringify(['field', ...['label', 'name', 'placeholder', 'type', 'group', 'region'].map(k => relookText(f[k]))])),
  ...relookRows(model, 'activations').filter(a => Boolean(a.disabled) === disabled).map(a => JSON.stringify(['activation', ...['phrase', 'type', 'region', 'context'].map(k => relookText(a[k]))])),
].sort();
export const enabledSet = model => controlKeys(model, false);
// D2 (correction round): how many controls DISABLED on the first look are ENABLED on the second (each key once per listing).
export const newlyEnabled = (firstModel, after) => {
  const left = [...after];
  return controlKeys(firstModel, true).filter(key => { const at = left.indexOf(key); if (at < 0) return false; left.splice(at, 1); return true; }).length;
};
// The record's shape, one for both paths: the first relook's row, and the fields a run's record carries.
const relookRow = ({ count, used, enabled, documentMoved, before, after, decision, ms }) => {
  const confidence = decision.rawConfidence ?? decision.confidence;
  return { firstLookDisabled: count, asked: used, enabledChanged: enabled > 0, newlyEnabled: enabled, documentChanged: documentMoved,
    enabledBefore: before.length, enabledAfter: after === null ? null : after.length,
    firstDecision: { op: STEP_TOKENS.op.includes(decision.op) ? decision.op : 'OTHER',
      confidence: typeof confidence === 'number' && confidence >= 0 && confidence <= 1 ? Math.round(confidence * 100) / 100 : null }, ms };
};
const relookFields = ({ firstLookDisabled, relookRecord, relookCount }) => ({
  ...(firstLookDisabled !== null ? { firstLookDisabled } : {}),
  ...(relookRecord ? { relook: { ...relookRecord, firstDecision: { ...relookRecord.firstDecision }, count: relookCount } } : {}) });
// RELOOK0105 form A (the fixed path): DOCREAD36's key on a look (the owner then names its current document on the reply,
// src/apc-capability-session.mjs), and the one stamp a look carries: its describe's and its read's, both present and equal.
export const ASK_DOCUMENT = 'current';
const askingDocument = command => (['describe', 'read'].includes(command.op) ? { ...command, documentIdentity: ASK_DOCUMENT } : command);
const sameStamp = (a, b) => Boolean(a && b) && a.kernelEpoch === b.kernelEpoch && a.documentGeneration === b.documentGeneration;
const oneStamp = stamps => (Array.isArray(stamps) && stamps.length === 2 && sameStamp(stamps[0], stamps[1]) ? stamps[0] : null);

export async function runFastDrive({ task, url = null, send, chooser, writer = null, compactWriter = writer, minConfidence = 0.5, actionConfidence = 0.5,
// AGENTEFFORT36 BEGIN
  agentEffort = null, agentEffortShape = null,
// AGENTEFFORT36 END
  doneConfidence = 0.9, maxSteps = 14, fastFinish = true, finishCheck = true, typedCheck = false, mode = 'fast', declared = {}, complexitySource = 'none', invocationComplexity = null, gear = null, gearbox = undefined, observed = {}, readcost = process.env.APC_READCOST, resume = null, onState = () => {}, onReceipt = null, resumeDocument = null, held = null, clock = () => Date.now(), log = () => {}, routingStop = () => null, reentry = null, routingFallback = null, currentConfig = () => null, shapeMulti = false, askConditions = false,
  // CONFIRMWHOLE0105: the caller stated the task's conditions (--stated): such a task is never marked here.
  statedByCaller = false,
  // RELOOK0105 form A: the caller (the CLI, for a Lean run with a url only) asks the fixed drive to put DOCREAD36's key on its
  // first batch's look and on the rule's extra look. `roomLeft`: the caller's time limit, asked without marking a step.
  askFirstDocument = false, roomLeft = null, warmDrive = undefined, warmSend = send,
  // STARTALONE0104 (R9): a fixed drive's DONE on a task declared long is handed back to be confirmed, never answered alone.
  confirmDone = false,
  // REFUSEDUP0104: the engine already turned a finish of this task back (a caller's fact, e.g. the way back's first gear).
  finishTurnedBack = false, readyCalls = null, stepRoom = null,
  // WAYBACKLEFT0104: the addresses this run has been on and is no longer on, told by the way back for its first gear's episode
  // (src/apc-way-back.mjs). Auto only; null, empty or not a list: nothing is tested and the drive is the base's.
  leftPages = null,
  // SCANAFTER (0.10.5): own agent Adaptive's lower-gear looks (src/apc-drive-cli.mjs scanAfterLooks): { on(), armed }.
  scanAfter = null } = {}) {
  const revoked = Symbol('owner_revoked'), crossed = Symbol('document_changed');
  const WALL_STANDS = Symbol('wall_stands'); // WALLSTOP0104: leaves the compact stage before the writer is asked
  const checkRouting = () => {
    if (routingStop()) throw revoked;
    const current = currentConfig();
    if (current) {
      // MIDDLEGEAR36 + GEARS36 two roles: the compact turn's writer follows a routed compactWriter when the route supplies one;
      // a defaulted compactWriter (= writer) follows the writer. Synchronous; the drive's other writer purposes use `writer`.
      const followsWriter = compactWriter === writer;
      ({ chooser, writer, mode } = current);
      if (current.compactWriter !== undefined) compactWriter = current.compactWriter;
      else if (followsWriter) compactWriter = writer;
      minConfidence = current.minConfidence ?? minConfidence;
      actionConfidence = current.actionConfidence ?? actionConfidence;
      doneConfidence = current.doneConfidence ?? doneConfidence;
    }
  };
  const startedAt = clock();
  const stats = { chooserCalls: 0, chooserMs: 0, writerCalls: 0, writerMs: 0, pickCalls: 0, apcCalls: 0, apcMs: 0,
    promptTokens: 0, completionTokens: 0, costTicks: 0 };
  const lines = [], history = [], seen = new Set(), trace = [];
  // ULTRAGAP36-READVALUE L1: the pages moved navigate steps reached (first entry: the origin), for the A↔B cycle bound.
  const navigatedUrls = [];   // M3: [{ url, key }]: each landing and the act that made it (key null: the starting address)
  // CLICKCAP36: the last click, its landing and how many times it landed there (null: none yet, or the count started again).
  let lastClick = null;
  const clickAgain = (op, commands, reply, target = null) => {
    if (op === 'WAIT' || op === 'FIND') { if (lastClick?.at !== state.url) lastClick = null; return false; }
    const landing = clickLanding(op, commands, reply, state.url);
    const same = landing !== null && lastClick?.click === landing.click && lastClick.at === landing.at;
    lastClick = landing && { ...landing, landings: same ? lastClick.landings + 1 : 1, ...(target ? { target } : {}) };
    return lastClick !== null && lastClick.landings >= CLICK_LANDINGS;
  };
  // Shadow has no record fields or reply-path I/O. Only its closed rows reach the caller's sink.
  if (gear !== null && (!gear || !['standard', 'fast', 'ultrafast', 'auto'].includes(gear.mode)
    || Object.keys(gear).some(key => !['mode', 'declared'].includes(key)))) throw new TypeError('invalid gear');
  const auto = gear?.mode === 'auto';
  // WAYBACKLEFT0104 (0.10.4, 17 Nov 2026). Recorded: after the engine's own agent moved from a comparison page to the page of
  // the model the task names, the way back's first gear (this drive, started fresh on the whole task) pressed the link back
  // to the comparison page; the drive's own landing guard (closesCycle, below) could not see the return, because the first
  // leg was the agent's. With the caller's list, a step whose link leads to an address the run already left is not taken: it
  // ends as a repeat (the same tables, hand-up and gear 2 consultation as a step already run on this page), so the page goes
  // up. 'The same address' is the landing guard's: the address whole, fragment included (a link to that page under another
  // query or fragment is another address and is followed as before). The drive's own legs stay its landing guard's (closesCycle,
  // M3: one return is allowed): only an address the CALLER told is tested.
  // A link to the page the drive stands on is never one. Counted in stats.leftAddressStops and a trace row, only when it fires.
  // It says why (correction round): the first stop of a drive puts the engine's own line, with that address, on the line route
  // (as CONDITIONUP's line), which the way back hands to the agent; the trace row never carries the address.
  const leftListed = new Set((auto && Array.isArray(leftPages) ? leftPages : []).map(address => (typeof address === 'string' ? wholeAddress(address) : null)).filter(Boolean));
  const leftAddresses = leftListed.size ? leftListed : null;
  const leadsBack = (going, standing) => going !== null && going !== standing && leftAddresses.has(going);
  const stoppedBack = (step, going) => { stats.leftAddressStops = (stats.leftAddressStops ?? 0) + 1; note({ what: 'left_address', step });
    if (stats.leftAddressStops === 1) lines.push(`gear ${controller.gear} decider engine: ${leftAddressLine(going)}`);
    return true; };
  const lookRows = [];
  let stepLook = { chosen: 'none', reason: 'no_step', fallback: false, ms: 0 }, stepLooks = [];
  if (gear && !auto) mode = gear.mode;
  const shadow = !auto && gearbox === 'shadow';
  // STARTALONE0104 (R9): `doneToAgentGuard` (the drive's declared-long guard) names the receipt's source; it is no gear fact.
  const { gearPolicySource, doneToAgentGuard, ...gearDeclaration } = { ...declared, ...gear?.declared };
  const observations = gearbox === 'shadow' ? createDriveObservations({ class: gearDeclaration.class, ...observed }) : null;
  const sidecarRow = row => observations ? { ...row, signal: { ...row.signal, ...observations.signal() } } : row;
  const start = auto || shadow ? gearStart({ declared: { agentPresent: mode !== 'ultrafast',
    chooserPresent: Boolean(chooser), ...gearDeclaration } }) : null;
  if (start?.error) throw new TypeError('invalid gear declaration');
  const gearRows = [], shadowOpenings = [];
  let controller = start ? { gear: start.gear, counters: {} } : null, stepFacts = null;
  const effectiveMode = () => auto ? controller.gear : mode;
  // UFREAD35: ordinary LOOKs contain no structural scan. The dispatch guard
  // alone produces temporal evidence, with the same continuation budget in every gear.
  const fullLook = () => LOOK;
  const startLook = fullLook;
  // RELOOK0105 form A: the fixed path's own full look asking the owner for its document (its first batch and its extra look).
  const askedLook = () => fullLook().map(askingDocument);
  // (never in shadow, whose observations count looks; never in Standard, which asks no chooser)
  const fixedAsk = askFirstDocument === true && !auto && !shadow && mode !== 'standard' && Boolean(url);
  const lookAvailable = replies => fullLookAvailable({ replies, requireIdentity: true });
  let decider = (auto && (start.gear === 'standard' || !start.policy.chooserPresent)) || (!auto && mode === 'standard') ? 'agent' : 'chooser';
  let nextStep = 0, startGear = start?.gear, activeStep = 0, lastSignal = null, decision = null;
  // STEPRECORD0105 BEGIN (the recorder, see stepRecordOf: written by its calls below, read once, where the summary is made)
  const stepRows = []; let stepRow = null;
  // (a decision is taken up; one still open was asked again)
  const stepOpen = (by, op, conf = null, ans = null) => { if (!auto) return; if (stepRow && typeof stepRow.ok !== 'boolean') stepRow.end = 'retry';
    stepRow = { step: activeStep, gear: controller.gear, by, op, conf, ans }; stepRows.push(stepRow); };
  // (its command was answered; a later fact of that same step; the drive ends or hands up with it not acted on)
  const stepActed = (moved, reply) => { if (stepRow) Object.assign(stepRow, { newDoc: moved === true, ok: reply?.ok === true }); };
  const stepAmend = fields => { if (stepRow && typeof stepRow.ok === 'boolean') Object.assign(stepRow, fields); };
  // (DRIVESAYSWHY: a chooser_error end keeps the chooser's closed word beside it, for stepRecordOf)
  const stepClose = (end, fault = null) => { if (stepRow && typeof stepRow.ok !== 'boolean') { stepRow.end = end; if (fault) stepRow.fault = fault; } stepRow = null; };
  const stepEngine = (moved, ok) => { if (auto) stepRows.push({ step: activeStep, gear: controller.gear, by: 'engine', op: 'REFINE', conf: null, newDoc: moved === true, ok: ok === true }); };
  // (RELOOK0105: the rows as they stand before a decision is taken up; a decision the drive then drops leaves no row)
  let stepMarked = null;
  const stepMark = () => { stepMarked = { rows: stepRows.length, row: stepRow, end: stepRow && Object.hasOwn(stepRow, 'end') ? [stepRow.end] : null }; };
  const stepDrop = () => { if (!stepMarked) return; stepRows.length = stepMarked.rows; stepRow = stepMarked.row;
    if (stepRow) { if (stepMarked.end) [stepRow.end] = stepMarked.end; else delete stepRow.end; } stepMarked = null; };
  // STEPRECORD0105 END
  // DRIVESAYSWHY: the last chooser call's closed error word (null when it answered); read where the drive ends chooser_error.
  let chooserFault = null;
  // STRONGDONE36: where the record stood when a DONE's confirm became pending (the rows and lines after it are the finish's).
  let confirmFrom = null;
  let preDecision = null;
  let lastElements = [], lastActions = [], lastCandidate = null, menuIdentity = null, handback = null;
  const compactOn = auto && compactHandbackTable.parameters.compactHandback === true;
  // Only this invocation can declare shape; saved routing preferences remain startup inputs.
  const taskComplexity = complexitySource === 'request' && ['short', 'medium', 'long'].includes(invocationComplexity) ? invocationComplexity : null;
  let taskShape = taskComplexity === 'short' ? 'single' : 'unknown';
  let shapeSource = taskShape === 'single' ? 'declared' : 'none', shapeAsked = false;
  // AGENTRAMP36: the same first answer's confident no (multi), carried to the hand-back stage beside taskShape (whose values
  // the kit's compact hand-back holds to single and unknown). Read and written only when the caller says its hand-back
  // stage will use it (`shapeMulti`: the drive's own agent under reasoning mode auto); otherwise the record is the base's.
  let taskShapeMulti = false;
  // PLAINMARK0105: the added field rides on the same first question, only when the drive passes `askConditions` (its own agent
  // is present and the task undeclared); its reading goes on the record (`gears.taskConditions`) for the agent stage. Else none.
  let conditionsAsked = false, conditionsRead = null;
  // CONFIRMWHOLE0105, own agent Adaptive: on a task marked plain (the command line's own lane predicate, read here from this
  // invocation's first chooser answer: asked (so undeclared), not stated by the caller, not planned (the confident multi the
  // command line's known shape reads, taskShapeMulti), plain at the engine's bar), a confident gear-1 DONE that ONLY the
  // thin-pick row would send up for a confirm is not sent up when the owner's finish reply SHOWED the words, gave its own
  // complete-and-verified verdict and carried no remainder, no line SENT ends at the cut mark and the task asks for at most one
  // value, every sent line within the owner's read bound (gear 3's verified condition): that finish is the run's answer (the
  // skip in settle). Otherwise the confirm is sent exactly as before.
  // `thinWithheld`: this DONE met the thin-pick confirm on a marked task; `finishWhole`: its finish reply was whole (both reset at
  // every choice attempt); `confirmMet`: the run's record of the last such meeting (its facts; never page text).
  let thinWithheld = false, finishWhole = false, confirmMet = null;
  // ADAPTIVEPARTS01422: how many things the task's own sentence asks to be reported (read once, when first asked).
  let partsStated = null;
  const statedParts = () => (partsStated ??= statedReportParts(task));
  // GEARVERDICT0105: the verdict of the last finish this drive sent that the owner accepted (null: none); recorded when the run
  // ends with it in the gears.
  let gearVerdict = null;
  let gearFinishActs;
  // GEARVERDICT0105 G2/G3: the closed word of the last writer reply its provider did not end normally (writerNotEnded); null:
  // none. A compact reply takes the existing failed-reply path (replyFailed: the compact_reply_failed row's hand-up); an ordinary
  // answer reply (G3) the existing no-answer path. Never a finish. One field for both writers: the hand-up says which (the
  // compact row compact_reply_failed, or handUp/why no_answer).
  let writerStop = null;
  // GEARVERDICT0105 G4: the closed word of the last chat chooser reply its provider did not end normally; null: none.
  let chooserStop = null;
  const markedPlain = () => askConditions === true && statedByCaller !== true && taskShapeMulti !== true && plainMarked(conditionsRead);
  // ADAPTIVECOND01427: the chooser's own first reading of this invocation says the task states conditions (0.9 or more).
  // Read by gear 2's reply stage alone; gear 1 does not read it.
  const markedConditioned = () => askConditions === true && conditionedMarked(conditionsRead);
  let compactSteps = 0, compactAttempt = null, compactFinish = null, pendingChoice = null, compactInFlight = false;
  let compactRestored = false;
  let slot = 'unspent', slotLimit = 0;
  // DRIVEDEADLINE0104: the caller's time limit (stepRoom, given by `apc drive --time-limit` only) left no room for another step.
  let timeUp = false;
  // ARRIVEANSWER36: the arrival answer, wherever Auto's compact hand-back is on and its answer goes through the on-page
  // finish check (not Lean, whose finishCheck is false: there the drive is main's). Its facts are this
  // invocation's, never saved: `arrival` (the arriving click was the last step) and `arrivalAt` (that click's look's
  // document and address).
  const arrivalOn = compactOn && finishCheck !== false;
  let arrival = false, arrivalAt = null;
  // ARRIVALFIND0105: `arrivalHeld` is the arrival a batch whose only act is one find suspended (that find's step decides);
  // `arrivalKeptFind` says the arrival now held was kept across at least one such find (recorded only then).
  let arrivalHeld = null, arrivalKeptFind = false;
  // RELOOK0105: the documents this invocation has described (Auto's identities); `freshLook` is the document whose FIRST
  // describe the latest batch carried (null: the latest batch carried none, or one of a document already described);
  // `relooked` the documents the rule took its look on; the record's two fields.
  const lookedDocuments = [], relooked = [];
  let freshLook = null, firstLookDisabled = null, relookRecord = null, relookCount = 0;
  // RELOOK0105 form A (the fixed path): the stamp of the look batched with this invocation's own navigate, while no other
  // batch has gone since (null: no such look, a look without both stamps, or another batch since). Never in shadow.
  let fixedFirst = null;
  const destinationLedger = createDestinationLedger({ compactOn, task });
  const navigationMenu = consumer => {
    const input = { model: state.model, startUrl: url ?? state.url ?? '', identity: true, task, document: state.documentIdentity };
    const elements = rankElements({ elements: elementsOf(input), task, phrases }).map(e => bind(e, state.documentIdentity));
    if (state.model.navigationRank) {
      const { navigationRank, ...unadvised } = state.model;
      const baseline = rankElements({ elements: elementsOf({ ...input, model: unadvised }), task, phrases });
      const ids = rows => JSON.stringify(rows.map(e => [e.kind, e.source, e.href ?? null]));
      logOnly({ what: 'navigation-rank-menu', consumer,
        state: elements.some(e => e.navigation) ? 'consumed' : 'invalid_hint',
        offered: elements.length, advised: elements.filter(e => Number.isSafeInteger(e.navigation?.rank)).length,
        changedOrder: ids(elements) !== ids(baseline) });
    }
    return elements;
  };
  const resolvePickedControl = (action, candidates, pick) => {
    // Reply ordinals are not menu indices; the ranked menu coalesces equal labels.
    const picked = candidates.filter((c, k) => (c && typeof c === 'object' && Number.isInteger(c.i) ? c.i : k) === pick);
    const chosen = picked.length === 1 ? picked[0] : null;
    const listed = elementsOf({ model: state.model, startUrl: url ?? state.url ?? '', identity: true, task, document: state.documentIdentity });
    const matches = chosen && typeof chosen === 'object' ? listed.filter(e =>
      e.kind === (chosen.kind ?? chosen.type) && (e.navigation && e.kind === 'link'
        ? e.source.label === chosen.label : e.label === clip(chosen.label, 90))
      && (chosen.region == null || e.region === chosen.region)
      && (e.kind === 'link' ? e.href === chosen.href
        : !chosen.context || e.context === clip(chosen.context, 60))) : [];
    const resolved = matches.length === 1 ? matches[0] : null;
    const selected = resolved ? { ...action, target: resolved.i } : null;
    return { action: selected ? { ...selected, words: actionCandidates({ elements: [resolved],
      phrases: selected.text ? [selected.text] : [] }).find(a => a.op === selected.op && a.target === selected.target)?.words } : null,
    listed };
  };
  const matchedPolicy = gear?.declared?.gearPolicy ?? declared.gearPolicy
    ?? gear?.declared?.modeChoice?.gearPolicy ?? declared.modeChoice?.gearPolicy;
  const doneToAgentSource = typeof gearDeclaration.doneToAgent === 'boolean' ? 'request'
    : typeof matchedPolicy?.doneToAgent === 'boolean' && /^rule:[a-z0-9][a-z0-9-]*$/.test(gearPolicySource ?? '')
      ? gearPolicySource : 'default';
  // The receipt's name for it: the R9 guard is a request the engine makes for a declared-long task (`long_guard`); the kit
  // calls keep `request`, the one source under which neither the strong-DONE nor the compact-confirm row skips the agent.
  const doneToAgentLabel = doneToAgentGuard === true && doneToAgentSource === 'request' ? 'long_guard' : doneToAgentSource;
  let activePolicy = start?.policy, resumedPolicy = false;
  const currentPolicy = () => ({ ...activePolicy, startGear: controller.gear,
    doubtRetries: matchedPolicy || resumedPolicy ? activePolicy.doubtRetries : 0 });
  // The kit's step result (gearStep's shape: gear, counters, decide, shift?, reason) becomes the controller and this step's
  // decision. MIDDLEGEAR36: the compact row's `step` is enacted through the same path, so one rule merges shifts.
  const enact = (next, signal) => {
    controller = { gear: next.gear, counters: next.counters };
    const shift = next.shift ? { ...next.shift, from: decision?.shift?.from ?? next.shift.from } : decision?.shift;
    decision = { step: stepFacts.step, gear: next.gear, decide: next.decide, signal, ...(shift ? { shift } : {}), reason: next.reason };
    return next;
  };
  const decide = (phase, extra = {}) => {
    const { step, ...facts } = stepFacts;
    const signal = gearSignal({ ...facts, ...extra });
    preDecision = { controller, decision, trace: trace.length, lines: lines.length, gearRows: gearRows.length };
    const next = enact(gearStep({ ...controller, signal, policy: currentPolicy(), phase }), signal);
    preDecision.after = decision;
    return next;
  };
  const recordStep = (extra = {}) => {
    if (!start || !stepFacts) return;
    const { step, ...facts } = stepFacts;
    const signal = gearSignal({ ...facts, ...extra });
    if (shadow) {
      if (facts.opening) shadowOpenings.push(step);
      const next = gearStep({ ...controller, signal, policy: start.policy });
      const row = { step, gear: next.gear, decide: next.decide, signal, ...(next.shift ? { shift: next.shift } : {}) };
      gearRows.push(row); log({ what: 'gear', ...sidecarRow(row) });
      controller = { gear: next.gear, counters: next.counters };
    } else {
      const { reason, ...row } = decision;
      const entry = { ...row, decider };
      gearRows.push(entry); log({ what: 'gear', ...sidecarRow(entry), look: { ...stepLook },
        ...(stepLooks.length > 1 ? { lookAttempts: stepLooks.map(row => ({ ...row })) } : {}) });
    }
    lastSignal = auto ? decision.signal : signal;
    stepFacts = null;
    observations?.begin(null);
  };
  // Every decision and invocation, small, in the drive's record (and to the caller's log).
  const labeled = row => auto ? { ...row, gear: controller.gear, decider, look: { ...(row.look ?? stepLook) } } : row;
  const logOnly = row => log(labeled(row));
  const note = (row, receipt = null) => { const entry = receipt ? { ...labeled(row), ...receipt } : labeled(row); trace.push(entry); log(entry); };
  const lineOf = line => auto ? `gear ${controller.gear} decider ${decider}: ${line}` : line;
  let taskIgnored = false, finish = null, steps = 0, phrases = taskPhrases({ task });
  // HANDBACKFRONT0104 (F4): the steps the no-model route took itself (its settled ready calls), this run's and a resumed
  // state's; the saved state carries the rest, the steps a gear's model chose, as modelSteps (only once there is one of these).
  let readySteps = 0;
  // HANDUP0104: the drive's own site of a hand-up the facts alone cannot tell apart (closed: gearHandUp's cause), and the
  // last hand-up of gear 1 in this invocation with their count (recorded at gears.handUp; B's router reads the reason).
  let handUpCause = 'none', handUp = null, handUps = 0;
  // R11 (0.10.4, gearAgree in src/pure/gearbox.mjs): `agreeDone` holds gear 1's under-bar DONE (its own answer, as the
  // ordinary finish would send it without a writer call) from the choice to its hand-up; `agree` is the rule's firing in
  // this invocation (gear 2 asked alone; at most once): {row, end, step, answer, facts}, `end` null until gear 2's reply.
  let agreeDone = null, agree = null;
  // R11 after the review (main's rulings, 16 Nov): `agreeShape` is the chooser's own reading of the task (single | multi |
  // unknown) from its first answer's task_shape choice, read in every Auto run for this rule alone (no call, no record);
  // `agreeTurnedBack` says the rule's agreed answer was turned back for this task: it rides in the saved drive state and
  // the rule stands aside on every re-entry; `lastDescribe` is the drive's last describe batch, for the task's pieces.
  let agreeShape = 'none', agreeTurnedBack = false, lastDescribe = null;
  // SCANAFTER (0.10.5): a lower-gear look, a describe the read follows in the same batch before the chooser's call, is
  // stamped `facetsAfter` only where, by what this drive knows, nothing reads that describe's facet scan before the call:
  // the binding navigate's compiled conditions hold no FIRM RANGE (only one gives CONDITIONUP rows: src/pure/task-page-
  // conditions.mjs rangeMatches, closedRangeMatches), and nothing is stated (the caller's, the agent's, or one the owner
  // echoed: a ready call). The owner checks a held statement again at the describe. Its scan then runs after the read, while
  // the chooser is asked; the next op settles it, and its reply gives the drive the offers and pieces (`scanAfterLook`).
  // `compiledRange`: null while the compile is unknown (the startup look, a resumed run, taskIgnored).
  let compiledRange = null;
  const looksUnstampedWhy = {};
  let looksStamped = 0, scanAfterSeen = false;
  const scanAfterOn = () => !!scanAfter && typeof scanAfter.on === 'function' && scanAfter.on() === true && (scanAfterSeen = true);
  const lookUnstamped = why => { looksUnstampedWhy[why] = (looksUnstampedWhy[why] ?? 0) + 1; };
  // STARTUPLOOK (0.10.5): the startup look rides with the binding navigate, before the compile is known: the CLI stamps it
  // itself (src/apc-drive-cli.mjs, the batched Auto start) where it knows of no statement, and the OWNER decides at the
  // describe (it refuses on a firm range in its ledger, a held statement, or a navigate answered taskIgnored); the holder
  // says what the CLI did (`startup`: 'stamped' | 'statement' | null for a start it does not stamp). `starting`: this
  // drive's own startup batch (the CLI's cached reply); an unstamped look before the navigate's compile is read is
  // `startup`. (A run whose compile never becomes known, taskIgnored or resumed, writes no counts.)
  let starting = false, pastStart = false;
  const stampLooks = commands => {
    if (!auto || !scanAfter || !commands.some(command => command?.op === 'describe')) return commands;
    return commands.map((command, k) => {
      if (command?.op !== 'describe') return command;
      if (starting && scanAfterOn() && commands[k + 1]?.op === 'read') {
        if (scanAfter.startup === 'stamped') { looksStamped += 1; return { ...command, facetsAfter: true }; }
        lookUnstamped(scanAfter.startup === 'statement' ? 'statement' : 'startup');
        return command;
      }
      const why = !scanAfterOn() ? 'mode' : commands[k + 1]?.op !== 'read' ? 'no_read_follows' : starting || !pastStart ? 'startup'
        : compiledRange === null || taskIgnored ? 'other'
        : compiledRange ? 'range' : !readyCalls || readyCalls.authority().length > 0 || readyCalls.ownerHolds() ? 'statement' : null;
      if (why) { lookUnstamped(why); return command; }
      looksStamped += 1;
      return { ...command, facetsAfter: true };
    });
  };
  // (a look the owner kept: its describe says so; one it refused, a statement held there, is the base's describe in full)
  const stampedLook = describe => Array.isArray(describe?.commands) && describe.commands.some(command => command?.facetsAfter === true)
    && Array.isArray(describe.replies) && describe.replies.some(reply => reply?.scanAfterKept === true);
  let scanPairing = null;
  // REFUSEDUP0104 (0.10.4): `refusedFinish` says the task's ONE correction is spent: a finish of this drive refused by a
  // check that spends it (finishRefusalCheck names the check; a refusal that could not run spends nothing), or the caller's
  // `finishTurnedBack` (the CLI passes the owner's statement, finishSpentTask, for this very task; the owner holds the spent
  // mark). The next finish stands whoever sends it, so from then on no gear sends a finish, Auto or fixed: a low gear's DONE
  // goes up as a `proposal` to confirm or correct (reason done_confirm), and the hand-up of that refused finish goes to the
  // agent, not to gear 2 (handUpRouteTable row refused_finish). No saved-state key carries it.
  let refusedFinish = finishTurnedBack === true, proposal = null;
  // WALLSTOP0104 (0.10.4; after the review, BIAS TO MISS), Auto only: `pageWall` is what the engine's own latest page read
  // said of the page (replyWall: the owner's `walled` / `blocked` on a describe, a read or an act's view; a reply that
  // describes no page leaves it); `pageWallAutomatic` that the mark is a site's AUTOMATIC check (walled, and it asks nothing:
  // `demandsAction: false` or `lifts: "waiting"`, the owner's own class, CHECKHOLD0101); `wallMarks` counts marked reads.
  // A single mark stops nothing: `wallStands` reads once more and stops only on a second mark, and never on a page whose own
  // description shows a fillable field. Nothing here tries to pass a check.
  let pageWall = false, pageWallAutomatic = false, wallMarks = 0, wallTold = false;
  // The chooser's shape answer for R11 (REVIEW-2 R1): `multi` on ANY "no" at any confidence; `none` when it gave no
  // answer; `single` for a yes at the confident bar (readTaskShape's 0.9), `unsure_single` for a yes below it.
  const shapeAnswer = reply => {
    const chat = reply?.answers === undefined ? firstJson(reply?.text) : null;
    const a = reply?.answers ? reply.answers.task_shape : chat && { choice: chat.task_shape, confidence: chat.task_shape_confidence };
    if (!a || !['yes', 'no'].includes(a.choice) || typeof a.confidence !== 'number' || !Number.isFinite(a.confidence)) return 'none';
    return a.choice === 'no' ? 'multi' : readTaskShape(reply) === 'single' ? 'single' : 'unsure_single';
  };
  // HANDUP0104 routes: per closed reason, how each hand-up of this invocation went: to gear 3 without gear 2 ('gear3'), or to
  // gear 2 and what gear 2 then did: 'gear2_finished' (the run ended on its answer), 'gear2_answer_sent_up' (its answer was
  // sent and the long guard or the policy sent the run up to be confirmed), 'gear2_stepped' (it took a listed step and gave the
  // page back to gear 1), 'gear2_handed_on' (it declined, its finish was refused, or it failed: gear 3 took the page),
  // 'gear2_interrupted' (the document changed under it or the owner revoked the route). Recorded on gears.handUp.routes as
  // [reason, outcome, count] rows (plain JSON, no nested object).
  const handUpRoutes = new Map();
  let handUpPending = null, handUpFinish = false;
  const routeCount = (reason, outcome) => { const key = `${reason} ${outcome}`; handUpRoutes.set(key, (handUpRoutes.get(key) ?? 0) + 1); };
  const routeDone = outcome => { if (handUpPending) { routeCount(handUpPending, outcome); handUpPending = null; } handUpFinish = false; };
  // How many values APC's finish will demand: the compiled task's firm count, from navigate (null: none).
  let want = null, inferred = null;
  const isTaskWords = text => phrases.some(p => p.toLowerCase() === String(text).toLowerCase().trim());
  const today = new Date(clock()).toISOString().slice(0, 10);
  stats.picked = 0; stats.formatted = 0; stats.opening = 0;

  // Only enumerated reads spend this drive's budget. A timed-out address is keyed by the
  // actual document time origin and a stable control key (never its changing input value).
  // Ordinary LOOK replies need not expose identity: without positive new identity suppression
  // stays conservative, rather than treating a URL/pushState or model digest as a new document.
  let enumeratedWaitMs = 0, documentSince = null, documentIdentity = null, documentChanged = false, staleLook = false, staleDocument = false;
  // ERRPAGE36: the network-error page this invocation met (the record's `errorPage`), and its one plain reload.
  let errorPage = null, errorPageReloads = 0;
  const identityOf = value => value && Number.isSafeInteger(value.kernelEpoch) && Number.isSafeInteger(value.documentGeneration)
    ? { kernelEpoch: value.kernelEpoch, documentGeneration: value.documentGeneration } : null;
  const addressTimeouts = new Map();
  let state = null, taskContext = { documentIdentity: null }, historyContext = { documentIdentity: null };
  const bind = (value, identity = documentIdentity) => auto && value && typeof value === 'object'
    ? { ...value, documentIdentity: identity } : value;
  const frame = (value, identity = value?.documentIdentity) => ({ value, documentIdentity: identity ?? null });
  const gate = (...items) => !auto || documentGate({ current: documentIdentity, items }).complete;
  const requireCurrent = (...items) => { if (!gate(...items)) throw crossed; };
  const taskFrame = () => frame({ phrases, want }, taskContext.documentIdentity);
  // AUTOPARITY35 (FC-0322): the compiled task (phrases, want) is the owner's compile of the TASK TEXT, never of a page:
  // like a fixed gear's it crosses a document change, re-scoped to it. The act lines' words stay document-bound.
  // r3: `entries` is Auto's history as data, one per `history` line (the rendered lines the chooser reads). Across a change
  // the drive's own act made (`own`: the history push's selfMade, r4: the act ran and its own reply shows the change), each
  // entry crosses without its line and renders from op/ok/moved; any other change clears them. The hand-back save (onState below): an entry still on its document is its line, as today
  // (the only document a restore admits); a crossed entry is { op, ok, moved }, no word. The restore puts them back into
  // `history`, where `adopt` takes each: a line stays itself on its document and, having no fields, is dropped at a
  // crossing; a crossed entry renders from its fields; anything else is dropped. No line is ever parsed.
  const entries = [];
  const render = entry => (typeof entry.line === 'string' ? entry.line : redactedActLine(entry));
  const adopt = () => {
    if (!auto || history.length === entries.length) return;
    const restored = history.splice(entries.length).flatMap(v => (typeof v === 'string' ? [{ line: v }]
      : v && typeof v === 'object' && !Array.isArray(v) ? [historyEntry({ op: v.op, ok: v.ok, moved: v.moved })] : []));
    entries.push(...restored); history.push(...restored.map(render));
  };
  if (auto) { const save = onState; onState = value => { adopt(); save(value && { ...value, history: entries.map(e => (typeof e.line === 'string' ? e.line : { op: e.op, ok: e.ok, moved: e.moved })) }); }; }
  const refreshInputs = (own = false) => {
    if (!auto) return;
    adopt();
    if (!gate(taskFrame())) taskContext = { documentIdentity };
    if (!gate(frame(history, historyContext.documentIdentity))) {
      const kept = own ? entries.filter(e => Array.isArray(e.op)).map(({ line, ...fields }) => fields) : [];
      entries.length = 0; entries.push(...kept); history.length = 0; history.push(...kept.map(render));
      seen.clear(); historyContext = { documentIdentity };
      controller.counters = {}; lastSignal = null;
    }
  };
  const replyIdentity = reply => {
    let identity = documentIdentityOf(reply);
    // Missing since may be inherited only within a positively matching owner document.
    if (identity && identity.since === null && identity.kernelEpoch !== null
      && identity.kernelEpoch === documentIdentity?.kernelEpoch && identity.documentGeneration === documentIdentity?.documentGeneration)
      identity = { ...identity, since: documentIdentity.since };
    return identity;
  };
  const observeDocument = replies => {
    for (let i = 0; i < replies.length; i++) {
      const r = replies[i];
      if (!auto) {
        const identity = identityOf(r?.driveDocument);
        if (identity) documentIdentity = identity;
        const since = r?.confirm?.since ?? r?.model?.since ?? r?.view?.since;
        if (Number.isFinite(since)) documentSince = since;
        continue;
      }
      const identity = replyIdentity(r);
      if (identity) {
        if (!sameDocumentIdentity(documentIdentity, identity)) addressTimeouts.clear();
        documentIdentity = identity; documentSince = identity.since;
      }
      replies[i] = bind(r, identity);
      if (Array.isArray(r?.candidates)) replies[i].candidates = r.candidates.map(candidate => bind(candidate, identity));
    }
  };
  const suppressedAddresses = () => [...(addressTimeouts.get(documentSince) ?? [])];
  const addressSuppressed = target => addressTimeouts.get(documentSince)?.has(verificationControlKey(target)) === true;
  const boundedPick = (picked, target) => {
    if (!picked.confirm) return picked;
    if (picked.confirm.pick.source === 'address' && addressSuppressed(target)) return { confirm: null, why: 'address_suppressed' };
    const left = Math.floor(ENUMERATED_BUDGET_MS - enumeratedWaitMs);
    // The ordinary change reader's smallest poll is 100 ms; do not overspend a smaller remainder.
    if (left < 100) return { confirm: null, why: 'enumerated_budget_exhausted' };
    return left < ENUMERATED_WAIT_MS ? { ...picked, confirm: { ...picked.confirm, timeoutMs: left } } : picked;
  };
  // BUNDLE31: the describe's markers as the chooser lane's learned input (source `history`; the form and the control's exact listed
  // identity — the act kind, the label, type and group as listed, the control key digest — never a word). Fix round 2 (decision 1):
  // no `offered` flag — which markers reach the chooser is decided here, against the action lines the question emits (historyAdmitted).
  const HISTORY_OPS = new Set(['clickPhrase', 'check', 'fill']);
  // Fix round 3: the marker's `key` is the prospective key the owner computed from the listing; admission is its equality with the
  // key recomputed from the emitted action (historyAdmitted) — a marker without one admits nothing.
  const historyOf = s => (Array.isArray(s?.bundled) ? s.bundled : []).filter(m => m && typeof m === 'object' && m.source === 'history' && HISTORY_OPS.has(m.op) && typeof m.control === 'string')
    .map(m => ({ source: 'history', form: m.form, control: m.control, op: m.op, kind: m.kind, ...(typeof m.type === 'string' ? { type: m.type } : {}),
      ...(typeof m.group === 'string' ? { group: m.group } : {}), ...(typeof m.checked === 'boolean' ? { checked: m.checked } : {}), ...(typeof m.key === 'string' ? { key: m.key } : {}), ...(m.binds === true ? { binds: true } : {}) }));
  const predicateStop = Symbol('primary predicate click');
  let checkedState = null, checkedWord = null;
  const scanCurrent = async () => {
    const command = { op: 'scan', interactive: false, text: true, limit: 400, retain: true };
    const read = async command => {
      if (auto) checkRouting();
      // A scan produces evidence, so it is not admitted as an act against the old
      // document. Its reply must still match the state used to propose this click.
      const result = await (auto ? send([command], { gear: controller.gear, decider, documentIdentity }) : send([command]));
      stats.apcCalls += 1; stats.apcMs += result.ms ?? 0;
      note({ what: 'apc', ops: ['scan'], ms: result.ms, exit: result.exit });
      if (auto) {
        checkRouting();
        const reply = result.replies[0];
        requireCurrent(frame(state), frame(reply, replyIdentity(reply))); // decision-scan identity boundary
      }
      return result.replies[0];
    };
    const first = await read(command);
    if (first?.ok !== true || (first.offset ?? 0) !== 0 || !Array.isArray(first.lines) || !Array.isArray(first.refs)) return null;
    let scan = first;
    // Every retained prefix and the overlap come from the continuation's own
    // snapshot. Exact prefix equality includes ALL owner/name evidence consumed
    // by primaryRecordOf, including cells before the eight-line overlap.
    for (let page = 0; page < 3 && scan.truncated === true && scan.lines.length < 400; page++) {
      const overlap = Math.min(8, scan.lines.length);
      const offset = scan.lines.length - overlap;
      if (!offset || !scan.lines.slice(-overlap).some(line => /^\s*e\d+ /u.test(line))) break;
      const next = await read({ ...command, offset, limit: 400 - offset });
      if (next?.ok !== true || next.offset !== offset
        || !Array.isArray(next.lines) || !Array.isArray(next.refs)
        || !first.document || JSON.stringify(next.document) !== JSON.stringify(first.document)
        || !Array.isArray(next.retained?.lines) || !Array.isArray(next.retained?.refs)
        || JSON.stringify(next.retained.lines) !== JSON.stringify(scan.lines.slice(0, offset))
        || next.lines.slice(0, overlap).some((line, i) => line !== scan.lines[offset + i])) return first;
      const refs = new Map(scan.refs.map(ref => [ref.ref, ref]));
      const idsOf = lines => new Set(lines.map(line => /^\s*((?:f[1-9]\d*)?e[1-9]\d*) /u.exec(line)?.[1]).filter(Boolean));
      const prefixIds = idsOf(scan.lines.slice(0, offset));
      const overlapIds = idsOf(scan.lines.slice(offset));
      const prefixRefs = scan.refs.filter(ref => prefixIds.has(ref.ref));
      if (JSON.stringify(next.retained.refs) !== JSON.stringify(prefixRefs)
        || JSON.stringify(next.refs.filter(ref => overlapIds.has(ref.ref))) !== JSON.stringify(scan.refs.filter(ref => overlapIds.has(ref.ref)))
        || next.refs.some(ref => refs.has(ref.ref) && JSON.stringify(refs.get(ref.ref)) !== JSON.stringify(ref))) return first;
      if (next.lines.length <= overlap) break;
      for (const ref of next.refs) refs.set(ref.ref, ref);
      const lines = [...scan.lines, ...next.lines.slice(overlap)];
      scan = { ...scan, lines, refs: [...refs.values()], count: lines.length,
        of: next.of ?? scan.of, truncated: lines.length < (next.of ?? scan.of) };
    }
    return scan;
  };
  const guardClick = async (commands, clickWord) => {
    // Cheap dispatch checks precede every structural read. Repeated checks of
    // the same pending dispatch reuse its one scan; an invocation invalidates it.
    const word = String(clickWord ?? '').replace(/\s+/gu, ' ').trim().toLowerCase();
    if (effectiveMode() !== 'ultrafast' || !temporalTask(task) || !commands.some(c => c.op === 'clickPhrase')
      || !/^[a-z]+$/u.test(word) || temporalTask(word) || !new RegExp(`\\b${word}\\b`, 'iu').test(task)) return;
    if (checkedState !== state || checkedWord !== word) {
      const scan = await scanCurrent();
      const scanned = stateOf({ replies: [scan], previous: { ...state, primaryRecord: [] } });
      state = auto ? bind(scanned, state.documentIdentity) : scanned;
      checkedState = state; checkedWord = word;
    }
    if (guardTaskWordClick({ task, state, word: clickWord })) {
      const choice = trace.findLast(row => row.what === 'choose');
      if (choice) choice.why = 'answer_may_be_on_page';
      handUpCause = 'answer_on_page';
      throw predicateStop;
    }
  };
  let interruptedAttempt = null;
  // PIECES1 / R1: the page's offers a describe carried; the drive runs, before the chooser is asked, the one refine that
  // what was STATED authorises. In this stage no model has spoken: only the caller's declaration (--stated) authorises,
  // and a compiled-only offer is counted in the shadow record (nothing run). Once per condition and page; a call that
  // comes back not done is never run again. Its line stands in the history as the engine's own step. The kit is loaded
  // only when a reply carries offers.
  let readyKit = null, readyPending = null;
  const shadowStats = () => { const seen = readyCalls?.shadow?.(); if (seen && seen.seen > 0) stats.conditionShadow = seen; };
  const readyStep = async () => {
    const offered = readyPending; readyPending = null;
    // (a navigate of this run answered taskIgnored: the session holds another task, whose call is never this run's)
    if (taskIgnored || !state.model || (auto && !gate(frame(null, offered.identity)))) return;
    readyCalls ??= readyKit.createReadyCalls({ task });
    const made = readyCalls.compose(offered);
    shadowStats();
    if (!made) return;
    const ready = { call: made.call, page: offered.page, forTask: offered.forTask };
    if (!readyCalls.admit(ready)) return;
    const command = bind(ready.call, offered.identity), sent = [command, ...fullLook()];
    // Counted before it is sent: a batch that throws still stands in the record, as not done (and is never run again).
    stats.conditionCalls = (stats.conditionCalls ?? 0) + 1;
    let result;
    readyCalls.engine(true);
    try { result = await invoke(sent, null, false); }
    catch (error) {
      // An owner stop or a document change ends the step as any send's does: the call is INTERRUPTED (neither ok nor not
      // ok). A failed send of the engine's own step does not end the stage: it is said not done, and the chooser is asked
      // on the page as it was read.
      if (error === revoked || error === crossed) {
        readyCalls.interrupt(ready); stats.conditionCallsInterrupted = (stats.conditionCallsInterrupted ?? 0) + 1;
        throw error;
      }
      readyCalls.abandon(ready); stats.conditionCallsNotOk = (stats.conditionCallsNotOk ?? 0) + 1;
      note({ what: 'condition_call', ok: false, sent: 'failed' });
      stepEngine(false, false);
      lines.push(auto ? `gear ${controller.gear} decider engine: ${readyKit.readyCallLine(ready.call, false)}` : readyKit.readyCallLine(ready.call, false));
      return;
    }
    finally { readyCalls.engine(false); }
    // (the owner revoked the run while the call was out: interrupted, and the step ends as any send's does)
    if (routingStop() || result.replies?.some(one => one?.code === 'owner_revoked')) {
      readyCalls.interrupt(ready); stats.conditionCallsInterrupted = (stats.conditionCallsInterrupted ?? 0) + 1;
      throw revoked;
    }
    const reply = result.replies[0] ?? { ok: false, error: `no reply (exit ${result.exit})` };
    const ok = readyCalls.settle(ready, reply, readyKit.readyLanded(sent, result.replies));
    if (ok) stats.conditionCallsOk = (stats.conditionCallsOk ?? 0) + 1;
    else stats.conditionCallsNotOk = (stats.conditionCallsNotOk ?? 0) + 1;
    note({ what: 'condition_call', ok });
    stepEngine(!gate(frame(command)), ok);
    const line = readyKit.readyCallLine(ready.call, ok);
    // (Auto: the line stands in the history while the page is the one the call ran on. A document the call itself moved to
    // is met by the chooser's own look gate like any change it did not make, and its history starts again there: the
    // drive's one class rule for a self-made change belongs to the chooser's own acts.)
    if (!auto) history.push(line);
    else if (gate(frame(command))) { const entry = historyEntry({ op: ['refine'], ok, line }); entries.push(entry); history.push(render(entry)); }
    // (the engine's own step: its line names the engine, never the chooser, as the decider)
    lines.push(auto ? `gear ${controller.gear} decider engine: ${line}` : line); steps += 1; readySteps += 1;
    if (!auto || lookAvailable(result.replies.slice(1)).fresh) { state = driveState(result.replies, state); return; }
    // (Auto: a look that is not fresh is taken once more in full, as a step's own look is; else the next step's top decides.)
    const full = await invokeFullFallback();
    if (lookAvailable(full.replies).fresh) state = driveState(full.replies, state);
  };
  // CONDITIONUP (0.10.4), Auto only: the rows the look's describe carried (the owner's taskConditionPending: the filters this
  // page offers for a FIRM range the task's sentence asks for and does not show as applied). A lower gear asks its chooser
  // for no step on such a page: the step goes up to the agent (handUpTable row condition_pending, routed to gear 3, never
  // gear 2), once per task and condition. Weighed at the step's top after the ready calls, before the opening and the chooser;
  // never for a facet a ready call ran for. NOTHING is applied here: a compiled-only condition never runs a call
  // (src/apc-drive-ready-call.mjs). The CONDITIONS handed up (the task's own words for them) are kept in the invocation's
  // shared record (the way back, a later stage) and, as sha256 marks, in `conditionUps`: task-scoped, so no document change
  // clears them, and saved with the continuation (its `conditionUps`), which carries them to the drive's next process (an
  // outside agent's re-entry): an agent that decided to go on is not handed that condition again while the continuation
  // stands. Gear 2 is never consulted for this end: its stage needs the step's own choice, and none was made. Returns the
  // drive's end, or null.
  // (the task's conditions handed up, as sha256 marks: task-scoped, so no document change clears them; saved as conditionUps)
  let conditionPending = null;
  const conditionUps = new Set();
  const conditionUp = () => {
    const pending = conditionPending; conditionPending = null;
    // (a navigate of this run answered taskIgnored: the session holds another task, whose rows are never this run's)
    if (taskIgnored || !state.model || !gate(frame(null, pending.identity))) return null;
    readyCalls ??= readyKit.createReadyCalls({ task });
    const markOf = words => readyKit.conditionUpKey(task, words);
    const rows = readyCalls.conditionUp(pending, words => { const mark = markOf(words); return mark !== null && conditionUps.has(mark); });
    if (!rows.length) return null;
    for (const { words } of rows) { const mark = markOf(words); if (mark !== null && conditionUps.size < 64) conditionUps.add(mark); }
    stats.conditionHandUps = (stats.conditionHandUps ?? 0) + 1;
    note({ what: 'condition_up', facets: rows.length });
    // (the engine's own line. The page's notice rides in it only for the engine's own agent, the drive's reader, whose look
    // used it up; an outside caller's own describe tells it, once per reader, so it is never said to the caller twice)
    lines.push(`gear ${controller.gear} decider engine: ${readyKit.conditionUpLine(rows.map(row => row.facet), gearDeclaration.agentPresent === true ? pending.notice : null)}`);
    handUpCause = 'task_condition';
    return done('refused');
  };
  const guardChoice = async (choice, elements) => {
    const element = Number.isInteger(choice.target) ? elements[choice.target] : null;
    if (choice.op === 'CLICK') await guardClick(commandOf({ element, op: choice.op, text: choice.text }) ?? [],
      element ? (element.kind === 'link' ? element.label : null) : choice.text);
  };
  // The owner can attach a private candidate to a delivered describe. The driver
  // consumes it only between completed steps; the action batch always returns intact.
  const routeTask = warmDrive === undefined && url ? createWarmDrive({ task, clock }) : warmDrive;
  let pendingWarm = null;
  const warmHandback = async () => {
    const candidate = pendingWarm;
    pendingWarm = null;
    if (!routeTask || !candidate || taskIgnored || effectiveMode() === 'standard') return null;
    const countedSend = async (commands, options) => {
      const began = clock();
      stats.apcCalls++;
      try { return await warmSend(commands, options); }
      finally { stats.apcMs += Math.max(0, clock() - began); }
    };
    const reserveStep = () => {
      if (nextStep >= slotLimit || !routeTask.withinDeadline()) return false;
      if (stepRoom && !stepRoom()) { timeUp = true; return false; }
      ++steps;
      ++readySteps;
      ++nextStep;
      return true;
    };
    const result = await routeTask.consider(candidate, { send: countedSend, reserveStep });
    if (!result) return null;
    if (result.line) lines.push(result.line);
    // Code-mode's ruling (autoparity35 #21, 1 Dec 17:54Z, option i): a route that sent no input (refused, or a clean
    // hand-back with no input) leaves the drive's inputs exactly as they were before it was considered: no look and no
    // refresh here. A page that changed by itself is met by the drive's ordinary step.
    if (result.refused || !result.unresolved && result.receipt?.inputs === 0) return null;
    if (!result.unresolved && routeTask.withinDeadline()) {
      let fresh;
      try {
        // The route acted: the same gear reads the current document through its normal sender, pinned to the owner's
        // terminal state, and only then are its inputs refreshed.
        fresh = await invoke([...fullLook()], null, false, null, null, 'handback');
      } catch {}
      if (wholeWarmLook(fresh) && routeTask.withinDeadline()) {
        state = driveState(fresh.replies);
        pendingChoice = null;
        compactAttempt = null;
        preDecision = null;
        stepFacts = null;
        decision = null;
        lastElements = [];
        lastActions = [];
        lastCandidate = null;
        menuIdentity = null;
        arrival = false;
        arrivalHeld = null;
        refreshInputs(true);
        return null;
      }
    }
    staleLook = true;
    const stopped = routingStop() ? { steps, lines, trace, stats, ...warmRouteFields(routeTask), ms: Math.max(0, clock() - startedAt) }
      : await done('look_unavailable');
    return { ...stopped, ok: false, handoff: 'agent', reason: 'look_unavailable', resume: false,
      code: result.unresolved ? 'outcome_unknown' : 'agent_look_refused',
      words: result.unresolved ? result.line : 'The drive could not verify a fresh page after the recorded route.' };
  };
  const invoke = async (commands, enumerationTarget = null, deferLook = false, clickWord = null, receipt = null, routeLook = null) => {
    checkRouting();
    if (auto) {
      commands = commands.map(command => command.documentIdentity !== undefined ? command
        : ['describe', 'read', 'navigate', 'scan'].includes(command.op) ? bind(command) : command);
      // Bootstrap LOOK/navigation produces evidence; only commands consuming it enter the gate.
      requireCurrent(...commands.filter(command => !['describe', 'read', 'navigate', 'scan'].includes(command.op)).map(command => frame(command)),
        ...(enumerationTarget ? [frame(enumerationTarget)] : []));
    }
    await guardClick(commands, clickWord);
    commands = stampLooks(commands);
    const invokedAt = clock();
    if (onReceipt) onReceipt({ gear: auto ? controller.gear : mode, decider, ...(auto ? { documentIdentity } : {}), ...receipt });
    if (compactAttempt && commands.some(command => !['describe', 'read', 'scan'].includes(command.op))) {
      checkRouting(); requireCurrent(frame(null, compactAttempt.identity));
      compactAttempt.dispatched = true;
    }
    // ARRIVEANSWER36: anything sent after the arriving click that is not a look ends the arrival. ARRIVALFIND0105: a batch
    // whose only act is one find suspends it instead; that find's own step restores it only on the same document and address.
    if (commands.some(command => !['describe', 'read', 'scan'].includes(command.op))) {
      arrivalHeld = arrival && commands.filter(command => !['describe', 'read', 'scan'].includes(command.op)).length === 1
        && commands.some(command => command.op === 'find') ? arrivalAt : null;
      arrival = false;
    }
    // Transport metadata carries the batch identity; operation bytes remain unchanged.
    const driveReceipt = auto ? { gear: controller.gear, decider, documentIdentity, ...receipt } : undefined;
    let result;
    if (routeLook) {
      result = await send(commands.map(askingDocument), auto ? { ...driveReceipt, documentIdentity: ASK_DOCUMENT } : undefined,
        routeLook === 'handback' ? { warmRouteKind: 'view' } : {});
    } else result = auto ? await send(commands.map(({ documentIdentity: identity, ...command }) => command), driveReceipt)
      : await send(commands);
    if (routeTask && !routeTask.spent()) pendingWarm = !result.driveStopped && result.exit === 0 ? warmDriveCandidate(result) : null;
    if (commands.length === 1 && commands[0].op === 'finish') gearFinishActs = result?.replies?.[0]?.acts;
    // RELOOK0105 form A (fixed path): a batch takes the first look's place only as the startup sets it below; any batch ends
    // it. The owner's document on a look that asked for it is taken aside as the batch's `stamps` and removed from the reply,
    // so it reaches no state, page block, element list or question.
    if (!auto) {
      fixedFirst = null;
      const asked = commands.map(command => command?.documentIdentity === ASK_DOCUMENT);
      if (asked.some(Boolean) && result && typeof result === 'object') {
        const replies = Array.isArray(result.replies) ? result.replies : [];
        const stamps = asked.flatMap((on, k) => (on ? [replies[k]?.ok === true ? identityOf(replies[k].driveDocument) : null] : []));
        result = { ...result, stamps, replies: replies.map((reply, k) => (asked[k] && reply && typeof reply === 'object' && Object.hasOwn(reply, 'driveDocument')
          ? (({ driveDocument: _stamp, ...rest }) => rest)(reply) : reply)) };
      }
    }
    // Capture the retained reply before observeDocument adds document bindings to the reply objects.
    if (scanAfter?.pairing) scanPairing = scanAfter.pairing;
    else if (scanAfter) {
      scanPairing ??= readyCalls?.scanPairing?.() ?? (await import('./apc-scan-pairing.mjs')).createScanPairing();
      scanPairing.observe(result.replies);
    }
    const pairedLook = scanPairing?.look(result.replies?.find(reply => reply?.scanAfterKept === true));
    observations?.observe(commands, result);
    observeDocument(result.replies);
    // RELOOK0105: every batch says whether it carried the first describe of a document (its reply bound to that document).
    if (auto) {
      const at = commands.findLastIndex(command => command.op === 'describe'), described = at >= 0 ? result.replies?.[at] : null;
      const identity = described?.ok === true && (described.model || described.view?.model) ? described.documentIdentity ?? null : null;
      // (an identity that is not a whole one is never fresh: the rule cannot tell its document apart)
      freshLook = identity && sameDocumentIdentity(identity, identity) && !lookedDocuments.some(seen => sameDocumentIdentity(seen, identity)) ? identity : null;
      if (freshLook) lookedDocuments.push(freshLook);
    }
    // WALLSTOP0104: the latest page-describing reply says whether the page is a wall (how a wall is judged is the owner's).
    if (auto) (Array.isArray(result?.replies) ? result.replies : []).forEach((reply, k) => {
      const said = replyWall(commands[k] ?? null, reply);
      if (said === null) return;
      pageWall = said;
      if (said) { wallMarks++;
        const marked = [reply, reply?.view].find(one => one && typeof one === 'object' && (one.walled === true || one.blocked === true));
        pageWallAutomatic = marked?.walled === true && marked.blocked !== true && (marked.lifts === 'waiting' || marked.demandsAction === false); }
    });
    // SCANAFTER: the settle of the last stamped look rides on this batch's first op: its pieces are that look's.
    const settled = (Array.isArray(result?.replies) ? result.replies : []).find(reply => reply && typeof reply === 'object' && Object.hasOwn(reply, 'scanAfterLook'));
    if (settled && stampedLook(lastDescribe) && !lastDescribe.kept) {
      if (scanPairing?.matches(lastDescribe.pairedLook, settled.scanAfterLook)) lastDescribe.kept = settled.scanAfterLook;
      else if (scanAfter) scanAfter.lost = true; // (SCANPAIR: another look's settlement: none of this look's came)
    }
    if (auto && (commands.some(command => command.op === 'describe') || result.replies.some(reply => reply?.view?.op === 'describe')))
      lastDescribe = { identity: documentIdentity, commands, replies: result.replies, pairedLook };
    checkedState = null;
    // R1 shadow: what a model did next on a page where a compiled-only offer was not run (the drive's own record; a
    // record the drive CLI shares reads its sends there too, and reads each batch once).
    if (readyCalls) { readyCalls.observe(commands, result.replies); shadowStats(); }
    // PIECES1 / R1: the offers the batch's describe carried (src/apc-drive-ready-call.mjs), weighed at the next step's top.
    if (commands.some(command => command.op === 'describe')) {
      readyPending = null; conditionPending = null;
      if (Array.isArray(result.replies) && result.replies.some(reply => reply && typeof reply === 'object' && Object.hasOwn(reply, 'taskConditionOffers'))) {
        readyKit ??= await import('./apc-drive-ready-call.mjs');
        const found = readyKit.readyCallOf(commands, result.replies);
        if (found) readyPending = { ...found, identity: result.replies[found.at]?.documentIdentity ?? null };
      }
      // CONDITIONUP: the rows the batch's describe carried, weighed at the next step's top (Auto only; the kit as above).
      if (auto && Array.isArray(result.replies) && result.replies.some(reply => reply && typeof reply === 'object' && Object.hasOwn(reply, 'taskConditionPending'))) {
        readyKit ??= await import('./apc-drive-ready-call.mjs');
        const found = readyKit.conditionPendingOf(commands, result.replies);
        if (found) conditionPending = { ...found, identity: result.replies[found.at]?.documentIdentity ?? null };
      }
    }
    for (let k = 0; k < commands.length; k++) {
      const confirm = commands[k].confirm, read = result.replies[k]?.confirm;
      if (!confirm?.pick || !read) continue;
      if (auto && !gate(frame(commands[k]), frame(result.replies[k]), ...(enumerationTarget ? [frame(enumerationTarget)] : []))) continue;
      const waited = Number.isFinite(read.waitedMs) ? Math.max(0, read.waitedMs) : Math.max(0, clock() - invokedAt);
      enumeratedWaitMs += waited;
      if (confirm.pick.source === 'address' && read.met !== true && read.missed === 'change') {
        const since = Number.isFinite(read.since) ? read.since : documentSince;
        if (!addressTimeouts.has(since)) addressTimeouts.set(since, new Set());
        addressTimeouts.get(since).add(verificationControlKey(enumerationTarget));
        logOnly({ what: 'confirm', used: false, why: 'address_suppressed', since, waitedMs: waited });
      }
    }
    stats.apcCalls += 1; stats.apcMs += result.ms ?? 0;
    if (result.driveStopped) {
      note({ what: 'apc', ops: commands.map(c => c.op), ms: result.ms, exit: result.exit });
      // A reconnect may stop a partially delivered batch. Keep its actual prefix.
      let acted = false;
      for (let k = 0; k < result.replies.length; k++) {
        if (['describe', 'read'].includes(commands[k]?.op) || result.replies[k]?.code === 'owner_revoked') continue;
        lines.push(actSummary({ command: commands[k], reply: result.replies[k] }));
        if (commands[k]?.op !== 'navigate') acted = true;
      }
      if (acted) steps++;
      throw revoked;
    }
    const row = { what: 'apc', ops: commands.map(c => c.op), ms: result.ms, exit: result.exit };
    if (auto && result.replies.some(reply => reply?.code === 'document_changed')) { note(row); throw crossed; }
    if (deferLook) return { ...result, lookTrace: row };
    if (auto && commands.some(c => c.op === 'describe')) row.look = { chosen: 'full', reason: 'unconditional_look', fallback: false, ms: result.ms ?? 0 };
    note(row, receipt);
    return result;
  };
  // A failed corrective LOOK is unavailable proof, including a transport rejection.
  const invokeFullFallback = async (lookOf = fullLook) => {
    try { return await invoke([...lookOf()], null, true); }
    catch (error) {
      if (error === revoked) throw error;
      stats.apcCalls += 1;
      return { replies: [], ms: 0, exit: 1, lookTrace: { what: 'apc', ops: lookOf().map(c => c.op), ms: 0, exit: 1 } };
    }
  };
  // stateOf can retain an absent URL as undefined; the look policy takes plain JSON.
  const lookState = state => {
    if (state.url !== undefined) return state;
    const { url: absent, ...rest } = state;
    return rest;
  };
  // stateOf deliberately projects surface fields only. Auto also retains the
  // identity of the describe that supplied those controls, never the latest act.
  const driveState = (replies, previous) => {
    if (!auto) return stateOf({ replies, previous });
    const kept = documentGate({ current: documentIdentity, items: replies.map(r => frame(r)) }).items.map(item => item.value)
      .filter(reply => !(Array.isArray(reply.refs) && Array.isArray(reply.lines)) || reply.ok === true);
    const prior = gate(frame(previous)) ? previous : null;
    const projected = stateOf({ replies: kept, previous: prior });
    if (projected.model) projected.model = bind(projected.model, projected.model.documentIdentity ?? documentIdentity);
    if (projected.bundled) projected.bundled = projected.bundled.map(marker => bind(marker));
    return bind({ ...projected, ...(documentIdentity ? { driveDocument: { kernelEpoch: documentIdentity.kernelEpoch,
      documentGeneration: documentIdentity.documentGeneration }, since: documentIdentity.since } : {}) });
  };
  // RELOOK0105: the one extra look on the first look's document (the rule is above runFastDrive). `first` is the state the
  // first decision was made on, `count` its disabled controls, `decision` that decision. Returns the new look's state when
  // the document is the same and its enabled controls differ (the caller then drops the decision and asks again on it);
  // otherwise null, with every piece of drive state the look touched put back as it was before it. Auto: the documents are
  // the drive's own identities. Fixed (form A): the look asks the owner for its document (DOCREAD36's key) and the same
  // document is the stamp of this look equal to `firstStamp`, the stamp of the look batched with the run's own navigate.
  const relookOnce = async (first, count, decision, firstStamp = null) => {
    if (auto) relooked.push(first.documentIdentity);
    relookCount += 1;
    const kept = { documentIdentity, documentSince, addressTimeouts: [...addressTimeouts].map(([since, keys]) => [since, new Set(keys)]),
      lastDescribe, readyPending, conditionPending, pageWall, pageWallAutomatic, wallMarks, checkedState, freshLook, looked: lookedDocuments.length };
    const startedAt = clock();
    const full = await relookLook(auto ? fullLook : askedLook);
    const ms = Math.max(0, clock() - startedAt);
    let available, documentMoved, same;
    if (auto) {
      available = lookAvailable(full.replies).fresh === true;
      documentMoved = !sameDocumentIdentity(documentIdentity, first.documentIdentity);
      same = available && !documentMoved && full.replies.every(reply => sameDocumentIdentity(reply?.documentIdentity, first.documentIdentity));
    } else {
      const stamp = oneStamp(full.stamps);
      available = fullLookAvailable({ replies: full.replies }).fresh === true;
      documentMoved = stamp !== null && !sameStamp(stamp, firstStamp);
      same = available && stamp !== null && sameStamp(stamp, firstStamp);
    }
    const next = same ? driveState(full.replies, first) : null;
    const before = enabledSet(first.model), after = next?.model ? enabledSet(next.model) : null;
    // (D2) only a control that was disabled on the first look and is enabled now re-asks; a set that merely differs does not
    const enabled = after === null ? 0 : newlyEnabled(first.model, after);
    const used = enabled > 0;
    if (full.lookTrace) note({ ...full.lookTrace, look: { chosen: 'full', reason: 'relook_disabled', fallback: false, ms: full.ms ?? 0 } });
    note({ what: 'relook', step: activeStep, asked: used, enabledChanged: enabled > 0, newlyEnabled: enabled, documentChanged: documentMoved, firstLookDisabled: count });
    relookRecord ??= relookRow({ count, used, enabled, documentMoved, before, after, decision, ms });
    if (used) return next;
    documentIdentity = kept.documentIdentity; documentSince = kept.documentSince;
    addressTimeouts.clear(); for (const [since, keys] of kept.addressTimeouts) addressTimeouts.set(since, keys);
    ({ lastDescribe, readyPending, conditionPending, pageWall, pageWallAutomatic, wallMarks, checkedState, freshLook } = kept);
    lookedDocuments.length = kept.looked;
    return null;
  };
  // RELOOK0105 (both paths): the caller's time limit, by the drive's own room check (the one a step begins with). No room:
  // no extra look, no re-ask; the first decision stands. The check marks the step clock as a step's start does.
  // (D5) The caller's non-marking room check (`roomLeft`); a caller that set a limit (`stepRoom`) without one gets no extra
  // look, since asking the marking check would count a step. No room: once per document (Auto: the document joins
  // `relooked`; fixed: the first look's place ends), so a retry on the same look neither asks again nor writes a second row.
  const relookRoom = (count, identity = null) => {
    if (!stepRoom && !roomLeft) return true;
    if (typeof roomLeft === 'function' && roomLeft()) return true;
    if (auto) relooked.push(identity); else fixedFirst = null;
    note({ what: 'relook', step: activeStep, skipped: 'no_room', firstLookDisabled: count });
    return false;
  };
  // (D4) The extra look, counted once: `invoke` counts and notes every batch it sent (a document_changed answer included, which
  // it notes before it throws); only a batch that never came back (the transport threw) is counted and noted here.
  const relookLook = async lookOf => {
    try { return await invoke([...lookOf()], null, true); }
    catch (error) {
      if (error === revoked) throw error;
      if (error === crossed) return { replies: [], ms: 0, exit: 1, lookTrace: null };
      stats.apcCalls += 1;
      return { replies: [], ms: 0, exit: 1, lookTrace: { what: 'apc', ops: lookOf().map(c => c.op), ms: 0, exit: 1 } };
    }
  };
  // Auto alone preselects the batch's look, then validates the actual receipt before choosing again.
  const invokeStep = async (commands, target, op, previous, clickWord = null, address = null) => {
    previous = lookState(previous);
    const selected = readcost === 'off' ? { look: 'full', reason: 'readcost_off' } : planLook({ op, commands, previous });
    const plan = selected.error ? { look: 'full', reason: 'invalid_input' } : selected;
    let result = await invoke([...commands, ...(plan.look === 'full' ? fullLook() : plan.look === 'read' ? [LOOK[1]] : [])], target, true, clickWord);
    const { command, reply } = outcome(commands, result.replies, result.exit);
    let checked = assessLook({ plan, op, command, reply, previous,
      after: lookState(driveState(result.replies, previous)), replies: plan.look === 'full' ? result.replies.slice(0, commands.length + LOOK.length) : result.replies, requireIdentity: true, lookOffset: commands.length });
    if (plan.look === 'full') {
      const available = lookAvailable(result.replies.slice(commands.length));
      if (!available.fresh) checked = { ...checked, fallback: true, fresh: false, reason: available.reason ?? 'look_unavailable' };
    }
    const look = { chosen: plan.look, reason: checked.error ? 'invalid_input' : checked.reason,
      fallback: Boolean(checked.error || checked.fallback), ms: plan.look === 'none' ? 0 : result.ms ?? 0 };
    const rows = [result.lookTrace], extraLooks = [];
    if (look.fallback && !checked.fresh) {
      // A reduced LOOK can require a full fallback; if that full batch itself
      // crosses documents, allow exactly one more full LOOK before handing back.
      for (let attempt = 0; attempt < (plan.look === 'full' ? 1 : 2); attempt++) {
        const full = await invokeFullFallback();
        if (attempt === 0) look.ms += full.ms ?? 0;
        rows.push(full.lookTrace);
        if (attempt > 0) extraLooks.push({ chosen: 'full', reason: 'document_changed', fallback: true, ms: full.ms ?? 0 });
        const available = lookAvailable(full.replies);
        result = { ...result, replies: [...result.replies, ...full.replies], lookUnavailable: available.fresh !== true };
        if (available.reason === 'document_changed') look.reason = available.reason;
        if (available.fresh || available.reason !== 'document_changed') break;
      }
      // ERRPAGE36: the step landed on the browser's network-error page. A CLICK that named its address loads it again with one
      // plain navigate (once per invocation: a site that drops the connection twice is not asked a third time by the drive);
      // a page that now loads with a fresh LOOK is this step's look. Otherwise the stop below says so on its line. The page a
      // reload brings is not the act's own (the class rule below), so the drive treats it as any page change its act did not
      // show; a compact writer's step, which must stay on its document or move by its own act, is not reloaded but stopped.
      if (result.lookUnavailable && onNetworkErrorPage(result.replies.slice(commands.length))) {
        const reload = address !== null && errorPageReloads === 0 && !compactAttempt;
        let loaded = false;
        if (reload) {
          errorPageReloads += 1;
          const nav = await invoke([{ op: 'navigate', url: address }, ...fullLook()], null, true);
          checkRouting();
          rows.push(nav.lookTrace);
          extraLooks.push({ chosen: 'full', reason: 'network_error_page', fallback: true, ms: nav.ms ?? 0 });
          loaded = nav.replies[0]?.ok === true && lookAvailable(nav.replies.slice(1)).fresh === true;
          if (loaded) result = { ...result, replies: [...result.replies, ...nav.replies], lookUnavailable: false, reloaded: address };
        }
        errorPage = { url: address, reloads: errorPageReloads, loaded };
        if (!loaded) lines.push(lineOf(`the page did not load: a network error${address ? ` at ${address}` : ''}`
          + (reload ? ' (APC loaded it again once; it still did not load)' : '')));
      }
      if (result.lookUnavailable) staleLook = true;
    } else if (!look.fallback && checked.model) result = { ...result, lookModel: checked.model };
    result.lookState = driveState(result.replies, result.lookModel ? { ...previous, model: result.lookModel } : previous);
    stepLook = look; stepLooks.push(look, ...extraLooks); lookRows.push(look, ...extraLooks);
    for (const [i, row] of rows.entries()) note({ ...row, look: { ...(extraLooks[i - 2] ?? look) } });
    return result;
  };
  const choose = async (state, elements, ops, retryNote, listing = null) => {
    checkRouting();
    refreshInputs();
    requireCurrent(frame(state), ...elements.map(value => frame(value)), ...(listing ? [frame(listing)] : []), taskFrame(), frame(history, historyContext.documentIdentity));
    const choiceIdentity = documentIdentity;
    menuIdentity = choiceIdentity;
    lastElements = elements;
    // First actual chooser request, even when an opening step precedes it. Consume before awaiting;
    // a retry or later reply cannot reclassify the task. OFF keeps the original request and awaits.
    const askShape = compactOn && !shapeAsked;
    if (askShape) shapeAsked = true;
    // PLAINMARK0105: the mark is asked only on the STRUCTURED route, where it was measured; a chat small model is never asked it.
    const askMark = askShape && askConditions === true && chooser.kind === 'typesafe';
    if (askMark) conditionsAsked = true;
    const acceptShape = reply => {
      if (askShape) agreeShape = shapeAnswer(reply);
      if (askShape && taskComplexity === null && readTaskShape(reply) === 'single') {
        taskShape = 'single'; shapeSource = 'chooser';
      } else if (shapeMulti === true && askShape && taskComplexity === null && readTaskShapeMulti(reply)) taskShapeMulti = true;
    };
    if (chooser.kind === 'typesafe') {
      // One Choice over whole actions (their equivalent options' probabilities summed), the answer line beside it.
      // ENUM29: and one Choice over the reads the engine enumerated for the page's write acts (verify-candidates:
      // each element's own state, region, address, a count, a heading; at most 24 for the page), asked in the same
      // call; the pick is read against the chosen act's own candidates below, before the act runs. The reads are
      // enumerated from the page as this question shows it (chooserListing: the headings and fact lines of the
      // chooser's page block, the elements; a live region or a dialog's label only when that block carries it), so a
      // label quotes no word the chooser's own state does not show.
      // BUNDLE31: the reads the engine's own history holds for listed controls (the describe's `bundled` markers) ride beside the union
      // (fix round 7: past its 24, in no ordinary read's place) with source `history`, by form and the control's listed name: never a word. Fix round 2 (decision 1): the action lines are rendered
      // FIRST, exactly as the question emits them (the same list is handed to the question), and a marker is admitted only when the
      // line for that exact control and op is among them — the six-field typing cap, the sixty-element rank cap and every other cut
      // of fast-choice honoured by construction; the candidate is named as that line names the control.
      const actions = actionCandidates({ elements, ops, phrases, dialog: elements.some(e => e.region === 'dialog') }).map(action => bind(action, choiceIdentity));
      lastActions = actions;
      const admitted = listing ? historyAdmitted({ markers: historyOf(state), actions, elements }).map(m => bind(m, choiceIdentity)) : [];
      const confirmCandidates = (typeof pageVerificationCandidates === 'function' && listing ? pageVerificationCandidates({ model: listing, elements, learned: admitted, addressSuppressed: suppressedAddresses() }) : []).map(candidate => bind(candidate, choiceIdentity));
      const question = typeSafeActionQuestions({ task, state, elements, ops, history, phrases, lines: pageLines({ state }), confirmCandidates, actions });
      requireCurrent(frame({ actions, admitted, confirmCandidates }, choiceIdentity));
      const r = await chooser.systemOne({ ...(auto ? { documentIdentity: choiceIdentity } : {}), state: auto && retryNote
        ? { ...question.state, retryNote: `Your previous answer could not run (${retryNote}); choose again.` } : question.state,
        questions: askShape ? { ...question.questions, task_shape: taskShapeQuestion(), ...(askMark ? { task_conditions: taskConditionsQuestion() } : {}) } : question.questions });
      stats.chooserCalls += 1; stats.chooserMs += r.ms ?? 0; add(stats, r);
      if (askMark) conditionsRead = r.error ? { mark: 'error' } : readTaskConditions({ answers: r.answers ?? null }); // PLAINMARK0105
      if (r.error) return { op: 'INVALID', why: r.error, error: r.error };
      if (askShape) acceptShape({ answers: r.answers });
      const d = readTypeSafeAction({ answers: r.answers, questions: question.questions, actions: question.actions, elements, ops, confirmCandidates, ...(auto && activePolicy ? { policy: activePolicy } : {}) });
      // The bar for this kind of step, mapped onto the drive's one bar: below it, the drive's confidence check hands over.
      const bar = ['DONE', 'BLOCKED'].includes(d.op) ? doneConfidence : actionConfidence;
      const scored = { ...d, ...(auto ? { documentIdentity: choiceIdentity } : {}), rawConfidence: d.confidence ?? 0, confidence: (d.confidence ?? 0) >= bar ? Math.max(d.confidence, minConfidence) : 0,
        // The union the question offered, by candidate key in its order: what a recorded pick's index reads back against; and the
        // history items this question admitted (the act's own set is validated against these, never the markers).
        confirmOffered: confirmCandidates.length, confirmUnion: typeof candidateKey === 'function' ? confirmCandidates.map(candidateKey) : [], history: admitted };
      return scored;
    }
    lastActions = actionCandidates({ elements, ops, phrases, dialog: elements.some(e => e.region === 'dialog') });
    const prompt = chatQuestion({ task, state, elements, ops, history, retryNote, phrases });
    const r = await chooser.ask(askShape ? `${prompt}\n${taskShapeChatQuestion()}` : prompt, { maxTokens: 160, ...(auto ? { documentIdentity: choiceIdentity } : {}) });
    stats.chooserCalls += 1; stats.chooserMs += r.ms ?? 0; add(stats, r);
    if (r.error) return { op: 'INVALID', why: r.error, error: r.error };
    // GEARVERDICT0105 G4 (second-family gate, main's ruling): on Auto's checked chat chooser, a reply its provider did NOT end
    // normally (writerNotEnded: length, refusal or other) supplies no decision at all, an act as much as a DONE: firstJson takes
    // a complete first object followed by anything, so a cut reply can still parse, and an act is not undone by the next look.
    // It reads as a reply with no usable decision (INVALID, no error: the chooser_error event, handoff chooser_invalid, the
    // existing hand-up; never retried), and its shape answer is not taken. gears.chooserStop records the word.
    const chooserCut = auto && finishCheck !== false ? writerNotEnded(r) : null;
    if (chooserCut !== null) {
      chooserStop = chooserCut;
      return bind({ op: 'INVALID', why: `the chooser's reply did not end normally (${chooserCut})`, confidence: 0 }, choiceIdentity);
    }
    if (askShape) acceptShape({ text: r.text });
    return bind(readChatAnswer({ text: r.text, elements, ops }), choiceIdentity);
  };
  const words = async (purpose, state, element = null) => {
    checkRouting();
    requireCurrent(frame(state), ...(element ? [frame(element)] : []));
    if (!writer) return null;
    const r = await writer.ask(writerQuestion({ purpose, task, state, element }), { maxTokens: purpose === 'answer' ? 120 : 60, reasoning: 'off' });
    stats.writerCalls += 1; stats.writerMs += r.ms ?? 0; add(stats, r);
    note({ what: 'write', purpose, ms: r.ms, error: r.error ?? null });
    // GEARVERDICT0105 G3 (second-family gate): on Auto's checked answer lane, an answer the provider did NOT end normally (a
    // stop reason present and not `stop`, or a refusal: writerNotEnded) is no answer: the existing no-answer path (the DONE hands
    // the page back, why no_answer), with gears.writerStop. (A complete first JSON object can be a cut reply's prefix.)
    if (!r.error && purpose === 'answer' && auto && finishCheck !== false && writerNotEnded(r) !== null) { writerStop = writerNotEnded(r); return null; }
    return r.error ? null : readWriter({ purpose, text: r.text }).text;
  };
  const pick = async (command, candidates) => {
    checkRouting();
    requireCurrent(frame(command), ...candidates.map(value => frame(value)));
    stats.pickCalls += 1;
    const r = await pickCandidate({ chooser, task, command, candidates });
    stats.chooserMs += r.ms ?? 0; add(stats, r);
    return bind(r, command.documentIdentity);
  };

  // Compact-only document-bound finish; the loop stays inline to preserve its microtask timing.
  const sendFinish = async (textList, identity) => {
    const command = bind({ op: 'finish', text: textList }, identity);
    // TYPEDFINISH36 (APC_FINISH_TYPED): a numeric ask answered with no number is not sent; the owner's refusal path takes it.
    const typed = typedCheck ? typedFinish({ task, answer: textList }) : null;
    if (typed?.veto) {
      finish = 'kind_missing';
      note({ what: 'typedFinish', typedFinish: { want: typed.want.kind, present: false } });
      lines.push(lineOf(`finish ${JSON.stringify({ text: textList })} not sent: ${typed.message}`));
      return { command, reply: { ok: false, code: typed.code, error: typed.message }, shown: false };
    }
    // ADAPTIVELEAN36, LEANUF36: Lean keeps the answer and skips only the check; not shown, so never claimed as verified.
    if (finishCheck === false) { finish = 'unchecked'; return { command, reply: { ok: true }, shown: false }; }
    const { replies, exit } = await invoke([command]);
    const reply = replies[0] ?? { ok: false, error: `no reply (exit ${exit})` };
    // finish answers `shown` as the words it brought into view (or true); ok:true means a person would see them.
    const shown = finishShown(reply);
    gearVerdict = auto && reply.ok === true ? gearFinishVerdict({ command, reply, shown }) : null; // GEARVERDICT0105
    lines.push(lineOf(actSummary({ command, reply }) + (shown ? ' — shown: true (APC checked a person sees them)' : '')));
    finish = shown ? 'shown' : 'not_shown';
    return { command, reply, shown };
  };

  // Recovery only for the returned compact continuation; the loop catch stays inline.
  const recover = error => {
    if (compactOn && handback) handback = { ...handback, stage: 'loop' };
    if (error === crossed && !routingStop()) { staleDocument = true; documentChanged = true; return done('document_changed'); }
    if (error === revoked || auto && routingStop()) {
      onState(null);
      if (auto) return (async () => {
        const config = routingFallback ? await routingFallback()
          : { chooser, writer, minConfidence, actionConfidence, doneConfidence, mode };
        if (config.off || config.error) return { /* AGENTEFFORT36 BEGIN */...agentEffortReceipt(agentEffortShape ?? taskComplexity ?? (taskShape === 'single' ? 'short' : typeof task === 'string' && task.trim() ? 'unknown' : null), agentEffort), /* AGENTEFFORT36 END */ok: false, code: config.off ? 'fast_mode_off' : 'fast_mode_misconfigured', error: config.why ?? config.error, steps, lines, stats, trace, ...warmRouteFields(routeTask) };
        const fixed = await runFastDrive({ task, send, readyCalls, chooser: config.chooser, writer: config.writer, compactWriter: config.compactWriter ?? config.writer,
          minConfidence: config.minConfidence, actionConfidence: config.actionConfidence, doneConfidence: config.doneConfidence,
// AGENTEFFORT36 BEGIN
          agentEffort,
          agentEffortShape: agentEffortShape ?? taskComplexity ?? (taskShape === 'single' ? 'short' : typeof task === 'string' && task.trim() ? 'unknown' : null),
// AGENTEFFORT36 END
          maxSteps: Math.max(0, maxSteps - steps), fastFinish, finishCheck, typedCheck, mode: config.mode, clock, log,
          // STARTALONE0104 (R9): main's own drive after a revocation keeps the guard of a declared-long task.
          ...(confirmDone || doneToAgentGuard === true ? { confirmDone: true } : {}), ...(stepRoom ? { stepRoom } : {}),
          // REFUSEDUP0104: the spent correction holds for the fallback too.
          ...(refusedFinish ? { finishTurnedBack: true } : {}) });
        return { ...fixed, ...warmRouteFields(routeTask, fixed.warmRoute), steps: steps + fixed.steps, lines: [...lines, ...fixed.lines],
          ms: Math.max(0, clock() - startedAt), trace: [...trace, ...fixed.trace],
          stats: Object.fromEntries(Object.keys(fixed.stats).map(key => [key, (stats[key] ?? 0) + fixed.stats[key]])) };
      })();
      return done('owner_revoked');
    }
    if (error === predicateStop) {
      if (interruptedAttempt) {
        lines.push(lineOf(actSummary(interruptedAttempt)));
        steps += 1; // report the ambiguous attempt that actually ran, never a guarded retry
      }
      const d = done('low_confidence'); return typeof d?.then === 'function' ? d.then(v => ({ ...v, reason: 'answer_may_be_on_page' })) : { ...d, reason: 'answer_may_be_on_page' };
    }
    if (!auto) throw error;
    return done('error');
  };

  // ANSWERCLIP35: `sent` is the text of the finish the drive sent (a chooser-alone DONE); the record carries it whole as `answer`.
  const done = (handoff, said = null, sent = null, routePanel = null) => {
    if (auto) checkRouting();
    if (auto && ['done', 'done_shown'].includes(handoff) && !gate(frame(state))) { staleDocument = true; documentChanged = true; handoff = 'document_changed'; }
    stepClose(handoff, handoff === 'chooser_error' ? chooserFault : null);
    const ownerRevoked = handoff === 'owner_revoked';
    const completed = ['done', 'done_shown'].includes(handoff);
    // HANDUP0104: gear 1's own end (not gear 2's compact step or finish, which call here too), read before the gear table.
    // Commit B: the router's gear for it (`chose`); gear3 skips gear 2's consultation below (narrowing only). `gear` is the gear
    // that RAN: gear2 only when gear 2 was consulted, else gear3 (null for a stop).
    let handUpGear = null, handUpRouteRow = null, handUpHere = false;
    if (auto && !completed && !compactAttempt && !compactFinish && !compactInFlight) {
      const candidates = stepFacts?.candidates ?? stepFacts?.reply?.candidates;
      const listed = Array.isArray(candidates) && candidates.length > 0;
      const linkOf = c => c && typeof c === 'object' && (c.type ?? c.kind) === 'link';
      let ranking = false;
      try { ranking = taskRanking({ task }) !== null; } catch { /* no ranking read: not a ranking task */ }
      const derived = gearHandUp({ handoff: handoff === CLICK_REPEAT ? 'repeat_click_same_address' : handoff === AUTOMATIC_CHECK ? 'blocked' : handoff,
        op: typeof stepFacts?.op === 'string' ? stepFacts.op : null, replied: Boolean(stepFacts?.reply), replyOk: stepFacts?.reply?.ok === true,
        candidates: listed, picked: Number.isSafeInteger(stepFacts?.pick?.pick) && stepFacts.pick.confidence >= minConfidence,
        taskIgnored: taskIgnored === true, finishSent: finish === 'shown' || finish === 'not_shown', typedVeto: finish === 'kind_missing',
        cause: handUpCause, targetLink: stepFacts?.element?.kind === 'link' || (listed && candidates.every(linkOf)),
        want: Number.isSafeInteger(want) && want > 1 ? 'several' : 'single', ranking });
      if (!derived.error) {
        const element = stepFacts?.element ?? null;
        const classed = stepClassOf({ op: stepFacts?.op, target: Number.isSafeInteger(element?.i) ? element.i : null }, element ? [element] : []);
        // A step with no element (a click by its words) is not known to act on a control: 'unknown' keeps the ladder.
        const stepClass = classed === 'other' && !element ? 'unknown' : classed;
        let route = gearHandUpRoute({ reason: derived.reason, row: derived.row, stepClass });
        // REFUSEDUP0104: refused_finish holds only for a refusal that spent the correction; any other refused finish takes
        // the ladder, as on the base.
        if (route.row === 'refused_finish' && !refusedFinish) route = { gear: 'gear2', row: 'ladder' };
        handUpGear = route.gear ?? null; handUpRouteRow = route.row ?? null;
        handUps += 1; handUpHere = true;
        handUp = { reason: derived.reason, row: derived.row, step: stepFacts?.step ?? activeStep, count: handUps,
          gear: derived.reason === null ? null : 'gear3', chose: handUpGear };
      }
      handUpCause = 'none';
    }
    // Check the last choice/result identity before the unchanged hand-back head replaces decision.
    const currentDecision = preDecision?.after === decision;
    if (auto && !completed && !ownerRevoked) {
      // Every non-DONE end is an agent decision, including failures before the first choice.
      if (!stepFacts) {
        if (handoff === 'max_steps') activeStep = nextStep;
        stepFacts = { step: activeStep }; decision = null;
      }
      const { step, ...facts } = stepFacts;
      const signal = gearSignal({ ...facts, listedShort: handoff === 'listed_short' });
      const next = gearStep({ ...controller, gear: decision?.shift?.from ?? controller.gear,
        signal, policy: currentPolicy(), phase: 'result', end: handoff === CLICK_REPEAT ? 'repeat' : handoff === AUTOMATIC_CHECK ? 'blocked' : handoff });
      controller = { gear: next.gear, counters: next.counters };
      decision = { step, gear: next.gear, decide: next.decide, signal,
        ...(next.shift ? { shift: next.shift } : {}), reason: next.reason };
      decider = 'agent';
    }
    // The probe owns admission; synchronous/ineligible returns retain their existing scheduling.
    const ctx = { handoff, said, sent, ownerRevoked, completed, routePanel };
    // CLICKCAP36: that hand-back goes to the agent; no compact writer (a lower gear) is asked for a step after it.
    if (compactOn && slot === 'spent' && currentDecision && !compactAttempt && !compactFinish && handoff !== CLICK_REPEAT
      && !staleLook && !staleDocument && sameDocumentIdentity(menuIdentity, documentIdentity) && state?.model) {
      lastElements = navigationMenu('adaptive_handback');
      const ops = operationsOf({ elements: lastElements, dialogs: state.dialogs });
      lastActions = actionCandidates({ elements: lastElements, ops, phrases, dialog: lastElements.some(e => e.region === 'dialog') });
    }
    // R11: gear 1's under-bar DONE (its choice-time hand-up) consults the rule once; `gear2` says whether this hand-up's
    // gear-2 consultation runs (the compact probe below admits it). Fixed modes and every other end never consult it.
    const agreeAt = auto && agreeDone && !agree && handoff === 'low_confidence' && !completed && !ownerRevoked && currentDecision
      ? { gear: preDecision.controller.gear, counters: preDecision.controller.counters,
        policy: { ...currentPolicy(), startGear: preDecision.controller.gear }, signal: decision.signal } : null;
    // Gear 1's DONE is this hand-up's alone: consumed here, whether or not the rule is consulted.
    const agreeAnswer = agreeDone?.answer ?? null;
    agreeDone = null;
    // The probe's facts; the probe itself runs in the compact stage (it may need a describe for the task's pieces).
    const agreeCase = agreeAt && { at: agreeAt, answer: agreeAnswer ?? [], step: stepFacts?.step ?? activeStep, facts: {
      turnedBack: agreeTurnedBack || refusedFinish, long: gearDeclaration.complexity === 'long' || taskComplexity === 'long' || doneToAgentGuard === true,
      medium: gearDeclaration.complexity === 'medium' || taskComplexity === 'medium', shape: agreeShape,
      doneToAgentDeclared: typeof gearDeclaration.doneToAgent === 'boolean', taskShape,
      separate: Boolean(compactWriter) && compactWriter !== chooser && !(typeof compactWriter?.model === 'string' && compactWriter.model === chooser?.model),
      answer: !(fastFinish && finishCheck !== false) || !Array.isArray(agreeAnswer) || !agreeAnswer.length ? 'none'
        : agreeAnswer.length > 1 ? 'several' : 'single',
      // ADAPTIVEPARTS01422: a task that states two or more things to report wants no single line: R11 passes (list_answer).
      wantSingle: (want === null || want === 1) && statedParts() < 2, gear2: true, pieces: 'clear' } };
    if (auto && !completed && !ownerRevoked && !staleLook && !staleDocument && compactWriter && !compactAttempt && !compactFinish && !compactInFlight && currentDecision && !timeUp
      && handoff !== CLICK_REPEAT && handUpRouteRow !== 'refused_finish') {
      // (REFUSEDUP0104: the one route the drive applies is refused_finish: the engine's correction is the agent's to read.
      // Every other route is recorded as `chose`, never applied here; see handUpRouteTable. CONDITIONUP's hand-up never
      // comes here at all: it ends the step at its top, before any choice, so `currentDecision` is false for it.)
      const snapshot = preDecision;
      const policy = { ...currentPolicy(), startGear: snapshot.controller.gear };
      const base = { ...snapshot.controller, policy, signal: decision.signal,
        reason: handoff, taskShape, writerPresent: true, menuCurrent: sameDocumentIdentity(menuIdentity, documentIdentity),
        compactSteps, actionSlotAvailable: slot === 'unspent' || nextStep < slotLimit };
      const probe = gearCompactHandback({ ...base, phase: 'probe' });
      if (probe.reason) compactReceipt(probe);
      if (probe.eligible) {
        compactInFlight = true;
        // R11: the compact stage consults the rule before it asks gear 2 (without gear 1's answer when the rule fires).
        if (handUpHere) { handUp = { ...handUp, gear: 'gear2' }; handUpPending = handUp.reason; }
        return compactStage({ ...ctx, base, marks: snapshot, probe, agreeCase })
          .catch(error => { routeDone(error === crossed || error === revoked ? 'gear2_interrupted' : 'gear2_handed_on'); return recover(error); });
      }
    }
    if (handUpHere && handUp.reason !== null) routeCount(handUp.reason, 'gear3');
    return settle(ctx);
  };

  // `call` is the compact call's metrics; a route SERVED only when its reply carried text. A handback with no served reply (a probe that
  // ended the stage, a stage-start receipt, a writer that threw or answered {error}) records model 'none', never 'configured' — that
  // stays for a route that actually served unvetted (Core, 6 Nov 2026).
  const compactReceipt = (g, facts = null, v = {}, call = null, dispatched = false, stepOutcome = null) => {
    const metrics = call ?? {};
    const count = n => typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : 0;
    if (Number.isSafeInteger(g.compactSteps)) compactSteps = g.compactSteps;
    handback = { stage: ['step', 'continue', 'finish'].includes(g.decide) ? 'compact' : 'loop',
      taskShape, shapeSource, kind: v.kind ?? 'invalid', row: g.row, decide: g.decide, confirm: g.confirm ?? 'none',
      confirmPolicy: g.confirmPolicy, verbatim: v.verbatim === true, stepListed: v.stepListed === true,
      stepClass: v.stepClass ?? 'other', selectedStepClass: facts?.selectedStepClass ?? 'other',
      op: facts?.selectedStep?.op ?? null, target: facts?.selectedStep?.target ?? null,
      textPresent: facts?.selectedStep?.textPresent ?? false, menuIndex: facts?.menuIndex ?? null,
      destinationFactsPresent: facts !== null,
      ...(facts ? Object.fromEntries(['destinationPathMet', 'destinationCount', 'destinationMet', 'destinationSource',
        'namedLinkCount', 'namedLink'].map(key => [key, facts[key]])) : {}),
      compactSteps, compactStepsMax: compactHandbackTable.parameters.compactStepsMax, dispatched, stepOutcome,
      chars: count(metrics.chars), cutLines: count(metrics.cutLines), tokensIn: count(metrics.promptTokens),
      tokensOut: count(metrics.completionTokens), reasoningTokens: count(metrics.reasoningTokens), ms: count(metrics.ms),
      // Provider replies cross the same closed model vocabulary as engine/table names.
      model: typeof call?.text === 'string' ? recordedModel(call.served) : 'none',
      route: sameRoute(compactWriter, chooser) ? 'chooser' : 'other', agentBudget: g.agentBudget,
      ...(v.bare === true ? { bareLine: true } : {}), ...(g.reason ? { reason: g.reason } : {}) };
    note({ what: 'compact-handback', row: g.row, decide: g.decide, step: activeStep,
      op: handback.op, target: handback.target, textPresent: handback.textPresent,
      menuIndex: handback.menuIndex, compactSteps, dispatched, stepOutcome, ...(v.bare === true ? { bareLine: true } : {}) });
  };
  const restoreCompact = marks => {
    ({ controller, decision } = marks);
    decider = 'chooser';
    for (let k = marks.trace; k < trace.length; k++) if (trace[k].decider === 'agent') trace[k] = { ...trace[k], gear: controller.gear, decider };
    for (let k = marks.lines; k < lines.length; k++) lines[k] = lines[k].replace(/^gear [a-z]+ decider agent: /u, `gear ${controller.gear} decider chooser: `);
  };
  const compactStage = async ctx => {
    const { base } = ctx;
    let { marks } = ctx;
    const cap = compactHandbackTable.parameters.compactChars;
    const identity = state.documentIdentity;
    let v = { kind: 'invalid', verbatim: false, stepListed: false, stepClass: 'other' }, r = {}, chars = 0, cutLines = 0, failed = false, readAddress = null;
    // ARRIVEANSWER36 (record only): the closed reason the reply is no usable verbatim ANSWER; error until one is read.
    const told = arrivalOn ? { noAnswer: 'error' } : null;
    compactReceipt(ctx.probe, null, { kind: 'error' });
    // The destination leaf and path scanner are loaded only inside an admitted compact stage.
    if (!destinationLedger.ready()) {
      destinationLedger.drain(await loadCompactDestinations());
    }
    checkRouting(); requireCurrent(frame(state, identity));
    // R11 probe. Condition (3) is established BEFORE any finish, spending nothing: the task's pieces the owner attached
    // to this page's describe (a fresh describe only when the drive holds none of this document). A piece the page shows
    // as not applied (`not`) and the rule stands aside: no finish, the task's one push unspent. Only a firing is recorded.
    // (SCANAFTER: a stamped look's pieces are its settle's, given with the first op after it: where none has come yet, the
    // probe waits for the compact read below, that first op, and asks no describe the base would not have asked)
    const stamped = stampedLook(lastDescribe) && sameDocumentIdentity(lastDescribe.identity, identity) ? lastDescribe : null;
    const probeAsks = () => ctx.agreeCase && gearAgree({ phase: 'probe', ...ctx.agreeCase.at, facts: ctx.agreeCase.facts }).decide === 'ask';
    const probeBody = async () => {
      const { at, facts } = ctx.agreeCase;
      const { taskPiecesOf } = await import('./pure/task-pieces.mjs');
      // (a settle that came back dropped, or none at all, is a look the probe cannot use: its own describe, as with none held)
      if (!lastDescribe || !sameDocumentIdentity(lastDescribe.identity, identity) || (stamped && (!stamped.kept || stamped.kept.dropped === true))) {
        await invoke([LOOK[0]]);
        checkRouting(); requireCurrent(frame(state, identity));
      }
      const kept = stamped?.kept && !stamped.kept.dropped ? taskPiecesOf([{ op: 'describe' }], [{ ok: true, taskPieces: stamped.kept.pieces }]) : undefined;
      const held = kept !== undefined ? kept : lastDescribe && sameDocumentIdentity(lastDescribe.identity, identity) ? taskPiecesOf(lastDescribe.commands, lastDescribe.replies) : null;
      facts.pieces = held?.pieces?.some(piece => piece?.backed === 'not') ? 'not' : 'clear';
      const a = gearAgree({ phase: 'probe', ...at, facts });
      if (a.decide !== 'ask') return false;
      agree = { row: a.row, end: a.end, step: ctx.agreeCase.step, answer: ctx.agreeCase.answer, facts, at, stepsAt: steps };
      note({ what: 'agree', row: a.row, end: a.end, step: agree.step });
      return true;
    };
    const probe = async () => probeAsks() ? await probeBody() : false;
    let agreeAsk = stamped && !stamped.kept && ctx.agreeCase ? undefined : probeAsks() ? await probeBody() : false;
    const destination = destinationLedger.facts({ url: state.url, phrases, actions: lastActions, elements: lastElements });
    try {
      const { replies } = await invoke([bind({ op: 'read', limit: 16000 }, identity)], null, false, null,
        { gear: marks.controller.gear, decider: 'chooser' });
      if (agreeAsk === undefined) agreeAsk = await probe();
      const read = replies[0];
      checkRouting(); requireCurrent(frame(state, identity), frame(read));
      if (read?.ok !== true || typeof read.text !== 'string' || typeof read.scope !== 'string') throw new Error('compact_read');
      if (told && typeof read.readAddress === 'string') readAddress = read.readAddress;
      // WALLSTOP0104: the compact read may be the first to show the wall; the writer is not asked on one that stands.
      if (wallMarked() && await wallStands()) throw WALL_STANDS;
      const compactState = { ...state, text: read.text };
      const page = compactHandbackPage({ state: compactState, cap });
      ({ chars, cutLines } = page);
      r = await compactWriter.ask(writerQuestion({ purpose: 'compact_handback', task, state: compactState,
        candidate: agreeAsk ? null : lastCandidate, elements: lastElements, actions: lastActions, cap }), { maxTokens: 64, purpose: 'compact_handback' });
      stats.writerCalls += 1; stats.writerMs += r.ms ?? 0; add(stats, r);
      if (r.error) failed = true;
      // G2 (second review): a reply its provider cut (length), refused or ended otherwise is not read as an answer or a step.
      // (Lean, finishCheck false, sends no finish and claims nothing verified: its run is untouched.)
      else if (finishCheck !== false && writerNotEnded(r) !== null) { writerStop = writerNotEnded(r); failed = true; }
      else v = readWriter({ purpose: 'compact_handback', text: r.text, lines: page.lines, actions: lastActions, elements: lastElements });
      if (told && !failed) told.noAnswer = compactReplyReason({ text: r.text, lines: page.lines, actions: lastActions, elements: lastElements });
      // WRITERLINE0105: a bare handed line reads as its ANSWER form unless the drive KNOWS the task is not one value: a declared
      // medium or long complexity (the request's, the gear declaration's, the declared-long guard: R11's long/medium facts) or
      // the chooser's confident multi (taskShapeMulti), or the task's own count of asked values above one (want, the field the
      // compact rows' list_want reads as wantSingle). Then the reply reads as before the rule: invalid, no_answer_prefix.
      if (v.bare === true && (['medium', 'long'].includes(taskComplexity) || ['medium', 'long'].includes(gearDeclaration.complexity)
        || doneToAgentGuard === true || taskShapeMulti === true || !(want === null || want === 1))) {
        v = { kind: 'invalid', verbatim: false, stepListed: false, stepClass: 'other' };
        if (told) told.noAnswer = 'no_answer_prefix';
      }
    } catch (error) {
      if (agreeAsk === undefined) agreeAsk = await probe();
      if (error === crossed || error === revoked) throw error;
      if (error === WALL_STANDS) { routeDone('gear2_handed_on'); return wallStop(); }
      failed = true;
    }
    checkRouting(); requireCurrent(frame(state, identity));
    if (failed) v = { kind: 'error', verbatim: false, stepListed: false, stepClass: 'other' };
    const { kind, verbatim, stepListed, stepClass } = v;
    const menuIndex = kind === 'answer' && destination.namedLinkCount === 1 ? destination.namedLink : v.menuIndex ?? null;
    const selected = menuIndex !== null ? lastActions[menuIndex] : v.op ? { op: v.op, target: v.target, text: v.text } : null;
    const selectedStepClass = selected ? stepClassOf(selected, lastElements) : 'other';
    const selectedStep = selected && ['CLICK', 'SEARCH', 'FIND', 'FILL', 'SCROLL'].includes(selected.op)
      ? { op: selected.op, target: selected.target ?? null, textPresent: typeof selected.text === 'string' && selected.text.length > 0 } : null;
    const element = selectedStep?.target !== null ? lastElements[selectedStep?.target] : null;
    const stepExecutable = selectedStep !== null && selectedStepClass !== 'other'
      && (!['FIND', 'SEARCH', 'FILL'].includes(selectedStep.op) || selectedStep.textPresent)
      && Boolean(commandOf({ element, op: selectedStep.op, text: selected?.text }));
    const facts = { ...destination, verdict: { kind, verbatim, stepListed, stepClass }, selectedStep,
      selectedStepClass, stepExecutable, menuIndex: selectedStep ? menuIndex : null, replyFailed: failed,
      answerIsTaskWords: kind === 'answer' && isTaskWords(v.line),
      finishAllowed: fastFinish, wantSingle: want === null || want === 1, doneToAgentDeclared: start.policy.doneToAgent,
      doneToAgentActive: activePolicy.doneToAgent,
      agreesWithCandidate: kind === 'answer' && typeof lastCandidate === 'string' && v.line.trim() === lastCandidate.trim() };
    const signal = stepExecutable ? gearSignal({ op: selectedStep.op, taskIgnored,
      modelDigestBefore: state.model?.modelDigest ?? null }) : base.signal;
    // ADAPTIVECOND01427: on a task the chooser marked conditioned (one stated part; two or more is ADAPTIVEPARTS01422's), gear 2
    // does not finish on its own. Each finish it would send is held back at its own decision point and the run goes up as the
    // tables themselves decide: compact_answer's by reading the reply with an unknown shape, the arrival row's exactly as
    // ADAPTIVEPARTS01422 refuses it, R11's agreed finish below (consulted and noted, not sent). Steps are untouched.
    // `heldBack` names the finish this reply would have sent (the first), recorded as gears.handback.conditioned. The rule
    // stands aside after a refused finish (the answer goes up as a proposal, as before), under a request's doneToAgent and
    // without an agent. Only a finish the drive would SEND is held back (`sends`): with the finish check off the unchecked
    // end is the base's, and a line the typed check refuses keeps TYPEDFINISH36's refusal and its line for the agent.
    const holds = auto && markedConditioned() && statedParts() < 2 && !refusedFinish && doneToAgentSource !== 'request'
      && base.policy?.agentPresent === true;
    const sends = answer => finishCheck !== false && !(typedCheck && typedFinish({ task, answer })?.veto);
    let heldBack = null;
    let input = { ...base, signal, ...facts, phase: 'reply' };
    if (holds) {
      const alone = gearCompactHandback(input);
      if (alone.decide === 'finish' && sends([v.line])) { heldBack = alone.row; input = { ...input, taskShape: 'unknown' }; }
    }
    // ARRIVEANSWER36: the sibling row is consulted; its `decision` is the compact one unless it accepts the answer: the
    // arriving click was the last step and the hand-back read is bound to that click's look (`arrivalBinding`).
    const binding = told && arrival ? arrivalBinding({ arrivalAt, documentIdentity: identity, url: state.url, readAddress }) : null;
    // ADAPTIVEPARTS01422: one verbatim line never finishes a task that states two or more things to report. The arrival row
    // is still consulted and recorded; only its FINISH is refused there (recorded as row none), so the compact row's own
    // answer (compact_answer_needs_agent: the agent) stands.
    const consulted = told && gearArrivalAnswer({ arrival: binding === 'bound', compact: input });
    const arrivalOnHold = holds && consulted && consulted.row === 'compact_arrival_answer' && sends([v.line]);
    if (arrivalOnHold) heldBack ??= 'compact_arrival_answer';
    const arrived = consulted && consulted.row === 'compact_arrival_answer' && (statedParts() >= 2 || arrivalOnHold)
      ? { arrival: consulted.arrival, row: 'none', decision: gearCompactHandback(input) } : consulted;
    let g = arrived?.decision ?? gearCompactHandback(input);
    const metrics = { ...r, chars, cutLines };
    // R11: gear 2's reply, read by the compact rows as today, is weighed against gear 1's answer. Only where the compact
    // row would send this verbatim answer up for want of a known shape (compact_answer_needs_agent) can agreement finish;
    // a compact veto stands, and a compact finish (an arrival answer) runs as today.
    if (agreeAsk && agree) {
      // Loaded only when the rule fires, as the compact stage loads its destination leaf: the drive's static closure stays.
      const { sameAnswer } = await import('./pure/agree-answer.mjs');
      Object.assign(agree.facts, { verdict: { kind, verbatim }, replyFailed: failed, answerIsTaskWords: facts.answerIsTaskWords,
        compact: g.row === 'compact_answer_needs_agent' ? 'needs_agent' : g.decide === 'finish' ? 'finishes' : g.decide === 'step' ? 'step' : 'other',
        same: kind === 'answer' && verbatim && agree.answer.length === 1 && sameAnswer(agree.answer[0], v.line) });
      const a = gearAgree({ phase: 'reply', ...agree.at, facts: agree.facts });
      if (!a.error) {
        Object.assign(agree, { row: a.row, end: a.end });
        note({ what: 'agree', row: a.row, end: a.end, step: agree.step });
        if (a.decide === 'finish' && holds && sends([...agree.answer])) heldBack ??= 'agree_accept'; // ADAPTIVECOND01427: agreed and noted, not sent
        else if (a.decide === 'finish') {
          const { reason, handoff, action, menuIndex: index, ...head } = g;
          g = { ...head, row: 'agree_accept', decide: 'finish', confirm: 'none', step: a.step };
          agree.finishing = true;
        }
      }
    }
    if (['step', 'finish'].includes(g.decide) && slot === 'spent') {
      recordStep();
      activeStep = nextStep; if (g.decide === 'finish') nextStep = activeStep + 1;
      stepFacts = { step: activeStep }; decision = null;
      marks = { controller: marks.controller, decision: null, after: { signal: base.signal },
        trace: trace.length, lines: lines.length, gearRows: gearRows.length };
    }
    compactReceipt(g, facts, v, metrics);
    // ARRIVEANSWER36: the record of the consultation: the fact, the read's binding word (null without an arrival), the
    // row, a SHA-256 of the answer line (never the line) and the closed reason when there is no such line.
    if (arrived?.decision) handback = { ...handback, arrivalAnswer: { arrival, binding, row: arrived.row,
      answerSha256: kind === 'answer' ? createHash('sha256').update(v.line).digest('hex') : null,
      agreesWithCandidate: facts.agreesWithCandidate, noAnswer: told.noAnswer, ...(arrival && arrivalKeptFind ? { arrivalKeptFind: true } : {}) } };
    if (heldBack) handback = { ...handback, conditioned: heldBack }; // ADAPTIVECOND01427
    if (g.decide === 'step') routeDone('gear2_stepped');
    if (g.decide === 'step') return { kind: 'compact_step', selected, elements: lastElements,
      actions: lastActions, identity, marks, input, g, v, metrics, dispatched: false };
    if (g.decide === 'finish') {
      restoreCompact(marks);
      enact(g.step, base.signal);
      compactFinish = g;
      handback = { ...handback, stage: 'loop' };
      stepOpen('gear2', 'DONE');
      // REFUSEDUP0104: after a refused finish gear 2's answer is not sent; it goes up as a proposal.
      if (refusedFinish) {
        const answer = agree?.finishing ? [...agree.answer] : [v.line];
        routeDone('gear2_answer_sent_up');
        return propose(answer);
      }
      const { shown, reply } = await sendFinish(agree?.finishing ? [...agree.answer] : [v.line], identity);
      if (finish === 'shown' || finish === 'not_shown') stepActed(!gate(frame(null, identity)), reply);
      if (reply.ok !== true) routeDone('gear2_handed_on');
      else handUpFinish = true; // counted in settle: finished, or sent up to be confirmed
      // REFUSEDUP0104: gear 2's refused finish goes up to the agent (counted as a hand-up routed to gear 3).
      if (reply.ok !== true && auto && finishRefusalCheck(reply) !== null) {
        refusedFinish = true; routeCount('not_ok', 'gear3'); }
      // R11: the ordinary finish's verdict (the owner's final finish has weighed it) closes the rule: a finish it turns
      // back goes up as any refused finish (done('refused'): one push, the next owner's finish stands).
      if (agree?.finishing) {
        const a = gearAgree({ phase: 'finish', ...agree.at, facts: { ...agree.facts, finishOk: reply.ok === true } });
        if (!a.error) { Object.assign(agree, { row: a.row, end: a.end }); note({ what: 'agree', row: a.row, end: a.end, step: agree.step }); }
        // Never sent again: kept in the saved drive state, the rule stands aside on every re-entry of this task.
        if (reply.ok !== true) agreeTurnedBack = true;
      }
      if (reply.ok !== true) return done('refused');
      compactFinish = { ...g, confirm: gearCompactConfirm({ shown,
        doneToAgentRequested: doneToAgentSource === 'request' && gearDeclaration.doneToAgent === true,
        doneToAgentActive: activePolicy.doneToAgent, agreesWithCandidate: facts.agreesWithCandidate }).decide };
      handback = { ...handback, stage: 'compact', confirm: compactFinish.confirm };
      return done(shown ? 'done_shown' : 'done', null, agree?.finishing ? [...agree.answer] : [v.line], reply.routePanel);
    }
    routeDone('gear2_handed_on');
    return settle(ctx);
  };
  const compactActionResult = stepOutcome => {
    const attempt = compactAttempt;
    if (attempt.resolved) return attempt.resolved;
    const g = attempt.retargetDecision ?? gearCompactHandback({ ...attempt.input, signal: decision?.signal ?? attempt.input.signal, phase: 'result', dispatched: attempt.dispatched, stepOutcome });
    compactReceipt(g, attempt.input, attempt.v, attempt.metrics, attempt.dispatched, stepOutcome);
    attempt.resolved = g;
    return g;
  };
  const finishCompactAction = stepOutcome => {
    const g = compactActionResult(stepOutcome);
    // Keep the binding through done(): a failure never opens a recursive compact writer.
    if (g.decide !== 'continue') return done(g.handoff);
    compactAttempt = null;
    return null;
  };

  // WALLSTOP0104: whether the page's mark STANDS. A page whose own description shows a fillable field (text input, textarea,
  // select: the wall vocabulary's own form guard, which the owner's read cannot apply) never does. Otherwise the drive reads
  // once more (its ordinary look: no act, no reload, nothing at the check) and the mark stands only if that read is marked
  // too. Auto only.
  const fillable = model => (Array.isArray(model?.fields) ? model.fields : []).some(field => field && typeof field === 'object'
    && !['checkbox', 'radio', 'hidden', 'submit', 'button', 'reset', 'image', 'file', 'range', 'color'].includes(String(field.type ?? 'text').toLowerCase()));
  // TICKSRC0104: `wallMarked` is the same test, taken without a turn: a pass on which no read is marked (or the page shows a
  // field) awaits nothing, as on the base; only a mark that may stand is read again (wallStands, asynchronous).
  const wallMarked = () => auto && pageWall && !fillable(state.model);
  const wallStands = async () => {
    if (!wallMarked()) return false;
    const before = wallMarks;
    const again = await invokeFullFallback();
    if (lookAvailable(again.replies).fresh) state = driveState(again.replies, state);
    return pageWall && wallMarks > before && !fillable(state.model);
  };
  // The hand-up on a standing wall: the engine's words once (the standing-check words for an automatic check, the wall line
  // for an interactive challenge or a block), said by the engine.
  const wallStop = () => {
    if (!wallTold) { wallTold = true; lines.push(`gear ${controller.gear} decider engine: ${pageWallAutomatic ? CHECK_HOLD_WORDS : WALL_CORRECTION}`); }
    // H12: the label from the same verdict that picked the words.
    return done(pageWallAutomatic ? AUTOMATIC_CHECK : 'blocked');
  };
  // REFUSEDUP0104: a low gear's answer after a refused finish is not sent; it goes up for the agent to confirm or correct.
  const propose = answer => {
    proposal = [...answer];
    lines.push(lineOf(`finish ${JSON.stringify({ text: proposal })} not sent: APC turned this task's finish back once and the next finish stands, so the agent confirms or corrects this answer`));
    return done('done', auto ? null : 'APC did not send this answer: its one correction for this task is spent, so the agent confirms or corrects it', proposal);
  };
  const settle = ({ handoff, said, sent, ownerRevoked, completed, routePanel }) => {
    // MIDDLEGEAR36 supplies its kit confirm verdict to the same skip path; no stage or policy exception.
    // STRONGDONE36: the hand-back consults the kit once more, with the finish's `shown` and the policy's source. The
    // signal is the DONE choice's (decision.signal: factsOf's rawConfidence; no chooser call runs between it and here).
    // doneToAgent is the declared one (start.policy), never AUTOCONFIRM35's per-DONE thin-pick raise. `skip` = the drive
    // writes the answer, as fixed Ultrafast does (strongDoneTable in src/pure/gearbox.mjs). Decided before the DONE step is
    // recorded, so the step's gear row (and the `deciders` count) names who finished.
    // CONFIRMWHOLE0105: gear 1's own finish of a withheld thin-pick confirm skips as STRONGDONE36's row does (review C1 to C4;
    // every sent line within the owner's read bound, gear 3's own verified condition, ownerTextRead).
    const ruleSkipEligible = auto && completed && proposal === null && thinWithheld && !compactFinish && activePolicy.doneToAgent === true && decision?.signal !== undefined && finish === 'shown' && finishWhole && Array.isArray(sent) && !sent.some(answerLineCut) && sent.every(ownerTextRead) && !(Number.isSafeInteger(want) && want > 1);
    // GEARVERDICT0105 G5 (main's ruling, second-family gate): the thin-pick confirm is KEPT when the values sent repeat in the
    // owner's coalescing form (sentRepeated): its one sighting cannot establish two entries; the agent may look for separate
    // entries or return the answer unverified. Only on this path: a distinct list, and a run with no pending confirm, keep their
    // decisions. Recorded as confirmKeptRepeated (present only then).
    const confirmKeptRepeated = ruleSkipEligible && sentRepeated(sent);
    const ruleSkip = ruleSkipEligible && !confirmKeptRepeated;
    const confirmSkipped = ruleSkip || auto && completed && proposal === null && activePolicy.doneToAgent === true && decision?.signal !== undefined
      && (compactFinish?.confirm ?? gearDoneConfirm({ policy: { ...currentPolicy(), doneToAgent: start.policy.doneToAgent },
        signal: { ...decision.signal, ...(finish === 'shown' || finish === 'not_shown' ? { shown: finish === 'shown' } : {}) },
        source: doneToAgentSource, ...(typeof gearDeclaration.doneToAgent === 'boolean' ? { request: gearDeclaration.doneToAgent } : {}) }).decide) === 'skip';
    let skippedShift = null;
    if (confirmSkipped) {
      // Nobody asked the agent: the done_confirm downshift the kit took for the confirm is cancelled with it — the finish
      // step counts under the gear that did the work (stepsBy is measurement data: the A/B reads it), the shift is recorded
      // as skipped by count, and every row and line recorded under the pending confirm (the finish's) is the chooser's in
      // that gear, as Auto's chooser-alone DONE labels them. Labels only; the words are untouched. Trace entries are
      // replaced, not mutated: the caller's log holds the same objects and already carried `agent` at dispatch (shown is
      // known only here).
      if (decision.shift?.reason === 'done_confirm' && confirmFrom) {
        // Restore the state the DONE was decided in (not the merged shift's `from`): the gear before the downshift, and
        // this step's own earlier shift if it had one (a startup upshift stays on the record).
        ({ shift: skippedShift, ...decision } = decision);
        decision = { ...decision, gear: confirmFrom.gear, ...(confirmFrom.shift ? { shift: confirmFrom.shift } : {}) };
        controller = { ...controller, gear: confirmFrom.gear };
      }
      const from = confirmFrom ?? { trace: trace.length, lines: lines.length };
      for (let k = from.trace; k < trace.length; k++) if (trace[k].decider === 'agent') trace[k] = { ...trace[k], gear: controller.gear, decider: 'chooser' };
      for (let k = from.lines; k < lines.length; k++) lines[k] = lines[k].replace(/^gear [a-z]+ decider agent: /u, `gear ${controller.gear} decider chooser: `);
      decider = 'chooser';
    }
    recordStep({ listedShort: handoff === 'listed_short' });
    if (ruleSkip) note({ what: 'done-confirm', row: 'plain_withheld', decide: 'skip' }); // CONFIRMWHOLE0105
    else if (confirmSkipped) note({ what: 'done-confirm', row: compactFinish ? 'compact_answer' : 'done_strong_shown', decide: 'skip' });
    // CONFIRMWHOLE0105: the decision's record, on every completed end of a DONE that met the thin-pick confirm on a marked task.
    if (thinWithheld && confirmMet && completed) {
      confirmMet.withheld = ruleSkip;
      confirmMet.keptCut = !ruleSkip && Array.isArray(sent) && sent.some(answerLineCut);
      if (confirmKeptRepeated) confirmMet.keptRepeated = true; // GEARVERDICT0105 G5
    }
    const summary = start ? gearSummary({ start: startGear, rows: gearRows, openings: shadowOpenings }) : null;
    if (handUpPending && handUpFinish) routeDone(ownerRevoked || documentChanged || staleLook || staleDocument ? 'gear2_interrupted'
      : !completed ? 'gear2_handed_on' : activePolicy?.doneToAgent === true && !confirmSkipped ? 'gear2_answer_sent_up' : 'gear2_finished');
    if (auto) {
      summary.looks = lookSummary(lookRows);
      // AGENTRAMP36: the first answer's confident no rides on the hand-back receipt, only then.
      if (handback) { summary.handback = taskShapeMulti ? { ...handback, taskShapeMulti: true } : handback; summary.compactSteps = compactSteps; }
      summary.policy = { doneToAgent: { value: activePolicy.doneToAgent, source: doneToAgentLabel } };
      if (handUp) summary.handUp = { ...handUp, routes: [...handUpRoutes].map(([key, n]) => [...key.split(' '), n]) };
      if (wallTold) summary.wallStop = true;
      if (refusedFinish) summary.finishTurnedBack = true;
      // R11: the rule fired (gear 2 asked alone) and how it ended (accepted | sent_up; null: the run stopped before the reply).
      // `stepsAfter` (declined_step only): the drive steps the run took after the rule declined, a benchmark's count of
      // what declining cost.
      if (agree) summary.agree = { row: agree.row, end: agree.end, step: agree.step,
        ...(agree.end === 'declined_step' ? { stepsAfter: Math.max(0, steps - agree.stepsAt) } : {}) };
      if (ruleSkip) summary.skippedShifts = skippedShift ? 1 : 0; // CONFIRMWHOLE0105
      else if (confirmSkipped) { summary.doneConfirmSkipped = compactFinish ? 'compact_answer' : 'strong_shown'; summary.skippedShifts = skippedShift ? 1 : 0; }
      // CONFIRMWHOLE0105: whenever a marked task met the thin-pick confirm, withheld or not (booleans and small integers only).
      if (confirmMet) { summary.confirmWithheld = confirmMet.withheld; summary.confirmKeptCut = confirmMet.keptCut; summary.confirmFacts = { ...confirmMet.facts }; }
      if (confirmMet?.keptRepeated) summary.confirmKeptRepeated = true; // GEARVERDICT0105 G5: kept because the values sent repeat
      // GEARVERDICT0105 (record only): the run ends in the gears (no hand-back: the answer is the drive's) with a finish this
      // drive sent and the owner accepted: that finish's verdict. A run the agent goes on to end, and a refused finish, carry none.
      if (writerStop) summary.writerStop = writerStop; // GEARVERDICT0105 G2: one closed word, only when it happened
      if (chooserStop) summary.chooserStop = chooserStop; // GEARVERDICT0105 G4: likewise, for the chat chooser
      if (gearVerdict && completed && !staleLook && Array.isArray(sent) && proposal === null
        && !(activePolicy?.doneToAgent === true && !confirmSkipped)) summary.finishVerdict = { ...gearVerdict };
      if (trace.some(row => row.what === 'choose' && row.fold)) summary.routeFolds = { changed: trace.filter(row => row.what === 'choose' && row.fold?.winnerChanged === true).length, unchanged: trace.filter(row => row.what === 'choose' && row.fold?.winnerChanged === false).length };
      if (stepRows.length) summary.stepRecord = stepRecordOf(stepRows);
      if (conditionsAsked) summary.taskConditions = conditionsRead ?? { mark: 'error' }; // PLAINMARK0105 (a call that threw: error)
      // RELOOK0105: a first look with disabled controls fed a choice (its count); the extra look, when it was taken.
      Object.assign(summary, relookFields({ firstLookDisabled, relookRecord, relookCount }));
      // (only where the gate was weighed: the holder on and the task's compile known; elsewhere the record is the base's)
      if (scanAfterSeen && compiledRange !== null && scanAfter?.counts !== false) { summary.looksStamped = looksStamped; summary.looksUnstampedWhy = { ...looksUnstampedWhy }; } // SCANAFTER
      // TOOLSCAN (0.10.5): a kept look's offers did not reach this record's `stats.conditionShadow` (no decision reads it): its
      // settle came back dropped or skipped, another client's op took it, or the run ended before any drive op settled it.
      if (scanAfter?.lost === true || (stampedLook(lastDescribe) && !lastDescribe.kept)) summary.scanOffersMissing = true;
      log({ what: 'gear-summary', start: startGear, policy: { ...activePolicy, doneToAgentSource: doneToAgentLabel }, summary,
        ...(observations ? { handoff } : {}) });
    }
    if (shadow) log({ what: 'gear-summary', start: start.gear, policy: start.policy, summary, handoff });
    const handBack = !completed || proposal !== null || (activePolicy?.doneToAgent === true && !confirmSkipped);
    const reason = ownerRevoked ? 'owner_revoked' : staleLook ? 'look_unavailable' : documentChanged ? 'document_changed' : completed ? handBack ? 'done_confirm' : null
      : handoff === CLICK_REPEAT ? CLICK_REPEAT : handoff === AUTOMATIC_CHECK ? AUTOMATIC_CHECK : decision?.reason;
    if (auto && (!handBack || staleLook || ownerRevoked || staleDocument)) onState(null);
    // Fixed Fast hands every DONE to the agent and stays as it was; done_confirm (Auto, agent confirms) carries none.
    const answer = completed && !staleLook && Array.isArray(sent) && proposal === null && (auto ? !handBack : mode === 'ultrafast' && !confirmDone) ? [...sent] : null;
    const route = auto && answer && !taskIgnored && requestsRoutePlan(task) && onlyTravelTimes(answer)
      ? routePlanAnswer(answer, routePanel) : null;
    if (auto && handBack && !staleLook && !ownerRevoked && !staleDocument) onState({ version: 1, chooserPresent: Boolean(chooser), documentSince,
      ...(documentIdentity ? { documentIdentity } : {}),
      gear: controller.gear, counters: { clean: 0, unchangedWaits: 0, doubt: 0, pin: 0, ...controller.counters }, steps, nextStep,
      seen: [...seen], phrases, want, lines: [...lines], history: [...history],
      gearRows: structuredClone(gearRows), policy: { ...activePolicy }, policyMatched: Boolean(matchedPolicy || resumedPolicy), startGear,
      lastSignal, enumeratedWaitMs, addressTimeouts: [...addressTimeouts].map(([key, values]) => [key, [...values]]), agentSteps: 0,
      ...(handback ? { agentBudget: handback.agentBudget } : {}),
      ...(compactOn && (handback || compactRestored) ? { compactSteps } : {}), ...(agreeTurnedBack ? { agreeTurnedBack: true } : {}),
      ...(readySteps > 0 ? { modelSteps: Math.max(0, steps - readySteps) } : {}), ...(conditionUps.size ? { conditionUps: [...conditionUps] } : {}) });
    // DRIVESAYSWHY: on a chooser_error end, the chooser's closed word beside the closed tokens (words: plain words for it).
    const fault = handoff === 'chooser_error' ? chooserFault ?? 'other' : null;
    return { ok: true, taskIgnored, ...warmRouteFields(routeTask), handoff: staleLook || handoff === 'document_changed' ? 'agent' : handoff,
      words: auto && handBack ? `gear ${controller.gear} → you at step ${activeStep} (${reason})${fault ? ` — ${chooserFaultSaid(fault)}` : ''}`
        : said ?? (fault ? chooserFaultSaid(fault) : HANDOFF[handoff] ?? handoff),
      ...(fault ? { chooserError: fault } : {}),
// AGENTEFFORT36 BEGIN
      ...agentEffortReceipt(agentEffortShape ?? taskComplexity ?? (taskShape === 'single' ? 'short' : typeof task === 'string' && task.trim() ? 'unknown' : null), agentEffort),
// AGENTEFFORT36 END
      ...(answer && finish !== 'unchecked' && typeof gearFinishActs === 'string' ? { acts: gearFinishActs } : {}),
      steps, lines, finish, ...(route ? { answer: route.answer, answerStated: true, answerVerified: false,
        cited: { answer, verified: summary.finishVerdict?.verified === true } } : answer ? { answer,
        // VERIFIEDONPAGE01431 (B): a gear-ended answer carries the page verdict this drive already took on the values it sent
        // (GEARVERDICT0105's finishVerdict: ownerFinishVerified on the owner's reply) only where it says NO: answerVerified false,
        // the values were not confirmed on the page. (Round 5, the routing seat's ruling: a verdict of yes says the values are on
        // the page, not that the task's asks are covered, and a gear-ended run holds no asks to check that against, so it gives no
        // field, null on the wire: unknown. No verdict: no field either, as before.)
        ...(summary?.finishVerdict && !(summary.finishVerdict.verified === true && !summary.finishVerdict.repeated) ? { answerVerified: false } : {}) } : {}),
        ...(proposal ? { proposal: [...proposal] } : {}), ms: Math.max(0, clock() - startedAt), stats, trace,
      ...(auto ? { gear: controller.gear, reason, resume: ownerRevoked || documentChanged || staleLook ? false : handBack, gears: summary, ...(handBack && handback ? { agentBudget: handback.agentBudget } : {}),
        ...(reason === CLICK_REPEAT && lastClick ? { cappedClick: { click: lastClick.click, at: lastClick.at, ...(lastClick.target ? { target: lastClick.target } : {}) } } : {}) } : {}),
      // STARTALONE0104 (R9): a fixed drive's finished DONE on a declared-long task goes back to be confirmed (as Auto's done_confirm).
      ...(!auto && (confirmDone || proposal !== null) && completed && !staleLook ? { reason: 'done_confirm', resume: true } : {}),
      // REFUSEDUP0104: a fixed drive's record says when this task's correction is spent (the CLI's fallback reads it).
      ...(!auto && refusedFinish ? { finishTurnedBack: true } : {}),
      ...(timeUp ? { timeLimited: true } : {}), // DRIVEDEADLINE0104
      // ERRPAGE36: only when a LOOK of this invocation met the browser's network-error page: the address, reloads, whether it loaded.
      ...(errorPage ? { errorPage: { ...errorPage } } : {}),
      // RELOOK0105 form A: a fixed-path record (Lean's) carries the rule's fields in a `gears` block of their own, the same
      // shape as Auto's summary carries them, only when (a) and (b) held.
      ...(!auto && firstLookDisabled !== null ? { gears: relookFields({ firstLookDisabled, relookRecord, relookCount }) } : {}) };
  };

  try {
  if (held && (!auto || url)) throw new TypeError('held entry requires Auto re-entry');
  let first;
  if (held) {
    resume = held.state; resumeDocument = held.document;
    // The driver gates exactly what the client admitted (production hello omits since).
    documentIdentity = inheritedSince(documentIdentityOf(resumeDocument), documentIdentityOf(resume));
    documentSince = documentIdentity?.since ?? null;
  } else {
  starting = true;
  try { first = await invoke(url ? [{ op: 'navigate', url, task, taskBy: mode === 'ultrafast' ? 'drive-run' : 'drive' }, ...(fixedAsk ? askedLook() : startLook())] : [...startLook()]); }
  finally { starting = false; }
  if (fixedAsk) fixedFirst = oneStamp(first.stamps);
  checkRouting();
  if (auto && url && first.replies[0]?.ok !== true) {
    lines.push(lineOf(`navigate ${url} (with the task) → NOT DONE`));
    return done('navigate_failed');
  }
  if (auto && !lookAvailable(first.replies.slice(url ? 1 : 0)).fresh) {
    const full = await invokeFullFallback(startLook);
    const look = { chosen: 'full', reason: 'look_unavailable', fallback: true, ms: (first.ms ?? 0) + (full.ms ?? 0) };
    lookRows.push(look); stepLook = look;
    note({ ...full.lookTrace, look });
    first = { ...first, replies: [...first.replies, ...full.replies] };
    if (!lookAvailable(full.replies).fresh) {
      // ERRPAGE36: the page this invocation's own navigate opened (it answered ok) is the browser's network-error page: the
      // stop says so. No reload here: a navigate that fails outright is navigate_failed, and the runtime asks once more itself.
      if (url && first.replies[0]?.ok === true && onNetworkErrorPage(first.replies.slice(1))) {
        errorPage = { url, reloads: 0, loaded: false };
        lines.push(lineOf(`the page did not load: a network error at ${url}`));
      }
      staleLook = true;
      return done('look_unavailable');
    }
  }
  }
  observations?.begin(null); // Startup LOOK is not a post-step observation.
  if (url) {
    const nav = first.replies[0] ?? {};
    lines.push(lineOf(`navigate ${url} (with the task) → ${nav.ok ? 'ok' : 'NOT DONE'}`));
    if (!nav.ok) return done('navigate_failed');
    taskIgnored = nav.taskIgnored === true;
    // APC's own compiled task words (navigate's `task` conditions) join the task's phrases.
    if (!taskIgnored && Array.isArray(nav.task) && (!auto || gate(frame(nav)))) {
      if (auto) inferred = inferredComplexity(nav.task);
      if (auto) compiledRange = nav.task.some(condition => condition?.kind === 'range' && condition.strength === 'firm');
      phrases = taskPhrases({ task, conditions: nav.task });
      want = listCountOf({ conditions: nav.task });
      taskContext = { documentIdentity: nav.documentIdentity };
    }
  }
  pastStart = true;
  if (!held) state = driveState(first.replies);
  // RELOOK0105: a run that did not navigate starts on a page that may stand there since long: its start look is no first look.
  if (!url) freshLook = null;
  if (taskContext.documentIdentity === null) taskContext = { documentIdentity };
  historyContext = { documentIdentity };
  // Ordinary re-entry requires the fresh LOOK; the client-admitted held entry
  // uses its hello document. Both gate the original continuation, never a Boolean.
  checkRouting();
  if (auto && reentry && !held) ({ resume, resumeDocument } = reentry());
  // R8 (0.10.4): a continuation the owner carried to a new document with the agent's clean act has no since (the
  // owner's document proof omits it). This LOOK lends its since on exactly that epoch and generation (Rule A); a saved
  // since is never replaced, so a page that moved in place still reads as document_changed.
  if (auto && !held && resume?.version === 1 && resume.documentSince === null && resume.documentIdentity?.since == null) {
    const lent = inheritedSince(documentIdentityOf(resume), documentIdentity);
    if (lent?.since != null) resume = { ...resume, documentIdentity: lent, documentSince: lent.since };
  }
  const savedIdentity = documentIdentityOf(resume);
  const helloIdentity = inheritedSince(documentIdentityOf(resumeDocument), documentIdentity);
  const restore = auto && !url && resume?.version === 1 && gate(frame(resume, savedIdentity))
    && (!resumeDocument || gate(frame({}, helloIdentity)));
  documentChanged = auto && !url && resume?.version === 1 && !restore;
  if (restore) {
    documentSince = resume.documentSince;
    controller = { gear: resume.gear, counters: { ...resume.counters } };
    startGear = resume.startGear;
    if (!matchedPolicy) { activePolicy = { ...resume.policy, doneToAgent: start.policy.doneToAgent }; resumedPolicy = resume.policyMatched === true; }
    steps = resume.steps; nextStep = resume.nextStep;
    if (Number.isSafeInteger(resume.modelSteps)) readySteps = Math.max(0, resume.steps - resume.modelSteps);
    if (compactOn && validDriveState(resume)) { compactSteps = resume.compactSteps ?? 0; compactRestored = Object.hasOwn(resume, 'compactSteps'); }
    if (resume.agreeTurnedBack === true) agreeTurnedBack = true;
    lines.push(...resume.lines); history.push(...resume.history);
    for (const key of resume.seen) seen.add(key);
    if (Array.isArray(resume.conditionUps)) for (const key of resume.conditionUps) conditionUps.add(key);
    phrases = resume.phrases; want = resume.want; taskContext = { documentIdentity }; historyContext = { documentIdentity };
    gearRows.push(...structuredClone(resume.gearRows)); lastSignal = resume.lastSignal;
    enumeratedWaitMs = resume.enumeratedWaitMs;
    for (const [since, keys] of resume.addressTimeouts) addressTimeouts.set(since, new Set(keys));
    const agentSteps = resume.agentSteps ?? 0;
    for (let k = 0; k < agentSteps; k++) gearRows.push({ step: nextStep++, gear: 'standard', decide: 'agent', decider: 'agent' });
    steps += agentSteps; activeStep = nextStep;
    if (controller.gear === 'standard' && agentSteps > 0) {
      const next = gearStep({ ...controller, policy: currentPolicy(), phase: 'resume',
        signal: gearSignal({ op: 'CLICK', rawConfidence: 1, reply: { ok: true } }) });
      controller = { gear: next.gear, counters: next.counters };
      if (next.shift && gearRows.length) Object.assign(gearRows.at(-1), { shift: next.shift, gear: next.gear });
    }
    decider = controller.gear === 'standard' ? 'agent' : 'chooser';
    note({ what: 'resume', step: nextStep });
  }
  if (held && !restore) throw crossed;
  // Compiled conditions arrive with the startup LOOK, after gearStart. Consult the same
  // pure tables before the first chooser, without counting a synthetic successful act.
  let startupDecision = null;
  if (auto && !restore && nextStep === 0) {
    const signal = gearSignal({ op: 'CLICK', rawConfidence: 1, reply: { ok: true }, inferredComplexity: inferred });
    const next = gearStep({ ...controller, signal, policy: currentPolicy(), phase: 'startup', step: 0, declared: gearDeclaration });
    controller = { gear: next.gear, counters: next.counters };
    if (next.shift) startupDecision = { step: 0, ...next, signal };
  }
  slotLimit = nextStep + maxSteps;
  if ((!auto && mode === 'standard') || (auto && (controller.gear === 'standard' || !activePolicy.chooserPresent))) return done('refused');
  // A forced non-Standard/armed upshift has no page to choose from.
  // Only the existing Standard condition above may produce refused.
  if (held) { staleLook = true; return done('look_unavailable'); }
  turns: for (let step = nextStep; step < slotLimit; step++) {
    if (pendingWarm) {
      const handback = await warmHandback();
      if (handback) return handback;
      step = Math.max(step, nextStep);
      if (step >= slotLimit || timeUp) break;
    }
    // DRIVEDEADLINE0104: a step is begun only when it fits in the caller's time limit; the drive then ends as at its step cap.
    if (routeTask?.spent() && !routeTask.withinDeadline() || stepRoom && !stepRoom()) { timeUp = true; break; }
    slot = 'unspent';
    dispatch: while (true) {
    const incoming = pendingChoice; pendingChoice = null;
    if (incoming) { compactAttempt = incoming; compactInFlight = false; }
    try {
    observations?.begin(state.model?.modelDigest);
    activeStep = step; nextStep = step + 1; decision = step === 0 ? startupDecision : null; decider = 'chooser';
    if (auto) { stepLook = { chosen: 'none', reason: 'no_step', fallback: false, ms: 0 }; stepLooks = []; }
    if (auto) controller.counters.doubt = 0;
    handUpCause = 'none';
    if (!state.model) return done('no_page');
    // WALLSTOP0104: a wall or challenge that stands (read twice, no field to fill): no step of a low gear on it.
    if (wallMarked() && await wallStands()) return wallStop();
    refreshInputs();
    requireCurrent(frame(state));
    // (every ready call the looks bring before the chooser is asked: at most four in a row, each on a new page or condition)
    for (let run = 0; !incoming && readyPending && run < 4; run++) await readyStep();
    // SCANAFTER: where the base's ready step would have composed this look's offers, the drive composes them once the next
    // op's reply brings them (src/apc-drive-cli.mjs, before that batch's own acts are observed), with no authority, as here.
    // (a settle that already came back, on a look of the wall check above, is composed here, where the base composed it)
    if (scanAfter) {
      // (ARMONCE: a look is armed until a send takes the arm, and not again. A step whose batch carried no describe of its own
      // (a find, a fill and its read) leaves the same look last: its one settle was taken already, so arming it again could
      // only read a later batch's "no settle" as missing offers. An arm no send has taken stands, as before; the CLI flow
      // reaches no step top without a send, so that branch keeps the base's behaviour where it cannot be reached.)
      const eligible = !incoming && stampedLook(lastDescribe) && (lastDescribe.claimed !== true || scanAfter.armed !== null) && !taskIgnored && state.model && gate(frame(null, lastDescribe.identity));
      if (eligible) lastDescribe.claimed = true;
      const reply = eligible ? lastDescribe.replies.find((one, k) => lastDescribe.commands[k]?.op === 'describe') ?? null : null;
      const unclaimed = scanAfter.unclaimed; scanAfter.unclaimed = null; scanAfter.armed = null;
      if (eligible && unclaimed?.dropped === true) scanAfter.lost = true; // (T-C1, as the CLI's armed case)
      const ours = !unclaimed || scanPairing?.matches(lastDescribe?.pairedLook, unclaimed);
      if (eligible && !ours) scanAfter.lost = true;
      if (eligible && ours && unclaimed?.offers && reply) {
        readyKit ??= await import('./apc-drive-ready-call.mjs');
        const found = readyKit.readyCallOf([{ op: 'describe' }], [{ ...reply, taskConditionOffers: unclaimed.offers }]);
        if (found && readyCalls) { readyCalls.compose(found, { authority: [] }); shadowStats(); }
      } else if (eligible && !unclaimed) scanAfter.armed = { reply, pairedLook: lastDescribe.pairedLook };
    }
    // WALLSTOP0104: the ready call's own look may be the first to show the wall; the chooser is not asked on one that stands.
    if (wallMarked() && await wallStands()) return wallStop();
    // CONDITIONUP: this page offers the task's firm range as a filter it does not show as applied: no step past it here.
    if (conditionPending && !incoming) { const up = conditionUp(); if (up) return up; }
    // The chooser sees one row per label, the task's own words first, a dialog's controls before all (rankElements).
    // (BUNDLE31 fix round 3: each row carries its listed control's structured identity, `source`, so admission recomputes the prospective key.)
    const elements = incoming ? incoming.elements : navigationMenu('adaptive');
    const ops = operationsOf({ elements, dialogs: state.dialogs.length || !elements.some(e => e.region === 'dialog') ? state.dialogs : [{}] });
    // After a step, the page may still be loading what it started: WAIT is offered (a wait on an unchanged page is a repeat).
    if (step > 0) ops.splice(ops.indexOf('FIND'), 0, 'WAIT');
    // ENUM29: the page as the chooser's question shows it, for the reads enumerated beside the action (TypeSafe only).
    const listing = !incoming && chooser.kind === 'typesafe' && typeof chooserListing === 'function' ? bind(chooserListing({ state, elements, ops, phrases }), state.documentIdentity) : null;
    if (listing) {
      for (const e of elements) if (addressSuppressed(e)) logOnly({ what: 'confirm', used: false, why: 'address_suppressed', target: e.i, since: documentSince });
      if (ENUMERATED_BUDGET_MS - enumeratedWaitMs < 100) logOnly({ what: 'confirm', used: false, why: 'enumerated_budget_exhausted', waitedMs: enumeratedWaitMs });
    }
    let d, retryNote = null, retargetedStep;
    // Rung 1: a task that states its first move in words ("search for 'x'", "type 'x' into …") needs no model for it.
    const opening = !incoming && step === 0 && url ? openingStep({ task, state, elements }) : null;
    if (opening) {
      decider = 'opening';
      d = bind({ op: opening.op, target: opening.target, text: opening.text, confidence: 1 }, state.documentIdentity);
      stats.opening += 1;
      note({ what: 'opening', op: opening.op, target: opening.target, why: opening.why });
      stepOpen('opening', opening.op);
    }
    // AUTOCONFIRM35: the answer pick's confidence, and whether its line ends at a clip mark, when the pick is the answer.
    const doneFacts = choice => choice.op === 'DONE' && choice.text == null && typeof choice.answerPick?.confidence === 'number'
      && choice.answerPick.confidence >= 0 && choice.answerPick.confidence <= 1
      ? { answerPick: choice.answerPick.confidence, pickedLineIncomplete: answerLineCut(choice.answerPick.text) } : {};
    const factsOf = choice => ({ step, ...(auto && step === 0 ? { inferredComplexity: inferred } : {}), rawConfidence: choice.rawConfidence ?? choice.confidence ?? 0, op: choice.op,
      chooserError: Boolean(choice.error), opening: Boolean(opening), taskIgnored, modelDigestBefore: state.model.modelDigest ?? null,
      admittedHistory: choice.history ?? [], ...(auto ? doneFacts(choice) : {}) });
    if (incoming) {
      checkRouting(); requireCurrent(frame(state), frame(null, incoming.identity));
      const selected = incoming.g.menuIndex === null ? incoming.selected : incoming.actions[incoming.g.menuIndex];
      const projection = selected ? { op: selected.op, target: selected.target ?? null,
        textPresent: typeof selected.text === 'string' && selected.text.length > 0 } : null;
      restoreCompact(incoming.marks);
      stepFacts = { step, op: selected?.op, taskIgnored, modelDigestBefore: state.model.modelDigest ?? null };
      const { step: compactStep, ...compactFacts } = stepFacts;
      enact(incoming.g.step, gearSignal(compactFacts));
      stepOpen('gear2', selected?.op);
      if (JSON.stringify(projection) !== JSON.stringify(incoming.g.action)
        || stepClassOf(selected, elements) !== incoming.input.selectedStepClass) return finishCompactAction('unavailable');
      d = bind({ op: selected.op, target: selected.target ?? null, text: selected.text ?? null }, incoming.identity);
    }
    // RELOOK0105 form A: what a dropped fixed-path decision must leave as it found it.
    const fixedMarks = auto ? null : { menuIdentity, lastElements, lastActions, lastCandidate };
    for (let attempt = 0; !opening && !incoming; attempt++) {
      // RELOOK0105: (a) this choice is made on the first look of its document, not yet relooked, and (b) that look's model
      // holds disabled controls: counted always; and what a dropped decision must leave as it found it.
      const relookDisabled = auto && freshLook !== null && sameDocumentIdentity(freshLook, state.documentIdentity)
        && !relooked.some(seen => sameDocumentIdentity(seen, state.documentIdentity)) ? disabledCount(state.model) : 0;
      if (relookDisabled > 0) firstLookDisabled ??= relookDisabled;
      const relookMarks = relookDisabled > 0 ? { preDecision, menuIdentity, lastElements, lastActions, lastCandidate, activePolicy } : null;
      if (relookMarks) stepMark();
      d = await choose(state, elements, ops, retryNote, listing);
      lastCandidate = d.op === 'DONE' ? d.answerPick?.text ?? d.text?.[0] ?? null
        : d.action ?? lastActions.find(a => a.op === d.op && (a.target ?? null) === (d.target ?? null) && (a.text ?? null) === (d.text ?? null))?.words ?? null;
      note({ what: 'choose', step, attempt, op: d.op, target: d.target ?? null, confidence: d.rawConfidence ?? d.confidence ?? null, why: d.why ?? null,
        textPick: d.textPick?.confidence ?? null, answerPick: d.answerPick?.confidence ?? null, ...(d.fold ? { fold: d.fold } : {}) });
      stepOpen('chooser', d.op, typeof d.rawConfidence === 'number' ? d.rawConfidence : null, d.answerPick?.confidence);
      chooserFault = d.error ? chooserFaultWord(d.error) : null; // DRIVESAYSWHY
      if (!auto) {
        if (d.op !== 'INVALID' || d.error || attempt === 1) break;
        retryNote = d.why;
        continue;
      }
      stepFacts = factsOf(d);
      if (compactOn) preDecision = { controller, decision, after: decision, trace: trace.length, lines: lines.length, gearRows: gearRows.length };
      await guardChoice(d, elements);
      const before = { controller, decision };
      let next = decide('choice');
      // AUTOCONFIRM35: a chooser DONE that the kit's thin-pick row confirms re-decides as done_agent, so the existing
      // confirm hand-back runs unchanged. The request's doneToAgent boolean overrides the row (gearDoneConfirm).
      thinWithheld = false; finishWhole = false;
      // ADAPTIVEPARTS01422: the task's stated parts and the DONE's own line count (d.text's lines, else 1 for a pick the
      // finish would send; unknown, so not given, when the writer would compose the answer after this decision).
      const doneLines = d.op !== 'DONE' ? undefined : Array.isArray(d.text) ? d.text.filter(line => typeof line === 'string' && line.trim()).length
        : typeof d.text === 'string' ? 1
        : d.text == null && d.answerPick && d.answerPick.confidence >= minConfidence && !isTaskWords(d.answerPick.text) ? 1 : undefined;
      const thin = next.decide === 'chooser' && d.op === 'DONE' ? gearDoneConfirm({ policy: currentPolicy(), signal: decision.signal,
        ...(typeof gearDeclaration.doneToAgent === 'boolean' ? { request: gearDeclaration.doneToAgent } : {}),
        ...(doneLines === undefined ? {} : { statedParts: statedParts(), answerLines: doneLines }) }) : null;
      if (thin?.decide === 'confirm') {
        // CONFIRMWHOLE0105: the confirm is raised as today; on a marked task its hand-back may be withheld in settle.
        if (thin.event === 'done_thin_pick' && markedPlain()) {
          thinWithheld = true;
          confirmMet = { withheld: false, keptCut: false, facts: { shown: false, wholeHint: false, remainder: false, sentLines: 0,
            sentFromPick: false, want: Number.isSafeInteger(want) ? want : 0, withinVerifiedLength: false } };
        }
        ({ controller, decision } = before);
        activePolicy = { ...activePolicy, doneToAgent: true };
        next = decide('choice');
      }
      // RELOOK0105: (c) the decision does not run as it is (the tables ask again or hand up): one more look. A changed set
      // of enabled controls on the same document drops this decision (its trace row stays; no step, doubt or step-record
      // row counts it) and the step's top runs again on the new look; else the decision goes on below as without the rule.
      if (relookMarks && (next.decide === 'retry' || next.decide === 'agent') && relookRoom(relookDisabled, state.documentIdentity)) {
        const relookState = await relookOnce(state, relookDisabled, d);
        if (relookState) {
          ({ controller, decision } = before);
          ({ preDecision, menuIdentity, lastElements, lastActions, lastCandidate, activePolicy } = relookMarks);
          stepDrop();
          stepFacts = null; handUpCause = 'none';
          state = relookState;
          continue dispatch;
        }
      }
      if (next.decide === 'retry') {
        retryNote = next.reason;
        note({ what: 'retry', step, reason: next.reason });
        // A future evidence-backed retry row may re-ask; only the chooser may choose WAIT.
        continue;
      }
      if (next.decide === 'agent') {
        decider = 'agent';
        // R11: the answer gear 1's DONE would finish with, without a writer call (d.text, else a pick over the bar that is
        // not the task's own words); null when it has none. Read by the hand-up below, never sent from here.
        if (d.op === 'DONE') agreeDone = { answer: d.text ?? (d.answerPick && d.answerPick.confidence >= minConfidence
          && !isTaskWords(d.answerPick.text) ? [d.answerPick.text] : null) };
        if (compactOn && compactWriter && !compactAttempt) {
          let ended = done(d.op === 'INVALID' ? d.error ? 'chooser_error' : 'chooser_invalid'
          : next.reason === 'low_confidence' ? 'low_confidence' : d.op === 'BLOCKED' ? 'blocked' : 'refused');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done(d.op === 'INVALID' ? d.error ? 'chooser_error' : 'chooser_invalid'
          : next.reason === 'low_confidence' ? 'low_confidence' : d.op === 'BLOCKED' ? 'blocked' : 'refused');
      }
      // STRONGDONE36: with the confirm pending, remember the record's length and the state the DONE was decided IN — the
      // gear before the done_confirm downshift and this step's earlier shift (a startup upshift at step 0), which decide()
      // merges into one shift whose `from` would otherwise name the wrong gear.
      if (next.decide === 'confirm') {
        decider = 'agent';
        confirmFrom = { trace: trace.length, lines: lines.length, gear: before.controller.gear, shift: before.decision?.shift };
      }
      break;
    }
    // RELOOK0105 form A (the fixed path; Lean). (a) this choice is made on the look batched with this invocation's own navigate,
    // both of its stamps present and equal (fixedFirst); (b) its model holds disabled controls (counted always); (c) the
    // decision is one the path hands back without acting, by its own checks below: INVALID (chooser_error / chooser_invalid),
    // under the bar (`confidence < minConfidence`: low_confidence) or BLOCKED; (d) the extra look ends fixedFirst. A changed
    // enabled set on the same stamp: the decision is dropped and the step's top runs again on the new look; else the run
    // goes on below exactly as without the rule. A document a later step brings is not covered here.
    const fixedDisabled = !auto && !opening && !incoming && fixedFirst !== null ? disabledCount(state.model) : 0;
    if (fixedDisabled > 0) {
      firstLookDisabled ??= fixedDisabled;
      if ((d.op === 'INVALID' || (d.confidence ?? 0) < minConfidence || d.op === 'BLOCKED') && relookRoom(fixedDisabled)) {
        const relookState = await relookOnce(state, fixedDisabled, d, fixedFirst);
        if (relookState) {
          ({ menuIdentity, lastElements, lastActions, lastCandidate } = fixedMarks);
          state = relookState;
          continue dispatch;
        }
      }
    }
    if (start && !auto) stepFacts = factsOf(d);
    if (auto && opening) {
      stepFacts = factsOf(d);
      if (compactOn && opening) {
        menuIdentity = state.documentIdentity; lastElements = elements;
        lastActions = actionCandidates({ elements, ops, phrases, dialog: elements.some(e => e.region === 'dialog') });
      }
      if (compactOn) preDecision = { controller, decision, after: decision, trace: trace.length, lines: lines.length, gearRows: gearRows.length };
      await guardChoice(d, elements);
      if (decide('choice').decide === 'agent') { decider = 'agent'; if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('refused');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('refused'); }
    }
    if (!auto && d.op === 'INVALID') return done(d.error ? 'chooser_error' : 'chooser_invalid');
    const element = Number.isInteger(d.target) ? elements[d.target] : null;
    await guardChoice(d, elements);
    // Fixed modes retain their exact historical bars and retries.
    if (!auto && (d.confidence ?? 0) < minConfidence) return done('low_confidence');
    requireCurrent(frame(d));
    if (d.op === 'DONE' && fastFinish) {
      // An answer is something the task does not already say: a pick that IS one of the task's phrases is no answer.
      const picked = d.answerPick && d.answerPick.confidence >= minConfidence && !isTaskWords(d.answerPick.text) ? [d.answerPick.text] : null;
      if (picked) stats.picked += 1;
      let answer = d.text ?? picked ?? await words('answer', state);
      // Several values demanded, fewer named (the pick is one line): the first `want` of the list the answer's values
      // belong to, as APC's extract reads it — one more invocation, no chooser call; the answer's values among them. A
      // task that ranks its values (the cheapest, the newest, the best) is never filled from the page's order, which may
      // be another order or another measure: it runs as main — no extract, finish refuses honestly (fix 2).
      let held = null;
      // LEANUF36: Lean (finishCheck:false) returns the values the chooser named, unchecked, with no extract (Ultrafast Lean's cost).
      if (want !== null && answer && answer.length < want && taskRanking({ task }) === null && finishCheck !== false) {
        const { replies } = await invoke([bind({ op: 'extract' }, d.documentIdentity)]);
        requireCurrent(frame(d), frame(state), ...replies.map(value => frame(value)));
        const list = listValues({ extract: replies[0] ?? null, values: answer, want });
        note({ what: 'list', want, given: answer.length, found: list?.values.length ?? 0, part: list?.part ?? null });
        if (list) {
          answer = list.values;
          if (list.values.length < want) held = list.values.length;
        }
      }
      // TYPEDFINISH36 (APC_FINISH_TYPED): a numeric ask answered with no number is not sent as a finish (nor kept unchecked
      // by Lean); it takes the owner's refusal path below: Auto hands back, the fast gear returns it unverified.
      const typed = typedCheck && answer ? typedFinish({ task, answer }) : null;
      if (typed?.veto) {
        finish = 'kind_missing';
        note({ what: 'typedFinish', typedFinish: { want: typed.want.kind, present: false } });
        lines.push(lineOf(`finish ${JSON.stringify({ text: answer })} not sent: ${typed.message}`));
        if (auto) { if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('refused');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('refused'); }
        return done('done', null, answer);
      }
      if (answer && finishCheck === false) {
        // ADAPTIVELEAN36, LEANUF36: the answer above is read as in the checked drive; only the finish op (the check) is not sent.
        if (held !== null) {
          finish = 'short';
          return done('listed_short', `the page's list holds ${held} of the ${want} values the task asks for; not checked on the page (Lean)`);
        }
        finish = 'unchecked';
        return done('done', null, answer);
      }
      // REFUSEDUP0104: after a refused finish gear 1's answer is not sent; it goes up as a proposal.
      if (answer && refusedFinish) return propose(answer);
      if (answer) {
        const command = bind({ op: 'finish', text: answer }, d.documentIdentity);
        const { replies, exit } = await invoke([command]);
        const reply = replies[0] ?? { ok: false, error: `no reply (exit ${exit})` };
        stepActed(!gate(frame(command)), reply);
        // finish answers `shown` as the words it brought into view (or true); ok:true means a person would see them.
        const shown = finishShown(reply);
        // CONFIRMWHOLE0105 (review C2, strict form): the owner's finish reply carries its own complete-and-verified verdict and
        // no remainder; read only for a DONE that met the thin-pick confirm on a marked task, and recorded as its facts.
        if (thinWithheld) {
          const { wholeHint, remainder, sentLines, withinVerifiedLength } = finishReplyFacts({ reply, text: command.text, shown });
          finishWhole = wholeHint && !remainder;
          if (confirmMet) Object.assign(confirmMet.facts, { shown, wholeHint, remainder,
            sentLines, sentFromPick: picked !== null && answer === picked, withinVerifiedLength });
        }
        gearVerdict = auto && reply.ok === true ? gearFinishVerdict({ command, reply, shown }) : null; // GEARVERDICT0105
        lines.push(lineOf(actSummary({ command, reply }) + (shown ? ' — shown: true (APC checked a person sees them)' : '')));
        // The list holds fewer than the task asks for: finished with those it holds, never done (nothing is padded).
        if (held !== null) {
          finish = 'short';
          return done('listed_short', `the page's list holds ${held} of the ${want} values the task asks for; APC's finish listed those (the last line above)`);
        }
        finish = shown ? 'shown' : 'not_shown';
        if (reply.ok !== true && finishRefusalCheck(reply) !== null) refusedFinish = true;
        if (auto && reply.ok !== true) { if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('refused');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('refused'); }
        return done(shown ? 'done_shown' : 'done', null, command.text, reply.routePanel);
      }
      // DONE without answer words must hand the page back, preserving the chooser's decision above.
      note({ what: 'handoff', handoff: 'low_confidence', why: 'no_answer' });
      handUpCause = 'no_answer';
      if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('low_confidence');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ['done', 'done_shown'].includes(ended?.handoff) ? ended : { ...ended, why: 'no_answer' };
        }
        { const d = done('low_confidence'); return typeof d?.then === 'function' ? d.then(v => ({ ...v, why: 'no_answer' })) : { ...d, why: 'no_answer' }; }
    }
    if (d.op === 'DONE' || d.op === 'BLOCKED') return done(d.op.toLowerCase());
    if (stepFacts) stepFacts.element = element;
    let text = d.text;
    const needsWords = ['FILL', 'SEARCH', 'FIND'].includes(d.op) || (d.op === 'CLICK' && !element);
    if (needsWords && !text && d.textPick && d.textPick.confidence >= minConfidence) {
      text = d.textPick.text;   // picked from the task's own phrases, in the same call (a click's words included)
      stats.picked += 1;
    }
    if (needsWords && !text) {
      if (compactAttempt) return finishCompactAction('unavailable');
      text = await words(d.op === 'FIND' ? 'find' : d.op === 'CLICK' ? 'click' : 'type', state, element);
      if (!text) { if (compactAttempt) return finishCompactAction('unavailable'); if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('no_value');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('no_value'); }
    }
    if (element && ['FILL', 'SEARCH'].includes(d.op) && ['date', 'month', 'number'].includes(element.type)) {
      const value = valueFor({ phrase: text, field: element, today });   // a date or amount in the field's own form
      if (!value) { handUpCause = 'field_form'; if (compactAttempt) return finishCompactAction('unavailable'); if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('no_value');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('no_value'); }
      if (value !== text) stats.formatted += 1;
      text = value;
    }
    let commands = commandOf({ element, op: d.op, text }), pickedControl = null;
    if (!commands) { if (compactAttempt) return finishCompactAction('unavailable'); if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('chooser_invalid');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('chooser_invalid'); }
    const clickWord = element ? (element.kind === 'link' ? element.label : null) : text;
    await guardClick(commands, clickWord); // before any confirmation is recorded as used
    commands = commands.map(command => bind(command, d.documentIdentity));
    const rawKey = `${JSON.stringify(auto ? commands.map(({ documentIdentity, ...operation }) => operation) : commands)}\u0000${state.model.modelDigest ?? state.url ?? ''}`;
    const key = auto ? createHash('sha256').update(rawKey).digest('hex') : rawKey;
    // WAYBACKLEFT0104: the step's link leads to an address the run already left: not taken; the step ends as a repeat does.
    let backStep = false;
    if (leftAddresses) {
      const going = stepAddress({ op: d.op, commands, element, elements, pageUrl: state.url });
      backStep = leadsBack(going, wholeAddress(state.url)) && stoppedBack(step, going);
    }
    if (seen.has(key) || backStep) {
      if (stepFacts) Object.assign(stepFacts, { repeat: true, waitedUnchanged: d.op === 'WAIT' && gearRows.at(-1)?.signal?.waitedUnchanged === true });
      if (auto) { decide('result'); decider = 'agent'; }
      if (compactAttempt) return finishCompactAction('repeat');
      if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('repeat');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('repeat');
    }
    seen.add(key);
    // ENUM29: the read the chooser picked becomes the act's `confirm` (PAIR29's contract: bound before the act, read
    // after, settling its verdict) when the pick clears the mode's bar for a pick (minConfidence) and names one of the
    // act's own candidates; below the bar, `none`, or a read not for this act: no confirm, the act proceeds with the
    // derived reads alone. The pick (index, p, confidence, source) rides inside `confirm` into the receipt — the source
    // the act's own candidate's (confirmFromPick), the union's wording staying with the chooser's label.
    // (A step the chooser answered `none` for, or where no read was offered, runs and records exactly as before.)
    // A pick that rode leaves one row in the drive's record (trace), with the union's keys so its index reads back; a
    // pick that did not leaves the commands, lines, record and reply exactly as main's — its row is a journal line (log).
    // A control the model says already holds the asked state (a box as asked, an option already selected) names no
    // read: the act is a no-op by the model and nothing on the page will change for it.
    const pickOf = () => ({ index: d.confirmPick.index, p: d.confirmPick.p, confidence: d.confirmPick.confidence, source: d.confirmPick.source });
    const confirmRow = (row, used) => { if (used) note(row); else logOnly(row); };
    // BUNDLE31 fix round 1 (decision 8): the act's own leading enumerated read a history pick displaces, by its key (null when none).
    const displacedOf = own => { const other = (Array.isArray(own) ? own : []).find(c => c && c.source !== 'history'); return other && typeof candidateKey === 'function' ? candidateKey(other) : null; };
    let pendingHistory = null, historyFailed = false;
    let enumerationTarget = element ?? (d.op === 'CLICK' && text ? bind({ kind: 'button', label: text }, d.documentIdentity) : null);
    if (d.confirmPick && listing && typeof confirmFromPick === 'function' && typeof verificationCandidates === 'function') {
      const at = commands.findLastIndex(c => CONFIRM_OPS.has(c.op));
      const target = enumerationTarget;
      const noop = element !== null && ((d.op === 'CHECK' && commands[at]?.op === 'check' && element.checked === commands[at].checked)
        || (d.op === 'SELECT' && element.selected === true));
      const own = (at >= 0 && !noop ? verificationCandidates({ model: listing, target, op: d.op, learned: d.history ?? [] }) : []).map(candidate => bind(candidate, d.documentIdentity));
      requireCurrent(...own.map(value => frame(value)));
      const { confirm, why, history = false } = at < 0 ? { confirm: null, why: 'op_without_confirm' } : noop ? { confirm: null, why: 'noop_by_model' }
        : boundedPick(confirmFromPick({ pick: d.confirmPick, candidates: own, bar: minConfidence }), target);
      if (confirm) commands = commands.map((c, k) => (k === at ? { ...c, confirm } : c));
      // BUNDLE31: a pick of the remembered read names nothing — the act goes as it is and the engine binds the read itself (the
      // receipt says `confirm.source: "learned"`). Fix round 1 (decision 8): its row is written AFTER the act's reply, honest to
      // what reader 1 then did (`used` only when the remembered read bound); the candidate it displaced — the act's own leading
      // enumerated read — is named in the journal by its key.
      const row = { what: 'confirm', offered: d.confirmOffered ?? 0, union: d.confirmUnion ?? [], own: own.length, pick: pickOf(), used: Boolean(confirm), why: confirm ? null : why };
      if (history === true) pendingHistory = { ...row, history: true, displaced: displacedOf(own) };
      else confirmRow(row, Boolean(confirm));
    }
    let result = auto ? await invokeStep(commands, enumerationTarget, d.op, state, clickWord,
      commands.length === 1 ? clickAddress({ op: d.op, command: commands[0], element, elements, pageUrl: state.url }) : null)
      : await invoke([...commands, ...fullLook()], enumerationTarget, false, clickWord);
    let { at, command, reply } = outcome(commands, result.replies, result.exit);
    stepActed(!gate(frame(command)), reply);
    if (auto && result.lookUnavailable) { if (compactAttempt) compactActionResult('unavailable'); return done('look_unavailable'); }
    retarget: if (!reply.ok && Array.isArray(reply.candidates) && reply.candidates.length && commands.length === 1) {
      const p = await pick(command, reply.candidates);
      if (stepFacts) Object.assign(stepFacts, { candidates: reply.candidates, pick: { pick: p.pick, confidence: p.confidence }, admittedHistory: [] });
      note({ what: 'pick', pick: p.pick, confidence: p.confidence });
      // WAYBACKLEFT0104: a pick whose own address is one the run already left is not sent; the step stands as the owner
      // answered it (several match), as a pick under the bar does.
      const pickedLink = leftAddresses && p.pick !== null && p.confidence >= minConfidence
        ? reply.candidates.find((c, k) => (c && typeof c === 'object' && Number.isInteger(c.i) ? c.i : k) === p.pick) : null;
      const pickGoing = Boolean(pickedLink) && typeof pickedLink.href === 'string' && pickedLink.href.trim() !== '' ? wholeAddress(pickedLink.href, state.url) : null;
      const backPick = leadsBack(pickGoing, wholeAddress(state.url)) && stoppedBack(step, pickGoing);
      if (p.pick !== null && p.confidence >= minConfidence && !backPick) {
        // ENUM29: the chooser retargeted the act to another of APC's controls. The confirmation built for the first
        // choice is discarded; it is attached again only when rebuilt from the resolved control's own candidate set
        // and validated against it under the same bar — else the retried act proceeds with the derived reads alone,
        // and its record says `derived`. (The resolved control is known by what APC listed for it: kind, label,
        // context, region, address; nothing of the first choice's flags carries over.)
        const { confirm: stale, ...bare } = command;
        const retried = { ...bare, pick: p.pick };
        const chosenClick = reply.candidates.find((c, k) => (c && typeof c === 'object' && Number.isInteger(c.i) ? c.i : k) === p.pick);
        const retryWord = typeof chosenClick?.label === 'string' ? chosenClick.label : null;
        if (compactOn) {
          const resolved = resolvePickedControl(compactAttempt?.selected ?? d, reply.candidates, p.pick);
          if (compactAttempt) {
            const retargetClass = !resolved.action ? 'unresolved'
              : stepClassOf(resolved.action, resolved.listed) === compactAttempt.input.selectedStepClass ? 'same' : 'changed';
            const g = gearCompactHandback({ ...compactAttempt.input, phase: 'retarget',
              dispatched: compactAttempt.dispatched, stepOutcome: 'ambiguous', retargetClass });
            if (g.decide !== 'retry') { compactAttempt.retargetDecision = g; break retarget; }
          }
          // Ordinary ENUM29 still dispatches its pick, including unresolved or changed-class picks.
          retargetedStep = resolved;
        }
        interruptedAttempt = { command, reply, replies: result.replies, lookState: result.lookState };
        await guardClick([retried], retryWord); // resolve before recording the retry's confirmation
        interruptedAttempt = null;
        if (d.confirmPick && listing && typeof verificationCandidates === 'function' && typeof confirmFromPick === 'function') {
          const chosen = reply.candidates.find((c, k) => (c && typeof c === 'object' && Number.isInteger(c.i) ? c.i : k) === p.pick);
          const resolved = chosen && typeof chosen === 'object' ? { kind: chosen.kind ?? chosen.type ?? 'button',
            label: clip(chosen.label ?? bare.phrase ?? '', 90), context: clip(chosen.context ?? '', 60),
            region: chosen.region ?? null, ...(typeof chosen.href === 'string' ? { href: chosen.href } : {}) } : null;
          // Runtime ambiguity rows call the kind `type`. A link's listing context is its path, not the region
          // text of the ambiguity row; use the same key after a retarget and a later ordinary listing.
          if (resolved?.kind === 'link') {
            resolved.context = '';
            if (resolved.href?.startsWith('http')) {
              try { resolved.context = clip(new URL(resolved.href).pathname, 60); } catch { /* no listed path */ }
            }
          }
          // (The resolved control is not the question's element: no history item is its own — the retried act takes none.)
          const ownAgain = (resolved ? verificationCandidates({ model: listing, target: resolved, op: d.op, learned: d.history ?? [] }) : []).map(candidate => bind(candidate, command.documentIdentity));
          requireCurrent(frame(d), frame(listing), frame(p), ...ownAgain.map(value => frame(value)));
          const again = resolved ? boundedPick(confirmFromPick({ pick: d.confirmPick, candidates: ownAgain, bar: minConfidence }), resolved) : { confirm: null, why: 'not_for_target' };
          enumerationTarget = resolved ? bind(resolved, command.documentIdentity) : null;
          if (again.confirm) retried.confirm = again.confirm;
          // (A history pick for the first target did not apply to the retargeted act: its row says so now, and the step line will —
          // fix round 2, decision 4: the annotation survives the retarget.)
          if (pendingHistory) { confirmRow({ ...pendingHistory, used: false, why: 'history_not_bound' }, true); pendingHistory = null; historyFailed = true; }
          const againRow = { what: 'confirm', retarget: p.pick, union: d.confirmUnion ?? [], own: ownAgain.length, pick: pickOf(), used: Boolean(again.confirm),
            dropped: stale !== undefined && !again.confirm, why: again.confirm ? null : again.why };
          if (again.history === true) pendingHistory = { ...againRow, history: true, displaced: displacedOf(ownAgain) };
          else confirmRow(againRow, stale !== undefined || Boolean(again.confirm));
        }
        commands = [retried];
        // CLICKCAP36: the control this pick names, as APC listed it (its index alone is no identity of the control).
        pickedControl = { label: typeof chosenClick?.label === 'string' ? chosenClick.label : null, type: chosenClick?.type ?? chosenClick?.kind ?? null,
          ...(typeof chosenClick?.href === 'string' && chosenClick.href ? { href: chosenClick.href } : {}) };
        result = auto ? await invokeStep(commands, enumerationTarget, d.op, result.lookState, retryWord) : await invoke([...commands, ...fullLook()], enumerationTarget, false, retryWord);
        if (auto && result.lookUnavailable) { if (compactAttempt) compactActionResult('unavailable'); return done('look_unavailable'); }
        ({ at, command, reply } = outcome(commands, result.replies, result.exit));
        stepActed(!gate(frame(command)), reply);
      }
    }
    // BUNDLE31 fix round 1 (decision 8): the history pick's row, after the reply — `used` only when the receipt says the remembered
    // read bound (`confirm.source: "learned"`, not the shape lane's); held, dormant, unread, mismatch or a shape bind say so, and
    // the step line says the remembered read did not apply. No re-pick, no second question.
    if (pendingHistory) {
      const bound = reply?.confirm && typeof reply.confirm === 'object' && reply.confirm.source === 'learned' && reply.confirm.by !== 'shape';
      confirmRow({ ...pendingHistory, used: bound === true, why: bound ? null : 'history_not_bound' }, true);
      pendingHistory = null;
      if (!bound) historyFailed = true;
    }
    // The step line and the trace agree: a history pick of this step that did not bind (held, dormant, unread, mismatch, the shape
    // lane, or displaced by a retarget) is said on the line.
    const historyNote = historyFailed ? ' — the remembered read did not apply' : '';
    let historyPushed = false;
    const line = [...commands.slice(0, at).map(c => actSummary({ command: c, reply: { ok: true } })),
      actSummary({ command, reply })].join('; ') + historyNote;
    // r4 (the class rule): a page change is SELF-MADE only when the act ran (actRan: necessary, not sufficient) AND the act's
    // OWN reply shows it: the owner stamps that reply with the document after the act, and the reply's identity is the
    // document now current while the act's own is not. A change first seen in a later reply (this batch's LOOK, a
    // choose-time frame, the top of a step) is external, whatever the act's outcome: lines clear, nothing is pushed.
    const here = gate(frame(command)), selfMade = actRan(reply) && !here && gate(frame(null, reply?.documentIdentity));
    const digestBeforeAct = state.model?.modelDigest ?? null, urlBeforeAct = state.url;   // NEWTAB36: the page the act left
    const modelBeforeAct = state.model;   // M4: the page the act left, for the search's evidence
    refreshInputs(selfMade);
    if (!auto) history.push(line);
    else {
      const entry = historyEntry({ op: [...commands.slice(0, at), command].map(c => c?.op),
        ok: reply.ok === true, moved: selfMade, ...(here ? { line } : {}) });
      if (here || entry.moved) { entries.push(entry); history.push(render(entry)); historyPushed = true; }
    }
    lines.push(lineOf(line)); steps += 1;
    const stepLineAt = lines.length - 1, stepPushed = auto && historyPushed;
    // ERRPAGE36: the step's one plain reload of the address it went to, after its own line.
    if (result.reloaded) lines.push(lineOf(`navigate ${result.reloaded} (the page did not load: a network error; loaded again) → ok`));
    slot = 'spent';
    if (compactOn && !compactAttempt?.retargetDecision && actRan(reply) && (here || selfMade)) {
      const dispatched = retargetedStep ?? { action: compactAttempt?.selected ?? lastActions.find(action => action.op === d.op
        && (action.target ?? null) === (d.target ?? null) && (action.text ?? null) === (d.text ?? null)) ?? d, listed: elements };
      destinationLedger.credit({ ...dispatched, fromUrl: state.url, url: result.lookState?.url });
    }
    // ARRIVEANSWER36: the arrival fact for the hand-back that may follow this step: a CLICK on a listed link (the compact
    // classifier's navigate class), not retargeted through APC's candidates, whose own reply is ok, reads `new_document`
    // and is stamped with the document the look after it is of, that document not being the one the click was chosen on,
    // and at another address. Only a document that changes again between the click's reply and its look is refused by
    // the stamp: a redirect that completed before the reply is an arrival on the page it reached, and a page served at
    // the link's own address in place of the expected one (a sign-in or consent page) cannot be told apart here.
    // ARRIVALFIND0105: a FIND that ran keeps the arrival it suspended when its own reply is of the document it was sent on
    // (`here`) and the step's look (a fresh one whenever the find's receipt shows a page or document change) is still the
    // arrival's document at the arrival's address. It never makes an arrival; the hand-back read is bound as before.
    const keptFind = arrivalHeld !== null && d.op === 'FIND' && command?.op === 'find' && reply.ok === true && here
      && sameDocumentIdentity(arrivalHeld.document, result.lookState?.documentIdentity) && result.lookState?.url === arrivalHeld.url;
    arrivalHeld = null;
    if (arrivalOn) arrival = keptFind || reply.ok === true && d.op === 'CLICK' && !Number.isInteger(command.pick)
      && stepClassOf(d, elements) === 'navigate' && !here && sameDocumentIdentity(reply.documentIdentity, result.lookState?.documentIdentity)
      && String(reply.effect?.why ?? '').split(', ').includes('new_document')
      && typeof state.url === 'string' && typeof result.lookState?.url === 'string' && result.lookState.url !== state.url;
    if (arrivalOn) arrivalKeptFind = keptFind;
    // The document and address that click's look was of (after any such redirect), for the hand-back to compare.
    if (arrival && !keptFind) arrivalAt = { document: result.lookState.documentIdentity, url: result.lookState.url };
    // A WAIT that saw no change is a step like any other (the page as it is is read again; a second one is a repeat).
    const waitedUnchanged = d.op === 'WAIT' && command?.op === 'waitFor' && reply.met === false && !reply.error;
    // ENUM29: an act that was delivered but whose enumerated read was not observed within its time is a step that ran,
    // not a refusal: the line stays, the page is looked at again where the client stopped at the refused reply before
    // its look, and the drive goes on to the next step (WAIT is offered). Nothing hands over as refused here.
    const unconfirmed = reply.ok === false && reply.reason === 'confirmation_not_observed'
      && [reply.activated, reply.pressed, reply.toggled, reply.filled, reply.dragged].includes(true);
    if (stepFacts) Object.assign(stepFacts, { reply, waitedUnchanged });
    if (compactAttempt) {
      if (!here && !selfMade) throw crossed;
      state = driveState(result.replies, result.lookState ?? state);
      const stepOutcome = !reply.ok && Array.isArray(reply.candidates) && reply.candidates.length ? 'ambiguous'
        : ['navigate_failed', 'navigation_failed'].includes(reply.code) ? 'navigate_failed'
        : reply.reason === 'stalled' ? 'stalled' : reply.reason === 'repeat' ? 'repeat'
        : unconfirmed ? 'acted_unconfirmed' : reply.ok === true ? 'ok' : 'refused';
      const { step: compactStep, ...facts } = stepFacts;
      decision = { ...decision, signal: gearSignal({ ...facts, modelDigestAfter: state.model?.modelDigest ?? null }) };
      // CLICKCAP36: the compact step's click counts like any other; its receipt is the compact table's `repeat` outcome.
      if (clickAgain(d.op, commands, reply, pickedControl)) { stepFacts.repeat = true; compactActionResult('repeat'); return done(CLICK_REPEAT); }
      const ended = finishCompactAction(stepOutcome);
      if (ended) return ended;
      recordStep({ modelDigestAfter: state.model?.modelDigest ?? null });
      continue turns;
    }
    if (!reply.ok && !waitedUnchanged && !unconfirmed) {
      if (auto) decide('result');
      if (compactOn && compactWriter) {
        state = driveState(result.replies, result.lookState ?? state);
        // Refusal can precede the old LOOK adoption: only a freshly bound menu may continue.
        if (!gate(frame(state))) { staleDocument = true; return done('document_changed'); }
      }
      if (compactOn && compactWriter && !compactAttempt) {
          let ended = done('refused');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done('refused');
    }
    if (!auto && unconfirmed && !result.replies.slice(at + 1).some(r => r && typeof r === 'object' && (r.model || r.view?.model))) result = await invoke([...fullLook()]);
    if (auto && stepLook.chosen === 'full' && !lookAvailable(result.replies.slice(-fullLook().length)).fresh) {
      staleLook = true;
      return done('look_unavailable');
    }
    const fromUrl = state.url;
    state = driveState(result.replies, auto && result.lookState ? result.lookState : state);
    const after = { modelDigestAfter: state.model?.modelDigest ?? null };
    // M4 (screen 1, run 92620): a gear's OWN search step (fill + press Enter) that leaves the address and the page as they were (but for the
    // box holding what was typed) did not search: the step is recorded NOT SENT, the gear is told so on its next request and a hand-over
    // that follows says so. The press op's reply to an outside caller is unchanged (the key was delivered).
    if (auto && d.op === 'SEARCH' && element && reply.ok === true) {
      const typed = commands.find(c => c?.op === 'fill'), pressed = commands.some(c => c?.op === 'press');
      // The press reply's own signals: a navigation began, the address it landed on, or words that appeared: the search is on its way.
      const underway = reply.navigating === true || typeof reply.page?.url === 'string' || Boolean(reply.appeared);
      const judged = () => searchSent({ urlBefore: urlBeforeAct, urlAfter: state.url, modelBefore: modelBeforeAct, modelAfter: state.model, label: typed.label, text: typed.value });
      let notSent = typed && pressed && !underway && !judged();
      if (notSent) {
        // ONE bounded wait (SEARCH_WAIT_MS), only on this path: a slow search lands after the look's own settle. A run whose search
        // sent pays nothing; a search that really sent nothing pays the bound once.
        const waited = await invoke([bind({ op: 'waitFor', change: true, timeoutMs: SEARCH_WAIT_MS }), ...startLook()]);
        checkRouting();
        if (lookAvailable(waited.replies.slice(1)).fresh) { state = driveState(waited.replies, state); after.modelDigestAfter = state.model?.modelDigest ?? null; }
        notSent = !judged();
      }
      if (notSent) {
        const said = `${line} — NOT SENT: nothing changed after the search (the address and the page are as they were)`;
        lines[stepLineAt] = lineOf(said);
        stepAmend({ ok: false });
        // A crossed document renders from op/ok/moved only (the history rule): the line rides only on a step this document made.
        const entry = historyEntry({ op: [...commands.slice(0, at), command].map(c => c?.op), ok: false, moved: false, ...(here ? { line: said } : {}) });
        if (stepPushed) { entries[entries.length - 1] = entry; history[history.length - 1] = render(entry); }
        else { entries.push(entry); history.push(render(entry)); }
      }
    }
    // CLICKCAP36: counted on the page the act itself reached; decided below, after the followed window.
    const capped = clickAgain(d.op, commands, reply, pickedControl);
    // READVALUE on NEWTAB36: L1 reads the page the act itself reached, before the follow below; the follow's navigate is not a
    // chooser navigate step and never enters navigatedUrls (an opener click leaves its own URL unchanged).
    // L1: a navigate step whose page URL changed, closing A→B→A→B over page URLs, is the chooser looping between two pages
    // (a page digest can differ per visit, so the seen key never repeats): hand back as a repeat. Keyed on the URL, not on
    // the class rule's expression, which stays single-sourced.
    // M3 (screen 1, run 92625): the landed address is recorded after EVERY step that moved it, whatever its class (a fill into a search
    // box is class 'read' or 'other', and a run alternated between two result addresses ten times unnoticed). 'The same address' is
    // the page URL as the drive holds it (a different fragment is a different address). Paging, one return, a two-step fill never
    // close four.
    if (auto && stepFacts && state.url !== fromUrl) {
      if (!navigatedUrls.length) navigatedUrls.push({ url: fromUrl, key: null });
      navigatedUrls.push({ url: state.url, key: actionKey(d) });
      // The cycle is of (action, landing) pairs: the same op, target and value (case and spacing folded) brought the run back to the same address twice round.
      if (closesCycle(navigatedUrls)) stepFacts.repeat = true;
    }
    const follow = auto ? followedWindow({ op: d.op, command, reply, element, elements, pageUrl: urlBeforeAct,
      digestBefore: digestBeforeAct, digestAfter: after.modelDigestAfter, here }) : null;
    if (follow) {
      // NEWTAB36 A: go where the act's own window went, with the plain navigate an agent would send; the opener is not left behind
      // with a repeat. A failed navigate or an unavailable look keeps today's path for this step.
      const nav = await invoke([{ op: 'navigate', url: follow }, ...startLook()]);
      lastClick = null; // CLICKCAP36: a navigation of the drive's own starts the count again
      checkRouting();
      const navReply = nav.replies[0] ?? {};
      if (navReply.ok === true) stepAmend({ newDoc: true });
      lines.push(lineOf(`navigate ${follow} (the window this step opened) → ${navReply.ok === true ? 'ok' : 'NOT DONE'}`));
      // The new document is adopted at the next step's top, as any change the act's own reply did not show (the class rule).
      if (navReply.ok === true && lookAvailable(nav.replies.slice(1)).fresh) {
        state = driveState(nav.replies, state);
        after.modelDigestAfter = state.model?.modelDigest ?? null;
      }
    }
    // CLICKCAP36: unless a window was followed (its navigate started the count again), the third landing of the same click on
    // the same address ends the drive here, a repeat by the gear tables.
    if (capped && !follow) {
      if (stepFacts) stepFacts.repeat = true;
      if (auto) { decide('result', after); decider = 'agent'; }
      return done(CLICK_REPEAT);
    }
    if (auto) {
      const next = decide('result', after);
      if (next.decide === 'agent') { if (compactOn && compactWriter && !compactAttempt) {
          let ended = done(next.reason === 'repeat' || next.reason === 'stalled' ? 'repeat' : 'refused');
          if (typeof ended?.then === 'function') ended = await ended;
          if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
          return ended;
        }
        return done(next.reason === 'repeat' || next.reason === 'stalled' ? 'repeat' : 'refused'); }
    }
    recordStep(after);
    continue turns;
    } catch (error) {
      if (!compactOn || !compactWriter) throw error;
      if (error === crossed || error === revoked || routingStop()) {
        if (compactAttempt) compactActionResult('unavailable');
        throw error;
      }
      if (compactAttempt) {
        if (interruptedAttempt) { lines.push(lineOf(actSummary(interruptedAttempt))); steps += 1; slot = 'spent'; }
        return finishCompactAction(error === predicateStop ? (compactAttempt.dispatched ? 'ambiguous' : 'unavailable') : 'error');
      }
      if (error !== predicateStop) throw error;
      if (interruptedAttempt) {
        lines.push(lineOf(actSummary(interruptedAttempt))); steps += 1; slot = 'spent';
        state = driveState(interruptedAttempt.replies, interruptedAttempt.lookState ?? state);
        if (!gate(frame(state))) { staleDocument = true; return done('document_changed'); }
      }
      let ended = done('low_confidence');
      if (typeof ended?.then === 'function') ended = await ended;
      if (ended?.kind === 'compact_step') { pendingChoice = ended; if (slot === 'spent') continue turns; continue dispatch; }
      return ['done', 'done_shown'].includes(ended?.handoff) ? ended : { ...ended, reason: 'answer_may_be_on_page' };
    }
    }
  }
  return timeUp ? done('max_steps', TIME_LIMIT_HANDOFF) : done('max_steps');
  } catch (error) {
    if (error === crossed && !routingStop()) { staleDocument = true; documentChanged = true; return done('document_changed'); }
    if (error === revoked || auto && routingStop()) {
      onState(null);
      if (auto) {
        const config = routingFallback ? await routingFallback()
          : { chooser, writer, minConfidence, actionConfidence, doneConfidence, mode };
        if (config.off || config.error) return { /* AGENTEFFORT36 BEGIN */...agentEffortReceipt(agentEffortShape ?? taskComplexity ?? (taskShape === 'single' ? 'short' : typeof task === 'string' && task.trim() ? 'unknown' : null), agentEffort), /* AGENTEFFORT36 END */ok: false, code: config.off ? 'fast_mode_off' : 'fast_mode_misconfigured', error: config.why ?? config.error, steps, lines, stats, trace, ...warmRouteFields(routeTask) };
        const fixed = await runFastDrive({ task, send, readyCalls, chooser: config.chooser, writer: config.writer, compactWriter: config.compactWriter ?? config.writer,
          minConfidence: config.minConfidence, actionConfidence: config.actionConfidence, doneConfidence: config.doneConfidence,
// AGENTEFFORT36 BEGIN
          agentEffort,
          agentEffortShape: agentEffortShape ?? taskComplexity ?? (taskShape === 'single' ? 'short' : typeof task === 'string' && task.trim() ? 'unknown' : null),
// AGENTEFFORT36 END
          maxSteps: Math.max(0, maxSteps - steps), fastFinish, finishCheck, typedCheck, mode: config.mode, clock, log,
          // STARTALONE0104 (R9): main's own drive after a revocation keeps the guard of a declared-long task.
          ...(confirmDone || doneToAgentGuard === true ? { confirmDone: true } : {}), ...(stepRoom ? { stepRoom } : {}),
          // REFUSEDUP0104: the spent correction holds for the fallback too.
          ...(refusedFinish ? { finishTurnedBack: true } : {}) });
        return { ...fixed, ...warmRouteFields(routeTask, fixed.warmRoute), steps: steps + fixed.steps, lines: [...lines, ...fixed.lines],
          ms: Math.max(0, clock() - startedAt), trace: [...trace, ...fixed.trace],
          stats: Object.fromEntries(Object.keys(fixed.stats).map(key => [key, (stats[key] ?? 0) + fixed.stats[key]])) };
      }
      return done('owner_revoked');
    }
    if (error === predicateStop) {
      if (interruptedAttempt) {
        lines.push(lineOf(actSummary(interruptedAttempt)));
        steps += 1; // report the ambiguous attempt that actually ran, never a guarded retry
      }
      const d = done('low_confidence'); return typeof d?.then === 'function' ? d.then(v => ({ ...v, reason: 'answer_may_be_on_page' })) : { ...d, reason: 'answer_may_be_on_page' };
    }
    if (!auto) throw error;
    return done('error');
  }
}
