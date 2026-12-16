// Respond-seam recording is memory-only until an admitted agent finish. Raw
// diagnostics are separately opt-in and never enter the procedure store.
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { buildRecipes, validateRecipe, warmRecipeValidator, protectedInput, recipeProtectedDigests, IGNORED, viewOf, recipeSettleMayAct, recipeSlotRecorded } from './apc-recipe.mjs';
import { actedAnywhere, isReadOnlyCommand, isPassiveCommand, RECIPE_DIAGNOSTIC_OPS } from './apc-recipe-replay.mjs';
import { warmLandingKey, warmPrincipalCommitment, warmStartKey, warmTaskFingerprint } from './apc-warm-route-store.mjs';
import { finishAnswered, siteOfAddress, taskScope } from './pure/task-scope.mjs';
import { createRecordingBuildRunner } from './apc-recipe-build-runner.mjs';
import { AGENT_PAGE_FREE_OPS } from './apc-agent-command.mjs';
import { recipePageBlocked } from './apc-recipe-page-state.mjs';
import { commandMayContainBrokerRef } from './apc-broker-blind-fill-guard.mjs';

const READS = new Set(['describe', 'read', 'find', 'extract']);
const LOOK_STEPS = new Set([...READS, 'waitFor']);
// v1.5: the commands that touch no page are looks for an automatic recording (the agent vocabulary's page-free set,
// which leaves out closing a pop-up, and `capability`, which negotiates and reads no page).
const NO_PAGE_LOOKS = new Set([...AGENT_PAGE_FREE_OPS, 'capability']);
const ALLOWED = new Set([...READS, ...IGNORED, 'navigate', 'back', 'forward', 'clickPhrase', 'fill', 'check', 'search',
  'refine', 'scroll', 'hover', 'waitFor', 'dismiss', 'dismissConsent', 'submit', 'press', 'finish', 'eval']);
const unwrap = reply => reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply;
const urlOf = row => {
  const reply = unwrap(row.reply);
  return reply?._landed?.url ?? row.pageUrl ?? row.meta?.pageUrl ?? reply?.page?.url ?? reply?.view?.page?.url ?? reply?.model?.page?.url ?? null;
};
function viewName(command, view) {
  if (READS.has(view?.op)) return view.op;
  const spec = command.then;
  if (READS.has(spec)) return spec;
  if (READS.has(spec?.op)) return spec.op;
  if (typeof spec?.query === 'string') return 'describe';
  return ['describe', 'read', 'extract', 'find'].find(op => spec?.[op] !== undefined) ?? null;
}
// The I1 builder prunes a row that provably made no input (a no-input click,
// a pre-input refusal): like a read or the finish, it neither causes a write
// nor can carry one into a recipe.
function madeNoInput(command, rawReply) {
  const reply = unwrap(rawReply), acted = actedAnywhere(rawReply);
  return reply?.ok !== true || command.op === 'clickPhrase' && reply?.activated !== true
    && (reply?.activated === false || acted === false) && acted !== true && acted !== 'unknown';
}
const preInputDeadline = reply => ['op_deadline', 'client_gone'].includes(reply?.code)
  && reply?.acted === false && actedAnywhere(reply) === false && ['queue', 'gesture', 'search'].includes(reply.phase);
const settleRead = (command, reply) => {
  if (command.op !== 'settle' || command.then === undefined || recipeSettleMayAct(command, reply)) return false;
  try { return isReadOnlyCommand(viewOf(command)) && unwrap(unwrap(reply)?.view)?.ok === true; } catch { return false; }
};
const passive = (command, reply) => madeNoInput(command, reply)
  || !recipeSettleMayAct(command, reply) && (IGNORED.has(command.op) || command.op === 'finish' || isPassiveCommand(command));
function invalidEpisode(command, rawReply) {
  const reply = unwrap(rawReply);
  if (recipePageBlocked(reply)) return 'wall';
  // (REFINECONTRACT, 15 Nov 2026: a refine may answer ok with a criterion the page does not offer. Its replay checks
  // every criterion held, so such a step is recorded as any refine that left one not held: not at all.)
  if (command.op === 'refine' && Array.isArray(reply?.notOffered) && reply.notOffered.length > 0) return 'write';
  if (command.op === 'settle' && !recipeSettleMayAct(command, reply) && command.then !== undefined) {
    try { const view = viewOf(command); if (view && !isReadOnlyCommand(view)) return 'discard'; } catch { return false; }
  }
  if (!recipeSettleMayAct(command, reply) && (command.op === 'finish' || IGNORED.has(command.op) || isReadOnlyCommand(command))) return false;
  if (preInputDeadline(reply)) return false;
  const acted = actedAnywhere(rawReply), seen = new Set();
  const failed = value => {
    if (!value || typeof value !== 'object' || seen.has(value)) return false;
    seen.add(value);
    return value.ok === false || Object.values(value).some(failed);
  };
  if (acted === 'unknown' || acted === true && failed(rawReply)) return 'write';
  if (reply?.activated === false && acted !== true && (reply.matched === 0 || reply.matched > 1
    || reply.disabled === true || reply.candidateOnly === true || reply.reason === 'target_replaced')) return false;
  if (!recipeSettleMayAct(command, reply) && (command.op === 'finish' || IGNORED.has(command.op) || isReadOnlyCommand(command))) return false;
  const preInputRefusal = reply?.ok === false && reply.code === 'invalid_parameters'
    && reply.acted !== true && reply.acted !== 'unknown' && reply.unknown !== true;
  return !preInputRefusal && (reply?.ok !== true || reply?.unconfirmed || ['unknown', 'unconfirmed'].includes(reply?.acted)
    || ['op_deadline', 'target_replaced'].includes(reply?.code)) ? 'write' : false;
}

// WARM RECORDING (release A, WARM-RECORDING-BUILD-BRIEF.md v1.3). `automatic: true` makes every episode the caller
// did not ask to record an AUTOMATIC one: it ends at an ANSWERED finish (R15), is built on a worker thread (R3, R4),
// is staged in memory unpublished (R5), and is published only at a boundary, `publish({ boundary })` (R6): 'start'
// (the navigate that starts the next episode, armed here; the owner calls it after that reply is delivered),
// 'compact' and 'close'. No operation and no request ever waits for it (R1, R9). A recording the caller asked for
// (`begin()`) keeps today's path byte for byte: it seals at its first confirmed finish and returns its promise.
// Without `automatic`, nothing here changes anything.
// Test seams: `testHoldBuild` (a promise, or a function returning one) holds every build's answer; `forgetGeneration`
// (a function) is read at the finish and again at publication (R13).
// The browser profile a recording is bound to is the STORE's (`createRecipeStore({ warmProfileRoot })`), the one root its
// publication, profile stamp, lookup, claims and replacement all read (stack 0.10.15, C5). The recorder takes none.
// B3 rule set 3 and 4. How the page got from one reading of the route's counters to a later one:
// 1: by ONE main-frame document request, to the address it ended on, that no redirect led to, into a new document;
// 0: with none, in the same document; 2: into a new document by any other chain. Null when it cannot be told (a counter
// unread, more requests than the observer keeps, a request with no new document, a new document with no request).
function routeChain(start, end) {
  if (![start?.navCount, end?.navCount, start?.document, end?.document].every(Number.isSafeInteger)
    || end.navCount < start.navCount || !Array.isArray(end.navs)) return null;
  const mine = end.navs.filter(row => Number.isSafeInteger(row?.n) && row.n > start.navCount && row.n <= end.navCount);
  if (mine.length !== end.navCount - start.navCount) return null;
  if (mine.length === 0) return end.document === start.document ? 0 : null;
  if (end.document === start.document) return null;
  return mine.length === 1 && mine[0].hop === false && mine[0].here === true ? 1 : 2;
}
// B3 rule set 4 (prototype; attack 3: A, B, C, F). What a route may repeat of an act: [writes, chain], over the act's
// whole span (its start to the next act's start, or the answered finish). `writes`: where each write of the span went,
// when every one of them was the LANDING document's own (a new document the act led to; not the act's, no document
// asked of another site) and can be named ("origin path" of a POST): a landing's load-time telemetry, which any
// visitor who opens that page causes too. Empty when nothing was written. None when a write was the act's, was made in
// any other document, cannot be named (a socket frame), or there were more than 32.
function routeLandingWrites(start, end) {
  const counts = [start?.any, start?.act, start?.foreign, end?.any, end?.act, end?.foreign];
  if (!counts.every(Number.isSafeInteger) || end.act !== start.act || end.foreign !== start.foreign || end.any < start.any) return null;
  const grown = end.any - start.any;
  if (grown === 0) return [];
  if (grown > 32 || !Number.isSafeInteger(end.document) || end.document === start.document || (start.own?.[end.document] ?? 0) !== 0) return null;
  for (const [generation, count] of Object.entries(end.own ?? {})) {
    const more = count - (start.own?.[generation] ?? 0);
    if (!Number.isSafeInteger(more) || more < 0 || more > 0 && Number(generation) !== end.document) return null;
  }
  const ids = end.ids?.[end.document];
  if (end.own?.[end.document] !== grown || !Array.isArray(ids) || ids.length !== grown || ids.some(id => typeof id !== 'string' || !id)) return null;
  return ids.slice();
}
function routeAllowance(act) {
  if (!act?.ok) return null;
  const writes = routeLandingWrites(act.start, act.end), chain = routeChain(act.start, act.end);
  return writes === null || chain === null ? null : [writes, chain];
}

export function createRecipeRecorder({ store, captureDir, session = 'default', maxRows = 256,
  maxBytes = 2 * 1024 * 1024, disabled = false, journal, automatic = false, readSitePrincipal = null, testHoldBuild = null, testOnBuildReady = null, forgetGeneration = null } = {}) {
  if (!store || typeof store.save !== 'function') throw new TypeError('recipe store required');
  if (!Number.isSafeInteger(maxRows) || maxRows < 1 || !Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new TypeError('recorder bounds required');
  const captureDirectory = typeof captureDir === 'string' && captureDir ? captureDir : null;
  const label = /^[a-zA-Z0-9_.-]{1,80}$/u.test(session) && !['.', '..'].includes(session) ? session
    : createHash('sha256').update(String(session)).digest('hex').slice(0, 24);
  let rows = [], bytes = 0, dropped = false, closed = false, refusedFinish = false, lastUrl = null, lastRevision = null, sessionBudget = null;
  let rowTimes = new Map();
  let sequence = null, preceding = null, holderEpoch = null, outcome = { pending: true }, generation = 0;
  // REPLAYDESIGN27: the last ACT row recorded (never a read, a settle, a navigate or the finish) — the page's own
  // writes since it belong to its landing, whatever passive rows lie between.
  let lastAct = null;
  let captureQueue = Promise.resolve();
  // Session-lifetime, memory-only echo guard. Episode reset/drop must not
  // forget a protected value, and neither literals nor digests are journaled.
  const protectedDigests = new Set();
  const protectedKey = randomBytes(32);
  const codeOf = reason => ['key', 'shape_key', 'shape_key_busy'].includes(reason) ? 'key'
      : ['store', 'store_io'].includes(reason) ? 'store' : reason === 'wall' ? 'wall'
      : ['write', 'uncertain_act', 'write_observed'].includes(reason) ? 'write'
      : ['unobservable', 'write_unobservable'].includes(reason) ? 'unobservable'
      : reason === 'credential_echo' ? 'credential' : reason === 'literal_scan' ? 'literal'
      : /^(?:bounds?|step_bound|slot_bound|byte_bound|budget_prompted)$/u.test(reason) ? 'bounds'
      : ['gap', 'empty', 'unrecovered_read', 'unstable_revision', 'finish_uncertain', 'missing_place'].includes(reason) ? 'gap' : 'discard';
  const refusal = (reason, expectedGeneration = generation) => {
    const code = codeOf(reason);
    if (expectedGeneration === generation) outcome = { code };
    // Only a closed reason code crosses into the journal. Diagnostics are
    // advisory and must never change a reply or retain private row contents.
    try { Promise.resolve(journal?.({ kind: 'recipe_seal_refused', reason: code === 'credential' ? 'discard' : code })).catch(() => {}); } catch {}
    return code;
  };
  // REPLAYDESIGN27: the across-call cursors of the page's own writes (writes the witness attributed to no act): the
  // count, and the count by document generation.
  let ownSequence = null, ownByPrev = null;
  // The episode's start document (the entry navigation's landing generation): before any act, only own writes in THAT
  // document are the start page's; a document the page moved to by itself is nobody's start-page evidence.
  let startGeneration = null;
  // The document the last act landed on: own writes after it count as its landing's only in that document.
  let lastActDocument = null;
  // ---- WARM RECORDING (release A): the automatic episode's own state. Untouched when `automatic` is off. ----
  let requestedEpisode = false, requestedGeneration = null;
  const automaticEpisode = () => automatic === true && !(requestedEpisode && requestedGeneration === generation);
  // The engine's task record as the recorder sees it (task words on the navigate, as the agent sends them; the
  // owner's `taskIgnored` on its reply). Only for deciding where an episode starts and whether it mixes two intents.
  let taskMirror = null;
  // Per episode: an exclusion (R14: eval, a replayed step), a different task stated and ignored (R15b), the reason a
  // drop is waiting to be counted under, and the any-site write evidence (ported from 55ad4cb13).
  let exclusion = null, mixed = false, pendingDrop = null, lastAnySiteCount = null;
  // Commit a site account only if it stayed observable and unchanged from the first landing.
  let teachingPrincipal, principalPending = false;
  function observePrincipal(landing = false) {
    if (teachingPrincipal === null || !landing && teachingPrincipal === undefined && !principalPending) return;
    let principal;
    try { principal = readSitePrincipal?.(); } catch { principal = null; }
    // B2 R2: a reader that has not read the page yet returns undefined: the episode waits for its first reading
    // (a reader that is absent reads nothing, as before: no principal is committed either way).
    if (principal === undefined && readSitePrincipal) {
      if (landing) { teachingPrincipal = undefined; principalPending = true; }
      return;
    }
    principalPending = false;
    if (typeof principal !== 'string' || !principal.length || principal.length > 4096 || !principal.isWellFormed()
      || teachingPrincipal !== undefined && teachingPrincipal !== principal) teachingPrincipal = null;
    else teachingPrincipal = principal;
  }
  const unsafeWarmRows = new Set();
  // B3 rule set 3 (attack 2: B, base finding 7): each act row's any-site evidence, by row index: the route counters at its
  // start, the latest counters still attributed to it (a later look's, or the next act's start), the document it landed on
  // and its request chain. `routeOpen` is the act whose window is still open.
  const routeActs = new Map();
  let routeOpen = null;
  const clearAutomatic = () => { teachingPrincipal = undefined; principalPending = false; exclusion = null; mixed = false; lastAnySiteCount = null; unsafeWarmRows.clear(); routeActs.clear(); routeOpen = null; };
  // Counters in memory only (R22, R25): counts and reasons, never words.
  let finished = 0, savedTotal = 0, replacedTotal = 0, endedWithoutFinish = 0;
  const notSaved = {};
  const count = reason => { const key = /^[a-z_]{1,40}$/u.test(reason) ? reason : 'other'; notSaved[key] = (notSaved[key] ?? 0) + 1; };
  // Staging (R5): one replaceable recording, `staged`; the ones a boundary committed, in order, `committed`.
  let sinceFinish = null, sequenceAtFinish = null;
  let staged = null, shut = false, announce = false, publishing = Promise.resolve();
  const committed = [];
  const queued = new Map();
  let readyAtStart = [];
  const groupingKey = automatic === true && !disabled ? randomBytes(32) : null;
  let assisted = false;
  const runner = automatic === true && !disabled ? createRecordingBuildRunner({ hold: testHoldBuild
    ? () => (typeof testHoldBuild === 'function' ? testHoldBuild() : testHoldBuild) : null }) : null;
  const readForget = () => { try { return typeof forgetGeneration === 'function' ? forgetGeneration() : null; } catch { return NaN; } };
  const reset = () => { clearAutomatic(); generation++; rows = []; rowTimes = new Map(); bytes = 0; dropped = false; closed = false; refusedFinish = false; sequence = null; ownSequence = null; ownByPrev = null; startGeneration = null; lastActDocument = null; preceding = null; lastAct = null; holderEpoch = null; };
  const drop = reason => {
    const open = automaticEpisode() && !closed && !dropped && rows.length >= 1;
    clearAutomatic();
    if (open) {
      // R15c: the bounds end an episode that never finished; any other drop is counted when the episode ends.
      if (codeOf(reason) === 'bounds') { endedWithoutFinish++; pendingDrop = null; }
      else pendingDrop = reason === 'holder' ? 'holder' : codeOf(reason);
    }
    generation++; rows = []; rowTimes = new Map(); bytes = 0; dropped = true; closed = false; refusedFinish = false; sequence = null; ownSequence = null; ownByPrev = null; startGeneration = null; lastActDocument = null; preceding = null; lastAct = null; refusal(reason); };
  function noteProtected(command, reply) {
    const input = command?.command ? command : { command, reply };
    if (disabled || !input?.command || !protectedInput(input)) return;
    for (const digest of recipeProtectedDigests([input], protectedKey)) protectedDigests.add(digest);
  }
  function capture(row, automaticRow = false) {
    if (!captureDirectory || automaticRow && !ALLOWED.has(row.command.op)) return null;
    const rawReply = row.captureReply ?? row.reply;
    const records = [], reply = unwrap(rawReply);
    // (An automatic episode's read bodies never reach the opt-in diagnostic capture: ported from 55ad4cb13.)
    if (!automaticRow && READS.has(row.command.op)) records.push({ op: row.command.op, reply: rawReply });
    const name = viewName(row.command, reply?.view);
    if (!automaticRow && name && reply?.view) records.push({ op: name, reply: reply.view });
    // Only the observer's closed category vocabulary crosses this diagnostic
    // boundary. Request addresses and arbitrary request properties never do.
    if (Array.isArray(row.requestCategories) && row.requestCategories.every(category => category
      && Object.keys(category).length === 6
      && ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE', 'CONNECT', 'TRACE', 'OTHER'].includes(category.method)
      && ['document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack', 'xhr', 'fetch', 'eventsource', 'websocket', 'manifest', 'other', 'unknown'].includes(category.resourceType)
      && [true, false, null].includes(category.sameSite)
      && [0, 1, 2, 3, 4, '5+', 'unknown'].includes(category.pathDepth)
      && ['none', 'document', 'script', 'style', 'image', 'media', 'font', 'data', 'archive', 'other', 'unknown'].includes(category.extension)
      && Number.isSafeInteger(category.count) && category.count >= 0)) {
      records.push({ op: row.command.op, requestCategories: row.requestCategories.map(category => ({
        method: category.method, resourceType: category.resourceType, sameSite: category.sameSite,
        pathDepth: category.pathDepth, extension: category.extension, count: category.count,
      })) });
    }
    if (!records.length) return null;
    let data;
    try { data = records.map(record => JSON.stringify(record)).join('\n') + '\n'; }
    catch { return null; }
    captureQueue = captureQueue.then(async () => {
      await fs.mkdir(captureDirectory, { recursive: true, mode: 0o700 });
      const handle = await fs.open(path.join(captureDirectory, `${label}.jsonl`), 'a', 0o600);
      try {
        // Best-effort on filesystems without POSIX mode bits, with no OS branch.
        await handle.chmod(0o600).catch(() => {});
        await handle.writeFile(data);
      } finally { await handle.close(); }
    }).catch(() => {}); // Optional diagnostics cannot alter a live owner reply.
    return captureQueue;
  }
  function append(row) {
    let snapshot, size;
    try { snapshot = JSON.stringify(row); size = Buffer.byteLength(snapshot); } catch { drop('bounds'); return false; }
    if (rows.length + 1 > maxRows || bytes + size > maxBytes) { drop('bounds'); return false; }
    // Retain the byte-counted snapshot itself. Later owner annotations cannot
    // grow this memory bound or rewrite an earlier respond-seam receipt.
    rows.push(snapshot); bytes += size; return true;
  }
  function observeAcrossCalls(row) {
    const witness = row.writeSequence;
    if (!witness) return true; // Offline I1 records predate the owner observer.
    // A read or finish never inputs, so a change anywhere in its own window is
    // a between-calls change too. A driver's request event can trail the
    // request itself, and an act's deferred write can start during the next
    // read: judge the window at its end, so event timing never moves a write
    // off the act that preceded it (or past the finish seal).
    // Any row skipped by the builder must use its window's end here.
    const edge = passive(row.command, row.reply) && witness.observable === true && Number.isSafeInteger(witness.after) ? witness.after : witness.before;
    if (sequence !== null && (witness.observable !== true || edge !== sequence)) {
      // The gap belongs to the preceding op, not the next read's fresh window.
      // An unattributable background write invalidates the whole episode.
      const previous = preceding === null ? null : JSON.parse(rows[preceding]);
      if (!previous || isReadOnlyCommand(previous.command) || settleRead(previous.command, previous.reply) || ['navigate', 'back', 'forward'].includes(previous.command.op)) {
        drop(witness.observable === true ? 'write' : 'unobservable'); return false;
      }
      previous.writeObservation = { observable: witness.observable === true,
        requests: [{ method: 'POST', topLevel: true }] };
      const snapshot = JSON.stringify(previous), nextBytes = bytes - Buffer.byteLength(rows[preceding]) + Buffer.byteLength(snapshot);
      if (nextBytes > maxBytes) { drop('bounds'); return false; }
      rows[preceding] = snapshot; bytes = nextBytes;
    }
    // Missing coverage from the start is a write_unobservable act barrier,
    // not evidence that a counter changed between two observed operations.
    sequence = witness.observable === true && Number.isSafeInteger(witness.after) ? witness.after : null;
    // REPLAYDESIGN27: the page's own writes (a landing's load-time telemetry, a startup script) attribute to no act
    // and drop no episode. They belong to the LAST ACT recorded — its landing wrote — as `ownWrites` on that row,
    // whatever reads, settles or the finish lie between; with no act yet (the start page's own) on this row.
    const own = witness.own;
    if (witness.observable === true && Number.isSafeInteger(own?.after)) {
      // The gap since the last row belongs to the last act; this row's own window belongs to this row when it is
      // itself an act (its landing wrote during its call), else to the last act. With no act yet: this row.
      const gap = ownSequence !== null && own.before !== ownSequence, inWindow = own.after !== own.before;
      const actRow = !passive(row.command, row.reply) && !isReadOnlyCommand(row.command) && row.command.op !== 'finish'
        && !(row.command.op === 'navigate' && rows.length === 0);
      // Own writes in a document other than the one the writes are attributed to (the document a command ended on,
      // or the one it started on for a gap) are an intermediate document's: `ownWritesElsewhere`, which the builder
      // makes a barrier — no step is ever permitted on another document's word.
      const moved = (from, to) => Object.entries(to ?? {}).filter(([g, n]) => n > (from?.[g] ?? 0)).map(([g]) => Number(g));
      if (rows.length === 0 && row.command.op === 'navigate' && Number.isSafeInteger(own.document)) startGeneration = own.document;
      // The attributed document: before any act, the start document; after an act, THAT act's landing (the document
      // it ended on) for a gap and for a later passive row's window alike; an act's own window, the document it
      // ended on. A write in any other document — the page moved on by itself — is elsewhere. With the maps present,
      // an unknown attributed document is elsewhere too (fails closed).
      const gapDocument = lastAct === null ? startGeneration : lastActDocument;
      const windowDocument = actRow ? own.document : lastAct === null ? startGeneration : lastActDocument;
      const elsewhere = (doc, from, to) => !Number.isSafeInteger(doc) || moved(from, to).some(g => g !== doc);
      const gapElsewhere = Boolean(gap && own.beforeBy) && elsewhere(gapDocument, ownByPrev, own.beforeBy);
      const windowElsewhere = Boolean(inWindow && own.afterBy) && elsewhere(windowDocument, own.beforeBy, own.afterBy);
      // Marks a stored row (the last act, or the row before a first act): own writes, and elsewhere when so.
      const markStored = (at, elsewhere) => {
        const stored = JSON.parse(rows[at]);
        if (stored.ownWrites === true && (!elsewhere || stored.ownWritesElsewhere === true)) return true;
        stored.ownWrites = true; if (elsewhere) stored.ownWritesElsewhere = true;
        const snapshot = JSON.stringify(stored), nextBytes = bytes - Buffer.byteLength(rows[at]) + Buffer.byteLength(snapshot);
        if (nextBytes > maxBytes) { drop('bounds'); return false; }
        rows[at] = snapshot; bytes = nextBytes; return true;
      };
      const markThis = elsewhere => { row.ownWrites = true; if (elsewhere) row.ownWritesElsewhere = true; };
      // Before any act, a gap's own writes are the start page's: they go on the row before this one (a read, the
      // entry navigation), never on a first act that may be about to leave the page.
      if (gap) {
        if (lastAct !== null) { if (!markStored(lastAct, gapElsewhere)) return false; }
        else if (rows.length > 0) { if (!markStored(rows.length - 1, gapElsewhere)) return false; }
        else markThis(gapElsewhere);
      }
      if (inWindow) { if (actRow || lastAct === null) markThis(windowElsewhere); else if (!markStored(lastAct, windowElsewhere)) return false; }
      ownSequence = own.after; ownByPrev = own.afterBy ?? null;
    } else { ownSequence = null; ownByPrev = null; }
    return true;
  }

  // ---- WARM RECORDING (release A): episodes, staging and publication of AUTOMATIC recordings ----
  const byAddress = command => command.op === 'navigate' && typeof command.url === 'string' && !command.back && !command.forward;
  // R12: a look is every command the recorder itself does not count as an act. Anything else but a navigate by
  // address and a finish is an act on the page.
  const isAct = (command, reply) => command.op !== 'finish' && !byAddress(command) && !isReadOnlyCommand(command)
    && !isPassiveCommand(command) && !RECIPE_DIAGNOSTIC_OPS.has(command.op) && !NO_PAGE_LOOKS.has(command.op)
    && !(IGNORED.has(command.op) && !recipeSettleMayAct(command, reply));
  // Where an ok navigate by address leaves the episode: 'start' (a new task registered or replaced, a new run of the
  // engine's drive, or no task stated at all: R6, R15a, R15b), 'keep' (it keeps the registered task) or 'ignore'.
  function taskStep(command, row, reply, drive) {
    if (reply?.taskIgnored === true) return 'ignore';
    if (drive) {
      taskMirror = command.task === undefined ? null
        : { text: command.task, scope: { by: command.taskBy === 'drive-run' ? 'drive' : command.taskBy ?? 'drive', sites: [] }, finished: false };
      return 'start';
    }
    let decision;
    try {
      decision = taskScope({ ledger: taskMirror, command, site: siteOfAddress(command.url), landedSite: siteOfAddress(urlOf(row)),
        finished: taskMirror?.finished === true });
    } catch { decision = { act: 'keep' }; }
    if (decision.act === 'register' || decision.act === 'replace') {
      taskMirror = { text: command.task, scope: decision.scope, finished: false };
      return 'start';
    }
    if (decision.act === 'end') { taskMirror = null; return 'start'; }
    if (decision.act === 'ignore') return 'ignore';
    if (decision.scope && taskMirror) taskMirror.scope = decision.scope;
    return taskMirror ? 'keep' : 'start';
  }
  const startOf = snapshot => { try { return urlOf(JSON.parse(snapshot)); } catch { return null; } };
  const live = entry => entry === staged || committed.includes(entry);
  const remove = entry => { if (entry === staged) staged = null; const at = committed.indexOf(entry); if (at >= 0) committed.splice(at, 1); };
  function discardStaged(reason) {
    if (!staged) return;
    staged = null;
    count(reason);
  }
  function onBuilt(entry, result) {
    if (shut || !live(entry)) return;
    entry.result = result; entry.built = true;
    testOnBuildReady?.();
    const reasons = (result?.diagnostics ?? []).map(item => item?.reason);
    if (reasons.includes('credential_echo') && entry.generation === generation) {
      // As the requested path does: never reopen a credential episode or seed its URL into a later one.
      drop('credential_echo'); lastUrl = null;
    }
    if (!result?.recipe) { remove(entry); count(reasons.includes('credential_echo') ? 'credential_echo' : reasons[0] ?? 'other'); }
    // V3 (v1.5): a recording whose boundary came before its build was done is published as soon as the build lands, off
    // any task's path (nothing waits for this).
    else if (committed.includes(entry)) publishLater();
  }
  function publishLater() {
    // (stack 0.10.15: release B's publishReady takes the ready list; a late build publishes what is committed and built,
    // as compact and close do.)
    const run = publishing.then(() => publishReady(committed.filter(entry => entry.built)));
    publishing = run.catch(() => 0);
    run.catch(() => {});
  }
  // V3 (v1.5): the after-finish evidence ends when the recording is committed: the next task's writes are its own.
  function commitStaged() {
    if (!staged) return;
    committed.push(staged); staged = null;
    sinceFinish = null; sequenceAtFinish = null;
  }
  function finishAutomatic(rowsAtFinish, delivered, publicationGuard) {
    const replacing = staged !== null;
    if (!replacing) finished++;
    if (taskMirror) taskMirror.finished = true;
    closed = true;
    const reason = assisted ? 'assisted' : exclusion ?? (mixed ? 'task_ignored' : null);
    if (reason) { staged = null; count(reason); return; }
    sinceFinish = lastAnySiteCount;
    sequenceAtFinish = sequence;
    // The key's task is the TRIMMED task (a reviewer 1 Dec 17:40Z): the drive registers its task trimmed, as 0.10.14.2 does,
    // and a task differing only by surrounding whitespace is the same task here.
    const start = startOf(rowsAtFinish[0]), task = typeof taskMirror?.text === 'string' ? taskMirror.text.trim() : undefined, principal = teachingPrincipal;
    // Deduplicate pending builds without waiting for disk. Only this owner's
    // memory uses the random grouping key. The store uses its own key.
    const fingerprint = warmTaskFingerprint(task, groupingKey);
    const pendingGroup = JSON.stringify([warmStartKey(start, groupingKey), fingerprint]);
    if (committed.length >= 64) { count('bounds'); return; }
    // An episode with a refused finish (then an answered one) is saved exactly as release A saves it, but it never teaches
    // a route: the warm-route branch's rule (a reviewer's ruling 2, 1 Dec; 34cd0dc15 had widened it to a discard).
    const landings = {};
    for (const [at, act] of routeActs) { const allowance = routeAllowance(act); if (allowance) landings[at] = allowance; }
    const entry = { pendingGroup, forgetAt: readForget(), generation, publicationGuard, delivered, rows: rowsAtFinish, lastAct, noRoute: refusedFinish,
      options: { recordedAt: new Date().toISOString(), protectedDigests: [...protectedDigests], protectedKey, withheld: [...unsafeWarmRows], landings, task,
        times: Object.fromEntries([...rowTimes].filter(([index]) => index < rowsAtFinish.length)) } };
    // Snapshot existing identity at detach. Creating a first store key belongs
    // to the worker job, which can still be held or discarded at this point.
    const prior = Promise.all([store.shapeKey(false), store.warmProfileStamp?.()]).catch(() => null);
    let preparing;
    entry.prepareKey = () => preparing ??= prior.then(async existing => {
      if (!existing) return null;
      const [previousKey, stamp] = existing;
      if (!previousKey && stamp !== await store.warmProfileStamp?.()) return null;
      const key = previousKey ?? await store.shapeKey();
      entry.profileStamp = stamp;
      entry.startKey = warmStartKey(start, key);
      entry.landingKey = warmLandingKey(start, key);
      entry.taskFingerprint = warmTaskFingerprint(task, key);
      entry.principalCommitment = warmPrincipalCommitment(principal, key);
      entry.group = JSON.stringify([stamp, entry.startKey, entry.taskFingerprint]);
      return key;
    }).catch(() => null);
    staged = entry;
    build(entry);
  }
  function build(entry) {
    const job = entry.job = {};
    entry.built = false; entry.result = null;
    entry.done = runner.run(entry.rows, async () => {
      if (shut || !live(entry) || entry.job !== job) return { failed: 'closed' };
      if (readForget() !== entry.forgetAt) return { failed: 'forgotten' };
      const key = await entry.prepareKey();
      return key ? { ...entry.options, shapeKey: key } : { failed: 'shape_key' };
    }).then(async result => await entry.delivered === false ? { diagnostics: [{ reason: 'delivery' }] } : result)
      .catch(() => ({ diagnostics: [{ reason: 'other' }] }))
      .then(result => { if (entry.job === job) onBuilt(entry, result); });
  }
  // R14a: a same-site write the owner saw after the answered finish (and before publication) belongs to the
  // recording's last act, exactly as a write seen in that act's own window does today: the act's row carries it, so the
  // builder marks that step as having written, behind its write_observed barrier. The recording is built again from
  // the rows fixed at the finish; nothing is discarded. With no act, the write is on the start's step in the teaching
  // evidence only (the builder omits the entry navigation from the steps).
  function lateSameSiteWrite() {
    for (const entry of [staged, ...committed]) {
      if (!entry || entry.lateSameSite) continue;
      entry.lateSameSite = true; entry.lateWrite = true;
      if (entry.lastAct === null || entry.lastAct === undefined) continue;
      const rowsAt = entry.rows.slice();
      try {
        const act = JSON.parse(rowsAt[entry.lastAct]);
        act.writeObservation = { observable: true, requests: [{ method: 'POST', topLevel: true }] };
        rowsAt[entry.lastAct] = JSON.stringify(act);
      } catch { continue; }
      entry.rows = rowsAt;
      build(entry);
    }
  }
  async function publishReady(ready) {
    let now = 0;
    // One automatic recording a key, the newest replacing the older at publication (A v1.5; B's C5 adds the task to the
    // key): recordings for one key are published in the order of their finishes, and the store replaces.
    for (const entry of ready) {
      if (!committed.includes(entry) || !entry.built) continue;
      // R5: a later recording for the same start waits behind an earlier one still building.
      const at = committed.indexOf(entry);
      if (committed.slice(0, at).some(other => other.group === entry.group
        || other.group === undefined && other.pendingGroup === entry.pendingGroup)) continue;
      remove(entry);
      // R13: a forget between the finish and this publication throws the recording away.
      if (readForget() !== entry.forgetAt) { count('forgotten'); continue; }
      const refusal = entry.publicationGuard?.();
      if (refusal) { count(refusal); continue; }
      let saved;
      const steps = entry.result.recipe.steps;
      const lastAct = steps.map((step, i) => [step, i + 1]).filter(([step]) => !LOOK_STEPS.has(step.op)).at(-1)?.[1] ?? 1;
      const anySiteWrites = entry.lateWrite ? { ...entry.result.warmSteps, [lastAct]: 1 } : entry.result.warmSteps;
      // B3 rule set 3: the recorded allowances travel with the teaching; a write after the finish takes the last act's away.
      // (An episode that may not teach a route carries no route evidence at all: release A's sidecar plus B's six, as before.)
      const landing = entry.result.rules === 6 && entry.result.landing && !entry.noRoute ? { ...entry.result.landing } : null;
      if (landing && entry.lateForeign) delete landing[lastAct];
      try {
        saved = await store.save(entry.result.recipe, { automatic: true, profileStamp: entry.profileStamp, forgetAt: entry.forgetAt,
          // No route evidence (no landing, so no spans) for an episode that may not teach a route: never a candidate, never admitted.
          teaching: { taskFingerprint: entry.taskFingerprint, startKey: entry.startKey, landingKey: entry.noRoute ? null : entry.landingKey, anySiteWrites,
            ...(entry.principalCommitment ? { principalCommitment: entry.principalCommitment } : {}),
            recordedSlots: entry.result.slotRecorded ?? {}, slotSpans: entry.result.slotSpans ?? null, linkNames: entry.result.linkNames ?? {},
            ...(landing ? { rules: 6, landing, looks: { ...entry.result.looks }, ...(entry.result.finds ? { finds: structuredClone(entry.result.finds) } : {}),
              ...(Array.isArray(entry.result.moves) ? { moves: [...entry.result.moves] } : {}) } : {}) } });
      } catch { saved = { ok: false, reason: 'store' }; }
      // v1.5: a newer recording that replaced the older one at publication is counted as replaced, not as saved or not
      // saved (C2).
      if (saved?.ok) { now++; if (saved.replaced > 0) replacedTotal++; else savedTotal++; }
      else if (saved?.pending === true && saved.reason === 'claimed') {
        // The claim holder owns publication from here, possibly in another
        // process. Keep just its opaque token for the next compact report.
        if (saved.queued) {
          const key = saved.queued.predecessorSeal;
          if (queued.has(key)) count('superseded');
          queued.set(key, saved.queued);
        }
      } else count(saved?.reason === 'store_io' ? 'store' : saved?.reason ?? 'store');
    }
    return now;
  }
  const counters = () => ({ finished, saved: savedTotal, replaced: replacedTotal, waiting: (staged ? 1 : 0) + committed.length + queued.size,
    notSaved: { ...notSaved }, endedWithoutFinish });
  async function publish({ boundary, deadlineMs } = {}) {
    if (!runner || shut || !['start', 'compact', 'close'].includes(boundary)) return { savedNow: 0, ...counters() };
    // 'start' publishes what the navigate that started the next episode committed; 'compact' and 'close' commit
    // what is staged themselves.
    if (boundary !== 'start') commitStaged();
    // "Saved by this compact" is every recording published between this call and its reply, a late build's own
    // publication (V3) that lands during the wait included: counted from the totals, not from this call's own pass.
    const publishedBefore = savedTotal + replacedTotal;
    const bound = boundary === 'close' ? Math.min(Number.isFinite(deadlineMs) ? deadlineMs : 2000, 2000)
      : boundary === 'compact' ? (Number.isFinite(deadlineMs) ? Math.max(0, deadlineMs) : 5000) : 0;
    const until = Date.now() + bound;
    let timer;
    const expiry = ms => new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, ms)); timer.unref?.(); });
    try {
      // R20: wait for running builds, never past the deadline. 'start' never waits (R9).
      const building = committed.filter(entry => !entry.built).map(entry => entry.done);
      if (bound > 0 && building.length) await Promise.race([Promise.all(building), expiry(bound)]);
      clearTimeout(timer);
      const ready = boundary === 'start' ? readyAtStart.splice(0) : committed.filter(entry => entry.built);
      const run = publishing.then(async () => {
        let promoted = 0;
        if (boundary !== 'start') for (const [key, token] of queued) {
          const status = await store.queuedWarmStatus(token).catch(() => 'unknown');
          if (status === 'waiting') continue;
          queued.delete(key);
          // A queued successor is published only by replacing its claimed predecessor (B's C5): replaced (A v1.5).
          if (status === 'saved') { replacedTotal++; promoted++; }
          else count(['retired', 'forgotten', 'superseded'].includes(status) ? status : 'store');
        }
        return promoted + await publishReady(ready);
      });
      publishing = run.catch(() => 0);
      // R10: at close, published within two seconds or dropped; a save in flight is atomic either way.
      if (boundary === 'close') await Promise.race([run, expiry(until - Date.now())]); else await run;
      return { savedNow: savedTotal + replacedTotal - publishedBefore, ...counters() };
    } finally {
      clearTimeout(timer);
      if (boundary === 'close') {
        for (const entry of committed.splice(0)) count('closed');
        shut = true; runner.stop();
      }
    }
  }
  return Object.freeze({
    // WARM RECORDING (release A): the boundary of R6/R20/R10, the counters of R22/R25, and R28's one-time line.
    publish,
    counters,
    excludeWarmTeacher() { assisted = true; },
    takeAnnouncement() { const value = announce; announce = false; return value; },
    stats: () => ({ rows: rows.length, bytes, dropped, disabled: disabled === true }),
    // Arming starts with a fresh cursor and page context. The memory-only
    // protected-input guard lasts for the entire owner session.
    // A recording's begin pays the shape validator's one load here, before any bounded seal (STARTLAZY; WARMR11: a generated module, no compile).
    begin() { warmRecipeValidator(); reset(); lastUrl = null; lastRevision = null; sessionBudget = null; outcome = { pending: true }; if (automatic === true) { requestedEpisode = true; requestedGeneration = generation; } return generation; },
    abandon() { reset(); lastUrl = null; lastRevision = null; sessionBudget = null; outcome = { code: 'discard' }; },
    resetEpisode() { reset(); lastUrl = null; lastRevision = null; sessionBudget = null; outcome = { pending: true }; },
    outcome: () => structuredClone(outcome),
    hasRefusedFinish: () => refusedFinish,
    episodeGeneration: () => generation,
    noteProtected,
    observeProtected: noteProtected,
    // After sealing or dropping, only navigation or the existing successful
    // warm-episode act path can reopen recording. Passive calls stay dormant.
    beginOperation(command, { pageUrl, revision } = {}) {
      if (disabled) return false;
      if (automaticEpisode() && !closed) observePrincipal();
      if (command?.op === 'navigate') return true;
      if (dropped || !closed || isReadOnlyCommand(command) || IGNORED.has(command?.op) && !recipeSettleMayAct(command)
        || ['finish', 'recipe', 'replay'].includes(command?.op)) return false;
      if (typeof pageUrl === 'string' && Buffer.byteLength(pageUrl) <= maxBytes) lastUrl = pageUrl;
      lastRevision = revision ?? null;
      return true;
    },
    record(input) {
      if (!input?.command || typeof input.command.op !== 'string') return undefined;
      if (disabled) return undefined;
      const auto = automaticEpisode();
      if (auto && (input.command.op === 'warmRoute' || input.command.warm)) return;
      const diagnostic = capture(input, auto);
      // Protocol-only requests never become procedure actions. Replay's
      // ordinary steps can seed a new procedure, but its envelope cannot.
      if (['recipe', 'replay'].includes(input.command.op)) return diagnostic ?? undefined;
      // R14a: a same-site write seen on ANY command after the answered finish (a status look included) is evidence.
      if (auto && sequenceAtFinish !== null && input.writeSequence?.observable === true) {
        const { before, after } = input.writeSequence;
        if (Number.isSafeInteger(before) && Number.isSafeInteger(after)) {
          if (before !== sequenceAtFinish || after !== before) lateSameSiteWrite();
          sequenceAtFinish = after;
        }
      }
      // WARM (R12): a status or diagnostic look never touches an automatic episode, staged or running.
      // (v1.5: every command that touches no page is a look, except closing a pop-up, which is not among them.)
      // B3 (prototype): a plain structural view (`scan`: read-only, nothing retained) is a look that is not recorded,
      // instead of discarding the whole visit.
      const plainScan = input.command.op === 'scan' && [undefined, true, false].includes(input.command.retain) && input.command.download !== true
        && !Object.keys(input.command).some(key => /^(?:identity|account|provider|credential|transferSession)/u.test(key))
        && !commandMayContainBrokerRef(input.command);
      if (auto && (RECIPE_DIAGNOSTIC_OPS.has(input.command.op) || NO_PAGE_LOOKS.has(input.command.op) || plainScan)
        && input.command.then === undefined) {
        if (!closed) observePrincipal();
        return diagnostic ?? undefined;
      }
      const { replay, record, ...command } = input.command;
      const { captureReply, requestCategories, anySiteWindow, routeWindow = null, driveStart, delivered, publicationGuard, ...recordInput } = input;
      const row = { ...recordInput, command }, reply = unwrap(row.reply);
      const observed = urlOf(row), op = command.op;
      noteProtected(row);
      // R14a: what the page does after the finish never discards a recording. A write anywhere seen between the finish
      // and publication is kept as evidence: it blocks the recording's last act step (its first step if it has none).
      if (auto && sinceFinish !== null && anySiteWindow) {
        const { before, after } = anySiteWindow;
        if (before !== sinceFinish || after !== before) {
          for (const entry of [staged, ...committed]) if (entry) entry.lateWrite = true;
          // B3 rule set 3 (strict): nothing written after the finish leaves the last act's allowance standing.
          if (staged) staged.lateForeign = true;
        }
        sinceFinish = Number.isSafeInteger(after) ? after : sinceFinish;
      }
      let ignoredTask = false;
      if (automatic === true && byAddress(command) && reply?.ok === true) {
        const step = taskStep(command, row, reply, driveStart === true);
        if (auto && step === 'start') {
          assisted = false;
          // R6/R15a: this navigate starts the next episode; the one it ends with no finish is counted (R15c, R22).
          if (!closed && !dropped && rows.length > 1) endedWithoutFinish++;
          if (pendingDrop) { endedWithoutFinish++; pendingDrop = null; }
          // The boundary is this moment: what is staged is committed now, and published when the owner calls
          // publish({ boundary: 'start' }) after this reply is delivered (never on the new task's path).
          // (The write window of this navigate, which leaves the finished page, was counted above toward the finished
          // recording, on its last act step: R14a, v1.5's careful choice. Then the evidence ends here.)
          commitStaged();
          readyAtStart = committed.filter(entry => entry.built);
          reset();
          // R28: every navigate that starts an episode, task stated or not; never under the engine's drive.
          announce = driveStart !== true && !['drive', 'drive-run'].includes(command.taskBy);
        } else if (auto && step === 'ignore' && !closed) ignoredTask = true;
      }
      // R12: an act on the page after the answered finish, before publication, throws the staged recording away.
      if (auto && staged && isAct(command, reply)) discardStaged('corrected');
      // R14: a replayed step excludes this automatic episode (it is recorded as before when the caller asked).
      if (auto && dropped && op === 'finish' && finishAnswered(command, reply)) {
        // An answered finish on an episode already dropped: the task is finished and not saved, under the drop's reason.
        if (!staged) finished++;
        if (taskMirror) taskMirror.finished = true;
        if (pendingDrop) { count(pendingDrop); pendingDrop = null; }
      }
      const epoch = row.holderEpoch;
      if (epoch && (epoch.before !== epoch.after || holderEpoch !== null && epoch.before !== holderEpoch)) {
        drop(auto ? 'holder' : 'discard');
        // A navigate crossing the ownership change cannot seed a new episode.
        if (epoch.before !== epoch.after || op !== 'navigate') return diagnostic ?? undefined;
      }
      if (dropped && op !== 'navigate') return diagnostic ?? undefined;
      if (dropped || refusedFinish && op === 'navigate' || closed && (op === 'navigate' || !isReadOnlyCommand(command) && (!IGNORED.has(op) || recipeSettleMayAct(command, reply)) && op !== 'finish')) {
        if (auto && pendingDrop) { endedWithoutFinish++; pendingDrop = null; }
        reset();
        // The synthetic entry carries only the already-observed owner URL;
        // I1 omits entry navigation from steps. This seeds its warm episode
        // context without keeping the preceding episode's private rows.
        if (op !== 'navigate' && lastUrl) append({ command: { op: 'navigate', url: lastUrl,
          ...(sessionBudget === null ? {} : { budget: sessionBudget }) }, reply: { ok: true }, pageUrl: lastUrl, revision: lastRevision });
      }
      if (auto) {
        observePrincipal(!rows.length && op === 'navigate' && reply?.ok === true);
        if (replay !== undefined) exclusion ??= 'replayed';
        if (op === 'eval') exclusion ??= 'eval';
        if (ignoredTask) mixed = true;
        // Any-site write evidence (ported from 55ad4cb13): a step is clean only when the owner observed its whole window
        // and nothing anywhere wrote; a write between operations belongs to the act before it.
        const before = anySiteWindow?.before, after = anySiteWindow?.after;
        const covered = anySiteWindow?.observable === true && Number.isSafeInteger(before) && before >= 0
          && Number.isSafeInteger(after) && after >= before;
        row.warmWindowClean = covered && before === after;
        const gap = lastAnySiteCount !== null && before !== lastAnySiteCount;
        if (rows.length > 0 && (gap || passive(command, row.reply) && !row.warmWindowClean)) unsafeWarmRows.add(lastAct ?? -1);
        if (!rows.length && op === 'navigate' && covered && before !== after) unsafeWarmRows.add(-1);
        lastAnySiteCount = Number.isSafeInteger(after) ? after : null;
      }
      if (epoch) holderEpoch = epoch.before;
      if (typeof observed === 'string' && Buffer.byteLength(observed) <= maxBytes) lastUrl = observed;
      if (op === 'navigate' && Number.isFinite(command.budget)) sessionBudget = command.budget;
      lastRevision = row.revision ?? row.meta?.revision ?? null;
      const invalid = invalidEpisode(command, row.reply);
      if (!ALLOWED.has(op) || command.download === true
        || Object.keys(command).some(key => /^(?:identity|account|provider|credential|transferSession)/u.test(key))
        || commandMayContainBrokerRef(command)
        || invalid) {
        drop(invalid || 'discard'); return diagnostic ?? undefined;
      }
      if (!observeAcrossCalls(row)) return diagnostic ?? undefined;
      if (!append(row)) return diagnostic ?? undefined;
      // Rule set 10, attack 13c (13c.2): when an automatic episode's navigate or find replied, on the owner process's
      // monotonic clock (performance.now: the warm route measures its page's age on the same clock; the wall clock and
      // every time a recording keeps are left alone), kept beside the rows and never in them: only the build of an
      // automatic recording reads it (a taught find keeps how old its page was), and no row, capture or stored file
      // carries a time.
      if (auto && (op === 'navigate' || op === 'find')) rowTimes.set(rows.length - 1, performance.now());
      if (!passive(command, row.reply) || isReadOnlyCommand(command) || settleRead(command, row.reply)) preceding = rows.length - 1;
      // Every act, the navigations among them, except the entry navigation (the start page's own writes are the start's).
      if (!passive(command, row.reply) && !isReadOnlyCommand(command) && op !== 'finish' && !(op === 'navigate' && rows.length === 1)) {
        lastAct = rows.length - 1;
        lastActDocument = Number.isSafeInteger(row.writeSequence?.own?.document) ? row.writeSequence.own.document : null;
      }
      if (auto) {
        // B3 rule set 3: the gap before an act and every later look belong to the act before them.
        const actRow = lastAct === rows.length - 1, open = routeOpen !== null ? routeActs.get(routeOpen) : null;
        if (!routeWindow) { if (open) open.ok = false; if (actRow) routeOpen = null; }
        else {
          if (open) open.end = actRow ? routeWindow.before : routeWindow.after;
          if (actRow) {
            routeActs.set(rows.length - 1, { start: routeWindow.before, end: routeWindow.after, ok: true });
            routeOpen = rows.length - 1;
          }
        }
      }
      if (op !== 'finish') return diagnostic ?? undefined;
      if (auto) {
        // R15/R15d: an automatic episode ends only at an ANSWERED finish; one that still names parts to show (or the
        // page could not confirm) keeps it open, and is no correction. Nothing here waits for the recording (R1).
        if (reply?.ok !== true || reply?.bounded === true || reply?.from === 'page') { refusedFinish = true; return diagnostic ?? undefined; }
        if (!finishAnswered(command, reply)) return diagnostic ?? undefined;
        finishAutomatic(rows.slice(), delivered, publicationGuard);
        return diagnostic ?? undefined;
      }
      // A refused op stays open for same-page retries; the next navigation
      // abandons these rows before it is recorded. Only an ok finish closes,
      // before asynchronous sealing, whether storage accepts it or not. The
      // bounded acceptance of a thrice-refused finish (`bounded`: the page
      // showed nothing of the answer) is no finish to seal a recipe on.
      if (reply?.ok !== true || reply?.bounded === true || reply?.from === 'page') { refusedFinish = true; return diagnostic ?? undefined; }
      closed = true;
      requestedEpisode = false;
      const recordedRows = rows.slice(), sealGeneration = generation;
      return (async () => {
        if (diagnostic) await diagnostic;
        let failure = 'discard';
        try {
          failure = 'key';
          const shapeKey = await store.shapeKey();
          failure = 'discard';
          const result = buildRecipes(recordedRows.map(snapshot => JSON.parse(snapshot)),
            { recordedAt: new Date().toISOString(), shapeKey, protectedDigests, protectedKey });
          if (result.diagnostics.some(entry => entry.reason === 'credential_echo')) {
            // Do not reopen a discarded credential episode or seed its URL
            // into a later warm episode. Only a fresh navigate can recover.
            if (sealGeneration === generation) { drop('credential_echo'); lastUrl = null; }
            else refusal('credential_echo', sealGeneration);
            return { ids: [], code: 'credential', diagnostics: result.diagnostics };
          }
          const ids = [];
          for (const recipe of result.recipes) {
            if (!validateRecipe(recipe).ok) continue;
            failure = 'store';
            const saved = await store.save(recipe);
            if (saved?.ok) ids.push(recipe.id);
            // Recorded-slot digests never decide whether the recipe was recorded.
            if (saved?.ok && recipeSlotRecorded.has(recipe)) await store.saveRecordedSlots?.(recipe, recipeSlotRecorded.get(recipe));
          }
          const code = !ids.length ? refusal(result.diagnostics[0]?.reason ?? failure, sealGeneration) : null;
          if (ids.length && sealGeneration === generation) outcome = { ids: ids.slice() };
          return { ids, ...(code ? { code } : {}), diagnostics: result.diagnostics };
        } catch { const code = refusal(failure, sealGeneration); return { ids: [], code, diagnostics: [{ reason: 'recorder' }] }; }
      })();
    },
  });
}
