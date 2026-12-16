// Owner-local finish observation/correction. No acting, continuation authority or models.
import { createFinalFinishIntent } from './final-finish-intent.mjs';
import { witnessFinalFinish, finishReadToken, finishVerdictTokens } from './final-finish-witness.mjs';
import { taskPiecesFrom } from './pure/task-pieces.mjs';
import { mergeDeclared } from './task-finish-declared.mjs'; // TOOLASK: the one parser's union
import { isAgentReadOnlyOp } from './apc-agent-command.mjs'; // SPEEDFIX A: the engine's READ_ONLY list, from its source
// SPEEDFIX A (main 15:42Z): read-only, but there to let the page change, where a filter is drawn late: they end the skip.
const BARE_ENDING_WAITS = new Set(['waitFor', 'settle', 'network']);

const stampKeys = ['taskEpoch', 'pageId', 'documentGeneration', 'committedDocumentId', 'navigationEpoch', 'pending', 'address'];
const copyStamp = value => value && Object.fromEntries(stampKeys.map(key => [key, value[key]]));
// SPEEDFIX A (0.10.4): one settled page state on both sides, every part of its stamp known (the witness's own rule).
const sameState = (a, b) => !!a && !!b && a.pending === false && b.pending === false
  && stampKeys.every(key => key === 'pending' || (a[key] !== undefined && a[key] !== null && a[key] !== '' && a[key] === b[key]));
const noneIn = value => value === undefined || value === null || (Array.isArray(value) && value.length === 0);
// Facts read whole: complete, with a complete and exhaustive scan of the page, not of a dialog, modal or unknown scope.
const wholeOf = facts => {
  const scan = facts?.inventory?.scan;
  return !!facts && typeof facts === 'object' && facts.complete !== false && facts.inventory?.complete !== false
    && scan?.complete !== false && scan?.exhaustive !== false && !['dialog', 'modal', 'unknown'].includes(scan?.scope);
};
// A filter group, a facet button or a sort: the only places a page seed or a site pre-set is read from
// (src/final-finish-page-seeds.mjs, src/pure/site-preset.mjs).
const offersOf = facts => !noneIn(facts?.groups) || !noneIn(facts?.facetButtons) || (facts?.sort !== undefined && facts?.sort !== null);
// Facts read whole that offer none of them. Taken of one settled page state.
const bareOf = (facts, before, after) => wholeOf(facts) && !offersOf(facts)
  && sameState(copyStamp(before), copyStamp(after)) ? { stamp: copyStamp(after) } : null;
const WITNESSED = new Set(['facet', 'toggle', 'date', 'sort', 'range', 'location']);
// The field a condition is about, as the witness keys it (src/final-finish-witness.mjs): every sort is one field.
const fieldOf = one => one?.kind === 'sort' ? 'sort'
  : typeof one?.name === 'string' ? one.name.normalize('NFKC').trim().toLowerCase().replace(/\s+/gu, ' ') : '';
const privateCommand = command => command?.identityId !== undefined || command?.target?.identityId !== undefined
  || command?.target?.privateLane || command?.frame !== undefined;
// SHADOW PQ (0.10.4, step 1: journal only, main 18 Nov 22:12Z). At each finish, what rules P and Q WOULD decide where
// cut A's skip stands, and what today's read cost and found. Nothing here is read by any decision.
// P (skip only on 'nothing'): no_describe, acted, waited, finished, unsettled, moved, partial, witnessed, seed, preset, error.
// Q (skip only on 'nothing'): described, witnessed, offered, error.
// Both: 'unreached' where the weigh stopped before that place (no read today either) or no weigh was made: the rule
// would leave today's path as it is, so it is said as 'read'.
const msNow = () => globalThis.performance?.now?.() ?? Date.now();
const shadowFresh = () => ({ P: 'read', Pwhy: 'unreached', Q: 'read', Qwhy: 'unreached', decided: false,
  read: null, ms: 0, reads: 0, seeds: 0, preset: 0, observed: 0, facts: 'none', scanMs: -1, scanBudgetMs: -1 });
// PQ LIVE journal (0.10.4, main 19 Nov 01:27Z): the in-page facet scan's time budget, as the scanner has it: the default
// of its `budgetMs`, 700 ms (src/browser-page-facets.mjs). Every runtime.facets call takes it: facetsOnPage passes no
// budget, so neither describe's scans nor the finish read can set another. The facts carry their scan's `ms`, not its
// budget (tests/finish-live-journal0104.test.mjs pins the default and the call).
const SCAN_BUDGET_MS = 700;
// The describe facts state the rules decided on, for the line: whole or partial ('none': no describe), the scan's ms and
// its budget (-1 when unknown).
const factsStateOf = at => !at ? { facts: 'none', scanMs: -1, scanBudgetMs: -1 } : { facts: wholeOf(at.facts) ? 'whole' : 'partial',
  scanMs: Number.isSafeInteger(at.facts?.ms) && at.facts.ms >= 0 ? at.facts.ms : -1, scanBudgetMs: SCAN_BUDGET_MS };
// PQ LIVE (rule R) 0.10.4: facts partial BY TIME: the in-page scan stopped incomplete at or over its budget (the scanner's
// PQ LIVE (rule R) own cutByTime, src/browser-page-facets.mjs), reading the page, not a dialog, a modal or an unknown scope.
const timeCut = facts => facts?.complete === false && Number.isSafeInteger(facts.ms) && facts.ms >= SCAN_BUDGET_MS // PQ LIVE (rule R)
  && !['dialog', 'modal', 'unknown'].includes(facts.inventory?.scan?.scope); // PQ LIVE (rule R)

// ONEDECL (0.10.4): what the caller states the task asks reaches this one check by one route, whoever states it: an
// outside agent's `conditions` on its finish, and `stated` on the finish (the own agent's held statement, which its loop
// sends with every finish; an outside agent may give it too). Both are weighed together. No `stated`: the conditions as given.
// TOOLASK (0.10.4): and what the caller stated EARLIER in the task (`held`, the owner's held list of an outside agent's
// statement, src/caller-stated.mjs), when the finish itself carries no `stated`: weighed exactly as if it had.
const givenList = callerConditions => Array.isArray(callerConditions) ? callerConditions
  : callerConditions === undefined || callerConditions === null ? [] : [callerConditions];
// A finish's own `stated` JOINS the held list (the one parser's union, each entry once, at most 12): no entry stated earlier
// is dropped by a later one. With nothing held, a finish's own list is weighed exactly as before.
const unionOf = (held, own) => { try { return mergeDeclared(held, own).held.map(({ id, ...entry }) => entry); } catch { return [...held, ...own]; } };
// ONE DOOR (0.10.4): a finish's own `stated` reaches the checks only through the one parser (its list-level forms included),
// held list or not; with nothing stated and nothing held, the conditions as given.
const ownOf = stated => { try { const merged = mergeDeclared([], stated); return merged.stated ? merged.held.map(({ id, ...entry }) => entry) : []; } catch { return []; } };
const declaredOf = (command, callerConditions, held = null) => {
  const heldList = Array.isArray(held) && held.length ? held : null;
  if (command?.stated !== undefined) { const own = ownOf(command.stated); return [...givenList(callerConditions), ...(heldList ? unionOf(heldList, own) : own)]; }
  return heldList ? [...givenList(callerConditions), ...heldList] : callerConditions;
};

// `pageSeeds` (optional): ({ text, facts, address }) => conditions read off the page the finish stands on, for the
// admitted task's own sentence. Absent, nothing below changes: no extra read is ever made for it.
// `presets` (optional, SITEPRESET C14): ({ text, facts, address }) => the one line naming the options the SITE set in a
// group where the task names another (src/pure/site-preset.mjs), with its ready calls, or null. Read off the same one
// read; never a check of its own: one more finding of the task's one push.
// `stated` (optional, TOOLASK): () => the entries an outside agent stated for the current task, or null. Absent or null,
// nothing below changes.
export function createFinalFinishObserver({ read, binding, clock = Date.now, pageSeeds = null, presets = null, taskLifetime = () => null, stated = null }) {
  const intent = createFinalFinishIntent();
  let epoch = 0, pending = null, blockedUntil = 0, admittedLedger = null, toolAttempt = null;
  // PIECES3 (src/pure/task-pieces.mjs): the task's pieces as the last read left them, and the page state that read
  // was of. Written by each describe (note) and by the finish's own read (weigh); read by the owner (pieces).
  let table = null, noted = null;
  // SPEEDFIX A: this run's own last describe, where it read the page state it stood on whole and bare (bareOf). Kept only
  // across the engine's read-only ops; every other op ends it, named or not. A finish ends it for the next finish only,
  // since its own weighs come after its run.
  let bare = null;
  // SHADOW PQ (journal only): this run's last describe, its facts and page state, with the same life as `bare` and why it
  // ended (`ended`); whether any whole facet read of this task offered a filter group, a facet button or a sort
  // (`offered`, kept across the lifetime's own resets, ended with the task); this finish's record (`shadow`).
  let described = null, offered = false, shadow = null;
  const endDescribed = why => { if (described && !described.ended) described.ended = why; };
  const stamp = () => { try { return copyStamp(binding()); } catch { return null; } };
  const lifetime = () => { try { return taskLifetime(); } catch { return null; } };
  const heldStated = () => { try { const list = typeof stated === 'function' ? stated() : null; return Array.isArray(list) && list.length ? list : null; } catch { return null; } };
  // A (main 16 Nov): the act that loaded the page the finish stands on (a navigate or a search: its address, and whether
  // the site refused it), whatever page or origin it lands on, and the last search's words (D2 ii's call). Cleared with
  // the task. No words of any other act are kept.
  let load = null, lastSearch = null;
  // (TASKSTATEJOINS E2: `keepLedger` keeps the task's admitted compiled reading and retires only the observations: a drive
  // start of the bound task, an accepted finish of it.)
  const clear = ({ keepLedger = false } = {}) => { epoch++; intent.clear(); if (keepLedger !== true) { admittedLedger = null; offered = false; } toolAttempt = null; table = null; noted = null; bare = null; described = null; load = null; lastSearch = null; }; // never release an outstanding reader
  function noteLoad(command, reply) {
    if (command?.op !== 'navigate' && command?.op !== 'search') return;
    const words = command.op === 'search' && typeof (command.text ?? command.query) === 'string' ? `${command.text ?? command.query}`.slice(0, 200) : '';
    if (words) lastSearch = words;
    load = { by: command.op, address: stamp()?.address ?? null, failed: !reply || reply.ok === false };
  }
  const observe = (command, reply, offered) => {
    if (!command || privateCommand(command)) return;
    intent.observe(command, reply, { binding: stamp(), ...(offered === false ? { offered: false } : {}) });
  };
  // Only actual task registration/replacement admits compiled intent, and the
  // same task's own reading again where it is kept or carried (a supervised
  // restart's carry, the final-finish restore). Legacy ledger metadata/evidence
  // updates do not. Keep
  // a detached observation-local copy; clear never mutates the shared ledger.
  const admitLedger = value => {
    admittedLedger = null;
    if (typeof value?.text !== 'string' || !Array.isArray(value.conditions)) return;
    try { admittedLedger = structuredClone({ text: value.text, conditions: value.conditions }); }
    catch { /* unsupported compiled input stays unknown */ }
  };
  const live = check => { try { return check?.() === true; } catch { return false; } };
  const dispatchBinding = value => {
    if (!value || value.pending !== false || !['string', 'number'].includes(typeof value.taskEpoch)
      || value.taskEpoch === '' || (typeof value.taskEpoch === 'number' && !Number.isFinite(value.taskEpoch))
      || typeof value.pageId !== 'string' || !value.pageId) return null;
    try {
      const url = new URL(value.address);
      return ['http:', 'https:'].includes(url.protocol)
        ? { taskEpoch: value.taskEpoch, pageId: value.pageId, origin: url.origin } : null;
    } catch { return null; }
  };
  async function run(command, perform, { isLive, offered, bindObservation } = {}) {
    const version = epoch, start = stamp(), before = dispatchBinding(start), wasLive = live(isLive);
    // SPEEDFIX A (correction, main 18 Nov 15:24Z: an allow-list): any op off the engine's read-only list
    // (READ_ONLY, src/apc-agent-command.mjs) ends the bare describe, before it runs and once it is done.
    let acts = true;
    try { acts = (!isAgentReadOnlyOp(command?.op) || BARE_ENDING_WAITS.has(command?.op)) && command?.op !== 'finish'; } catch { /* unknown: it acts */ }
    if (acts) bare = null;
    else if (command?.op === 'finish' && bare) bare = bare.finish ? null : { ...bare, finish: true };
    // SHADOW PQ: the same life for the describe the rules read, with why it ended; a finish starts its own record.
    const ends = !acts ? null : BARE_ENDING_WAITS.has(command?.op) ? 'waited' : 'acted';
    if (ends) endDescribed(ends);
    else if (command?.op === 'finish' && described) { if (described.finish) endDescribed('finished'); else described.finish = true; }
    if (command?.op === 'finish') shadow = null;
    // Await the real operation, including recovery, without changing its reply
    // or thrown value. Late work may settle after a capped owner drain/reset.
    let reply;
    try { reply = await perform(); } finally { if (acts) bare = null; if (ends) endDescribed(ends); }
    // A standing query is a reply to this call only. Neither a match nor a
    // refusal replaces existing intent, or suppresses a later suggestion.
    // Unlike a refine which acted, this call cannot explain any navigation.
    if (command?.op === 'refine' && reply?.observationOnly === true && reply.acts === 0) {
      const { [Symbol.for('apc.thresholdScan')]: scan, ...answer } = reply;
      const current = () => version === epoch && sameState(start, stamp());
      if (wasLive && live(isLive) && before && current()
        && scan?.url === start.address && scan.documentGeneration === start.documentGeneration) {
        // The owner may still await popup handling or offer preparation.
        // Carry the check on its operation, never on the public answer.
        bindObservation?.(current);
        return answer;
      }
      return { schema: reply.schema, ok: false, code: 'refine_observation_stale', observationOnly: true, acts: 0, settled: false,
        criteria: reply.criteria.map(({ name, asked }) => ({ name, asked, status: 'failed', why: 'blocked', reason: 'not_applied' })) };
    }
    // (A: also a task this very act registered: its load.)
    if (!privateCommand(command)) try { noteLoad(command, reply); } catch { /* no record */ }
    const after = dispatchBinding(stamp());
    if (wasLive && live(isLive) && version === epoch && before && after
      && before.taskEpoch === after.taskEpoch && before.pageId === after.pageId && before.origin === after.origin) {
      // A live refine may legitimately navigate this same page in its origin.
      // Document/address equality is required for the later witness, not here.
      try { observe(command, reply, offered); } catch { /* admission failure is silent */ }
    }
    return reply;
  }
  // The one bounded page read and its witness, shared by the accepted-finish path (after) and the push's collect
  // mode. Answers the witness result when it holds an observation, else null. `still`: the caller's own test that
  // its task is the one this read began for, asked once the read is back.
  // D: what the last weigh of a finish read and decided, in fixed tokens; the owner takes it once into its journal.
  let weighed = null;
  const takeWeighed = () => { const out = weighed; weighed = null; if (shadow && out) shadow.read = out.read; return out; };
  // SHADOW PQ: this finish's record, once, for the owner's journal (finish.shadow); a finish with no weigh says so.
  // Taken before or after takeWeighed, it names the same read token.
  function takeShadow() {
    const one = shadow ?? shadowFresh(), weighedHere = shadow !== null;
    shadow = null;
    const read = typeof one.read === 'string' ? one.read : weighedHere && typeof weighed?.read === 'string' ? weighed.read : 'unweighed';
    return { P: one.P, Pwhy: one.Pwhy, Q: one.Q, Qwhy: one.Qwhy, read,
      finishReadMs: Math.max(0, Math.round(one.ms)), reads: one.reads, seeds: one.seeds, preset: one.preset, observed: one.observed,
      facts: one.facts, scanMs: one.scanMs, scanBudgetMs: one.scanBudgetMs };
  }
  // P and Q, decided where cut A's skip stands (below), on the very values that weigh uses there.
  function decideShadow({ before, conditions, fromPage, presetsOn }) {
    const witnessed = conditions.some(one => WITNESSED.has(one?.kind));
    const at = described;
    const pageWhy = () => {
      if (!at) return 'no_describe';
      if (at.ended) return at.ended;
      if (!sameState(at.before, at.after)) return 'unsettled';
      if (!sameState(at.after, before)) return 'moved';
      if (!wholeOf(at.facts)) return 'partial';
      if (witnessed) return 'witnessed';
      // The engine's own seed and pre-set functions (the observer's pageSeeds and presets), on the describe's facts.
      const input = { text: admittedLedger?.text, facts: at.facts, address: before.address };
      try { const seeds = fromPage ? pageSeeds(input) : []; if (Array.isArray(seeds) && seeds.length) return 'seed'; } catch { return 'error'; }
      try { const line = presetsOn ? presets(input) : null; if (typeof line === 'string' && line.trim()) return 'preset'; } catch { return 'error'; }
      return 'nothing';
    };
    const Pwhy = pageWhy();
    const Qwhy = at && !at.ended && sameState(at.after, before) ? 'described' : witnessed ? 'witnessed' : offered ? 'offered' : 'nothing';
    return { P: Pwhy === 'nothing' ? 'skip' : 'read', Pwhy, Q: Qwhy === 'nothing' ? 'skip' : 'read', Qwhy, ...factsStateOf(at) };
  }
  async function weigh({ deadlineAtMs, callerConditions, onClearScreenScope, still = () => true }) {
    weighed = { read: 'no_read', verdicts: [] };
    shadow ??= shadowFresh();
    const now = clock();
    if (!Number.isFinite(now) || (deadlineAtMs !== undefined && !Number.isFinite(deadlineAtMs))) return null;
    const until = Math.min(now + 1000, deadlineAtMs ?? Infinity);
    if (until <= now || pending || now < blockedUntil) return null;
    const before = stamp(), version = epoch;
    let conditions;
    try { conditions = intent.snapshot({ ledger: admittedLedger, callerConditions, binding: before }); }
    catch { return null; }
    // FINISH PART 2: range and place have bounded witnesses too. Counts and
    // words have none: no page read is spent on those, or on conflicting seeds, alone.
    const taskText = typeof admittedLedger?.text === 'string' && admittedLedger.text.trim() !== '';
    const fromPage = typeof pageSeeds === 'function' && taskText;
    const presetsOn = typeof presets === 'function' && taskText;
    if (!conditions.some(one => !one.conflict && ['facet', 'toggle', 'date', 'sort', 'range', 'location'].includes(one.kind)) && !fromPage && !presetsOn) {
      if (onClearScreenScope && !conditions.length && still()) onClearScreenScope();
      weighed = { read: 'none', verdicts: [] };
      return null;
    }
    if (before?.pending !== false) return null;
    // SHADOW PQ (journal only): what P and Q would decide here, once a finish, before any read of it.
    if (shadow && !shadow.decided) {
      try { Object.assign(shadow, decideShadow({ before, conditions, fromPage, presetsOn })); }
      catch { Object.assign(shadow, { P: 'read', Pwhy: 'error', Q: 'read', Qwhy: 'error' }); }
      shadow.decided = true;
    }
    // SPEEDFIX A: nothing a read could find. This run's own last describe read this very page state whole, with no
    // filter, facet button or sort, nothing has acted since, and the task has no condition of a kind a read witnesses:
    // no read, as 0.10.3 made none for such a task.
    if (bare && sameState(bare.stamp, before) && !conditions.some(one => WITNESSED.has(one?.kind))) {
      if (onClearScreenScope && !conditions.length && shadow?.P === 'skip' && still()) onClearScreenScope();
      weighed = { read: 'none:bare', verdicts: [] };
      return null;
    }
    // PQ LIVE (rule P) 0.10.4: where the shadow line says P = skip (code 'nothing', decided above), no facet read; the token names the rule.
    if (shadow?.P === 'skip') {
      if (onClearScreenScope && !conditions.length && still()) onClearScreenScope();
      weighed = { read: 'skip_p', verdicts: [] }; return null;
    } // PQ LIVE (rule P)
    let timer;
    // PQ LIVE (rule R) 0.10.4: no facet read where this run's last describe of this same settled page state, with only read-only
    // PQ LIVE (rule R) ops and no wait since (the shadow's P stopped at 'partial'), read facts partial BY TIME (timeCut), and the task
    // PQ LIVE (rule R) has no witnessed-kind condition; decided once a finish. True by construction:
    // PQ LIVE (rule R) (1) the finish read runs the same in-page scan with the same budget on the same page state: it is time-cut again;
    // PQ LIVE (rule R) (2) from time-cut facts the engine's seed and pre-set functions return nothing by design;
    // PQ LIVE (rule R) (3) the task has no witnessed condition for the read to witness.
    // PQ LIVE (rule R) So the read, if made, is cut outright or comes back partial and finds nothing: today's answer. THE ONE LIMIT: the
    // PQ LIVE (rule R) budgets are equal, so a scan cut at its budget in the describe could finish just inside it at the finish.
    if (shadow?.Pwhy === 'partial' && (shadow.R ??= timeCut(described?.facts) && !conditions.some(one => WITNESSED.has(one?.kind)))) { weighed = { read: 'skip_r', verdicts: [] }; return null; } // PQ LIVE (rule R)
    const ticket = {};
    pending = ticket;
    const readAt = msNow(), mine = shadow; // SHADOW PQ: the read's own time, from its call to its answer or its cut
    // Retain the pending guard until the supplied read really settles, even
    // after our response deadline. A null facets race may outlive its promise.
    const reading = Promise.resolve().then(() => read({ deadlineAtMs: until })).catch(() => null).then(facts => {
      if (!facts) blockedUntil = Math.max(blockedUntil, clock() + 8000);
      if (pending === ticket) pending = null;
      return facts;
    });
    let facts;
    try {
      facts = await Promise.race([reading, new Promise(resolve => {
        timer = setTimeout(() => resolve(null), Math.max(0, until - clock()));
      })]);
    } finally {
      clearTimeout(timer);
      if (mine) { mine.reads++; mine.ms += Math.max(0, msNow() - readAt); }
    }
    if (!facts) { blockedUntil = Math.max(blockedUntil, clock() + 8000); return null; }
    // SHADOW PQ: Q's run record, set by every whole facet read of this task (the describe's, in note, and this one).
    try { if (version === epoch && wholeOf(facts) && offersOf(facts)) offered = true; } catch { /* no record */ }
    const runRecord = { list: load ? { ...load } : null, lastSearch };
    try { weighed = { read: finishReadToken(facts, runRecord), verdicts: [] }; } catch { /* the record is best effort */ }
    if (version !== epoch || clock() >= until || !still()) { weighed = { read: 'stale', verdicts: [] }; return null; }
    let result, preset = null, scopeReadable = true;
    if (presetsOn) {
      try { const line = presets({ text: admittedLedger.text, facts, address: before.address }); preset = typeof line === 'string' && line.trim() ? line : null; }
      catch { scopeReadable = false; }
      if (mine && preset) mine.preset = 1; // SHADOW PQ: what today's read found
    }
    if (fromPage) {
      const found = {};
      conditions = withSeeds(conditions, facts, before.address, found);
      if (!Number.isInteger(found.seeds)) scopeReadable = false;
      if (mine && found.seeds > 0) mine.seeds = Math.max(mine.seeds, found.seeds);
      if (version !== epoch) return null;
    }
    if (!conditions.length) {
      if (onClearScreenScope && !preset && scopeReadable && weighed?.read === 'complete' && sameState(before, stamp()) && still()) onClearScreenScope();
      return preset ? { verdicts: [], observation: '', reminder: '', preset } : null;
    }
    const checked = stamp();
    // (D1: a caller's declared condition gets the no-way line only with a task bound.)
    try { result = witnessFinalFinish({ facts, conditions, before, after: checked, taskBound: lifetime() !== null, run: runRecord }); }
    catch { return null; }
    try { if (weighed) weighed.verdicts = finishVerdictTokens(result.verdicts); } catch { /* best effort */ }
    if (mine && typeof result?.observation === 'string' && result.observation) mine.observed = 1;
    keep(result, checked);
    if (!(result.observation || preset)) return null;
    const out = { ...result, preset };
    if (typeof result.firm === 'string') Object.defineProperty(out, 'firm', { value: result.firm, enumerable: false });
    return out;
  }
  // Seeds from the page come after the others: a compiled, stated or applied condition of the same field keeps
  // its place, and the page's seed for that field is not added. (15 Nov 2026, found on a real page: the seed was
  // added beside it with the page's own spelling of the want ("Price low to high" beside the compiled "price"), the
  // witness then held two different wants for one field, called both conflicting and said nothing. So the task's
  // own conditions were silenced exactly where the page offered them.)
  function withSeeds(conditions, facts, address, found = null) {
    if (typeof pageSeeds !== 'function' || typeof admittedLedger?.text !== 'string' || !admittedLedger.text.trim()) return conditions;
    try {
      const seeds = pageSeeds({ text: admittedLedger.text, facts, address });
      if (found && Array.isArray(seeds)) found.seeds = seeds.length; // SHADOW PQ: how many the page gave, before the filter
      if (Array.isArray(seeds) && seeds.length) {
        const held = new Set(conditions.map(fieldOf));
        return [...conditions, ...seeds.filter(seed => !held.has(fieldOf(seed))).slice(0, 6)];
      }
    } catch { /* an unreadable page seed is no seed */ }
    return conditions;
  }
  // PIECES3: a witness result becomes the current list, unless the page moved under its read (every verdict stale):
  // then the list it had stays, with the page state it was of.
  function keep(result, at) {
    const verdicts = Array.isArray(result?.verdicts) ? result.verdicts : [];
    if (!verdicts.length || verdicts.every(one => one?.reason === 'stale_binding')) return null;
    const list = taskPiecesFrom(result);
    table = list ? { list, at: copyStamp(at) } : null;
    noted = null;
    return list;
  }
  // PIECES3: at each describe, the task's pieces against the facts that describe already read (no read of its own):
  // the same conditions final finish weighs (applied, compiled, the page's seeds), through the same witness. `before`:
  // the page state taken before describe's read; `after`: taken once it is back. Answers the current list, or null
  // (no task conditions, or the page moved under the read). It never rebinds the run's applied conditions: a describe
  // of another page lists them not, and final finish still has them when the run comes back.
  // Most describes of a task read the same page state as the one before: when the task, the run's applied and compiled
  // conditions, the page state on both sides and the facts read (all but the read's own duration) are what the last
  // describe's list was made from, the list is that list (the seeds and the witness are pure in exactly these).
  function note({ facts, before, after } = {}) {
    try { bare = bareOf(facts, before, after); } catch { bare = null; } // SPEEDFIX A
    try { // SHADOW PQ (journal only): the describe the rules read, and Q's run record
      described = { facts, before: copyStamp(before), after: copyStamp(after), ended: null, finish: false };
      if (wholeOf(facts) && offersOf(facts)) offered = true;
    } catch { described = null; }
    try {
      if (!facts || typeof facts !== 'object' || !before || typeof admittedLedger?.text !== 'string') return null;
      const held = heldStated();
      const snapshot = intent.snapshot({ ledger: admittedLedger, binding: before, peek: true, ...(held ? { callerConditions: held } : {}) });
      const key = JSON.stringify([admittedLedger.text, snapshot, copyStamp(before), copyStamp(after), { ...facts, ms: undefined }]);
      if (noted?.key === key && noted.epoch === epoch) return noted.list;
      const conditions = withSeeds(snapshot, facts, before.address);
      const list = conditions.length ? keep(witnessFinalFinish({ facts, conditions, before: copyStamp(before), after: copyStamp(after) }), after) : null;
      noted = { key, epoch, list };
      return list;
    } catch { return null; }
  }
  const pieces = () => { try { return table ? structuredClone(table) : null; } catch { return null; } };
  const PRESET = Symbol.for('apc.finishPresetFound');
  // FINISH PART 2: an accepted finish whose only finding is what the page offers no way to apply. The owner reads it so
  // that the statement is never taken for the task's push (the own agent's continuation is not opened for it).
  const STATED_ONLY = Symbol.for('apc.finishStatedOnly');
  const actionableOf = result => typeof result?.reminder === 'string' && result.reminder !== ''
    && Array.isArray(result.verdicts) && result.verdicts.some(one => one.status === 'actionable' && one.command);
  const statedOf = result => typeof result?.stated === 'string' && result.stated !== '' ? result.stated : null;
  // `ownAgent` (only the owner sets it, for its own agent's private run): the accepted finish carries the reminder,
  // each observation with its exact ready call, as the witness has always worded it for the own agent. Until 15 Nov
  // 2026 nothing delivered it: the own agent was told that a condition did not match and never which call sets it,
  // while an outside agent's correction named the call. Without the mark the accepted finish of a caller with no
  // task bound keeps the observation alone (it observes; it directs nothing).
  async function after(command, reply, { deadlineAtMs, callerConditions, excluded = false, toolLifetime, ownAgent = false, onClearScreenScope } = {}) {
    if (excluded || command?.op !== 'finish' || privateCommand(command) || !reply || reply.ok !== true
      || reply.bounded === true || reply.from === 'page') return reply;
    // Only the owner selects this path, with the task epoch and exact words
    // captured before performing the finish. Undefined keeps native behavior;
    // null means no task was bound. Public command fields never select it.
    const tool = toolLifetime !== undefined;
    if (tool && (toolLifetime !== null && (typeof toolLifetime !== 'string' || !toolLifetime)
      || lifetime() !== toolLifetime)) return reply;
    const boundTool = tool && toolLifetime !== null;
    if (boundTool) {
      if (toolAttempt === toolLifetime) return reply;
      // First eligible finish only, even if the existing bounded observation
      // is silent. Reserve before awaiting, without retaining an answer.
      toolAttempt = toolLifetime;
    }
    const result = await weigh({ deadlineAtMs, onClearScreenScope, callerConditions: declaredOf(command, callerConditions, heldStated()), still: () => !tool || lifetime() === toolLifetime });
    if (!result) return reply;
    const stated = statedOf(result);
    if (boundTool) {
      const actionable = actionableOf(result);
      if (lifetime() !== toolLifetime || (!actionable && !result.preset && !stated)) return reply;
      // FINISH PART 2: nothing to apply, only what the page offers no way to: the finish stands, and says so once
      // (this lifetime's one attempt is taken above; the accepted finish ends the lifetime).
      if (!actionable && !result.preset) return statedOn(reply, stated);
      // A refused finish is not an accepted answer with a flag changed: do
      // not retain its answer, checked rows, presentation or private proofs.
      const corrected = { ok: false, code: 'final_finish_correction',
        error: 'The same finish given again will stand.', finalFinishObservation: [actionable || stated ? result.reminder : '', result.preset ?? ''].filter(Boolean).join(' ') };
      if (result.preset) corrected[PRESET] = actionable ? 'with' : 'alone';
      return corrected;
    }
    const said = ownAgent === true && !tool && typeof result.reminder === 'string' && result.reminder ? result.reminder : result.observation;
    const observed = { ...reply, finalFinishObservation: [said ?? '', result.preset ?? ''].filter(Boolean).join(' ') };
    if (result.preset) observed[PRESET] = said ? 'with' : 'alone';
    if (stated && !result.preset && !actionableOf(result)) observed[STATED_ONLY] = true;
    // The owner's non-enumerable provenance stays private and survives this
    // additive copy just as it survives the later typed-secret scrub.
    for (const key of Object.getOwnPropertySymbols(reply)) {
      if (!Object.hasOwn(observed, key)) Object.defineProperty(observed, key, Object.getOwnPropertyDescriptor(reply, key));
    }
    return observed;
  }
  // The accepted reply, with the no-way line said beside it (and the owner's private provenance kept).
  function statedOn(reply, line) {
    const observed = { ...reply, finalFinishObservation: line };
    observed[STATED_ONLY] = true;
    for (const key of Object.getOwnPropertySymbols(reply)) {
      if (!Object.hasOwn(observed, key)) Object.defineProperty(observed, key, Object.getOwnPropertyDescriptor(reply, key));
    }
    return observed;
  }
  // ONEPUSH (src/pure/finish-push.mjs): the conditions' finding for a finish that another check is already turning
  // back, so the task's one push names it too. Only the owner calls this, with the task lifetime it captured before
  // the finish. It is the same one bounded read, and it spends the lifetime's one correction: no later finish of
  // that task is corrected again. Answers the reminder (each condition with its ready call) or null.
  // `parts` (SITEPRESET): answer { conditions, preset } (each a line or null) for the push's two findings.
  async function collect(command, { deadlineAtMs, callerConditions, lifetime: wanted, parts = false } = {}) {
    if (command?.op !== 'finish' || privateCommand(command) || typeof wanted !== 'string' || !wanted
      || lifetime() !== wanted) return null;
    toolAttempt = wanted;
    const result = await weigh({ deadlineAtMs, callerConditions: declaredOf(command, callerConditions, heldStated()), still: () => lifetime() === wanted });
    // (FINISH PART 2: what the page offers no way to apply rides in the same line, said, with no call.)
    const conditions = actionableOf(result) || statedOf(result) ? result.reminder : null;
    if (parts === true) return conditions || result?.preset ? { conditions, preset: result?.preset ?? null } : null;
    return conditions;
  }
  // WITNESSJOINS F12 (i): once the task's one push is spent, an accepted finish of that task STATES what the conditions
  // check and the site's pre-set still find, as every other check of the push states its own: one line each, no demand,
  // never a turn-back. The same one bounded read; the tool attempt is not taken (the push is spent already). Only the
  // owner calls this, with the lifetime it captured before the finish. Answers { conditions, preset } (each a line or
  // null), or null.
  async function stateSpent(command, reply, { deadlineAtMs, callerConditions, lifetime: wanted, onClearScreenScope } = {}) {
    if (command?.op !== 'finish' || privateCommand(command) || typeof wanted !== 'string' || !wanted || lifetime() !== wanted
      || !reply || reply.ok !== true || reply.bounded === true || reply.from === 'page') return null;
    const result = await weigh({ deadlineAtMs, onClearScreenScope, callerConditions: declaredOf(command, callerConditions, heldStated()), still: () => lifetime() === wanted });
    if (!result || lifetime() !== wanted) return null;
    const conditions = typeof result.firm === 'string' && result.firm ? result.firm : null;
    return conditions || result.preset ? { conditions, preset: result.preset ?? null } : null;
  }
  // FINISHVIEW (a), final finish Part 4: what this run's own refine applied on this page and has not undone (the
  // intent's applied-refine rows for the current binding), for where a finish leaves the page. No read, no verdict:
  // the page's controls are located by their own state when the view is placed.
  function held() {
    try { return intent.snapshot({ binding: stamp() }).filter(one => one.source === 'applied-refine' && one.conflict !== true); }
    catch { return []; }
  }
  return { clear, observe, run, admitLedger, after, collect, stateSpent, note, pieces, held, takeWeighed, takeShadow };
}
