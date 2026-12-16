// SEARCHNOTICE (0.10.4, item search-notice): the owner's search, refine and describe, wrapped once in handle().
//
// - search: after the page's own search was sent, one bounded read of the page. Any drawn content ends there (a list,
//   a count, a no-results or correction line, or any words, links or pictures once the document's own HTML is in):
//   an ordinary search costs that one read and nothing more. Only while the navigation the search caused is still
//   pending, or the page is still an empty shell, it reads again (within the op's time, 8 s at most). A page still an
//   empty shell at the end is said plainly and is not done: `ok: false`, `sent: true`, `drawn: false` and words, so a
//   client batch stops there, the fast drive's act line says NOT DONE and the gear counters do not count a clean act.
//   The site's own line about the query, when there is one, rides on the reply as `searchNotice`
//   (src/pure/search-notice.mjs): what the site said and, where it offers another query close to the words searched,
//   that query as a ready call. Nothing is searched again; no spelling is chosen.
// - describe: the first describe after that search, on the page it left, reads the line again and carries it too; a
//   refine, a new search or any other page-changing op forgets it.
// - refine: on a page that is still an empty shell, waits for it first (its own op's time, 8 s at most) instead of
//   looking at an empty document; a page still empty by then is said with the refine's own reply.
// - H15 (0.10.5, src/apc-op-bounds.mjs): a wait's own budget (refine's and search's 8 s) never cuts a read's window: a
//   read is cut only by the op's hard bound, the latest moment the work after it can begin, so the step reads on the
//   base's own cadence to the base's own end and never begins a read the base would not. (The base cut its last read to
//   the 8 s end: a sliver read missed, marked the renderer unresponsive, and the refine after it answered "a page action
//   did not answer before its deadline".) Refine's wait, which comes before the refine itself, leaves the op
//   OP_BEFORE_WORK_RESERVE_MS. Submit's one optional read, inside its own 1.6 s, takes the op's floor (OP_MIN_WAIT_MS).
//
// The owner's internals come in as arguments (runtime, opSpare, currentOp); nothing here acts on the page.
import { absentCriteria, filterElsewhere, linksReadSource } from './pure/filter-elsewhere.mjs';
import { namedFacetURLCarries } from './browser-page-facets.mjs';
import { SEARCH_CORRECTION_TRIGGER, searchCorrectionOf, undrawnWords, waitForDrawn } from './pure/search-notice.mjs';
import { OP_BEFORE_WORK_RESERVE_MS, OP_MIN_WAIT_MS, OP_READ_WINDOW_MS, OP_RESERVE_MS } from './apc-op-bounds.mjs';

export const SEARCH_DRAWN_DONE = Symbol.for('apc.searchDrawn');
const WAIT_MS = 8_000;
const READ_MS = OP_READ_WINDOW_MS;
// Ops that change what the page shows: after one, the last search's line is no longer this page's to say.
const CHANGES = new Set(['navigate', 'back', 'forward', 'clickPhrase', 'press', 'submit', 'fill', 'check', 'refine', 'runFlow',
  'dispatch', 'advance', 'drag', 'upload', 'select', 'search', 'primeOrigin']);

const state = { next: null, filled: null, landing: null, tried: new Set() };
// A field text the run filled that a later submit may send as a search (C4 A1 a: how outside agents search). Short plain
// words only; never kept past the next page-changing op other than fill.
const FILL_WORDS = 10, FILL_CHARS = 80;

/** Forget the last search (a new task, a test). */
export function searchDrawnReset() { state.next = null; state.filled = null; state.landing = null; state.tried.clear(); }

/**
 * Whether handle() hands this command to searchDrawnStep. Called for every command handle() sees (nested ones too):
 * an op that changes the page forgets the last search here.
 */
export function searchDrawnApplies(command, { currentOp = () => null, read = false } = {}) {
  // C4 A1 a (main's ruling 16 Nov, option 3): the bounded read after fill + submit is made only where `read` says so (the owner: the task
  // declared long, or three or more acts taken; since LONGDECLARED0104 never the sentence's own reading); otherwise a submit is not handed
  // to the step: no read, as in c3.
  if (!command || typeof command !== 'object' || command[SEARCH_DRAWN_DONE] === true) return false;
  if (command.identityId !== undefined) return false;
  if (CHANGES.has(command.op)) state.next = null;
  if (command.op === 'fill') {
    const text = typeof command.value === 'string' ? command.value.replace(/\s+/gu, ' ').trim() : '';
    const fit = text && text.length <= FILL_CHARS && text.split(' ').length <= FILL_WORDS;
    // (Up to three fields: the search words and the place are two fills before one submit.)
    state.filled = fit ? [...(state.filled ?? []).filter(one => one !== text), text].slice(-3) : state.filled;
    return false;
  }
  if (command.op === 'submit') { if (state.filled !== null && read) return true; state.filled = null; return false; }
  if (command.op !== 'check' && CHANGES.has(command.op)) state.filled = null;
  // (The last search's words stay for a refine's note until a page-changing op other than describe or refine.)
  if (CHANGES.has(command.op) && command.op !== 'refine') state.landing = null;
  if (command.op === 'search' || command.op === 'refine') return true;
  if (CHANGES.has(command.op)) return false;
  return command.op === 'describe' && state.next !== null && state.next.op !== currentOp()
    && command.frame === undefined && command.frames !== true;
}

// A reply with what is added, its own symbol members (a journal mark, a describe revision) carried along.
function withFields(reply, fields) {
  const out = { ...reply, ...fields };
  for (const key of Object.getOwnPropertySymbols(reply)) {
    if (!Object.hasOwn(out, key)) Object.defineProperty(out, key, Object.getOwnPropertyDescriptor(reply, key));
  }
  return out;
}

// C4 FILTER-ELSEWHERE (src/pure/filter-elsewhere.mjs): a refine that found no such filter, said once per page (address +
// criterion + value). One bounded read-only page read, made only on this path; nothing is pressed or decided.
async function filterElsewhereNote(reply, { runtime, opSpare, now }) {
  const need = absentCriteria(reply);
  if (need.length === 0) return null;
  const address = typeof reply.page?.url === 'string' ? reply.page.url : runtime?.currentAddress?.() ?? null;
  if (typeof address !== 'string') return null;
  const fresh = need.filter(one => !state.tried.has(`${address}\u0000${one.name}\u0000${one.value}`));
  if (fresh.length === 0) return null;
  for (const one of fresh) state.tried.add(`${address}\u0000${one.name}\u0000${one.value}`);
  if (state.tried.size > 256) state.tried.delete(state.tried.values().next().value);
  const landing = state.landing;
  const searchWords = landing && landing.address === address ? [landing.query] : [];
  let read = null;
  // H9: an engine read, in APC's world (pageReadBounded), never on the agent's eval path.
  const by = typeof opSpare === 'function' && typeof runtime?.pageReadBounded === 'function' ? opSpare(1_200) : null;
  if (by !== null) {
    const answer = await runtime.pageReadBounded({ source: linksReadSource(), deadlineAtMs: Math.max(now() + 1, Math.min(by, now() + 1_000)) }).catch(() => null);
    read = answer?.result && typeof answer.result === 'object' ? answer.result : null;
  }
  const carries = (href, one) => namedFacetURLCarries(null, href, { kind: 'options', title: one.name, labels: [one.value] });
  return filterElsewhere({ criteria: fresh, address, searchWords, read, carries });
}

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * The step: `inner(marked)` runs the op itself (handle() again, with the command marked done here).
 * `deps`: { runtime, opSpare, currentOp, sleep?, now? }.
 */
export async function searchDrawnStep(command, inner, { runtime, opSpare, currentOp = () => null, sleep = pause, now = Date.now,
  keep = null } = {}) {
  // `keep(notice, query)`: the owner's say-or-not for a notice (A1 a: not when its offer drops a word the task states,
  // once per page). Silent is null; an owner that gives none says every notice, as before.
  const said = (notice, query, site = false) => { try { return keep ? keep(notice, query, { site }) : notice; } catch { return notice; } };
  // (QUERYCORRECTION: whether the notice's line is one the header read admitted as the site's OWN correction line.)
  const siteLine = (notice, facts) => !!notice && Array.isArray(facts?.state?.siteSaid) && facts.state.siteSaid.some(line => typeof line === 'string' && notice.said.includes(line.slice(0, 200)));
  const marked = { ...command, [SEARCH_DRAWN_DONE]: true };
  const canRead = typeof runtime?.noResultsLine === 'function' && typeof opSpare === 'function';
  const navigating = () => runtime?.pageRevision?.()?.navigationPending === true;
  // H15: the op's hard bound for a read: the latest moment the work after it can begin (the op's deadline less what that
  // work keeps). Without an op (or one without a limit), none.
  const hardEnd = reserveMs => { const at = currentOp()?.deadlineAtMs; return Number.isFinite(at) ? at - reserveMs : Infinity; };
  const read = (until, queries = []) => () => runtime.noResultsLine({ details: true, state: SEARCH_CORRECTION_TRIGGER, queries,
    deadlineAtMs: Math.max(now() + 1, Math.min(until, now() + READ_MS)) }).catch(() => null);
  if (command.op === 'describe') {
    const last = state.next;
    state.next = null;
    const reply = await inner(marked);
    if (!last || reply?.ok !== true || !canRead) return reply;
    // (The page the search left, or the one its navigation was still bringing.)
    const address = runtime?.currentAddress?.() ?? null;
    if (last.address === null || address !== last.address) return reply;
    const by = opSpare(READ_MS);
    if (by === null) return reply;
    const facts = await read(by, [last.query])();
    const found = searchCorrectionOf(facts?.state?.corrections, last.query);
    const notice = said(found, last.query, siteLine(found, facts));
    return notice ? withFields(reply, { searchNotice: notice }) : reply;
  }
  if (command.op === 'refine') {
    state.next = null;
    let seen = null;
    // (H15: the refine comes after this wait: the wait leaves it its floor beside the answer's reserve; each read is cut
    // only by that same bound, never by the wait's own 8 s.)
    const until = canRead ? opSpare(WAIT_MS, { reserveMs: OP_BEFORE_WORK_RESERVE_MS }) : null;
    if (until !== null) seen = await waitForDrawn({ read: read(hardEnd(OP_BEFORE_WORK_RESERVE_MS)), until, busy: navigating, sleep, now });
    const reply = await inner(marked);
    const said = seen?.state === 'blank' && reply && typeof reply === 'object' && reply.ok !== true
      ? withFields(reply, { drawn: false, undrawn: undrawnWords('refine', seen.waitedMs) }) : reply;
    const elsewhere = await filterElsewhereNote(reply, { runtime, opSpare, now });
    return elsewhere ? withFields(said, { filterElsewhere: elsewhere }) : said;
  }
  if (command.op === 'submit') {
    // A form submitted after a field was filled with words: the page's line about those words, if it draws one
    // (one bounded read; the reply is otherwise the submit's own and is never made not-done here).
    const queries = state.filled ?? [];
    state.next = null; state.filled = null;
    const reply = await inner(marked);
    if (queries.length === 0 || reply?.ok !== true || !canRead) return reply;
    const until = opSpare(READ_MS * 4);
    if (until === null) return reply;
    if (reply.navigating === true) {
      while (navigating() && now() < until) await sleep(100);
      if (navigating()) return reply;
    }
    const seen = await waitForDrawn({ read: read(Math.min(until, now() + READ_MS), queries), until: Math.min(until, now() + READ_MS), busy: () => false, sleep, now, floorMs: OP_MIN_WAIT_MS });
    let notice = null, query = queries[0];
    for (const one of queries) {
      notice = searchCorrectionOf(seen.facts?.state?.corrections, one);
      if (notice) { query = one; break; }
    }
    notice = said(notice, query, siteLine(notice, seen.facts));
    state.next = { query, op: currentOp(), address: runtime?.currentAddress?.() ?? null };
    return notice ? withFields(reply, { searchNotice: notice }) : reply;
  }
  // search
  state.next = null;
  const reply = await inner(marked);
  if (reply?.ok !== true || reply.unchanged === true || !canRead) return reply;
  const until = opSpare(WAIT_MS);
  if (until === null) return reply;
  let out = reply;
  if (reply.navigating === true) {
    while (navigating() && now() < until) await sleep(100);
    // Still on its way: the reply already says so, and the next describe reads the line.
    if (navigating()) {
      const going = runtime?.pendingAddress?.() ?? null;
      state.next = { query: command.text, op: currentOp(), address: typeof going === 'string' ? going : null };
      state.landing = { query: command.text, address: state.next.address };
      return reply;
    }
    // Arrived: the "on its way" words (navigating, and its next) give way to where it landed.
    const url = runtime?.currentAddress?.() ?? null;
    out = withFields(reply, url ? { page: { url } } : {});
    delete out.navigating;
    delete out.next;
  }
  // Reads again only while the navigation the search caused is pending or the page is an empty shell (no data-call
  // or "still busy" guess: a drawn page costs the one read).
  // (H15: each read cut only by the op's own bound, never by the wait's 8 s.)
  const seen = await waitForDrawn({ read: read(hardEnd(OP_RESERVE_MS), [command.text]), until, busy: navigating, sleep, now });
  const found = searchCorrectionOf(seen.facts?.state?.corrections, command.text);
  const notice = said(found, command.text, siteLine(found, seen.facts));
  state.next = { query: command.text, op: currentOp(), address: runtime?.currentAddress?.() ?? null };
  state.landing = { query: command.text, address: state.next.address };
  const empty = seen.state === 'blank';
  // A view the op already carries (a then taken inside the op) that predates a page drawn during the wait is taken
  // again now. (The owner's own then-view is taken by its dispatcher after this step returns: after the wait.)
  if (!empty && seen.waitedMs > 0 && out.view && typeof out.view === 'object' && typeof out.view.op === 'string') {
    const spec = typeof command.then === 'string' ? { op: command.then }
      : command.then && typeof command.then === 'object' && typeof command.then.op === 'string' ? command.then : { op: out.view.op };
    const again = await Promise.resolve().then(() => inner({ ...spec, [SEARCH_DRAWN_DONE]: true })).catch(() => null);
    const fresh = again && typeof again === 'object' ? (again.view && typeof again.view === 'object' ? again.view : { op: spec.op, ...again }) : null;
    if (fresh) out = withFields(out, { view: fresh });
  }
  return withFields(out, {
    ...(typeof seen.facts?.line === 'string' && seen.facts.line && !out.noResults ? { noResults: seen.facts.line } : {}),
    ...(notice ? { searchNotice: notice } : {}),
    // Not done: the page is still an empty shell. ok is false so that nothing counts it as a clean act or runs on it.
    ...(empty ? { ok: false, sent: true, drawn: false, undrawn: undrawnWords('search', seen.waitedMs) } : {}) });
}
