// What a refine reply's top-level `ok` says (15 Nov 2026). Pure: no page, no driver, no imports.
//
// ok: every criterion the page offers was applied, and each one it does not offer is named as such. Precisely, ok is
// true when at least one criterion holds, nothing set before refine was lost, and every criterion that does not hold
// ended as "the page does not offer it" (`not_offered` or `not_found`) after a look the reply itself shows was whole
// (`offerSearchedOut` below). Not ok stays for anything the page offers that did not apply (selected but not applied,
// not applied, no change, dropped after applying, ambiguous, outside the request, blocked by a layer…), for an absence a
// stopped look cannot back (the discovery of the page's closed panels ended early with a panel left that could hold
// it), and for a call that held nothing: "nothing to do here" is an honest answer, never a success.
//
// refineContract({ criteria, inventory, lost }) → { ok, notOffered?, unchecked? }
//   criteria    the reply's criteria, each with its `status` and, when it does not hold, its `reason`
//   inventory   the reply's inventory (its discovery of the page's closed panels)
//   lost        what was set before refine and a navigation lost
//   notOffered  [{ name, asked, offers? }]: each criterion the page does not offer, whatever ok is, with what the page
//               does offer in its place when the reply knows it (the facet's options, the page's facets, the sort's orders)
//   unchecked   [{ name, why }]: each criterion said absent whose absence the look cannot back, and why
// `held` ({count, of}) is the reply's own and is not touched here: a not-offered criterion never counts as held.
// candidate c: 'wider' held as item 12 (refine-toggle) counted it toward ok before this function existed.
export const REFINE_HELD = Object.freeze(['applied', 'inside', 'already_applied', 'wider']);

const ABSENT = new Set(['not_offered', 'not_found']);
// Discovery ended because nothing was left to open (or nothing had to be), or on a budget (opens, time, the op's own
// time, a responsive panel already spent): each is a whole look only when no panel that could hold the criterion is left.
const ENDED = new Set(['not_needed', 'no_actionable_container', 'open_limit', 'time_limit', 'deadline', 'responsive_limit']);
// (Any other end — a press that missed, a stalled page, the call ended, an end not known here — is never a whole look.)

const clip = (text, length = 60) => `${text ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, length);
const SORT_WORDS = /\b(?:sort|order)/iu;

// A panel left unopened that could hold the criterion: shown (a hidden one is no press's) and of a kind that can hold
// it — a sort control holds no filter facet; a sort is held by a sort control, a whole-panel or "more" reveal, or a
// container whose words say sort or order (a plain accordion of the page's filters holds no sort).
// `unopened` is the producer's own record of the current document's containers whose contents no read covered. Having
// opened a container of the same key and kind earlier (on an older document, or opened but never read) is no proof of
// what it holds now, nor of the children inside it: it never takes a container out of this list.
function couldHold(container, criterion) {
  if (!container || typeof container !== 'object' || container.shown === false) return false;
  if (criterion.name === 'sort') return ['sort', 'panel', 'more'].includes(container.kind) || SORT_WORDS.test(`${container.words ?? ''}`);
  return container.kind !== 'sort';
}

// Why an absent criterion's absence is not backed, or null when the reply shows the look was whole.
function offerSearchedOut(criterion, inventory) {
  if (criterion.sees?.drawn === false) return 'page_not_drawn';
  if (criterion.optionScan?.exhaustive === false) return 'options_read_in_part';
  if (criterion.name === 'sort' && criterion.why === 'no sort control') {
    // (A sort no control was recognised for: absent only when nothing shown on the page says sort.)
    if (!Array.isArray(criterion.sortWords)) return 'sort_words_unread';
    if (criterion.sortWords.length > 0) return 'sort_words_shown';
  }
  if (!inventory || typeof inventory !== 'object') return 'no_inventory';
  if (inventory.complete === true) return null;
  const discovery = inventory.discovery;
  if (discovery?.scan?.complete !== true || discovery.scan.exhaustive !== true) return 'page_read_in_part';
  if (!ENDED.has(discovery.stop)) return typeof discovery.stop === 'string' && /^[a-z_]{1,40}$/u.test(discovery.stop) ? discovery.stop : 'discovery_stopped';
  const left = (Array.isArray(inventory.unopened) ? inventory.unopened : []).filter(one => couldHold(one, criterion));
  return left.length > 0 ? (discovery.stop === 'no_actionable_container' || discovery.stop === 'not_needed' ? 'panels_unopened' : discovery.stop) : null;
}

// What the page offers in the criterion's place, when the reply knows it.
function offersOf(criterion) {
  const list = [criterion.options, criterion.available].find(one => Array.isArray(one) && one.some(item => typeof item === 'string' && item.trim()));
  return list ? list.filter(item => typeof item === 'string' && item.trim()).slice(0, 12).map(item => clip(item)) : null;
}

// Whether one criterion's absence is unchecked (refine-reopen r1, B1): the same per-criterion judgement refineContract
// makes, for the producer to mark each criterion by its own place (never by its name: two asked filters can read as
// one name). Returns why, or null (held, not an absence, or an absence the look backs).
export function refineAbsenceUnchecked(criterion, inventory) {
  if (!criterion || typeof criterion !== 'object' || REFINE_HELD.includes(criterion.status) || !ABSENT.has(criterion.reason)) return null;
  return offerSearchedOut(criterion, inventory);
}

// The ready call for what the look could not check (15 Nov 2026, item refine-reopen; identity by place since r1, B1):
// when something held and some criteria say `unchecked`, refine again with exactly those, each as it was asked — what
// held stays applied, so the whole command is never repeated, and nothing held is ever repeated.
// refineReadyCall({ criteria, asked, sort }) → { op: 'refine', filters?, sort? } | null
//   criteria  the reply's criteria in refine's order: one per asked filter, in the order asked, then the sort when one
//             was asked; an unchecked one carries `unchecked` (why), as refineOnPage marks it
//   asked     [{ key, value }]: the filters as asked, in order (the caller's own key and value)
//   sort      the sort as asked
// null when nothing held, nothing is unchecked, or the criteria do not line up one by one with what was asked (then no
// call is guessed).
export function refineReadyCall({ criteria, asked, sort } = {}) {
  const all = Array.isArray(criteria) ? criteria : [];
  const filters = Array.isArray(asked) ? asked : [];
  const sorted = typeof sort === 'string' && sort.trim() !== '';
  if (all.length !== filters.length + (sorted ? 1 : 0) || !all.every(one => one && typeof one === 'object')
    || !filters.every(one => one && typeof one.key === 'string')) return null;
  if (!all.some(one => REFINE_HELD.includes(one.status))) return null;
  const again = {};
  let sortAgain = null;
  all.forEach((criterion, at) => {
    if (typeof criterion.unchecked !== 'string' || REFINE_HELD.includes(criterion.status)) return;
    if (at < filters.length) again[filters[at].key] = filters[at].value;
    else sortAgain = sort;
  });
  if (Object.keys(again).length === 0 && sortAgain === null) return null;
  return { op: 'refine', ...(Object.keys(again).length > 0 ? { filters: again } : {}), ...(sortAgain !== null ? { sort: sortAgain } : {}) };
}

export function refineContract({ criteria, inventory, lost } = {}) {
  const all = Array.isArray(criteria) ? criteria.filter(one => one && typeof one === 'object') : [];
  const gone = Array.isArray(lost) ? lost : [];
  const notOffered = [];
  const unchecked = [];
  let held = 0, failed = 0;
  for (const criterion of all) {
    if (REFINE_HELD.includes(criterion.status)) { held += 1; continue; }
    if (!ABSENT.has(criterion.reason)) { failed += 1; continue; }
    const why = offerSearchedOut(criterion, inventory);
    if (why !== null) { unchecked.push({ name: clip(criterion.name, 80), why }); continue; }
    const offers = offersOf(criterion);
    notOffered.push({ name: clip(criterion.name, 80), ...(criterion.asked !== undefined ? { asked: criterion.asked } : {}), ...(offers ? { offers } : {}) });
  }
  const ok = all.length > 0 && all.length === (Array.isArray(criteria) ? criteria.length : 0)
    && held > 0 && failed === 0 && unchecked.length === 0 && gone.length === 0;
  return { ok, ...(notOffered.length > 0 ? { notOffered: notOffered.slice(0, 13) } : {}), ...(unchecked.length > 0 ? { unchecked: unchecked.slice(0, 13) } : {}) };
}
