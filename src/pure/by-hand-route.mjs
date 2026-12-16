import { controlName, countedChoice, nameKey, nameKeys } from './control-name.mjs';
// C22, THE BY-HAND ROUTE (0.10.4). Pure: no page, no driver, no clock; its one import is the one name form
// (src/pure/control-name.mjs, 0.10.5), itself pure.
//
// A failed compiled command is never a reason a task is not completed: the agent has the page and can act on a control
// directly. Whenever refine (its sort too), search's place field or fill comes back NOT OK for a criterion and the engine
// SAW the control, the reply itself carries the direct route as ready calls that run as they stand:
//   - the control found, closed        -> open it (clickPhrase on its title), then the plain act;
//   - the control found, covered       -> dismiss the layer, then the plain act;
//   - the control found, option absent
//     or a control with no plain act   -> the ENGINE's own bounded read-only listing of that group (src/browser-page-filterfix.mjs
//                                          groupListingInDocument, one read inside the same op), carried in the reply with the
//                                          plain act it shows, when it shows the option;
//   - no control found                 -> the same listing (words = the criterion's); never an eval written by the model, and no
//                                          ready call is ever an eval: acts go through the engine's own acts;
//   - the control found but DISABLED   -> nothing (disabled is never available);
//   - a criterion that held / a backed absence (not_offered) -> nothing.
// The plain act: a select is `fill {label, value}`, a checkbox/toggle `check {phrase, group, checked}`, any other option
// `clickPhrase {phrase}` (with `within` only where the same words name an option of another group).
//
// WHO IS OFFERED IT (owner, 16 Nov 2026): the first and second gear (decider "chooser") never, whatever the class; a caller whose
// EFFECTIVE class (the capability session's: the declared class, lowered when the caller struggles) is light never (today's
// reply byte for byte); strong and standard the route; unknown (most real callers declare nothing) the same BOUNDED route: one
// ready plain act per criterion, the engine's own listing only when no control was found, never an invitation to script.
// Only what a reply OFFERS depends on this: no gate, admission, verification or refusal reads the class.
export function byHandOffered({ decider, callerClass, privateLane = false } = {}) {
  // (A private-lane op, an account page's or a vault's control: never offered.)
  return decider !== 'chooser' && callerClass !== 'light' && privateLane !== true;
}

// byHandRoutes({ criteria, facts }) -> [{ for, found, why?, calls: [command...] }] | null
//   criteria  the refine reply's criteria (each: name, status, reason?, why?, facet?, kind?, option?, chosen?, asked?, control?)
//   facts     the page's facts the reply was made from ({ groups: [{ title, kind, collapsed?, shown?, options: [{ label,
//             kind?, disabled?, hidden? }] }], sort?: { label, kind, options: [{ label, disabled? }] } })
export const BY_HAND_HELD = Object.freeze(['applied', 'inside', 'already_applied', 'wider']);
export const BY_HAND_MAX = 6;
export const BY_HAND_EVAL_CHARS = 1400;

const norm = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
// ONE NAME FORM (0.10.5 switch 2): an option's name and the asked option in the one name form, on both sides: sort, the
// engine's listing, a read group's option (optionOf), a candidate's option kind and the twin check (the reader's C2).
const names = (option, asked) => nameKey(asked) !== '' && nameKeys(option).includes(nameKey(asked));
// H10 (0.10.5, additive only): where no option's own text names the asked words (each site's own find, first, as
// before), the one option whose NAME before its count in words they name, unique among the options (countedChoice);
// else none.
const countedOption = (options, textOf, asked) => options[countedChoice(options.map(textOf), nameKey(asked))] ?? null;
// ONE NAME FORM (0.10.5 switch 2): a GROUP named by the agent's or the task's words (the listing's group pick, the words the
// page listing is asked for, the task's condition names) in the one TEXT form on both sides, as facetWords reads a facet
// (main's point 3): NFKC, format characters out, every space a space, a hint kept as words, lower case.
const groupWords = value => controlName(`${value ?? ''}`.normalize('NFKC')).text.toLowerCase();
const text = value => (typeof value === 'string' && value.trim() ? value.trim().slice(0, 120) : null);
const COVERED = new Set(['blocked', 'target_replaced', 'control_covered', 'input_blocked']);
const CLOSED = new Set(['closed', 'hidden']);
const NOT_A_FAILURE = new Set(['not_offered']);
// A group name the reader could not establish is never put in a call: a panel's command word read as a title ("Clear All",
// "Reset", "Apply", "Done", "Show more", "Filters"...) names no group of options.
const COMMAND_TITLE = /^(?:clear|reset|apply|done|close|cancel|show|see|view|filters?|all filters|sort|more|less|remove|update)\b/iu;
export const groupResolved = title => text(title) !== null && !COMMAND_TITLE.test(text(title));
// Controls whose plain act is not one call by the names it read: a number box, a handle, a popup.
const NO_PLAIN_ACT = new Set(['range', 'slider', 'popup']);

// The words the engine's one listing is asked for (a criterion's own words and its facet's).
const wordsOf = (...list) => [...new Set(list.map(text).filter(Boolean).map(groupWords).filter(Boolean))].slice(0, 4);

// What the listing (one engine read, `listing`: [{ group, options: [{ text, kind, on?, disabled?, shown? }] }]) shows of the
// group the criterion is about, as a route: the plain act when it shows the option (open it first when it is not shown),
// else the listing alone. `need`: the words the listing must be read for (none when it is not needed).
function listed(item, words, listing) {
  const asked = text(item.option) ?? (Array.isArray(item.chosen) ? text(item.chosen[0]) : text(item.chosen))
    ?? (Array.isArray(item.asked) ? text(item.asked[0]) : (typeof item.asked === 'string' ? text(item.asked) : null));
  if (!Array.isArray(listing)) return { found: false, need: words, calls: [] };
  const group = listing.find(one => words.some(word => groupWords(one.group).includes(word) || (groupWords(one.group).length >= 3 && word.includes(groupWords(one.group))))) ?? null;
  if (group === null) return { found: false, listing: [], calls: [] };
  const rows = (group.options ?? []).slice(0, 24);
  const option = asked === null ? null : rows.find(one => names(one.text, asked)) ?? countedOption(rows, one => one.text, asked);
  const said = { group: `${group.group}`.slice(0, 40), options: rows.map(one => ({ text: `${one.text}`.slice(0, 40), ...(one.on ? { on: true } : {}),
    ...(one.disabled ? { disabled: true } : {}), ...(one.shown === false ? { hidden: true } : {}) })) };
  if (option === null || option.disabled === true) return { found: true, listing: [said], calls: [] };
  const open = [];
  const act = group.select === true ? { op: 'fill', label: group.group, value: option.text }
    : option.kind === 'checkbox' && option.shown !== false ? { op: 'check', phrase: option.text, ...(groupResolved(group.group) ? { group: group.group } : {}) }
      : { op: 'clickPhrase', phrase: option.text };
  return { found: true, ...(option.shown === false ? { why: 'closed' } : {}), listing: [said], calls: [...open, act] };
}

// Every call is checked against the SAME reply's facts before it is offered: a phrase must be a name the read holds (an option
// of a group it read, a select's group name, the sort control or its options, a container of the inventory, or the engine's own
// listing); a call that cannot resolve is not offered, and the criterion falls to the listing.
function resolvable(facts, listing, inventory) {
  const names = new Set();
  const add = value => { const word = norm(value); if (word) names.add(word); };
  for (const group of facts?.groups ?? []) { if (groupResolved(group.title)) add(group.title); for (const option of group.options ?? []) add(option.label); }
  if (facts?.sort) { add(facts.sort.label); for (const option of facts.sort.options ?? []) add(option.label); }
  for (const group of Array.isArray(listing) ? listing : []) { if (groupResolved(group.group)) add(group.group); for (const option of group.options ?? []) add(option.text); }
  for (const one of [...(inventory?.opened ?? []), ...(inventory?.unopened ?? [])]) if (one?.shown !== false) add(one.words);
  return call => {
    if (!call || typeof call !== 'object') return false;
    if (call.op === 'dismiss') return true;
    const word = call.op === 'fill' ? call.label : call.phrase;
    return names.has(norm(word)) && (call.op !== 'fill' || names.has(norm(call.value)));
  };
}
const optionOf = (item, group) => {
  const given = text(item.option) ?? (Array.isArray(item.chosen) ? text(item.chosen[0]) : text(item.chosen))
    ?? (Array.isArray(item.asked) ? text(item.asked[0]) : text(item.asked));
  if (given === null) return null;
  const options = Array.isArray(group?.options) ? group.options : [];
  return options.find(option => names(option.label, given)) ?? countedOption(options, option => option.label, given) ?? { label: given, unread: true };
};

// SEVERAL MATCHING CANDIDATES (an ambiguous criterion): at most THREE, each as its plain act with its `within` (the group it is
// in) or its place among equals, the engine's listing after them; four or more show three and say how many more.
export const BY_HAND_CANDIDATES = 3;
function candidatesOf(item) {
  const list = Array.isArray(item.candidates) ? item.candidates : [];
  const rows = list.map(one => (typeof one === 'string' ? { option: one } : one && typeof one === 'object' ? { option: text(one.option ?? one.value), facet: text(one.facet) } : null))
    .filter(one => one && text(one.option));
  const seen = new Set();
  return rows.filter(one => { const key = `${norm(one.facet)}\u0000${norm(one.option)}`; if (seen.has(key)) return false; seen.add(key); return true; });
}
function candidateRoute(item, facts, listing) {
  const rows = candidatesOf(item);
  if (rows.length < 2) return null;
  const titles = [...new Set(rows.map(one => one.facet).filter(Boolean))];
  const words = wordsOf(...titles, text(item.facet), item.name);
  const shown = Array.isArray(listing) ? listed(item, words, listing) : { need: words, listing: [] };
  if (!Array.isArray(listing)) return { found: true, need: words, calls: [] };
  const calls = rows.slice(0, BY_HAND_CANDIDATES).map(one => {
    const group = one.facet ? (facts?.groups ?? []).find(other => norm(other.title) === norm(one.facet)) ?? null : null;
    if (group?.kind === 'select') return { op: 'fill', label: group.title, value: one.option };
    if (group?.kind === 'toggle' || (group?.options ?? []).some(option => names(option.label, one.option) && ['checkbox', 'switch'].includes(option.kind))) {
      return { op: 'check', phrase: one.option, group: group.title };
    }
    return { op: 'clickPhrase', phrase: one.option, ...(one.facet && groupResolved(one.facet) ? { within: one.facet } : {}) };
  });
  return { found: true, checked: true, why: 'candidates', ...(rows.length > BY_HAND_CANDIDATES ? { more: rows.length - BY_HAND_CANDIDATES } : {}),
    ...(shown.listing?.length ? { listing: shown.listing } : {}), calls };
}

function filterRoute(item, facts, listing) {
  if (item.status === 'ambiguous') return candidateRoute(item, facts, listing);
  const title = text(item.facet);
  const group = title === null ? null : (facts?.groups ?? []).find(one => norm(one.title) === norm(title)) ?? null;
  if (group === null) return listed(item, wordsOf(title, item.name), listing);
  if (NO_PLAIN_ACT.has(group.kind) || item.why === 'disabled') {
    return item.why === 'disabled' ? null : listed(item, wordsOf(group.title), listing);
  }
  const option = optionOf(item, group);
  if (option === null || option.unread === true || option.label === undefined) return listed(item, wordsOf(group.title), listing);
  if (option.disabled === true) return null;
  const named = groupResolved(group.title);
  // (An unresolved group name: the phrase alone; a select, which needs its name, and opening by the name, are the listing's.)
  if (!named && group.kind === 'select') return listed(item, wordsOf(item.name), listing);
  // A closed group is not opened by its title (a name the page may not hold as a clickable control): clickPhrase reaches the option
  // inside a shut section and shows it itself (the owner's own hint on such a miss: `clickPhrase "<option>" first: it shows it`).
  const shut = group.collapsed === true || group.shown === false || CLOSED.has(item.why) || item.panelClosed === true;
  const open = [];
  const cover = COVERED.has(item.why) || COVERED.has(item.reason) ? [{ op: 'dismiss' }] : [];
  // (A twin: another group's option that these same words name, so the phrase alone would reach it too.)
  const twin = (facts?.groups ?? []).some(other => other !== group && (other.options ?? []).some(one => names(one.label, option.label)));
  let act;
  if (shut && group.kind !== 'select') act = { op: 'clickPhrase', phrase: option.label, ...(twin && named ? { within: group.title } : {}) };
  else if (group.kind === 'select') act = { op: 'fill', label: group.title, value: option.label };
  else if (group.kind === 'toggle' || ['checkbox', 'switch'].includes(option.kind)) {
    act = { op: 'check', phrase: option.label, ...(named ? { group: group.title } : {}), ...(item.asked === false ? { checked: false } : {}) };
  } else act = { op: 'clickPhrase', phrase: option.label, ...(twin && named ? { within: group.title } : {}) };
  return { found: true, ...(shut ? { why: 'closed' } : cover.length ? { why: 'covered' } : {}), calls: [...cover, ...open, act] };
}

function sortRoute(item, facts, listing) {
  if (item.status === 'ambiguous') {
    const rows = candidatesOf(item);
    if (rows.length < 2) return null;
    const sort = facts?.sort ?? null;
    const open = sort && text(sort.label) && !['select', 'links'].includes(sort.kind) ? [{ op: 'clickPhrase', phrase: sort.label }] : [];
    const act = one => (sort?.kind === 'select' ? { op: 'fill', label: sort.label, value: one.option } : { op: 'clickPhrase', phrase: one.option });
    return { found: true, checked: true, why: 'candidates', ...(rows.length > BY_HAND_CANDIDATES ? { more: rows.length - BY_HAND_CANDIDATES } : {}),
      calls: [...open, ...rows.slice(0, BY_HAND_CANDIDATES).map(act)] };
  }
  const sort = facts?.sort ?? null;
  if (sort === null || !text(sort.label)) return listed(item, wordsOf('sort', 'order by'), listing);
  const asked = text(item.option) ?? text(item.asked);
  const option = asked === null ? null : (sort.options ?? []).find(one => names(one.label, asked))
    ?? countedOption(sort.options ?? [], one => one.label, asked);
  if (option === null) return listed(item, wordsOf(sort.label, 'sort'), listing);
  if (option.disabled === true) return null;
  const cover = COVERED.has(item.why) || COVERED.has(item.reason) ? [{ op: 'dismiss' }] : [];
  if (sort.kind === 'select') return { found: true, calls: [...cover, { op: 'fill', label: sort.label, value: option.label }] };
  if (sort.kind === 'links') return { found: true, calls: [...cover, { op: 'clickPhrase', phrase: option.label }] };
  return { found: true, why: 'closed', calls: [...cover, { op: 'clickPhrase', phrase: sort.label }, { op: 'clickPhrase', phrase: option.label }] };
}

// `absent`: a not-ok reply also routes a criterion the page was said not to offer (the one read-only eval: the look may
// have missed it; the agent reads the page itself). A reply that is ok never calls this.
export function byHandRoutes({ criteria, facts, absent = false, listing, inventory } = {}) {
  const out = [];
  for (const item of Array.isArray(criteria) ? criteria : []) {
    if (!item || typeof item !== 'object' || BY_HAND_HELD.includes(item.status) || (NOT_A_FAILURE.has(item.reason) && absent !== true) || out.length >= BY_HAND_MAX) continue;
    let route = null;
    try { route = item.name === 'sort' ? sortRoute(item, facts, listing) : filterRoute(item, facts, listing); } catch { route = null; }
    if (route === null) continue;
    let calls = route.calls.filter(Boolean);
    if (calls.length > 0 && route.checked !== true && !calls.every(resolvable(facts, listing, inventory))) {
      // (a call that cannot resolve on this page is not offered: the criterion falls to the listing)
      const again = listing === undefined ? { found: route.found, calls: [], need: [item.name] } : listed(item, wordsOf(item.facet, item.name), listing);
      route = { ...again, found: again.found ?? route.found }; calls = route.calls.filter(Boolean);
    }
    if (calls.length === 0 && !(route.listing?.length > 0) && !(listing !== undefined && route.found === false)) continue;
    // (found:false with no calls and nothing listed never ships bare: the listing ran and found nothing, and the block says so.)
    out.push({ for: `${item.name}`.slice(0, 80), found: route.found, ...(route.why ? { why: route.why } : {}), ...(route.more ? { more: route.more } : {}),
      ...(calls.length === 0 && !(route.listing?.length > 0) ? { looked: 'nothing' } : {}),
      ...(route.listing?.length ? { listing: route.listing } : {}), calls });
  }
  return out.length > 0 ? out : null;
}

// The words the engine must list in ONE read for this reply (empty: nothing to read). Same inputs as byHandRoutes.
export function byHandNeeds({ criteria, facts, absent = false } = {}) {
  const words = [];
  for (const item of Array.isArray(criteria) ? criteria : []) {
    if (!item || typeof item !== 'object' || BY_HAND_HELD.includes(item.status) || (NOT_A_FAILURE.has(item.reason) && absent !== true)) continue;
    let route = null;
    try { route = item.name === 'sort' ? sortRoute(item, facts, undefined) : filterRoute(item, facts, undefined); } catch { route = null; }
    if (route?.need) words.push(...route.need);
  }
  return [...new Set(words)].slice(0, 6);
}

// fill: `command` { label, value }, `reply` fill's not-ok answer, `listing` the engine's one read of the group (or undefined).
// The control found: the plain act is a click on it (opens a select, focuses a box) and, when the listing shows the value
// as an option, the plain act that sets it; the control not found: the listing alone (and that act when it shows it).
export function byHandForFill({ command, reply, listing } = {}) {
  if (!reply || reply.ok !== false || !command || typeof command.label !== 'string' || typeof command.value !== 'string') return null;
  if (reply.disabled === true || reply.reason === 'disabled' || /disabled/u.test(`${reply.why ?? ''}`)) return null;
  const found = reply.matched !== 0 && reply.found !== false && !reply.available && !(reply.candidates?.length > 0);
  const item = { name: command.label, asked: command.value };
  const shown = listed(item, wordsOf(command.label), listing ?? []);
  const calls = [...(found ? [{ op: 'clickPhrase', phrase: command.label }] : []), ...shown.calls.filter(call => call.op !== 'clickPhrase' || call.phrase !== command.label)];
  if (calls.length === 0 && !(shown.listing?.length > 0) && !found) return null;
  return [{ for: command.label.slice(0, 80), found, ...(shown.listing?.length ? { listing: shown.listing } : {}), calls }];
}
export const byHandFillWords = command => wordsOf(command?.label);

// search's place field: the engine found the place field (`step.label`) but the value did not take (or was not put).
export function byHandForSearchPlace({ step, searchLabel, listing } = {}) {
  if (!step || typeof step !== 'object') return null;
  if (step.act === 'fill' && text(step.label) !== null) {
    const fill = { op: 'fill', label: step.label, ...(step.group ? { group: step.group } : {}), value: step.value };
    const calls = [fill, text(searchLabel) ? { op: 'press', key: 'Enter', label: searchLabel } : { op: 'press', key: 'Enter' }];
    return [{ for: `place ${step.label}`.slice(0, 80), found: true, calls }];
  }
  const shown = listed({ name: 'place', asked: null }, wordsOf('place', 'city', 'zip', 'near', 'where'), listing ?? []);
  return shown.listing?.length ? [{ for: 'place', found: false, listing: shown.listing, calls: [] }] : null;
}
export const byHandPlaceWords = () => wordsOf('place', 'city', 'zip', 'near', 'where');

// How the reply says it (one line per criterion; the calls as JSON so they run as they stand).
export function byHandLines(routes) {
  if (!Array.isArray(routes)) return [];
  const lines = ['by hand (the ready calls run as they stand; a failed compiled command never ends the task):'];
  for (const route of routes.slice(0, BY_HAND_MAX)) {
    const kind = route.applied ? `the page changed as asked; verdict unconfirmed; no by-hand press offered (one would toggle it off)` : route.why === 'candidates' ? `several match${route.more ? ` (${route.more} more not shown)` : ''}; run the one you mean` : route.calls.length === 0 ? (route.found ? 'the page offers' : 'no control found')
      : route.why === 'closed' ? 'open it, then act' : route.why === 'covered' ? 'dismiss the layer, then act' : 'act on the control';
    const seen = (route.listing ?? []).map(one => `${JSON.stringify(one.group)}: ${one.options.slice(0, 12).map(option => `${option.on ? '[x] ' : ''}${option.text}${option.disabled ? ' (disabled)' : ''}${option.hidden ? ' (closed)' : ''}`).join(' | ')}`).join('; ');
    lines.push(`- ${JSON.stringify(route.for)} (${kind})${route.calls.length ? `: ${route.calls.map(call => JSON.stringify(call)).join(route.why === 'candidates' ? ' | ' : ' ')}` : ''}${seen ? ` — ${seen}` : route.calls.length === 0 ? ' — the engine looked at the page by those words and found nothing' : ''}`);
  }
  return lines;
}

// THE HAND-UP (gear 1 and 2 -> the agent). The lower gears run nothing new and their replies are today's; the owner only NOTES,
// for each criterion of their not-ok refine that is a condition of the task, what the route needs (the criterion's own outcome).
// At the hand-up the drive asks the owner ONCE (one bounded `taskReport {byHand:true}`, counted) and puts the lines in the agent's
// first message. A not-ok that is not a task condition is information only: it is never noted.
const HOLD_KEYS = ['name', 'asked', 'status', 'reason', 'why', 'facet', 'kind', 'option', 'chosen', 'candidates', 'control', 'panelClosed'];
export const BY_HAND_HOLD_MAX = 6;
/** The task conditions' own names (and facets), as the hand-up matches them; sort conditions match the criterion named sort. */
export function byHandIsCondition(item, conditions) {
  if (!item || typeof item !== 'object' || !Array.isArray(conditions)) return false;
  return conditions.some(condition => condition && typeof condition === 'object'
    && ((condition.kind === 'sort' && groupWords(item.name) === 'sort')
      || (text(condition.name) && groupWords(condition.name) === groupWords(item.name))
      || (text(item.facet) && [condition.name, condition.facet].some(value => text(value) && groupWords(value) === groupWords(item.facet)))));
}
/** The criteria of a not-ok refine reply the hand-up keeps: not held, a task condition, bounded to what the route reads. */
export function byHandHoldOf(criteria, conditions) {
  const out = [];
  for (const item of Array.isArray(criteria) ? criteria : []) {
    if (!item || typeof item !== 'object' || BY_HAND_HELD.includes(item.status) || item.why === 'disabled' || !byHandIsCondition(item, conditions)) continue;
    const kept = {};
    for (const key of HOLD_KEYS) if (item[key] !== undefined && JSON.stringify(item[key]).length <= 600) kept[key] = item[key];
    out.push(kept);
    if (out.length >= BY_HAND_HOLD_MAX) break;
  }
  return out;
}

// A criterion the reply's OWN effect says the page did (the results count moved and the effect is attributable to the control)
// gets NO route: the verdict said failed after a results reload, and a by-hand press would toggle it off. The block says so in
// words, and nothing is counted as offered.
export function byHandAttributed(reply) {
  const effect = reply?.effect, before = reply?.results?.before, after = reply?.results?.after;
  const moved = Boolean(before && after) && (before.count !== after.count || (before.says !== undefined && before.says !== after.says));
  // THE PAGE CHANGED AS ASKED: the address gained a query key (the effect reads `elsewhere.address: query`, or says url_changed), or
  // the results count moved with the effect attributable to the control, in the SAME act.
  const addressGained = effect?.elsewhere?.address === 'query' || effect?.why === 'url_changed';
  return addressGained || (effect?.attributable === true && moved);
}
export function byHandAppliedRoutes(criteria) {
  const out = [];
  for (const item of Array.isArray(criteria) ? criteria : []) {
    if (!item || typeof item !== 'object' || BY_HAND_HELD.includes(item.status) || item.why === 'disabled') continue;
    out.push({ for: `${item.name}`.slice(0, 80), found: true, applied: 'by_effect', calls: [] });
    if (out.length >= BY_HAND_MAX) break;
  }
  return out.length > 0 ? out : null;
}

// WHICH criteria the page's change belongs to (per criterion, not per reply): with one not-held criterion it is that one; with
// several, the ones whose own outcome shows the page moved for them (results counted/listed/addressed, or `results_moved`). A
// criterion with no such sign of its own keeps its route.
export function byHandAppliedNames(criteria) {
  const open = (Array.isArray(criteria) ? criteria : []).filter(item => item && typeof item === 'object' && !BY_HAND_HELD.includes(item.status) && item.why !== 'disabled');
  const own = item => item.reason === 'results_moved' || (Array.isArray(item.by) && item.by.some(kind => ['count', 'list', 'address'].includes(kind)));
  return new Set((open.length === 1 ? open : open.filter(own)).map(item => item.name));
}
