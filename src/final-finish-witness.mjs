// Fresh finish observations only. This module never reads or acts on a page.
// The owner supplies one isolated snapshot and both sides of its custody stamp.
import { sameRangeFilterIntent } from './final-finish-range-intent.mjs';
import { refineCriteria, planCriterion, chooseSort, sortSense, sortWanted, facetNameMayScore, optionOpposes } from './browser-page-facets.mjs';
import { sortOptionNamed } from './pure/task-page-conditions.mjs';
import { byHandRoutes } from './pure/by-hand-route.mjs';
import { UNITS, COLORS } from './task-lexicon.mjs';
import { isPlaceField } from './pure/task-place.mjs';
import { isWallTitle, classifyWallText } from './browser-kernel-wall-vocabulary.mjs';

const norm = value => typeof value === 'string' ? value.normalize('NFKC').trim().toLowerCase().replace(/\s+/gu, ' ') : '';
// A want as its meaning, not its spelling: words in one letter case, spacing and Unicode form, a record's keys in one
// order. Numbers, yes/no and the order of several words are kept.
// (C: and its punctuation: "NIKE." is "Nike".)
const spelled = value => typeof value === 'string' ? norm(value).replace(/[^\p{L}\p{N}]+/gu, ' ').trim() : Array.isArray(value) ? value.map(spelled)
  : value !== null && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(name => [name, spelled(value[name])])) : value;
// ('page': a task phrase equal to one option the current page offers; src/final-finish-page-seeds.mjs)
const sources = new Set(['applied-refine', 'compiled', 'caller', 'page']);
const conditionKeys = new Set(['kind', 'name', 'want', 'source', 'facet', 'labels', 'strength', 'words', 'span', 'rule', 'said', 'conflict', 'failedBefore', 'appliedByEffect']);
// FINISH PART 2: a range's own qualifiers (its unit, a strict bound): the range witness weighs them; any other kind
// that carries one stays unknown, as before.
const rangeKeys = new Set(['unit', 'exclusive']);
const own = (value, key) => value != null && Object.hasOwn(value, key);
// The complete isolated producer projects form/formHere for form-owned groups
// and native selects, even when a rejected send removes submit descriptors.
// Unrelated typed text is a navigation-loss warning, not a control-state veto.
const unsentForm = (facts, raw) => facts.unsent > 0 && (own(raw, 'form') || own(raw, 'formHere'));
const unknown = (condition, reason) => ({ status: 'unknown', reason, condition });
const draft = value => value?.staged === true || value?.pending === true || value?.commitHeld === true
  || value?.inDialog === true || value?.inSendForm === true || own(value, 'formSubmitFallback')
  || own(value, 'submitAt') || own(value, 'formSubmitAt');
const unavailable = value => !value || value.disabled === true || value.hidden === true || value.shown === false
  || value.collapsed === true || value.stateless === true || value.indeterminate === true || draft(value);
const incomplete = value => value?.identityComplete === false || value?.currentComplete === false
  || value?.optionScan?.exhaustive === false || value?.more > 0 || value?.beyond === true || value?.item === true;

function bound(before, after, facts) {
  if (!before || !after || before.pending !== false || after.pending !== false) return false;
  for (const key of ['taskEpoch', 'pageId', 'documentGeneration', 'committedDocumentId', 'navigationEpoch', 'address']) {
    if (before[key] === undefined || before[key] === null || before[key] === '' || before[key] !== after[key]) return false;
  }
  return typeof before.address === 'string' && facts?.url === before.address;
}
function complete(facts) {
  const scan = facts?.inventory?.scan;
  return facts?.schema === 'apc-facets-page.v1' && facts.complete === true && facts.inventory?.complete === true
    && scan?.complete !== false && scan?.exhaustive !== false && !['dialog', 'modal', 'unknown'].includes(scan?.scope);
}
function validCondition(condition) {
  if (!condition || !sources.has(condition.source) || !norm(condition.name)
    || Object.keys(condition).some(key => !conditionKeys.has(key) && !(condition.kind === 'range' && rangeKeys.has(key)))
    || condition.strength === 'proposed' || condition.conflict === true) return false;
  return ['facet', 'toggle', 'sort', 'date', 'range', 'location', 'count', 'words'].includes(condition.kind);
}
function sanePlan(mapped) {
  const plan = mapped?.plan;
  return mapped?.status === 'mapped' && plan && !plan.need && !plan.missing && !plan.nearest
    && !(plan.ambiguous?.length) && !(plan.loose?.length);
}
const positive = (condition, status, command) => ({ status, reason: status === 'held' ? 'committed_control' : 'committed_control_mismatch',
  condition, ...(status === 'actionable' ? { command } : {}) });

// Hidden options are offers, not state. Only the isolated reader may attach
// a complete, visible committed-state declaration with an enabled disclosure.
// This exception can prove mismatch only; it never asserts hidden state held.
function qualifiedOptionProof(facts, raw) {
  const proof = raw?.finishOptionWitness, options = raw?.options;
  if (proof?.schema !== 'apc-option-state-witness.v1' || proof.complete !== true
    || !['header', 'chips'].includes(proof.source) || proof.groupTitle !== raw.title
    || typeof proof.ownerNodeId !== 'string' || !proof.ownerNodeId
    || typeof proof.disclosureNodeId !== 'string' || !proof.disclosureNodeId
    || proof.disclosureEnabled !== true || proof.formOwned !== false
    || own(raw, 'form') || own(raw, 'formHere') || draft(raw)
    || raw.disabled === true || raw.stateless === true || raw.indeterminate === true || incomplete(raw)
    || !Array.isArray(options) || options.length === 0 || options.length > 150
    || !Array.isArray(proof.options) || proof.options.length !== options.length
    || !Array.isArray(proof.selectedLabels) || proof.selectedLabels.length > options.length
    || (facts.groups ?? []).filter(group => norm(group.title) === norm(raw.title)).length !== 1) return null;
  const ids = new Set(), labels = new Set();
  for (let i = 0; i < options.length; i++) {
    const option = options[i], read = proof.options[i];
    if (typeof option.nodeId !== 'string' || !option.nodeId || ids.has(option.nodeId)
      || !norm(option.label) || labels.has(norm(option.label)) || read?.nodeId !== option.nodeId
      || read.label !== option.label || read.enabled !== true || read.reachable !== true
      || unavailable({ ...option, hidden: false, shown: true, collapsed: false })
      || (own(option, 'checked') && typeof option.checked !== 'boolean')) return null;
    ids.add(option.nodeId); labels.add(norm(option.label));
  }
  const selected = new Set();
  for (const label of proof.selectedLabels) {
    if (typeof label !== 'string' || !options.some(option => option.label === label) || selected.has(label)) return null;
    selected.add(label);
  }
  // A positive hidden selection that contradicts the visible declaration is
  // uncertainty, never permission to prefer one source over another.
  if (options.some(option => option.checked === true && !selected.has(option.label))) return null;
  return selected;
}

// Every group title and option label the mapper could score, with the count it reads beside an option's label.
const pageLabels = facts => (facts?.groups ?? []).flatMap(group => [group?.title,
  ...[...(Array.isArray(group?.options) ? group.options : []), ...(Array.isArray(group?.select?.options) ? group.select.options : [])]
    .map(option => Number.isFinite(option?.count) ? `${option.label} (${option.count})` : option?.label)]);
// STATED OPTION (main 16 Nov; corrected after the non-author review of 51b1a5afb): for a condition the agent stated or the
// caller declared, the option check is held to what that statement names.
// (a) The GROUP names the condition: its title equals the name; or its LAST words are the name ("Shoe Size", "Customer
//     Rating", "Shop by Brand", "Item Condition"); or its FIRST words are the name followed only by name, family, type or
//     group ("Brand Name", "Color Family"); or it joins the name with another by "&" or "/" ("Brands & Designers",
//     "Gender/Age"). Compared after case, spacing, punctuation, a plural (-s, -es, -ies) and "colour". Exactly one group of
//     the page may name it ("Band Color" beside "Dial Color" is neither's): an equal title first. "Brand new", "Price drop",
//     "Color options for case" and "Featured" do not name it. A yes/no condition: also an option label that equals or
//     STARTS with the name ("Free Shipping on orders $35+", "In Stock Only"). True synonyms (Designer, Manufacturer for
//     Brand; "Sold by") stay silent.
// (b) Never an option that is the want's opposite: the refine matcher's own rule (optionOpposes, unchanged), and, local to
//     this check, a want and a label that differ only by hide/show, in stock/out of stock, include/exclude, with/without.
// (c) Held where the page names the want for itself: a segment of its trail that equals or BEGINS with the want (WITNESSJOINS
//     F1: never the want inside a longer segment, "Non-Fiction"; nameNamesWant below); or its main heading when the heading BEGINS with the want
//     (never a number, never a "Results for ..." heading, never a heading that turns away from it: "Nike alternatives", "Nike not included", and
//     never a colour word, which a heading uses as an adjective: "Black Friday deals"). A yes/no condition: the trail only.
//     The heading is the final-finish census's (one walk, open shadow roots included); the read's own `pageNames` gives the
//     trail (and a heading where no census heading was read).
const singular = word => word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y`
  : word.length > 4 && /(?:s|x|z|ch|sh)es$/u.test(word) ? word.slice(0, -2)
    : word.length > 3 && word.endsWith('s') && !word.endsWith('ss') ? word.slice(0, -1) : word;
// (An option's count decoration is no part of its name: "Other (12)", "Nike (1K+)".)
const nameWords = value => norm(typeof value === 'string' ? value : '').replace(/\s*[([]\s*[\d.,]+\s*[km]?\+?\s*[)\]]\s*$/u, '')
  .replace(/colour/gu, 'color').replace(/[^\p{L}\p{N}&/]+/gu, ' ').trim().split(/\s+/u).filter(Boolean).map(singular);
const nameKey = value => nameWords(value).filter(word => !['&', '/'].includes(word)).join(' ');
const NAMING_TAIL = new Set(['name', 'family', 'type', 'group']);
function titleNames(title, name) {
  const want = nameKey(name).split(' ').filter(Boolean), words = nameKey(title).split(' ').filter(Boolean);
  if (!want.length || !words.length) return null;
  const same = (a, b) => a.length === b.length && a.every((word, at) => word === b[at]);
  if (same(words, want)) return 'equal';
  if (words.length > want.length && same(words.slice(-want.length), want)) return 'last';
  if (words.length === want.length + 1 && same(words.slice(0, want.length), want) && NAMING_TAIL.has(words.at(-1))) return 'first';
  const parts = `${title ?? ''}`.split(/[&/]/u).map(nameKey).filter(Boolean);
  if (parts.length > 1 && parts.some(part => part === want.join(' '))) return 'joined';
  return null;
}
const labelStartsWithName = (label, name) => { const a = nameKey(label), b = nameKey(name); return !!b && (a === b || a.startsWith(`${b} `)); };
const OPPOSITE_PAIRS = [['hide', 'show'], ['in stock', 'out of stock'], ['include', 'exclude'], ['with', 'without']];
function localOpposite(want, label) {
  const a = ` ${nameKey(want)} `, b = ` ${nameKey(label)} `;
  if (a.trim() === '' || a === b) return false;
  return OPPOSITE_PAIRS.some(([x, y]) => [[x, y], [y, x]].some(([from, to]) => a.includes(` ${from} `) && a.replace(` ${from} `, ` ${to} `) === b));
}
const AWAY = new Set(['alternative', 'v', 'vs', 'versu', 'versus', 'competitor', 'similar', 'like', 'dupe', 'instead', 'replacement', 'compatible', 'knockoff', 'clone',
  // (WITNESSJOINS F1: a word after the want that says it is NOT there: "Nike not included", "Fiction excluded".)
  'not', 'without', 'except', 'excluding', 'excluded', 'exclude']);
// (WITNESSJOINS F1, correction round: a word after the want that may turn it either way, "Gluten Free" or "Nike Free Run",
// "Leather out of stock" or "Nike Outdoor": the page's own name is then no proof either way, and the check says nothing.
// A word after the want is otherwise no negation of it: "Nike No Show Socks" is a Nike page.)
const UNSURE_NEXT = new Set(['non', 'free', 'out', 'anti', 'less', 'minu']);
// (Like a colour word in a heading, a state word that leads a longer name is an adjective of something else: "New Balance",
// "Used Car Deals". The name "New" alone still names it.)
const HEADING_ADJECTIVE = new Set(['new', 'used', 'refurbished', 'renewed', 'sale', 'clearance', 'free']);
// WITNESSJOINS F1 (16 Nov; correction round after the non-author review): one NAME of the page (a trail segment, or the main
// heading) names the want when it EQUALS it, or BEGINS with it and goes on with a word that does not turn it away: "Fiction
// Books", "Fiction & Literature", "Nike Running Shoes", "Pet Friendly Hotels", "Women's" (a possessive folded). The want
// inside a longer name never does: no opposite begins with its want ("Non-Fiction", "Like New", "No Pets Allowed",
// "Non-Smoking Rooms"). Answers 'held', 'unsure' (the next word may turn it: say nothing) or null.
const possessiveFolded = text => `${text ?? ''}`.replace(/(\p{L})['’]s(?![\p{L}\p{N}])/gu, '$1');
function nameNamesWant(name, want, { heading = false } = {}) {
  const words = nameKey(possessiveFolded(name));
  if (!words) return null;
  const single = !want.includes(' '), colour = single && COLORS.includes(want);
  if (words === want) return heading && colour ? null : 'held';
  if (!words.startsWith(`${want} `) || /^\d+(?: \d+)*$/u.test(want)) return null;
  const next = words.slice(want.length).trim().split(' ')[0] ?? '';
  if (AWAY.has(next) || (single && HEADING_ADJECTIVE.has(want))) return null;
  if (UNSURE_NEXT.has(next)) return 'unsure';
  // (A colour leading a longer name: "Black Friday deals" in a heading is no colour, as before; a trail's "Black Dresses"
  // may be either: nothing is said.)
  if (colour) return heading ? null : 'unsure';
  return 'held';
}
// (The reader joins the breadcrumb's items with " > "; the other common marks are read the same way, and a slash inside
// one item ("Books / Fiction") separates names too.)
const trailSegments = trail => trail.split(/\s*[>›»/]\s*/u).filter(segment => nameKey(segment));
function pageNamesWant(facts, condition) {
  const census = facts?.finishControlInventory, own = facts?.pageNames;
  const heading = typeof census?.heading === 'string' && census.heading.trim() ? census.heading : typeof own?.heading === 'string' ? own.heading : '';
  const trail = typeof own?.trail === 'string' ? own.trail : '';
  const want = typeof condition.want === 'string' ? nameKey(condition.want) : condition.want === true ? nameKey(condition.name) : '';
  if (!want) return null;
  const said = trail ? trailSegments(trail).map(segment => nameNamesWant(segment, want)) : [];
  if (said.includes('held')) return 'held';
  let unsure = said.includes('unsure');
  if (condition.kind === 'facet' && heading && !/^\d+(?: \d+)*$/u.test(want)
    && !/^(?:result|search result|showing result|showing|search)\b/u.test(nameKey(heading))) {
    const named = nameNamesWant(heading, want, { heading: true });
    if (named === 'held') return 'held';
    unsure ||= named === 'unsure';
  }
  return unsure ? 'unsure' : null;
}
function optionWitness(facts, condition) {
  const verdict = optionWitnessAsRead(facts, condition);
  if (condition.source !== 'caller' || verdict.status !== 'actionable') return verdict;
  const groups = (facts.groups ?? []).filter(one => one.beyond !== true);
  const group = groups[verdict.groupIndex];
  const labels = Object.values(verdict.command?.filters ?? {}).flat().filter(value => typeof value === 'string');
  const offered = verdict.command?.filters ? Object.keys(verdict.command.filters) : [];
  if (!group) return unknown(condition, 'group_not_named');
  // (a) exactly one group names it, an equal title first; a yes/no condition's own option label also names it.
  // (Several groups of the very title: the one that lists the wanted option is the condition's, as the mapper chose it.
  // Several groups that only END with or JOIN the name, "Band Color" beside "Dial Color": neither is known to be its.)
  const naming = groups.map(one => titleNames(one.title, condition.name));
  const lists = one => typeof condition.want !== 'string' || [...(one.options ?? []), ...(one.select?.options ?? [])]
    .some(option => nameKey(option?.label) === nameKey(condition.want));
  const equal = groups.filter((one, at) => naming[at] === 'equal' && lists(one)).length;
  const named = naming.some(kind => kind === 'equal') ? naming[verdict.groupIndex] === 'equal' && equal <= 1
    : naming[verdict.groupIndex] !== null && naming.filter(Boolean).length === 1;
  const byLabel = condition.kind === 'toggle' && offered.some(label => labelStartsWithName(label, condition.name));
  if (!named && !byLabel) return unknown(condition, 'group_not_named');
  // (b)
  const wanted = typeof condition.want === 'string' ? [condition.name, condition.want] : [condition.name];
  if ([...labels, ...offered].some(label => wanted.some(want => optionOpposes(want, label) || localOpposite(want, label)))) return unknown(condition, 'opposite_option');
  // (c)
  const pageSays = pageNamesWant(facts, condition);
  if (pageSays === 'held') return positive(condition, 'held');
  if (pageSays === 'unsure') return unknown(condition, 'page_names_unsure');
  return verdict;
}
function optionWitnessAsRead(facts, condition) {
  // Text drafts, output counts and result ranks have no generic filter remedy.
  // FINISH PART 2: a place the page offers as options ("Location": "Austin, TX") is weighed as any option is.
  if (!['facet', 'toggle', 'date', 'location'].includes(condition.kind)) return unknown(condition, 'unsupported_condition');
  const input = { filters: { [condition.name]: condition.want } };
  const parsed = refineCriteria(input);
  if (parsed.errors.length || parsed.criteria.length !== 1) return unknown(condition, 'invalid_condition');
  // PIECES3: a yes/no condition whose name no group title or option of this page could name (no shared word, no shared
  // kind of filter: every score the mapper would compute is 0) is unmapped. Said without the mapper's search, which
  // scores every option of every group and is the costly part of a long page.
  if (parsed.criteria[0].want?.kind === 'toggle' && !facetNameMayScore(parsed.criteria[0].name, pageLabels(facts))) {
    return unknown(condition, 'unmapped_or_ambiguous');
  }
  // planCriterion intentionally supports discovery and fuzzy mapping for acts.
  // A finish observation cannot discover, borrow item controls, or pick a fuzzy match.
  // Keep the full mapper input so excluded controls still contribute ambiguity.
  const mapped = planCriterion(facts, parsed.criteria[0]);
  if (!sanePlan(mapped)) return unknown(condition, 'unmapped_or_ambiguous');
  // TOGGLECHIP: a chip taken for a named condition is the page's nearest filter, never a witness of the condition.
  if (mapped.by === 'chip' || mapped.plan?.chip) return unknown(condition, 'chip_not_condition');
  const { group, plan } = mapped;
  // The mapper strips item markers. Reconcile its index with the unmodified
  // offered array so neither an item control nor a different index can pass.
  const originalGroup = (facts.groups ?? []).filter(candidate => candidate.beyond !== true)[group.index];
  if (!originalGroup || originalGroup.item === true || originalGroup.beyond === true) return unknown(condition, 'item_control');
  if (unsentForm(facts, originalGroup)) return unknown(condition, 'unsafe_or_incomplete_scope');
  const requestedLabels = plan.kind === 'toggle' ? [plan.option] : plan.choose;
  // A hidden sibling does not replace the ordinary visible target's state.
  const hiddenOffer = group.collapsed === true || group.shown !== true
    || (group.options ?? []).some(option => option.hidden === true && requestedLabels?.includes(option.label));
  const declared = hiddenOffer ? qualifiedOptionProof(facts, originalGroup) : null;
  if (incomplete(group) || (unavailable(group) || group.shown !== true) && declared === null) return unknown(condition, 'uncommitted_or_incomplete');
  if (condition.facet && norm(condition.facet) !== norm(group.title)) return unknown(condition, 'different_facet');
  if (!['options', 'toggle'].includes(group.kind) || !['options', 'toggle'].includes(plan.kind)) {
    return unknown(condition, 'unsupported_control');
  }
  const labels = plan.kind === 'toggle' ? [plan.option] : plan.choose;
  if (!Array.isArray(labels) || !labels.length) return unknown(condition, 'missing_option');
  const hits = labels.map(label => (group.options ?? []).filter(option => option.label === label));
  // The read-only facets route emits at:null (paths are not requested). The
  // remedy addresses the unique semantic option; ordinary refine re-reads and
  // binds its own action target. Never treat a nonzero path as availability.
  if (hits.some(found => found.length !== 1 || unavailable(declared === null ? found[0]
    : { ...found[0], hidden: false, shown: true, collapsed: false }))) return unknown(condition, 'unreliable_option');
  // A radio selects a named alternative, not the group itself. The act mapper
  // may discover a sole radio from a matching group title, but that fallback
  // does not prove it is the alternative the condition named. In particular a
  // selected legend radio may be omitted while its text remains in the title.
  if (plan.kind === 'toggle' && mapped.by !== 'option'
    && hits.some(([option]) => option.kind === 'radio')) return unknown(condition, 'radio_identity_not_proven');
  // Sparse checked is authoritative only for the complete, stated controls above.
  // Reject malformed non-boolean flags rather than interpreting them as unchecked.
  if (hits.some(([option]) => own(option, 'checked') && typeof option.checked !== 'boolean')) return unknown(condition, 'unreliable_state');
  const wantedOn = plan.kind === 'toggle' ? plan.on : true;
  if (declared !== null && (wantedOn !== true || hits.every(([option]) => declared.has(option.label)))) {
    return unknown(condition, 'hidden_state_not_witnessed');
  }
  const held = declared === null && hits.every(([option]) => (option.checked === true) === wantedOn);
  // A selected radio cannot be unchecked by activating it again. Neither
  // mapper agreement nor a boolean request proves reversible control semantics.
  if (!held && wantedOn === false && hits.some(([option]) => !['checkbox', 'switch'].includes(option.kind)
    && !(option.kind === 'button' && option.toggle === true))) return unknown(condition, 'off_remedy_not_reversible');
  const value = plan.kind === 'toggle' ? plan.on : labels.length === 1 ? labels[0] : labels;
  const command = { op: 'refine', filters: { [plan.kind === 'toggle' ? plan.option : group.title]: value } };
  // The literal remedy must resolve to this same control through the act mapper.
  const round = refineCriteria(command);
  const again = round.errors.length || round.criteria.length !== 1 ? null : planCriterion(facts, round.criteria[0]);
  if (!sanePlan(again) || again.group.index !== group.index || JSON.stringify(again.plan) !== JSON.stringify(plan)) {
    return unknown(condition, 'remedy_not_equivalent');
  }
  // C22: where the control stands (never enumerable: the verdict's own shape is unchanged).
  const verdict = positive(condition, held ? 'held' : 'actionable', command);
  Object.defineProperty(verdict, 'seen', { value: { name: command.filters ? Object.keys(command.filters)[0] : condition.name, facet: group.title,
    option: labels[0], asked: value }, enumerable: false });
  // (STATED OPTION: which group, for the statement's own checks above; never enumerable.)
  Object.defineProperty(verdict, 'groupIndex', { value: group.index, enumerable: false });
  return verdict;
}

// Menu/link availability is positive reader evidence, never inferred from
// omitted disabled flags. Reconcile every proof node/state with the ordinary
// projection that the suggested refine command will use on its fresh read.
function qualifiedSortProof(sort) {
  const proof = sort?.finishWitness, options = sort?.options;
  if (!['menu', 'links'].includes(sort?.kind) || proof?.schema !== 'apc-sort-control-witness.v1'
    || proof.complete !== true || proof.ownerEnabled !== true || proof.ownerCount !== 1
    || proof.ownerNodeId !== sort.nodeId || !proof.scopeNodeId || !proof.resultsNodeId || proof.formOwned !== false
    || (sort.kind === 'menu' && (!sort.listNodeId || proof.menuNodeId !== sort.listNodeId))
    || sort.directionComplete !== true || (sort.directions?.length ?? 0) > 0
    || !Array.isArray(options) || !Array.isArray(proof.options) || options.length < 2
    || proof.options.length !== options.length) return false;
  const ids = new Set();
  for (let i = 0; i < options.length; i++) {
    const option = options[i], read = proof.options[i];
    if (!option.nodeId || ids.has(option.nodeId) || read?.nodeId !== option.nodeId
      || typeof read.selected !== 'boolean' || read.selected !== (option.selected === true)
      || read.enabled !== true || read.reachable !== true) return false;
    ids.add(option.nodeId);
  }
  return true;
}

// What a sort condition asks for, as the witness reads it below: a field and a direction its own words state. The
// task's "cheapest" (want "price") and the page seed "Price low to high" are one intent, not a conflict (worker 1's
// recheck, captured reader rows sort-unheld and page-sort). A sort whose field or direction nothing states keeps its
// literal want, so it agrees only with the same words and any other sort beside it stays a conflict. Final finish's
// intent (src/final-finish-intent.mjs) reads the same answer, so an applied refine of the line's own advice agrees.
const sortStated = text => typeof text === 'string' && (text.trim().startsWith('-') || sortSense(text).said === true);
/** The field and way a sort condition's own words state ({ field, dir }), or null when nothing states both. */
export function sortAsked(condition) {
  if (typeof condition?.want !== 'string') return null;
  const raw = condition.want.trim(), asked = sortWanted(raw);
  const fromWords = sortStated(condition.words) ? sortWanted(condition.words) : null;
  const stated = sortStated(raw) || (fromWords !== null && fromWords.field === asked.field && fromWords.dir === asked.dir);
  return stated && asked.field && asked.dir ? { field: asked.field, dir: asked.dir } : null;
}
export function sortIntent(condition) {
  if (typeof condition?.want !== 'string') return JSON.stringify(['want', condition?.want]);
  const asked = sortSameWay(condition);
  // SAMESPELL (0.10.4): a literal want is the same intent in another letter case, spacing or Unicode form.
  return asked ? JSON.stringify(['sense', asked.field, asked.dir]) : JSON.stringify(['want', norm(condition.want)]);
}

// SAMESPELL (0.10.4): two sorts asking in the same words, in any letter case, spacing or Unicode form, are one intent:
// the run's refine of the task's own "price" is the task's "lowest price" ("price"). Unless each states a way and the
// ways differ (the run refined "price" and the option it applied says "Price high to low").
export function sameSortWords(one, other) {
  if (one?.kind !== 'sort' || other?.kind !== 'sort' || typeof one.want !== 'string' || typeof other.want !== 'string'
    || norm(one.want) === '' || norm(one.want) !== norm(other.want)) return false;
  const a = sortSameWay(one), b = sortSameWay(other);
  return !(a && b && (a.field !== b.field || a.dir !== b.dir));
}
// SAMESPELL (0.10.4): the field and way a sort condition is the same intent by. sortAsked's reading, where the words it
// read state their way plainly; and for the run's own refine that named a field and no way ("price"), the way the
// option it applied states ("Price low to high"). Anything read two ways is no way, so its literal want stands and any
// other sort beside it stays a conflict (never a descending order made one intent with an ascending one):
// - a "this to that" pair whose own order disagrees with the sort reader (a guard: since SORT-OPTION-DIRECTION, 0.10.4,
//   the reader reads pairs in their order, so "Price: Highest to Lowest" and "Newest to Oldest" read descending as here,
//   where before they read ascending; BUILD-LIST-LONG19 C5);
// - a leading minus over a field that does not go up by default ("-popularity": the task lexicon's "most popular",
//   the sort reader's least), unless the condition's own words state that same way.
// A want that states its way keeps it, whatever option the refine reports: the run asked for that order.
const PAIR_ENDS = [
  [/^(?:low|lowest|least|fewest|cheap|cheaper|cheapest|small|smaller|smallest|short|shorter|shortest|near|nearer|nearest|close|closer|closest|min)$/u,
    /^(?:high|higher|highest|most|many|expensive|large|larger|largest|long|longer|longest|far|farther|farthest|furthest|max)$/u],
  [/^(?:old|older|oldest)$/u, /^(?:new|newer|newest|latest|recent)$/u],
  [/^a$/u, /^z$/u],
];
const PAIR_JOIN = new Set(['to', '-', '–', '—', '→', '>']);
function pairWays(text) {
  const tokens = `${text ?? ''}`.normalize('NFKC').toLowerCase().match(/\p{L}+|[-–—→>]/gu) ?? [];
  const ways = [];
  for (let i = 0; i < tokens.length; i++) {
    if (PAIR_JOIN.has(tokens[i])) continue;
    // "Low to High", "high-low", "Highest-to-Lowest", "A → Z": two words joined by "to" and/or a dash or an arrow.
    let next = i + 1;
    while (next < tokens.length && PAIR_JOIN.has(tokens[next])) next++;
    if (next === i + 1 || next >= tokens.length) continue;
    for (const [up, down] of PAIR_ENDS) {
      if (up.test(tokens[i]) && down.test(tokens[next])) ways.push('asc');
      else if (down.test(tokens[i]) && up.test(tokens[next])) ways.push('desc');
    }
  }
  return ways;
}
const readTwoWays = text => {
  if (typeof text !== 'string') return false;
  const sense = sortSense(text);
  return sense.said === true && pairWays(text).some(way => way !== sense.dir);
};
function appliedWay(condition) {
  if (condition?.source !== 'applied-refine' || !Array.isArray(condition.labels) || condition.labels.length !== 1
    || typeof condition.labels[0] !== 'string' || readTwoWays(condition.labels[0])) return null;
  const sense = sortSense(condition.labels[0]);
  return sense.said === true && sense.field && sense.dir ? { field: sense.field, dir: sense.dir } : null;
}
function sortSameWay(condition) {
  const raw = condition.want.trim(), asked = sortAsked(condition);
  if (asked) {
    if (readTwoWays(raw) || readTwoWays(condition.words)) return null;
    if (raw.startsWith('-') && sortWanted(raw.slice(1)).dir !== 'asc') {
      const words = typeof condition.words === 'string' && sortSense(condition.words).said === true ? sortWanted(condition.words) : null;
      if (!words || words.field !== asked.field || words.dir !== asked.dir) return null;
    }
    return asked;
  }
  // The run's refine named the field only ("price"); the option it applied says the way ("Price low to high").
  const label = appliedWay(condition);
  return label && !raw.startsWith('-') && sortSense(raw).said !== true && sortWanted(raw).field === label.field ? label : null;
}
// NEARESTSORT (0.10.4): does a sorter label sort the way `asked` ({ field, dir }) says? Its own words state that field
// and way; or it names the field and no way ("Distance", "Average Rating") and it is the superlative table's option
// for that sense (the conditions-first hint's own, src/pure/task-page-conditions.mjs sortOptionNamed), the bare field
// word, the only one of the sorter's `labels` the table names, beside no separate direction control. Anything else is
// not shown to be that order.
export function sortOptionMeets(asked, label, labels = [label], { directionControl = false } = {}) {
  if (!asked?.field || !asked.dir || typeof label !== 'string' || !label.trim()) return false;
  const sense = sortSense(label);
  if (sense.field !== asked.field) return false;
  if (sense.said) return sense.dir === asked.dir;
  return !directionControl && bareField(asked, label)
    && labels.filter(one => sortOptionNamed(asked.field, asked.dir, one)).length === 1;
}
// (Correction round, coordinator's ruling a:) a field-only label counts only as the bare field word: its words, less
// "sort", "by" and an average's words, are one word the table names ("Distance", "Average Rating"). A reference
// attached ("Distance from you", "Distance from city centre", "Distance (km)") is another order, or unknown.
const BARE_FIELD_NEUTRAL = new Set(['sort', 'sorted', 'by', 'average', 'avg', 'overall', 'customer', 'customers', 'user', 'users', 'guest', 'guests']);
function bareField(asked, label) {
  const words = label.normalize('NFKC').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(word => word && !BARE_FIELD_NEUTRAL.has(word));
  return words.length === 1 && sortOptionNamed(asked.field, asked.dir, words[0]);
}

function sortWitness(facts, condition) {
  const sort = facts.sort;
  const native = sort?.kind === 'select';
  if (!sort || (!native && !qualifiedSortProof(sort)) || sort.shown !== true || unavailable(sort) || incomplete(sort)
    || sort.identityComplete !== true || sort.ownerCount !== 1) return unknown(condition, 'unreliable_sort');
  if (unsentForm(facts, sort)) return unknown(condition, 'unsafe_or_incomplete_scope');
  if (condition.facet && norm(condition.facet) !== norm(sort.label)) return unknown(condition, 'different_facet');
  if (typeof condition.want !== 'string') return unknown(condition, 'invalid_condition');
  const choice = chooseSort(sort.options ?? [], condition.want);
  // NEARESTSORT (0.10.4): a label that names the asked field and no way is that order when sortOptionMeets says so
  // (the task's words state the way, the superlative table names the label, it is the only one, no direction control).
  const asked = sortAsked(condition);
  const fieldOnly = choice.directionUnsaid === true && ['exact', 'field'].includes(choice.status) && asked !== null
    && sortOptionMeets(asked, choice.option, (sort.options ?? []).map(option => option.label),
      { directionControl: (sort.directions?.length ?? 0) > 0 || sort.directionComplete === false || Boolean(sort.directionWords) });
  if ((choice.status !== 'exact' || choice.directionUnsaid) && !fieldOnly) return unknown(condition, 'ambiguous_sort_direction');
  const options = sort.options ?? [], target = options.filter(option => option.label === choice.option);
  const selected = options.filter(option => option.selected === true);
  const usable = option => !unavailable(native ? option : { ...option, hidden: false });
  if (target.length !== 1 || selected.length !== 1 || !usable(target[0]) || !usable(selected[0])
    || !target[0].nodeId || !selected[0].nodeId || sort.current !== selected[0].label) return unknown(condition, 'unreliable_sort_state');
  if (target[0] === selected[0]) {
    // Current facets do not contain the fresh order records used by landed
    // sortVerdict. Matching selection is not proof that the results are ordered.
    return unknown(condition, 'sort_order_not_witnessed');
  }
  // The remedy must sort the way the condition asks, not only by the same
  // field: chooseSort's exact-words step drops arrows and stop words, so
  // "Name A-Z" matches "Name Z-A". A direction nothing states (a bare field
  // from a caller, or words no sort reader knows, such as "farthest first")
  // is evidence of nothing, so the witness stays silent. A compiled task
  // condition keeps the task's own words ("lowest price" -> want "price"):
  // those words state the direction when they agree with the want's.
  const raw = condition.want.trim();
  const wantedSense = sortWanted(raw), offered = fieldOnly ? asked : sortSense(target[0].label);
  const said = text => typeof text === 'string' && (text.trim().startsWith('-') || sortSense(text).said === true);
  const fromWords = said(condition.words) ? sortWanted(condition.words) : null;
  const stated = said(raw) || (fromWords !== null && fromWords.field === wantedSense.field && fromWords.dir === wantedSense.dir);
  if (!stated || !wantedSense.field || wantedSense.field !== offered.field || !wantedSense.dir || wantedSense.dir !== offered.dir) {
    return unknown(condition, 'remedy_not_equivalent');
  }
  const current = sortSense(selected[0].label), wanted = sortSense(target[0].label);
  if (!current.field || !wanted.field || (current.field === wanted.field && (!current.dir || !wanted.dir || current.dir === wanted.dir))) {
    return unknown(condition, 'sort_difference_not_proven');
  }
  const command = { op: 'refine', sort: target[0].label };
  const again = chooseSort(options, command.sort);
  if (again.status !== 'exact' || (again.directionUnsaid && !fieldOnly) || again.option !== target[0].label) return unknown(condition, 'remedy_not_equivalent');
  // (ruling b: a bare field label is said only as a question, below)
  const verdict = { ...positive(condition, 'actionable', command), ...(fieldOnly ? { fieldOnly: true } : {}) };
  Object.defineProperty(verdict, 'seen', { value: { name: 'sort', asked: command.sort, option: command.sort }, enumerable: false });
  return verdict;
}

// FINISH PART 2 (0.10.4): a range ("under $50", "between 100 and 200", "4 stars or more") against the page's own two
// number boxes. Held only where the page's address names each wanted box's value too (a box alone may hold a draft);
// not held where a wanted box is empty or outside the bound and the address does not say otherwise: then the ready
// refine call, which the act mapper must plan back onto this same control. Anything else (a slider, a select pair,
// price buckets, an address that disagrees with its box, a step or limit the bound cannot meet, another unit shown)
// stays unknown.
function numericBounds(want) {
  if (!want || typeof want !== 'object' || Array.isArray(want)) return null;
  const keys = Object.keys(want);
  if (!keys.length || keys.some(key => !['min', 'max'].includes(key) || !Number.isFinite(want[key]))) return null;
  if (own(want, 'min') && own(want, 'max') && want.min > want.max) return null;
  return want;
}
const plainNumber = value => typeof value === 'number' && Number.isFinite(value) ? value
  : typeof value === 'string' && /^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/u.test(value.trim()) ? Number(value) : null;
// A strict bound ("under", "over") is met by a box set to the bound itself: that is the bound the refine call sets,
// and the one a page's box stands for. Only { min?: true|false, max?: true|false } on the wanted sides is read.
const exclusiveOk = (exclusive, want) => exclusive === undefined || (exclusive !== null && typeof exclusive === 'object'
  && !Array.isArray(exclusive) && Object.entries(exclusive).every(([side, value]) => own(want, side) && typeof value === 'boolean'));
// The unit the condition names, against the words of the control: another unit of the same measure shown there
// ("Price (€)" for a task's dollars, "km" for its miles) and not the condition's own is a different control.
function unitShownElse(condition, words) {
  if (condition.unit === undefined) return false;
  const mine = UNITS.find(unit => unit[0] === condition.unit);
  if (!mine) return true;
  const said = unit => new RegExp(`(?:^|[^\\p{L}])(?:${unit[2]})`, 'iu').test(words);
  return !said(mine) && UNITS.some(unit => unit !== mine && unit[1] === mine[1] && said(unit));
}
function rangeWitness(facts, condition) {
  const want = numericBounds(condition.want);
  if (!want || !exclusiveOk(condition.exclusive, want)) return unknown(condition, 'invalid_condition');
  const parsed = refineCriteria({ filters: { [condition.name]: want } });
  const mapped = parsed.criteria.length === 1 && !parsed.errors.length ? planCriterion(facts, parsed.criteria[0]) : null;
  if (!sanePlan(mapped) || mapped.group.kind !== 'range' || mapped.plan.kind !== 'range') return unknown(condition, 'unsupported_range_control');
  const group = (facts.groups ?? []).filter(one => one.beyond !== true)[mapped.group.index];
  // Boxes in a GET form apply by its submit ("Apply", "Go"), and what that submit applied is the page's address,
  // which is read below: its submit descriptor is no draft here. A POST form's boxes stay unknown.
  const sendsByAddress = group?.form === 'get' ? Object.fromEntries(Object.entries(group)
    .filter(([key]) => !['submitAt', 'formSubmitAt', 'formSubmitFallback'].includes(key))) : group;
  if (!group || group.kind !== 'range' || unavailable(sendsByAddress) || incomplete(group) || group.shown !== true
    || unsentForm(facts, group) || condition.facet && norm(condition.facet) !== norm(group.title)) return unknown(condition, 'uncommitted_or_incomplete');
  const proof = group.finishRangeWitness, sides = Object.keys(group.range ?? {});
  if (proof?.schema !== 'apc-range-control-witness.v1' || proof.complete !== true || !Array.isArray(proof.fields)
    || !sides.length || sides.length > 2 || sides.some(side => !['min', 'max'].includes(side))
    || proof.fields.length !== sides.length) return unknown(condition, 'unreliable_range_state');
  if (unitShownElse(condition, [group.title, ...sides.map(side => group.range[side]?.label)].filter(text => typeof text === 'string').join(' '))) {
    return unknown(condition, 'other_unit_shown');
  }
  const values = {}, ids = new Set(), names = new Set();
  for (const side of sides) {
    const raw = group.range[side], matches = proof.fields.filter(field => field.side === side);
    if (matches.length !== 1) return unknown(condition, 'unreliable_range_state');
    const field = matches[0], empty = typeof raw.value === 'string' && raw.value.trim() === '', value = plainNumber(raw.value);
    if (!raw.nodeId || ids.has(raw.nodeId) || typeof raw.name !== 'string' || !norm(raw.name) || names.has(raw.name)
      || field.nodeId !== raw.nodeId || field.value !== raw.value || field.name !== raw.name
      || !['number', 'text', 'tel'].includes(field.type) || field.enabled !== true || field.shown !== true
      || field.editable !== true || field.valid !== true || unavailable(raw) || raw.select === true || (value === null && !empty)
      || own(raw, 'min') && !Number.isFinite(raw.min) || own(raw, 'max') && !Number.isFinite(raw.max)) return unknown(condition, 'unreliable_range_state');
    ids.add(raw.nodeId); names.add(raw.name); values[side] = value;
  }
  if (Object.keys(want).some(side => !own(values, side))) return unknown(condition, 'missing_range_side');
  if (values.min != null && values.max != null && values.min > values.max) return unknown(condition, 'unreliable_range_state');
  // The page's address and its boxes must not disagree: a box the address names holds the address's number (an
  // empty box, an empty parameter); a box it does not name is not shown committed.
  let address;
  try { address = new URL(facts.url); } catch { return unknown(condition, 'uncommitted_range_state'); }
  const committed = {};
  for (const side of sides) {
    const params = address.searchParams.getAll(group.range[side].name);
    if (params.length > 1) return unknown(condition, 'uncommitted_range_state');
    if (params.length === 1 && (values[side] === null ? params[0].trim() !== '' : plainNumber(params[0]) !== values[side])) {
      return unknown(condition, 'uncommitted_range_state');
    }
    committed[side] = params.length === 1 && values[side] !== null;
  }
  const met = side => values[side] !== null && (side === 'min' ? values.min >= want.min : values.max <= want.max);
  if (Object.keys(want).every(met)) {
    return Object.keys(want).every(side => committed[side]) ? positive(condition, 'held') : unknown(condition, 'uncommitted_range_state');
  }
  if (Object.entries(want).some(([side, value]) => {
    const raw = group.range[side], field = proof.fields.find(one => one.side === side);
    const step = field.type === 'number' ? field.step : 'any';
    const steps = (value - field.stepBase) / step;
    const stepOk = step === 'any' || Number.isFinite(step) && step > 0 && Number.isFinite(field.stepBase)
      && Math.abs(steps - Math.round(steps)) <= 1e-9;
    return !stepOk || Number.isFinite(raw.min) && value < raw.min || Number.isFinite(raw.max) && value > raw.max;
  })) return unknown(condition, 'range_outside_control');
  // An unasked bound is retained by refine; never offer an inverted result.
  const after = { ...Object.fromEntries(Object.entries(values).filter(([, value]) => value !== null)), ...want };
  if (own(after, 'min') && own(after, 'max') && after.min > after.max) return unknown(condition, 'range_would_invert');
  const command = { op: 'refine', filters: { [group.title]: { ...want } } };
  const round = refineCriteria(command), again = round.criteria.length === 1 && !round.errors.length
    ? planCriterion(facts, round.criteria[0]) : null;
  if (!sanePlan(again) || again.group.index !== mapped.group.index || JSON.stringify(again.plan) !== JSON.stringify(mapped.plan)) {
    return unknown(condition, 'remedy_not_equivalent');
  }
  return positive(condition, 'actionable', command);
}

// D2 (ii), main 16 Nov, as corrected after the live run and the non-author review: a place in the page's own PLACE
// box. Only a box the reader marks as a place box by its own label or hint (where, location, zip, near, city, town),
// never a general search box (one whose words also say search, find, what or keywords). A box holding only a ZIP or
// post code is undecided. Weighed only for a place the agent stated, the caller declared or the compiler read as firm
// (a tentative place is never weighed: validCondition).
// WITNESSJOINS F2 (16 Nov, after the whole-change read: "held" on ANY one shared word took New Orleans for New York,
// Portland ME for Portland OR, Seattle WA for Washington DC, and the page's title "New arrivals" for New York). A place is
// read as its city words and its explicit US state (after case, punctuation, "St"/"Saint", "Ft", "Mt", NYC, D.C., LA,
// SF, a state's abbreviation against its full name):
// - HELD only when the box's OWN value names the same city words (no fewer, no other) and neither side or both sides the
//   same state (correction round: a bare "London" against "London, KY" or "London, UK" is unknown, never held; a wanted
//   state alone is held only by that state alone);
// - the SAME city (or the same state alone) with two DIFFERENT explicit states is the other place: the finding, as for
//   no shared word;
// - any OTHER shared word (New Orleans for New York, Austin for "Austin, TX", Nevada for "Henderson, NV") is UNKNOWN:
//   no finding and no "applied";
// - no shared word: the finding, with the place call the search already gives.
// The page's address, title, headings and breadcrumbs never hold the box. Where they name EVERY word of the wanted place
// the box is not trusted either way (the page may show that place under a stale box): unknown.
const US_STATE_NAMES = Object.freeze({ al: 'alabama', ak: 'alaska', az: 'arizona', ar: 'arkansas', ca: 'california', co: 'colorado',
  ct: 'connecticut', de: 'delaware', dc: 'district of columbia', fl: 'florida', ga: 'georgia', hi: 'hawaii', id: 'idaho', il: 'illinois',
  in: 'indiana', ia: 'iowa', ks: 'kansas', ky: 'kentucky', la: 'louisiana', me: 'maine', md: 'maryland', ma: 'massachusetts',
  mi: 'michigan', mn: 'minnesota', ms: 'mississippi', mo: 'missouri', mt: 'montana', ne: 'nebraska', nv: 'nevada', nh: 'new hampshire',
  nj: 'new jersey', nm: 'new mexico', ny: 'new york', nc: 'north carolina', nd: 'north dakota', oh: 'ohio', ok: 'oklahoma', or: 'oregon',
  pa: 'pennsylvania', ri: 'rhode island', sc: 'south carolina', sd: 'south dakota', tn: 'tennessee', tx: 'texas', ut: 'utah', vt: 'vermont',
  va: 'virginia', wa: 'washington', wv: 'west virginia', wi: 'wisconsin', wy: 'wyoming' });
const STATE_BY_NAME = new Map(Object.entries(US_STATE_NAMES).map(([code, name]) => [name, code]));
// (A state's name that is also its best-known city's: said alone, it is read as the city, held only with no other state.)
const CITY_STATES = new Set(['new york', 'washington']);
const PLACE_ALIASES = Object.freeze({ nyc: 'new york', la: 'los angeles', sf: 'san francisco', philly: 'philadelphia', vegas: 'las vegas',
  st: 'saint', ste: 'sainte', ft: 'fort', mt: 'mount' });
const PLACE_STOP = new Set(['the', 'of', 'and', 'usa', 'us', 'u s', 'united states', 'america']);
const placeWordsOf = text => ` ${norm(text).replace(/[^\p{L}\p{N},]+/gu, ' ').replace(/\s*,\s*/gu, ',').trim()} `
  .replace(/(^|[ ,])d c(?=$|[ ,])/gu, '$1dc').replace(/(^|[ ,])u s a?(?=$|[ ,])/gu, '$1usa').trim();
/** A place as { city: [words], state: code|null, words: Set } (words: the city's and the state's name words, for overlap). */
function placeParts(value) {
  const parts = placeWordsOf(value).split(',').map(part => part.split(' ').filter(word => word && !/^\d/u.test(word)).join(' '))
    .filter(part => part && !PLACE_STOP.has(part));
  let state = null, city = [], own = null;
  const stateOf = part => STATE_BY_NAME.get(part) ?? (part.length === 2 && US_STATE_NAMES[part] ? part : null);
  if (parts.length >= 2 && stateOf(parts.at(-1))) {
    state = stateOf(parts.at(-1));
    city = parts.slice(0, -1).join(' ').split(' ');
  } else if (parts.length >= 1) {
    const words = parts.join(' ').split(' ');
    const last = words.at(-1);
    if (words.length === 1 && Object.hasOwn(PLACE_ALIASES, last) && last.length <= 3) { city = PLACE_ALIASES[last].split(' '); if (last === 'nyc') own = 'ny'; }
    else if (words.length === 1 && last === 'dc') { city = ['washington']; state = 'dc'; }
    else if (CITY_STATES.has(words.join(' '))) { city = words; own = STATE_BY_NAME.get(words.join(' ')); }
    else if (STATE_BY_NAME.has(words.join(' '))) state = STATE_BY_NAME.get(words.join(' '));
    else if (last.length === 2 && US_STATE_NAMES[last]) { state = last; city = words.slice(0, -1); }
    else city = words;
  }
  // (LA and SF are a city only said alone: "La Jolla", "La Crosse".)
  city = city.flatMap(word => (!['la', 'sf'].includes(word) && PLACE_ALIASES[word] || word).split(' ')).filter(word => word && !PLACE_STOP.has(word));
  if (state === 'dc' && city.length === 0) city = ['washington'];
  const words = new Set([...city, ...(state ? US_STATE_NAMES[state].split(' ') : [])].filter(word => !PLACE_STOP.has(word)));
  return { city, state, words, own };
}
const sameWords = (a, b) => a.length === b.length && [...a].sort().join(' ') === [...b].sort().join(' ');
/** 'held' | 'other' (the finding) | 'unknown', for a wanted place against what the box holds. */
export function placeAgainstBox(want, holds) {
  const wanted = placeParts(want), box = placeParts(holds);
  if (!wanted.words.size || !box.words.size) return 'unknown';
  // (Correction round: both sides name the same city, and neither or both the same state. A bare wanted city against a box
  // that names a state or a country ("London" against "London, KY" or "London, UK") is unknown: which London is not known.
  // "New York" or "NYC" said alone mean the one in NY; "Washington" alone is not taken for D.C.)
  const stateMet = wanted.state === box.state || (wanted.state === null && wanted.own !== null && box.state === wanted.own);
  if (sameWords(wanted.city, box.city) && stateMet && (wanted.city.length > 0 || wanted.state !== null)) return 'held';
  if (wanted.state && box.state && wanted.state !== box.state && sameWords(wanted.city, box.city)) return 'other';
  return [...wanted.words].some(word => box.words.has(word)) ? 'unknown' : 'other';
}
// Every word of the wanted place in other words of the page (its address, its shown words): no state is read there ("in",
// "or", "oh" are words).
const placeTokens = value => new Set(norm(value).replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ')
  .flatMap(word => (!['la', 'sf'].includes(word) && PLACE_ALIASES[word] || word).split(' ')).filter(word => word.length >= 2 && !PLACE_STOP.has(word)));
const namesWholePlace = (text, want) => { const said = placeTokens(text), wanted = placeTokens(want); return wanted.size > 0 && [...wanted].every(word => said.has(word)); };
const postalOnly = value => /^\s*(?:\d{5}(?:-\d{4})?|[a-z]\d[a-z][ -]?\d[a-z]\d|[a-z]{1,2}\d[a-z\d]?\s*\d[a-z]{2}|\d{4,6})\s*$/iu.test(value);
const PLACE_LABEL = /(?<![\p{L}])(?:where|location|locations|zip|zipcode|postal|postcode|near|nearby|city|town)(?![\p{L}])/iu;
const GENERAL_SEARCH = /(?<![\p{L}])(?:search|find|what|keywords?|query)(?![\p{L}])/iu;
function placeBoxWitness(facts, condition, run = null) {
  if (typeof condition.want !== 'string' || !placeParts(condition.want).words.size) return unknown(condition, 'invalid_condition');
  const census = facts.finishControlInventory;
  if (census?.schema !== 'apc-finish-control-inventory.v2' || !Array.isArray(census.controls)) return unknown(condition, 'no_place_box');
  const boxes = census.controls.filter(one => one?.place === true && ['entry', 'search'].includes(one.kind)
    && PLACE_LABEL.test(`${one.label ?? ''} ${one.words ?? ''}`) && !GENERAL_SEARCH.test(`${one.label ?? ''} ${one.words ?? ''}`)
    && isPlaceField({ label: one.label, placeholder: one.words, type: 'text' }));
  if (boxes.length !== 1 || typeof boxes[0].value !== 'string') return unknown(condition, boxes.length ? 'place_box_unclear' : 'no_place_box');
  const box = boxes[0], holds = box.value.trim();
  if (!holds) return unknown(condition, 'place_box_empty');
  if (postalOnly(holds)) return unknown(condition, 'place_box_postal');
  const against = placeAgainstBox(condition.want, holds);
  if (against === 'held') return positive(condition, 'held');
  if (against === 'unknown') return unknown(condition, 'place_box_partial');
  let address = '';
  try { const url = new URL(facts.url); address = decodeURIComponent(`${url.pathname} ${url.search}`); } catch { address = `${facts.url ?? ''}`; }
  if (namesWholePlace(address, condition.want) || namesWholePlace(census.shownWords ?? '', condition.want)) return unknown(condition, 'place_named_elsewhere');
  // The words the search would send again: the page's one general search box's own, else the run's own last search.
  const searches = census.controls.filter(one => one?.kind === 'search' && one.place !== true && typeof one.value === 'string' && one.value.trim());
  const words = searches.length === 1 ? searches[0].value.trim() : typeof run?.lastSearch === 'string' && run.lastSearch.trim() ? run.lastSearch.trim() : '';
  const command = words && words.length <= 200 ? { op: 'search', text: words, place: condition.want }
    : typeof box.label === 'string' && box.label.trim() ? { op: 'fill', label: box.label.trim(), value: condition.want } : null;
  if (!command) return unknown(condition, 'no_place_call');
  return { ...positive(condition, 'actionable', command), placeHolds: holds.slice(0, 80) };
}

// FINISH PART 2: the page offers NO WAY to apply a condition. Said only of a firm condition the task's own sentence
// states (source 'compiled'), or one the agent stated or the caller declared (source 'caller'), on a COMPLETE read of the page's filter and sort controls: the read whole and of the
// page, every disclosure open or read, no "Filters" opener and no filter-bar button, no group cut short, and the
// finish read's census of the page's other controls (src/browser-page-facets.mjs) whole. Then no group, sort or option
// the act mapper could take for it, and no other control of the page that could be one: one whose words name the
// condition, an unread popup or frame, a box its kind is typed into (a place: any text or search box; a range: a number
// box; a date: a date box; an order: any unclassified select). Nor where the page's title, main heading, current item
// or trail names it (it may be shown applied). Anything short of that is uncertainty, and silence, as before.
const NO_WAY_KINDS = new Set(['facet', 'toggle', 'date', 'range', 'location', 'sort']);
const TOKEN_STOP = new Set(['the', 'and', 'or', 'of', 'in', 'for', 'to', 'by', 'with', 'on', 'at', 'an', 'all', 'any', 'more',
  'less', 'than', 'under', 'over', 'between', 'from', 'is', 'are']);
const tokensOf = text => norm(typeof text === 'string' ? text : '').replace(/colour/gu, 'color').split(/[^\p{L}\p{N}]+/u)
  .filter(token => token.length >= 2 && !TOKEN_STOP.has(token));
function conditionTokens(condition) {
  if (condition.kind === 'sort') return [...new Set(['sort', 'sorted', 'sorting', 'order', ...tokensOf(condition.want).filter(token => !/^\d/u.test(token))])];
  const words = [condition.name, ...(typeof condition.want === 'string' ? [condition.want] : [])];
  return [...new Set(words.flatMap(tokensOf))];
}
const namesAny = (text, tokens) => {
  const said = tokensOf(text);
  return tokens.some(token => said.some(word => word === token || (token.length >= 4 && word.startsWith(token) && word.length - token.length <= 3)));
};
// (D1, main 16 Nov: a condition the agent stated or the caller declared is held to the same line as a compiled one.)
// With no task bound, a caller's declared condition gets no line at all (main 16 Nov).
const firmIntent = (condition, taskBound) => (condition.source === 'caller' && taskBound !== false) || (condition.source === 'compiled' && condition.strength === 'firm');
function noWayWitness(facts, condition, prior, taskBound = true) {
  if (prior.status !== 'unknown' || !firmIntent(condition, taskBound) || !NO_WAY_KINDS.has(condition.kind)) return prior;
  const scan = facts.inventory?.scan, census = facts.finishControlInventory;
  if (census?.schema !== 'apc-finish-control-inventory.v2' || census.complete !== true || !Array.isArray(census.controls)
    || scan?.complete !== true || scan.exhaustive !== true || !['page', 'local_regions'].includes(scan.scope)
    || !Array.isArray(facts.inventory.containers) || facts.inventory.containers.some(row => row?.closed !== false && row?.read !== true)
    || !Array.isArray(facts.openers) || facts.openers.length || (facts.facetButtons?.length ?? 0)
    || facts.fieldPresence?.complete !== true || !Array.isArray(facts.groups)) return prior;
  if (facts.groups.some(group => !['options', 'toggle', 'select', 'range', 'slider'].includes(group?.kind) || incomplete(group))) return prior;
  const want = condition.want;
  // B (main 16 Nov): when in doubt it is not said. An order: never while any sort control is present, also one the read
  // did not map ("Sort:" with its options in a closed menu: the census's `sortSeen`). A range: never while any group,
  // under any title, carries bucket-like bounds (a number in an option: "1-4 Weeks", "Under $25", "4 Stars & Up"), or the
  // page has a range-like control (a range or slider group, an unclassified number box) anywhere.
  if (condition.kind === 'sort' && census.sortSeen === true) return prior;
  if (condition.kind === 'range' && (facts.groups.some(group => ['range', 'slider'].includes(group.kind)
    || [...(group.options ?? []), ...(group.select?.options ?? [])].some(option => /\d/u.test(`${option?.label ?? ''}`)))
    || census.controls.some(control => control?.kind === 'number'))) return prior;
  if (condition.kind === 'sort') {
    if (facts.sort || typeof want !== 'string' || !norm(want)) return prior;
  } else {
    if (condition.kind === 'range' ? !numericBounds(want) : condition.kind === 'toggle' ? typeof want !== 'boolean'
      : typeof want !== 'string' || !norm(want)) return prior;
    // A named control with no matching value is still a control, even when the act mapper cannot plan it.
    if (facts.groups.some(group => norm(group.title) === norm(condition.name))) return prior;
    const parsed = refineCriteria({ filters: { [condition.name]: want } });
    if (parsed.errors.length || parsed.criteria.length !== 1 || planCriterion(facts, parsed.criteria[0]).status !== 'unmapped') return prior;
  }
  const tokens = conditionTokens(condition);
  if (!tokens.length) return prior;
  let address = '';
  try { const url = new URL(facts.url); address = decodeURIComponent(`${url.pathname} ${url.search}`); } catch { return prior; }
  if (namesAny(`${census.shownWords ?? ''} ${address}`, tokens)) return prior;
  if ((facts.chips ?? []).some(chip => namesAny(typeof chip === 'string' ? chip : `${chip?.label ?? ''} ${chip?.words ?? ''}`, tokens))) return prior;
  for (const control of census.controls) {
    const kind = control?.kind, inside = control?.edge !== true;
    if (typeof control?.words !== 'string' || typeof kind !== 'string') return prior;
    if (inside && ['popup', 'frame', 'opaque'].includes(kind)) return prior;
    if (condition.kind === 'location' && ['entry', 'search'].includes(kind)) return prior;
    if (inside && (condition.kind === 'range' && kind === 'number' || condition.kind === 'date' && kind === 'date'
      || condition.kind === 'sort' && kind === 'select')) return prior;
    if (namesAny(control.words, tokens)) return prior;
  }
  return { status: 'no_way', reason: 'complete_read_no_control', condition };
}

// What a line calls a condition: its name and the task's own words for it ("price: under $50"), else its want.
function described(condition) {
  const want = typeof condition.want === 'string' ? condition.want
    : typeof condition.words === 'string' && condition.words.trim() ? condition.words.trim() : JSON.stringify(condition.want);
  return JSON.stringify(`${condition.name}: ${want}`);
}

// A (main 16 Nov): AN ERROR PAGE IS NOT A PAGE. A document whose title or main heading is an HTTP error, a block, wall
// or rate-limit page (the engine's own wall vocabulary, and HTTP error words), or that the site refused when the run's
// navigate or search loaded it (the observer's record), gets no finding of this family at all.
const HTTP_ERROR = /(?:^|[^\p{L}\p{N}])[45]\d\d(?:[^\p{L}\p{N}][^]{0,40}?)?(?:error|not found|forbidden|unavailable|too many requests|bad gateway|gateway time-?out|unauthori[sz]ed|bad request)|internal server error|service (?:temporarily )?unavailable|bad gateway|gateway time-?out|too many requests|rate[- ]?limit(?:ed)?|page not found|^\s*[45]\d\d\s*$/iu;
function errorDocument(facts, run) {
  if (run?.list?.failed === true && run.list.address === facts?.url) return true;
  const census = facts?.finishControlInventory;
  return [census?.title, census?.heading].some(text => typeof text === 'string' && text.trim() !== ''
    && (HTTP_ERROR.test(text) || isWallTitle(text) || classifyWallText(text).kind !== null));
}

// D (main's addendum 16 Nov): THE RECORD SAYS WHY IT WAS SILENT. Fixed tokens only, never page or agent words: the
// read (`complete`, else why: `error_page`, `open_dialog`, `cut`, `closed_panel`) and, per condition the finish
// weighed, its source, kind, verdict and reason (the code's own constants).
const TOKEN = /^[a-z_-]{1,40}$/u;
const token = value => typeof value === 'string' && TOKEN.test(value) ? value : 'other';
export function finishReadToken(facts, run = null) {
  const scan = facts?.inventory?.scan;
  if (errorDocument(facts, run)) return 'error_page';
  if (['dialog', 'modal'].includes(scan?.scope)) return 'open_dialog';
  if (facts?.complete !== true || facts?.inventory?.complete !== true || scan?.complete === false || scan?.exhaustive === false) return 'cut';
  if ((facts.inventory.containers ?? []).some(row => row?.closed !== false && row?.read !== true)) return 'closed_panel';
  return 'complete';
}
export function finishVerdictTokens(verdicts) {
  return (Array.isArray(verdicts) ? verdicts : []).slice(0, 12).map(one => [token(one?.condition?.source), token(one?.condition?.kind),
    token(one?.status), token(one?.reason)].join('.'));
}

const identityOf = condition => condition?.kind === 'sort' ? sortIntent(condition) : JSON.stringify(spelled(condition?.want));
/** Call only with owner-captured facts after an accepted ordinary finish.
 * Seeds are intent, never evidence. Snapshot custody and state are checked again
 * here so timeout, navigation, task replacement and partial scans stay silent. */
export function witnessFinalFinish({ facts, conditions = [], before, after, taskBound = true, run = null } = {}) {
  const given = Array.isArray(conditions) ? conditions.slice(0, 256) : [];
  // WITNESSJOINS F7 (main's ruling): THE STATEMENT WINS. A compiled row of a field the agent or the caller stated with
  // another value is dropped: the stated entry is checked (src/final-finish-intent.mjs drops it first; this keeps a direct
  // caller of the witness to the same rule). The same intent in another spelling stays one condition. Nothing stated:
  // nothing here changes.
  const fieldKey = condition => condition?.kind === 'sort' ? 'sort' : norm(condition?.name);
  const sameWant = (one, other) => identityOf(one) === identityOf(other) || sameSortWords(one, other) || sameRangeFilterIntent(one, other);
  const said = given.filter(condition => condition?.source === 'caller');
  const supplied = said.length ? given.filter(condition => condition?.source !== 'compiled'
    || !said.some(one => fieldKey(one) === fieldKey(condition) && !sameWant(one, condition))) : given;
  const list = supplied.slice(0, 12);
  const stable = bound(before, after, facts), whole = complete(facts), broken = stable && errorDocument(facts, run);
  const wants = new Map();
  for (const condition of supplied) {
    // A page-word seed naming exactly the retained applied choice contributes
    // no second want. Keep the applied receipt as its comparison representative.
    if (condition?.source === 'page' && condition.kind === 'facet' && supplied.some(applied => applied?.source === 'applied-refine'
      && applied.kind === condition.kind && norm(applied.name) === norm(condition.name)
      && JSON.stringify(applied.want) === JSON.stringify(condition.want))) continue;
    const key = condition?.kind === 'sort' ? 'sort' : norm(condition?.name);
    const group = wants.get(key) ?? []; group.push(condition); wants.set(key, group);
  }
  const conflicts = new Set();
  // SAMESPELL (0.10.4): one want in another letter case, spacing or Unicode form ("Black" applied by the run, "black"
  // in the task's sentence) is the same intent, as the final-finish intent's own semantic key reads it. A want that
  // differs in meaning (another option, another number) stays a conflict.
  for (const [key, group] of wants) {
    if (group.some((one, index) => group.slice(index + 1).some(other => !sameWant(one, other)))) conflicts.add(key);
  }
  const verdicts = list.map(condition => {
    if (!stable) return unknown(condition, 'stale_binding');
    if (broken) return unknown(condition, 'error_page');
    if (!whole) return unknown(condition, 'incomplete_read');
    if (conditions.length > 256 || facts.guarded > 0) return unknown(condition, 'unsafe_or_incomplete_scope');
    if (!validCondition(condition)) return unknown(condition, 'unsupported_intent');
    // C22: the run's own refine left the page changed as asked (verdict unconfirmed): the push does not demand it again.
    if (condition.appliedByEffect === true) return unknown(condition, 'applied_by_effect');
    const key = condition.kind === 'sort' ? 'sort' : norm(condition.name);
    if (conflicts.has(key)) return unknown(condition, 'conflicting_intent');
    let verdict = condition.kind === 'sort' ? sortWitness(facts, condition)
      : condition.kind === 'range' ? rangeWitness(facts, condition) : optionWitness(facts, condition);
    // (D2 ii: a place the page takes in a box, not as options.)
    // (With no task bound a caller's declared place gets no line at all.)
    if (condition.kind === 'location' && verdict.status === 'unknown' && !(condition.source === 'caller' && taskBound === false)) {
      const boxed = placeBoxWitness(facts, condition, run);
      if (boxed.status !== 'unknown') verdict = boxed;
    }
    return noWayWitness(facts, condition, verdict, taskBound);
  });
  const actionable = verdicts.filter(verdict => verdict.status === 'actionable');
  const seen = new Set(), observations = [], suggestions = [], findings = [], stated = [], firm = [];
  // FINISH PART 2: what the page offers no way to apply is said, never asked for: one plain line each, no call.
  for (const { condition } of verdicts.filter(verdict => verdict.status === 'no_way')) {
    const key = JSON.stringify(['no_way', condition.kind === 'sort' ? 'sort' : norm(condition.name), spelled(condition.want)]);
    if (seen.has(key)) continue;
    seen.add(key);
    const line = `The page offers no way to apply ${described(condition)}: a complete read of its filter and sort controls has none for it. Check it on each result you report.`;
    stated.push(line);
    findings.push({ piece: { kind: condition.kind, name: condition.name, ...(typeof condition.words === 'string' ? { words: condition.words } : {}) }, outcome: 'no_way', line });
  }
  for (const { condition, command, fieldOnly, seen: where, placeHolds } of actionable) {
    const key = JSON.stringify(command);
    if (seen.has(key)) continue;
    seen.add(key);
    let description = condition.kind === 'range' ? described(condition)
      : JSON.stringify(`${condition.name}: ${typeof condition.want === 'string' ? condition.want : JSON.stringify(condition.want)}`);
    // A condition read off the page (source 'page') is the task's words meeting a control, not a stated request:
    // it is said as a question for the agent, never as a mismatch (worker 1's review, 14 Nov 2026).
    // NEARESTSORT (0.10.4): an order the task's own words ask for ("nearest") is part of what the task asks to be
    // done and shown, however few results the list holds.
    // (Correction round, ruling b:) a bare field label ("Distance") is that order only by the table's reading, so it is
    // said only as the page seed's question, never in the firm wording.
    const asQuestion = condition.source === 'page' || fieldOnly === true;
    if (fieldOnly === true) description = JSON.stringify(`sort: ${command.sort}`);
    const order = !asQuestion && condition.kind === 'sort' && condition.source === 'compiled' && typeof condition.words === 'string' && condition.words.trim()
      ? ` The task's words ${JSON.stringify(condition.words.trim())} ask for this order, this page's option ${JSON.stringify(command.sort)}: the list shown sorted that way is part of what the task asks, also when it holds one result.` : '';
    if (typeof placeHolds === 'string') {
      observations.push(`This page's place field holds ${JSON.stringify(placeHolds)}, not ${description}.`);
      firm.push(observations.at(-1));
      suggestions.push(`Available command: ${JSON.stringify(command)}.`);
      continue;
    }
    observations.push(asQuestion
      ? `The task's words name ${description}, which the current results control offers and which is not selected. If the task asks for it, apply it and answer again; if the task only mentions it, the answer stands.`
      : `The current results control offers ${description}, but its committed selection does not match.${order}`);
    if (!asQuestion) firm.push(observations.at(-1));
    // C22: a condition whose compiled call already failed on this page is not sent back to it: the plain act on the
    // control the look has just read (open it, then act), as ready calls.
    const byHand = condition.failedBefore === true && where ? byHandRoutes({ facts, criteria: [{ name: where.name, status: 'failed',
      facet: where.facet, option: where.option, asked: where.asked }] }) : null;
    suggestions.push(byHand ? `The compiled command already failed on this page, so do it by hand: ${byHand[0].calls.map(call => JSON.stringify(call)).join(' then ')}.`
      : `Available command: ${JSON.stringify(command)}.`);
  }
  // (A stated line is no demand: `stated` and the no-way `findings` let a caller tell the two apart.)
  const result = { verdicts, observation: [...observations, ...stated].join(' '),
    reminder: [...observations.map((line, i) => `${line} ${suggestions[i]}`), ...stated].join(' '),
    ...(stated.length ? { stated: stated.join(' '), findings } : {}) };
  // WITNESSJOINS F12 (i): what a finish states once the task's one push is spent: each firm finding (never a question to
  // the agent, never a ready call) and what the page offers no way to apply. Never enumerable: the result's shape is unchanged.
  Object.defineProperty(result, 'firm', { value: [...firm, ...stated].join(' '), enumerable: false });
  return result;
}
