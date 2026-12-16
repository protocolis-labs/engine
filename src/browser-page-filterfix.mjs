// FILTERFIX36 (10 Nov 2026): the filter, sort and search commands stop with what the page offers.
//
// refine came back ok 5 times in 81 on the long tasks, often with a reply that gave the agent nothing to act on: a
// sort menu the reader did not recognise was "not offered", a missing facet printed an empty "facets here:", a refused
// search named no field, and one criterion that held was lost inside a plain not-ok. Everything here writes replies;
// nothing here presses, types or navigates (but section S at the end, which serves the acting value). Each rule is
// for a class of markup, never a site.
//
// The rules are always on (src/apc-filterfix.mjs; the switch APC_FILTERFIX was removed, 11 Nov 2026).
import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { boundedPageWordsSource } from './browser-page-surface-actions.mjs';
import { withControlName } from './pure/control-name.mjs'; // ONE NAME FORM (0.10.5 switch 2): groupListingSource's text form

export { coverForbidsLabel, coverLayered, filterFixActs, filterFixOn, labelPressAllowedAfter } from './apc-filterfix.mjs';

const clip = (text, length = 60) => `${text ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, length);
const distinct = (list, length = 60) => {
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const text = clip(item, length);
    const key = text.toLowerCase();
    if (text && !seen.has(key)) { seen.add(key); out.push(text); }
  }
  return out;
};

/**
 * A1. The page side: the shown controls that say sort, for a refine that recognised no sort control. A button, a
 * link, a summary, a select or a combobox whose own name carries the reader's sort words ("Sort by : Featured"), or
 * one that stands straight after a short text that does ("Sort:" then "Default"). Names only, masked as every read
 * is; at most `limit` of them; the page's thread is held `budgetMs` at most. Where no control says it, up to three
 * shown texts that do. Read in the isolated world; closes over nothing but the secret display contract.
 */
function sortWordsInDocumentSource({ budgetMs = 150, limit = 6 } = {}) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const reader = options => __APC_BOUNDED_PAGE_WORDS__(secret, options);
  const began = performance.now();
  const late = () => performance.now() - began > budgetMs;
  const clean = text => `${text ?? ''}`.replace(/\s+/gu, ' ').trim();
  // (The facet reader's sort words, browser-page-facets SORT_WORDS, less "arrange": a button that arranges a visit
  // is no sort.)
  const SORT = /\bsort(?:ed|ing)?\b|\border(?:ed)?\s+by\b/iu;
  const CONTROLS = 'button, [role~="button"], [role~="combobox"], summary, a, select, input[type="button"]';
  const shown = element => {
    const box = element.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && (typeof element.checkVisibility !== 'function'
      || element.checkVisibility({ visibilityProperty: true }));
  };
  const privateOne = element => {
    try { return secret.explicit(element) || !!secret.classify(element); } catch { return true; }
  };
  const nameOf = control => {
    if (privateOne(control)) return '';
    if (control.tagName === 'SELECT') {
      return clean(secret.redactLabelled(`${control.getAttribute('aria-label')
        || [...(control.labels ?? [])].map(label => `${label.textContent ?? ''}`.slice(0, 200)).join(' ') || ''}`)).slice(0, 60);
    }
    const wording = reader({ ms: 20, nodes: 512, characters: 2_048 }).words(control, { rendered: true }).replaceAll('￼', '[masked]');
    const button = control.tagName === 'INPUT';
    const fallback = `${control.getAttribute('aria-label') || control.title || (button ? control.getAttribute('value') : '') || ''}`.slice(0, 512);
    return clean(wording || secret.redactLabelled(fallback)).slice(0, 60);
  };
  // What a control says before any layout is asked: its own words, never a select's options.
  const rawOf = control => (control.tagName === 'SELECT'
    ? `${control.getAttribute('aria-label') ?? ''} ${[...(control.labels ?? [])].map(label => `${label.textContent ?? ''}`.slice(0, 200)).join(' ')}`
    : `${control.getAttribute('aria-label') ?? ''} ${control.getAttribute('title') ?? ''} ${`${control.textContent ?? ''}`.slice(0, 200)}`);
  // The words straight before a control in its own holder: a text ("Sort:"), or a short element that holds no control.
  const besideOf = control => {
    let said = '';
    for (let node = control.previousSibling, steps = 0; node && steps < 4 && clean(said).length === 0; node = node.previousSibling, steps += 1) {
      if (node.nodeType === 3) said = `${node.data}`.slice(-80);
      else if (node.nodeType === 1) {
        if (/^(?:SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/u.test(node.tagName)) continue;
        if (node.matches(CONTROLS) || node.matches('input, textarea') || node.querySelector(`${CONTROLS}, input, textarea`) !== null) return '';
        if (privateOne(node)) return '';
        said = `${node.textContent ?? ''}`.slice(0, 80);
      }
    }
    said = clean(secret.redactLabelled(said));
    return said.length > 0 && said.length <= 40 ? said : '';
  };
  const controls = [];
  const taken = new Set();
  let truncated = false;
  const found = document.querySelectorAll(CONTROLS);
  for (let index = 0; index < found.length && controls.length < limit; index += 1) {
    if (index >= 3_000 || (index % 32 === 0 && late())) { truncated = true; break; }
    const control = found[index];
    if (control.disabled === true || control.getAttribute('aria-disabled') === 'true') continue;
    const own = SORT.test(rawOf(control));
    const beside = own ? '' : besideOf(control);
    if (!own && !SORT.test(beside)) continue;
    if (!shown(control)) continue;
    const phrase = nameOf(control);
    if (!phrase || (own && !SORT.test(phrase))) continue;
    const key = `${phrase}\u0000${beside}`.toLowerCase();
    if (taken.has(key)) continue;
    taken.add(key);
    controls.push({ phrase, ...(beside ? { beside } : {}) });
  }
  // No control says it: the shown texts that do (a label beside a menu drawn with no control markup).
  const texts = [];
  if (controls.length === 0 && !truncated && document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let steps = 0;
    for (let text = walker.nextNode(); text && texts.length < 3; text = walker.nextNode(), steps += 1) {
      if (steps >= 20_000 || (steps % 256 === 0 && late())) { truncated = true; break; }
      if (text.data.length > 200 || !SORT.test(text.data)) continue;
      const holder = text.parentElement;
      if (!holder || /^(?:SCRIPT|STYLE|TEMPLATE|NOSCRIPT|OPTION|TITLE)$/u.test(holder.tagName) || !shown(holder) || privateOne(holder)) continue;
      const said = clean(secret.redactLabelled(text.data));
      if (said.length > 0 && said.length <= 40 && !texts.includes(said)) texts.push(said);
    }
  }
  return { controls, ...(texts.length > 0 ? { texts } : {}), truncated: truncated || late() };
}
export const sortWordsInDocument = composeSecretPageFunction(pageFunctionOfText(`${sortWordsInDocumentSource.toString()
  .replace('__APC_BOUNDED_PAGE_WORDS__', () => `(${boundedPageWordsSource})`)}`));

/**
 * C22 (the by-hand route): ONE bounded, read-only listing of the groups whose heading says `words`, for a criterion the
 * engine found no usable control for (or no option of). Each group: its heading, and its options with their state (on,
 * disabled, shown). Reads text and states only: never a value, never a password, hidden, card or one-time-code field;
 * no click, no input, no navigation, no write. Budget `budgetMs` of the page's thread, 2500 holders, 4 groups, 24 options.
 * Read in the isolated world; closes over nothing.
 */
function groupListingSource({ words = [], budgetMs = 200 } = {}) {
  const began = performance.now();
  const late = () => performance.now() - began > budgetMs;
  const clean = text => `${text ?? ''}`.replace(/\s+/gu, ' ').trim();
  // ONE NAME FORM: the words and a heading in the one TEXT form, both sides (as facetWords reads a facet).
  const controlText = __APC_CONTROL_TEXT__;
  const textOf = value => controlText(`${value ?? ''}`.normalize('NFKC')).toLowerCase();
  const wanted = (Array.isArray(words) ? words : []).map(textOf).filter(Boolean).slice(0, 6);
  const shown = element => { const box = element.getBoundingClientRect(); return box.width > 0 && box.height > 0; };
  const PRIVATE = 'input[type="password"], input[type="hidden"], [autocomplete*="cc-"], [autocomplete="one-time-code"]';
  const nameOf = element => clean(element.tagName === 'SELECT'
    ? (element.getAttribute('aria-label') || [...(element.labels ?? [])].map(label => `${label.textContent ?? ''}`.slice(0, 80)).join(' '))
    : (element.getAttribute('aria-label') || [...(element.labels ?? [])].map(label => `${label.textContent ?? ''}`.slice(0, 80)).join(' ')
      || `${element.textContent ?? ''}`.slice(0, 120))).slice(0, 40);
  const groups = [];
  const seen = new Set();
  const holders = document.querySelectorAll('fieldset, [role="group"], [role="radiogroup"], [role="listbox"], select, details, section, aside, form, ul, div');
  for (let index = 0; index < holders.length && index < 2_500 && groups.length < 4; index += 1) {
    if (index % 32 === 0 && late()) break;
    const holder = holders[index];
    if (holder.matches(PRIVATE) || holder.closest(PRIVATE)) continue;
    const heading = holder.tagName === 'SELECT' ? (holder.labels?.[0] ?? holder)
      : holder.querySelector(':scope > legend, :scope > summary, :scope > h2, :scope > h3, :scope > h4, :scope > label, :scope > button');
    const head = heading ? nameOf(heading) : '';
    const low = textOf(head);
    if (!head || !wanted.some(word => low.includes(word) || (low.length >= 3 && word.includes(low)))) continue;
    const select = holder.tagName === 'SELECT';
    const inner = (select ? [...holder.options]
      : [...holder.querySelectorAll('option, input[type="checkbox"], input[type="radio"], [role="option"], [role="checkbox"], [role="radio"], [role="menuitem"], [role="switch"], button, a')])
      .filter(element => element !== heading && !element.matches(PRIVATE)).slice(0, 60);
    if (inner.length === 0 || seen.has(inner[0])) continue;
    seen.add(inner[0]);
    const options = inner.slice(0, 24).map(element => {
      const kind = element.matches('input[type="checkbox"], [role="checkbox"], [role="switch"]') ? 'checkbox'
        : element.matches('input[type="radio"], [role="radio"]') ? 'radio' : element.tagName === 'A' ? 'link' : 'option';
      const label = nameOf(element);
      const on = element.checked === true || element.selected === true
        || ['true', 'mixed'].includes(element.getAttribute('aria-checked') ?? element.getAttribute('aria-pressed') ?? element.getAttribute('aria-selected') ?? '');
      return { text: label, kind, ...(on ? { on: true } : {}),
        ...(element.disabled === true || element.getAttribute('aria-disabled') === 'true' ? { disabled: true } : {}),
        ...(select ? {} : { shown: shown(element) }) };
    }).filter(option => option.text);
    groups.push({ group: head, ...(select ? { select: true } : {}), options });
  }
  return { groups, truncated: late() };
}
// (withControlName puts controlText's own source in for its placeholder: the page text names nothing outside itself, and
// carries the text form alone, so the listing's source stays under the bounded page read's 4,096 characters: H11.)
export const groupListingInDocument = composeSecretPageFunction(pageFunctionOfText(`${withControlName(groupListingSource.toString())}`));
const groupListingText = `${withControlName(groupListingSource.toString())}`;
/** The page-function's source as a self-calling expression body, for an op that reads through the page directly. */
export const groupListingExpression = words => `return (${groupListingText})(${JSON.stringify({ words })});`;
// H11: the most characters one listing read's source may hold: the runtime's bounded page read refuses a source over
// 4,096 characters (pageReadBounded), less a margin of 100 (tests/boundedread0105 holds it to the runtime's own bound).
export const GROUP_LISTING_SOURCE_LIMIT = 3_996;
/**
 * H11: the listing's reads for these words. The source carries its words, so long words need more than one read: every
 * word is in exactly one read, in order and whole (never cut), and every read's source is under the limit. `oversize`:
 * a word whose read alone would pass the limit (no read can carry it; then the caller has no listing, never one that
 * left a word out).
 */
export function groupListingReads(words) {
  const sources = [], oversize = [];
  let batch = [];
  for (const word of Array.isArray(words) ? words : []) {
    if (groupListingExpression([word]).length > GROUP_LISTING_SOURCE_LIMIT) { oversize.push(word); continue; }
    if (batch.length > 0 && (batch.length >= 6 || groupListingExpression([...batch, word]).length > GROUP_LISTING_SOURCE_LIMIT)) {
      sources.push(groupListingExpression(batch));
      batch = [];
    }
    batch.push(word);
  }
  if (batch.length > 0) sources.push(groupListingExpression(batch));
  return { sources, oversize };
}
/** H11: the listing's reads merged into one answer: their groups in read order, a group two reads both found once. */
export function groupListingMerged(results) {
  const groups = [], seen = new Set();
  let truncated = false;
  for (const result of Array.isArray(results) ? results : []) {
    if (!result || !Array.isArray(result.groups)) continue;
    if (result.truncated === true) truncated = true;
    for (const group of result.groups) {
      const key = JSON.stringify(group);
      if (!seen.has(key)) { seen.add(key); groups.push(group); }
    }
  }
  return { groups, truncated };
}
/** What the listing answered, bounded, or null. */
export function groupListingSaid(found) {
  return found && Array.isArray(found.groups) ? found.groups.slice(0, 4).map(group => ({ group: clip(group.group, 40), ...(group.select ? { select: true } : {}),
    options: (Array.isArray(group.options) ? group.options : []).slice(0, 24).map(option => ({ text: clip(option.text, 40), kind: option.kind,
      ...(option.on ? { on: true } : {}), ...(option.disabled ? { disabled: true } : {}), ...(option.shown === false ? { shown: false } : {}) })) })) : null;
}

/** A1. What the read above answered, as a criterion carries it: `sortWords` (never more than six), or nothing. */
export function sortWordsSaid(found) {
  if (!found || typeof found !== 'object' || !Array.isArray(found.controls)) return null;
  const entries = [];
  for (const one of found.controls) {
    const phrase = clip(one?.phrase);
    const beside = clip(one?.beside, 40);
    if (phrase) entries.push({ phrase, ...(beside ? { beside } : {}) });
  }
  for (const text of Array.isArray(found.texts) ? found.texts : []) {
    const said = clip(text, 40);
    if (said) entries.push({ text: said });
  }
  return entries.slice(0, 6);
}

/**
 * A3. How many of a refine's criteria held (applied, inside, already_applied; `wider` chips counted apart), and
 * which: the caller's own names. `ok` is not changed by this; it says what a not-ok refine leaves applied.
 */
export function refineHeld(criteria) {
  const list = Array.isArray(criteria) ? criteria : [];
  const held = list.filter(item => ['applied', 'inside', 'already_applied'].includes(item?.status));
  // TOGGLECHIP: a chip on that lets more through than asked stays applied, but is not the asked condition held.
  const wider = list.filter(item => item?.status === 'wider');
  return { count: held.length, of: list.length, names: held.slice(0, 13).map(item => clip(item.name)),
    ...(wider.length > 0 ? { wider: wider.length, widerNames: wider.slice(0, 13).map(item => clip(item.name)) } : {}) };
}

/**
 * A5. What the look showed of a page's filters when a criterion maps to none and no reachable group could be
 * listed: groups read but not reachable (`closed`), containers not opened (`panels`), filter-bar buttons (`bar`), the
 * recognised sort (`sort`); `drawn: false` when the look read no group, no container, no sort and no result count or
 * list at all (a page read before it drew, or one that shows no results). Labels only, as `available` carries them.
 */
export function unmappedSees(facts, { reachable = () => true, results = null } = {}) {
  const groups = (facts?.groups ?? []).filter(group => group?.beyond !== true);
  const closed = distinct(groups.filter(group => !reachable(group)).map(group => group.title)).slice(0, 8);
  const panels = distinct((facts?.inventory?.containers ?? []).filter(one => one?.closed && one.read !== true && one.shown !== false)
    .map(one => one.words)).slice(0, 6);
  const bar = distinct((facts?.facetButtons ?? []).map(button => button?.words)).slice(0, 6);
  const sort = facts?.sort && facts.sort.shown !== false
    ? { label: clip(facts.sort.label) || 'Sort', options: distinct((facts.sort.options ?? []).map(option => option?.label)).slice(0, 6) } : null;
  const listed = Number.isFinite(results?.number) || (Number.isFinite(results?.shown) && results.shown > 0);
  const drawn = groups.length > 0 || panels.length > 0 || bar.length > 0 || sort !== null || listed;
  return { ...(closed.length > 0 ? { closed } : {}), ...(panels.length > 0 ? { panels } : {}), ...(bar.length > 0 ? { bar } : {}),
    ...(sort ? { sort } : {}), ...(drawn ? {} : { drawn: false }) };
}

/**
 * A2. What a refused search can name from the look it already holds: the page's shown fields that take typed words
 * (`fields`, never an identity field, labels only), the shown controls that say search or find (`controls`), and the
 * next call that fits them. `choose` is the search's own field chooser: a field it accepts by its label is listed
 * first and can be searched by label; any other typed field is filled and sent with Enter.
 */
export function searchRefusalOffers(model, choose = null) {
  const TYPED = new Set(['text', 'search', 'searchbox', 'combobox', 'textbox', 'textarea']);
  const IDENTITY = /(?:^|[^\p{L}])(?:e-?mail|user ?name|login|log in|sign in|phone|password|passcode|account|code|card)(?:[^\p{L}]|$)/iu;
  const typed = (model?.fields ?? []).filter(field => field && field.hidden !== true && field.disabled !== true
    && (TYPED.has(field.type ?? 'text') || ['searchbox', 'combobox', 'textbox'].includes(field.role))
    && !['email', 'password', 'tel', 'file', 'checkbox', 'radio', 'hidden'].includes(field.type)
    && clip(field.label).length > 0
    && !IDENTITY.test(`${field.label ?? ''} ${field.placeholder ?? ''} ${field.name ?? ''}`));
  const accepted = label => {
    try { return typeof choose === 'function' && Boolean(choose(model, label)?.field); } catch { return false; }
  };
  const labels = distinct(typed.map(field => field.label));
  const byLabel = labels.filter(accepted);
  const fields = [...byLabel, ...labels.filter(label => !byLabel.includes(label))].slice(0, 6);
  const controls = distinct((model?.activations ?? []).filter(one => one && one.disabled !== true
    && /(?:^|[^\p{L}])(?:search|find)(?:[^\p{L}]|$)/iu.test(`${one.phrase ?? ''}`)).map(one => one.phrase)).slice(0, 4);
  const next = fields.length > 0 && byLabel.includes(fields[0]) ? 'search {"text":…,"label":"<one of fields>"}'
    : fields.length > 0 ? 'fill {"label":"<one of fields>","value":…}, then press {"key":"Enter"}'
      : controls.length > 0 ? 'clickPhrase one of controls, then search again' : null;
  return { fields, controls, next };
}

// ---- S. The search command finds the page's search field (value `on`) -------------------------------------------------
//
// On the long tasks and in the task-breakdown runs `search` answered "no search field" on home pages whose search a
// person finds at once: a textarea in the page's search landmark, a field no label calls search, a button that opens
// the field and carries a keyboard hint in its name, an icon link whose name is a compound word. Main's chooser and
// opener grammar stay as they are; the functions below are asked only where main found nothing, and answer by shape.

// The chooser's own identity words (src/browser-agent-journey-logic.mjs IDENTITY and IDENTITY_WEAK; a lane test holds
// each pair equal). A field put to the chooser as a search field would skip them there, so they are asked here first.
export const SEARCH_IDENTITY = /(?:^|[^\p{L}])(?:e-?mail|user ?name|login|log in|sign in|phone|password|passcode)(?:[^\p{L}]|$)/iu;
export const SEARCH_IDENTITY_WEAK = /(?:^|[^\p{L}])(?:account|code|card)(?:[^\p{L}]|$)/iu;
const SEARCH_TYPED = new Set(['text', 'search', 'searchbox', 'combobox', 'textbox', 'textarea']);

/**
 * S1. The page's search field by where it stands, where main's chooser (`choose`) found none and none was named. A
 * typed field that is shown and enabled is put to main's own chooser again as a search field only when
 *   - it is inside the page's search landmark and the page read says every typed field of the landmark stands so
 *     that a search may use it (`landmark: true`: its own form sends by GET to this site or is itself a search
 *     landmark; a field with no form is a single-line one), or
 *   - its name is the name of the one shown typed field of a form that sends to a search (`formNames`), and no other
 *     field of the look carries that name.
 * Both come from the page (searchFormsInDocument in the actions module); without that read no field is taken.
 * A word in a label or a placeholder is never enough, in any language, and neither is a field's own name: a feedback
 * box that says "couldn't find what you need?", a chat box, a store finder, a booking-code field are not search
 * fields. A field main's chooser leaves out as an identity field (its own two tests, asked here because a search
 * field skips them there) is left out here too. Main's ranking, its demotion of a filter's own box and its "several"
 * answer all still apply, because the choice is main's.
 * Null when no field stands so. Returns { field, by: 'landmark' | 'form' } with the model's own field object, or
 * { field: null, several }.
 */
export function searchFieldWider(model, choose, { formNames = [], landmark = false } = {}) {
  const fields = Array.isArray(model?.fields) ? model.fields : [];
  if (typeof choose !== 'function' || fields.length === 0) return null;
  const inForm = new Set((Array.isArray(formNames) ? formNames : []).map(name => `${name}`.toLowerCase()));
  const carried = new Map();
  for (const field of fields) {
    const name = typeof field?.name === 'string' ? field.name.toLowerCase() : '';
    if (name !== '') carried.set(name, (carried.get(name) ?? 0) + 1);
  }
  const back = new Map();
  const presented = fields.map(field => {
    if (!field || field.disabled === true || field.hidden === true || !SEARCH_TYPED.has(field.type ?? 'text')) return field;
    const said = `${field.label ?? ''} ${field.placeholder ?? ''}`;
    const name = typeof field.name === 'string' ? field.name : '';
    if (SEARCH_IDENTITY.test(`${said} ${name}`) || (SEARCH_IDENTITY_WEAK.test(`${said} ${name}`) && !/search/iu.test(said))) return field;
    const by = field.searchLandmark === true && landmark === true ? 'landmark'
      : name !== '' && inForm.has(name.toLowerCase()) && carried.get(name.toLowerCase()) === 1 ? 'form' : null;
    if (by === null) return field;
    const shaped = { ...field, type: 'search' };
    back.set(shaped, { field, by });
    return shaped;
  });
  if (back.size === 0) return null;
  let found = null;
  try { found = choose({ ...model, fields: presented }, null); } catch { return null; }
  if (found?.field && back.has(found.field)) return back.get(found.field);
  // (Main found none before, so every field it names now is one this rule shaped.)
  if (Array.isArray(found?.several) && found.several.length > 0) return { field: null, several: found.several };
  return null;
}

/**
 * S1, R5-1 (round 5.1). Whether another field of the look (any layer: a dialog's or a popup's too) would answer the
 * fill's search for the field the lane chose: its label said the same way, equal to the chosen field's label or alias
 * or holding it (the fill's partial match), in the same group when the chosen field names one. The fill keeps only the
 * fields of the layer in front before it counts, so such a field may be typed into in place of the one the page read
 * checked: the search then refuses before anything is typed.
 */
export function searchFieldShared(fields, chosen) {
  const said = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const wanted = said(chosen?.label);
  if (wanted === '') return false;
  const group = typeof chosen?.group === 'string' && chosen.group !== '' && chosen.group !== 'default' ? said(chosen.group) : null;
  return (Array.isArray(fields) ? fields : []).some(field => field && field !== chosen
    && (group === null || said(field.group).includes(group) || said(field.name) === group)
    && (said(field.label) === wanted || said(field.alias) === wanted || said(field.label).includes(wanted)));
}

/**
 * B3. Whether a criterion that held before refine closed the panels it had opened stays held: 'url' or 'chip' (what
 * says so), or null. It held then and reads as fallen now only for a reason the closing explains (`why`); the results
 * have not gone back to what they were before it was applied (`resultsWentBack` false: known so; unknown is not
 * false); no control read now says the opposite of what held (`contrary`: an option shown unchecked that was asked
 * on, a box outside its bound, another option chosen); and the address still carries the WHOLE of what it gained for
 * it (`witnessHeld`), or a chip names it (`chipNames`). The last three may be given as functions: they are asked only
 * when everything before them holds, and the chip only when the address does not witness.
 */
export function keepHeldAfterClose({ wasHeld, nowHeld, why, resultsWentBack, contrary, witnessHeld, chipNames } = {}) {
  if (wasHeld !== true || nowHeld === true || !['undone', 'dropped_after_apply'].includes(why)) return null;
  if (resultsWentBack !== false) return null;
  const ask = value => (typeof value === 'function' ? value() === true : value === true);
  // (The page's own current word: no address or chip outvotes it. A control that cannot be read says nothing.)
  if (ask(contrary)) return null;
  return ask(witnessHeld) ? 'url' : ask(chipNames) ? 'chip' : null;
}

/**
 * S2. A search opener's name as a person reads it: a keyboard hint is no part of it ("Search or jump to, type / to
 * search", "Search (Ctrl+K)", "Search /"), and a compound spelling is its words ("searchIcon", "search-button").
 */
export function searchOpenerNameRead(phrase) {
  return `${phrase ?? ''}`.normalize('NFKC')
    .replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2').replace(/(?<=\p{L})[_-]+(?=\p{L})/gu, ' ')
    .replace(/[,;:·|–—-]?\s*\b(?:type|press|hit|use)\s+\S{1,12}\s+to\s+(?:search|focus|open)(?:\s+(?:the\s+)?search)?\b/giu, ' ')
    .replace(/[⌘⌃⌥⇧]\s*\S?/gu, ' ').replace(/(?:^|\s)[/?](?=\s|$)/gu, ' ').replace(/…|\.{3}/gu, ' ')
    .replace(/\s+/gu, ' ').trim();
}

// The mark openSearch gives the opener this rule admitted (main's own scores are whole numbers).
export const SEARCH_WIDER_SCORE = 0.5;

/**
 * S2. The one control that opens the page's search and that main's grammar does not take: shown and enabled, no
 * form's send, no menu item, a button, or a link whose address is the page itself, that only shows or hides
 * (`kind: 'reveal'`; a disclosure counts, as it does for main's own named opener), whose name read as above is a
 * search opener's by main's own scoring (`score`, with no page title: plain opener words only). One name in the
 * page's navigation wins over the same elsewhere; two different names are no answer. `candidates` are openSearch's.
 */
export function searchOpenerWider(candidates, score) {
  if (typeof score !== 'function') return null;
  const admitted = (Array.isArray(candidates) ? candidates : []).filter(one => one && one.safe === true && one.disabled !== true
    && one.submit !== true && one.menuItem !== true && one.toggle !== true && one.offCanvas !== true && one.kind === 'reveal'
    && (one.button === true || one.inputButton === true || one.link === true) && !(one.score > 0 && one.disclosure !== true)
    && typeof one.phrase === 'string' && score(searchOpenerNameRead(one.phrase), true, '') > 0);
  if (admitted.length === 0) return null;
  const nav = admitted.filter(one => one.region === 'nav');
  const pool = nav.length > 0 ? nav : admitted;
  const names = new Set(pool.map(one => searchOpenerNameRead(one.phrase).toLowerCase()));
  return names.size === 1 ? pool[0] : null;
}

/**
 * S3, the page side: is this control the send of a form that holds shown typed fields of its own (a booking form's
 * "Search flights")? Such a send is no search opener: pressed with nothing typed it sends that form.
 */
export function formSendHoldsFieldsInPage(node) {
  const form = node?.form ?? node?.closest?.('form') ?? null;
  if (!form) return false;
  const shown = element => element.isConnected && (typeof element.checkVisibility === 'function'
    ? element.checkVisibility({ visibilityProperty: true }) : element.getClientRects().length > 0);
  let count = 0;
  for (const element of form.elements) {
    if (++count > 400) break;
    if (element !== node && element.matches('input:not([type="hidden" i]):not([type="submit" i]):not([type="button" i]):not([type="image" i]):not([type="reset" i]):not([type="checkbox" i]):not([type="radio" i]), textarea, select')
      && element.disabled !== true && shown(element)) return true;
  }
  return false;
}
// The same question for several of openSearch's held nodes at once, as one page function.
export const formSendsHoldingFields = new Function(`return (result, indexes) => { const holds = ${formSendHoldsFieldsInPage}; return indexes.map(index => holds(result.nodes[index]) === true); };`)();

/**
 * S2, S3. What openSearch's choices become when the lane's opener (`wider`, from searchOpenerWider) takes part; null
 * when they stay main's.
 *   - At the first stage ('legacy'): each of main's choices that is a form's own send holding shown typed fields
 *     (`holding`) is taken out; if none is left the lane's opener stands in. With no such send, main's choices stay.
 *   - At any other stage: the lane's opener is the choice only at the last one with nothing pressed before it
 *     (`mayFallback`), where main has nothing to press (`choices` empty) and its own exact-name fallback has no
 *     candidate (`named` false).
 * The lane's opener carries the lane's own score, which holds it to the lane's conditions when openSearch checks it
 * again before the press.
 */
export function searchOpenerChoice({ choices = [], wider = null, stage, mayFallback = false, named = false, holding = [] } = {}) {
  if (!wider || !Array.isArray(choices)) return null;
  const mine = { ...wider, score: SEARCH_WIDER_SCORE };
  if (stage === 'legacy') {
    const kept = choices.filter(one => !holding.includes(one));
    return kept.length === choices.length ? null : kept.length > 0 ? kept : [mine];
  }
  return mayFallback === true && choices.length === 0 && named !== true ? [mine] : null;
}
