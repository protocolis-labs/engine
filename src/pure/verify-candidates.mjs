// ENUM29 (29 Oct 2026): the verification candidates the engine enumerates for a write act, for a chooser that answers
// typed choice questions over enumerated candidates and cannot compose text (second provisional C3(c) [C011], C8
// [C017]; UF24's Fast and Ultrafast modes). Each candidate is a predicate the confirm contract accepts (PAIR29:
// `shows`, `gone`, `change` with optional `around`), tagged with its source and labelled in a closed vocabulary plus
// the words the listing already shows (the target's label, a region's name, a count, a heading): disclosure parity
// with the listing the chooser reads. At most eight per act, in a fixed order, deduped by form and args. Pure: JSON
// in, JSON out; no I/O, no clock, no site strings. See verify-candidates.spec.md beside this file; golden vectors in
// tests/vectors/verify-candidates.vectors.json.
// Fix round 1 (30 Oct): a learned read is offered only when every word of its predicate is in the current listing (its
// words stay with the reader otherwise); the address is offered for a link-like control, a control the surface flags as
// a pager, or a search submit — never for a fill, check or select, never by a label's words; every change anchor is one
// the wait can find (no clipped tail, one token of three letters or digits; a fact anchors on its one-token value or
// its key line); the confirm's pick carries the act's own candidate's source; the drive enumerates from the page as the
// chooser's own question shows it (chooserListing). Fix round 2: every source's predicate words pass the exact sent
// page + per-act criterion word set; SEARCH takes an address only on a listed text/search field; count headings
// precede key-anchored facts. Document-local address suppression is supplied by the drive (no clock/state here).

import { actionCandidates, typeSafePage } from './fast-choice.mjs';
import { actProspectiveKey, ACT_EXCLUDED_VARIANTS } from './act-record.mjs'; // (BUNDLE31 fix round 3: the one prospective key, recomputed here from the emitted action; fix round 4: the variants it never covers)

export const VERIFY_SOURCES = Object.freeze(['learned', 'shape', 'state', 'region', 'address', 'count', 'heading']);
export const VERIFY_FORMS = Object.freeze(['shows', 'gone', 'change']);
export const MAX_VERIFY_CANDIDATES = 8;
export const MAX_PAGE_VERIFY_CANDIDATES = 24;
export const MAX_PICK_INDEX = 255;
const MAX_WORDS = 200;      // the contract's bound on a predicate's words
const MAX_AROUND = 50;      // the contract's bound on a change's distance (lines)
const ARGS_KEYS = ['shows', 'gone', 'change', 'around'];
// The write operations a chooser decides (fast-surface) and the engine's own write acts (the confirm contract's ops).
const WRITE_OPS = new Set(['CLICK', 'FILL', 'SEARCH', 'SELECT', 'CHECK', 'clickPhrase', 'check', 'fill', 'submit', 'press', 'drag']);
const CHECK_OPS = new Set(['CHECK', 'check', 'SELECT']);
const FILL_OPS = new Set(['FILL', 'fill']);
// The listing's clip mark (fast-surface clip): a label, context, heading or fact cut to the chooser's bound ends in it,
// and no shown line holds that tail.
const CLIP_MARK = '…';
// An anchor the change wait can find on the right line: one token of three or more letters or digits (a lone "x", an
// "Ad" or an arrow selects the first line that happens to hold it, or none).
const ANCHOR_TOKEN = /[\p{L}\p{N}]{3,}/u;
const DIGIT = /\p{Nd}/u;
const SOURCE_WORDS = Object.freeze({
  learned: 'a read that confirmed this control before', shape: 'a read that confirmed controls of this shape',
  state: "the control's own state", region: 'the region holding it', address: 'the address', count: 'a count near it',
  heading: 'a heading near it',
});

const str = value => (value === null || value === undefined ? '' : String(value));
const flat = value => str(value).replace(/\s+/gu, ' ').trim();
// Words the contract takes: 1–200 characters once flattened (longer ones are cut at a word, so no half word is named).
function words(value) {
  const text = flat(value);
  if (!text) return null;
  if (text.length <= MAX_WORDS) return text;
  const cut = text.slice(0, MAX_WORDS);
  const at = cut.lastIndexOf(' ');
  return (at > 40 ? cut.slice(0, at) : cut).trim() || null;
}
// Words a change wait can anchor on: the contract's words, not ending in the clip mark, with an anchor token.
const anchor = value => { const w = words(value); return w !== null && !w.endsWith(CLIP_MARK) && ANCHOR_TOKEN.test(w) ? w : null; };
const tokens = value => flat(value).toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// BUNDLE31 (PAIR29 cut 5): the history source — a read the exact-control memory (reader 1) remembers for a name the listing shows,
// a statement about that name here and no claim about which control it is (fix round 6, the label says so), offered
// to the chooser beside the act's set (fix round 7: past the ordinary reads, never in their places) by its FORM and the control's own listed name, never its words (the
// drive never holds them: the describe reply's marker is its producer). A pick of it names no `confirm`: the act is sent with
// nothing named and the engine binds the remembered read itself (the silent bind), the receipt saying `confirm.source: "learned"`.
// `HISTORY_SOURCE` is not in VERIFY_SOURCES: no `confirm.pick` ever carries it (the client's and the owner's pick validators stand).
// Fix round 2 (decisions 1 and 2): a history item is ONE op on ONE control — the marker's exact identity (the act kind the listing
// implies: clickPhrase | check | fill; the label, type and group as listed; the control key digest) — admitted into an enumeration
// only when the action line for that exact control and op is among the lines the chooser's question actually emits
// (historyAdmitted, judged in the drive where the question is built); keyed by op, digest and name, never a kind family. Fix round 3:
// the digest is the prospective key (act-record's one function: op, label, group, type, a check's polarity) and admission is its
// equality between the marker and the emitted line's own recomputation — never a name.
// Fix round 7 (Sol r6): history capacity is its own. A history item never takes an ordinary read's place: the act's set keeps its 8
// and the union its 24, and history rides BESIDE them, after the last ordinary read, at most 1 per act and 8 in the union, so every
// ordinary read keeps its place and its index and a chooser that never picks history dispatches what it would have.
export const HISTORY_SOURCE = 'history';
export const MAX_HISTORY_PER_ACT = 1;
export const MAX_HISTORY_IN_UNION = 8;
export const HISTORY_FORMS = Object.freeze(['shows', 'gone', 'change-about-target', 'change']);
export const HISTORY_OPS = Object.freeze(['clickPhrase', 'check', 'fill']);
const HISTORY_FORM_WORDS = Object.freeze({ shows: 'the page shows what it showed after it before', gone: 'a line goes as it went before',
  'change-about-target': 'lines change around it as they did before', change: 'the page changes as it did before' });
// historyCandidate({form, control, op, type?, group?, key?}) → the candidate (frozen), or null when the marker is not one (a form
// outside the closed list, an op outside the closed list, no control name); `args` carries the control's listed name and its exact
// identity (op; type and group as listed; the control key digest) — what the pick is validated against — never a predicate.
export function historyCandidate(input) {
  if (!record(input) || input.source !== HISTORY_SOURCE || !HISTORY_FORMS.includes(input.form) || !HISTORY_OPS.includes(input.op)) return null;
  const control = flat(input.control);
  if (!control) return null;
  const identity = { control, op: input.op, ...(typeof input.type === 'string' && input.type !== '' ? { type: input.type } : {}),
    ...(typeof input.group === 'string' && input.group !== '' ? { group: input.group } : {}), ...(typeof input.key === 'string' && input.key !== '' ? { key: input.key } : {}) };
  return Object.freeze({ form: input.form, args: Object.freeze(identity), source: HISTORY_SOURCE,
    label: `remembered for this name here: ${HISTORY_FORM_WORDS[input.form]} ("${control}")`, ...(Number.isInteger(input.i) ? { i: input.i } : {}) });
}
// Fix round 3 — THE RULE: a history item is admitted for an emitted action line by DIGEST EQUALITY of the prospective key — the act
// the line would emit, computed by act-record's one function from the element's own structured identity (`source`: the listed label,
// group and type, carried by fast-surface's projection; an option's is its field's) and the act's deciding parameter (a CHECK line's
// polarity is the opposite of the box's listed state) — never by a name, a kind family or a weaker match. A marker with no key, an
// element with no source, or two emitted lines of one digest (twins the chooser lists apart) admit nothing.
const PROSPECTIVE_OPS = Object.freeze({ CLICK: 'clickPhrase', FILL: 'fill', SELECT: 'fill', CHECK: 'check' });
const sameName = (a, b) => { const x = flat(a).toLowerCase(); return x !== '' && x === flat(b).toLowerCase(); };
const FIELD_KINDS = new Set(['field', 'option', 'checkbox', 'radio', 'switch']);
function prospectiveOf(action, element) {
  if (!record(action) || !record(element) || !Number.isInteger(action.target) || action.target !== element.i || !record(element.source)) return null;
  // Fix round 4 (decision 3): a line carrying a command variant the key does not cover (follow, download, typeOnly, toPick, within,
  // pick — reader 1 keys them; the chooser's initial lines never carry one) is no act of the marker's identity: nothing admits.
  if (ACT_EXCLUDED_VARIANTS.some(variant => action[variant] !== undefined)) return null;
  const op = PROSPECTIVE_OPS[action.op];
  const kind = str(element.kind).toLowerCase();
  if (op === 'clickPhrase') return FIELD_KINDS.has(kind) ? null : actProspectiveKey({ op, label: element.source.label });
  if (op === 'fill') return (action.op === 'FILL' ? kind === 'field' : kind === 'option') ? actProspectiveKey({ op, label: element.source.label, group: element.source.group, type: element.source.type }) : null;
  if (op === 'check') return ['checkbox', 'radio', 'switch'].includes(kind) ? actProspectiveKey({ op, label: element.source.label, group: element.source.group, type: element.source.type, checked: element.checked !== true }) : null;
  return null;
}
// historyAdmitted({markers, actions, elements}) → the history items the chooser's question admits: for each marker (the describe's
// `bundled`, its exact identity: `key`, the prospective key the owner computed from the listing) the emitted action lines (`actions`
// as fast-choice rendered them: the six-field typing cap, the element rank cap and every other cut honoured by construction) whose own
// recomputed digest equals it — the lines of ONE listed control (a select field's option lines share its identity: their rows carry
// the same `source`); the item is rebuilt on that control's label (an option's: its field) as the emitted line shows it, and carries
// the first such element's index. A marker with no key, no such line, a line on a row the chooser folds from several controls, or
// lines of one digest on two listed controls contributes nothing.
export function historyAdmitted({ markers = [], actions = [], elements = [] } = {}) {
  const out = [];
  const rows = Array.isArray(elements) ? elements : [];
  const folded = element => element.duplicate === true || (Number.isInteger(element.count) && element.count > 1);
  const lines = (Array.isArray(actions) ? actions : []).filter(action => record(action) && Number.isInteger(action.target) && PROSPECTIVE_OPS[action.op] !== undefined)
    .map(action => ({ action, key: prospectiveOf(action, rows[action.target]) })).filter(line => line.key !== null);
  for (const marker of Array.isArray(markers) ? markers : []) {
    // (Fix round 7: a pick gives up a read, so a marker reader 1 could not bind on this view stays a marker and offers nothing.)
    if (!record(marker) || marker.source !== HISTORY_SOURCE || marker.binds !== true || !HISTORY_OPS.includes(marker.op) || typeof marker.key !== 'string' || marker.key === '') continue;
    const own = lines.filter(line => line.key === marker.key && PROSPECTIVE_OPS[line.action.op] === marker.op);
    if (own.length === 0) continue;
    const element = rows[own[0].action.target];
    if (own.some(line => folded(rows[line.action.target]) || rows[line.action.target].source !== element.source)) continue;
    const name = element.kind === 'option' ? element.field : element.label;
    const item = historyCandidate({ ...marker, control: name, i: element.i });
    if (item) out.push(item);
  }
  return out;
}
// A history item (admitted above) is this act's own when the act's target element, for the act's op, recomputes the item's own
// digest (the prospective key of the act the drive emits for it — the same function, the same fields; an option of the admitted
// field is that field's act); a target with no structured identity (a control APC resolved after an ambiguity) takes none.
function historyForTarget(item, target, op) {
  return record(target) && Number.isInteger(target.i) && typeof item.args.key === 'string' && prospectiveOf({ op, target: target.i }, target) === item.args.key;
}
function historyFor(item, elements, op = null) {
  const read = record(item) && item.source === HISTORY_SOURCE && record(item.args) ? item : historyCandidate(item);
  if (!read || !Number.isInteger(read.i)) return null;
  const rows = Array.isArray(elements) ? elements : [];
  return rows.some(e => historyForTarget(read, e, op ?? (record(e) && Array.isArray(e.ops) ? e.ops.find(o => PROSPECTIVE_OPS[o] === read.args.op) : null))) ? read : null;
}

// candidateKey(candidate) → the key a candidate is deduped by: its form and its args, words case-folded.
// (BUNDLE31: a history candidate's key is its form, its op, the control key digest and the control's name; every other candidate's key is as before.)
export function candidateKey(candidate = {}) {
  const args = record(candidate.args) ? candidate.args : {};
  if (candidate.source === HISTORY_SOURCE) return JSON.stringify([HISTORY_SOURCE, candidate.form ?? null, args.op ?? null, args.key ?? null, flat(args.control).toLowerCase()]);
  const low = value => (typeof value === 'string' ? flat(value).toLowerCase() : value);
  return JSON.stringify([candidate.form ?? null, low(args.shows ?? null), low(args.gone ?? null), low(args.change ?? null), args.around ?? null]);
}

function describeForm(form, args) {
  if (form === 'change') return args.change === true ? 'the page changes' : `lines change around "${args.change}"`;
  if (form === 'gone') return `"${args.gone}" no longer shows`;
  return `the page shows "${args.shows}"`;
}
const candidate = (form, args, source) => Object.freeze({ form, args: Object.freeze(args), source, label: `${SOURCE_WORDS[source]}: ${describeForm(form, args)}` });
const change = (text, source) => { const w = anchor(text); return w === null ? null : candidate('change', { change: w }, source); };

// learnedCandidate(input) → a candidate from a reader's predicate ({form, args} as this module writes them, or the
// bare predicate {shows?, gone?, change?, around?}) with source learned | shape; null when the contract would refuse it
// or the change wait could not anchor its words. The shape only: whether its words may be offered on a page is the
// enumerators' question (listedWords), asked against the current listing.
export function learnedCandidate(input) {
  if (!record(input)) return null;
  // The bare form carries its source (and may carry a label) beside the predicate's own keys.
  const raw = record(input.args) ? input.args : Object.fromEntries(Object.entries(input).filter(([key]) => !['source', 'label'].includes(key)));
  if (!Object.keys(raw).every(key => ARGS_KEYS.includes(key))) return null;
  const args = {};
  for (const key of ['shows', 'gone']) if (raw[key] !== undefined) { const w = words(raw[key]); if (w === null || w.endsWith(CLIP_MARK)) return null; args[key] = w; }
  if (raw.change !== undefined) {
    if (raw.change === true) args.change = true;
    else { const w = anchor(raw.change); if (w === null) return null; args.change = w; }
  }
  if (raw.around !== undefined) {
    if (args.change === undefined || !Number.isSafeInteger(raw.around) || raw.around < 0 || raw.around > MAX_AROUND) return null;
    args.around = raw.around;
  }
  const form = args.change !== undefined ? 'change' : args.shows !== undefined ? 'shows' : args.gone !== undefined ? 'gone' : null;
  if (form === null) return null;
  const source = input.source === 'shape' ? 'shape' : 'learned';
  return Object.freeze({ form, args: Object.freeze(args), source, label: `${SOURCE_WORDS[source]}: ${describeForm(form, args)}` });
}

// listedWords({model, elements, op}) → the current listing tokens (case-folded). A chooser listing uses only the
// exact sent page and this target/op's action criteria. Raw listing callers retain their model/element semantics.
// Every candidate's predicate words must belong to this set; fixed label vocabulary adds no page-specific words.
export function listedWords({ model = {}, elements = [], op = null } = {}) {
  const page = record(model) ? model : {};
  // A chooser listing carries only words from the exact page and criteria sent by fast-choice. A target's raw
  // context/value never enlarges this set. For an act, only its own operation's criteria are added to the page.
  if (record(page.chooserWords)) {
    const actions = (page.chooserWords.actions ?? []).filter(a => op === null || (a.op === op
      && elements.some(e => record(e) && Number.isInteger(e.i) && e.i === a.target)));
    return new Set([...(page.chooserWords.page ?? []), ...actions.flatMap(a => a.words)]);
  }
  const parts = [page.title, page.text, page.found];
  for (const element of Array.isArray(elements) ? elements : []) if (record(element)) parts.push(element.label, element.context, element.value);
  for (const heading of Array.isArray(page.headings) ? page.headings : []) parts.push(heading);
  for (const fact of Array.isArray(page.facts) ? page.facts : []) { if (record(fact)) parts.push(fact.key, fact.value); else parts.push(fact); }
  for (const alert of Array.isArray(page.alerts) ? page.alerts : []) parts.push(alert);
  for (const dialog of Array.isArray(page.dialogs) ? page.dialogs : []) if (record(dialog)) parts.push(dialog.label);
  return new Set(parts.flatMap(tokens));
}
// Whether a candidate's words are all in the listing (a change of the whole page names none and always is).
function listedCandidate(item, listing) {
  const text = [item.args.shows, item.args.gone, typeof item.args.change === 'string' ? item.args.change : null].filter(value => typeof value === 'string').join(' ');
  if (!text) return true;
  const own = tokens(text);
  return own.length > 0 && own.every(token => listing.has(token));
}

// The model's listed counts, each as the line the change wait anchors on: a fact whose value carries a digit — the
// value when it is one token the wait can anchor (`1,204`, `$12.99`), else the fact's KEY line (`Certification`, `User
// Score`: a value joined from several controls is no shown line). One-token counts and digit headings take places
// before key-anchored facts, so a filter option list cannot crowd out a count heading.
// Facts are the describe reply's {key, value} rows, or the lines a chooser's state shows them as ("key: value").
function listedCounts(model) {
  const values = [], headings = [], keys = [];
  // A true one-token count and a count heading take places before a fact anchored on its key (which may be a
  // filter option list). Only anchorable lines consume places.
  const fact = (key, value) => {
    if (!DIGIT.test(value)) return;
    const direct = !/\s/u.test(value) && anchor(value) !== null;
    const line = anchor(direct ? value : key);
    if (line !== null) (direct ? values : keys).push(line);
  };
  for (const row of Array.isArray(model.facts) ? model.facts : []) {
    if (record(row)) { fact(flat(row.key), flat(row.value)); continue; }
    const line = flat(row);
    const at = line.indexOf(': ');
    if (at >= 0) fact(line.slice(0, at), line.slice(at + 2)); else fact(line, line);
  }
  for (const heading of Array.isArray(model.headings) ? model.headings : []) {
    const line = DIGIT.test(flat(heading)) ? anchor(heading) : null;
    if (line !== null) headings.push(line);
  }
  return [...values, ...headings, ...keys];
}
const listedHeadings = model => (Array.isArray(model.headings) ? model.headings : []).filter(h => !DIGIT.test(flat(h))).map(anchor).filter(h => h !== null);

// The act turns a page: a link-like control (a link, a control with an address, an activation of type link), a control
// the surface marks as a pager by its own flag (`pager`: the describe model carries none on its rows today), or a
// search submit; never a fill, check or select, and never by a label's words alone — a numeric label (a rating, a
// quantity, a filter's bound) or a "Next" on a box is no page turn.
function looksLikeNavigation(target, op) {
  if (CHECK_OPS.has(op) || FILL_OPS.has(op)) return false;
  if (op === 'SEARCH') return record(target) && ['text', 'search'].includes(str(target.type).toLowerCase());
  if (op === 'submit') return true;
  if (!record(target)) return false;
  return target.kind === 'link' || (typeof target.href === 'string' && target.href.length > 0)
    || str(target.type).toLowerCase() === 'link' || target.pager === true;
}

// verificationCandidates({model, target, op, learned}) → at most eight candidates {form, args, source, label} for a
// write act on `target` (a fast-surface element, or null for a click by words), in this order: the learned
// candidates whose words the listing shows (the leading ones, C3(d)), the control's own state (a disclosure: lines
// change around its words; a box, a switch, a toggle, a tab and a field name nothing — the derived read covers them),
// the region holding it (its listed context, a dialog's label, the first live region the model lists), the address
// when the act turns a page, a count near it (at most two), a heading near it (at most two). Deduped by form and args.
export function verificationCandidates({ model = {}, target = null, op = 'CLICK', learned = [], suppressAddress = false } = {}) {
  const page = record(model) ? model : {};
  const control = record(target) ? target : null;
  const out = [], seen = new Set(), history = [];
  const listing = listedWords({ model: page, elements: control ? [control] : [], op });
  const add = item => {
    if (!item || out.length >= MAX_VERIFY_CANDIDATES || !listedCandidate(item, listing)) return;
    const key = candidateKey(item);
    if (seen.has(key)) return;
    seen.add(key);
    out.push(item);
  };
  if (Array.isArray(learned) && learned.length) {
    for (const item of learned) {
      // BUNDLE31: a history item rides beside the act's set when it is this act's own — admitted for this very element (by index) and
      // this op (fix round 2) — at most one, past the ordinary reads (fix round 7).
      if (record(item) && item.source === HISTORY_SOURCE) { const read = historyFor(item, control ? [control] : [], op); if (read && history.length < MAX_HISTORY_PER_ACT && listedCandidate(read, listing)) history.push(read); continue; }
      const read = learnedCandidate(item); if (read && listedCandidate(read, listing)) add(read);
    }
  }
  if (!WRITE_OPS.has(op)) return [...out, ...history];
  if (control && control.disclosure === true && !CHECK_OPS.has(op) && !FILL_OPS.has(op)) add(change(control.label, 'state'));
  const regions = [];
  if (control && control.kind !== 'link' && flat(control.context) && !flat(control.context).startsWith('/')) regions.push(control.context);
  if (control && control.region === 'dialog') {
    const dialog = (Array.isArray(page.dialogs) ? page.dialogs : []).find(d => record(d) && flat(d.label));
    if (dialog) regions.push(dialog.label);
  }
  const live = (Array.isArray(page.alerts) ? page.alerts : []).map(flat).find(Boolean);
  if (live) regions.push(live);
  for (const name of regions.slice(0, 2)) add(change(name, 'region'));
  if (!suppressAddress && looksLikeNavigation(control, op)) add(candidate('change', { change: true }, 'address'));
  for (const count of listedCounts(page).slice(0, 2)) add(change(count, 'count'));
  for (const heading of listedHeadings(page).slice(0, 2)) add(change(heading, 'heading'));
  return [...out, ...history];
}

// A document-local control key for timed-out address reads. Ranking indexes and mutable values do not identify a
// different control; the drive owns document identity and lifetime, so this module remains pure.
export function verificationControlKey(target = null) {
  return JSON.stringify(['kind', 'label', 'context', 'field', 'option', 'href', 'type'].map(key => {
    const value = record(target) ? flat(target[key]) : '';
    return key === 'href' ? value.slice(0, 200) : value; // ambiguity receipts bound an address to 200 characters
  }));
}

// pageVerificationCandidates({model, elements, learned, max}) → the union of the candidates of every listed element
// that takes a write operation, in the elements' order (the chooser's), deduped, at most `max` (24): what one
// confirm choice can offer beside the action choice before the chooser has chosen the action. History rides past them, at most 8.
export function pageVerificationCandidates({ model = {}, elements = [], learned = [], max = MAX_PAGE_VERIFY_CANDIDATES, addressSuppressed = [] } = {}) {
  const bound = Number.isSafeInteger(max) && max > 0 ? Math.min(max, MAX_PICK_INDEX + 1) : MAX_PAGE_VERIFY_CANDIDATES;
  const out = [], seen = new Set(), history = [];
  const add = item => {
    if (!item || out.length >= bound) return;
    const key = candidateKey(item);
    if (seen.has(key)) return;
    seen.add(key);
    out.push(item);
  };
  if (Array.isArray(learned) && learned.length) {
    const listing = listedWords({ model, elements });
    for (const item of learned) {
      // BUNDLE31: a history item rides beside the union only when admitted for one of the elements the chooser is sent (historyAdmitted, by
      // index and op; fix round 2); its pick is validated against the act's own set. It counts against its own eight, never the 24 (fix round 7).
      if (record(item) && item.source === HISTORY_SOURCE) {
        const read = historyFor(item, elements), key = read ? candidateKey(read) : null;
        if (read && history.length < Math.min(MAX_HISTORY_IN_UNION, MAX_PICK_INDEX + 1 - bound) && !seen.has(key)) { seen.add(key); history.push(read); }
        continue;
      }
      const read = learnedCandidate(item); if (read && listedCandidate(read, listing)) add(read);
    }
  }
  for (const element of Array.isArray(elements) ? elements : []) {
    if (!record(element) || !Array.isArray(element.ops)) continue;
    for (const op of element.ops) {
      if (!WRITE_OPS.has(op)) continue;
      for (const item of verificationCandidates({ model, target: element, op, suppressAddress: addressSuppressed.includes(verificationControlKey(element)) })) add(item);
    }
  }
  return [...out, ...history];
}

// chooserListing({state, elements, ops, phrases}) → the page as the chooser's own question shows it (fast-choice's page block: url, title,
// headings, facts, found, text — fast-surface's stateOf, clipped as the chooser reads them), as the model the
// enumeration reads. Both page strings and per-act criteria words come from fast-choice's own renderers. Raw
// context is never a word source. A live region/dialog label is carried only when the sent page block carries it.
export function chooserListing({ state = {}, elements = [], ops = [], phrases = [] } = {}) {
  const page = typeSafePage(record(state) ? state : {});
  const model = record(state?.model) ? state.model : {};
  const actions = actionCandidates({ elements, ops, phrases, dialog: elements.some(e => e.region === 'dialog') });
  const headings = (Array.isArray(page.headings) ? page.headings : []).map(flat).filter(Boolean);
  const facts = (Array.isArray(page.facts) ? page.facts : []).map(flat).filter(Boolean);
  const text = typeof page.text === 'string' ? page.text : '';
  const found = typeof page.found === 'string' ? page.found : '';
  const block = [page.title, ...headings, ...facts, found, text].map(flat).filter(Boolean).join('\n').toLowerCase();
  const carried = value => { const w = flat(value).toLowerCase(); return w.length > 0 && block.includes(w); };
  return {
    url: typeof page.url === 'string' ? page.url : null, title: typeof page.title === 'string' ? page.title : null, headings, facts, text, found,
    alerts: (Array.isArray(model.alerts) ? model.alerts : []).filter(carried),
    dialogs: (Array.isArray(model.dialogs) ? model.dialogs : []).filter(d => record(d) && carried(d.label)),
    chooserWords: {
      page: [...new Set([page.url, page.title, ...page.headings, ...page.facts, page.found, page.text].flatMap(tokens))],
      actions: actions.map(a => ({ op: a.op, target: a.target ?? null, words: tokens(a.words) })),
    },
  };
}

// confirmPickError(pick) → null when `pick` is the chooser's pick as the engine records it ({index, p, confidence,
// source}: an index into the offered candidates, the option's probability and the chooser's confidence in [0, 1], a
// source from the closed list), else what is wrong.
export function confirmPickError(pick) {
  if (!record(pick) || !Object.keys(pick).every(key => ['index', 'p', 'confidence', 'source'].includes(key))) return 'confirm pick takes {index, p, confidence, source}';
  if (!Number.isSafeInteger(pick.index) || pick.index < 0 || pick.index > MAX_PICK_INDEX) return `confirm pick index is an integer from 0 to ${MAX_PICK_INDEX}`;
  for (const key of ['p', 'confidence']) {
    if (typeof pick[key] !== 'number' || !Number.isFinite(pick[key]) || pick[key] < 0 || pick[key] > 1) return `confirm pick ${key} is a number from 0 to 1`;
  }
  if (!VERIFY_SOURCES.includes(pick.source)) return `confirm pick source is one of ${VERIFY_SOURCES.join(', ')}`;
  return null;
}

// confirmFromPick({pick, candidates, bar}) → {confirm, why}: the act's `confirm` parameter from the chooser's pick
// (readConfirmPick in fast-choice) when the pick clears the bar and names one of the act's own candidates — the
// predicate's args with the pick beside them ({index, p, confidence, source}; the source is the act's own
// candidate's, the union's wording stays with the chooser's label) — else null with why: none (no pick), below_bar,
// not_for_target (the read is not one of this act's candidates).
export function confirmFromPick({ pick = null, candidates = [], bar = 0.5 } = {}) {
  if (!record(pick)) return { confirm: null, why: 'none' };
  const confidence = typeof pick.confidence === 'number' && Number.isFinite(pick.confidence) ? Math.min(1, Math.max(0, pick.confidence)) : 0;
  const level = typeof bar === 'number' && Number.isFinite(bar) ? Math.min(1, Math.max(0, bar)) : 0.5;
  if (confidence < level) return { confirm: null, why: 'below_bar' };
  const key = candidateKey(pick);
  const own = (Array.isArray(candidates) ? candidates : []).find(c => record(c) && candidateKey(c) === key);
  if (!own) return { confirm: null, why: 'not_for_target' };
  // BUNDLE31: a history pick names no confirm — the act goes with nothing named and the engine binds the remembered read itself.
  // Fix round 2 (decision 2): the pick must name the candidate's own op and control exactly (the key digest when the candidate has one).
  if (own.source === HISTORY_SOURCE) {
    const picked = record(pick.args) ? pick.args : {};
    if (picked.op !== own.args.op || !sameName(picked.control, own.args.control) || (own.args.key !== undefined && picked.key !== own.args.key)) return { confirm: null, why: 'not_for_target' };
    return { confirm: null, why: null, history: true };
  }
  const p = typeof pick.p === 'number' && Number.isFinite(pick.p) ? Math.min(1, Math.max(0, pick.p)) : confidence;
  const source = VERIFY_SOURCES.includes(own.source) ? own.source : 'learned';
  const index = Number.isSafeInteger(pick.index) && pick.index >= 0 && pick.index <= MAX_PICK_INDEX ? pick.index : 0;
  return { confirm: { ...own.args, pick: { index, p, confidence, source } }, why: null };
}
