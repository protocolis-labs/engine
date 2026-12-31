// PAIR29 cut 2: the content-free record of one settled write act — the corpus
// the learned verification source reads (second provisional C5, C6). A pure
// projection of a command and its reply into closed vocabularies: no words,
// no values, no addresses; the exact control's identity is the log's keyed
// digest of what the engine already keeps (site template, path template,
// op, role, the agent's target words' bounded digest). Plain JSON in and
// out; JS today, Rust later.
//
// Four consumers answer different questions about confirmation.
// 1. actOutcome is the journal and finish rule for what the operation established.
//    A word predicate needs a before/after observation. A held change predicate
//    already measures a difference. Check and fill also carry their own readbacks.
// 2. The owner's exact-control memory learns a named, rememberable predicate
//    that became true and settles a bound read from the memory's own receipt.
// 3. The shape and route learners interpret the stored pairing. A confirmed
//    word predicate already true before the act supplies no new evidence.
//    A held change counts even when the before-state of the words is unknown.
// 4. The journal's confirmation flag describes what the reply explicitly said.
//    Finish uses actOutcome. The durable learning row keeps actPairing's
//    original settlement, including when the finish outcome is unknown.
import { sha256Hex } from './sha256.mjs'; // (BUNDLE31 fix round 3: the prospective key's digest — sha256, no secret, both sides; fix round 4: pure, no node: import)
import { FAILURE_READING } from './failure-facts.mjs';
import { confirmPickError } from './verify-candidates.mjs';
import { clip as chooserClip } from './fast-surface.mjs'; // (BUNDLE31 fix round 2: the chooser's own clip bounds a marker's name)

export const ACT_RECORD_OPS = Object.freeze(['clickPhrase', 'check', 'fill', 'submit', 'press', 'drag']);
export const ACT_CONDITIONS = Object.freeze(['shows', 'gone', 'change']);
export const ACT_SETTLEMENTS = Object.freeze(['confirmed', 'not_observed', 'unknown', 'derived_only']);
// MEM29 (cut 2b, reader 1): where the predicate came from — named with the act, the engine's derived reads alone, or the
// installation's own memory of a confirmation named before for this exact control (provenance "bundled from history").
// INTEG39: one closed vocabulary — MEM29's learned and ENUM29's enumerated beside the named and derived sources.
export const ACT_SOURCES = Object.freeze(['named', 'derived', 'learned', 'enumerated']);
// SHAPE29 (cut 3, reader 3): or the shape-level learner's promoted form, instantiated with the act's own target words
// (provenance "learned by shape": `learned_shape`).
export const ACT_SHAPE_SOURCES = Object.freeze([...ACT_SOURCES, 'learned_shape']); // (INTEG41: over the INTEG39 union)
// SHAPE29 (cut 3, reader 3 of the act record): the shape half the shape-level learner keys on, closed vocabularies only —
// a value outside a list is `other` where the field must speak and `unknown` where nothing was read; never a page word.
// `listed`: the control's kind as the describe listing shows it before the act (the receipt's `type`: a field's type,
// an activation's listed type when the receipt carries one, else `activation` for a click); `region`: the region the
// receipt places the control in; `near`: the category of the text near the control after the act (the effect read's
// near lines and what appeared), by closed regex classes: a count (a number with a unit word or in parentheses), a
// price (a currency sign or code with digits), a status line (at most four words ending in a stop word such as saved,
// sent, added, removed, updated, done), a heading (a short Title Case line without digits or sentence punctuation),
// none (text near, in no class), unknown (nothing read near the control).
export const ACT_LISTED = Object.freeze(['activation', 'clickable', 'button', 'link', 'tab', 'image', 'menuitem', 'option', 'text', 'search', 'email', 'url', 'tel',
  'number', 'password', 'date', 'time', 'textarea', 'select', 'combobox', 'checkbox', 'radio', 'switch', 'toggle', 'picker', 'file', 'range', 'slider', 'other', 'unknown']);
export const ACT_REGIONS = Object.freeze(['main', 'nav', 'dialog', 'page', 'form', 'list', 'unknown']);
export const ACT_NEAR = Object.freeze(['count', 'price', 'heading', 'status', 'none', 'unknown']);
// The named (or bound) predicate's form RELATIVE to the act's target words, never the words: a change at the target's own
// words (`change: <words containing the target's>`, with or without a radius), the target's words gone, a shows that is a
// count, a status line or any other words, any change (`change: true`), none (no predicate), other (a predicate of
// another form: a change anchored elsewhere, other words gone, a conjunction).
export const ACT_FORM_CLASSES = Object.freeze(['aroundTarget', 'goneTarget', 'showsCount', 'showsStatus', 'showsWords', 'changeAny', 'none', 'other']);
// MEM29: what the exact-control memory did on the act (`pairing.learned`, absent when it had nothing it could use for the
// act): bound (the remembered read was taken, source learned, its settlement the read's own; it settled the act only where the
// act's own reading lacked evidence and the read held), mismatch (the live control did not key to the entry), held (its words
// already held on the view before the act), unread (no view before the act proved they did not), dormant (it rests: its last
// read did not hold, or three in a row could not be read), contrary (the act's own reading stood against it: not read).
export const ACT_LEARNED = Object.freeze(['bound', 'mismatch', 'held', 'dormant', 'unread', 'contrary']);
// Closed vocabularies, one per field (Sol rec-r1): a token's syntax is no vocabulary, and the
// widget reader copies a page's first role word as it stands. The roles are WAI-ARIA 1.2's
// concrete roles, the list the aria engine's computed role draws from; a value outside a
// field's list is 'other' where the field must say something and null where it may be silent.
export const ACT_ARIA_ROLES = Object.freeze([
  'alert', 'alertdialog', 'application', 'article', 'banner', 'blockquote', 'button', 'caption', 'cell', 'checkbox',
  'code', 'columnheader', 'combobox', 'complementary', 'contentinfo', 'definition', 'deletion', 'dialog',
  'directory', 'document', 'emphasis', 'feed', 'figure', 'form', 'generic', 'grid', 'gridcell', 'group', 'heading',
  'img', 'insertion', 'link', 'list', 'listbox', 'listitem', 'log', 'main', 'mark', 'marquee', 'math', 'meter',
  'menu', 'menubar', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'navigation', 'none', 'note', 'option',
  'paragraph', 'presentation', 'progressbar', 'radio', 'radiogroup', 'region', 'row', 'rowgroup', 'rowheader',
  'scrollbar', 'search', 'searchbox', 'separator', 'slider', 'spinbutton', 'status', 'strong', 'subscript',
  'superscript', 'switch', 'tab', 'table', 'tablist', 'tabpanel', 'term', 'textbox', 'time', 'timer', 'toolbar',
  'tooltip', 'tree', 'treegrid', 'treeitem']);
export const ACT_ROLES = Object.freeze([...ACT_ARIA_ROLES, 'other', 'unknown']);
export const ACT_WIDGETS = Object.freeze([...ACT_ARIA_ROLES, 'toggle', 'disclosure', 'other']);
export const ACT_STATE_SOURCES = Object.freeze(['aria', 'class', 'panel', 'shows']);
export const ACT_VIAS = Object.freeze(['drop', 'file_chooser', 'file_control', 'keyboard', 'member', 'path', 'pointer', 'selectOption', 'text', 'unique', 'visible', 'weak']);
// ACTUATE30 (draft C10 [C020]): the act recipes are the click ladder's own route names, as its receipt says which one
// delivered (`via`): the trusted pointer press (its default), the keyboard (Enter or Space on a native control, its focus
// verified), the control's label, its visible holder, the control covering it, the words pressed as text. The ops whose
// ladder takes a route preference (the press behind a phrase click and a check). Only the keyboard can be preferred: the
// others are the ladder's own answers to what it finds (a cover, a collapsed box, no control), never a first choice.
export const ACT_ROUTES = Object.freeze(['pointer', 'keyboard', 'label', 'visible', 'covering_control', 'text']);
export const ACT_ROUTE_OPS = Object.freeze(['clickPhrase', 'check']);
export const ACT_ROUTE_DEFAULT = 'pointer';
export const ACT_ROUTE_PREFERABLE = Object.freeze(['keyboard']);
// Who set the preference: the shape-level route ranking (the only setter).
export const ACT_ROUTE_BY = Object.freeze(['shape']);
/**
 * ACTUATE30: the recipe of an act whose ladder was handed a route preference (`note`: the owner's `{ preferred, by }`), as
 * the receipt says it went — `used` is the route that delivered (the ladder's own `via`; null when the receipt names none
 * of the ladder's routes), never the request. Null when no preference was handed in: the row is then as before.
 */
export function actRecipe(op, payload, note) {
  if (!ACT_ROUTE_OPS.includes(op) || !note || typeof note !== 'object' || !ACT_ROUTE_PREFERABLE.includes(note.preferred) || !ACT_ROUTE_BY.includes(note.by)) return null;
  return { used: within(ACT_ROUTES, payload?.via), preferred: note.preferred, by: note.by };
}
/** ACTUATE30: the route an act row says delivered — its recipe's when it has one, else its shape's `via` (closed). */
export function actRouteUsed(row) {
  if (row?.recipe && typeof row.recipe === 'object') return within(ACT_ROUTES, row.recipe.used);
  return within(ACT_ROUTES, row?.shape?.via);
}
// HINT29: the surface model's own field types (a closed vocabulary) mapped to the ARIA role they imply, for a fill or check whose
// effect was not read: a single select is a combobox, a text box of any kind a textbox, a pressed toggle a button, a stepper a spinbutton.
export const ACT_FIELD_ROLES = Object.freeze({ checkbox: 'checkbox', combobox: 'combobox', menuitemcheckbox: 'menuitemcheckbox', radio: 'radio',
  richtext: 'textbox', searchbox: 'searchbox', slider: 'slider', spinbutton: 'spinbutton', stepper: 'spinbutton', switch: 'switch',
  text: 'textbox', textarea: 'textbox', textbox: 'textbox', toggle: 'button' });
// (A `select` may be a single one, a combobox, or a listing one, a listbox: without the computed role it stays unknown.)
/** The label of a control as shown, folded for keying: NFKC, case, whitespace; a listing's clipped tail (an ellipsis) dropped. */
export function normalizeShown(label) {
  if (typeof label !== 'string') return '';
  // (NFKC turns a listing's ellipsis into three dots before it is dropped.)
  return label.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim().replace(/\.\.\.$/u, '').trim();
}
// HINT29: the describe listing's own cuts (the surface model's LIMITS, pinned by a test): an activation's phrase is cut at a
// word to fit 96 characters with an ellipsis (cutPhrase); a field's label is sliced at 128. The writer keys a control's name
// as the listing would show it, so a long name meets its listed form.
export const ACT_LISTING_LIMITS = Object.freeze({ phrase: 96, label: 128, activations: 48, fields: 64 });
// HINT29: what the text rendering of a listing discloses (the client renderer, pinned by a test): a control's phrase and a
// field's label whole, a field's group clipped to 30, and an item every entry of the page's list holds (`listed`) only as the
// words its name starts with. A hint says no more than the listing it rides on.
export const ACT_HINT_RENDER = Object.freeze({ group: 30 });
export function clipShown(text, max) {
  const value = typeof text === 'string' ? text : '';
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
}
const listingText = text => (typeof text === 'string' ? text.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '');
export function listingPhrase(text, limit = ACT_LISTING_LIMITS.phrase) {
  const value = listingText(text);
  if (value.length <= limit) return value;
  const room = value.slice(0, limit - 1);
  const space = room.lastIndexOf(' ');
  return `${(space > limit / 2 ? room.slice(0, space) : room).replace(/[\s,;:.\-–—]+$/u, '')}…`;
}
/** A control's name as the listing shows it: an activation's phrase (a click), a field's label (fill, check and the rest). */
export function listingLabel(op, text) {
  return op === 'clickPhrase' ? listingPhrase(text) : listingText(text).slice(0, ACT_LISTING_LIMITS.label);
}
/** A field's group as the listing shows it (sliced at the label length), before folding. */
export function listingGroup(group) {
  return listingText(group).slice(0, ACT_LISTING_LIMITS.label);
}
/**
 * HINT29: the page a describe listed and the page the hint looks up are one: the address before and after the describe agree,
 * and the listing's own url is that address as the listing bounds it. Otherwise (a redirect or a route change during the
 * describe, or an address too long for the listing to carry whole), no hints.
 */
export function sameListedPage(model, before, after) {
  if (typeof before !== 'string' || before === '' || before !== after || before.length > 512) return false;
  return listingText(before).slice(0, 512) === model?.url;
}
/** A field's group as shown, folded; a listing's 'default' (no group) and a receipt's none are one and the same. */
export function normalizeGroup(group) {
  const folded = normalizeShown(group);
  return folded === 'default' ? '' : folded;
}
// HINT29: the describe hint. An act whose derived reading left the control's effect unread.
export const ACT_UNREAD_READINGS = Object.freeze(['unreadable', 'nothing', 'none']);
export const ACT_HINT_MIN = 3;
// EXPLORE29: the context an act was dispatched in, when it was not the agent's own: `explore` (the engine's
// consequence-free exploration, task-free evidence); absent on an agent's act, so an ordinary row is byte-identical.
export const ACT_CONTEXTS = Object.freeze(['explore']);
// EXPLORE29: the ops an exploration's rows may carry — the write acts, and a hover (the opener of a menu the model
// listed, hovered to open it; an agent's own hover still writes no row).
export const EXPLORE_RECORD_OPS = Object.freeze([...ACT_RECORD_OPS, 'hover']);
const within = (list, value) => (typeof value === 'string' && list.includes(value) ? value : null);
const reading = value => (FAILURE_READING.includes(value) ? value : null);
// SHAPE29: the closed text classes of `near` and of a `shows` predicate. Regexes over one squeezed line each; the class
// is the first matched in a fixed order (price, count, status, heading) across every line given; none otherwise.
const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const PRICE_RX = /(?:[$€£¥₹]\s?\d|\d[\d,.]*\s?(?:USD|EUR|GBP|JPY|CAD|AUD|CHF|INR|CNY|KRW|BRL|MXN|SEK|NOK|DKK|PLN|NZD|SGD|HKD|ZAR)\b)/u;
const COUNT_RX = /(?:^|[\s(])\d{1,3}(?:[,.]\d{3})*(?:[.,]\d+)?(?:\s?\)|\s?\+?\s?\p{L}{2,})/u;
const STATUS_WORDS = 'saved sent added removed updated done deleted applied copied submitted posted created changed cleared completed loaded subscribed unsubscribed confirmed canceled cancelled success successful successfully ok';
const STATUS_RX = new RegExp(`^(?:[\\p{L}\\p{N}'’-]+\\s+){0,3}(?:${STATUS_WORDS.split(' ').join('|')})[.!]?$`, 'iu');
const HEADING_RX = /^\p{Lu}[\p{L}\p{M}'’&,:\s-]{0,79}$/u;
const isHeading = text => {
  if (!HEADING_RX.test(text)) return false;
  const words = text.split(' ');
  return words.length <= 8 && words.filter(word => word.replace(/[^\p{L}]/gu, '').length >= 4).every(word => /^\p{Lu}/u.test(word));
};
/** The class of the text in these lines (closed; `none` when no line is in a class). */
export function actNearClass(lines) {
  const texts = (Array.isArray(lines) ? lines : [lines]).map(squash).filter(Boolean);
  if (texts.length === 0) return 'none';
  if (texts.some(text => PRICE_RX.test(text))) return 'price';
  if (texts.some(text => COUNT_RX.test(text))) return 'count';
  if (texts.some(text => STATUS_RX.test(text))) return 'status';
  if (texts.some(isHeading)) return 'heading';
  return 'none';
}
/** The lines near the control after the act, as the reply carries them: the effect read's near lines, what appeared. */
export function actNearLines(payload) {
  const lines = [], push = value => { if (typeof value === 'string' && value.trim() !== '') lines.push(value); };
  const near = payload?.effect?.near;
  if (near && typeof near === 'object') {
    for (const item of Array.isArray(near.text) ? near.text : []) push(item?.to);
    for (const item of Array.isArray(near.announced) ? near.announced : []) push(item);
    for (const item of Array.isArray(near.shown) ? near.shown : []) push(item?.name);
  }
  for (const item of Array.isArray(payload?.effect?.added) ? payload.effect.added : []) push(item?.name);
  if (typeof payload?.appeared === 'string') for (const line of payload.appeared.split(' · ')) push(line);
  return lines;
}
/** The category of the text near the control after the act: unknown when nothing was read near it. */
export function actNear(payload) {
  const read = payload?.effect !== null && typeof payload?.effect === 'object', appeared = typeof payload?.appeared === 'string' && payload.appeared.length > 0;
  if (!read && !appeared) return 'unknown';
  const near = payload.effect?.near;
  if (near && typeof near === 'object' && Array.isArray(near.count) && near.count.length > 0) return 'count';
  return actNearClass(actNearLines(payload));
}
/** The control's kind as the describe listing shows it, from the receipt's type (a click without one is an activation). */
export function actListed(payload, op = null) {
  const type = typeof payload?.type === 'string' ? payload.type : typeof payload?.field?.type === 'string' ? payload.field.type : undefined;
  return within(ACT_LISTED, type) ?? (op === 'clickPhrase' ? 'activation' : type === undefined ? 'unknown' : 'other');
}
/** The region the receipt places the control in (unknown when it names none). */
export function actRegion(payload) {
  return within(ACT_REGIONS, payload?.region ?? payload?.target?.region) ?? 'unknown';
}
/** The act's target words as the agent gave them (a click's or a drag's phrase, a field's label): never a typed value. */
export function actTargetWords(command) {
  const words = squash(typeof command?.phrase === 'string' ? command.phrase : typeof command?.label === 'string' ? command.label : '');
  return words === '' ? null : words;
}
const foldWords = value => squash(value).toLowerCase();
/** The predicate's form relative to the target's words (closed; never the words). */
export function actFormClass(spec, target = null) {
  const value = typeof spec === 'string' ? (spec.trim() === '' ? null : { shows: spec }) : spec && typeof spec === 'object' ? spec : null;
  if (!value) return 'none';
  const keys = ACT_CONDITIONS.filter(key => value[key] !== undefined);
  if (keys.length === 0) return 'none';
  if (keys.length > 1) return 'other';
  if (value.shows !== undefined) { const cls = actNearClass([value.shows]); return cls === 'count' ? 'showsCount' : cls === 'status' ? 'showsStatus' : 'showsWords'; }
  const wanted = typeof target === 'string' ? foldWords(target) : '';
  if (keys.length === 1 && keys[0] === 'change') {
    if (value.change === true) return 'changeAny';
    return wanted !== '' && typeof value.change === 'string' && foldWords(value.change).includes(wanted) ? 'aroundTarget' : 'other';
  }
  if (keys.length === 1 && keys[0] === 'gone') return wanted !== '' && typeof value.gone === 'string' && foldWords(value.gone) === wanted ? 'goneTarget' : 'other';
  return 'other';
}
/** The shape the learner keys on, from the act's op and its receipt (closed tokens only). */
export function actShapeKey(op, payload) {
  return { op, listed: actListed(payload, op), region: actRegion(payload), near: actNear(payload) };
}
/**
 * The shape key as far as it is known BEFORE the act (SHAPE29 fix round 1): the op, and the listed kind only where the
 * op fixes it — a click's receipt carries no type, so its listed kind is `activation` before the act as after; a field's
 * or a check's kind is the receipt's, unknown until then (null: any). The region is the receipt's too (null: any). What
 * is asked of the learner before the act is narrowed by these; what is read after it is keyed by the receipt.
 */
export function actShapeBefore(command) {
  const op = typeof command?.op === 'string' ? command.op : null;
  return { op, listed: op === 'clickPhrase' ? 'activation' : null, region: null };
}

/**
 * The act's input reached the page, on positive evidence only; a refusal before any input never records. A check's
 * `toggled` and a fill's `filled` state what the control reads back, not what was sent (a box already
 * as asked, a select already chosen, a stepper already at its count send nothing), so those two record
 * only on the witness: whether the driver dispatched input during the op, as the isolated layer counted
 * it (true, false, or null when nothing could count: then no row). A click, press, submit or drag states
 * its delivery in its receipt (`activated`, from pressed / sent / dragged). Whether the reply reached the
 * client (`facts.delivered`) does not matter: a client gone after the act does not unmake it.
 */
export function actDelivered(op, facts, witness = null) {
  if (!facts) return false;
  // A fill refused after its keys went in (too long once written, no such option once typed) is still an act: the refusal is its verdict.
  if (op === 'check' || op === 'fill') return witness === true;
  return facts.refused === undefined && facts.activated === true;
}
/**
 * EXPLORE29: a hover in an exploration delivered when the pointer rested on its target (`hovered`). A press whose
 * dispatch the layer witnessed is delivered whatever its receipt could confirm (fix r1, Sol 6: delivered, uncertain —
 * its row is written, its verdict says unconfirmed); a refusal before input, or a press with neither witness nor
 * receipt, records nothing. A check or a fill keeps the agent-act rule (the witness alone).
 */
export function exploreActDelivered(op, facts, witness = null, payload = null) {
  if (op === 'hover') return payload?.hovered === true;
  if (facts && facts.refused === undefined && witness === true && op !== 'check' && op !== 'fill') return true;
  return actDelivered(op, facts, witness);
}
/**
 * The control's role as the effect reader computed it (an ARIA role; handed in by the writer when it rides beside
 * the reply), else the receipt's own; 'other' outside the list, 'unknown' when absent.
 */
export function actRole(payload, targetRole = payload?.effect?.targetRole) {
  const named = targetRole ?? payload?.role;
  if (named === undefined || named === null || named === '') return typeof payload?.type === 'string' && Object.hasOwn(ACT_FIELD_ROLES, payload.type) ? ACT_FIELD_ROLES[payload.type] : 'unknown';
  return within(ACT_ARIA_ROLES, named) ?? 'other';
}
/** The site-free shape of the act's target: closed tokens and booleans only (SHAPE29: the listed kind, the region and the text class near it too). */
// INTEG41: HINT29's positional landing (landed, opened) and SHAPE29's options ({ op, shapeDetails }) both stand; an options
// object in the third place is SHAPE29's own form (the landing then read from it: none when absent).
export function actShape(payload, role = actRole(payload), landed = null, opened = 0, options = null) {
  if (landed !== null && typeof landed === 'object') { options = landed; landed = options.landed ?? null; opened = options.opened ?? 0; }
  const { op = null, shapeDetails = false } = options ?? {};
  const widget = payload?.widget && typeof payload.widget === 'object' ? payload.widget : null;
  return {
    role,
    widget: widget === null ? null : within(ACT_WIDGETS, widget.kind) ?? (widget.kind === undefined ? null : 'other'),
    stateFrom: within(ACT_STATE_SOURCES, widget?.stateFrom),
    field: payload?.field === true,
    pager: Boolean(payload?.pager),
    via: within(ACT_VIAS, payload?.via),
    effect: reading(payload?.effect?.reading),
    // (EXPLORE29: a hover's `revealed` — the lines its rest made the page show — is what appeared for it.)
    appeared: typeof payload?.appeared === 'string' && payload.appeared.length > 0
      || payload?.hovered === true && typeof payload?.revealed === 'string' && payload.revealed.length > 0,
    // HINT29: the act left its document (a landing, one pending, a window opened): its outcome is read, whatever the reader said of the control.
    navigated: landed === 'pending' || landed === 'same_site' || landed === 'other_site' || (Number.isInteger(opened) && opened > 0),
    ...(shapeDetails ? { listed: actListed(payload, op), region: actRegion(payload), near: actNear(payload) } : {}),
  };
}
/**
 * How the act was verified and how it settled: the predicate's conditions (never its words) and the derived reading. A
 * predicate named with the act is the named source; one the exact-control memory bound (MEM29: `learned` is the owner's
 * note of what the memory did on the act, with the stored spec's conditions and its own read's settlement, held-before and
 * wait — keys, tokens and numbers only) is the learned source, in the same named form; a named `confirm` always wins over a
 * learned one. A learned read that did not hold, or could not be read, leaves the reply as the derived reads left it: its
 * settlement is the note's, never the reply's. `form` is the predicate's form (the named form of C002, whoever supplied it)
 * or none; `learned` is the memory's own detail, absent when it had nothing it could use for the act. SHAPE29: a note
 * `by: 'shape'` is the shape-level learner's bound form (source `learned_shape`; a change condition is allowed there, the
 * form being the engine's own, instantiated with the act's target words); `formClass` is the predicate's form relative to
 * the target — classified here from a named spec, carried on the note for a learned one, `none` without a predicate.
 * ENUM29: a predicate that rode with the chooser's pick (`confirm.pick`: the engine enumerated it, a constrained chooser
 * picked it) is the enumerated source, in the named form; it counts only in the closed shape the client and the owner admit
 * (confirmPickError): a malformed one is the agent's. A learned read never carries a pick.
 * Fix r2: the final signature uses `{ learned, context }`; a positional MEM29 note remains accepted by its closed
 * `learned` token. A note's token is not the options form's nested note. The context is independent and closed.
 */
export const ACT_PAIRING_SOURCES = ACT_SOURCES;
export function actPairing(command, payload, options = null, { shapeDetails = false } = {}) {
  const input = options && typeof options === 'object' && !Array.isArray(options) ? options : {};
  const context = input.context ?? null;
  const learned = ACT_LEARNED.includes(input.learned) ? input
    : input.learned && typeof input.learned === 'object' && !Array.isArray(input.learned) ? input.learned : null;
  const raw = command?.confirm;
  const spec = typeof raw === 'string' ? { shows: raw } : raw && typeof raw === 'object' ? raw : null;
  const memory = spec === null && learned && typeof learned === 'object' && ACT_LEARNED.includes(learned.learned) ? learned.learned : null;
  const byShape = memory === 'bound' && learned.by === 'shape';
  const conditions = spec ? ACT_CONDITIONS.filter(key => spec[key] !== undefined)
    : memory === 'bound' ? ACT_CONDITIONS.filter(key => (byShape || key !== 'change') && Array.isArray(learned.conditions) && learned.conditions.includes(key)) : [];
  const named = conditions.length > 0;
  const read = spec === null && memory === 'bound' ? learned : null;
  const enumerated = named && spec !== null && confirmPickError(spec.pick) === null;
  const confirm = read ?? (payload?.confirm && typeof payload.confirm === 'object' ? payload.confirm : null);
  const settlement = !named ? 'derived_only'
    : read ? (['confirmed', 'not_observed'].includes(read.settlement) ? read.settlement : 'unknown')
      : payload?.confirmed === true ? 'confirmed'
        : confirm?.met === false ? 'not_observed' : 'unknown';
  return {
    form: named ? 'named' : 'none',
    conditions,
    source: !named ? 'derived' : spec ? (enumerated ? 'enumerated' : 'named') : byShape ? 'learned_shape' : 'learned',
    settlement,
    heldBefore: typeof confirm?.heldBefore === 'boolean' ? confirm.heldBefore : null,
    // HINT29: a named read that held on an act whose own verdict stood against it (the settlement keeps the verdict, this keeps
    // the fact); present only then, so every other row is as cut 2a wrote it.
    ...(named && confirm?.met === true && settlement !== 'confirmed' ? { met: true } : {}),
    waitedMs: Number.isFinite(confirm?.waitedMs) ? Math.max(0, Math.round(confirm.waitedMs)) : 0,
    derived: reading(payload?.effect?.reading),
    verdict: payload?.ok === true ? 'ok' : payload?.unconfirmed === true ? 'unconfirmed' : payload?.refused !== undefined ? 'refused' : 'failed',
    ...(shapeDetails ? { formClass: !named ? 'none' : spec ? actFormClass(spec, actTargetWords(command)) : within(ACT_FORM_CLASSES, learned.formClass) ?? 'other' } : {}),
    ...(memory === null || memory === 'bound' && !named ? {} : { learned: memory }),
    // EXPLORE29: only an exploration's row says its context; an agent's act keeps the row as it was.
    ...(ACT_CONTEXTS.includes(context) ? { context } : {}),
  };
}
const classifiedActs = new Set([...ACT_RECORD_OPS, 'refine', 'navigate']);
const gesture = op => op === 'clickPhrase' || op === 'drag';
const positionPreflight = new Set(['position_unavailable', 'position_invalid', 'page_unread', 'surface_not_found',
  'surface_pick', 'surface_ambiguous', 'surface_gone', 'surface_resized', 'position_outside', 'position_off_view',
  'named_control_at', 'covered_at']);
const clickCommitPreflight = new Set(['commit_near_match', 'commit_name_unread', 'commit_target_unknown']);
const heldStatuses = new Set(['applied', 'inside', 'already_applied', 'held']);
const dispatchKey = { clickPhrase: 'activated', press: 'pressed', submit: 'sent', drag: 'dragged',
  check: 'toggled', fill: 'filled' };
const isBoolean = value => typeof value === 'boolean';
const count = value => Number.isSafeInteger(value) && value >= 0;
const delivered = witness => isBoolean(witness) ? witness : witness?.inputDelivered;

export function actCheckHolds(reply, witness) {
  return reply.ok === true && reply.toggled === true && isBoolean(reply.checked)
    && (!isBoolean(witness?.askedChecked) || witness.askedChecked === reply.checked);
}

export function actSettledLanding(reply) {
  return reply.ok === true && typeof reply.page?.url === 'string' && reply.page.url.length > 0
    && !reply.navigating && !reply.loading && !reply.stalled;
}

// GRID23 reports the requested cells on the receipt and the pressed item's sampled
// cells in grid. Keep those addresses transient; the journal needs only the verdict.
function gridDragOutcome(reply, witness) {
  const grid = reply.grid;
  if (grid === undefined && reply.reached === undefined) return null;
  if (grid?.evidence !== 'settled' || (grid.identity !== undefined && grid.identity !== 'retained')
    || reply.abandoned || reply.dragged !== true || delivered(witness) === false) return 'unknown';
  if (reply.receivers?.press !== 'own') return 'unknown';
  const cell = value => typeof value === 'string' && value.trim().length > 0;
  const { from, to } = reply.taken ?? {};
  if (!['cell', 'item', 'literal'].includes(from) || !['cell', 'item'].includes(to)
    || !cell(reply.toCell) || !cell(grid.to)) return 'unknown';
  // A source named by its words may have no requested cell. The pressed item's
  // own grid.from supplies its origin; an outside literal may start off-grid.
  if ((from === 'cell' || reply.cell !== undefined) && (!cell(reply.cell) || grid.from !== reply.cell)) return 'unknown';
  if (!cell(grid.from) && !(from === 'literal' && grid.from === undefined)) return 'unknown';
  const moved = grid.to !== grid.from;
  if ((grid.unchanged === true && moved) || (reply.moved !== undefined && reply.moved !== moved)) return 'unknown';
  if (reply.reached === true && reply.ok === true && reply.moved === true && reply.dropped === true
    && grid.to === reply.toCell && moved) return 'state';
  if (reply.reached !== false) return 'unknown';
  // Only the retained pressed item's own readback counts. Other items' moves
  // (others), capture, and gesture-level acknowledgements cannot locate it.
  if (moved && cell(grid.from) && grid.to !== reply.toCell) return 'wrongDestination';
  // A release on other content can affect that content even when our item stayed put.
  if (grid.contents === 'changed' || reply.receivers.release !== 'own') return 'unknown';
  return !moved && reply.moved === false && reply.dropped === false && reply.ok === false ? 'noEffect' : 'unknown';
}

export function actRefusedBeforeInput(op, reply, witness) {
  if (delivered(witness) === true || reply.ok === true || reply.acted === true || reply.acted === 'unknown'
    || reply.delivered === true || reply.activated === true || reply[dispatchKey[op]] === true
    || reply.unconfirmed || reply.refused === 'input_unfinished') return false;
  if (witness?.refusedBeforeInput === true) return true;
  if (reply.ok !== false) return false;
  if (reply.code === 'stale_target' || reply.sentAgain === false) return true;
  // The form was compared with what was filled BEFORE the press, and the press was left out: nothing was sent by it.
  if (reply.notPressed === true && reply.activated !== true && ['form_changed', 'form_unconfirmed'].includes(reply.reason)) return true;
  if (gesture(op) && positionPreflight.has(reply.refused)) return true;
  // The concrete match/guard verdict and the whole operation's zero input count are independent.
  // A miss after input, a partial receipt and a missing counter each leave the attempt unresolved.
  if ((op === 'clickPhrase' || op === 'press') && delivered(witness) === false && reply[dispatchKey[op]] === false) {
    if (op === 'clickPhrase' && (reply.code === 'commit_guard_refused' || clickCommitPreflight.has(reply.refused))) return true;
    if (op === 'press' && reply.refused === 'commit_unnamed') return true;
    if (reply.matched === 0 && !reply.cut && !reply.truncated && !reply.framesUnread && !reply.error && !reply.reason
      && !reply.refused && !reply.code && (reply.candidateOnly === true || Array.isArray(reply.candidates)
        || op === 'press' && (reply.notAField === 'control' || reply.notAField === 'link'))) return true;
  }
  // A submit that found no control to press, in an operation whose own count says that nothing was typed or pressed.
  if (op === 'submit' && delivered(witness) === false && reply.sent === false && reply.activated === false && reply.matched === 0
    && !reply.cut && !reply.truncated && !reply.framesUnread && !reply.error && !reply.reason && !reply.refused && !reply.code) return true;
  if (op === 'drag' && reply.dragged === false && reply.dropped === false && count(reply.matched)
    && reply.grid === undefined && reply.reached === undefined) return true;
  if (op === 'check' && reply.refused === 'radio_cannot_be_unchecked' && reply.toggled === false) return true;
  // A composer may have been typed into and replaced before a retry found zero controls.
  // Neither a false send acknowledgement nor the zero matches on that retry proves no input.
  return op === 'check' && reply.toggled === false && reply.matched === 0 && Array.isArray(reply.candidates);
}

/** Extent of the operation's own evidence. A changed pixel, a moved source and a sent message do not prove a destination. */
export function actOutcome(op, reply, inputWitness, pairing) {
  if (!classifiedActs.has(op)) return null;
  reply ??= {};
  if (actRefusedBeforeInput(op, reply, inputWitness)) return 'notSent';
  if (reply.unconfirmed || reply.refused || reply.acted === 'unknown') return 'unknown';
  const paired = pairing?.form === 'named';
  const hasChange = paired && pairing.conditions?.includes('change');
  const gridOutcome = op === 'drag' ? gridDragOutcome(reply, inputWitness) : null;
  if (gridOutcome === 'wrongDestination' || gridOutcome === 'unknown') return gridOutcome;
  const noEffect = op === 'drag' && reply.dragged === true && reply.dropped === false && reply.moved === false
    || gesture(op) && reply.delivered === true && reply.changed === false && reply.code === 'no_change';
  if (noEffect) {
    // A newly met predicate beside a stationary gesture does not establish which observation explains the act.
    const held = pairing?.met === true || pairing?.settlement === 'confirmed' || reply.confirm?.met === true
      || reply[Symbol.for('apc.actConfirmHeld')] === true;
    return paired && held && (pairing.heldBefore !== true || hasChange) ? 'unknown' : 'noEffect';
  }
  if (paired && (pairing.settlement !== 'confirmed' || reply.confirm?.met === false)) return 'unknown';
  if (reply.ok !== true) return 'unknown';
  if (gridOutcome === 'state') return 'state';
  const observed = paired && (pairing.heldBefore === false || hasChange)
    && (reply.confirm?.met === true || pairing.source === 'learned' || pairing.source === 'learned_shape');
  if (op === 'check') return actCheckHolds(reply, inputWitness) ? 'state' : 'unknown';
  if (op === 'fill') {
    // A submitted search may remove its field. The named results can still be witnessed after its input.
    return reply.filled === true || (observed && delivered(inputWitness) === true) ? 'state' : 'unknown';
  }
  if (op === 'navigate') {
    return inputWitness?.landedAsAsked === true && actSettledLanding(reply) && !reply.blocked && !reply.walled ? 'state' : 'unknown';
  }
  if (op === 'refine') {
    const { held, criteria } = reply;
    if (held !== undefined && (!count(held?.of) || held.of === 0 || held.count !== held.of || held.wider)) return 'unknown';
    if (Array.isArray(criteria)) {
      return criteria.length > 0 && (held === undefined || held.of === criteria.length)
        && criteria.every(row => heldStatuses.has(row?.status)) ? 'state' : 'unknown';
    }
    return held !== undefined && criteria === undefined ? 'state' : 'unknown';
  }
  return observed ? 'state' : 'unknown';
}

// A replaced receipt can still carry the original held mark into the learning row.
export function actRecordResult(command, reply, options, settings, witness) {
  const pairing = actPairing(command, reply, options, settings);
  if (reply?.[Symbol.for('apc.actConfirmHeld')] === true && pairing.form === 'named' && pairing.settlement !== 'confirmed') {
    pairing.met = true;
  }
  const outcome = actOutcome(command?.op, reply, witness, pairing);
  return { outcome, pairing };
}

/** The exact control's identity inputs, as the log keys them (the digest itself is the log's, with its key). */
export function actControlInputs({ site = null, path = null, op, role, targetDigest = null }) {
  return [site ?? null, path ?? null, op, role, targetDigest ?? null];
}
/**
 * HINT29: the control as the surface describes it — the key describe can compute for each control it lists without the agent's
 * words: the page's exact scope as a keyed digest (origin, path, query and fragment: a page routed by its query or its hash is
 * another page), the op, and the log's bounded digest of [the label as shown, the group, the field type]. No public template:
 * the templates differ by lane and the page digest already says which page.
 */
export function actDescribedInputs({ page = null, op, shownDigest = null }) {
  return [page ?? null, op, shownDigest ?? null];
}
/** The op describe would use on a listed field, from its type. */
export function actFieldOp(type) {
  return ['checkbox', 'radio', 'switch', 'toggle', 'menuitemcheckbox'].includes(type) ? 'check' : 'fill';
}
/** HINT29: fold one act row into the index's entry for its described control (plain objects; counts only). */
export function foldActRow(entry, row) {
  const next = entry ? { ...entry } : { n: 0, unread: 0, confirmed: 0, notObserved: 0, lastAt: 0 };
  next.n += 1;
  const reading = row?.pairing?.derived ?? row?.shape?.effect ?? null;
  // An act that navigated has a read outcome, the landing, whatever the reader said of the control it left.
  if (row?.shape?.navigated !== true && (reading === null || ACT_UNREAD_READINGS.includes(reading))) next.unread += 1;
  // A pairing that held ends the hint whatever its source (named by the agent, or learned and re-bound by the engine), unless
  // it held before the act too (no evidence that the read confirms the act: the agent still needs a real one). `heldBefore`
  // speaks of the word conditions only: a pairing with a `change` condition that held is a change observed after the act.
  const conditions = Array.isArray(row?.pairing?.conditions) ? row.pairing.conditions : [];
  const held = row?.pairing?.settlement === 'confirmed' || (row?.pairing?.met === true && row.pairing.form === 'named');
  if (held && (row.pairing.heldBefore !== true || conditions.includes('change'))) next.confirmed += 1;
  if (row?.pairing?.settlement === 'not_observed') next.notObserved += 1;
  const at = Date.parse(row?.at ?? '');
  if (Number.isFinite(at) && at > next.lastAt) next.lastAt = at;
  return next;
}
/** HINT29: a control earns a hint when every act on it left its effect unread, at least ACT_HINT_MIN times, and no named pairing ever held. */
export function actHintRule(entry, min = ACT_HINT_MIN) {
  return Boolean(entry) && entry.n >= min && entry.unread === entry.n && entry.confirmed === 0;
}
/** HINT29: a name whose history ever disqualified it (a readable outcome, a confirmation that held) never earns a hint, whatever is later evicted. */
export function actDisqualified(entry) {
  return Boolean(entry) && (entry.confirmed > 0 || entry.unread < entry.n);
}
/** HINT29: two index entries of one control (other processes' and this one's) as one. */
export function mergeActEntries(a, b) {
  if (!a) return b; if (!b) return a;
  return { n: a.n + b.n, unread: a.unread + b.unread, confirmed: a.confirmed + b.confirmed, notObserved: a.notObserved + b.notObserved, lastAt: Math.max(a.lastAt, b.lastAt) };
}
/**
 * HINT29: the names a describe may hint, from its own listing: each activation's phrase and each field's label (with its group
 * and type), once per name. A hint is a statement about a name on this page (acts on it here went unread every time), never a
 * claim about which same-named control was acted on: so no listing bound, hidden twin, or class need be proven. Not for a
 * narrowed listing (a query) or a describe of frames.
 */
export function actHintCandidates(model, command = {}) {
  if (!model || typeof model !== 'object' || typeof command?.query === 'string' || command?.frames === true) return [];
  const list = value => (Array.isArray(value) ? value : []);
  const seen = new Set(), out = [];
  const add = control => {
    const name = normalizeShown(control.label);
    const key = [control.op, name, normalizeGroup(control.group ?? ''), control.type ?? ''].join('\u0000');
    if (name === '' || seen.has(key)) return;
    seen.add(key); out.push(control);
  };
  // An item every entry of the page's list holds is summarised by the listing, never named whole: no hint names it either; nor
  // an activation the listing folds into a choice field of the same type, phrase and frame (a checkbox the page also makes a button).
  const choices = new Set(list(model.fields).filter(field => ['checkbox', 'radio', 'switch'].includes(field?.type)).map(field => `${field.type}|${field.label}|${field.frame ?? ''}`));
  for (const entry of list(model.activations)) if (typeof entry?.phrase === 'string' && entry.listed !== true && !choices.has(`${entry.type}|${entry.phrase}|${entry.frame ?? ''}`)) add({ op: 'clickPhrase', label: entry.phrase, group: null, type: null, kind: 'activation' });
  for (const entry of list(model.fields)) if (typeof entry?.label === 'string' && entry.listed !== true) add({ op: actFieldOp(entry.type), label: entry.label, group: entry.group ?? null, type: entry.type ?? null, kind: 'field' });
  return out;
}
// BUNDLE31 (PAIR29 cut 5): a confirmed read remembered for a name on this page, presented before the act (second provisional
// [C015C]). Fix round 6, reader 2's lesson ([C015G]): control identity cannot be proven from a listing, so the marker is a statement
// about a NAME — "a confirmed read is remembered for this name here" — true whichever same-named control exists; it decides no verdict
// (reader 1 validates the control at the act and adds evidence only) and it is no claim of uniqueness: an unseen twin costs at most one
// displaced read. When the exact-control memory (reader 1) holds a LIVE confirmed pairing for a name the describe listing shows once and
// the act kind the listing implies, the listing carries a bounded marker beside that control: the remembered read's FORM as a
// closed word — never its words — with provenance `history`. The forms: the page shows words (`shows`), a line is gone
// (`gone`), lines change about the control's own words (`change-about-target`), the page changes (`change`). Reader 1 stores
// shows and gone reads only (confirmSpecRememberable), so the two change forms are the vocabulary's completeness, not a source
// that exists today. Disclosure parity with the listing: a marker names the control's own listed name, its kind, the act kind the
// listing implies, a field's group as the hint renders it and its type, the form word, the source and a digest of the control's key
// — nothing the listing does not already show, and no word.
export const ACT_BUNDLED_FORMS = Object.freeze(['shows', 'gone', 'change-about-target', 'change']);
export const ACT_BUNDLED_SOURCE = 'history';
/** The remembered read's form relative to the listed control's own words (closed; a conjunction says its leading condition). */
export function actBundledForm(spec, target = null) {
  const value = typeof spec === 'string' ? (spec.trim() === '' ? null : { shows: spec }) : spec && typeof spec === 'object' ? spec : null;
  if (!value) return null;
  if (typeof value.shows === 'string' && value.shows.trim() !== '') return 'shows';
  if (typeof value.gone === 'string' && value.gone.trim() !== '') return 'gone';
  if (value.change === true) return 'change';
  if (typeof value.change === 'string' && value.change.trim() !== '') {
    const wanted = typeof target === 'string' ? foldWords(target) : '';
    return wanted !== '' && foldWords(value.change).includes(wanted) ? 'change-about-target' : 'change';
  }
  return null;
}
/** The listed controls a marker may name: the names describe lists, as the hint lists them (one per name; never a narrowed or frames describe). */
export function actBundledCandidates(model, command = {}) {
  return actHintCandidates(model, command);
}
// Fix round 2 (decision 6): a marker names a control only as the chooser's own listing can name it — fast-surface's clip (90) bounds
// an element's label; a longer listed name earns no marker (the arm's 96 is not the bound that matters): the marker and the candidate
// share one bound. (The owner's `offered` flag and its projection of the chooser's listing are gone — decision 1: admission is decided
// where the question is built, on exact identity, by the drive.)
export const ACT_BUNDLED_NAME_LIMIT = 90;
export const ACT_BUNDLED_OPS = Object.freeze(['clickPhrase', 'check', 'fill']);
/**
 * Fix round 3 — THE RULE: a marker and a candidate are decided on the identity the emitted command would carry, computed by
 * ONE pure function from the same fields on every side, and never on a name, a family or a weaker retry. `actProspectiveInputs` is
 * reader 1's own prospective identity of an act on a listed control: the op the listing implies, the control's listed name (folded as
 * the listing folds it), a field's group as the receipt carries it (a listing's `default` is none) and its type, and the act's deciding
 * parameters — a check's polarity (`checked`: true checks, false unchecks; the listed state implies it: a checked box is unchecked), a
 * press's key, a drag's destination; a click, a fill and a select carry none (a select's identity is its FIELD's, never the option's).
 * `actProspectiveKey` is its digest (sha256, 16 hex, no secret: both sides compute it from listed fields). The owner computes it from the
 * listing when it marks (the marker's `key`), the drive recomputes it from the emitted action's structured fields when it admits, and
 * admission is digest equality. The listing's own matches (a twin the listing shows) compare the same inputs with no act parameter.
 */
export function actProspectiveInputs({ op, label, group = null, type = null, checked = null, key = null, to = null } = {}) {
  if (!ACT_RECORD_OPS.includes(op)) return null;
  // (A format character the page does not show — a soft hyphen, a zero-width joiner — folds here and only here: the shared `normalizeShown`
  // keys the hint lane and the row's `control.described`, which stay main's. Fix round 8.)
  const unformatted = value => value.replace(/\p{Cf}/gu, '');
  const name = normalizeShown(typeof label === 'string' ? unformatted(label) : label);
  if (name === '') return null;
  const field = op === 'fill' || op === 'check';
  const groupOf = field && typeof group === 'string' ? normalizeGroup(unformatted(group)) : '';
  const typeOf = field && typeof type === 'string' ? type.normalize('NFKC').trim().toLowerCase() : '';
  return [op, name, groupOf === '' ? null : groupOf, typeOf === '' ? null : typeOf,
    op === 'check' && typeof checked === 'boolean' ? checked : null, op === 'press' && typeof key === 'string' ? key : null, op === 'drag' && typeof to === 'string' ? to : null];
}
export function actProspectiveKey(fields) {
  const inputs = actProspectiveInputs(fields);
  return inputs === null ? null : sha256Hex(JSON.stringify(inputs)).slice(0, 16);
}
/**
 * Fix round 4 (decision 3): the command variants reader 1's memory keys carry that the prospective key does not — a click's
 * `follow` and `download`, a fill's `typeOnly`, a drag's `toPick`, a target's `within` and a retarget's `pick`. The chooser's
 * initial commands never carry one (commandOf emits op, phrase/label, value, checked, key, text; `pick` only on a retarget, whose
 * act takes no history item by the drive's construction), so a marker's identity never covers an act carrying one: an action line
 * carrying any of them admits nothing (verify-candidates, prospectiveOf).
 */
export const ACT_EXCLUDED_VARIANTS = Object.freeze(['follow', 'download', 'typeOnly', 'toPick', 'within', 'pick']);
/**
 * The marker for one listed control: its listed name, kind, the act kind the listing implies (`op`), a field's group (clipped as the
 * hint renders it: thirty characters, DISPLAY ONLY — the key below is computed from the group as the listing carries it whole, and
 * the drive recomputes it from the same listed group; fix round 4, the lens's P3) and type, a check's polarity (`checked`: what the
 * act does, as the listed state implies it), the form, the source, and `key` — the prospective key (above; never a word) — the exact
 * identity the chooser lane admits a candidate for by digest equality. `binds: true` (fix round 7) when reader 1's own before-the-act
 * test says the read could bind on this view: a history pick gives up a read, so only such a marker reaches the chooser; the marker
 * itself stays a statement about the name.
 */
export function actBundledMarker(control, spec, key = null, binds = false) {
  const form = actBundledForm(spec, control?.label ?? null);
  if (!control || typeof control.label !== 'string' || control.label === '' || form === null) return null;
  const op = typeof control.op === 'string' ? control.op : null;
  if (!ACT_BUNDLED_OPS.includes(op) || chooserClip(control.label, ACT_BUNDLED_NAME_LIMIT) !== control.label) return null;
  const kind = control.kind ?? (op === 'clickPhrase' ? 'activation' : 'field');
  const group = kind === 'field' && typeof control.group === 'string' && normalizeGroup(control.group) !== '' ? { group: clipShown(control.group, ACT_HINT_RENDER.group) } : {};
  const type = kind === 'field' && typeof control.type === 'string' && control.type !== '' ? { type: control.type } : {};
  const checked = op === 'check' && typeof control.checked === 'boolean' ? { checked: control.checked } : {};
  return { control: control.label, kind, op, ...group, ...type, ...checked, form, source: ACT_BUNDLED_SOURCE, ...(typeof key === 'string' && /^[0-9a-f]{16,64}$/u.test(key) ? { key } : {}), ...(binds === true ? { binds: true } : {}) };
}
/** Fix round 6: the one row of that identity among the rows the listing shows (its listed state: a box's `checked`), else null: no twin in the listing, nothing claimed past it. The marker's test. Fix round 8: a describe passes its one index. */
export function actListedEntry(model, identity = {}, index = actListedIndex(model)) {
  const hits = actListedHits(model, identity, index);
  return hits.length === 1 && hits[0] && typeof hits[0] === 'object' ? hits[0] : null;
}
/**
 * Fix round 1 (decision 2): how many listed controls fold to one identity — a click's name among the activations, the links and the
 * independently clickable steps (fix round 7, Sol r6: a `role=tab` a click can reach; a tab button lists in both activations and steps
 * and counts once, one step paired per activation of role `tab`; any other step of that name counts, a false twin marking nothing), a
 * field's label with its group and type among the fields — as the listing shows them. Two (twins the hint lane folds to one name) is
 * ambiguous: no marker claims a pairing for either. Fix round 3: one identity, the prospective key of each listed row against the
 * wanted one (the name cut as the listing cuts it first).
 */
export function actListedCount(model, identity = {}) {
  return actListedHits(model, identity).length;
}
// Fix round 8 (the lens's P2): one pass over the listing per describe, a Map from a row's identity (the prospective inputs past the op, no
// digest) to its rows, instead of a scan and a digest per listed control per row.
const identityOf = inputs => (inputs === null ? null : JSON.stringify(inputs.slice(1, 4)));
export function actListedIndex(model) {
  const fields = new Map(), clicks = new Map(), steps = new Map();
  if (!model || typeof model !== 'object') return { fields, clicks };
  const list = value => (Array.isArray(value) ? value : []);
  const put = (map, inputs, entry) => {
    const key = identityOf(inputs);
    if (key === null) return;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(entry);
  };
  for (const entry of list(model.fields)) put(fields, actProspectiveInputs({ op: 'fill', label: entry?.label, group: entry?.group ?? null, type: entry?.type ?? null }), entry);
  for (const entry of [...list(model.activations), ...list(model.links)]) put(clicks, actProspectiveInputs({ op: 'clickPhrase', label: entry?.phrase }), entry);
  for (const entry of list(model.steps)) put(steps, actProspectiveInputs({ op: 'clickPhrase', label: entry?.phrase }), entry);
  for (const [key, rows] of steps) {
    const tabButtons = (clicks.get(key) ?? []).filter(entry => entry?.kind !== 'link' && entry?.role === 'tab').length;
    for (const entry of rows.slice(tabButtons)) { if (!clicks.has(key)) clicks.set(key, []); clicks.get(key).push(entry); }
  }
  return { fields, clicks };
}
function actListedHits(model, { op, name, group = null, type = null } = {}, index = actListedIndex(model)) {
  if (!model || typeof model !== 'object' || !ACT_RECORD_OPS.includes(op) || typeof name !== 'string') return [];
  const key = identityOf(actProspectiveInputs({ op, label: listingLabel(op, name), group, type }));
  if (key === null) return [];
  return (op === 'fill' || op === 'check' ? index.fields : index.clicks).get(key) ?? [];
}
// BUNDLE31 (part D): per-source attribution. Every act row names its source (`pairing.source`: named, derived, learned = reader
// 1's history, enumerated = the chooser's pick, learned_shape = the shape-level learner), every request row its own (derived,
// named, history): this folds the rows in scope into one tally per source under the provenance names of [C015C] — history,
// shape, enumerated, named, derived; the request lane's apart as `request.<source>` — with confirmed / not observed / unknown /
// derived-only counts, so a source whose outcomes degrade is seen apart from the others. Counts only.
export const ACT_SOURCE_NAMES = Object.freeze({ learned: 'history', learned_shape: 'shape', enumerated: 'enumerated', named: 'named', derived: 'derived' });
export function actSourceTally(rows) {
  const out = {};
  for (const row of Array.isArray(rows) ? rows : []) {
    if (!row || typeof row !== 'object' || !row.pairing || typeof row.pairing !== 'object') continue;
    const source = row.kind === 'act' ? ACT_SOURCE_NAMES[row.pairing.source] : row.kind === 'request' && ['derived', 'named', 'history'].includes(row.pairing.source) ? `request.${row.pairing.source}` : undefined;
    if (source === undefined) continue;
    const entry = out[source] ?? (out[source] = { n: 0, confirmed: 0, notObserved: 0, unknown: 0, derivedOnly: 0 });
    entry.n += 1;
    const settlement = row.pairing.settlement;
    if (settlement === 'confirmed') entry.confirmed += 1;
    else if (settlement === 'not_observed') entry.notObserved += 1;
    else if (settlement === 'derived_only') entry.derivedOnly += 1;
    else entry.unknown += 1;
  }
  return out;
}
/** The one line `apc failures` prints for the tally (sources in a fixed order, the request lane's after the page lane's). */
export function actSourceLine(tally) {
  const order = ['history', 'shape', 'enumerated', 'named', 'derived', 'request.history', 'request.named', 'request.derived'];
  const parts = order.filter(name => tally && typeof tally === 'object' && tally[name] && tally[name].n > 0)
    .map(name => { const t = tally[name]; return `${name} ${t.confirmed} confirmed · ${t.notObserved} not observed · ${t.unknown} unknown${t.derivedOnly > 0 ? ` · ${t.derivedOnly} derived only` : ''} (${t.n})`; });
  return parts.length > 0 ? `sources: ${parts.join(' | ')}` : null;
}
// BUNDLE31 end.
