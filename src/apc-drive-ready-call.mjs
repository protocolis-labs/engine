// PIECES1 / R1 (0.10.4): the drive runs a ready call itself, before a model is asked, ONLY for a condition a model or the
// caller STATED (the coordinator's design, 16 Nov, after the second review: the engine's own reading of the sentence acted
// where the task did not ask, "Remove the green filter." applied green). The authority is:
//   - a condition the engine's own agent stated through the one declaration route (the `stated` list of its first call,
//     held by its loop, src/apc-agent-loop.mjs `onDeclared`), and
//   - a condition the caller declared to the drive (`apc drive --stated '<list>'`, the same entry shape).
// NEVER a condition known only from the compiled reading of the sentence, and never a page seed: those keep today's notice
// (the agent decides) and are counted in the SHADOW record only, with what the model did next on that page.
// The owner offers, with the describe that read the page, every condition the page verifies as offered and NOT applied
// (`taskConditionOffers`, src/task-ready-call.mjs); this kit decides which, if any, a statement authorises, composes the
// one refine, and keeps the run's one record (once per condition and page; never again after not done; interrupted).
// Only a POSITIVE stated condition sets an option: a toggle whose want is false, an entry whose `said` holds anything but
// its own and neutral words (it fails closed), or a field stated two ways authorises nothing. Nothing is ever unticked or
// removed by this route. Closing commit (third review): a stated condition is run at most ONCE PER TASK, and never once a
// model's own act has touched that field's control (any refine, click, check or select on it, whatever its result): the
// engine never acts against the agent's latest decision. An unmet statement later is the finish's business, not this route's.
// Pure, plain JSON. The fast drive loads it on demand, so its static import closure is unchanged.
import { sha256Hex } from './pure/sha256.mjs';
import { createScanPairing } from './apc-scan-pairing.mjs';

// R1b: a task's identity, as the owner names the task its offers belong to and a drive names its own TASK: the task's words
// (NFKC, spacing collapsed), hashed. Null for no task.
export function readyTaskId(text) {
  if (typeof text !== 'string') return null;
  const words = text.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  return words ? sha256Hex(words).slice(0, 16) : null;
}
const TASK_ID = /^[0-9a-f]{16}$/u;

// Only looks may follow the describe that carried the offers: anything else may have changed the page it was read on.
const LOOKS = new Set(['describe', 'read', 'scan']);
// The ops that are no act of a model on the page (for the shadow record's "what came next").
const NOT_ACTS = new Set(['describe', 'read', 'scan', 'find', 'extract', 'hello', 'status', 'query', 'facets', 'look', 'scroll', 'wait', 'screenshot', 'help']);
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const word = value => typeof value === 'string' && value.length > 0 && value.length <= 80 && !/[\p{Cc}\p{Cf}]/u.test(value)
  && !['__proto__', 'constructor', 'prototype'].includes(value.trim().toLowerCase());
const norm = value => typeof value === 'string' ? value.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim() : '';
// A page's facet title and a stated facet name are the same field: "Color", "Colours", "Star rating" (stars).
const fieldWords = value => norm(value).replace(/colour/gu, 'color').split(/[^\p{L}\p{N}]+/u).filter(Boolean)
  .map(one => one.endsWith('ies') ? `${one.slice(0, -3)}y` : one.length > 3 && one.endsWith('s') && !one.endsWith('ss') ? one.slice(0, -1) : one);
export const sameField = (name, title) => {
  const named = fieldWords(name), titled = fieldWords(title);
  return named.length > 0 && named.every(one => titled.includes(one));
};

// ---------------------------------------------------------------- the owner's offers
const KINDS = new Set(['facet', 'sort']);
const offerOf = value => {
  if (!plain(value) || !KINDS.has(value.kind) || !word(value.option) || !word(value.facet)) return null;
  if (Object.keys(value).some(key => !['kind', 'facet', 'option', 'want', 'sense', 'compiled'].includes(key))) return null;
  if (value.want !== undefined && !word(value.want)) return null;
  if (value.sense !== undefined && !word(value.sense)) return null;
  return { kind: value.kind, facet: value.facet, option: value.option, ...(value.want !== undefined ? { want: value.want } : {}),
    ...(value.sense !== undefined ? { sense: value.sense } : {}), compiled: value.compiled === true };
};
/** The offers a describe reply carries ({ forTask, offers }), validated; anything else is none. */
// STATEDJOIN: the field also carries `stated`, the OWNER'S held statement for the bound task (one list per task, whoever
// gave it: the own agent's first call, an outside agent's command, the caller's --stated): the automatic route's authority.
// Offers may be none while a statement is held (the drive then knows the owner holds one: no hand-back ask).
export function readyOffers(field) {
  if (!plain(field) || !Array.isArray(field.offers) || field.offers.length > 12) return null;
  if (field.stated !== undefined && !(Array.isArray(field.stated) && field.stated.length <= 12 && field.stated.every(plain))) return null;
  if (field.offers.length < 1 && !(field.stated?.length > 0)) return null;
  if (field.forTask !== undefined && !(typeof field.forTask === 'string' && TASK_ID.test(field.forTask))) return null;
  const offers = field.offers.map(offerOf);
  return offers.every(Boolean) ? { offers, ...(field.stated?.length ? { stated: field.stated.map(entry => ({ ...entry })) } : {}),
    ...(field.forTask !== undefined ? { forTask: field.forTask } : {}) } : null;
}
export const offerKey = offer => `${offer.kind === 'sort' ? 'sort' : norm(offer.facet)}|${norm(offer.option)}`;

// ---------------------------------------------------------------- the authority: what was stated
// `said` FAILS CLOSED: an entry with `said` authorises only when that text, once the want's own words and the field name's
// words are taken out, holds nothing but these neutral words (fewer than thirty). Any other word ("removed", "instead of",
// "avoid", a noun such as "shoes") withholds the automatic call; the entry still counts as stated everywhere else, and the
// shadow record counts the withholding (`saidWithheld`). An entry with no `said` authorises as before.
// ("option" and "value" are not neutral: "green is an option" states optionality.)
export const NEUTRAL_SAID_WORDS = Object.freeze(new Set(['a', 'an', 'the', 'in', 'of', 'by', 'with', 'only', 'is', 'are', 'be',
  'filter', 'filtered', 'sort', 'sorted', 'show', 'set', 'to', 'for', 'on', 'as', 'at']));
const wordsOf = value => norm(value).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
const fold = one => fieldWords(one)[0] ?? one;
const wantOf = entry => Array.isArray(entry.want) ? (entry.want.length === 1 ? entry.want[0] : null) : entry.want;
function saidNeutral(entry) {
  if (entry?.said === undefined) return true;
  if (typeof entry.said !== 'string') return false;
  const own = new Set([...wordsOf(typeof wantOf(entry) === 'string' ? wantOf(entry) : ''), ...wordsOf(entry.name ?? '')].flatMap(one => [one, fold(one)]));
  return wordsOf(entry.said).every(one => own.has(one) || own.has(fold(one)) || NEUTRAL_SAID_WORDS.has(one));
}
const fieldOf = entry => entry.kind === 'sort' ? 'sort' : `${entry.kind === 'toggle' ? 'toggle' : 'facet'}|${fieldWords(entry.name).join(' ')}`;
/** The positive stated entries that can set an option (facet, toggle, sort), each field stated one way only; and the
 * entries whose `said` withholds them (`withheld`), which also leave their field to the model. */
export function statedAuthority(entries) {
  const kept = (Array.isArray(entries) ? entries : []).filter(entry => plain(entry) && ['facet', 'toggle', 'sort'].includes(entry.kind)
    && (entry.kind === 'sort' || typeof entry.name === 'string')).slice(0, 24);
  const fields = new Map(), withheld = [];
  for (const entry of kept) {
    const positive = entry.kind === 'toggle' ? entry.want === true : typeof wantOf(entry) === 'string' && wantOf(entry).trim() !== '';
    const neutral = saidNeutral(entry);
    if (positive && !neutral) withheld.push(entry);
    const field = fieldOf(entry), seen = fields.get(field) ?? { wants: new Set(), bad: false, entry };
    if (!positive || !neutral) seen.bad = true;
    else seen.wants.add(entry.kind === 'toggle' ? `toggle|${norm(entry.name)}` : norm(wantOf(entry)));
    fields.set(field, seen);
  }
  const authority = [...fields.values()].filter(field => !field.bad && field.wants.size === 1).map(field => field.entry);
  return Object.assign(authority, { withheld });
}
const authorises = (entry, offer) => {
  if (offer.kind === 'sort') return entry.kind === 'sort' && [offer.want, offer.sense, offer.option].filter(Boolean).map(norm).includes(norm(wantOf(entry)));
  if (entry.kind === 'facet') return sameField(entry.name, offer.facet) && norm(wantOf(entry)) === norm(offer.option);
  if (entry.kind === 'toggle') return norm(entry.name) === norm(offer.option);
  return false;
};
/** Of the page's offers, the one refine the statement authorises ({ refine, keys }), or null; and `shadow`: the offers
 * the compiled reading alone grounds and nothing stated authorised (never run; counted). */
export function authorisedCall(offers, entries) {
  const valid = (Array.isArray(offers) ? offers : []).map(offerOf).filter(Boolean);
  const authority = statedAuthority(entries);
  const chosen = valid.filter(offer => authority.some(entry => authorises(entry, offer)));
  const shadow = valid.filter(offer => offer.compiled && !chosen.includes(offer));
  // (offers a stated entry would have authorised but for its `said`: withheld, counted)
  const withheld = valid.filter(offer => !chosen.includes(offer) && authority.withheld.some(entry => authorises(entry, offer)));
  const filters = {}, twice = new Set();
  for (const offer of chosen.filter(one => one.kind === 'facet')) {
    if (Object.hasOwn(filters, offer.facet)) twice.add(offer.facet); else filters[offer.facet] = offer.option;
  }
  for (const facet of twice) delete filters[facet];
  const sorts = chosen.filter(one => one.kind === 'sort');
  const sort = sorts.length === 1 ? sorts[0].option : null;
  if (!Object.keys(filters).length && sort === null) return { refine: null, keys: [], shadow, withheld };
  const refine = { op: 'refine', ...(Object.keys(filters).length ? { filters } : {}), ...(sort !== null ? { sort } : {}) };
  return { refine, keys: keysOf(refine), shadow, withheld };
}

// ---------------------------------------------------------------- the drive's side
const pageOf = reply => [reply?.model?.url, reply?.url, reply?.view?.model?.url].find(value => typeof value === 'string') ?? '';

// The offers a batch's replies carry: the describe that carried them, an ok reply, nothing but looks after it.
// commands: the batch as sent (aligned with replies). Returns { offers, at, page, forTask } or null.
export function readyCallOf(commands, replies) {
  if (!Array.isArray(commands) || !Array.isArray(replies)) return null;
  for (let at = Math.min(commands.length, replies.length) - 1; at >= 0; at--) {
    const reply = replies[at];
    if (!reply || typeof reply !== 'object' || !Object.hasOwn(reply, 'taskConditionOffers')) continue;
    if (commands[at]?.op !== 'describe' || reply.ok === false || commands.slice(at + 1).some(command => !LOOKS.has(command?.op))) return null;
    const found = readyOffers(reply.taskConditionOffers);
    return found ? { offers: found.offers, ...(found.stated ? { stated: found.stated } : {}), at, page: pageOf(reply),
      ...(found.forTask ? { forTask: found.forTask } : {}) } : null;
  }
  return null;
}
export const carriesOffers = replies => Array.isArray(replies) && replies.some(reply => reply && typeof reply === 'object' && Object.hasOwn(reply, 'taskConditionOffers'));

// ---------------------------------------------------------------- CONDITIONUP (0.10.4): a page a lower gear does not walk past
// Measured 17 Nov: on "... a duration of less than 5 weeks ..." the lower gears searched, then the chooser clicked the first
// result past a results page whose closed Duration filter was never applied; the agent, who applies it, never saw that page.
// The owner says, with the drive's own describe, the filters the page offers for a FIRM range the task's sentence asks for
// and does not show as applied (`taskConditionPending`: { forTask, conditions: [{ kind, facet }] }, kinds range and
// closed-range only; src/task-ready-call.mjs). On such a page a lower gear asks its chooser for no step: the step goes up
// to the agent (the engine's own, or the caller), once per task and facet. The ruling at the top stands untouched: NOTHING
// is run for a condition known only from the compiled reading. This only keeps the gear from walking past the page; the
// agent decides, and the page's notice tells it the call.
const PENDING_KINDS = new Set(['range', 'closed-range']);
// (a row's page title and the task's words: bounded, no control, format, line or paragraph separator)
const rowWord = value => word(value) && !/[\p{Zl}\p{Zp}]/u.test(value);
const oneLine = value => value.replace(/\s+/gu, ' ').trim();
/** The rows a describe reply carries, validated (closed keys, fixed kind tokens, a bounded facet title, the task's identity); anything else is none. */
export function conditionPending(field) {
  if (!plain(field) || Object.keys(field).some(key => !['forTask', 'conditions'].includes(key))) return null;
  if (!(typeof field.forTask === 'string' && TASK_ID.test(field.forTask))) return null;
  if (!Array.isArray(field.conditions) || field.conditions.length < 1 || field.conditions.length > 6) return null;
  const conditions = field.conditions.map(one => plain(one) && Object.keys(one).every(key => ['kind', 'facet', 'words'].includes(key))
    && PENDING_KINDS.has(one.kind) && rowWord(one.facet) && rowWord(one.words) ? { kind: one.kind, facet: one.facet, words: one.words } : null);
  return conditions.every(Boolean) ? { forTask: field.forTask, conditions } : null;
}
// The rows a batch's replies carry: the describe that carried them, an ok reply, nothing but looks after it; and the notice
// that describe was told, whole (never read here: it goes up to the agent as the owner wrote it), or null.
export function conditionPendingOf(commands, replies) {
  if (!Array.isArray(commands) || !Array.isArray(replies)) return null;
  for (let at = Math.min(commands.length, replies.length) - 1; at >= 0; at--) {
    const reply = replies[at];
    if (!reply || typeof reply !== 'object' || !Object.hasOwn(reply, 'taskConditionPending')) continue;
    if (commands[at]?.op !== 'describe' || reply.ok === false || commands.slice(at + 1).some(command => !LOOKS.has(command?.op))) return null;
    const found = conditionPending(reply.taskConditionPending);
    const notice = typeof reply.taskConditionNotice === 'string' && reply.taskConditionNotice.length <= 4000 && !/[\n\r]/u.test(reply.taskConditionNotice) ? reply.taskConditionNotice : null;
    return found ? { ...found, at, notice } : null;
  }
  return null;
}
const facetField = facet => typeof facet === 'string' ? fieldWords(facet).join(' ') : '';
// The drive's saved mark of a CONDITION handed up for a task (the task's own words for it, whichever facet offered it): a
// sha256 in the saved drive state's task-scoped `conditionUps` (never the page-scoped `seen`, which a new document clears), so
// a continuation carries it across the drive's and the outside agent's moves to its next process. Null: no task or words.
export const conditionUpKey = (task, words) => {
  const id = readyTaskId(task), field = facetField(words);
  return id && field ? sha256Hex(`conditionup\u0000${id}\u0000${field}`) : null;
};
// The line that stands for the hand-up, in the drive's lines (the agent's primer, an outside agent's hand-back).
// The page's words (facet titles, the notice) are quoted or folded to one line: never a line of their own in the agent's text.
export const conditionUpLine = (facets, notice = null) => {
  const one = facets.length === 1;
  return `APC's lower gears chose no step on this page: the task asks for ${one ? 'a condition' : 'conditions'} that this page offers as ${one ? 'a filter' : 'filters'} and does not show as applied (${facets.map(facet => JSON.stringify(oneLine(facet))).join(', ')}). `
    + `The step is yours: apply ${one ? 'it' : 'them'}, or go on without ${one ? 'it' : 'them'}; APC does not hand ${one ? 'that condition' : 'those conditions'} up again while this drive's continuation stands.${notice ? ` The page's notice: ${oneLine(notice)}` : ''}`;
};

const keysOf = call => [...Object.entries(call.filters ?? {}).map(([name, value]) => `${norm(name)}|${norm(value)}`),
  ...(call.sort !== undefined ? [`sort|${norm(call.sort)}`] : [])];
const askedIn = (command, offer) => command?.op === 'refine' && (offer.kind === 'sort' ? norm(command.sort) === norm(offer.option)
  : Object.entries(plain(command.filters) ? command.filters : {}).some(([name, value]) => sameField(offer.facet, name)
    && [value].flat().some(one => norm(one) === norm(offer.option))));

// One per drive invocation, shared by its stages (the drive CLI makes it and hands it to every stage, the way back and a
// re-entry): the authority (what the caller declared, and what the agent stated), what ran on which page, what came back
// not done, whether the run's task is its own, the counts the run record carries, and the shadow record.
// The fields a model's act has touched, in the drive's record (one invocation; R3: the owner keeps only what the automatic
// call ran, by field name). An act is matched to a field BY WORD: its words (every string it carries, plurals and colour/color folded) hold
// the field's title, one of its known options, or a stated value of it; a refine names its fields outright. An eval (its
// source is not read), or an act the matcher can attribute to no field ("Clear all", "Reset filters", "Next page", back, a
// key press, an option never seen) touches EVERY field: after it the route runs nothing more for this task. Which commands
// are acts is the caller's (the drive's own task navigate and the engine's own sends are no model's act; no look is one).
// `entries()`: the statement in force (its names and values name fields too).
const TOUCH_STRINGS = ['text', 'phrase', 'label', 'value', 'values', 'option', 'name', 'field', 'title', 'target', 'within', 'key', 'url', 'selector'];
export function createFieldTouch({ entries = () => [] } = {}) {
  let acts = [], sortTouched = false, allTouched = false;
  const fieldOptions = new Map();
  const fieldKey = offer => offer.kind === 'sort' ? 'sort' : `facet|${fieldWords(offer.facet).join(' ')}`;
  const learn = offers => {
    for (const offer of Array.isArray(offers) ? offers : []) {
      if (!plain(offer) || (offer.kind !== 'sort' && typeof offer.facet !== 'string') || typeof offer.option !== 'string') continue;
      const key = fieldKey(offer), known = fieldOptions.get(key) ?? { title: offer.kind === 'sort' ? ['sort'] : fieldWords(offer.facet), options: [] };
      if (known.options.length < 64) known.options.push(fieldWords(offer.option));
      if (fieldOptions.size < 64 || fieldOptions.has(key)) fieldOptions.set(key, known);
    }
  };
  const within = (words, act) => words.length > 0 && words.every(one => act.has(one));
  const stated = () => { const list = entries(); return Array.isArray(list) ? list.filter(plain) : []; };
  // The words that name a field: its title, its known options, and what was stated of it.
  const namesOf = key => {
    const known = fieldOptions.get(key), named = stated().filter(entry => key === 'sort' ? entry.kind === 'sort'
      : typeof entry.name === 'string' && `facet|${fieldWords(entry.name).join(' ')}` === key);
    return [...(known ? [known.title, ...known.options] : key === 'sort' ? [['sort'], ['order']] : [key.slice(6).split(' ')]),
      ...named.flatMap(entry => [fieldWords(entry.name ?? ''), ...[entry.want].flat().filter(one => typeof one === 'string').map(fieldWords)])]
      .filter(words => words.length > 0);
  };
  const statedKeys = () => stated().map(entry => entry.kind === 'sort' ? 'sort' : typeof entry.name === 'string' ? `facet|${fieldWords(entry.name).join(' ')}` : null).filter(Boolean);
  // (true when the act changed what is touched)
  const note = command => {
    if (!plain(command) || typeof command.op !== 'string' || allTouched) return false;
    if (command.op === 'eval') { allTouched = true; return true; }
    // R5: a command that chains a further act (`then` naming one, in any shape) touches every field: its words are its own
    // act's only, so fail closed. A `then` that is only a look adds nothing.
    if (command.then !== undefined && command.then !== null && !(typeof command.then === 'string' && NOT_ACTS.has(command.then))) { allTouched = true; return true; }
    if (command.op === 'refine') {
      const was = sortTouched;
      if (command.sort !== undefined) sortTouched = true;
      const names = Object.keys(plain(command.filters) ? command.filters : {});
      for (const name of names) if (acts.length < 256) acts.push({ refine: fieldWords(name) });
      if (!names.length && command.sort === undefined) allTouched = true;
      return names.length > 0 || allTouched || sortTouched !== was;
    }
    const words = new Set(TOUCH_STRINGS.flatMap(key => [command[key]].flat()).filter(one => typeof one === 'string').flatMap(fieldWords));
    // (attributable: its words name a field the record knows or one stated; otherwise every field is the actor's)
    const keys = new Set([...fieldOptions.keys(), ...statedKeys(), 'sort']);
    if (![...keys].some(key => namesOf(key).some(names => within(names, words)))) { allTouched = true; return true; }
    if (acts.length < 256) acts.push({ words });
    return true;
  };
  const touches = offer => {
    if (allTouched) return true;
    if (offer.kind === 'sort' && sortTouched) return true;
    const key = fieldKey(offer), names = [...namesOf(key), fieldWords(offer.option)];
    return acts.some(act => act.refine ? (offer.kind !== 'sort' && within(act.refine, new Set(fieldWords(offer.facet))))
      : names.some(words => within(words, act.words)));
  };
  return { learn, note, touches };
}
export function createReadyCalls({ task, stated = [] } = {}) {
  // ran: condition keys run in this task (ONCE PER TASK); failed: not done or interrupted (never again).
  const ran = new Set(), failed = new Set(), pending = new Map();
  const counts = { ran: 0, ok: 0, notOk: 0, interrupted: 0 };
  const shadow = { seen: 0, same: 0, otherRefine: 0, other: 0, none: 0 }, waiting = new Map(), shadowSeen = new Set();
  let saidWithheld = 0;
  let caller = Array.isArray(stated) ? stated.slice(0, 12) : [], agent = [], ownerHolds = false, engine = 0;
  const taskId = readyTaskId(task);
  let foreign = false;
  // CONDITIONUP: the fields a ready call ran for, and the facets whose page went up to the agent (once each per invocation).
  const ranFields = [], handedUp = new Set();
  const mark = call => { for (const key of keysOf(call)) if (ran.size < 512) ran.add(key);
    for (const name of Object.keys(plain(call?.filters) ? call.filters : {})) if (ranFields.length < 64) ranFields.push(name); };
  const touch = createFieldTouch({ entries: () => [...caller, ...agent] });
  const { learn, touches } = touch, noteAct = command => { touch.note(command); };
  let pairing;
  return {
    // The offers from all kept looks in this logical drive belong to the same owner protocol.
    scanPairing: () => pairing ??= createScanPairing(),
    // The agent's held statement (the loop's whole held list, a union, each time it changes).
    declare(entries) { if (Array.isArray(entries)) agent = entries.slice(0, 12); },
    authority: () => [...caller, ...agent],
    // A navigate of this run answered taskIgnored: the session holds ANOTHER task; nothing runs for the rest of the
    // invocation. Every other batch: the model's next act on a page where a compiled-only offer was not run (shadow).
    observe(commands, replies) {
      if (!Array.isArray(commands) || !Array.isArray(replies)) return;
      commands.forEach((command, at) => {
        if (command?.op === 'navigate' && command.task !== undefined && replies[at]?.taskIgnored === true) foreign = true;
        // (only the owner's own echo of a non-empty held list for this task says it holds one: what the drive SENT says
        // nothing, as the owner may have taken none of it)
        const field = replies[at]?.taskConditionOffers;
        if (command?.op === 'describe' && plain(field) && Array.isArray(field.stated) && field.stated.length && field.forTask === taskId) ownerHolds = true;
      });
      if (engine > 0) return;
      const modelActs = commands.filter(command => command && typeof command.op === 'string' && !NOT_ACTS.has(command.op)
        && !(command.op === 'navigate' && command.task !== undefined));
      if (!modelActs.length) return;
      // (a model's act on a field's control, whatever its result: that field is the model's from then on)
      for (const command of modelActs) noteAct(command);
      if (!waiting.size) return;
      for (const [key, offer] of waiting) {
        const verdict = modelActs.some(command => askedIn(command, offer)) ? 'same' : modelActs.some(command => command.op === 'refine') ? 'otherRefine' : 'other';
        shadow[verdict] += 1; waiting.delete(key);
      }
    },
    // The one refine the authority allows of a describe's offers ({ call, keys }), or null; the compiled-only offers it
    // did not run go to the shadow record, once per offer and page.
    // (SCANAFTER, src/apc-drive-cli.mjs: `authority` [] composes a kept look's offers as the step that had none would have)
    compose({ offers, page = '', stated: held, forTask }, { authority = null } = {}) {
      // (the owner's held list for the drive's own task says one is held (no hand-back ask); another task's is never read)
      if (Array.isArray(held) && held.length && (forTask === undefined || forTask === taskId)) ownerHolds = true;
      const valid = (Array.isArray(offers) ? offers : []).map(offerOf).filter(Boolean);
      learn(valid);
      // (once per task; never after not done or interrupted; never a field a model's own act touched)
      const open = valid.filter(offer => !ran.has(offerKey(offer)) && !failed.has(offerKey(offer)) && !touches(offer));
      // (R4: the authority is the drive call's own --stated and its own agent's in-run statement; the owner's held list,
      // which may be an outside agent's own, only says that one is held)
      const stated = Array.isArray(authority) ? authority : [...caller, ...agent];
      const made = authorisedCall(open, stated);
      // (the shadow and the withheld count read every offer of the page, whatever this task already ran or a model touched)
      const read = authorisedCall(valid, stated);
      for (const offer of read.shadow) {
        const key = `${page}\u0000${offerKey(offer)}`;
        if (shadowSeen.has(key) || shadowSeen.size >= 256) continue;
        shadowSeen.add(key); shadow.seen += 1; waiting.set(key, offer);
      }
      for (const offer of read.withheld) {
        const key = `said\u0000${page}\u0000${offerKey(offer)}`;
        if (shadowSeen.has(key) || shadowSeen.size >= 256) continue;
        shadowSeen.add(key); saidWithheld += 1;
      }
      return made.refine ? { call: made.refine, keys: made.keys } : null;
    },
    // Whether this call runs now: the owner names the drive's own task for it, none of its conditions ran on this page
    // before (or on the page a run of them itself landed on), none came back not done.
    admit({ call, page, forTask }) {
      const keys = keysOf(call);
      if (!taskId || forTask !== taskId || foreign || !keys.length || ran.size >= 512 || keys.some(key => failed.has(key) || ran.has(key))) return false;
      mark(call);
      counts.ran += 1;
      pending.set(JSON.stringify(call), call);
      return true;
    },
    // CONDITIONUP: of a page's pending rows, the ones whose step goes up to the agent NOW ({ facet, words }): the drive's own
    // task only (as admit has it), never a facet a ready call of this task ran for (the route acted there, ok or not), once
    // per CONDITION (the task's words) in this invocation, every facet that offers it on this page named together.
    // `handed(words)`: the drive's own saved record of a condition (a continuation's), counted as handed up.
    conditionUp(pending, handed = () => false) {
      const found = conditionPending(pending && { forTask: pending.forTask, conditions: pending.conditions });
      if (!found || !taskId || found.forTask !== taskId || foreign) return [];
      const up = [], now = new Set();
      for (const { facet, words } of found.conditions) {
        const field = facetField(words);
        if (!field || ranFields.some(name => sameField(name, facet) || sameField(facet, name))) continue;
        if (handedUp.has(field) && !now.has(field)) continue;
        if (!now.has(field)) {
          if (handedUp.size >= 64) break;
          handedUp.add(field);
          if (handed(words) === true) continue;
          now.add(field);
        }
        up.push({ facet, words });
      }
      return up;
    },
    // The engine's own sends are no act of a model (the shadow record does not read them).
    engine(on) { engine = Math.max(0, engine + (on ? 1 : -1)); },
    // The reply decides: ok, or not done (then none of its conditions runs again in this invocation; each ran once anyway).
    settle({ call }, reply) {
      if (!pending.delete(JSON.stringify(call))) return reply?.ok === true;
      const ok = reply?.ok === true;
      if (ok) counts.ok += 1;
      else { counts.notOk += 1; for (const key of keysOf(call)) failed.add(key); }
      return ok;
    },
    // A run the owner revoked (or whose document changed under it) mid-call: neither ok nor not ok; its conditions are
    // never run again in this invocation.
    interrupt({ call }) {
      if (!pending.delete(JSON.stringify(call))) return;
      counts.interrupted += 1; for (const key of keysOf(call)) failed.add(key);
    },
    // A run whose reply never came (the batch threw): not done, never run again.
    abandon({ call }) { if (pending.has(JSON.stringify(call))) this.settle({ call }, null); },
    counts: () => ({ ...counts }),
    // Whether the owner holds a statement for this task (the drive's hand-back then asks nothing).
    ownerHolds: () => ownerHolds,
    // (an offer still waiting when this is read had no act after it: `none`)
    shadow: () => ({ ...shadow, none: shadow.none + waiting.size, ...(saidWithheld ? { saidWithheld } : {}) }),
  };
}
// The address of the fresh describe in a run's replies (the run's own landing), or null.
export const readyLanded = (commands, replies) => {
  const at = Array.isArray(commands) ? commands.findIndex(command => command?.op === 'describe') : -1;
  const page = at >= 0 && Array.isArray(replies) ? pageOf(replies[at]) : '';
  return page || null;
};

// The line that stands for the engine's own step, in the agent's history and the drive's lines.
export const readyCallLine = (call, ok) => ok
  ? `APC ran the call this page offers for a condition you stated, without asking a model: ${JSON.stringify(call)} → ok`
  : `APC ran the call this page offers for a condition you stated, without asking a model: ${JSON.stringify(call)} → NOT DONE (APC does not run it again; the task-condition notice stands and the choice is yours)`;
