// Task intentions only: no page reads, held-state proof, notice consumption or
// model schema. The owner supplies the actual task/page binding at each call.
import { sameRangeFilterIntent } from './final-finish-range-intent.mjs';
import { byHandAppliedNames, byHandAttributed } from './pure/by-hand-route.mjs';
import { declaredEntry } from './task-finish-declared.mjs';
import { sortIntent, sameSortWords } from './final-finish-witness.mjs';
import { mentionUnasked, insideQuote } from './pure/task-page-conditions.mjs';

const MAX_CONDITIONS = 12, MAX_APPLIED = 24, MAX_INPUT = 256;
const plain = value => value !== null && typeof value === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const text = value => typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '';
const key = value => text(value).toLowerCase();
const own = (value, name) => plain(value) && Object.hasOwn(value, name);

// Reject an oversized/non-JSON condition whole, rather than silently dropping
// a semantic qualifier (for example an exclusive bound) from a usable seed.
function copy(value) {
  let left = 512;
  const visit = (item, depth) => {
    if (--left < 0 || depth > 8) throw new TypeError('intent too large');
    if (item === null || typeof item === 'boolean') return item;
    if (typeof item === 'number' && Number.isFinite(item)) return item;
    if (typeof item === 'string' && item.length <= 4096) return item;
    if (Array.isArray(item) && item.length <= MAX_INPUT) return item.map(child => visit(child, depth + 1));
    if (plain(item) && Object.keys(item).length <= 64) return Object.fromEntries(Object.entries(item)
      .map(([name, child]) => [name, visit(child, depth + 1)]));
    throw new TypeError('unsupported intent value');
  };
  return visit(value, 0);
}
function bindingOf(value) {
  if (!value || !['string', 'number'].includes(typeof value.taskEpoch)
    || value.taskEpoch === '' || (typeof value.taskEpoch === 'number' && !Number.isFinite(value.taskEpoch))
    || value.pageId === null || value.pageId === undefined || value.pageId === '') return null;
  try {
    const url = new URL(value.address);
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    return { taskEpoch: value.taskEpoch, pageId: value.pageId, origin: url.origin };
  } catch { return null; }
}
const sameBinding = (a, b) => a && b && a.taskEpoch === b.taskEpoch && a.pageId === b.pageId && a.origin === b.origin;
const accepted = item => item?.status === 'applied' || item?.status === 'inside'
  || (item?.status === 'already_applied' && item.already === true && Array.isArray(item.by) && item.by.includes('state'));
function appliedKind(name, want, item) {
  if (key(name) === 'sort') return 'sort';
  if (typeof want === 'boolean') return 'toggle';
  if (['date', 'location', 'count'].includes(item.kind)) return item.kind;
  if (plain(want)) return Object.values(want).every(value => typeof value === 'string') ? 'date' : 'range';
  return 'facet';
}
// A mention that starts with a capital letter and is not the first word of its sentence: part of a title or a name.
const titleAt = (text, start) => /^\p{Lu}/u.test(text.slice(start, start + 1))
  && !/(?:^|[.!?:;]["'“”‘’()\[\]\s]*)$/u.test(text.slice(0, start).replace(/\s+$/u, ''));
const ledgerState = new Set(['id', 'status', 'evidence', 'holdStamp', 'pendingValue', 'proven', 'lineage']);
function compiledCondition(input, ledger) {
  if (!plain(input) || input.strength !== 'firm' || !text(input.kind) || !text(input.name)
    || typeof ledger?.text !== 'string' || typeof input.words !== 'string' || !input.words.trim()
    || !Number.isSafeInteger(input.span?.start) || !Number.isSafeInteger(input.span?.end)
    || input.span.start < 0 || input.span.end <= input.span.start || input.span.end > ledger.text.length
    || ledger.text.slice(input.span.start, input.span.end) !== input.words || !own(input, 'want')) return null;
  // NEARESTSORT (0.10.4): a superlative the sentence only mentions (negated, an example, a quoted search, offered as
  // an alternative, a yes/no question about one item ...) is no order the task asks for. The one shared answer.
  if (input.kind === 'sort' && mentionUnasked(ledger.text, input.span.start, input.span.end, { subject: false }).length > 0) return null;
  // (Correction round, coordinator's ruling c:) nor one whose words stand inside quotes or a title: a quoted phrase
  // ('Buy the ebook "Cheapest Flights Guide"'), or a capitalised word inside a sentence ("Lowest Price Tires") names a
  // thing, never an order.
  // MENTIONUNASKED (C20): any other firm condition is held to the same shared answer ("Explain the sentence "Go and find
  // green shoes"" compiles a firm Color/green and asks for none). The sort's own subject:false reading is kept above.
  if (input.kind !== 'sort' && mentionUnasked(ledger.text, input.span.start, input.span.end).length > 0) return null;
  if (input.kind === 'sort' && (insideQuote(ledger.text, input.span.start) || titleAt(ledger.text, input.span.start))) return null;
  // Preserve all compiler semantic qualifiers; state/evidence never become
  // fresh authority. The witness decides which semantic shapes it supports.
  return { ...copy(Object.fromEntries(Object.entries(input).filter(([name]) => !ledgerState.has(name)))), source: 'compiled' };
}
// C (main 16 Nov): a want's words are the same intent up to case, spacing and punctuation ("NIKE." is "Nike").
const wording = value => key(value).replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
function semanticKey(condition) {
  const canonical = value => Array.isArray(value) ? value.map(canonical) : plain(value)
    ? Object.fromEntries(Object.keys(value).sort().map(name => [name, canonical(value[name])]))
    : typeof value === 'string' ? wording(value) : value;
  // A sort is its stated field and direction, as the witness reads it: the compiled "cheapest" (want "price") and
  // an applied refine of "Price low to high" (the conditions line's own advice) are one intent, not a conflict.
  // A sort whose direction nothing states keeps its literal want (sortIntent).
  return JSON.stringify(canonical({ kind: condition.kind, want: condition.kind === 'sort' ? sortIntent(condition) : condition.want,
    ...Object.fromEntries(Object.entries(condition).filter(([name]) => !['kind', 'name', 'want', 'source',
      'facet', 'labels', 'words', 'span', 'strength', 'rule', 'said', 'conflict', 'failedBefore', 'appliedByEffect',
      // C: equal bounds are one intent whatever the strictness flag ("less than", which a statement cannot carry) or the
      // unit's spelling ("week", "weeks", none): only the bounds themselves can differ.
      ...(condition.kind === 'range' ? ['unit', 'exclusive'] : [])].includes(name))) }));
}
const sameIntent = (one, other) => semanticKey(one) === semanticKey(other) || sameSortWords(one, other) || sameRangeFilterIntent(one, other);

export function createFinalFinishIntent() {
  const applied = new Map();
  // C22: the criteria (by name, facet, or 'sort') whose compiled refine came back not held on this page binding, and nothing else.
  const failed = new Set();
  // C22: the criteria whose refine left the page changed as asked (the address gained a query key, or the results moved attributably): never demanded again.
  const changed = new Set();
  let heldBinding = null;
  const clear = () => { applied.clear(); failed.clear(); changed.clear(); heldBinding = null; };
  const bind = value => {
    const next = bindingOf(value);
    if (!sameBinding(next, heldBinding)) { applied.clear(); failed.clear(); changed.clear(); heldBinding = next; }
    return next !== null;
  };
  // A later successful act on what an applied refine set is the agent's own
  // change of intention: clicking the same option again, pressing its chip's
  // close mark, flipping the same toggle, choosing in the same sort control.
  // The witness then has nothing to hold that field to and stays silent. A
  // sibling option the condition does not name is not recognized here.
  function retireActedOn(command, label) {
    if (!['clickPhrase', 'click', 'press', 'check', 'select'].includes(command.op)) return;
    const target = label.replace(/\s*[×✕✖⨯╳]+$/u, '').trim();
    if (!target) return;
    for (const [field, condition] of applied) {
      const named = condition.kind === 'toggle' ? [condition.name, condition.facet]
        : condition.kind === 'sort' ? [condition.facet, ...(condition.labels ?? [])] : (condition.labels ?? []);
      if (named.some(value => key(value) === target)) applied.delete(field);
    }
  }
  function remove(command, reply) {
    // A refused/ambiguous generic act is not an explicit change of intention.
    if (reply?.ok !== true || reply.activated === false || reply.unconfirmed === true) return;
    const label = key(command.label ?? command.text ?? command.phrase ?? command.target);
    if (['clickPhrase', 'click', 'press'].includes(command.op) && /^(clear|remove|reset) (all|filters|all filters)$/u.test(label)) {
      applied.clear(); return;
    }
    const removing = command.op === 'check' && (command.checked === false || command.value === false)
      || ['clickPhrase', 'click', 'press'].includes(command.op) && /^(remove|clear|reset|deselect|uncheck)\b/u.test(label);
    if (!removing) { retireActedOn(command, label); return; }
    const target = label.replace(/^(remove|clear|reset|deselect|uncheck)\s*/u, '');
    if (!target) return;
    for (const [field, condition] of applied) {
      if ([condition.name, condition.facet, ...(condition.labels ?? [])].some(value => key(value) === target)) applied.delete(field);
    }
  }
  function observe(command, reply, { binding, offered } = {}) {
    if (!bind(binding) || !plain(command) || command.identityId !== undefined || command.target?.identityId !== undefined
      || command.target?.privateLane || command.frame !== undefined) return;
    remove(command, reply);
    if (command.op !== 'refine') return;
    const requested = new Map(Object.entries(plain(command.filters) ? command.filters : {}).slice(0, MAX_INPUT)
      .map(([name, want]) => [key(name), { name, want }]));
    if (own(command, 'sort')) requested.set('sort', { name: 'sort', want: command.sort });
    // Oversized input cannot leave an unexamined old field looking current.
    if (plain(command.filters) && Object.keys(command.filters).length > MAX_INPUT) { applied.clear(); return; }
    // Explicit refine replacement retires the old field even when rejected.
    for (const field of requested.keys()) { applied.delete(field); failed.delete(field); changed.delete(field); }
    // Aggregate ok:false can accompany independently applied criteria. Only
    // the native receipt shape can supply those per-criterion observations.
    if (!plain(reply) || reply.schema !== 'apc-refine.v1' || typeof reply.ok !== 'boolean'
      || !Array.isArray(reply.criteria)) return;
    for (const item of reply.criteria.slice(0, MAX_INPUT)) {
      if (offered !== false && plain(item) && !accepted(item) && item.status !== 'already_applied' && item.status !== 'wider' && text(item.name)) {
        failed.add(key(item.name));
        if (text(item.facet)) failed.add(key(item.facet));
        if (byHandAttributed(reply) && byHandAppliedNames(reply.criteria).has(item.name)) { changed.add(key(item.name)); if (text(item.facet)) changed.add(key(item.facet)); }
      }
      const asked = requested.get(key(item?.name));
      if (!asked || !accepted(item) || asked.want === null || asked.want === undefined || !text(asked.name)) continue;
      const facet = text(item.facet ?? item.control);
      if (!facet || facet.length > 200 || asked.name.length > 200) continue;
      try {
        const labels = item.option ? [item.option] : Array.isArray(item.chosen) ? item.chosen
          : typeof item.chosen === 'string' ? [item.chosen] : Array.isArray(item.asked) ? item.asked : [item.asked];
        const condition = { kind: appliedKind(asked.name, asked.want, item), name: text(asked.name),
          want: copy(asked.want), source: 'applied-refine', facet, labels: copy(labels.filter(value => typeof value === 'string')),
          ...copy(Object.fromEntries(['unit', 'exclusive', 'requiresPicker', 'mixedUnits', 'radius', 'optional', 'negated']
            .filter(name => own(item, name)).map(name => [name, item[name]]))) };
        applied.set(key(asked.name), condition);
      } catch { /* an unsupported seed is unknown, never simplified */ }
    }
    while (applied.size > MAX_APPLIED) applied.delete(applied.keys().next().value);
  }
  // `peek` (PIECES3, a describe's list): the applied conditions only while they are of this same page binding, and the
  // held binding untouched, so a look at another page never retires what final finish still has to weigh.
  function snapshot({ ledger, callerConditions, binding, peek = false } = {}) {
    const here = peek === true ? bindingOf(binding) : null;
    if (peek === true ? here === null : !bind(binding)) return [];
    const conditions = (peek === true && !sameBinding(here, heldBinding) ? [] : [...applied.values()]).map(copy);
    for (const input of (Array.isArray(ledger?.conditions) ? ledger.conditions : []).slice(0, MAX_INPUT)) {
      try { const condition = compiledCondition(input, ledger); if (condition) conditions.push(condition); } catch { /* unknown */ }
    }
    for (const input of (Array.isArray(callerConditions) ? callerConditions : plain(callerConditions) ? [callerConditions] : []).slice(0, MAX_INPUT)) {
      try {
        const { entry } = declaredEntry(input);
        if (entry) conditions.push({ ...copy(entry), name: entry.name ?? entry.kind, source: 'caller' });
      } catch { /* malformed caller seed cannot supply a condition */ }
    }
    // WITNESSJOINS F7 (16 Nov, main's ruling): THE STATEMENT WINS. Where the agent or the caller stated a field (a held
    // statement) and the compiled reading of the same field asks for another value, the stated entry is checked and the
    // compiled row of that field is dropped: the statement, never the engine's own reading of the sentence, is the
    // authority for the finish. The same intent in another spelling (brand=nike against Brand=Nike) is one condition and
    // both rows stay, as before. Nothing stated: nothing here changes.
    const statedByField = new Map();
    for (const condition of conditions) if (condition.source === 'caller') {
      const group = statedByField.get(key(condition.name)) ?? []; group.push(condition); statedByField.set(key(condition.name), group);
    }
    if (statedByField.size) {
      for (let at = conditions.length - 1; at >= 0; at--) {
        const condition = conditions[at], said = condition.source === 'compiled' ? statedByField.get(key(condition.name)) : null;
        if (said && said.some(one => !sameIntent(one, condition))) conditions.splice(at, 1);
      }
    }
    // Determine conflicts before the output cap: a conflicting thirteenth row
    // must not turn its retained counterpart into an apparently safe remedy.
    const byField = new Map();
    for (const condition of conditions) {
      const field = key(condition.name), group = byField.get(field) ?? [];
      group.push(condition); byField.set(field, group);
    }
    const conflicts = new Set();
    for (const [field, group] of byField) {
      if (group.some((one, index) => group.slice(index + 1).some(other => !sameIntent(one, other)))) conflicts.add(field);
    }
    const inputTruncated = (ledger?.conditions?.length > MAX_INPUT) || (callerConditions?.length > MAX_INPUT);
    const seen = new Set(), out = [];
    for (const condition of conditions) {
      const identity = JSON.stringify([key(condition.name), condition.source, condition.facet ?? null, semanticKey(condition)]);
      if (seen.has(identity)) continue;
      seen.add(identity);
      const failedHere = failed.has(key(condition.name)) || (text(condition.facet) && failed.has(key(condition.facet)))
        || (condition.kind === 'sort' && failed.has('sort'));
      out.push({ ...copy(condition), ...(inputTruncated || conflicts.has(key(condition.name)) ? { conflict: true } : {}),
        ...(failedHere ? { failedBefore: true } : {}),
        ...(changed.has(key(condition.name)) || (text(condition.facet) && changed.has(key(condition.facet))) || (condition.kind === 'sort' && changed.has('sort')) ? { appliedByEffect: true } : {}) });
      if (out.length >= MAX_CONDITIONS) break;
    }
    return out;
  }
  return { clear, observe, snapshot };
}
