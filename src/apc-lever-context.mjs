import { AsyncLocalStorage } from 'node:async_hooks';
import { defaultLeverEnabled } from './apc-lever-policy.mjs';

const contexts = new AsyncLocalStorage();
// Symbols are an owner-private side channel: carry them explicitly across
// copying transforms, but never across page/wire JSON or into page evidence.
export const LEVER_REPLIES = Symbol.for('apc.lever.reply-candidates');
export function runWithLeverDecisions(decisions, fn, { onFire, onTrigger } = {}) {
  return contexts.run({ enabled: new Map(decisions.map(({ lever, enabled }) => [lever, enabled === true])), onFire, onTrigger }, fn);
}
// The owner supplies one stable callback per capability request, including off-queue ops.
// Its identity is a private request key; it is never serialized or invoked here.
export function currentLeverRequestKey() { return contexts.getStore()?.onFire; }
export function hasLeverContext() { return contexts.getStore() !== undefined; }
export function leverEnabled(id) {
  const context = contexts.getStore();
  return context ? context.enabled.get(id) === true : defaultLeverEnabled(id);
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function differences(after, before, path = [], out = []) {
  if (same(after, before)) return out;
  if (after && before && typeof after === 'object' && typeof before === 'object'
      && !Array.isArray(after) && !Array.isArray(before)) {
    for (const key of new Set([...Object.keys(after), ...Object.keys(before)]))
      differences(after[key], before[key], [...path, key], out);
  } else out.push({ path, after, before });
  return out;
}
// Preparation is only provenance. No fire or shadow is recorded here: a
// discarded retry/candidate must disappear with its answer.
export function recordLeverFired(id, trigger, answer, controlAnswer) {
  if (!answer || typeof answer !== 'object' || !controlAnswer) return answer;
  const changes = differences(answer, controlAnswer);
  if (!changes.length) return answer;
  const row = { id, trigger, changes };
  const marked = Object.isExtensible(answer) ? answer : { ...answer };
  marked[LEVER_REPLIES] = [...(answer[LEVER_REPLIES] ?? []), row];
  return marked;
}
export function leverReplyCandidates(value, found = new Map()) {
  if (!value || typeof value !== 'object') return found;
  // An enclosing aggregate describes the delivered alteration more precisely
  // than provenance retained in an internal observation below it.
  for (const row of value[LEVER_REPLIES] ?? []) if (!found.has(row.id)) found.set(row.id, row.trigger);
  for (const child of Object.values(value)) leverReplyCandidates(child, found);
  return found;
}
export function leverControlReply(value, id) {
  if (!value || typeof value !== 'object') return value;
  let copy = Array.isArray(value) ? value.map(child => leverControlReply(child, id))
    : Object.fromEntries(Object.entries(value).map(([key, child]) => [key, leverControlReply(child, id)]));
  for (const row of value[LEVER_REPLIES] ?? []) if (row.id === id) {
    for (const change of row.changes) {
      if (!change.path.length) { if (same(copy, change.after)) copy = change.before; continue; }
      let at = copy;
      for (const key of change.path.slice(0, -1)) at = at?.[key];
      const key = change.path.at(-1);
      // Later aggregation/replacement invalidates the earlier alteration.
      if (!at || !same(at[key], change.after)) continue;
      if (change.before === undefined) delete at[key]; else at[key] = change.before;
    }
  }
  return copy;
}
export function copyLeverProvenance(source, target) {
  if (!source || !target || typeof source !== 'object' || typeof target !== 'object') return target;
  // A fixed list silently loses the next owner's private marker. The source
  // is the retained owner answer, never a page or caller JSON object.
  for (const key of Object.getOwnPropertySymbols(source)) target[key] = source[key];
  for (const key of Object.keys(target)) copyLeverProvenance(source[key], target[key]);
  return target;
}

export const LEVER_SHADOWS = Symbol.for('apc.lever.reply-shadows');
export function markLeverShadow(id, reason, answer) {
  const marked = Object.isExtensible(answer) ? answer : { ...answer };
  marked[LEVER_SHADOWS] = [...(answer[LEVER_SHADOWS] ?? []), [id, reason.startsWith('shadow:') ? reason : `shadow:${reason}`]];
  return marked;
}
export function leverReplyShadows(value, found = new Map()) {
  if (!value || typeof value !== 'object') return found;
  for (const [id, reason] of value[LEVER_SHADOWS] ?? []) found.set(id, reason);
  for (const child of Object.values(value)) leverReplyShadows(child, found);
  return found;
}
