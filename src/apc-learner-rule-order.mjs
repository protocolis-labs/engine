// Rule insertion order decides a full form tie. State replacement keeps its ordinal; deletion and re-entry do not.
class RuleStates extends Map {
  constructor(entries = []) {
    super(); this.ordinals = new Map(); this.nextOrdinal = 0; this.orderVersion = 0;
    for (const [id, rule, ordinal] of entries) this.setOrdered(id, rule, ordinal);
  }
  set(id, rule) { return this.setOrdered(id, rule); }
  setOrdered(id, rule, ordinal) {
    if (!this.has(id)) this.orderVersion++;
    if (ordinal !== undefined) {
      this.ordinals.set(id, ordinal); this.nextOrdinal = Math.max(this.nextOrdinal, ordinal + 1);
    } else if (!this.has(id)) this.ordinals.set(id, this.nextOrdinal++);
    return super.set(id, rule);
  }
  delete(id) { if (this.has(id)) this.orderVersion++; this.ordinals.delete(id); return super.delete(id); }
  clear() { if (this.size) this.orderVersion++; super.clear(); this.ordinals.clear(); }
}
export const learnerRuleStates = entries => new RuleStates(entries);
export const learnerRulesOrdered = states => states instanceof RuleStates;
export const learnerRuleRevision = states => states.orderVersion;
export function learnerRuleOrdinal(states, id) {
  if (states instanceof RuleStates) return states.ordinals.get(id);
  let ordinal = 0;
  for (const [key] of states) { if (key === id) return ordinal; ordinal++; }
}
export function* learnerRuleEntries(states) {
  let ordinal = 0;
  for (const [id, rule] of states) yield [id, rule, states instanceof RuleStates ? states.ordinals.get(id) : ordinal++];
}
export function learnerCopyRule(states, id, current) {
  const rule = current.get(id);
  if (rule === undefined) { states.delete(id); return; }
  if (states instanceof RuleStates) states.setOrdered(id, rule, learnerRuleOrdinal(current, id));
  else states.set(id, rule);
}
