// Owner-local snapshot of freshly compiled declarations, never a saved or
// evidence-bearing task ledger. No compiler rerun: relative dates keep their
// original anchor. Only spent accounting and task scope come from the live copy.
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const copy = value => structuredClone(value);
const budget = value => value === null || Number.isSafeInteger(value) && value > 0;
const compilerKeys = ['schema', 'text', 'today', 'conditions', 'unparsed', 'cues'];
// Exactly the mutable condition fields written by task-ledger.mjs. Unknown
// added fields are declaration changes, not silently discarded evidence.
const conditionState = new Set(['status', 'evidence', 'verdictStatus', 'pageRule',
  'holdStamp', 'holdOperation', 'holdUrlEvidence', 'holdUrlProof', 'pendingValue', 'holdInvalidated']);
const declarationKeys = value => Object.keys(value).filter(key => !conditionState.has(key)).sort();
// TASKSTATEJOINS: a contract read back from task-ledger.json (a supervised restart's carry) carries the RUN's records on its
// conditions (a verify's verdictStatus, pageRule, holdOperation; a finish's holdUrlEvidence, holdUrlProof): the declarations
// alone, each condition without exactly the fields listed above, are what registration admits. The ledger itself is unchanged.
export function declaredReading(ledger) {
  if (!record(ledger) || typeof ledger.text !== 'string' || !Array.isArray(ledger.conditions)) return null;
  return { ...ledger, conditions: ledger.conditions.map(condition => record(condition)
    ? Object.fromEntries(Object.entries(condition).filter(([key]) => !conditionState.has(key))) : condition) };
}
const freshCondition = value => record(value) && value.status === 'open'
  && Array.isArray(value.evidence) && value.evidence.length === 0
  && Object.keys(value).every(key => !conditionState.has(key) || ['status', 'evidence'].includes(key));
const scopeOf = value => value === undefined ? undefined : record(value)
  && ['drive', 'drive-run', 'agent'].includes(value.by) && Array.isArray(value.sites)
  && value.sites.every(site => typeof site === 'string')
  && Object.keys(value).every(key => ['by', 'sites'].includes(key))
    ? { by: value.by, sites: [...value.sites] } : null;

export function createFinalFinishLedgerCapture() {
  let fresh = null;
  return Object.freeze({
    clear() { fresh = null; },
    remember(ledger) {
      fresh = null;
      if (!record(ledger) || ledger.schema !== 'apc-task.v1' || typeof ledger.text !== 'string'
        || ledger.count !== 0 || !budget(ledger.budget) || !Array.isArray(ledger.conditions)
        || !ledger.conditions.every(freshCondition)
        || Object.keys(ledger).some(key => ![...compilerKeys, 'count', 'budget', 'scope'].includes(key))) return false;
      try {
        fresh = copy(Object.fromEntries([...compilerKeys, 'budget'].map(key => [key, ledger[key]])));
        return true;
      } catch { return false; }
    },
    // Called AFTER noteTaskCall and BEFORE the accepted-finish reset. A detached
    // result may be held in one private continuation closure across that reset.
    capture(spent) {
      try {
        if (!fresh || !record(spent) || spent.schema !== fresh.schema || spent.text !== fresh.text
          || spent.today !== fresh.today || spent.budget !== fresh.budget
          || JSON.stringify(spent.unparsed) !== JSON.stringify(fresh.unparsed)
          || JSON.stringify(spent.cues) !== JSON.stringify(fresh.cues)
          || !Number.isSafeInteger(spent.count) || spent.count < 0
          || fresh.budget !== null && spent.count >= fresh.budget
          || !Array.isArray(spent.conditions) || spent.conditions.length !== fresh.conditions.length) return null;
        // A replaced/rewritten declaration cannot be revived from this snapshot.
        // Evidence-bearing state is deliberately not compared or copied.
        if (!fresh.conditions.every((condition, i) => record(spent.conditions[i])
          && JSON.stringify(declarationKeys(condition)) === JSON.stringify(declarationKeys(spent.conditions[i]))
          && declarationKeys(condition).every(key => JSON.stringify(condition[key]) === JSON.stringify(spent.conditions[i][key])))) return null;
        if (spent.invocations !== undefined && (!Array.isArray(spent.invocations)
          || !spent.invocations.every(value => typeof value === 'string')
          || new Set(spent.invocations).size !== spent.invocations.length)) return null;
        const scope = scopeOf(spent.scope);
        if (scope === null) return null;
        return { ...copy(fresh), count: spent.count,
          ...(spent.invocations === undefined ? {} : { invocations: [...spent.invocations] }),
          ...(scope === undefined ? {} : { scope }) };
      } catch { return null; }
    },
  });
}
