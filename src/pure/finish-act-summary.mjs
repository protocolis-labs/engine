// One accumulator per bound task. Each row counts outcomes in this fixed order.
// Sandboxes that lift the owner journal writer also supply finishActEnding and
// isOtherJournalAct from this module, as the live owner does.
// Unseen operations have four zero counts in the observed interval. A count of
// -1 means 100 or more. A restored task with an unobserved interval carries x:1.
// For check and refine, the fifth count is the subset of states already held.
// A missing fifth cell on a refine state means the receipt only establishes that
// the criteria held. Zero explicitly records that a change was witnessed.
// The sixth cell, when necessary, disambiguates produced (1), all already (0)
// and unresolved (-1) when the state and already-held counts alone cannot.
// N counts scoped navigations. Older n includes the task's initial navigation.
// A drag's fifth count is a checked wrong destination.
// e counts eval and o counts other potential actions without a checked outcome.
// Position clicks and drags use c and d.
const rowKeys = new Map([
  ['clickPhrase', 'c'], ['check', 'k'], ['fill', 'f'], ['submit', 's'],
  ['press', 'p'], ['drag', 'd'], ['refine', 'r'], ['navigate', 'N'],
]);
const outcomes = ['state', 'noEffect', 'unknown', 'notSent'];
// These commands can change page, session or external state. Only their count
// survives. A composite call supplies no evidence about its constituent actions.
const otherActions = new Set([
  'search', 'back', 'forward', 'scroll', 'hover', 'dismiss', 'dismissConsent', 'advance', 'explore',
  'closePopup', 'upload', 'download', 'dispatch', 'runFlow', 'recipe', 'replay', 'challengeResolve',
  'holdChallenge', 'primeOrigin', 'recipe', 'replay', 'signIn', 'identityNavigate', 'identityLogin', 'identityConnect',
  'identityRespondChallenge', 'identityPage', 'identityClose', 'identityForget', 'identityPin', 'identityShutdown',
  'brokerFill', 'brokerPersonalFill', 'brokerPrivatePaste', 'brokerPrivateFill', 'brokerHeadlessLogin',
  'brokerSignup', 'brokerCompleteSignup', 'brokerPasskey', 'brokerUpdateEntry', 'brokerUpdateField',
  'brokerCreateEntry', 'brokerRemoveEntry', 'brokerAddField', 'brokerPrivateStore', 'brokerSaveAddress', 'brokerProposeEntryTidy',
  'brokerTransferRelease', 'brokerTransferComplete', 'brokerMarkVerified', 'clearCookies', 'handoff',
]);
export const isOtherJournalAct = op => otherActions.has(op);

// Describes all observed operations in the covered interval. Only the outside
// scorer knows which operation, target or final state the task required.
export function finishActEnding(acts) {
  if (!acts || acts.scope === 'unbound' || acts.x || acts.e !== 0 || acts.o) return 'unknownOrPartial';
  let produced = false;
  let already = false;
  let unattributed = false;
  let unsuccessful = false;
  let notSent = false;
  for (const key of [...rowKeys.values(), 'n']) {
    const row = acts[key];
    if (!row) continue;
    if (row[2]) return 'unknownOrPartial';
    if (row[1] || (key === 'd' && row[4])) unsuccessful = true;
    if (row[3]) notSent = true;
    // An exact address may be a reload. Retain the landing for audit without
    // treating it as a witnessed page change.
    if (!row[0] || key === 'N' || key === 'n') continue;
    if (key !== 'k' && key !== 'r') {
      produced = true;
      continue;
    }
    if ((key === 'r' && (row[4] === undefined || row[5] === -1))
      || (row[0] === -1 && row[4] === -1 && row[5] === undefined)) unattributed = true;
    else if (row[0] !== row[4] || row[5] === 1) produced = true;
    else already = true;
  }
  if (produced || already || unattributed) {
    if (unsuccessful || notSent) return 'unknownOrPartial';
    if (produced) return 'completed';
    return unattributed ? 'unknownOrPartial' : 'alreadySatisfied';
  }
  return unsuccessful ? 'attemptedRefusedOrNoEffect' : 'noCheckedAttempt';
}

function increment(count) {
  return count === -1 || count === 99 ? -1 : count + 1;
}

export function createFinishActSummary({ partial = false } = {}) {
  const rows = new Map();
  let startNavigationTaken = false;
  let evalCount = 0;
  let otherCount = 0;
  const producedState = new Set();
  let unattributedRefine = false;

  return {
    markPartial() { partial = true; },

    // The start belongs to this task interval, including a same-task restore.
    // Incomplete history cannot establish that this is the first action.
    takeStartNavigation() {
      if (partial || startNavigationTaken || rows.size || evalCount || otherCount) return false;
      startNavigationTaken = true;
      return true;
    },

    note(op, outcome, alreadySet) {
      if (op === 'eval') {
        evalCount = increment(evalCount);
        return;
      }
      const key = rowKeys.get(op);
      if (key === undefined) {
        if (isOtherJournalAct(op)) otherCount = increment(otherCount);
        return;
      }
      const at = op === 'drag' && outcome === 'wrongDestination' ? 4 : outcomes.indexOf(outcome);
      if (at < 0) return;
      let row = rows.get(key);
      if (!row) {
        row = [0, 0, 0, 0];
        rows.set(key, row);
      }
      row[at] = increment(row[at] ?? 0);
      if ((key === 'k' || key === 'r') && outcome === 'state') {
        if (alreadySet === true) row[4] = increment(row[4] ?? 0);
        else if (key === 'k' || alreadySet === false) producedState.add(key);
        else unattributedRefine = true;
      }
    },

    snapshot({ answers = false, stated = false } = {}) {
      const result = { e: evalCount, answers: answers === true, stated: stated === true };
      if (partial === true) result.x = 1;
      if (otherCount) result.o = otherCount;
      for (const key of rowKeys.values()) {
        const row = rows.get(key);
        if (row) result[key] = [...row];
      }
      // Other evidence may already decide the ending independently of provenance.
      const refine = result.r;
      // Keep the original four counts if other evidence already settles a held refine as partial.
      const refinePartial = refine?.[0] && (partial || evalCount || otherCount || result.d?.[4]
        || [...rows.values()].some(row => row[1] || row[2] || row[3]));
      if (refinePartial) refine.length = 4;
      if (partial !== true && !evalCount && !otherCount) {
        for (const key of ['k', 'r']) {
          const row = result[key];
          if (!row?.[0] || (key === 'r' && refinePartial)) continue;
          const produced = producedState.has(key);
          if (key === 'r') {
            if (row[4] === undefined && produced) row[4] = 0;
            if (row[4] !== undefined && unattributedRefine && !produced) row[5] = -1;
          }
          if (row[0] === -1 && row[4] === -1 && row[5] === undefined) row[5] = Number(produced);
        }
      }
      return result;
    },
  };
}
