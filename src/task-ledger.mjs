import { compileTask } from './task-checklist.mjs';
import { normalizeVerifyAnswer, deriveTaskAnswerValues } from './task-answer-values.mjs';
import { finishCheckable, finishEvidenceRecords } from './task-finish-check.mjs';

const key = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const same = (a, b) => typeof a === 'string' && typeof b === 'string' ? key(a) === key(b)
  : typeof a === 'number' ? Number.isFinite(a) && String(a) === String(b) : a === b;
const unwrap = response => response?.result ?? response ?? {};

/** Session-local, immutable state. The owner supplies its local date; no clock or page reads here. */
export function createTaskLedger(task, { today, budget, hasResults } = {}) {
  if (budget !== undefined && (!Number.isSafeInteger(budget) || budget < 1)) throw new TypeError('budget must be a positive integer');
  const compiled = compileTask(task, { today, hasResults });
  return { ...compiled, count: 0, budget: budget ?? null,
    conditions: compiled.conditions.map(condition => ({ ...condition, status: 'open', evidence: [] })) };
}

export function noteTaskCall(ledger, { invocationId, consumerId } = {}) {
  if (!ledger) return ledger;
  const nonce = typeof invocationId === 'string' && invocationId ? JSON.stringify([consumerId ?? null, invocationId]) : null;
  if (nonce && ledger.invocations?.includes(nonce)) return ledger;
  return { ...ledger, count: ledger.count + 1,
    ...(nonce ? { invocations: [...(ledger.invocations ?? []), nonce] } : {}) };
}

const pageStamp = stamp => typeof stamp?.url === 'string' && stamp.url && stamp.documentGeneration !== null
  && stamp.documentGeneration !== undefined ? { url: stamp.url, documentGeneration: stamp.documentGeneration } : null;
const matchingStamp = (a, b) => !!(pageStamp(a) && pageStamp(b) && a.url === b.url && a.documentGeneration === b.documentGeneration);
const disruptive = new Set(['search', 'clickPhrase', 'navigate', 'back', 'forward', 'submit', 'press', 'check', 'fill', 'drag', 'eval']);
const pendingSearch = ledger => ledger?.searchPage?.stamp === null && ledger.lastDisruptive?.op === 'search'
  && ledger.searchPage.operation === ledger.lastDisruptive.operation;
const nameTokens = value => key(String(value ?? '').replace(/([a-z])([A-Z])/gu, '$1 $2')).match(/[\p{L}\p{N}]+/gu) ?? [];

// Lineage is intentionally narrower than navigation history.  Only the
// isolated click reader may supply a complete, non-sponsored list member;
// callers cannot turn a URL or a title alone into a carry-over hold.
const lineageItem = (item, sourceUrl) => {
  let href;
  try { href = typeof item?.href === 'string' && item.href.trim() ? new URL(item.href, sourceUrl) : null; } catch { return null; }
  return item && Number.isSafeInteger(item.index) && item.index >= 0
  && typeof item.key === 'string' && item.key && typeof item.title === 'string' && item.title.trim()
  && href && ['http:', 'https:'].includes(href.protocol) && item.sponsored !== true
  ? { index: item.index, key: item.key, title: item.title, href: href.href, sponsored: false } : null;
};
export function recordTaskLineage(ledger, candidate, { fromStamp, toStamp } = {}) {
  if (!ledger || !candidate || candidate.kind !== 'clickPhrase') return ledger;
  const from = pageStamp(fromStamp), to = pageStamp(toStamp), item = lineageItem(candidate.item, from?.url);
  const prior = ledger.pageVerdict;
  if (!item || !from || !to || matchingStamp(from, to) || typeof candidate.listSig !== 'string' || !candidate.listSig
    || typeof candidate.fromPageKey !== 'string' || !candidate.fromPageKey || !prior
    || !matchingStamp(prior.stamp, from) || prior.listSig !== candidate.listSig || prior.pageKey !== candidate.fromPageKey
    || prior.conditions.length === 0) return { ...ledger, lineage: undefined };
  return { ...ledger, lineage: { fromPageKey: candidate.fromPageKey, listSig: candidate.listSig, item,
    toStamp: to, conditions: prior.conditions, pickHeld: prior.pickHeld, createdOperation: (ledger.operation ?? 0) + 1 } };
}
export function clearTaskLineage(ledger) {
  return ledger?.lineage ? { ...ledger, lineage: undefined } : ledger;
}
export function recordTaskPageVerdict(ledger, verdict, { stamp, revision } = {}) {
  if (!ledger) return ledger;
  // An incomplete or stale read describes only this verify call. It cannot
  // replace durable receipts, even when the reader emitted open conditions.
  if (verdict?.caveats?.some(row => row.reason === 'look_not_current' || row.reason === 'page_changed')
    || verdict?.revision && (!matchingStamp(verdict.revision, stamp)
      || revision?.digest && verdict.revision.digest !== revision.digest)) return ledger;
  const page = pageStamp(stamp), listSig = verdict?.provenList?.listSig;
  const rows = Array.isArray(verdict?.conditions) ? verdict.conditions : [];
  const updated = ledger.conditions.map(condition => {
    const row = rows.find(entry => entry?.id === condition.id);
    if (!row) return condition;
    if (row.status === 'held') return { ...condition, status: 'held', verdictStatus: 'held', pageRule: row.rule,
      holdStamp: page, holdOperation: (ledger.operation ?? 0) + 1,
      evidence: [...(condition.evidence.at(-1)?.op === 'verify' ? condition.evidence.slice(0, -1) : condition.evidence), { op: 'verify', status: 'held', rule: row.rule }].slice(-8) };
    if (row.status !== 'contradicted') return { ...condition, verdictStatus: row.status, pageRule: undefined };
    return { ...condition, status: 'open', verdictStatus: row.status, pageRule: undefined, holdStamp: undefined,
      holdOperation: undefined, holdUrlEvidence: undefined, holdUrlProof: undefined, pendingValue: undefined,
      evidence: [...condition.evidence, { op: 'verify', status: 'revoked', why: row.status,
        ...(typeof row.rule === 'string' ? { rule: row.rule } : {}) }].slice(-8) };
  });
  if (!page || typeof listSig !== 'string' || !listSig) return { ...ledger, conditions: updated, pageVerdict: undefined };
  const conditions = rows.flatMap(row =>
    row?.status === 'held' && typeof row.id === 'string' && typeof row.rule === 'string'
      ? [{ id: row.id, status: 'held', rule: row.rule }] : []);
  const pageKey = revision?.url === page.url && revision?.documentGeneration === page.documentGeneration
    && typeof revision.digest === 'string' && revision.digest ? `${page.url}\u0000${page.documentGeneration}\u0000${revision.digest}` : null;
  return { ...ledger, conditions: updated, pageVerdict: { stamp: page, listSig, pageKey, conditions,
    pickHeld: conditions.some(row => ledger.conditions.some(condition => condition.id === row.id && condition.kind === 'pick')) } };
}
/** Rebind trusted S1 receipts only after re-reading their exact results fingerprint.
 * This does not renew or mutate the stored proof and never trusts a ledger hold. */
export function taskProofLook(ledger, look) {
  // A sent search is page context even when extract found no grouped list.
  // Bind it to the document stamp, never to a matching heading or draft text.
  if (look?.settled === true && look.complete === true && pageStamp(look.revision)
    && (matchingStamp(ledger?.searchPage?.stamp, look.revision) || pendingSearch(ledger))) {
    look = { ...look, search: { ...look.search, committed: true, sent: true } };
  }
  if (!ledger || look?.settled !== true || look.complete !== true || !look.revision?.digest || !look.items?.listSig || look.items.complete !== true) return look;
  const titles = look.items.list.slice(0, 3).map(item => key(item.title));
  const count = Number.isFinite(look.resultCount?.number) ? look.resultCount.number
    : !look.resultCount?.says ? Number.isSafeInteger(look.items.count) ? look.items.count
      : look.items.list.length || null : null;
  const says = count === null ? look.resultCount?.says : undefined;
  const controls = (look.controls ?? []).map(control => ({ ...control, records: [...(control.records ?? [])] }));
  let sort = look.sort && { ...look.sort };
  for (const condition of ledger.conditions ?? []) {
    const receipt = [...(condition.evidence ?? [])].reverse().find(entry => entry.op === 'refine' || entry.op === 'verify' && entry.status === 'revoked');
    if (!receipt?.proofRecords?.length || !matchingStamp(receipt.proofStamp, look.revision) || (ledger.lastDisruptive?.operation ?? 0) > receipt.proofOperation) continue;
    const records = receipt.proofRecords;
    if (!records.length || !records.every(record => record.url === look.revision.url
      && record.results?.count === (count === null ? undefined : count) && record.results?.says === says
      && Array.isArray(record.results?.titles) && JSON.stringify(record.results.titles.map(key)) === JSON.stringify(titles))) continue;
    if (condition.kind === 'sort' && sort) { sort.resultsChanged = true; sort.resultsRevision = look.revision; continue; }
    for (const control of controls.filter(row => key(row.name) === key(condition.name))) {
      control.records.push(...records.map(record => ({ kind: 's1', key: record.key, revision: look.revision,
        listSig: look.items.listSig, resultsMatch: true, words: 'Matching recorded results' })));
    }
  }
  return { ...look, controls, sort };
}
// A fresh detail look supplies the digest. The stamped destination prevents
// an old lineage from being projected onto any later document.
export function taskLineageForLook(ledger, revision) {
  const lineage = ledger?.lineage, stamp = pageStamp(revision);
  if (!lineage || !stamp || !matchingStamp(lineage.toStamp, stamp)) return null;
  return { fromPageKey: lineage.fromPageKey, listSig: lineage.listSig, item: lineage.item,
    toRevision: revision, conditions: lineage.conditions, pickHeld: lineage.pickHeld === true };
}
const urlNameMatches = (name, wanted) => {
  const actual = nameTokens(name), expected = nameTokens(wanted);
  // A namespace prefix (group_adults) is fine; a different noun or suffix
  // (children, notadults, adultsExtra) does not identify the same field.
  return expected.length > 0 && (actual.join('') === expected.join('')
    || (expected.length <= actual.length
      && expected.every((token, index) => token === actual[actual.length - expected.length + index])));
};
function urlCarries(condition, stamp) {
  try {
    const url = new URL(stamp.url);
    if (typeof condition.want === 'string' && !/^\d+$/u.test(condition.want)
      && url.pathname.split('/').some(part => same(condition.want, decodeURIComponent(part)))) return true;
    return [...url.searchParams].some(([name, value]) => urlNameMatches(name, condition.name)
      && (typeof condition.want === 'boolean'
        ? (condition.want ? ['true', '1', 'on', 'yes'] : ['false', '0', 'off', 'no']).includes(key(value))
        : same(condition.want, value)));
  } catch { return false; }
}

// Save the URL pieces that actually spell each proven value. Unrelated
// search/sort/paging parameters are not part of a filter's URL witness.
function urlProof(condition, outcome, stamp) {
  try {
    const url = new URL(stamp.url);
    const values = condition.want && typeof condition.want === 'object' ? Object.entries(outcome.used ?? condition.want)
      : (typeof condition.want === 'boolean' ? [condition.want]
        : Array.isArray(outcome.chosen) ? outcome.chosen : [outcome.chosen ?? condition.want]).map(value => [null, value]);
    const parts = values.map(([side, value]) => {
      const params = [...url.searchParams].filter(([name, actual]) => (urlNameMatches(name, condition.name) || (side && urlNameMatches(name, side)))
        && (typeof value === 'boolean'
          ? (value ? ['true', '1', 'on', 'yes'] : ['false', '0', 'off', 'no']).includes(key(actual))
          : same(value, actual)));
      const inPath = typeof value === 'string' && url.pathname.split('/').some(part => same(value, decodeURIComponent(part)));
      return params.length ? { params } : inPath ? { path: true } : null;
    });
    return parts.length && parts.every(Boolean) ? parts : null;
  } catch { return null; }
}
function keepsUrlProof(condition, stamp) {
  if (!condition.holdUrlEvidence || !condition.holdUrlProof || !stamp) return false;
  try {
    const before = new URL(condition.holdStamp.url), after = new URL(stamp.url);
    return before.origin === after.origin && before.pathname === after.pathname
      && condition.holdUrlProof.every(part => part.path || part.params.some(([name, value]) => after.searchParams.getAll(name).includes(value)));
  } catch { return false; }
}

// `markUnchecked` (D-529, reworded a reviewer-FIT 14 Oct 2026): a finish that stands on most of its
// answers closes a condition it cannot check as `set` (unproven) — the card's own vocabulary —
// never as `unchecked`, which measured agents reading "not done" and finishing again (13 Oct 2026:
// 345 finish calls per 100 runs with that wording against 184 without).
function recordShownTaskFinish(ledger, command, result, { stamp, markUnchecked = true } = {}) {
  if (!ledger || command?.op !== 'finish' || result === undefined) return ledger;
  if (command[Symbol.for('apc.finishUnchecked')] === true) return ledger;
  // A finish that stands on most of its answers (`partial`, the rest named
  // missing) is a finish: what it could not check stays by its own evidence,
  // `set` where none holds, without promoting pending or held page evidence.
  const finish = command?.op === 'finish' && result?.ok === true && (!Object.hasOwn(result, 'missing') || result.partial === true)
    ? finishEvidenceRecords(command, result) : null;
  const answersShown = !!(finish?.items.length && !finish.unknown && !finish.changed
    && (finish.items.every(item => item.framed === true) || (result.partial === true && finish.items.some(item => item.framed === true))));
  return { ...ledger, finishShown: answersShown ? { stamp: pageStamp(stamp), operation: (ledger.operation ?? 0) + 1 } : undefined,
    conditions: ledger.conditions.map(condition => {
      // Showing every answer is no proof of an uncheckable condition; the
      // finish's standing leaves it `set` (unproven), never a done claim.
      if (markUnchecked && answersShown && condition.status === 'open' && condition.verdictStatus !== 'contradicted'
        && !finishCheckable(condition)) return { ...condition, status: 'set' };
      return condition;
    }) };
}

/** Update page truth after an operation. A readback is not a submitted form. */
export function noteTaskPage(ledger, command, { stamp, landed = false, sent = false, result, markUnchecked = true } = {}) {
  if (!ledger) return ledger;
  ledger = recordShownTaskFinish(ledger, command, result, { stamp, markUnchecked });
  const currentStamp = pageStamp(stamp);
  const operation = (ledger.operation ?? 0) + 1;
  const invalidatesFinish = landed || disruptive.has(command?.op) || command?.op === 'refine';
  const finishShown = invalidatesFinish ? undefined : ledger.finishShown;
  const conditions = ledger.conditions.map(condition => {
    const pending = condition.pendingValue;
    const newDocument = currentStamp && pageStamp(pending?.stamp)
      && currentStamp.documentGeneration !== pending.stamp.documentGeneration;
    const committed = sent || pending?.sent === true;
    if (currentStamp && pending && pageStamp(pending.stamp) && (newDocument || committed)
      && urlCarries(condition, currentStamp)) {
      return { ...condition, status: 'held', holdStamp: currentStamp, holdOperation: operation, pendingValue: undefined,
        holdUrlEvidence: true, holdUrlProof: urlProof(condition, {}, currentStamp), holdInvalidated: undefined,
        evidence: [...condition.evidence, { op: command?.op, status: 'held', stamp: currentStamp, why: 'landed_url_value' }].slice(-8) };
    }
    if (condition.holdStamp) {
      const fresh = condition.holdOperation === operation;
      if (keepsUrlProof(condition, currentStamp)) return { ...condition, holdStamp: currentStamp };
      if (matchingStamp(condition.holdStamp, currentStamp)
        && (fresh || !disruptive.has(command?.op) || condition.holdUrlEvidence === true)) return condition;
      // Revocation is permanent: returning to this address cannot recreate
      // the proof. Keep the first invalidating operation until a fresh hold.
      return { ...condition, status: 'set', holdStamp: undefined, holdUrlEvidence: undefined,
        holdInvalidated: condition.holdInvalidated ?? { op: command?.op, operation } };
    }
    if (condition.status === 'held') return { ...condition, status: 'set' };
    if (pending && sent) return { ...condition, pendingValue: { ...pending, sent: true } };
    return condition;
  });
  // A lineage destination is installed separately by the click's trusted
  // post-action reader.  Every other document turn revokes it before a later
  // verdict can use a stale member.
  const lineage = ledger.lineage && landed && ledger.lineage.createdOperation !== operation ? undefined : ledger.lineage;
  // If delivery catches navigation in flight, bind only after a passive read
  // observes the destination; an intervening action revokes the pending link.
  const searchPage = command?.op === 'search' && sent ? { stamp: currentStamp, operation }
    : pendingSearch(ledger) && !disruptive.has(command?.op) ? { ...ledger.searchPage, stamp: currentStamp }
      : matchingStamp(ledger.searchPage?.stamp, currentStamp) ? ledger.searchPage : undefined;
  return { ...ledger, currentStamp, lastPageStamp: currentStamp ?? ledger.lastPageStamp ?? null, operation, conditions,
    ...(finishShown ? { finishShown } : ledger.finishShown ? { finishShown: undefined } : {}),
    ...(searchPage ? { searchPage } : ledger.searchPage ? { searchPage: undefined } : {}),
    ...(lineage ? { lineage } : {}), ...(ledger.lineage && !lineage ? { lineage: undefined } : {}),
    ...(disruptive.has(command?.op) ? { lastDisruptive: { op: command.op, operation, stamp: currentStamp } } : {}) };
}

export function taskConditions(ledger) {
  return (ledger?.conditions ?? []).map(({ id, kind, words, strength }) => ({ id, kind, words, strength }));
}

function askedMatches(want, asked) {
  if (Array.isArray(asked)) return asked.length === 1 && same(want, asked[0]);
  if (want && typeof want === 'object') return asked && typeof asked === 'object'
    && Object.keys(want).length === Object.keys(asked).length && Object.keys(want).every(k => same(want[k], asked[k]));
  return same(want, asked);
}

function proofKeys(condition, result) {
  const facet = key(result.facet ?? result.name);
  if (condition.kind === 'sort') return typeof result.option === 'string' ? [`sort\0${key(result.option)}`] : [];
  if (result.kind === 'range' || result.kind === 'slider') return Object.entries(result.used ?? {})
    .filter(([, value]) => typeof value === 'number' && Number.isFinite(value)).map(([side, value]) => `${facet}\0${side}:${value}`);
  const labels = Array.isArray(result.chosen) ? result.chosen : typeof result.chosen === 'string' ? [result.chosen] : [];
  return labels.map(label => `${facet}\0${result.kind === 'select' ? 'option' : condition.want === false ? 'off' : 'on'}:${key(label)}`);
}

function exactRefineValue(condition, result) {
  if (condition.kind === 'range') {
    // S1's bare numeric bounds do not establish a unit or radius centre.
    if (condition.unit || condition.radius || condition.requiresPicker) return false;
    const used = result.used;
    return used && Object.entries(condition.want).every(([side, value]) => typeof used[side] === 'number'
      && (condition.exclusive?.[side] ? side === 'min' ? used[side] > value : used[side] < value : used[side] === value));
  }
  if (condition.kind === 'sort') return same(result.asked, condition.want) && typeof result.option === 'string';
  if (condition.kind === 'toggle') return askedMatches(condition.want, result.asked);
  return askedMatches(condition.want, result.chosen);
}

/** Only stamped S1 proofs establish a refine hold; fill/check readbacks remain pending. */
export function recordTaskEvidence(ledger, command, response, { stamp, markUnchecked = true } = {}) {
  if (!ledger || !command) return ledger;
  const result = unwrap(response);
  if (command.op === 'finish') return recordShownTaskFinish(ledger, command, result, { stamp, markUnchecked });
  const currentStamp = pageStamp(stamp);
  const proven = new Set((result.memory?.proven ?? [])
    .filter(value => value && typeof value === 'object' && value.url === currentStamp?.url
      && (Number.isFinite(value.results?.count) || (typeof value.results?.says === 'string' && value.results.says.trim())))
    .map(value => value.key));
  for (const lost of result.memory?.unproven ?? []) proven.delete(lost);
  let changed = false;
  const conditions = ledger.conditions.map(condition => {
    let status, evidence;
    if (command.op === 'refine') {
      const recordedKeys = condition.evidence.flatMap(item => item.proven ?? []);
      const revoked = (result.memory?.unproven ?? []).filter(value => recordedKeys.includes(value));
      const lost = (result.lost ?? []).some(item => {
        if (item.sort !== undefined) return condition.kind === 'sort';
        if (item.facet !== undefined) return key(item.facet) === key(condition.name)
          || recordedKeys.some(value => value.startsWith(`${key(item.facet)}\0`));
        // A lost unnamed chip is a contradiction without enough information
        // to safely retain any earlier refine hold.
        return item.chip !== undefined && condition.evidence.some(prior => prior.op === 'refine');
      });
      if (lost || revoked.length) {
        changed = true;
        return { ...condition, status: 'open', holdStamp: undefined, pendingValue: undefined, evidence: [...condition.evidence,
          { op: 'refine', status: 'failed', why: lost ? 'lost' : 'proof_revoked' }].slice(-8) };
      }
      const outcome = result.criteria?.find(item => key(item.name) === key(condition.name));
      if (!outcome) return condition;
      const matches = askedMatches(condition.want, outcome.asked);
      const keys = proofKeys(condition, outcome);
      const held = matches && outcome.status === 'applied' && result.settled !== false
        && currentStamp && exactRefineValue(condition, outcome) && keys.length > 0 && keys.every(value => proven.has(value));
      // (refine says an approximation inside the bounds asked `inside`;
      // `nearest` is its older word.)
      status = held ? 'held' : matches && (['applied', 'inside', 'nearest'].includes(outcome.status)
        || ['selected_not_applied', 'not_committed'].includes(outcome.why)) ? 'set' : 'open';
      const proof = held && outcome.by?.includes('url') ? urlProof(condition, outcome, currentStamp) : null;
      evidence = { op: 'refine', status: outcome.status, ...(outcome.why ? { why: outcome.why } : {}),
        ...(matches && ['applied', 'inside'].includes(outcome.status) && currentStamp && keys.length && keys.every(value => proven.has(value))
          ? { proofRecords: result.memory.proven.filter(record => keys.includes(record.key)).map(record => structuredClone(record)), proofStamp: currentStamp, proofOperation: (ledger.operation ?? 0) + 1 } : {}),
        ...(held ? { proven: keys, stamp: currentStamp, urlEvidence: proof !== null, urlProof: proof } : {}) };
    } else if (command.op === 'fill' || command.op === 'check') {
      const label = command.op === 'fill' ? command.label : command.phrase;
      if (key(label) !== key(condition.name)) return condition;
      const value = command.op === 'fill' ? result.value : result.checked;
      const requested = command.op === 'fill' ? command.value : command.checked !== false;
      const confirmed = result.ok !== false && result.settled !== false && result.unconfirmed !== true
        && !result.error && !result.refused && result.matched === 1 && key(result.label) === key(label)
        && (command.op === 'fill' ? result.filled === true : result.toggled === true);
      const canHold = !['words', 'act', 'pick', 'show', 'range', 'sort'].includes(condition.kind)
        && !condition.requiresPicker && !condition.unit;
      status = same(condition.want, requested) && same(condition.want, value) ? 'set' : 'open';
      evidence = { op: command.op, confirmed, ...(confirmed && canHold && status === 'set' ? { value, pending: true, stamp: currentStamp } : {}) };
    } else return condition;
    changed = true;
    return { ...condition, status, holdStamp: status === 'held' ? currentStamp : undefined, holdOperation: status === 'held' ? (ledger.operation ?? 0) + 1 : undefined,
      holdUrlEvidence: status === 'held' ? evidence.urlEvidence === true : undefined,
      holdUrlProof: status === 'held' ? evidence.urlProof : undefined,
      holdInvalidated: status === 'held' ? undefined : condition.holdInvalidated
        ?? (condition.holdStamp ? { op: command.op, operation: (ledger.operation ?? 0) + 1 } : undefined),
      pendingValue: evidence.pending ? { value: evidence.value, stamp: currentStamp } : undefined,
      evidence: [...condition.evidence, evidence].slice(-8) };
  });
  return changed ? { ...ledger, currentStamp, conditions } : ledger;
}

// The stop the card names: the answer's words brought into view (finish),
// with the task's conditions checked there when finish can check one of them.
const stop = ledger => ({ op: 'finish', text: ["<each value, as the page says it>"],
  ...((ledger?.conditions ?? []).some(finishCheckable) ? { conditions: ['all'] } : {}) });
function ranges(indices) {
  const groups = [];
  for (let at = 0; at < indices.length;) {
    const first = indices[at]; let last = first;
    while (++at < indices.length && indices[at] === last + 1) last = indices[at];
    groups.push(first === last ? `c${first}` : `c${first}-c${last}`);
  }
  return groups.join(',');
}

/** Presentation only. No action proposals and no success claim. */
export function taskLedgerLine(ledger) {
  if (!ledger) return '';
  const left = Number.isSafeInteger(ledger.budget) ? ledger.budget - ledger.count : null;
  // The last two calls: stop looking and leave the answer in view now.
  const next = !ledger.finishShown && left !== null && left <= 6 ? `${left <= 2 ? ` · ${Math.max(left, 0)} left: finish now` : ''} next ${JSON.stringify(stop(ledger))}` : '';
  // The card's vocabulary only: held, set, open. `unchecked` measured agents
  // reading "not done" and finishing again (a reviewer-FIT); the CHECKED counts it
  // repeated live in the journal, not in this line.
  const statuses = ['held', 'set', 'open'];
  let body = statuses.flatMap(status => {
    const ids = ledger.conditions.flatMap((condition, index) => condition.status === status ? [index + 1] : []);
    return ids.length ? [`${ranges(ids)} ${status}`] : [];
  }).join('; ') || '0 conditions open';
  if (Buffer.byteLength(`▸ ${body}${next}`) >= 200) body = `c1-c${ledger.conditions.length} in order (h=held,s=set,o=open):`
    + ledger.conditions.map(c => c.status[0]).join('');
  // The compiler has no condition-count cap. Arbitrarily long alternating
  // states cannot be losslessly enumerated in 200 bytes; disclose overflow.
  if (Buffer.byteLength(`▸ ${body}${next}`) >= 200) body = `c1-c${ledger.conditions.length}: `
    + statuses.map(status => `${ledger.conditions.filter(c => c.status === status).length} ${status}`).join(', ')
    + ' (mapping overflow)';
  return `▸ ${body}${next}`;
}

export function normalizeTaskAnswer(answer) {
  return deriveTaskAnswerValues(normalizeVerifyAnswer(answer).entries).values;
}

/** Isolated reader results only; returning finish proposals never scrolls or completes the task. */
export function verifyTaskLedger(ledger, answer, searches = [], { stamp = ledger?.currentStamp, revision, previousVerify } = {}) {
  const normalized = normalizeVerifyAnswer(answer);
  const derived = deriveTaskAnswerValues(normalized.entries);
  const values = derived.values;
  const warnings = [...normalized.warnings, ...derived.warnings];
  const caveats = [];
  if (!ledger || !ledger.conditions.length) caveats.push({ reason: 'no_registered_conditions' });
  for (const condition of ledger?.conditions ?? []) {
    const status = condition.status === 'held' && !matchingStamp(condition.holdStamp, stamp) ? 'set' : condition.status;
    if (status !== 'held') caveats.push({ id: condition.id, status, words: condition.words, strength: condition.strength });
    else if (condition.strength !== 'firm') caveats.push({ id: condition.id, reason: 'proposed_condition', words: condition.words });
    else caveats.push({ id: condition.id, reason: 'uncalibrated_rule', words: condition.words });
  }
  if (ledger?.unparsed?.length) caveats.push({ reason: 'unparsed_task_words', words: ledger.unparsed.map(item => item.words) });
  if (ledger?.cues?.length) caveats.push({ reason: 'unresolved_task_cues', words: ledger.cues.map(item => item.words) });
  if (!values.length) caveats.push({ reason: 'answer_not_supplied' });
  const repeated = previousVerify && revision !== null && revision !== undefined && previousVerify.revision === revision
    && JSON.stringify(previousVerify.answer) === JSON.stringify(values);
  if (repeated) caveats.push({ reason: 'repeated_verify' });
  for (const op of new Set((ledger?.conditions ?? []).map(c => c.holdInvalidated?.op).filter(Boolean))) {
    caveats.push({ reason: 'hold_invalidated', op });
  }
  if (JSON.stringify(values) !== JSON.stringify(normalized.entries)) caveats.push({ reason: 'answer_values_derived',
    words: 'Framed values do not verify every claim in the supplied answer.' });
  for (const warning of warnings) caveats.push({ reason: 'answer_truncated', words: warning });
  const refs = values.flatMap((_value, index) => {
    const search = unwrap(searches[index]);
    return search.found === true && search.ok !== false && !search.error && typeof search.ref === 'string' && search.ref
      ? [search.ref] : [];
  });
  const remaining = refs.length ? refs.length - 5 : values.length - 3;
  if (remaining > 0) caveats.push({ reason: 'answer_show_limited', remaining });
  let absent = false, nearVariant = false;
  values.forEach((value, index) => {
    const search = unwrap(searches[index]);
    if (search.found === true && search.ok !== false && !search.error) return;
    const missing = search.found === false && search.complete === true && search.ok !== false && !search.error;
    const near = missing && (search.nearVariant === true || search.nearVariants?.length > 0);
    nearVariant ||= near;
    absent ||= missing && !near;
    caveats.push({ value, reason: near ? 'value_near_variant' : missing ? 'value_not_found' : 'value_search_unknown' });
  });
  const retry = absent && !nearVariant && !repeated && !caveats.some(c => c.reason === 'hold_invalidated');
  const status = retry ? 'open' : caveats.length ? 'uncertain' : 'done';
  return { ok: true, status, caveats, show: refs.length ? [{ op: 'finish', refs: refs.slice(0, 5) }] : values.slice(0, 3).map(text => ({ op: 'finish', text })),
    ...(warnings.length ? { warnings } : {}),
    ...(retry ? { next: { op: 'verify', answer: values } } : {}) };
}
