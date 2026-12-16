// BUNDLE31 (PAIR29 cut 5, part B): the request lane's pairing record — the content-free row of one settled write/readback
// pair (second provisional C4 [C013], C5 [C015C]: a confirmed pairing is a stable property of the site's interface, and a
// later compile of the site emits the operation with its verifier attached, tagged "bundled from history"). The row has the
// act row's shape (src/pure/act-record.mjs): the exact PAIR's keyed digest — the installation's HMAC of [site, the write's
// address template, the write's operation token, the readback's operation token]; never an argument value, never a token in
// the row — and `pairing {source, settlement, heldBefore, waitedMs, relation, form, verdict}` in closed vocabularies. The
// provenance vocabulary of the catalog operation record is here too, so the compile-time emission (the next cut) and this
// recording speak one language: bundled_from_code (the scorer selected a derived triple with margin), named_by_agent (the
// agent selected an explicit pair), bundled_from_history (no derived triple with margin; the pair's own history on this site
// confirmed, last confirmed), learned_by_shape. Pure: plain JSON in and out; no I/O, no clock, no site strings.
export const REQUEST_PAIRING_SCHEMA = 'apc-request-pairing.v1';
export const REQUEST_PAIRING_OP = 'request';
// PROBE33: `probed`, a pair the identity-slot probe established and the engine chose ([0094], [C021]). `candidate`: the write
// never ran, so the row says where the identity sits and nothing about an outcome. It is never confirmed and never decisive.
export const REQUEST_PAIRING_SOURCES = Object.freeze(['derived', 'named', 'history', 'probed']);
export const REQUEST_PAIRING_PROVENANCE = Object.freeze({ derived: 'bundled_from_code', named: 'named_by_agent', history: 'bundled_from_history', shape: 'learned_by_shape' });
export const REQUEST_PAIRING_PROBE_PROVENANCE = 'established_by_probe';
export const REQUEST_PAIRING_PROVENANCES = Object.freeze([...Object.values(REQUEST_PAIRING_PROVENANCE), REQUEST_PAIRING_PROBE_PROVENANCE, 'unsupported']);
export const REQUEST_PAIRING_SETTLEMENTS = Object.freeze(['confirmed', 'not_observed', 'unknown', 'candidate']);
export const REQUEST_PAIRING_RELATIONS = Object.freeze(['same', 'descendant', 'ancestor']);
export const REQUEST_PAIRING_BASES = Object.freeze(['identity_slot', 'fixed_address', 'application_predicate']);
export const REQUEST_PAIRING_CONTEXTS = Object.freeze(['explore']);
// The verification form the pair ran under: the six-node lifecycle's before-read, one dispatch, after-read with the held-before
// fact apart ([C013]); or the lighter three-request form the agent or a policy declared per operation ([C014]) — recorded as
// declared, never substituted.
export const REQUEST_PAIRING_FORMS = Object.freeze(['before_after_readback', 'read_write_read']);
export const REQUEST_PAIRING_VERDICTS = Object.freeze(['ok', 'unconfirmed', 'refused', 'failed', 'unknown']);
const within = (list, value) => (typeof value === 'string' && list.includes(value) ? value : null);
// Fix round 1 (decision 10): the catalog's own token regex (src/client-flow-operation-catalog.mjs mints `apc-operation:` + 64 hex), so no
// token with a path or an id inside ever enters the key input.
const TOKEN = /^apc-operation:[a-f0-9]{64}$/u;
// Fix round 1 (decision 4): the row's address is the catalog's own address TEMPLATE, before any argument interpolation
// (`https://api.example.org/v1/items/{id}`): an https origin with no userinfo and no fragment, then path (and query) segments of
// plain address characters or `{placeholder}`s. Never a materialized URL: the caller passes the validated catalog template, and
// nothing here derives a template from a URL. Null when the template is not one.
const TEMPLATE_ORIGIN = /^(https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?)(\/[^#]*)?$/u;
const TEMPLATE_TAIL = /^(?:[A-Za-z0-9._~\-\/?&=:@%+,;!$'()*]|\{[A-Za-z0-9_.-]{1,64}\})*$/u;
export function requestPairingAddress(urlTemplate) {
  if (typeof urlTemplate !== 'string' || urlTemplate.length > 2048) return null;
  const match = TEMPLATE_ORIGIN.exec(urlTemplate);
  if (!match) return null;
  const origin = match[1].toLowerCase(), template = match[2] ?? '/';
  if (!TEMPLATE_TAIL.test(template) || /[{}]/u.test(template.replace(/\{[A-Za-z0-9_.-]{1,64}\}/gu, ''))) return null;
  return { origin, template };
}

/** The pair's identity inputs, as the log keys them (the digest itself is the log's, under its key): the site, the write's address TEMPLATE, the two tokens; no argument value. */
export function requestPairingKeyInputs({ site = null, path = null, write, readback } = {}) {
  if (typeof write !== 'string' || typeof readback !== 'string' || !TOKEN.test(write) || !TOKEN.test(readback) || write === readback) return null;
  return ['apc-request-pairing', site ?? null, path ?? null, write, readback];
}
/** The pairing block of a row: closed tokens, booleans and numbers only; null when any value is outside its vocabulary. */
export function requestPairing({ source, settlement, heldBefore = null, waitedMs = 0, relation, form = 'before_after_readback', verdict, basis = null, context = null } = {}) {
  // A candidate ran nothing: no before-state, no wait, and only the probe writes one.
  if (settlement === 'candidate' && (source !== 'probed' || verdict !== 'unconfirmed' || heldBefore !== null || waitedMs !== 0 || !REQUEST_PAIRING_BASES.includes(basis))) return null;
  if ((basis !== null && !REQUEST_PAIRING_BASES.includes(basis)) || (context !== null && !REQUEST_PAIRING_CONTEXTS.includes(context))) return null;
  const row = { form: within(REQUEST_PAIRING_FORMS, form), conditions: ['readback'], source: within(REQUEST_PAIRING_SOURCES, source),
    settlement: within(REQUEST_PAIRING_SETTLEMENTS, settlement), heldBefore: typeof heldBefore === 'boolean' ? heldBefore : null,
    waitedMs: Number.isFinite(waitedMs) ? Math.max(0, Math.round(waitedMs)) : 0, relation: within(REQUEST_PAIRING_RELATIONS, relation),
    verdict: within(REQUEST_PAIRING_VERDICTS, verdict), ...(basis ? { basis } : {}), ...(context ? { context } : {}) };
  return row.form && row.source && row.settlement && row.relation && row.verdict ? row : null;
}
/**
 * The history of each pair key over its rows: counts per settlement, the last DECISIVE settlement (a confirmed read that did not
 * hold before the act, or a not-observed one) and the newest time. Fix round 1 (decision 6): the rows are folded in time order
 * and the newest decisive settlement is tracked apart from the unknown rows, so a row that arrives out of order never revives a
 * rested pairing (`confirmed@1, unknown@3, not_observed@2` → last `not_observed`). A row without a readable time folds first.
 */
export function requestPairingHistory(rows) {
  const builder = requestPairingHistoryBuilder();
  for (const row of Array.isArray(rows) ? rows : []) builder.add(row);
  builder.prepare();
  builder.fold(Infinity);
  return builder.result();
}
/**
 * The same fold in pieces, so a caller can stop between them: `add` each row, `prepare` once, `fold(count)` until it answers
 * true, then `result`. Rows are timed on arrival, ordered once (an append-only file is already in order and is not sorted), and
 * folded `count` at a time. Plain state in closures: no clock, no I/O.
 */
export function requestPairingHistoryBuilder() {
  const out = new Map();
  const timed = [];
  const probeKeys = new Set();
  let ordered = true, cursor = 0;
  return {
    add(row) {
      if (!(row && row.kind === 'request' && typeof row.control?.key === 'string' && row.pairing && typeof row.pairing === 'object')) return;
      const item = { row, index: timed.length, at: Number.isFinite(Date.parse(row.at ?? '')) ? Date.parse(row.at) : -Infinity };
      if (timed.length > 0 && timed[timed.length - 1].at > item.at) ordered = false;
      // Only probe-established pairs use the latest-run veto; ordinary BUNDLE31 history keeps its decisive-result rule.
      if (row.pairing.source === 'probed' || row.pairing.settlement === 'candidate') probeKeys.add(row.control.key);
      timed.push(item);
    },
    prepare() { if (!ordered) { timed.sort((a, b) => a.at - b.at || a.index - b.index); ordered = true; } },
    /** Folds up to `count` more rows; true when every row is folded. */
    fold(count) {
      const stop = Math.min(timed.length, cursor + count);
      for (; cursor < stop; cursor += 1) {
        const { row, at } = timed[cursor];
        const entry = out.get(row.control.key) ?? { confirmed: 0, notObserved: 0, unknown: 0, n: 0, last: null, lastAt: 0, decisiveAt: -Infinity };
        const settlement = row.pairing.settlement;
        // PROBE33: a candidate is no outcome. It moves no count, no time and no last settlement.
        if (settlement === 'candidate') { entry.candidates = (entry.candidates ?? 0) + 1; out.set(row.control.key, entry); continue; }
        entry.n += 1;
        // (Fix round 8: a confirmation is decisive only when it did not hold before; an unknown before-state folds as unknown.)
        const decisive = settlement === 'confirmed' && row.pairing.heldBefore === false ? 'confirmed' : settlement === 'not_observed' ? 'not_observed' : null;
        // Keep `last` and the exact ordinary history shape; candidate rows cannot erase a probe's latest unknown.
        if (probeKeys.has(row.control.key) && decisive === null) entry.lastRun = 'unknown';
        else delete entry.lastRun;
        if (decisive === 'confirmed') entry.confirmed += 1;
        else if (decisive === 'not_observed') entry.notObserved += 1;
        else entry.unknown += 1;
        if (Number.isFinite(at) && at >= entry.lastAt) entry.lastAt = at;
        if (decisive !== null && at >= entry.decisiveAt) { entry.decisiveAt = at; entry.last = decisive; }
        out.set(row.control.key, entry);
      }
      return cursor >= timed.length;
    },
    result() {
      for (const entry of out.values()) delete entry.decisiveAt;
      return out;
    },
  };
}
/** A history that bundles: last decisive result confirmed, qualified ratio, and no latest unknown on a probe-established pair. */
export function requestPairingBundles(history) {
  return Boolean(history) && history.lastRun !== 'unknown' && history.confirmed >= 1 && history.last === 'confirmed' && history.notObserved <= history.confirmed;
}
/**
 * The provenance the catalog operation record carries for its verifier (the draft's rule): the derived triple when the scorer
 * selected one with margin; else history when the pair was confirmed on this site before and still bundles; else the agent's
 * explicit pair; else unsupported.
 */
export function requestPairingProvenance({ derivedWithMargin = false, explicit = false, history = null } = {}) {
  if (derivedWithMargin === true) return REQUEST_PAIRING_PROVENANCE.derived;
  if (history?.lastRun === 'unknown' || history?.last === 'not_observed') return explicit === true ? REQUEST_PAIRING_PROVENANCE.named : 'unsupported';
  if (requestPairingBundles(history)) return REQUEST_PAIRING_PROVENANCE.history;
  if (explicit === true) return REQUEST_PAIRING_PROVENANCE.named;
  // A candidate describes an unrun pair, not an outcome.
  if ((history?.candidates ?? 0) > 0 && history?.n === 0) return REQUEST_PAIRING_PROBE_PROVENANCE;
  return 'unsupported';
}
