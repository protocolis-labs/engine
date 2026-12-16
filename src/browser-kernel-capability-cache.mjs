// Site Capability Cache — cold once, warm forever. Persists the resolved
// affordance graph for an origin (the caller value bindings and activation
// tail that produced a completed flow, plus per-step surface digests), so a
// later session warm-starts with zero rediscovery. Digest drift invalidates
// structurally; token-overlap healing (Healenium-style, clean-room) re-binds
// drifted field labels before falling back to full rediscovery. Site-neutral:
// records carry only origin, digests, and the caller-authored maps.
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { personalIn, sessionKey } from './browser-page-facet-address.mjs';

export const CAPABILITY_SCHEMA = 'apc-site-capability.v1';

export class BrowserKernelCapabilityCacheError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelCapabilityCacheError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelCapabilityCacheError(code, message);
}

// https, or a loopback origin (fixtures and local tools).
const ORIGIN = /^(?:https:\/\/[a-z0-9.-]+|http:\/\/(?:127\.0\.0\.1|localhost))(?::[0-9]+)?$/u;

function boundedText(value, limit) {
  if (typeof value !== 'string') return null;
  const normalized = value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  return normalized.length === 0 ? null : normalized.slice(0, limit);
}

/**
 * Build a capability record from a completed flow. The bindings are the
 * caller-authored value map that worked; the tail is the ordered activation
 * phrases; stepDigests are the surface-model digests observed per step;
 * dataEndpoints are the same-origin JSON GET paths the surface itself used,
 * so a later session can read typed data instead of scraping text.
 */
export function buildCapabilityRecord({ origin, bindings, tail, stepDigests, flowStatus, dataEndpoints }) {
  if (arguments.length !== 1) fail('capability_input_invalid', 'one exact record input is required');
  if (!ORIGIN.test(origin ?? '')) fail('capability_origin_invalid', 'capability origin must be one canonical https origin');
  if (flowStatus !== 'completed') fail('capability_status_invalid', 'capabilities are written only on completed flows');
  if (!Array.isArray(bindings) || !Array.isArray(tail) || !Array.isArray(stepDigests)) {
    fail('capability_input_invalid', 'bindings, tail, and step digests are required arrays');
  }
  const boundedBindings = bindings.map(binding => {
    const match = boundedText(binding?.match, 128);
    const unless = boundedText(binding?.unless ?? '', 128);
    if (match === null) fail('capability_binding_invalid', 'a capability binding carries no match pattern');
    const record = { match };
    if (unless !== null) record.unless = unless;
    if (typeof binding?.value === 'string') record.value = binding.value.slice(0, 256);
    else if (Array.isArray(binding?.values)) record.values = binding.values.slice(0, 16)
      .map(value => boundedText(value, 256)).filter(value => value !== null);
    else fail('capability_binding_invalid', 'a capability binding carries neither value nor values');
    return Object.freeze(record);
  });
  const boundedTail = tail.map(phrase => boundedText(phrase, 64))
    .filter(phrase => phrase !== null);
  const boundedDigests = stepDigests.map(digest => boundedText(digest, 64))
    .filter(digest => digest !== null);
  const boundedEndpoints = (Array.isArray(dataEndpoints) ? dataEndpoints : [])
    .map(endpoint => boundedText(endpoint, 256))
    .filter(endpoint => endpoint !== null)
    .slice(0, 8);
  const record = {
    schema: CAPABILITY_SCHEMA,
    origin,
    bindings: Object.freeze(boundedBindings),
    tail: Object.freeze(boundedTail),
    stepDigests: Object.freeze(boundedDigests),
    dataEndpoints: Object.freeze(boundedEndpoints),
  };
  const recordDigest = createHash('sha256')
    .update(`APC-SITE-CAPABILITY-V1\u0000${canonicalJson(record)}`)
    .digest('hex');
  return Object.freeze({ ...record, recordDigest });
}

/**
 * Token-overlap similarity for label healing (Healenium-style, clean-room):
 * a drifted label that still shares most of its meaning tokens with the
 * original binds to the same value. Returns a 0..1 score.
 */
export function labelSimilarity(left, right) {
  if (arguments.length !== 2) fail('capability_similarity_input_invalid', 'similarity requires two labels');
  const tokens = value => new Set(`${value ?? ''}`.toLowerCase()
    .replace(/[^a-z0-9]+/gu, ' ').trim().split(/\s+/u).filter(t => t.length > 1));
  const a = tokens(left);
  const b = tokens(right);
  if (a.size === 0 || b.size === 0) return 0;
  let shared = 0;
  for (const token of a) if (b.has(token)) shared += 1;
  return shared / Math.max(a.size, b.size);
}

const HEAL_THRESHOLD = 0.6;

/**
 * Heal a binding set against drifted labels: for each binding whose pattern
 * no longer matches any label exactly, find the label with the highest
 * token-overlap similarity to the binding's best historical label and, above
 * the threshold, re-bind by that label literally. Returns the healed
 * bindings plus a healing report; never guesses below the threshold.
 */
export function healBindings(bindings, currentLabels, historicalLabels) {
  if (arguments.length !== 3 || !Array.isArray(bindings)
    || !Array.isArray(currentLabels) || !Array.isArray(historicalLabels)) {
    fail('capability_healing_input_invalid', 'healing requires bindings and both label arrays');
  }
  const healed = [];
  const report = [];
  for (const binding of bindings) {
    const pattern = new RegExp(binding.match, 'iu');
    const matchesNow = currentLabels.some(label => pattern.test(`${label}`));
    if (matchesNow) { healed.push(binding); continue; }
    const historical = historicalLabels.find(label => pattern.test(`${label}`)) ?? null;
    if (historical === null) { healed.push(binding); continue; }
    let best = null;
    let bestScore = 0;
    for (const label of currentLabels) {
      const score = labelSimilarity(historical, label);
      if (score > bestScore) { bestScore = score; best = label; }
    }
    if (best !== null && bestScore >= HEAL_THRESHOLD) {
      const literal = best.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
      healed.push(Object.freeze({ ...binding, match: `^${literal}$` }));
      report.push(Object.freeze({
        from: historical.slice(0, 96), to: best.slice(0, 96), score: Number(bestScore.toFixed(3)),
      }));
    } else {
      report.push(Object.freeze({
        from: historical.slice(0, 96), to: null, score: Number(bestScore.toFixed(3)),
      }));
      healed.push(binding);
    }
  }
  return Object.freeze({ bindings: Object.freeze(healed), healed: report.length > 0, report: Object.freeze(report) });
}

/**
 * Structural drift check: a cached capability is stale when every historical
 * step digest is absent from the current digests (the site changed
 * structurally), and current otherwise.
 */
export function capabilityDrift(record, currentStepDigests) {
  if (record?.schema !== CAPABILITY_SCHEMA || !Array.isArray(currentStepDigests)) {
    fail('capability_drift_input_invalid', 'drift requires a capability record and current digests');
  }
  const current = new Set(currentStepDigests);
  const retained = record.stepDigests.filter(digest => current.has(digest)).length;
  return Object.freeze({
    stale: record.stepDigests.length > 0 && retained === 0,
    retainedSteps: retained,
    totalSteps: record.stepDigests.length,
  });
}

// --- v2: the protocol of a flow, never its data (2026-09-24) ---------------------
// v1 records kept the values a caller typed (names, addresses, messages) and
// replayed them on a later flow with no bindings; they kept no field labels, so
// healing could never heal; and one record per origin meant a second flow on a
// site erased the first. A v2 record is what a completed flow teaches about the
// site: the surfaces it crossed (state, path shape, field labels, verdict), the
// caller's slots (a binding's pattern and the labels it matched — never its
// value), the activation tail, and what the end looked like. It is keyed by
// origin AND the shape of the flow's entry path.
export const FLOW_CAPABILITY_SCHEMA = 'apc-flow-capability.v2';

const ID_SEGMENT = /^(?:\d+|[0-9a-f]{8,}(?:-[0-9a-f]{4,})*|[A-Za-z0-9_-]{24,})$/iu;

/** A path's shape: segments that are ids (numbers, hashes, uuids, tokens) become ':id'. */
export function pathShape(pathname) {
  let path = `${pathname ?? '/'}`;
  try { if (/^https?:/iu.test(path)) path = new URL(path).pathname; } catch { path = '/'; }
  const segments = path.split('/').filter(Boolean).slice(0, 12)
    .map(segment => (ID_SEGMENT.test(segment) ? ':id' : segment.slice(0, 64)));
  return `/${segments.join('/')}`;
}

/** The store key of one flow: its origin and the shape of its entry path. */
export function flowCapabilityKey(origin, entryPath) {
  if (!ORIGIN.test(origin ?? '')) fail('capability_origin_invalid', 'capability origin must be one canonical https origin');
  const shape = pathShape(entryPath).replace(/[^a-z0-9:._-]+/giu, '_').slice(0, 96);
  return `${origin.replace(/[^a-z0-9.-]+/gu, '_')}__${shape}`;
}

const boundedList = (values, count, limit) => Object.freeze((Array.isArray(values) ? values : [])
  .map(value => boundedText(value, limit)).filter(value => value !== null).slice(0, count));

/**
 * Build the v2 record of a completed flow. Inputs carry no values: slots are
 * { match, unless?, labels[], ordered }, steps are { state, path, labels[],
 * verdict }, outcome is { status, path, headings[] }.
 */
export function buildFlowCapability({ origin, entryPath, slots, steps, tail, outcome, dataEndpoints }) {
  if (arguments.length !== 1) fail('capability_input_invalid', 'one exact record input is required');
  if (!ORIGIN.test(origin ?? '')) fail('capability_origin_invalid', 'capability origin must be one canonical https origin');
  if (outcome?.status !== 'completed') fail('capability_status_invalid', 'capabilities are written only on completed flows');
  const record = {
    schema: FLOW_CAPABILITY_SCHEMA,
    origin,
    entry: pathShape(entryPath),
    slots: Object.freeze((Array.isArray(slots) ? slots : []).slice(0, 32).map(slot => {
      const match = boundedText(slot?.match, 128);
      if (match === null) fail('capability_binding_invalid', 'a slot carries no match pattern');
      const unless = boundedText(slot?.unless ?? '', 128);
      return Object.freeze({ match, ...(unless !== null ? { unless } : {}), labels: boundedList(slot.labels, 8, 128),
        ordered: slot.ordered === true });
    })),
    steps: Object.freeze((Array.isArray(steps) ? steps : []).slice(0, 16).map(step => Object.freeze({
      state: boundedText(step?.state, 48) ?? 'unknown',
      path: pathShape(step?.path),
      labels: boundedList(step?.labels, 32, 128),
      verdict: boundedText(step?.verdict, 48) ?? 'unknown',
    }))),
    tail: boundedList(tail, 16, 64),
    outcome: Object.freeze({ status: 'completed', path: pathShape(outcome.path),
      headings: boundedList(outcome.headings, 4, 128) }),
    dataEndpoints: boundedList(dataEndpoints, 8, 256),
  };
  const recordDigest = createHash('sha256')
    .update(`APC-FLOW-CAPABILITY-V2\u0000${canonicalJson(record)}`)
    .digest('hex');
  return Object.freeze({ ...record, recordDigest });
}

/**
 * What an agent arriving at a known flow reads: the values it must supply
 * (one slot each, with the labels they filled), the tail, and what the end
 * looked like — no values, nothing to replay.
 */
export function flowProtocolView(record) {
  if (record?.schema !== FLOW_CAPABILITY_SCHEMA) return null;
  return Object.freeze({
    entry: record.entry,
    needs: Object.freeze(record.slots.map(slot => Object.freeze({ match: slot.match, labels: slot.labels,
      ...(slot.ordered ? { ordered: true } : {}) }))),
    steps: record.steps.length,
    tail: record.tail,
    endsAt: record.outcome,
    recordDigest: record.recordDigest,
  });
}

/**
 * Heal a caller's bindings on a surface against a stored flow: a binding that
 * matches no current label, but matched labels when the flow was learned, is
 * re-bound (healBindings) to the current label most like those it matched.
 */
export function healAgainstFlow(bindings, currentLabels, record) {
  if (record?.schema !== FLOW_CAPABILITY_SCHEMA || !Array.isArray(bindings)) {
    return Object.freeze({ bindings: Object.freeze([...(bindings ?? [])]), healed: false, report: Object.freeze([]) });
  }
  const healed = [];
  const report = [];
  for (const binding of bindings) {
    const slot = record.slots.find(item => item.match === boundedText(binding?.match, 128));
    if (!slot || slot.labels.length === 0) { healed.push(binding); continue; }
    const result = healBindings([binding], currentLabels, slot.labels);
    healed.push(...result.bindings);
    report.push(...result.report);
  }
  return Object.freeze({ bindings: Object.freeze(healed), healed: report.some(item => item.to !== null),
    report: Object.freeze(report) });
}

// --- The address a results page keeps its filters in (2026-09-26) ----------
// What refine learned of how one results page writes its filters into its
// address (browser-page-facet-address): for each facet the key or path step
// and how a value is spelled there, the page's own pattern (its controls'
// names, a key that names facets by their titles), what showed the page reads
// its address, and the rules whose predictions the page did not show. Never a
// value a caller asked for, never an address, never a session's word, never a
// word that could be a person's: a facet is named by a digest of its title,
// its title's and its option's words in a key are held as places
// ("{facet}", "{option:2}"), a value is spelled by reference (the option's own
// value, its words as a slug, a yes), a refuted rule by a digest — and a rule
// that would need more is not kept (refine keeps it for its session only).
// Keyed by origin and the results page itself — its path, its query and its
// fragment, as a digest: two accounts or tenants on one host (a path's id, a
// query's or a fragment's selector) never share a record, and a results
// page's address can hold what was searched ("/search/red-shoes").
export const ADDRESS_PROTOCOL_SCHEMA = 'apc-address-protocol.v1';

const ADDRESS_FAMILIES = new Set(['options', 'toggle', 'range', 'select', 'sort']);
const ADDRESS_PLACES = new Set(['query', 'hash', 'path', 'hashpath']);
const ADDRESS_SPELLINGS = new Set(['value', 'label', 'lower', 'slug', 'snake', 'joined', 'number', 'fixed2', 'yes', 'constant']);
const ADDRESS_MULTI = new Set(['repeat', 'index', 'join']);
const ADDRESS_READS = new Set(['confirmed', 'load', 'links', 'form']);
const ADDRESS_YES = /^(?:true|1|on|yes|y|checked|enabled|active)$/iu;
const TITLE_FORMS = new Set(['snake', 'kebab', 'joined', 'snake1', 'kebab1', 'joined1']);
const FACET_ID = /^f:[0-9a-f]{16}$/u;
const RULE_ID = /^r:[0-9a-f]{20}$/u;
// A kept word's places: the facet's title in a form, a run of its title's or
// its option's words, a list's place.
const ADDRESS_PLACE = /\{(?:facet|option)(?::\d{1,2}(?:-\d{1,2}:[-_.]?)?)?\}|\{n\}/gu;
const addressShape = value => (typeof value === 'string' && !/[\u0000-\u001f\u007f]/u.test(value)
  && !personalIn(value.replace(ADDRESS_PLACE, ' ')) && !/[{}]/u.test(value.replace(ADDRESS_PLACE, ' ')));
// A key as the page wrote it, its places held: short, printable, nothing a
// person's or a session's.
const addressKey = (value, limit = 96) => (typeof value === 'string' && value.length > 0 && value.length <= limit
  && !sessionKey(value) && addressShape(value) ? value : null);
const addressWord = (value, limit) => (typeof value === 'string' && value.length <= limit && addressShape(value) ? value : null);
// A toggle's word by reference: its option's words held as places, joined —
// never a word of its own.
const addressConstant = value => (addressWord(value, 60) !== null && value !== '' && !/[\p{L}\p{N}]/u.test(value.replace(ADDRESS_PLACE, '')) ? value : null);

function addressRule(rule) {
  if (!rule || typeof rule !== 'object' || !ADDRESS_FAMILIES.has(rule.family) || !ADDRESS_PLACES.has(rule.at)
    || !ADDRESS_SPELLINGS.has(rule.spelling) || !FACET_ID.test(`${rule.facet ?? ''}`)) return null;
  const out = { facet: rule.facet, family: rule.family, at: rule.at, spelling: rule.spelling };
  if (rule.spelling === 'yes') {
    if (!ADDRESS_YES.test(`${rule.yes ?? ''}`)) return null;
    out.yes = rule.yes;
  }
  if (rule.spelling === 'constant') {
    if (addressConstant(rule.constant) === null) return null;
    out.constant = rule.constant;
  }
  if (rule.key !== undefined) {
    if (addressKey(rule.key) === null) return null;
    out.key = rule.key;
  }
  if (rule.keys !== undefined) {
    const sides = Object.entries(rule.keys ?? {}).filter(([side]) => side === 'min' || side === 'max');
    if (sides.length === 0 || sides.some(([, key]) => addressKey(key) === null)) return null;
    out.keys = Object.fromEntries(sides);
  }
  if (rule.prefix !== undefined) {
    if (addressWord(rule.prefix, 60) === null) return null;
    out.prefix = rule.prefix;
  }
  if (rule.fragmentPrefix !== undefined) {
    if (addressWord(rule.fragmentPrefix, 8) === null) return null;
    out.fragmentPrefix = rule.fragmentPrefix;
  }
  if (out.key === undefined && out.keys === undefined && out.prefix === undefined) return null;
  if (rule.multi !== undefined) {
    if (!ADDRESS_MULTI.has(rule.multi)) return null;
    out.multi = rule.multi;
    if (rule.multi === 'join') {
      if (addressWord(rule.joiner, 4) === null || rule.joiner === '') return null;
      out.joiner = rule.joiner;
    }
    if (rule.multi === 'index') out.base = rule.base === 1 ? 1 : 0;
  }
  if (rule.pair !== undefined) {
    if (addressWord(rule.pair?.joiner, 4) === null || rule.pair.joiner === '') return null;
    out.pair = { joiner: rule.pair.joiner, ...(rule.pair.empty === true ? { empty: true } : {}) };
  }
  if (Array.isArray(rule.drops)) {
    const drops = rule.drops.map(key => addressKey(key)).filter(key => key !== null && !/[{}]/u.test(key)).slice(0, 4);
    if (drops.length !== rule.drops.length) return null;
    if (drops.length > 0) out.drops = drops;
  }
  if (Array.isArray(rule.keeps)) {
    const keeps = rule.keeps.filter(pair => Array.isArray(pair) && addressKey(pair[0]) !== null && !/[{}]/u.test(pair[0])
      && ['0', '1', '*'].includes(pair[1])).map(([key, value]) => [key, value]).slice(0, 8);
    if (keeps.length > 0) out.keeps = keeps;
  }
  if (Array.isArray(rule.resets)) {
    const resets = rule.resets.filter(pair => Array.isArray(pair) && addressKey(pair[0]) !== null && !/[{}]/u.test(pair[0])
      && /^\d{1,3}$/u.test(`${pair[1]}`)).map(([key, value]) => [key, `${value}`]).slice(0, 2);
    if (resets.length !== rule.resets.length) return null;
    if (resets.length > 0) out.resets = resets;
  }
  if (rule.titled !== undefined) {
    if (!TITLE_FORMS.has(rule.titled)) return null;
    out.titled = rule.titled;
  }
  if (rule.pattern === true && out.titled) out.pattern = true;
  if (rule.names === true) out.names = true;
  if (rule.confirmed === true) out.confirmed = true;
  return Object.freeze(out);
}

// Words an address carries for a visit, never for a page: an ad's or a
// campaign's tracking, a session's id.
const VISIT_WORD = /^(?:utm_.+|gclid|gbraid|wbraid|dclid|fbclid|msclkid|yclid|twclid|ttclid|mc_cid|mc_eid|_ga|_gl|igshid|srsltid|sid|sessionid|phpsessid|jsessionid)$/iu;
/**
 * A results page as the store names it: a digest of its path, its query's
 * words (in any order, but a visit's own) and its fragment — never its words.
 * `page`: the page's address, or its path with its query and fragment.
 */
export function addressProtocolPage(page) {
  let url = null;
  try { url = new URL(`${page ?? '/'}`, 'https://page.invalid'); } catch { url = new URL('https://page.invalid/'); }
  const words = [...url.searchParams].filter(([key]) => !VISIT_WORD.test(key)).map(([key, value]) => `${key}=${value}`).sort().join('&');
  return createHash('sha256').update(`APC-FACET-READER-V2\u0000APC-ADDRESS-PAGE-V2\u0000${url.pathname}\u0000${words}\u0000${url.hash.replace(/^#/u, '')}`)
    .digest('hex').slice(0, 24);
}

/** The store key of one results page's address protocol: its origin and its page's digest. */
export function addressProtocolKey(origin, page) {
  if (!ORIGIN.test(origin ?? '')) fail('capability_origin_invalid', 'capability origin must be one canonical https origin');
  // Reader version: rules learned with peer controls as titles must not be
  // reused by the persisted store, session rules, or session-page aliases.
  const readerPage = createHash('sha256').update(`APC-FACET-READER-V2\u0000${addressProtocolPage(page)}`).digest('hex').slice(0, 24);
  return `${origin.replace(/[^a-z0-9.-]+/gu, '_')}__refine_${readerPage}`;
}

/**
 * Build the record of what refine learned of one results page's address:
 * bounded, with a digest; a rule that is not in its kept form (see
 * storedForm), or carries a session's word or anything shaped like a
 * person's, is not kept. `pagePath`: the page's address, or its path with its
 * query and fragment.
 */
export function buildAddressProtocol({ origin, pagePath, protocol }) {
  if (arguments.length !== 1) fail('capability_input_invalid', 'one exact record input is required');
  if (!ORIGIN.test(origin ?? '')) fail('capability_origin_invalid', 'capability origin must be one canonical https origin');
  const rules = (Array.isArray(protocol?.rules) ? protocol.rules : []).map(addressRule).filter(rule => rule !== null).slice(-24);
  const names = protocol?.names && typeof protocol.names === 'object' && ADDRESS_PLACES.has(protocol.names.at)
    ? Object.freeze({ at: protocol.names.at, ...(addressWord(protocol.names.prefix, 8) ? { prefix: protocol.names.prefix } : {}),
      ...(protocol.names.confirmed === true ? { confirmed: true } : {}) }) : null;
  const record = {
    schema: ADDRESS_PROTOCOL_SCHEMA,
    origin,
    page: addressProtocolPage(pagePath),
    rules: Object.freeze(rules),
    ...(names ? { names } : {}),
    refuted: Object.freeze((Array.isArray(protocol?.refuted) ? protocol.refuted : []).filter(one => RULE_ID.test(`${one}`)).slice(-24)),
    ...(ADDRESS_READS.has(protocol?.reads) ? { reads: protocol.reads } : {}),
  };
  const recordDigest = createHash('sha256')
    .update(`APC-ADDRESS-PROTOCOL-V1\u0000${canonicalJson(record)}`)
    .digest('hex');
  return Object.freeze({ ...record, recordDigest });
}

/** What refine takes from a kept record (null for any other). */
export function addressProtocolOf(record) {
  if (record?.schema !== ADDRESS_PROTOCOL_SCHEMA) return null;
  return {
    rules: (record.rules ?? []).map(addressRule).filter(rule => rule !== null),
    ...(record.names ? { names: { ...record.names } } : {}),
    refuted: Array.isArray(record.refuted) ? record.refuted.filter(one => RULE_ID.test(`${one}`)) : [],
    ...(ADDRESS_READS.has(record.reads) ? { reads: record.reads } : {}),
  };
}

/**
 * What an agent reads of it: each facet's place in the address, never a value
 * — the facet by its title's digest, its keys with the title's and its
 * option's words held as places ("{facet}" in `titled` form, "{option:2}").
 */
export function addressProtocolView(record) {
  if (record?.schema !== ADDRESS_PROTOCOL_SCHEMA) return null;
  return Object.freeze({
    page: record.page,
    facets: Object.freeze((record.rules ?? []).map(rule => Object.freeze({ facet: rule.facet, kind: rule.family, in: rule.at,
      ...(rule.key ? { key: rule.key } : {}), ...(rule.keys ? { keys: rule.keys } : {}), ...(rule.prefix ? { step: rule.prefix } : {}),
      ...(rule.titled ? { titled: rule.titled } : {}), spelled: rule.spelling, ...(rule.yes !== undefined ? { yes: rule.yes } : {}),
      ...(rule.constant !== undefined ? { constant: rule.constant } : {}), ...(rule.pair ? { pair: rule.pair.joiner } : {}),
      ...(rule.multi ? { several: rule.multi } : {}), ...(rule.confirmed ? { confirmed: true } : {}) }))),
    ...(record.names ? { names: true } : {}),
    ...(record.reads ? { reads: record.reads } : {}),
    recordDigest: record.recordDigest,
  });
}
