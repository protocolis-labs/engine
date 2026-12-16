// SHAPE29 (PAIR29 cut 3, reader 3 of the act record): the shape-level learner (second provisional C3(d) [C012],
// C5 [C015A], C10 [C022]–[C023]). The act rows the failure log writes are folded into associations keyed by the
// SHAPE of the act and its target — `[op, listed, region, near]`, closed tokens only, never a site, a word or an
// id — and, under each key, per predicate FORM relative to the target (`formClass`): how often that form settled
// confirmed, not observed or unknown, how many rows, and on how many distinct sites (a bounded set of keyed
// digests the log provides; the template itself is never kept). A form is proposed for a shape only above an
// evidence gate (enough confirmations, enough distinct sites, a high enough confirmed rate); promotion is a state
// that needs the gate and is lost (demoted) when the own rate falls or required own evidence disappears, so the derived rule set is versioned
// by evidence. Two forms can be instantiated for an act without any page word — a change at the target's words, the
// target's words gone — the rest are proposals only (for a chooser lane; `changeAny` among them since fix round 1: a
// change anywhere confirms nothing about the act). Records from other installations carry no content, so their
// aggregate (counts and distinct-site counts) folds in as foreign evidence — a PRIOR, never the proof (fix round 1):
// it raises the combined counts only, never the own rate or own sites; the gate is met only by this installation's
// own confirmations on its own distinct sites, and a read the shape lane itself bound can only stand its form down.
// Plain JSON in and out; no I/O, no clock (JS today, Rust later).
import { ACT_RECORD_OPS, ACT_LISTED, ACT_REGIONS, ACT_NEAR, ACT_FORM_CLASSES, ACT_ROUTES, ACT_ROUTE_OPS } from './act-record.mjs';
// ACTUATE30 (draft C10 [C020]): the association machinery below is the learner FAMILY's — keyed by the same shape key,
// counting per CLASS of the family: the predicate forms (`ACT_FORM_CLASSES`, the default everywhere) or the click ladder's
// routes (src/pure/route-learner.mjs passes `classes: ACT_ROUTES` and its own row evidence). Nothing changes for the forms.

export const SHAPE_CORPUS_SCHEMA = 'apc-shape-corpus.v1';
export const SHAPE_RULES_SCHEMA = 'apc-shape-rules.v1';
// The evidence gate: confirmed settlements, distinct sites, and the confirmed rate among the reads that spoke.
export const SHAPE_GATES = Object.freeze({ minConfirmed: 3, minSites: 2, minRate: 0.8 });
// At most this many site digests kept per form (the distinct count saturates there: the conservative side of the gate).
export const SHAPE_SITES_LIMIT = 64;
// At most this many shape keys per index half (the least recently touched evicted).
export const SHAPE_INDEX_LIMIT = 4096;
// The forms an association may propose (a predicate was read), and the two the engine can instantiate without words
// and bind. `changeAny` (fix round 1, lens P1-3) is a chooser candidate an agent may pick knowingly, never bound: any
// line changing anywhere on the page would confirm an act that did nothing.
export const SHAPE_PROPOSAL_FORMS = Object.freeze(ACT_FORM_CLASSES.filter(form => form !== 'none' && form !== 'other'));
export const SHAPE_BINDABLE_FORMS = Object.freeze(['aroundTarget', 'goneTarget']);
export const SHAPE_CHOOSER_ONLY_FORMS = Object.freeze(['changeAny']);
// A promoted form stands down after this many reads in a row that could not be read (as the exact-control memory's
// `unknownRun` rests an entry); any settlement that speaks resets the run. Within one fold the run follows the rows'
// order (the log writes a process's rows in order; a row's time has only seconds). Across halves, each unread and last
// spoken row retains a timestamp plus monotonic order: equal timestamps never discard known subsequent unknowns.
export const SHAPE_UNKNOWN_REST = 3;
export const SHAPE_STATES = Object.freeze(['candidate', 'promoted', 'demoted']);
// The near class of a lookup that aggregates every near class of one `[op, listed, region]` (before the act, the text
// near the control is not known).
export const SHAPE_NEAR_ANY = 'any';
// A row is evidence whatever dispatched its act (an agent's act, or EXPLORE29's task-free exploration tagged `pairing.context`)
// and whoever supplied the predicate: named by the agent, picked by a chooser from the engine's candidates (ENUM29's
// `enumerated`), or bound by either reader.
export const SHAPE_SOURCES = Object.freeze(['named', 'enumerated', 'learned', 'learned_shape']);
// The candidate shape the chooser lane's seam takes (ENUM29, src/pure/verify-candidates.mjs `learnedCandidate`): a predicate
// the confirm contract accepts, tagged `source: 'shape'`, labelled in that module's own words.
export const SHAPE_CANDIDATE_SOURCE = 'shape';
export const SHAPE_CANDIDATE_WORDS = 'a read that confirmed controls of this shape';
// What a proposal-only form needs from the listing before it is a candidate: a count, a status line, or other words shown.
export const SHAPE_FORM_WANTS = Object.freeze({ showsCount: 'count', showsStatus: 'status', showsWords: 'words' });
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();

/** A shape key from closed tokens (null for anything outside the vocabularies). */
export function shapeKeyOf({ op, listed = 'unknown', region = 'unknown', near = 'unknown' } = {}) {
  if (!ACT_RECORD_OPS.includes(op) || !ACT_LISTED.includes(listed) || !ACT_REGIONS.includes(region) || !(ACT_NEAR.includes(near) || near === SHAPE_NEAR_ANY)) return null;
  return { op, listed, region, near };
}
export function shapeKeyString(key) {
  return key ? `${key.op}|${key.listed}|${key.region}|${key.near}` : null;
}
export function shapeKeyFromString(text) {
  if (typeof text !== 'string') return null;
  const parts = text.split('|');
  return parts.length === 4 ? shapeKeyOf({ op: parts[0], listed: parts[1], region: parts[2], near: parts[3] }) : null;
}
/** The key over every near class of a key's `[op, listed, region]` (the lookup before the act). */
export function shapeCoarseKey(key) {
  return key ? { ...key, near: SHAPE_NEAR_ANY } : null;
}
export function shapeFineKeys(key) {
  return key ? ACT_NEAR.map(near => ({ ...key, near })) : [];
}
/** The id of one promotion state: a key and a form. */
export function shapeRuleId(key, formClass) {
  return key && ACT_FORM_CLASSES.includes(formClass) ? `${shapeKeyString(key)}|${formClass}` : null;
}
export function shapeRuleIdParts(id) {
  if (typeof id !== 'string') return null;
  const at = id.lastIndexOf('|');
  const key = shapeKeyFromString(id.slice(0, at)), formClass = id.slice(at + 1);
  return key && ACT_FORM_CLASSES.includes(formClass) ? { key, formClass } : null;
}
/** The shape an act row carries (null when the row is no act row, or its tokens are outside the vocabularies). */
export function shapeRowKey(row) {
  if (!object(row) || row.kind !== 'act' || !object(row.op) || !object(row.shape)) return null;
  return shapeKeyOf({ op: row.op.name, listed: row.shape.listed ?? 'unknown', region: row.shape.region ?? 'unknown', near: row.shape.near ?? 'unknown' });
}
/**
 * What a row says of a form: a predicate was read (named, or learned by either reader), of a proposable form, and it
 * settled — confirmed (not one that already held before the act, unless a change was part of it: no evidence of the
 * act's effect otherwise), not observed, or unknown. Null when the row is no evidence (derived only, a form outside).
 * Fix round 1 (lens P1-3): a read the shape lane itself bound (`learned_shape`) DEMOTES only — its misses and its unread
 * reads count, its confirmations reset the unread run without adding counts or sites (a bound read's own successes are
 * no promotion evidence; what agents named or chose promotes, what the form failed stands it down).
 */
export function shapeRowEvidence(row) {
  const pairing = row?.pairing;
  if (!object(pairing) || !SHAPE_SOURCES.includes(pairing.source) || !SHAPE_PROPOSAL_FORMS.includes(pairing.formClass)) return null;
  const conditions = Array.isArray(pairing.conditions) ? pairing.conditions : [];
  if (pairing.settlement === 'confirmed') return pairing.source === 'learned_shape' ? { formClass: pairing.formClass, outcome: 'reset' }
    : pairing.heldBefore === true && !conditions.includes('change') ? null : { formClass: pairing.formClass, outcome: 'confirmed' };
  if (pairing.settlement === 'not_observed') return { formClass: pairing.formClass, outcome: 'notObserved' };
  if (pairing.settlement === 'unknown') return { formClass: pairing.formClass, outcome: 'unknown' };
  return null;
}
export const shapeFormEmpty = () => ({ confirmed: 0, notObserved: 0, unknown: 0, unknownAts: [], spokeAt: 0, spokeOrder: '', sequence: 0, n: 0, sites: [], foreign: { confirmed: 0, notObserved: 0, unknown: 0, n: 0, sites: 0 } });
export const shapeAssociationEmpty = () => ({ forms: {}, lastAt: 0 });
const streamSummaryValid = summary => object(summary) && Array.isArray(summary.slots) && summary.slots.length <= 4
  && (summary.latestSpoken === null || count(summary.latestSpoken))
  && summary.slots.every(slot => object(slot) && count(slot.at) && object(slot.buckets) && Object.keys(slot.buckets).length <= 64
    && Object.values(slot.buckets).every(bucket => object(bucket) && (bucket.stream === null || typeof bucket.stream === 'string')
      && (bucket.reset === null || typeof bucket.reset === 'string') && Array.isArray(bucket.unknowns)
      && bucket.unknowns.length <= SHAPE_UNKNOWN_REST && bucket.unknowns.every(value => typeof value === 'string')));
const formValid = form => object(form) && ['confirmed', 'notObserved', 'unknown', 'spokeAt', 'sequence', 'n'].every(key => count(form[key])) && Array.isArray(form.sites)
  && Array.isArray(form.unknownAts) && form.unknownAts.length <= SHAPE_UNKNOWN_REST && form.unknownAts.every(stamp => object(stamp) && count(stamp.at) && typeof stamp.order === 'string') && typeof form.spokeOrder === 'string'
  && (form.streamSummary === undefined || streamSummaryValid(form.streamSummary)) && object(form.foreign) && ['confirmed', 'notObserved', 'unknown', 'n', 'sites'].every(key => count(form.foreign[key]));
// Two halves' unread runs as one: the unread reads of both after the later last settlement that spoke, oldest first, at most the rest.
const stampCompare = (a, b) => a.at - b.at || (a.order < b.order ? -1 : a.order > b.order ? 1 : 0);
const stampStream = stamp => stamp.order.slice(0, Math.max(0, stamp.order.lastIndexOf(':')));
// A bounded join over seconds and fixed stream buckets. Unknowns are retained even after a reset:
// a later merge may reveal a bucket collision, in which case same-second ordering is unknowable.
// Only the three newest unknown seconds matter: three newer unknowns dominate any discarded second,
// and a reset reaching one of those seconds also clears all earlier seconds. The latest reset second
// is retained separately, including reset-only buckets. Hash collisions conservatively ignore resets.
const streamBucket = id => { let hash = 2166136261; for (let i = 0; i < id.length; i++) hash = Math.imul(hash ^ id.charCodeAt(i), 16777619); return String((hash >>> 0) % 64); };
const streamSummary = summaries => {
  let latestSpoken = null; const slots = new Map();
  for (const summary of summaries) {
    if (summary.latestSpoken !== null) latestSpoken = Math.max(latestSpoken ?? summary.latestSpoken, summary.latestSpoken);
    for (const slot of summary.slots) {
      const buckets = slots.get(slot.at) ?? new Map(); slots.set(slot.at, buckets);
      for (const [key, value] of Object.entries(slot.buckets)) {
        const old = buckets.get(key);
        if (!old) { buckets.set(key, { stream: value.stream, reset: value.reset, unknowns: [...value.unknowns] }); continue; }
        buckets.set(key, { stream: old.stream !== null && old.stream === value.stream ? old.stream : null,
          reset: old.reset === null ? value.reset : value.reset === null ? old.reset : old.reset > value.reset ? old.reset : value.reset,
          unknowns: [...old.unknowns, ...value.unknowns].sort().slice(-SHAPE_UNKNOWN_REST) });
      }
    }
  }
  for (const at of slots.keys()) if (latestSpoken !== null && at < latestSpoken) slots.delete(at);
  const unknownSeconds = [...slots].filter(([, buckets]) => [...buckets.values()].some(bucket => bucket.unknowns.length)).map(([at]) => at).sort((a, b) => b - a);
  const keep = new Set(unknownSeconds.slice(0, SHAPE_UNKNOWN_REST));
  if (latestSpoken !== null) keep.add(latestSpoken);
  return { latestSpoken, slots: [...slots].filter(([at]) => keep.has(at)).sort(([a], [b]) => a - b).map(([at, buckets]) => ({ at, buckets: Object.fromEntries(buckets) })) };
};
const streamEvent = (stamp, reset, requireProvenance = false) => {
  const id = stampStream(stamp);
  return { latestSpoken: reset ? stamp.at : null, slots: [{ at: stamp.at, buckets: { [streamBucket(id)]: { stream: requireProvenance && !id ? null : id, reset: reset ? stamp.order : null, unknowns: reset ? [] : [stamp.order] } } }] };
};
const streamFromForm = (form, requireProvenance = false) => {
  // Older summaries may have an empty stream id, which never establishes a shared stream.
  if (form.streamSummary) return { ...form.streamSummary, slots: form.streamSummary.slots.map(slot => ({ ...slot,
    buckets: Object.fromEntries(Object.entries(slot.buckets).map(([key, bucket]) => [key, bucket.stream === '' ? { ...bucket, stream: null } : bucket])) })) };
  const events = form.unknownAts.map(stamp => streamEvent(stamp, false, requireProvenance));
  if (form.spokeOrder) events.push(streamEvent({ at: form.spokeAt, order: form.spokeOrder }, true, requireProvenance));
  return streamSummary(events);
};
const summaryUnknowns = summary => summary.slots.flatMap(slot => Object.values(slot.buckets).flatMap(bucket =>
  bucket.unknowns.filter(order => slot.at !== summary.latestSpoken || bucket.stream === null || bucket.reset === null || order > bucket.reset)
    .map(order => ({ at: slot.at, order })))).sort(stampCompare).slice(-SHAPE_UNKNOWN_REST);
const applyStreamSummary = (form, summary) => { form.streamSummary = summary; form.unknownAts = summaryUnknowns(summary); };
export function shapeAssociationValid(assoc, classes = ACT_FORM_CLASSES) {
  return object(assoc) && object(assoc.forms) && count(assoc.lastAt) && Object.entries(assoc.forms).every(([form, stats]) => classes.includes(form) && formValid(stats));
}
const addSite = (sites, digest, limit) => {
  if (typeof digest !== 'string' || digest === '' || sites.includes(digest) || sites.length >= limit) return sites;
  return [...sites, digest];
};
/**
 * One act row folded into an association (a copy; the association itself when the row is no evidence): the row's form
 * counts its outcome, and, when the form settled confirmed there, the row's site — a keyed digest the log hands in, never
 * the template — joins the form's bounded set of distinct sites (a site where the form only missed or went unread is no
 * site the form is known to confirm on).
 */
export function foldShapeRow(assoc, row, siteDigest = null, { sitesLimit = SHAPE_SITES_LIMIT, order = null, evidence: evidenceOf = shapeRowEvidence, classes = ACT_FORM_CLASSES, trusted = false } = {}) {
  const evidence = evidenceOf(row);
  if (evidence === null || !classes.includes(evidence.formClass)) return assoc;
  // `trusted`: the caller's index holds only this function's own output, so the input needs no re-validation.
  const base = assoc && trusted || shapeAssociationValid(assoc, classes) ? assoc : shapeAssociationEmpty();
  const form = { ...(base.forms[evidence.formClass] ?? shapeFormEmpty()) };
  if (evidence.outcome !== 'reset') { form[evidence.outcome] += 1; form.n += 1; }
  form.sequence += 1;
  const at = Date.parse(row?.at ?? ''), when = Number.isFinite(at) ? at : 0;
  // Segment enumeration need not be chronological (part 10 sorts before part 2). Use the same order proof as a merge:
  // an older spoken row cannot clear later unknowns, nor can an older unknown revive a run a later spoken row reset.
  const stamp = { at: when, order: typeof order === 'string' ? order : `${form.sequence}`.padStart(16, '0') };
  const spoken = { at: form.spokeAt, order: form.spokeOrder };
  const summary = streamSummary([streamFromForm(form, typeof order === 'string'), streamEvent(stamp, evidence.outcome !== 'unknown', typeof order === 'string' || !!form.streamSummary)]);
  if (typeof order === 'string' || form.streamSummary) applyStreamSummary(form, summary);
  else form.unknownAts = summaryUnknowns(summary);
  if (evidence.outcome !== 'unknown') {
    if (stampCompare(stamp, spoken) > 0) { form.spokeAt = when; form.spokeOrder = stamp.order; }
  }
  if (evidence.outcome === 'confirmed') form.sites = addSite(form.sites, siteDigest, sitesLimit);
  return { forms: { ...base.forms, [evidence.formClass]: form }, lastAt: Number.isFinite(at) && at > base.lastAt ? at : base.lastAt };
}
/** Another installation's aggregate for one form folded in as foreign evidence: counts and a distinct-site count, no digest. */
export function foldShapeForeign(assoc, formClass, counts, { proposable = SHAPE_PROPOSAL_FORMS, classes = ACT_FORM_CLASSES } = {}) {
  if (!proposable.includes(formClass) || !object(counts) || !['confirmed', 'notObserved', 'unknown', 'n', 'sites'].every(key => count(counts[key]))) return assoc;
  const base = shapeAssociationValid(assoc, classes) ? assoc : shapeAssociationEmpty();
  const form = { ...(base.forms[formClass] ?? shapeFormEmpty()) };
  form.foreign = { confirmed: form.foreign.confirmed + counts.confirmed, notObserved: form.foreign.notObserved + counts.notObserved,
    unknown: form.foreign.unknown + counts.unknown, n: form.foreign.n + counts.n, sites: form.foreign.sites + counts.sites };
  return { forms: { ...base.forms, [formClass]: form }, lastAt: base.lastAt };
}
/**
 * Two associations of ONE key as one (the live half and the scanned half, the foreign aggregate of that key): counts
 * summed, own sites united by digest (bounded), the unread run the rows of both make in time, foreign site counts added
 * (two halves of one key are two installations' counts of the same key). Across keys only through shapeCoarseAssociation.
 */
export function mergeShapeAssociations(a, b, { sitesLimit = SHAPE_SITES_LIMIT, classes = ACT_FORM_CLASSES } = {}) {
  if (!shapeAssociationValid(a, classes)) return shapeAssociationValid(b, classes) ? b : null;
  if (!shapeAssociationValid(b, classes)) return a;
  const forms = { ...a.forms };
  for (const [formClass, stats] of Object.entries(b.forms)) {
    const own = forms[formClass];
    if (!own) { forms[formClass] = stats; continue; }
    let sites = own.sites;
    for (const digest of stats.sites) sites = addSite(sites, digest, sitesLimit);
    const aSpoken = { at: own.spokeAt, order: own.spokeOrder }, bSpoken = { at: stats.spokeAt, order: stats.spokeOrder };
    const spoken = stampCompare(aSpoken, bSpoken) >= 0 ? aSpoken : bSpoken;
    // Default sequences only order rows within their original fold; independent folds have no shared stream identity.
    // Persist the ambiguous buckets so subsequent merges cannot turn their same-second resets into proof.
    const mergedSummary = streamSummary([streamFromForm(own, true), streamFromForm(stats, true)]);
    forms[formClass] = { confirmed: own.confirmed + stats.confirmed, notObserved: own.notObserved + stats.notObserved, unknown: own.unknown + stats.unknown,
      unknownAts: summaryUnknowns(mergedSummary), streamSummary: mergedSummary, spokeAt: spoken.at, spokeOrder: spoken.order, sequence: Math.max(own.sequence, stats.sequence), n: own.n + stats.n, sites,
      foreign: { confirmed: own.foreign.confirmed + stats.foreign.confirmed, notObserved: own.foreign.notObserved + stats.foreign.notObserved,
        unknown: own.foreign.unknown + stats.foreign.unknown, n: own.foreign.n + stats.foreign.n, sites: own.foreign.sites + stats.foreign.sites } };
  }
  return { forms, lastAt: Math.max(a.lastAt, b.lastAt) };
}
/**
 * The FOREIGN evidence of a coarse key — every near class of one `[op, listed, region]` (fix round 1, lens P1-1). Own
 * evidence is folded under the coarse key by the index itself, row by row (digests united, so one site is one site; the
 * unread run in the rows' order). Foreign distinct-site counts are never summed across keys — one exporting site
 * confirmed under three near classes is three rows of one site: the coarse key takes the corpus's own coarse row when
 * it carries one (`coarseForeign`: the association of the key's `any` row, the exporter's true distinct count over its
 * digests, its counts the near classes' sum), else the near classes' foreign counts summed with the sites the LARGEST
 * class's (a lower bound of the distinct sites). Null with no foreign evidence at all.
 */
export function shapeForeignCoarse(fines, coarseForeign = null, { classes = ACT_FORM_CLASSES } = {}) {
  if (shapeAssociationValid(coarseForeign, classes)) return coarseForeign;
  let merged = null;
  const largest = {};
  for (const fine of Array.isArray(fines) ? fines : []) {
    if (!shapeAssociationValid(fine, classes)) continue;
    for (const [formClass, stats] of Object.entries(fine.forms)) largest[formClass] = Math.max(largest[formClass] ?? 0, stats.foreign.sites);
    merged = mergeShapeAssociations(merged, fine, { classes });
  }
  if (merged === null) return null;
  const forms = {};
  for (const [formClass, stats] of Object.entries(merged.forms)) forms[formClass] = { ...shapeFormEmpty(), foreign: { ...stats.foreign, sites: largest[formClass] ?? 0 } };
  return { forms, lastAt: merged.lastAt };
}
/**
 * One form's evidence: combined counts as figures, explicit own/foreign counts, and the OWN confirmed rate (`rate` is
 * `ownRate`). Foreign evidence lowers only the count minimum, never the rate or site gate; `unknownRun` is the reads in
 * a row that could not be read. Null when the form has no evidence.
 */
export function shapeFormStats(assoc, formClass, { classes = ACT_FORM_CLASSES } = {}) {
  const form = shapeAssociationValid(assoc, classes) ? assoc.forms[formClass] : undefined;
  if (!form) return null;
  const confirmed = form.confirmed + form.foreign.confirmed, notObserved = form.notObserved + form.foreign.notObserved;
  const ownRate = form.confirmed + form.notObserved > 0 ? form.confirmed / (form.confirmed + form.notObserved) : null;
  return { formClass, confirmed, notObserved, unknown: form.unknown + form.foreign.unknown, n: form.n + form.foreign.n, sites: form.sites.length + form.foreign.sites,
    ownSites: form.sites.length, ownConfirmed: form.confirmed, ownNotObserved: form.notObserved,
    foreignConfirmed: form.foreign.confirmed, foreignNotObserved: form.foreign.notObserved, unknownRun: form.unknownAts.length, ownRate, rate: ownRate };
}
export function shapeGatesValid(gates) {
  return object(gates) && Number.isSafeInteger(gates.minConfirmed) && gates.minConfirmed >= 1 && Number.isSafeInteger(gates.minSites) && gates.minSites >= 1
    && typeof gates.minRate === 'number' && gates.minRate >= 0 && gates.minRate <= 1;
}
/**
 * The gate: at least one own confirmation on at least `minSites` own distinct sites, the own rate at or above the bar,
 * and enough combined confirmations. The corpus can lower only the count minimum; three unread reads stand it down.
 */
export function shapeGateMet(stats, gates = SHAPE_GATES) {
  return Boolean(stats) && shapeGatesValid(gates) && count(stats.ownSites) && count(stats.ownConfirmed) && stats.ownConfirmed >= 1 && stats.ownSites >= gates.minSites
    && stats.confirmed >= gates.minConfirmed && stats.ownRate !== null && stats.ownRate >= gates.minRate && (stats.unknownRun ?? 0) < SHAPE_UNKNOWN_REST;
}
/**
 * The promotion state of one form on one shape: a candidate until the gate is met, promoted once it is, demoted when a
 * promoted form's own rate falls below the bar after at least two own reads spoke, or three consecutive reads are
 * unknown, or required evidence disappears (including own evidence gone with foreign remnants). It may promote again
 * when the gate is met; the previous state is an input.
 */
export function promotionState(stats, gates = SHAPE_GATES, previous = 'candidate') {
  const before = SHAPE_STATES.includes(previous) ? previous : 'candidate';
  if (!stats || !shapeGatesValid(gates)) return before === 'promoted' ? 'demoted' : before;
  if (before === 'promoted') {
    const ownGone = !(stats.ownConfirmed >= 1 && stats.ownSites >= gates.minSites) || stats.confirmed < gates.minConfirmed;
    const ownMisses = stats.ownConfirmed + stats.ownNotObserved >= 2 && stats.ownRate !== null && stats.ownRate < gates.minRate;
    return ownGone || ownMisses || (stats.unknownRun ?? 0) >= SHAPE_UNKNOWN_REST ? 'demoted' : 'promoted';
  }
  return shapeGateMet(stats, gates) ? 'promoted' : before;
}
/**
 * The form proposed for a shape: among the forms the association holds evidence for, the one with the highest rate
 * (then the most confirmations, then the most sites) that is promoted — by the states given, or, without states, by
 * the gate alone — with its rate and counts, `source: 'shape'`, and, with the act's `target` words, the candidate the
 * chooser lane's seam takes (`candidate`, for an instantiable form) or what the listing must supply first (`wants`, for
 * a shows form); null when none is. `forms` narrows the candidates (the engine binds only SHAPE_BINDABLE_FORMS; a
 * chooser lane may take any).
 */
export function proposeForShape(assoc, gates = SHAPE_GATES, { states = null, forms = SHAPE_PROPOSAL_FORMS, target = null } = {}) {
  if (!shapeAssociationValid(assoc)) return null;
  let best = null;
  for (const formClass of forms) {
    const stats = shapeFormStats(assoc, formClass);
    if (!stats) continue;
    const eligible = states ? states[formClass] === 'promoted' : shapeGateMet(stats, gates);
    if (!eligible) continue;
    if (!best || stats.rate > best.rate || stats.rate === best.rate && (stats.confirmed > best.confirmed || stats.confirmed === best.confirmed && stats.sites > best.sites)) best = stats;
  }
  if (best === null) return null;
  const candidate = target === null ? null : shapeCandidate(best.formClass, target);
  return { ...best, source: SHAPE_CANDIDATE_SOURCE, ...(candidate ? { candidate } : {}), ...(SHAPE_FORM_WANTS[best.formClass] ? { wants: SHAPE_FORM_WANTS[best.formClass] } : {}) };
}
/** The label the chooser lane's seam composes for a candidate (its words, so a candidate of this source reads the same there). */
export function shapeCandidateLabel(form, args) {
  const said = form === 'change' ? (args.change === true ? 'the page changes' : `lines change around "${args.change}"`)
    : form === 'gone' ? `"${args.gone}" no longer shows` : `the page shows "${args.shows}"`;
  return `${SHAPE_CANDIDATE_WORDS}: ${said}`;
}
/** A candidate for the chooser lane from a predicate: `{ form, args, source: 'shape', label }` (null for no predicate). */
export function shapeCandidateOf(spec) {
  if (!object(spec)) return null;
  const form = spec.change !== undefined ? 'change' : spec.shows !== undefined ? 'shows' : spec.gone !== undefined ? 'gone' : null;
  if (form === null) return null;
  const args = {};
  for (const key of ['shows', 'gone', 'change', 'around']) if (spec[key] !== undefined) args[key] = spec[key];
  return { form, args, source: SHAPE_CANDIDATE_SOURCE, label: shapeCandidateLabel(form, args) };
}
/**
 * The candidate a form makes for the chooser lane from the act's target words: the two bindable forms instantiated; any
 * change (`changeAny`) as the predicate `change: true` — a candidate an agent may pick knowingly, which the engine never
 * binds; null for a shows form or no words.
 */
export function shapeCandidate(formClass, target) {
  if (SHAPE_CHOOSER_ONLY_FORMS.includes(formClass)) return shapeCandidateOf({ change: true });
  return shapeCandidateOf(instantiateShapeForm(formClass, target));
}
/**
 * Every candidate a shape's proposals make for the chooser lane: the instantiable forms from the act's target words, the
 * shows forms from the words the listing already shows and the caller passes (`counts`: the listed counts, `status`: the
 * status lines, `headings`: other words — disclosure parity is the caller's), each `{ form, args, source: 'shape', label }`
 * as the seam takes them, in the proposals' order, deduped by form and words; at most `max`.
 */
export function shapeCandidates({ proposals = [], target = null, counts = [], status = [], headings = [], max = 8 } = {}) {
  const out = [], seen = new Set();
  const add = candidate => {
    if (!candidate || out.length >= max) return;
    const key = JSON.stringify([candidate.form, Object.entries(candidate.args).map(([k, v]) => [k, typeof v === 'string' ? squash(v).toLowerCase() : v])]);
    if (seen.has(key)) return;
    seen.add(key); out.push(candidate);
  };
  const listed = value => (Array.isArray(value) ? value : [value]).filter(text => typeof text === 'string' && squash(text) !== '' && squash(text).length <= 200).map(squash);
  for (const proposal of Array.isArray(proposals) ? proposals : [proposals]) {
    const formClass = typeof proposal === 'string' ? proposal : proposal?.formClass;
    if (SHAPE_BINDABLE_FORMS.includes(formClass) || SHAPE_CHOOSER_ONLY_FORMS.includes(formClass)) { add(shapeCandidate(formClass, target)); continue; }
    const words = formClass === 'showsCount' ? listed(counts) : formClass === 'showsStatus' ? listed(status) : formClass === 'showsWords' ? listed(headings) : [];
    for (const text of words) add(shapeCandidateOf({ shows: text }));
  }
  return out;
}
/**
 * The predicate a bindable form instantiates for an act, from its target words alone: a change at those words, those
 * words gone. Null for a proposal-only form (the shows forms, and any change: never bound) or no words.
 */
export function instantiateShapeForm(formClass, target) {
  const words = squash(target);
  if (!SHAPE_BINDABLE_FORMS.includes(formClass) || words === '' || words.length > 200) return null;
  if (formClass === 'aroundTarget') return { change: words };
  if (formClass === 'goneTarget') return { gone: words };
  return null;
}
/** The association's own aggregate per form (no digests: the distinct-site count), the rows of the shared corpus. */
export function shapeAggregate(key, assoc) {
  if (!key || !shapeAssociationValid(assoc)) return [];
  return Object.entries(assoc.forms).filter(([formClass]) => SHAPE_PROPOSAL_FORMS.includes(formClass))
    .map(([formClass, form]) => ({ op: key.op, listed: key.listed, region: key.region, near: key.near, formClass, confirmed: form.confirmed, notObserved: form.notObserved, unknown: form.unknown, n: form.n, sites: form.sites.length }))
    .filter(row => row.n > 0);
}
/** Every act row folded into an index (a Map of key string → association), bounded to the newest keys. */
export function foldShapeRows(rows, siteDigestOf = () => null, { limit = SHAPE_INDEX_LIMIT, sitesLimit = SHAPE_SITES_LIMIT } = {}) {
  const index = new Map();
  for (const row of Array.isArray(rows) ? rows : []) {
    const key = shapeRowKey(row);
    if (key === null) continue;
    const id = shapeKeyString(key);
    const next = foldShapeRow(index.get(id) ?? null, row, row.where?.site ? siteDigestOf(row.where.site) : null, { sitesLimit });
    if (next === (index.get(id) ?? null)) continue;
    index.delete(id); index.set(id, next);
  }
  return shapeIndexBounded(index, limit);
}
/** An index cut to its newest keys (by lastAt, then by insertion). */
export function shapeIndexBounded(index, limit = SHAPE_INDEX_LIMIT) {
  if (index.size <= limit) return index;
  return new Map([...index].sort((x, y) => x[1].lastAt - y[1].lastAt).slice(-limit));
}
/**
 * The shared corpus of an index: counts and distinct-site counts per shape key and form, sorted; no digest, no id, no
 * site. Beside the rows per near class, one COARSE row per `[op, listed, region, formClass]` (`near: 'any'`, fix round 1,
 * lens P1-1) carrying the TRUE distinct-site count over the near classes' own digests united — the count an importer
 * takes for the coarse key, where the per-near counts must never be summed (one site confirmed under three near classes
 * is one site).
 */
export function shapeCorpusRows(index) {
  const rows = [], coarse = new Map();
  for (const [id, assoc] of index) {
    const key = shapeKeyFromString(id);
    if (key === null || key.near === SHAPE_NEAR_ANY) continue;
    rows.push(...shapeAggregate(key, assoc));
    const cid = shapeKeyString(shapeCoarseKey(key));
    coarse.set(cid, mergeShapeAssociations(coarse.get(cid) ?? null, assoc));
  }
  for (const [cid, assoc] of coarse) rows.push(...shapeAggregate(shapeKeyFromString(cid), assoc));
  return rows.sort((a, b) => `${a.op}|${a.listed}|${a.region}|${a.near}|${a.formClass}`.localeCompare(`${b.op}|${b.listed}|${b.region}|${b.near}|${b.formClass}`));
}
// A corpus row: a fine key's aggregate, or the coarse row (`near: 'any'`) of a `[op, listed, region, formClass]` — admitted
// as that aggregate only (fix round 1), the same closed tokens and counts.
const corpusRowValid = row => object(row) && shapeKeyOf(row) !== null && SHAPE_PROPOSAL_FORMS.includes(row.formClass)
  && ['confirmed', 'notObserved', 'unknown', 'n', 'sites'].every(key => count(row[key])) && row.confirmed + row.notObserved + row.unknown === row.n && row.sites <= row.confirmed
  && Object.keys(row).every(key => ['op', 'listed', 'region', 'near', 'formClass', 'confirmed', 'notObserved', 'unknown', 'n', 'sites'].includes(key));
const importDigest = value => typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value);
export const shapeCorpusTimestampValid = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(value);
/**
 * A corpus file's shape: the schema, a time, bounded rows of closed tokens and counts, and — on the stored, merged corpus
 * only — the digests of the files imported into it (`imports`, fix round 1: an import is refused the second time); nothing
 * else may be in it.
 */
export function validateShapeCorpus(doc, { maxRows = 65536, maxImports = 4096, shared = true } = {}) {
  if (!object(doc) || !(shared ? [SHAPE_CORPUS_SCHEMA, 'apc-shape-corpus.v1', 'apc-shape-corpus.v2'].includes(doc.schema) : doc.schema === SHAPE_CORPUS_SCHEMA)) return { ok: false, path: '$.schema' };
  if (!Object.keys(doc).every(key => ['schema', 'at', 'rows', 'imports'].includes(key))) return { ok: false, path: '$' };
  if (!shapeCorpusTimestampValid(doc.at)) return { ok: false, path: '$.at' };
  if (!Array.isArray(doc.rows) || doc.rows.length > maxRows) return { ok: false, path: '$.rows' };
  for (let i = 0; i < doc.rows.length; i++) if (!corpusRowValid(doc.rows[i])) return { ok: false, path: `$.rows[${i}]` };
  if (doc.imports !== undefined && !(Array.isArray(doc.imports) && doc.imports.length <= maxImports && doc.imports.every(importDigest))) return { ok: false, path: '$.imports' };
  return { ok: true };
}
/**
 * Two corpora as one: the same key and form summed (sites added, as distinct installations' counts — a figure the
 * importer never gates on); all import digests retained. Overflow refuses the merge instead of evicting identity history.
 */
export function mergeShapeCorpora(a, b, { at, maxRows = 65536, maxImports = 4096, shared = true } = {}) {
  const merged = new Map(), imports = [];
  let schema = null;
  for (const doc of [a, b]) {
    if (!validateShapeCorpus(doc, { shared }).ok) continue;
    if (schema === null || doc.schema === 'apc-shape-corpus.v1') schema = doc.schema;
    for (const digest of doc.imports ?? []) if (!imports.includes(digest)) imports.push(digest);
    for (const row of doc.rows) {
      const id = `${row.op}|${row.listed}|${row.region}|${row.near}|${row.formClass}`, own = merged.get(id);
      if (!own) { merged.set(id, { ...row }); continue; }
      const combined = { ...own };
      for (const field of ['confirmed', 'notObserved', 'unknown', 'n', 'sites']) {
        combined[field] = own[field] + row[field];
        if (!Number.isSafeInteger(combined[field])) throw new Error('shape corpus count overflow');
      }
      merged.set(id, combined);
    }
  }
  if (imports.length > maxImports) throw new Error('shape corpus imports full');
  if (merged.size > maxRows) throw new Error('shape corpus rows full');
  const rows = [...merged.values()].sort((x, y) => `${x.op}|${x.listed}|${x.region}|${x.near}|${x.formClass}`.localeCompare(`${y.op}|${y.listed}|${y.region}|${y.near}|${y.formClass}`));
  return { schema: schema ?? SHAPE_CORPUS_SCHEMA, at, rows, ...(imports.length ? { imports } : {}) };
}
/** A corpus folded into an index of foreign evidence (a fresh Map keyed as the live index is). */
export function foldShapeCorpus(doc, { shared = true, limit = shared ? Infinity : SHAPE_INDEX_LIMIT } = {}) {
  const index = new Map();
  if (!validateShapeCorpus(doc, { shared }).ok) return index;
  for (const row of doc.rows) {
    const id = shapeKeyString(shapeKeyOf(row));
    if (shared && !index.has(id) && index.size >= limit) continue;
    index.set(id, foldShapeForeign(index.get(id) ?? null, row.formClass, row));
    if (!shared && index.size > limit) break; // Both switches off retain main's insert-then-stop boundary.
  }
  return index;
}
/** The persisted promotion states: the schema and, per rule id (a key and a form), a state and a time. */
export function shapeRulesValid(doc, { maxRules = 2 * SHAPE_INDEX_LIMIT * ACT_FORM_CLASSES.length } = {}) {
  if (!object(doc) || doc.schema !== SHAPE_RULES_SCHEMA || !object(doc.rules) || !Object.keys(doc).every(key => ['schema', 'rules'].includes(key))) return false;
  const entries = Object.entries(doc.rules);
  return entries.length <= maxRules && entries.every(([id, rule]) => shapeRuleIdParts(id) !== null && object(rule) && ['promoted', 'demoted'].includes(rule.state) && count(rule.at)
    && Object.keys(rule).every(key => ['state', 'at'].includes(key)));
}
// ACTUATE30: a separate file keeps the forms' envelope readable by SHAPE29-only builds and isolates route damage.
export const ROUTE_RULES_SCHEMA = 'apc-route-rules.v1';
export function routeRulesValid(doc, { maxRules = 2 * SHAPE_INDEX_LIMIT * ACT_ROUTES.length } = {}) {
  if (!object(doc) || doc.schema !== ROUTE_RULES_SCHEMA || !object(doc.rules) || !Object.keys(doc).every(key => ['schema', 'rules'].includes(key))) return false;
  const entries = Object.entries(doc.rules);
  return entries.length <= maxRules && entries.every(([id, rule]) => shapeRouteRuleIdParts(id) !== null && object(rule) && ['promoted', 'demoted'].includes(rule.state) && count(rule.at)
    && Object.keys(rule).every(key => ['state', 'at'].includes(key)));
}
/** ACTUATE30: the id of one route promotion state — a shape key of an op whose ladder takes a preference, and a ladder route. */
export function shapeRouteRuleId(key, route) {
  return key && ACT_ROUTE_OPS.includes(key.op) && ACT_ROUTES.includes(route) ? `${shapeKeyString(key)}|${route}` : null;
}
export function shapeRouteRuleIdParts(id) {
  if (typeof id !== 'string') return null;
  const at = id.lastIndexOf('|');
  const key = shapeKeyFromString(id.slice(0, at)), route = id.slice(at + 1);
  return key && ACT_ROUTE_OPS.includes(key.op) && ACT_ROUTES.includes(route) ? { key, route } : null;
}
