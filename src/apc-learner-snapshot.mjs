// A snapshot is prepared before publication. Each act replaces only its touched immutable records.
import { prepareLearnerWork } from './apc-learner-pass.mjs';
import { learnerRuleStates, learnerRulesOrdered, learnerRuleOrdinal, learnerRuleEntries, learnerRuleRevision } from './apc-learner-rule-order.mjs';
export { learnerRuleStates, learnerCopyRule, learnerRuleRevision } from './apc-learner-rule-order.mjs';
export { learnerFoldTrusted, learnerShapeStats, learnerRouteStats } from './apc-learner-fold-trust.mjs';
export { learnerTransitions } from './apc-learner-transitions.mjs';
import { serialize, deserialize } from 'node:v8';
import { ACT_RECORD_OPS, ACT_LISTED, ACT_REGIONS, ACT_NEAR, ACT_ROUTES, ACT_FORM_CLASSES } from './pure/act-record.mjs';
import { SHAPE_GATES, SHAPE_INDEX_LIMIT, SHAPE_NEAR_ANY, SHAPE_PROPOSAL_FORMS, shapeFormStats, promotionState, proposeForShape, shapeFormEmpty, shapeKeyString, shapeKeyFromString, shapeFineKeys,
  shapeRuleId, shapeRuleIdParts, mergeShapeAssociations, shapeForeignCoarse } from './pure/shape-learner.mjs';
import { mergeRouteAssociations, routeForeignCoarse, routeRuleId, routeRuleIdParts } from './pure/route-learner.mjs';
import { freezeLearnerRead, learnerAssociationReaders, EMPTY_STATES } from './apc-learner-read-cache.mjs';
import { shapeRegionProposal } from './shape-region-proposal.mjs';

const vocab = [ACT_RECORD_OPS, ACT_LISTED, ACT_REGIONS, [...ACT_NEAR, SHAPE_NEAR_ANY]];
const fields = ['confirmed', 'notObserved', 'unknown', 'n', 'sites'];
// The worker's input and answer cross as framed chunks in one transferred buffer each, so the owner packs and
// decodes one chunk per bounded step and its message tasks carry no object graph.
const frame = chunks => {
  let length = 0; for (const chunk of chunks) length += 4 + chunk.length;
  const bytes = new Uint8Array(length), framing = new DataView(bytes.buffer); let offset = 0;
  for (const chunk of chunks) { framing.setUint32(offset, chunk.length); offset += 4; bytes.set(chunk, offset); offset += chunk.length; }
  return bytes.buffer;
};
function* chunked(entries, per) {
  const chunks = []; let batch = [];
  for (const entry of entries) { batch.push(entry); if (batch.length >= per) { chunks.push(serialize(batch)); batch = []; yield; } }
  if (batch.length) chunks.push(serialize(batch));
  return frame(chunks);
}
export function packEntries(entries, per = 1) {
  const work = chunked(entries, per); let step;
  do { step = work.next(); } while (!step.done);
  return step.value;
}
export const packLearnerStates = states => packEntries(learnerRuleEntries(states), 256);
const INPUT_MAPS = ['shapeLive', 'routeLive', 'shapeStates', 'routeStates', 'shapeActLive', 'shapeScanned', 'routeScanned', 'shapeActScanned'];
/** Owner side of a pass's input, packed in bounded steps. Maps keep changing between steps: a key an act moves may be
 * sent twice (the later value wins) and is requalified at adoption, as any key touched after the pass began. */
function* inputPacked(maps) {
  const out = {};
  for (const name of INPUT_MAPS) {
    const states = name.endsWith('States'), entries = maps[name] ?? [];
    out[`${name}Buffer`] = yield* chunked(states ? learnerRuleEntries(entries) : entries, states ? 256 : 32);
  }
  return out;
}
export const packLearnerInput = maps => prepareLearnerWork(inputPacked(maps));
/** Worker side: the pass's maps from their buffers (or, from a direct caller, the maps themselves). */
export function learnerInputMaps(input) {
  const out = {};
  for (const name of INPUT_MAPS) {
    const packed = input[`${name}Buffer`];
    out[name] = name.endsWith('States') ? learnerRuleStates(packed ? unpackEntries(packed) : learnerRuleEntries(input[name] ?? []))
      : packed ? new Map(pairs(unpackEntries(packed))) : input[name] ?? new Map();
  }
  return out;
}
export function* unpackEntries(buffer) {
  const bytes = new Uint8Array(buffer), framing = new DataView(buffer); let offset = 0;
  while (offset < bytes.length) {
    if (bytes.length - offset < 4) throw new TypeError('invalid learner record framing');
    const length = framing.getUint32(offset); offset += 4;
    if (!length || length > bytes.length - offset) throw new TypeError('invalid learner record framing');
    const batch = deserialize(bytes.subarray(offset, offset + length)); offset += length;
    if (!Array.isArray(batch)) throw new TypeError('invalid learner record');
    yield* batch;
  }
}
const pairs = function* (entries) {
  for (const entry of entries) { if (!Array.isArray(entry) || entry.length !== 2) throw new TypeError('invalid learner record'); yield entry; }
};
const keyNumbers = new Map();
const keyNumber = id => {
  const known = keyNumbers.get(id);
  if (known !== undefined) return known;
  const parts = typeof id === 'string' ? id.split('|') : null;
  if (parts?.length !== vocab.length) return -1;
  let n = 0;
  for (let i = 0; i < vocab.length; i++) { const part = vocab[i].indexOf(parts[i]); if (part < 0) return -1; n = n * vocab[i].length + part; }
  keyNumbers.set(id, n);
  return n;
};
const keyText = n => {
  const parts = [];
  for (let i = vocab.length - 1; i >= 0; i--) { parts[i] = vocab[i][n % vocab[i].length]; n = Math.floor(n / vocab[i].length); }
  return parts.join('|');
};
export function packForeign(index, routes = false) {
  const forms = routes ? ACT_ROUTES : SHAPE_PROPOSAL_FORMS;
  // Sparse numeric rows: key, form, then the five foreign counts. No object graph crosses this boundary.
  const table = new Float64Array(2 + index.size * forms.length * 7);
  table[0] = -33;
  let offset = 2;
  for (const [id, assoc] of index) {
    const key = keyNumber(id); if (key < 0) continue;
    for (const form in assoc.forms) {
      const f = forms.indexOf(form); if (f < 0) continue;
      table[offset++] = key; table[offset++] = f;
      for (const field of fields) table[offset++] = assoc.forms[form].foreign[field];
    }
  }
  table[1] = (offset - 2) / 7;
  return offset === table.length ? table.buffer : table.slice(0, offset).buffer;
}

const foreignViews = new WeakSet();
const readOnly = map => Object.freeze({ get: id => map.get(id), keys: () => map.keys(),
  [Symbol.iterator]: () => map[Symbol.iterator](), get size() { return map.size; } });
// Full adoption owns the graph. Yield per object too, so a large own stream summary cannot monopolize a slice.
function* freezeOwned(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return;
  for (const name in value) yield* freezeOwned(value[name]);
  if (!Object.isFrozen(value)) Object.freeze(value);
  yield;
}
function* foreignTable(buffer, routes) {
  const forms = routes ? ACT_ROUTES : SHAPE_PROPOSAL_FORMS;
  const table = buffer ? new Float64Array(structuredClone(buffer, { transfer: [buffer] })) : null;
  const decoded = new Map();
  if (table) for (let offset = 2; offset < table.length; offset += 7) {
    const id = keyText(table[offset]), form = forms[table[offset + 1]], foreign = {};
    for (let i = 0; i < fields.length; i++) foreign[fields[i]] = table[offset + i + 2];
    let value = decoded.get(id);
    if (!value) { value = { forms: {}, lastAt: 0 }; decoded.set(id, value); }
    value.forms[form] = { ...shapeFormEmpty(), foreign };
    yield;
  }
  for (const value of decoded.values()) yield* freezeOwned(value);
  const view = readOnly(decoded);
  foreignViews.add(view);
  return view;
}
const families = {
  shape: { forms: ACT_FORM_CLASSES, merge: mergeShapeAssociations, aggregate: shapeForeignCoarse, ruleId: shapeRuleId,
    ruleParts: id => { const p = shapeRuleIdParts(id); return p && { key: p.key, form: p.formClass }; } },
  route: { forms: ACT_ROUTES, merge: mergeRouteAssociations, aggregate: routeForeignCoarse, ruleId: routeRuleId,
    ruleParts: id => { const p = routeRuleIdParts(id); return p && { key: p.key, form: p.route }; } },
};
const keyParts = new Map();
const partsOf = (id, parsed = null) => {
  let parts = keyParts.get(id);
  if (!parts) {
    const key = parsed ? { op: parsed.op, listed: parsed.listed, region: parsed.region, near: parsed.near } : shapeKeyFromString(id);
    if (!key) return null;
    parts = { id, key: Object.freeze(key), shape: null, route: null }; // rule ids built at their first need
    keyParts.set(id, parts);
  }
  return parts;
};
// Folds copy changed evidence; only its new association wrappers need sealing. Own forms and their
// histories are immutable by construction, and are never visited by a per-act publication.
const freezeOwn = own => {
  if (own && !Object.isFrozen(own)) { Object.freeze(own.forms); Object.freeze(own); }
  return own;
};
const emptyState = Object.freeze({ states: EMPTY_STATES, stateNames: EMPTY_STATES, stateOrdinals: EMPTY_STATES, stateCount: 0 });
function statesFor(family, parts, source, previous) {
  const forms = families[family].forms, ids = parts[family] ??= forms.map(form => `${parts.id}|${form}`);
  let held = previous?.states ?? EMPTY_STATES, names = previous?.stateNames ?? EMPTY_STATES, ordinals = previous?.stateOrdinals ?? EMPTY_STATES, count = previous?.stateCount ?? 0;
  let changed = false;
  for (let i = 0; i < forms.length; i++) {
    const form = forms[i], rule = source.get(ids[i]), ordinal = rule ? learnerRuleOrdinal(source, ids[i]) : undefined;
    if (rule === held[form] && ordinal === ordinals[form]) continue;
    if (!changed) { held = { ...held }; names = { ...names }; ordinals = { ...ordinals }; changed = true; }
    if (rule) {
      if (!held[form]) count++;
      held[form] = Object.isFrozen(rule) ? rule : Object.freeze(rule); names[form] = rule.state; ordinals[form] = ordinal;
    } else if (held[form]) { count--; delete held[form]; delete names[form]; delete ordinals[form]; }
  }
  return changed ? { states: Object.freeze(held), stateNames: Object.freeze(names), stateOrdinals: Object.freeze(ordinals), stateCount: count } : previous ?? emptyState;
}
/** A standalone record for worker transfer or explicit patch callers. */
export function learnerRecord(family, id, own, states, previous = null) {
  const parts = partsOf(id); if (!parts) return null;
  const held = statesFor(family, parts, states, previous);
  return own || held.stateCount ? Object.freeze({ key: parts.key, own: freezeOwn(own ?? null, previous?.own),
    states: held.states, stateNames: held.stateNames, stateOrdinals: held.stateOrdinals, stateCount: held.stateCount }) : null;
}
/** Own evidence from the live and scanned halves. */
export function learnerOwn(id, live, scanned, merge) {
  const one = live.get(id) ?? null, two = scanned.get(id) ?? null;
  return one && two ? merge(one, two) : one ?? two;
}
export function learnerRecords(family, own, states) {
  states = learnerRuleStates(learnerRuleEntries(states));
  const records = new Map();
  for (const [id, assoc] of own) { const record = learnerRecord(family, id, assoc, states); if (record) records.set(id, record); }
  for (const id of states.keys()) {
    const parts = families[family].ruleParts(id); if (!parts) continue;
    const key = shapeKeyString(parts.key); if (records.has(key)) continue;
    const record = learnerRecord(family, key, null, states); if (record) records.set(key, record);
  }
  return records;
}
const actRecord = (n, lacking) => Object.freeze({ n, lacking });
export function learnerAct(id, live, scanned) {
  const one = live.get(id), two = scanned.get(id);
  return one || two ? actRecord((one?.n ?? 0) + (two?.n ?? 0), (one?.lacking ?? 0) + (two?.lacking ?? 0)) : null;
}
const writers = new WeakMap();
// Acts patch the one published view: remember its writer instead of a weak-map probe per patch.
let lastView = null, lastWriter = null;
const writerOf = view => {
  if (view === lastView) return lastWriter;
  const writer = writers.get(view); if (!writer) throw new TypeError('learner snapshot required');
  lastView = view; lastWriter = writer;
  return writer;
};
function preparedRecord(family, id, base, foreign, prior, evaluated, own = base?.own, key = base?.key, masked = false, stale = false) {
  if (!base || !own && !base.stateCount) return null;
  const exact = foreign.get(id) ?? null, effective = prior.get(id) ?? null;
  const merge = families[family].merge;
  const coarseKey = key.near === SHAPE_NEAR_ANY;
  const merged = evaluated !== undefined && (!coarseKey || exact === effective) ? evaluated : merge(own, exact);
  const coarse = coarseKey ? evaluated !== undefined ? evaluated : exact === effective ? merged : merge(own, effective) : null;
  freezeLearnerRead(merged, own, exact);
  if (coarse !== merged) freezeLearnerRead(coarse, own, effective);
  return Object.freeze({ key, own, states: base.states, stateNames: base.stateNames, stateOrdinals: base.stateOrdinals, stateCount: base.stateCount, merged, coarse, masked, stale });
}
// Pre-act readers enumerate promoted keys only. Kept with each record whose state names change; empty without promotion.
function promote(family, index, id, record) {
  const names = record?.stateNames; let forms = null;
  if (names) for (const form of families[family].forms) if (names[form] === 'promoted') (forms ??= []).push(form);
  if (forms) index.set(id, Object.freeze({ key: record.key, forms: Object.freeze(forms), ordinals: record.stateOrdinals })); else index.delete(id);
}
// SHAPEREGION34 donors belong to the snapshot that owns their evidence and states. A coarse donor
// speaks at every near class; fine donors speak only at their own. No lookup prepares this index.
function prepareRegional(data, id, record, gates) {
  const prepared = [], states = record?.stateNames;
  if (states) for (const formClass of SHAPE_PROPOSAL_FORMS) {
    if (states[formClass] !== 'promoted') continue;
    const assoc = record.key.near === SHAPE_NEAR_ANY ? record.coarse : record.merged;
    if (promotionState(shapeFormStats(assoc, formClass), gates, 'promoted') !== 'promoted') continue;
    const proposal = proposeForShape(assoc, gates, { states, forms: [formClass] });
    if (proposal) prepared.push(Object.freeze({ ...proposal, near: record.key.near }));
  }
  if (!prepared.length && !data.regional.has(id)) return;
  if (prepared.length) data.regional.set(id, Object.freeze(prepared));
  else data.regional.delete(id);
  const shape = record?.key ?? partsOf(id).key;
  for (const near of shape.near === SHAPE_NEAR_ANY ? ACT_NEAR : [shape.near]) {
    const groups = [];
    for (const region of ACT_REGIONS) {
      const prefix = `${shape.op}|${shape.listed}|${region}|`;
      groups.push(data.regional.get(`${prefix}${near}`) ?? [], data.regional.get(`${prefix}${SHAPE_NEAR_ANY}`) ?? []);
    }
    const acrossId = `${shape.op}|${shape.listed}|${near}`;
    const agreement = shapeRegionProposal(groups, { forms: SHAPE_PROPOSAL_FORMS });
    if (agreement) data.across.set(acrossId, Object.freeze(agreement));
    else data.across.delete(acrossId);
  }
}
function familyView(family, records, counts, promoted) {
  const { forms, ruleId, ruleParts } = families[family];
  const own = Object.freeze({ get: id => records.get(id)?.own ?? undefined,
    *keys() { for (const [id, record] of records) if (record.own) yield id; } });
  const states = Object.freeze({
    get(id) { const parts = ruleParts(id); return parts ? records.get(shapeKeyString(parts.key))?.states[parts.form] : undefined; },
    get size() { return counts[family]; },
    *entries() { for (const record of records.values()) for (const form of forms) { const rule = record.states[form]; if (rule) yield [ruleId(record.key, form), rule]; } },
    [Symbol.iterator]() { return this.entries(); },
  });
  return { own, states, records: Object.freeze({ get: id => records.get(id), values: () => records.values(), get size() { return records.size; } }),
    promoted: Object.freeze({ values: () => promoted.values(), get size() { return promoted.size; } }) };
}
function* prepareFamily(family, data) {
  const foreign = data[`${family}Foreign`] ?? (yield* foreignTable(data[`${family}Buffer`], family === 'route'));
  const prior = new Map(), coarseIds = new Set();
  const preparedPrior = data.prepared ? yield* foreignTable(data[`${family}PriorBuffer`], family === 'route') : null;
  // Coarse aggregates exist even when there is no own record or explicit coarse row.
  for (const id of foreign.keys()) {
    prior.set(id, foreign.get(id));
    const at = id.lastIndexOf('|'); coarseIds.add(`${id.slice(0, at)}|any`);
    yield;
  }
  for (const id of coarseIds) {
    let value = foreign.get(id) ?? null;
    if (!value) {
      if (preparedPrior) value = preparedPrior.get(id) ?? null;
      else {
        const key = partsOf(id).key;
        value = families[family].aggregate(shapeFineKeys(key).map(fine => foreign.get(shapeKeyString(fine)) ?? null));
        freezeLearnerRead(value);
      }
    }
    prior.set(id, value); yield;
  }
  const packed = data[`${family}RecordsBuffer`];
  const records = new Map(), promoted = new Map();
  let states = data[`${family}States`] ?? learnerRuleStates();
  if (!learnerRulesOrdered(states)) {
    const ordered = learnerRuleStates();
    for (const [id, rule, ordinal] of learnerRuleEntries(states)) { ordered.setOrdered(id, rule, ordinal); yield; }
    states = ordered;
  }
  const supplied = packed ? pairs(unpackEntries(packed)) : data[`${family}Keys`];
  let count = 0;
  if (supplied) for (const [id, record] of supplied) {
    yield* freezeOwned(record.own);
    const parts = partsOf(id); if (!parts) continue;
    const names = {}, held = {}, ordinals = { ...record.stateOrdinals }; let stateCount = 0;
    for (const form of families[family].forms) if (record.states[form]) {
      const rule = record.states[form]; held[form] = Object.isFrozen(rule) ? rule : Object.freeze(rule); names[form] = rule.state; stateCount++;
    }
    const base = { key: parts.key, own: record.own, states: Object.freeze(held), stateNames: Object.freeze(names), stateOrdinals: Object.freeze(ordinals), stateCount };
    if (data.prepared) {
      // The worker merged these. Clone transit removed freezing; adoption owns and freezes the clone once.
      yield* freezeOwned(record.merged);
      yield* freezeOwned(record.coarse);
      records.set(id, Object.freeze({ ...base, merged: record.merged, coarse: record.coarse, masked: false, stale: false }));
    } else records.set(id, preparedRecord(family, id, base, foreign, prior));
    if (stateCount) promote(family, promoted, id, records.get(id));
    count += stateCount; yield;
  }
  else {
    for (const [id, own] of data[`${family}Own`] ?? []) {
      yield* freezeOwned(own);
      const record = learnerRecord(family, id, own, states);
      if (record) { records.set(id, preparedRecord(family, id, record, foreign, prior)); count += record.stateCount; promote(family, promoted, id, record); }
      yield;
    }
    for (const id of states.keys()) {
      const parts = families[family].ruleParts(id); if (!parts) continue;
      const key = shapeKeyString(parts.key); if (records.has(key)) continue;
      const record = learnerRecord(family, key, null, states);
      if (record) { records.set(key, preparedRecord(family, key, record, foreign, prior)); count += record.stateCount; promote(family, promoted, key, record); }
      yield;
    }
  }
  return { records, foreign, prior, count, promoted };
}
const empty = Object.freeze({ get: () => undefined, keys: () => [].values(), size: 0 });
function* prepare(data) {
  for (const value of [data.shapeForeign, data.routeForeign]) if (value && !foreignViews.has(value)) throw new TypeError('foreign snapshot ownership required');
  const shapeData = yield* prepareFamily('shape', data), routeData = yield* prepareFamily('route', data), acts = new Map();
  const gates = Object.freeze(Object.hasOwn(data, 'gateMinConfirmed')
    ? { minConfirmed: data.gateMinConfirmed, minSites: data.gateMinSites, minRate: data.gateMinRate } : { ...(data.gates ?? SHAPE_GATES) });
  shapeData.regional = new Map(); shapeData.across = new Map();
  for (const [id, record] of shapeData.records) { prepareRegional(shapeData, id, record, gates); yield; }
  for (const [id, value] of data.shapeActBuffer ? pairs(unpackEntries(data.shapeActBuffer)) : data.shapeAct ?? []) { acts.set(id, actRecord(value.n, value.lacking)); yield; }
  const counts = { shape: shapeData.count, route: routeData.count };
  const shape = familyView('shape', shapeData.records, counts, shapeData.promoted), route = familyView('route', routeData.records, counts, routeData.promoted);
  const shapeReads = learnerAssociationReaders(shapeData.records, shapeData.foreign, shapeData.prior);
  const routeReads = learnerAssociationReaders(routeData.records, routeData.foreign, routeData.prior);
  const view = Object.freeze({ gates, shapeRegional: readOnly(shapeData.regional), shapeAcross: readOnly(shapeData.across), shapeScanReady: data.ready === true, shapeLive: shape.own, shapeScanned: empty, shapeForeign: shapeData.foreign, shapeStates: shape.states, shapeKeys: shape.records,
    shapePromoted: shape.promoted, routeLive: route.own, routeScanned: empty, routeForeign: routeData.foreign, routeStates: route.states, routeKeys: route.records,
    routePromoted: route.promoted,
    shapeActLive: Object.freeze({ get: id => acts.get(id) }), shapeActScanned: empty,
    shapeMerged: shapeReads.merged, shapeCoarse: shapeReads.coarse, shapeStatesOf: shapeReads.states, shapePrior: id => shapeData.prior.get(id) ?? null,
    routeMerged: routeReads.merged, routeCoarse: routeReads.coarse, routeStatesOf: routeReads.states, routePrior: id => routeData.prior.get(id) ?? null });
  writers.set(view, { shape: shapeData, route: routeData, acts, counts, gates });
  return view;
}
/** Synchronous preparation belongs to the worker (and explicit callers), never a reply-path lookup. */
export function learnerSnapshot(data = {}) {
  const work = prepare(data); let step;
  do { step = work.next(); } while (!step.done);
  return step.value;
}
/** Owner adoption interleaves pending replies. The caller publishes the completed result in one assignment. */
export const prepareLearnerSnapshot = (data = {}) => prepareLearnerWork(prepare(data));
/** Worker output: prepared records plus transferable foreign tables, never thousands of cloned foreign rows. Packed,
 * every record and act crosses as a framed chunk of one transferred buffer: the owner's message task decodes nothing. */
export function learnerSnapshotData(view, { packed = false } = {}) {
  const writer = writers.get(view); if (!writer) throw new TypeError('learner snapshot required');
  const coarseOnly = data => new Map([...data.prior].filter(([id]) => id.endsWith('|any') && !data.foreign.get(id)));
  return { ready: view.shapeScanReady, prepared: true,
    gateMinConfirmed: writer.gates.minConfirmed, gateMinSites: writer.gates.minSites, gateMinRate: writer.gates.minRate,
    ...(packed ? { shapeRecordsBuffer: packEntries(writer.shape.records), routeRecordsBuffer: packEntries(writer.route.records),
      shapeActBuffer: packEntries(writer.acts, 256) } : { shapeKeys: writer.shape.records, routeKeys: writer.route.records, shapeAct: writer.acts }),
    shapeBuffer: packForeign(writer.shape.foreign), routeBuffer: packForeign(writer.route.foreign, true),
    shapePriorBuffer: packForeign(coarseOnly(writer.shape)), routePriorBuffer: packForeign(coarseOnly(writer.route), true) };
}
function replace(writer, family, id, record) {
  const data = writer[family], old = data.records.get(id);
  writer.counts[family] += (record?.stateCount ?? 0) - (old?.stateCount ?? 0);
  if (record) data.records.set(id, record); else data.records.delete(id);
  if ((record?.stateNames !== old?.stateNames || record?.stateOrdinals !== old?.stateOrdinals) && (record?.stateCount || old?.stateCount)) promote(family, data.promoted, id, record);
  if (family === 'shape' && (record?.stateNames !== old?.stateNames || record?.merged !== old?.merged || record?.coarse !== old?.coarse)) prepareRegional(data, id, record, writer.gates);
}
// An evicted key left with no own evidence keeps its states until judged, but no promoted name: it serves no
// eligibility (a promotion needs own evidence). The key's next publication restores the names from its states.
const unmasked = record => {
  const names = {}; for (const form in record.states) names[form] = record.states[form].state;
  return { states: record.states, stateNames: Object.freeze(names), stateOrdinals: record.stateOrdinals, stateCount: record.stateCount };
};
/** The owner's per-act path: one record assignment, shared unchanged state and no patch arrays. A judged key is no
 * longer stale; `keepStale` republishes one unjudged. */
export function learnerPatchKey(view, family, id, own, states, evaluated, unchangedStates = false, parsed = null, keepStale = false) {
  const data = writerOf(view)[family], previous = data.records.get(id), base = previous?.masked ? unmasked(previous) : previous;
  const parts = unchangedStates && previous ? null : partsOf(id, parsed); if (!parts && !previous) return;
  // Every key with a state has a record, so a key without one and without a transition has no state.
  const held = unchangedStates ? base ?? emptyState : statesFor(family, parts, states, base);
  replace(writerOf(view), family, id, preparedRecord(family, id, held, data.foreign, data.prior, evaluated, freezeOwn(own ?? null),
    previous?.key ?? parts.key, false, keepStale && previous?.stale === true));
}
/** An index eviction: the key's remaining evidence republished with its states, unjudged and marked stale (its next
 * judgment covers every form). */
export function learnerPatchEvicted(view, family, id, own, evaluated) {
  const writer = writerOf(view), data = writer[family], previous = data.records.get(id); if (!previous) return;
  let held = previous;
  if (!own && !previous.masked) for (const form in previous.stateNames) if (previous.stateNames[form] === 'promoted') {
    const names = {};
    for (const name in previous.stateNames) if (previous.stateNames[name] !== 'promoted') names[name] = previous.stateNames[name];
    held = { states: previous.states, stateNames: Object.freeze(names), stateOrdinals: previous.stateOrdinals, stateCount: previous.stateCount };
    break;
  }
  replace(writer, family, id, preparedRecord(family, id, held, data.foreign, data.prior, evaluated, freezeOwn(own ?? null),
    previous.key, previous.masked || held !== previous, true));
}
export function learnerPatchAct(view, id, record) {
  const writer = writerOf(view);
  if (record) writer.acts.set(id, record); else writer.acts.delete(id);
}
/** Compatibility for explicit batches; production acts use learnerPatchKey directly. */
export function learnerPatch(view, { shape = [], route = [], acts = [] } = {}) {
  const writer = writers.get(view); if (!writer) throw new TypeError('learner snapshot required');
  for (const [family, list] of [['shape', shape], ['route', route]]) for (const [id, record] of list) {
    const data = writer[family];
    replace(writer, family, id, preparedRecord(family, id, record, data.foreign, data.prior));
  }
  for (const [id, record] of acts) learnerPatchAct(view, id, record);
}

/** A worker answer's mutable rule states, decoded in bounded steps. Insertion order is kept: it is the eviction order. */
export function* learnerAnswerStates(data, family) {
  const packed = data[`${family}StatesBuffer`];
  const states = learnerRuleStates();
  const entries = packed ? unpackEntries(packed) : learnerRuleEntries(data[`${family}States`] ?? []);
  for (const [id, rule, ordinal] of entries) { states.setOrdered(id, rule, ordinal); yield; }
  return states;
}
/** Concurrent first promotions precede worker-only promotions, as an owner's acts followed by main's pass do.
 * Count changes do not invalidate this bounded rebuild: only insertion/deletion changes the owner's order revision. */
export function* learnerReorderStates(view, family, pending, current) {
  const revision = learnerRuleRevision(current), states = learnerRuleStates();
  for (const [id] of current) {
    if (pending.has(id)) states.setOrdered(id, pending.get(id), learnerRuleOrdinal(current, id));
    yield;
  }
  for (const [id, rule] of pending) { if (!states.has(id)) states.set(id, rule); yield; }
  while (states.size > 2 * SHAPE_INDEX_LIMIT * families[family].forms.length) { states.delete(states.keys().next().value); yield; }
  const writer = writerOf(view), data = writer[family];
  for (const [id, record] of data.records) {
    const held = statesFor(family, partsOf(id), states, record);
    if (held !== record) replace(writer, family, id, record.own || held.stateCount ? Object.freeze({ ...record, states: held.states,
      stateNames: held.stateNames, stateOrdinals: held.stateOrdinals, stateCount: held.stateCount }) : null);
    yield;
  }
  return { states, revision };
}
/** A worker answer's transitions, one decoded chunk per bounded step. */
export function* learnerAnswerTransitions(answer) {
  yield* answer.transitionsBuffer ? unpackEntries(answer.transitionsBuffer) : answer.transitions ?? [];
}

export function mergeLearnerOwn(live, scanned, merge) {
  const own = new Map(scanned);
  for (const [id, assoc] of live) own.set(id, merge(assoc, own.get(id) ?? null));
  return own;
}
export function mergeLearnerActs(live, scanned) {
  const acts = new Map(scanned);
  for (const [id, row] of live) { const old = acts.get(id); acts.set(id, { n: row.n + (old?.n ?? 0), lacking: row.lacking + (old?.lacking ?? 0) }); }
  return acts;
}
