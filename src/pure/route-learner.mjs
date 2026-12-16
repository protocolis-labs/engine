// ACTUATE30 (PAIR29, draft C10 [C020]): learned actuation by shape. The act rows the failure log writes carry the route
// the click/check ladder took (the receipt's own `via`, kept as the row's `shape.via`, or the row's `recipe.used` when the
// ladder was handed a preference); this module folds them into SHAPE29's learner family keyed by
// `[op, control class, region, near]` (the row's observed role replaces its coarse listed token), per ROUTE instead of per predicate form: how often an act that went by that route settled
// confirmed, not observed or unknown under a read the confirm contract judged (C2: a predicate the agent named or
// chose, or the exact-control memory's re-read of one), and on how many of this installation's own distinct sites it
// confirmed. The SAME own-evidence gate, the same promotion and demotion (src/pure/shape-learner.mjs: `shapeGateMet`,
// `promotionState`, the unread run), the same content-free corpus (counts and distinct-site counts per key and route).
// A route is RANKED only when promoted: by own rate, the engine default first on a tie, then confirmations, then sites.
// The engine dispatches the top-ranked route only where the ladder can take it as a first choice (`ACT_ROUTE_PREFERABLE`)
// and only when it ranks above the default; otherwise nothing is preferred and the ladder runs as without the learner.
// Every judged read is the agent's own predicate (named, chosen, or the memory's re-read of one), never one the engine
// bound by shape, so a route the ranking dispatched is judged like any other: its confirmations, misses and unread reads
// count, and it stands down as any form does. Plain JSON in and out; no I/O, no clock (JS today, Rust later).
import { ACT_ROUTES, ACT_ROUTE_OPS, ACT_ROUTE_DEFAULT, ACT_ROUTE_PREFERABLE, actRouteUsed } from './act-record.mjs';
import { SHAPE_GATES, SHAPE_INDEX_LIMIT, SHAPE_SITES_LIMIT, SHAPE_NEAR_ANY, shapeKeyOf, shapeKeyString, shapeKeyFromString, shapeCoarseKey, shapeRowKey,
  shapeAssociationValid, shapeAssociationEmpty, foldShapeRow, foldShapeForeign, mergeShapeAssociations, shapeForeignCoarse, shapeFormStats, shapeGateMet,
  shapeIndexBounded, shapeRouteRuleId, shapeRouteRuleIdParts } from './shape-learner.mjs';

export const ROUTE_CORPUS_SCHEMA = 'apc-route-corpus.v1';
// Evidence is ranked within the semantic class the act row actually observed.
// The pre-act 'activation' token alone cannot promote every native control.
export const ROUTE_CONTROL_CLASSES = Object.freeze(['button', 'link', 'checkbox', 'radio']);
// The predicate sources whose settlement is route evidence: a read the agent named or chose from the engine's candidates,
// or the exact-control memory's re-read of one. A shape-bound read (`learned_shape`) is the engine's own guess of a form:
// its outcome says more of the form than of the route, so it is no route evidence either way.
export const ROUTE_SOURCES = Object.freeze(['named', 'enumerated', 'learned']);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const family = Object.freeze({ classes: ACT_ROUTES });

/** A route key: a shape key of an op whose ladder takes a preference (null otherwise). */
export function routeKeyOf(input = {}) {
  if (!object(input)) return null;
  const key = shapeKeyOf(input);
  return key && ACT_ROUTE_OPS.includes(key.op) && ROUTE_CONTROL_CLASSES.includes(key.listed) ? key : null;
}
/** The shape key a row is folded under for the route family (an act row of a route op, its tokens in the vocabularies). */
export function routeRowKey(row) {
  const key = shapeRowKey(row);
  return key && ROUTE_CONTROL_CLASSES.includes(row.shape.role) ? routeKeyOf({ ...key, listed: row.shape.role }) : null;
}
/**
 * The keys a row's route evidence folds under: its own, and, when that names a region, `unknown` as well. A route is chosen before
 * the act, when no region is known, so `unknown` is the one key that sees every outcome of a class: the rule there is never blind
 * to a miss, whatever region the miss came from, and it is exactly the key main keeps. A row with no route key folds nowhere.
 */
export function routeFoldKeys(row) {
  const key = routeRowKey(row);
  if (key === null) return [];
  return key.region === 'unknown' ? [key] : [key, routeKeyOf({ ...key, region: 'unknown' })];
}
/**
 * What a row says of a route: the route the receipt says delivered, and how the act settled under a read the confirm
 * contract judged — confirmed (not one that held before the act too, unless a change was part of it), not observed, or
 * unknown. Null when the row is no evidence: another op, no route of the ladder, derived only, a shape-bound read, a
 * row of an exploration.
 */
export function routeRowEvidence(row) {
  if (routeRowKey(row) === null) return null;
  const pairing = row.pairing;
  if (!object(pairing) || !ROUTE_SOURCES.includes(pairing.source) || pairing.context !== undefined) return null;
  const route = actRouteUsed(row);
  if (route === null) return null;
  const conditions = Array.isArray(pairing.conditions) ? pairing.conditions : [];
  if (pairing.settlement === 'confirmed') return pairing.heldBefore === true && !conditions.includes('change') ? null
    : { formClass: route, outcome: 'confirmed' };
  if (pairing.settlement === 'not_observed') return { formClass: route, outcome: 'notObserved' };
  if (pairing.settlement === 'unknown') return { formClass: route, outcome: 'unknown' };
  return null;
}
export const routeAssociationValid = assoc => shapeAssociationValid(assoc, ACT_ROUTES);
export const routeAssociationEmpty = shapeAssociationEmpty;
/** One act row folded into a route association (the association itself when the row is no route evidence). */
export function foldRouteRow(assoc, row, siteDigest = null, { sitesLimit = SHAPE_SITES_LIMIT, order = null, trusted = false } = {}) {
  return foldShapeRow(assoc, row, siteDigest, { sitesLimit, order, evidence: routeRowEvidence, classes: ACT_ROUTES, trusted });
}
/** Another installation's aggregate for one route folded in as foreign evidence (a prior: counts, a distinct-site count). */
export function foldRouteForeign(assoc, route, counts) {
  return foldShapeForeign(assoc, route, counts, { proposable: ACT_ROUTES, classes: ACT_ROUTES });
}
export function mergeRouteAssociations(a, b, { sitesLimit = SHAPE_SITES_LIMIT } = {}) {
  return mergeShapeAssociations(a, b, { sitesLimit, classes: ACT_ROUTES });
}
export function routeForeignCoarse(fines, coarseForeign = null) {
  return shapeForeignCoarse(fines, coarseForeign, family);
}
/** One route's evidence (shape-learner's stats: own and foreign, the own rate, the unread run), named `route`. */
export function routeStats(assoc, route) {
  const stats = shapeFormStats(assoc, route, family);
  if (!stats) return null;
  const { formClass, ...rest } = stats;
  return { route: formClass, ...rest };
}
/**
 * The routes of a shape, ranked: those promoted — by the states given, or, without states, by the gate alone — by own rate,
 * the engine default first on a tie, then confirmations, then sites, then the ladder's own order.
 */
export function rankRoutes(assoc, gates = SHAPE_GATES, { states = null } = {}) {
  if (!routeAssociationValid(assoc)) return [];
  const ranked = [];
  for (const route of ACT_ROUTES) {
    const stats = routeStats(assoc, route);
    if (!stats) continue;
    if (states ? states[route] === 'promoted' : shapeGateMet(stats, gates)) ranked.push(stats);
  }
  const rate = stats => (typeof stats.rate === 'number' ? stats.rate : -1);
  return ranked.sort((a, b) => rate(b) - rate(a) || (a.route === ACT_ROUTE_DEFAULT ? -1 : b.route === ACT_ROUTE_DEFAULT ? 1 : 0)
    || b.confirmed - a.confirmed || b.sites - a.sites || ACT_ROUTES.indexOf(a.route) - ACT_ROUTES.indexOf(b.route));
}
/**
 * The route to dispatch first, from a ranking: the highest-ranked route the ladder can take as a first choice, when it ranks
 * above the engine default; null otherwise (nothing promoted, the default first, or nothing the ladder can be asked for).
 */
export function routeChoice(ranked) {
  for (const stats of Array.isArray(ranked) ? ranked : []) {
    if (stats?.route === ACT_ROUTE_DEFAULT) return null;
    if (ACT_ROUTE_PREFERABLE.includes(stats?.route)) return stats;
  }
  return null;
}
/** Several keys' choices as one (the act's shape is known only in part before it): one route only where every ranking agrees. */
export function routeChoiceAgreed(choices) {
  const list = (Array.isArray(choices) ? choices : []).filter(Boolean);
  if (list.length === 0) return null;
  return list.every(choice => choice.route === list[0].route) ? list[0] : null;
}
export const routeRuleId = (key, route) => routeKeyOf(key) ? shapeRouteRuleId(key, route) : null;
export const routeRuleIdParts = id => {
  const parts = shapeRouteRuleIdParts(id);
  return parts && routeKeyOf(parts.key) ? parts : null;
};
/** The association's own aggregate per route (no digests: the distinct-site count), the rows of the shared route corpus. */
export function routeAggregate(key, assoc) {
  if (!routeKeyOf(key) || !routeAssociationValid(assoc)) return [];
  return Object.entries(assoc.forms).filter(([route]) => ACT_ROUTES.includes(route))
    .map(([route, form]) => ({ op: key.op, listed: key.listed, region: key.region, near: key.near, route, confirmed: form.confirmed, notObserved: form.notObserved, unknown: form.unknown, n: form.n, sites: form.sites.length }))
    .filter(row => row.n > 0);
}
/** Every act row folded into a route index (a Map of key string → association), fine and coarse keys, bounded to the newest keys. */
export function foldRouteRows(rows, siteDigestOf = () => null, { limit = SHAPE_INDEX_LIMIT, sitesLimit = SHAPE_SITES_LIMIT } = {}) {
  const index = new Map();
  for (const row of Array.isArray(rows) ? rows : []) {
    for (const key of routeFoldKeys(row)) for (const one of [key, shapeCoarseKey(key)]) {
      const id = shapeKeyString(one), before = index.get(id) ?? null;
      const next = foldRouteRow(before, row, row.where?.site ? siteDigestOf(row.where.site) : null, { sitesLimit });
      if (next === before) continue;
      index.delete(id); index.set(id, next);
    }
  }
  return shapeIndexBounded(index, limit);
}
const rowOrder = row => `${row.op}|${row.listed}|${row.region}|${row.near}|${row.route}`;
/**
 * The shared route corpus of an index: counts and distinct-site counts per shape key and route, sorted; no digest, no id,
 * no site. The coarse rows (`near: 'any'`) are the index's own coarse keys (each row folded there too: one site under
 * three near classes is one site), never a sum of the near classes.
 */
export function routeCorpusRows(index) {
  const rows = [];
  for (const [id, assoc] of index) {
    const key = shapeKeyFromString(id);
    if (routeKeyOf(key) === null) continue;
    rows.push(...routeAggregate(key, assoc));
  }
  return rows.sort((a, b) => rowOrder(a).localeCompare(rowOrder(b)));
}
const corpusRowValid = row => object(row) && routeKeyOf(row) !== null && ACT_ROUTES.includes(row.route)
  && ['confirmed', 'notObserved', 'unknown', 'n', 'sites'].every(key => count(row[key])) && row.confirmed + row.notObserved + row.unknown === row.n && row.sites <= row.confirmed
  && Object.keys(row).every(key => ['op', 'listed', 'region', 'near', 'route', 'confirmed', 'notObserved', 'unknown', 'n', 'sites'].includes(key));
const importDigest = value => typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value);
/** A route corpus file: the schema, a time, bounded rows of closed tokens and counts, and (stored only) the digests imported. */
export function validateRouteCorpus(doc, { maxRows = 65536, maxImports = 4096, shared = true } = {}) {
  if (!object(doc) || !(shared ? [ROUTE_CORPUS_SCHEMA, 'apc-route-corpus.v1', 'apc-route-corpus.v2'].includes(doc.schema) : doc.schema === ROUTE_CORPUS_SCHEMA)) return { ok: false, path: '$.schema' };
  if (!Object.keys(doc).every(key => ['schema', 'at', 'rows', 'imports'].includes(key))) return { ok: false, path: '$' };
  if (typeof doc.at !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(doc.at)) return { ok: false, path: '$.at' };
  if (!Array.isArray(doc.rows) || doc.rows.length > maxRows) return { ok: false, path: '$.rows' };
  for (let i = 0; i < doc.rows.length; i++) if (!corpusRowValid(doc.rows[i])) return { ok: false, path: `$.rows[${i}]` };
  if (doc.imports !== undefined && !(Array.isArray(doc.imports) && doc.imports.length <= maxImports && doc.imports.every(importDigest))) return { ok: false, path: '$.imports' };
  return { ok: true };
}
/** Two route corpora as one: the same key and route summed (sites added as distinct installations'); import digests kept. */
export function mergeRouteCorpora(a, b, { at, maxRows = 65536, maxImports = 4096, shared = true } = {}) {
  const merged = new Map(), imports = [];
  let schema = null;
  for (const doc of [a, b]) {
    if (!validateRouteCorpus(doc, { shared }).ok) continue;
    if (schema === null || doc.schema === 'apc-route-corpus.v1') schema = doc.schema;
    for (const digest of doc.imports ?? []) if (!imports.includes(digest)) imports.push(digest);
    for (const row of doc.rows) {
      const id = rowOrder(row), own = merged.get(id);
      if (!own) { merged.set(id, { ...row }); continue; }
      const combined = { ...own };
      for (const field of ['confirmed', 'notObserved', 'unknown', 'n', 'sites']) {
        combined[field] = own[field] + row[field];
        if (!Number.isSafeInteger(combined[field])) throw new Error('route corpus count overflow');
      }
      merged.set(id, combined);
    }
  }
  if (imports.length > maxImports) throw new Error('route corpus imports full');
  if (merged.size > maxRows) throw new Error('route corpus rows full');
  const rows = [...merged.values()].sort((x, y) => rowOrder(x).localeCompare(rowOrder(y)));
  return { schema: schema ?? ROUTE_CORPUS_SCHEMA, at, rows, ...(imports.length ? { imports } : {}) };
}
/** A route corpus folded into an index of foreign evidence (a fresh Map keyed as the live index is). */
export function foldRouteCorpus(doc, { shared = true, limit = shared ? Infinity : SHAPE_INDEX_LIMIT } = {}) {
  const index = new Map();
  if (!validateRouteCorpus(doc, { shared }).ok) return index;
  for (const row of doc.rows) {
    const id = shapeKeyString(routeKeyOf(row));
    if (shared && !index.has(id) && index.size >= limit) continue;
    index.set(id, foldRouteForeign(index.get(id) ?? null, row.route, row));
    if (!shared && index.size > limit) break; // Both switches off retain main's insert-then-stop boundary.
  }
  return index;
}
export { SHAPE_NEAR_ANY as ROUTE_NEAR_ANY };
