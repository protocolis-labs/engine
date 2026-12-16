// CORPUS33 (second provisional [C023]): the hosted shared corpus. Many tenants feed one corpus through APC Cloud. What travels
// is the export of src/pure/shape-learner.mjs and src/pure/route-learner.mjs: closed tokens and counts, no site, no digest,
// beside the one installation id of SHARED_CORPUS_CONTRACT. A contribution REPLACES what that installation sent before (an
// export is cumulative, so a sum would count each round again); the prior an installation receives is every contribution but
// its own (its own rows, returned as foreign, would pad its own count gate). Account-lane rows never leave: `sharedOwnRows` is
// the one gate both export paths pass through. Plain JSON in and out; no I/O, no clock (JS today, Rust later). Golden vectors:
// tests/fixtures/corpus33-vectors.json.
import { SHAPE_CORPUS_SCHEMA, shapeCorpusTimestampValid, validateShapeCorpus } from './shape-learner.mjs';
import { ROUTE_CORPUS_SCHEMA, validateRouteCorpus } from './route-learner.mjs';

export const SHARED_CORPUS_SCHEMA = 'apc-shared-corpus.v1';
// What leaves, word for word as `apc failures corpus status` and the reader's help say it (core ruling (a), 5 Nov 2026). The
// client checks every body against sharedExchangeValid before the request that carries it (apc-corpus-client.mjs).
export const SHARED_CORPUS_CONTRACT = "Each sync is authenticated by your organisation's APC Cloud key. Its body carries closed-vocabulary shape and route rows with counts, plus one random installation id, made on this machine and derived from nothing, so that a later sync replaces this installation's earlier contribution instead of adding to it. No word, URL, site name, account identifier, page text or digest leaves.";
// One row's counts. Without a ceiling one tenant could overflow the merge and take the prior down for every tenant.
export const SHARED_COUNT_LIMIT = 1_000_000_000;
// A conservative bound for both encoded documents, including maximum-width counts and tokens.
export const SHARED_PRIOR_ROWS_PER_FAMILY = 12000;
export const SHARED_PRIOR_MAX_BYTES = 2 * SHARED_PRIOR_ROWS_PER_FAMILY * 256 + 4096;
export const SHARED_INSTALLATIONS_PER_ORG = 16;
export const SHARED_RETENTION_DAYS = 90;
// The hosted sessions of one organisation, as one installation (their log root is the organisation's).
export const SHARED_HOSTED_INSTALLATION = '0'.repeat(32);
// The prior under a log root, each file one whole snapshot, read beside the file imports at the log's pass.
export const SHARED_PRIOR_FILES = Object.freeze({ shape: 'cloud-shape-corpus.json', route: 'cloud-route-corpus.json' });
// The `at` a contributed doc carries on the wire: one fixed time, so nothing in a sync body varies but its rows and the
// installation id (the contract above). The service never reads a contribution's time; the prior carries its own.
export const SHARED_SENT_AT = '1970-01-01T00:00:00Z';

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const closed = (value, keys) => Object.keys(value).every(key => keys.includes(key));

export const sharedInstallationValid = value => typeof value === 'string' && /^[0-9a-f]{32}$/u.test(value);

const KEY_FIELDS = ['listed', 'region', 'near'], COUNT_FIELDS = ['confirmed', 'notObserved', 'unknown', 'n', 'sites'];
/** An export doc as a contribution or a prior carries it: the family's own validator, no imports, every count under the ceiling. */
function docValid(doc, validate, path) {
  const valid = validate(doc);
  if (!valid.ok) return { ok: false, path: `${path}${valid.path.slice(1)}` };
  if (doc.imports !== undefined) return { ok: false, path: `${path}.imports` };
  const seen = new Set();
  for (let i = 0; i < doc.rows.length; i++) {
    const row = doc.rows[i], key = [row.op, row.listed, row.region, row.near, row.formClass ?? row.route].join('|');
    // An omitted key field is refused, never read as 'unknown': one key, one row.
    const omitted = KEY_FIELDS.find(field => !Object.hasOwn(row, field));
    if (omitted) return { ok: false, path: `${path}.rows[${i}].${omitted}` };
    if (seen.has(key)) return { ok: false, path: `${path}.rows[${i}]` };
    seen.add(key);
  }
  const over = doc.rows.findIndex(row => row.n > SHARED_COUNT_LIMIT);
  return over >= 0 ? { ok: false, path: `${path}.rows[${over}].n` } : { ok: true };
}
/** One received prior doc of a family ('shape' or 'route'), as the exchange admitted it. */
export const sharedDocValid = (doc, family) => docValid(doc, family === 'route' ? validateRouteCorpus : validateShapeCorpus, '$');
/** Both docs, or neither (null: this installation is not contributing). */
function pairValid({ shape, route }) {
  if (shape === null && route === null) return { ok: true };
  const first = docValid(shape, validateShapeCorpus, '$.shape');
  return first.ok ? docValid(route, validateRouteCorpus, '$.route') : first;
}
/** The body of one exchange: which installation asks, and what it contributes. Nothing else may be in it, a tenant's name least of all. */
export function sharedExchangeValid(body) {
  if (!object(body) || !closed(body, ['schema', 'installation', 'shape', 'route'])) return { ok: false, path: '$' };
  if (body.schema !== SHARED_CORPUS_SCHEMA) return { ok: false, path: '$.schema' };
  if (!sharedInstallationValid(body.installation)) return { ok: false, path: '$.installation' };
  return pairValid({ shape: body.shape ?? null, route: body.route ?? null });
}
/** What the service answers, as the client checks it before writing a byte. */
export function sharedAnswerValid(answer) {
  if (!object(answer) || !closed(answer, ['schema', 'at', 'contributing', 'shape', 'route'])) return { ok: false, path: '$' };
  if (answer.schema !== SHARED_CORPUS_SCHEMA) return { ok: false, path: '$.schema' };
  if (!shapeCorpusTimestampValid(answer.at)) return { ok: false, path: '$.at' };
  if (typeof answer.contributing !== 'boolean') return { ok: false, path: '$.contributing' };
  if (answer.shape === null || answer.route === null) return { ok: false, path: answer.shape === null ? '$.shape' : '$.route' };
  for (const family of ['shape', 'route']) if (Array.isArray(answer[family]?.rows) && answer[family].rows.length > SHARED_PRIOR_ROWS_PER_FAMILY)
    return { ok: false, path: `$.${family}.rows` };
  return pairValid(answer);
}
/**
 * The prior for one installation: every contribution but `exclude`, summed per key as the importer sums (sites added as
 * distinct installations' counts, a figure no gate reads). `contributions`: `{ id, shape, route }`, in any order; an entry
 * that is not a valid pair is skipped, so one damaged file never costs the others their prior.
 */
// Fixed unsigned mixing, independent of locale and input order. Collision resolution uses a
// reversed token sequence, so equal-support selection does not privilege alphabetic prefixes.
const selectionRank = key => {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 16777619);
  return hash >>> 0;
};
const selectionOrder = (a, b) => selectionRank(a) - selectionRank(b) || [...a].reverse().join('').localeCompare([...b].reverse().join(''));

// Summed BigInt counts brought under the ceiling: outcome totals kept by largest remainder, sites never above confirmed.
function saturate(row) {
  const ceiling = BigInt(SHARED_COUNT_LIMIT);
  if (row.n > ceiling) {
    const fields = ['confirmed', 'notObserved', 'unknown'];
    const products = fields.map(field => row[field] * ceiling);
    const values = products.map(value => value / row.n);
    const remainder = Number(ceiling - values.reduce((a, b) => a + b, 0n));
    const order = fields.map((_, i) => i).sort((a, b) => {
      const x = products[a] % row.n, y = products[b] % row.n;
      return x === y ? a - b : x > y ? -1 : 1;
    });
    for (let i = 0; i < remainder; i++) values[order[i]]++;
    fields.forEach((field, i) => { row[field] = values[i]; });
    row.n = ceiling;
  }
  if (row.sites > row.confirmed) row.sites = row.confirmed;
  for (const field of COUNT_FIELDS) row[field] = Number(row[field]);
  return row;
}

export function sharedPrior(contributions, { exclude = null, at } = {}) {
  const maps = { shape: new Map(), route: new Map() };
  const schemas = { shape: null, route: null };
  for (const one of Array.isArray(contributions) ? contributions : []) {
    if (!object(one) || one.id === exclude || one.shape == null || one.route == null || !pairValid(one).ok) continue;
    for (const family of ['shape', 'route']) {
      if (schemas[family] === null || one[family].schema === `apc-${family}-corpus.v1`) schemas[family] = one[family].schema;
      for (const row of one[family].rows) {
        const key = [row.op, row.listed, row.region, row.near, row.formClass ?? row.route].join('|');
        let entry = maps[family].get(key);
        if (!entry) { entry = { row: { ...row, confirmed: 0n, notObserved: 0n, unknown: 0n, n: 0n, sites: 0n }, ids: new Set() }; maps[family].set(key, entry); }
        if (entry.ids.has(one.id)) continue;
        entry.ids.add(one.id);
        for (const field of ['confirmed', 'notObserved', 'unknown', 'n', 'sites']) entry.row[field] += BigInt(row[field]);
      }
    }
  }
  const make = (family, schema) => {
    const ops = new Map();
    for (const [key, entry] of maps[family]) {
      const row = saturate(entry.row);
      if (!ops.has(row.op)) ops.set(row.op, []);
      ops.get(row.op).push({ key, ...entry });
    }
    const groups = [...ops.entries()].sort(([a], [b]) => selectionOrder(a, b)).map(([, entries]) => entries.sort((a, b) => b.ids.size - a.ids.size || b.row.sites - a.row.sites || selectionOrder(a.key, b.key)));
    const rows = [];
    for (let i = 0; rows.length < SHARED_PRIOR_ROWS_PER_FAMILY; i++) {
      let found = false;
      for (const group of groups) if (group[i] && rows.length < SHARED_PRIOR_ROWS_PER_FAMILY) { rows.push(group[i].row); found = true; }
      if (!found) break;
    }
    rows.sort ( (a, b) => [a.op, a.listed, a.region, a.near, a.formClass ?? a.route].join('|').localeCompare([b.op, b.listed, b.region, b.near, b.formClass ?? b.route].join('|')) );
    return { schema, at, rows };
  };
  return { shape: make('shape', schemas.shape ?? SHAPE_CORPUS_SCHEMA), route: make('route', schemas.route ?? ROUTE_CORPUS_SCHEMA) };
}
/**
 * The docs a log folds as one prior (the file import and the received prior), one row per key and form. Rows of one key
 * are summed and saturated at the ceiling, so no repeat of a key, in one doc or across docs, folds past it. An import's
 * omitted key field reads as 'unknown', as the learner's own fold reads it. Null when no doc is valid.
 */
export function sharedFoldDoc(docs, family) {
  const validate = family === 'route' ? validateRouteCorpus : validateShapeCorpus, form = family === 'route' ? 'route' : 'formClass';
  const sums = new Map();
  let schema = null, at = null;
  for (const doc of Array.isArray(docs) ? docs : []) {
    if (!validate(doc).ok) continue;
    if (schema === null || doc.schema === `apc-${family}-corpus.v1`) schema = doc.schema;
    if (at === null || doc.at > at) at = doc.at;
    for (const row of doc.rows) {
      const keyed = { op: row.op, listed: row.listed ?? 'unknown', region: row.region ?? 'unknown', near: row.near ?? 'unknown', [form]: row[form] };
      const id = [keyed.op, keyed.listed, keyed.region, keyed.near, keyed[form]].join('|');
      let sum = sums.get(id);
      if (!sum) { sum = { ...keyed, confirmed: 0n, notObserved: 0n, unknown: 0n, n: 0n, sites: 0n }; sums.set(id, sum); }
      for (const field of COUNT_FIELDS) sum[field] += BigInt(row[field]);
    }
  }
  return schema === null ? null : { schema, at, rows: [...sums.values()].map(saturate) };
}
/**
 * The log rows that may leave this installation: the public lane's, on a site not known as an account site. A row's lane is
 * the writer's at the time; `accountSites` is what is known now, so a site that became an account site later takes its old
 * rows out too. Runs before any fold.
 */
export function sharedOwnRows(records, accountSites = []) {
  const account = new Set(accountSites);
  return (Array.isArray(records) ? records : []).filter(row => row?.op?.lane === 'chrome' && !account.has(row.where?.site));
}
