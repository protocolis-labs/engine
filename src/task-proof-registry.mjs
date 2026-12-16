import { createHash } from 'node:crypto';

// PROOF-SPEC REGISTRY. The shipped registry lists only the families that passed
// their gates, each with the version and fixtures digest it passed under. A family
// that has not passed is absent: there is no disabled entry, no setter, no settings
// reader and no environment flag. Withdrawing a family after a confirmed false
// certificate is a release that removes its line below.
const freeze = value => {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
};

// Rule data, not a registry: the family shapes the proof rules know how to judge.
// A definition lists nothing as shipped and certifies nothing by itself.
export const TASK_PROOF_FAMILY_DEFINITIONS = freeze({
  'F-A': {
    shape: 'prescribed site search + FIRST(N) of a stated kind',
    allowedObligations: ['ORIGIN', 'QUERY', 'TYPE', 'FIRST', 'ATTR', 'WINDOW', 'FILTER'],
    requiredGuards: ['L1', 'L2', 'L3', 'L4', 'L5', 'CLOSED'],
    freshnessRoutes: ['F-RESPONSE', 'F-DOC'],
  },
  'F-B': {
    shape: 'dated calendar/listings in named SECTION + ATLEAST(N) or ALL + upcoming event window',
    allowedObligations: ['ORIGIN', 'SECTION', 'TYPE', 'ATLEAST', 'ALL', 'WINDOW', 'ATTR'],
    // TDW2 r2 (lane C, director ruling): L2 is listed because the terminal enforces it on every list
    // family. A failed logical start is a failed consumed fact of CLOSED and of the selection
    // obligation, so an F-B page without a logical-start witness never certified; the entry now says so.
    requiredGuards: ['L1', 'L2', 'L3', 'L4', 'L5', 'CLOSED'],
    freshnessRoutes: ['F-DOC'],
  },
  'F-C': {
    shape: 'ENTITY + two dated form fields + exact-label attribute with basis',
    allowedObligations: ['ORIGIN', 'ENTITY', 'DATEFIELD', 'ATTR', 'ANY'],
    requiredGuards: ['CLOSED'],
    freshnessRoutes: ['F-DOC', 'F-RESPONSE'],
  },
});
// Every rule the terminal can name. A registry lists the ones its families use.
export const TASK_PROOF_RULE_IDS = freeze([
  'O-FILTER', 'O-RANGE', 'O-DATEFIELD', 'O-COUNTFIELD', 'O-LOCATION', 'O-SORT',
  'O-PICK', 'O-FIRST', 'O-ATLEAST', 'O-ANY', 'O-ALL', 'O-ATTR', 'O-WINDOW',
  'O-QUERY', 'O-SECTION', 'O-TYPE', 'O-ENTITY', 'O-ORIGIN', 'O-PHONE',
  'F-INPUT', 'F-FACTS', 'F-KEYS', 'F-ELIGIBLE', 'F-RESPONSE-A', 'F-RESPONSE-B',
  'F-RESPONSE-C', 'F-RESPONSE-D', 'F-RESPONSE', 'F-DOC', 'F-MEMBERS',
  'L1', 'L2', 'L3', 'L4', 'L5', 'CLOSED', 'C-SUBMISSION', 'C-SHADOW',
  'ROW', 'PRESENTATION', 'CURRENT', 'REVISION', 'PRE-GATE', 'BUDGET',
  'TERMINAL', 'BINDING', 'ANCHOR', 'REGISTRY', 'HELPERS',
]);
// The terminal evaluates these for every family (the list guards refuse a list family through
// their consumed facts whether or not a family names them).
const EVERY_FAMILY = ['L1', 'L2', 'L3', 'L4', 'L5', 'CLOSED', 'C-SUBMISSION', 'C-SHADOW', 'ROW', 'PRESENTATION', 'CURRENT',
  'REVISION', 'PRE-GATE', 'BUDGET', 'TERMINAL', 'BINDING', 'ANCHOR', 'REGISTRY', 'HELPERS', 'F-INPUT', 'F-FACTS', 'F-KEYS'];
const ROUTE_RULES = {
  'F-RESPONSE': ['F-ELIGIBLE', 'F-RESPONSE-A', 'F-RESPONSE-B', 'F-RESPONSE-C', 'F-RESPONSE-D', 'F-RESPONSE'],
  'F-DOC': ['F-DOC'], 'F-MEMBERS': ['F-MEMBERS'],
};

/** The definition of a family the rules know, listed in a registry or not. */
export function taskProofFamilyDefinition(id) {
  return typeof id === 'string' && Object.hasOwn(TASK_PROOF_FAMILY_DEFINITIONS, id) ? TASK_PROOF_FAMILY_DEFINITIONS[id] : null;
}

/** The rules a family's certificate depends on: its obligations, the guards the terminal
 * evaluates for every family, and its freshness routes. */
export function taskProofFamilyRules(id) {
  const definition = taskProofFamilyDefinition(id);
  if (!definition) return null;
  const used = new Set([...definition.allowedObligations.map(kind => `O-${kind}`), ...EVERY_FAMILY,
    ...definition.freshnessRoutes.flatMap(route => ROUTE_RULES[route] ?? [])]);
  return TASK_PROOF_RULE_IDS.filter(rule => used.has(rule));
}

/** A registry that lists exactly the given families: [id, {version, fixturesDigest, freshness?}].
 * Every listed family and every rule it uses is on; nothing else is present. */
export function taskProofRegistryOf(entries) {
  if (!Array.isArray(entries)) throw new TypeError('A registry is built from a list of family entries');
  const families = {}, rules = {};
  for (const entry of entries) {
    const [id, receipt] = Array.isArray(entry) ? entry : [];
    if (!taskProofFamilyDefinition(id) || Object.hasOwn(families, id)) throw new TypeError('A registry lists each known family at most once');
    const { version, fixturesDigest, freshness, ...other } = receipt ?? {};
    if (typeof version !== 'string' || !version || typeof fixturesDigest !== 'string' || !fixturesDigest || Object.keys(other).length
      || (freshness !== undefined && (!freshness || typeof freshness !== 'object' || Array.isArray(freshness)))) {
      throw new TypeError('A listed family states the version and fixtures digest it passed under');
    }
    families[id] = { id, version, enabled: true, fixturesDigest, ...structuredClone(TASK_PROOF_FAMILY_DEFINITIONS[id]),
      ...(freshness === undefined ? {} : { freshness: structuredClone(freshness) }) };
    for (const rule of taskProofFamilyRules(id)) {
      rules[rule] ??= { id: rule, version, enabled: true, fixturesDigest, families: [] };
      rules[rule].families.push(id);
    }
  }
  return freeze({
    schema: 'apc-task-proof-registry.v1',
    families,
    rules,
    globalFloor: { correctDevelopmentTasks: 3, distinctFamilies: 2 },
    listingConditions: [
      'R0a two-rater signatures and all corpus row labels frozen',
      'G0/G1/G2/G3/G5/G9/G10 passed',
      'G4 zero confirmed false in each source',
      'G6/G7 behaviour and harm gates passed',
      'G8 global floor and measured share passed',
      'at least 3 designed positives per family on Chromium; Firefox abstains',
      'freshness/closure observability and attribution limitations excluded or structurally resolved',
      'at least 30 certificates per family on at least 20 distinct sites',
    ],
    onFalseCase: 'a release removes the family line; an installed build keeps the family until it is replaced; there is no runtime off switch',
  });
}

// WHICH FAMILIES SHIP. One line per family that passed its gates:
//   ['<family id>', { version: '<taskProofVersion of the proof modules>', fixturesDigest: '<sha-256 of its fixtures>' }],
// CORE r2b lists F-A alone. CERT r2: its receipt is the one of this tree's proof modules (the gated
// measurement, its admission, the in-page reader and the closed-root inventory included) and fixtures.
// CERT r3: regenerated for frame elements stated as facts and the frame tree's address with its fragment.
// CERT r4: regenerated for the certificate's time budgets and ceiling, the user-agent root rule and the reader's caps set from real pages.
// CERT r5: regenerated for the reader's list phase read in one pass (the same projection, byte for byte) and its equivalence fixture;
// again on main 6d026a3bb for the certificate member under the owner's typed-value scrub (withheld, never shown).
// CERT r6: regenerated for the private audit record under the same scrub (written masked; a masked record is a refused finish's).
// Done-feature director (10 Oct, after CORE-3): regenerated for the NOT VERIFIED row cap of seven (task-reply-codec).
// CERT r7: regenerated for the stage word of a finish whose certificate could not be attempted (the measurement, the host and the
// terminal state it; no proof rule, gate or reader changed) and its fixtures.
// CORE-3: regenerated for the title node of a list member by the four tiers of DR-77 (the in-page reader), the tier's coherence
// at the read boundary (the producer adapter), the bound on a NOT VERIFIED member (the terminal), and their fixtures.
// GREEN (10 Oct): regenerated for task-done's engaged() (a host that bound a task keeps its report history after a release;
// no proof rule, gate or reader changed).
// GREEN (10 Oct): regenerated for the access-lint repair (the native-frame prepass reads frame shape through the fact
// view, unrelatedFrameRequest qualifies its projection); verdicts unchanged.
// CORE-4: regenerated for rule R and the unrelated-list rule (reader, adapter, core), the engine's own observation for QUERY,
// L1 and CLOSED (ruling B), the host's address-leaf claim, and their fixtures; again after merging main e9d5f4394 and 211ab3408, and mff/cert-reader-caps 0ca3e6ef7; then the TYPE, L2 and title-value rulings,
// the director's rulings of 11 Oct (freshness prefix, roles, organic marks, display, A to E), and the merge of main a5c90af45.
const SHIPPED_FAMILIES = [
// IMAGE27 (27 Oct 2026): re-signed — src/pure/agent-state-ops.mjs (a proof module) lists image among the watch ops.
['F-A', { version: '09be75bbbd62f8a6a87862a1f14171b6ad3755066ea4fd35d9537500a5f386a8', fixturesDigest: '1719233dee37fa3a3c406d99f3de34eff3281d16c8a8743b008fdd74732e7c7b' }],
];

export const TASK_PROOF_REGISTRY = taskProofRegistryOf(SHIPPED_FAMILIES);

function lookup(id, group, registry) {
  if (typeof id !== 'string' || !(group === 'families' ? taskProofFamilyDefinition(id) : TASK_PROOF_RULE_IDS.includes(id))) return null;
  try {
    const map = registry?.[group];
    if (!map || !Object.hasOwn(map, id)) return null;
    const item = map[id];
    return item && item.id === id && typeof item.enabled === 'boolean' ? item : null;
  } catch {
    return null;
  }
}

// A registry other than the shipped one is an explicit argument of a proof fixture
// or of ports a test constructs. No shipped caller passes one.
export function taskProofFamily(id, registry = TASK_PROOF_REGISTRY) {
  return lookup(id, 'families', registry);
}

export function taskProofRule(id, registry = TASK_PROOF_REGISTRY) {
  return lookup(id, 'rules', registry);
}

// A review tool supplies the complete module-byte manifest plus frozen spec and
// vocabulary digests. Computing a version lists nothing in a registry.
export function taskProofVersion({ modules, specDigests } = {}) {
  const pairs = value => {
    if (!value || typeof value !== 'object' || Array.isArray(value) || !Object.keys(value).length) {
      throw new TypeError('A nonempty named manifest is required');
    }
    return Object.keys(value).sort().map(key => {
      if (!key || typeof value[key] !== 'string') throw new TypeError('Manifest values must be strings');
      return [key, value[key]];
    });
  };
  const sources = pairs(modules);
  const digests = pairs(specDigests);
  if (digests.some(([, digest]) => !/^[a-f0-9]{64}$/u.test(digest))) {
    throw new TypeError('Spec digests must be lowercase SHA-256 values');
  }
  return createHash('sha256').update(JSON.stringify({ schema: 'apc-task-proof-version.v1',
    modules: sources, specDigests: digests })).digest('hex');
}
