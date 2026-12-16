import { declaredCapability } from './apc-capability-profile.mjs';
import { expandedAgentCapability, FAMILY_POLICY_FAMILIES } from './apc-agent-family-taxonomy.mjs';
import { declarationAdmitted } from './apc-lever-policy.mjs';

// E selects existing public policies; it does not copy their calibrated values,
// replace their explicit overrides, or grant execution/verification authority.
// External rows are CONFIGURATION ONLY in E. The owner has no affirmative proof
// distinguishing an external driver from markerless fixed-mode native callers;
// apc-capability-session therefore does not consume this table. Its existing
// settle/reply policy remains byte-identical. A future external consumer must
// establish origin independently before using the pure selection below.
export const LEGACY_FAMILY_POLICY_REFERENCES = Object.freeze({
  modelRules: 'apc-capability-model-rules.mjs#MODEL_RULES',
  settle: 'pure/gearbox.mjs#gearSettle',
  navigationSettle: 'pure/gearbox.mjs#gearSettleSite',
  replyShape: 'pure/adaptive-reply.mjs#adaptiveReply',
  effortRecommendation: 'pure/gearbox.mjs#gearAgentEffort',
  nativeEffort: 'apc-agent-effort.mjs#createAgentEffortRouter',
});

const families = new Set(FAMILY_POLICY_FAMILIES);
const classes = new Set(['strong', 'standard', 'light', 'unknown']);
const enums = {
  native: Object.freeze({
    finishCorrection: 'boolean', opening: ['look', 'read60'], observe: ['off', 'request'],
    // ADAPTIVE8NOV: rows apply to Standard-start native runs; true also carries this row onto an Auto/lean hand-back.
    handback: 'boolean',
    // HANDBACKTIER36 D1: the model tier of a resumed Auto hand-back; inherit (default) keeps the declared model.
    handbackTier: ['inherit', 'fast'],
    effort: ['auto', 'legacy', 'default', 'low', 'medium', 'high', 'xhigh'],
    reasoningEcho: ['off', 'preserve'], xaiEffort: ['legacy', 'documented'],
    // SOLSTART (0.10.1): where reasoning mode auto starts (the router's `base`); mode stays auto. Never read under a fixed level.
    autoBase: ['low', 'default'],
  }),
  external: Object.freeze({
    settleWaits: ['inherit', 'on', 'off'], replyClass: ['inherit', 'strong', 'standard', 'light', 'unknown'],
  }),
};
// POLICYLANES36 L1: a hand-back's own lane, the native keys that mean something on a hand-back (same enums). Resolution on a
// hand-back stage: base, then native when native.handback is true, then this lane key by key, then the environment.
enums.handback = Object.freeze(Object.fromEntries(['finishCorrection', 'opening', 'observe', 'effort', 'reasoningEcho', 'xaiEffort',
  'handbackTier', 'autoBase'].map(key => [key, enums.native[key]])));
Object.freeze(enums);
const LANES = Object.freeze(['native', 'external', 'handback']);
const laneValues = (mode, lane) => {
  if (!closed(lane, Object.keys(enums[mode]))) return null;
  const values = {};
  for (const [key, value] of Object.entries(lane)) {
    const rule = enums[mode][key];
    if (rule === 'boolean' ? typeof value !== 'boolean' : !rule.includes(value)) return null;
    values[key] = value;
  }
  return Object.freeze(values);
};
const empty = Object.freeze({});
export const EMPTY_FAMILY_POLICY_TABLE = Object.freeze({ families: empty, classes: empty });
const parsedTables = new WeakSet([EMPTY_FAMILY_POLICY_TABLE]);
const inactive = Object.freeze({ values: empty, receipt: null, active: false });
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.getPrototypeOf(value) === Object.prototype;
const closed = (value, keys) => record(value) && Object.keys(value).every(key => keys.includes(key));

// Configuration is bounded JSON, never executable or page-controlled metadata.
// Malformed/unknown input abstains as a whole; no partly accepted ON configuration.
export function parseFamilyPolicyTable(raw) {
  if (raw === undefined || raw === null || raw === '') return EMPTY_FAMILY_POLICY_TABLE;
  if (typeof raw !== 'string' || raw.length > 16_384) return EMPTY_FAMILY_POLICY_TABLE;
  try {
    const input = JSON.parse(raw);
    if (!closed(input, ['families', 'classes', 'patterns'])) return EMPTY_FAMILY_POLICY_TABLE;
    const table = { families: {}, classes: {} };
    for (const group of ['families', 'classes']) {
      const rows = Object.hasOwn(input, group) ? input[group] : {};
      if (!record(rows)) return EMPTY_FAMILY_POLICY_TABLE;
      const allowed = group === 'families' ? families : classes;
      for (const [name, row] of Object.entries(rows)) {
        if (!allowed.has(name) || !closed(row, LANES)) return EMPTY_FAMILY_POLICY_TABLE;
        const next = {};
        for (const mode of LANES) {
          if (!Object.hasOwn(row, mode)) continue;
          const values = laneValues(mode, row[mode]);
          if (!values) return EMPTY_FAMILY_POLICY_TABLE;
          next[mode] = values;
        }
        table[group][name] = Object.freeze(next);
      }
      Object.freeze(table[group]);
    }
    if (Object.hasOwn(input, 'patterns')) {
      if (!Array.isArray(input.patterns) || input.patterns.length > 32) return EMPTY_FAMILY_POLICY_TABLE;
      const seen = new Set(), patterns = [];
      for (const row of input.patterns) {
        if (!closed(row, ['model', 'native', 'handback']) || typeof row.model !== 'string'
          || row.model.length > 256 || !/^[a-z][a-z0-9._:/-]{2,254}\*?$/u.test(row.model)
          || seen.has(row.model) || !(Object.hasOwn(row, 'native') || Object.hasOwn(row, 'handback'))) return EMPTY_FAMILY_POLICY_TABLE;
        const next = { model: row.model };
        for (const mode of ['native', 'handback']) {
          if (!Object.hasOwn(row, mode)) continue;
          const values = laneValues(mode, row[mode]);
          if (!values) return EMPTY_FAMILY_POLICY_TABLE;
          next[mode] = values;
        }
        seen.add(row.model); patterns.push(Object.freeze(next));
      }
      table.patterns = Object.freeze(patterns);
    }
    if (!Object.keys(table.families).length && !Object.keys(table.classes).length && !table.patterns?.length) return EMPTY_FAMILY_POLICY_TABLE;
    Object.freeze(table); parsedTables.add(table); return table;
  } catch { return EMPTY_FAMILY_POLICY_TABLE; }
}

// Product defaults selected by the 9 Nov confirmation decision. Sonnet and
// all unselected families retain the regular path; explicit overrides still win.
// XAIEFFORT36 (10 Nov, EFFORT1: Adaptive 16.4 s -> 10.1 s per task at the same completion): grok's xaiEffort 'documented' in its
// native lane and its handback lane, so route kind xai sends xAI's own reasoning_effort as route kind openrouter always sent its
// own. The key acts only on route kind xai and exact ids; APC_AGENT_XAI_EFFORT=legacy still turns it off for a run.
export const DEFAULT_POLICY_SELECTION = Object.freeze({ glmOpening: 'read60', grokOpening: 'read60', sonnetOpening: null, grokXaiEffort: 'documented' });

export function createDefaultFamilyPolicyTable({ glmOpening = null, grokOpening = null, sonnetOpening = null, grokXaiEffort = null } = {}) {
  if (![null, 'look', 'read60'].includes(glmOpening) || ![null, 'look', 'read60'].includes(grokOpening)
    || ![null, 'look'].includes(sonnetOpening) || ![null, 'documented'].includes(grokXaiEffort))
    throw new TypeError('invalid_default_family_policy_selection');
  return parseFamilyPolicyTable(JSON.stringify({
    families: {
      ...(glmOpening === null ? {} : { glm: { native: { finishCorrection: true, opening: glmOpening } } }),
      ...(grokOpening === null && grokXaiEffort === null ? {} : { grok: {
        native: { ...(grokOpening === null ? {} : { finishCorrection: true, opening: grokOpening }), ...(grokXaiEffort === null ? {} : { xaiEffort: grokXaiEffort }) },
        ...(grokXaiEffort === null ? {} : { handback: { xaiEffort: grokXaiEffort } }) } }),
    },
    patterns: [
      { model: 'claude-opus-*', native: { finishCorrection: true, opening: 'read60' } },
      ...(sonnetOpening === null ? [] : [{ model: 'claude-sonnet-*', native: { finishCorrection: true, opening: sonnetOpening } }]),
      // SOLSTART (0.10.1; Frontier short, 40 runs an arm, 12 Nov): at low Sol skipped the finish call (auto 37/40); default 40/40,
      // correction on 40/40. Mode stays auto, so the complex-task gate stays on. The exact id only: the gpt family is shared.
      { model: 'gpt-6.1-sol', native: { finishCorrection: true, autoBase: 'default' } },
    ],
  }));
}

export const DEFAULT_FAMILY_POLICY_TABLE = createDefaultFamilyPolicyTable(DEFAULT_POLICY_SELECTION);

// Only an absent override selects product defaults. Explicit empty, invalid, or
// unknown configuration retains the existing whole-table abstention contract.
export function configuredFamilyPolicyTable(raw) {
  return raw === undefined ? DEFAULT_FAMILY_POLICY_TABLE : parseFamilyPolicyTable(raw);
}

export function resolveFamilyPolicy({ table = EMPTY_FAMILY_POLICY_TABLE, model, profile, mode = 'native' } = {}) {
  if (!parsedTables.has(table) || table === EMPTY_FAMILY_POLICY_TABLE || !Object.hasOwn(enums, mode)) return inactive;
  let identity;
  if (mode === 'external') {
    if (!declarationAdmitted(profile) || profile.downgrade || profile.boundBy !== profile.provenance) return inactive;
    identity = declaredCapability(profile.model);
    // Use only an internally consistent admitted snapshot. Inferred/inherited
    // identity and a raw self-report cannot become an external policy authority.
    if (!identity || identity.family !== profile.family || identity.class !== profile.declaredClass) return inactive;
  } else identity = expandedAgentCapability(model);
  if (!identity || !families.has(identity.family) || !classes.has(identity.class)) return inactive;
  const classValues = table.classes[identity.class]?.[mode] ?? empty;
  const familyValues = table.families[identity.family]?.[mode] ?? empty;
  const patterns = mode !== 'external' ? (table.patterns ?? []).filter(row => Object.hasOwn(row, mode)).filter(row => row.model.endsWith('*')
    ? identity.model.startsWith(row.model.slice(0, -1)) : identity.model === row.model)
    .sort((a, b) => a.model.replace(/\*$/u, '').length - b.model.replace(/\*$/u, '').length
      || Number(b.model.endsWith('*')) - Number(a.model.endsWith('*'))) : [];
  const patternValues = Object.assign({}, ...patterns.map(row => row[mode]));
  const values = Object.freeze({ ...classValues, ...familyValues, ...patternValues });
  if (!Object.keys(values).length) return inactive;
  const rows = [];
  if (Object.keys(classValues).some(key => !Object.hasOwn(familyValues, key) && !Object.hasOwn(patternValues, key))) rows.push(`class:${identity.class}`);
  if (Object.keys(familyValues).some(key => !Object.hasOwn(patternValues, key))) rows.push(`family:${identity.family}`);
  for (const [i, pattern] of patterns.entries()) {
    if (Object.keys(pattern[mode]).some(key => !patterns.slice(i + 1).some(row => Object.hasOwn(row[mode], key))))
      rows.push(`model:${pattern.model}`);
  }
  const source = [...new Set([...rows].reverse().map(row => row.split(':')[0]))].join('+');
  return Object.freeze({ values, active: true,
    receipt: Object.freeze({ family: identity.family, class: identity.class, source, rows: Object.freeze(rows) }) });
}
