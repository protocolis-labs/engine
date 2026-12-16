import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { goalContractDigest, validateGoalContract } from './goal-contract.mjs';
import {
  CONTEXT_GRAPH_SCHEMA,
  CONTEXT_GRAPH_READBACK_SCHEMA,
  validateContextGraph,
} from './semantic-controller-contracts.mjs';

export const RENDERED_STATE_OBSERVATION_SCHEMA = 'apc-rendered-state-observation.v1';
export const RENDERED_STATE_READBACK_OBSERVATION_SCHEMA = 'apc-rendered-state-observation.v2';

export const RENDERED_STATE_LIMITS = Object.freeze({
  maximumContexts: 16,
  maximumTargets: 128,
  maximumDeltas: 64,
  maximumSemanticTokens: 64,
  maximumTextCharacters: 2_048,
  maximumUrlCharacters: 4_096,
  maximumReadbackFacts: 128,
});

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const ROLES = new Set([
  'button', 'checkbox', 'combobox', 'dialog', 'document', 'form', 'gridcell',
  'heading', 'link', 'listbox', 'menuitem', 'option', 'radio', 'row',
  'searchbox', 'switch', 'tab', 'textbox', 'treeitem', 'unknown',
]);
const INTERACTIVE_ROLES = new Set([
  'button', 'checkbox', 'combobox', 'link', 'menuitem', 'option', 'radio',
  'searchbox', 'switch', 'tab', 'textbox', 'treeitem',
]);
const TARGET_STATES = new Set([
  'checked', 'disabled', 'editable', 'enabled', 'expanded', 'focusable',
  'inert', 'pressed', 'readonly', 'required', 'selected', 'visible',
]);
const RELATION_CLASSES = new Set([
  'ancestor_context', 'described_by', 'form_owner', 'labelled_by', 'same_group',
  'same_row',
]);
const GEOMETRY_CLASSES = new Set([
  'dialog', 'document', 'fixed_overlay', 'inline', 'offscreen', 'virtualized',
]);
const VISIBILITY_CLASSES = new Set(['hidden', 'partially_visible', 'visible']);
const OCCLUSION_CLASSES = new Set(['clear', 'occluded', 'unknown']);
const EFFECT_HINTS = new Set([
  'authentication', 'read', 'reversible', 'consequential', 'unknown',
]);
const FORM_BEHAVIOR_CLASSES = new Set([
  'explicit_submit_only', 'no_implicit_effect', 'on_change_effect',
  'autosave_effect', 'unknown',
]);
const NETWORK_EFFECT_CLASSES = new Set([
  'authentication', 'consequential', 'none', 'read', 'reversible', 'unknown',
]);
const SEMANTIC_CONTROL_CLASSES = new Set([
  'file_input', 'form_control', 'generic', 'navigation_control', 'none',
]);
const DELTA_KINDS = new Set([
  'context_attached', 'context_detached', 'document_changed', 'hydrated',
  'same_document_history', 'target_set_changed', 'runtime_state_changed',
]);
const PENDING_NAVIGATION_CLASSES = new Set([
  'cross_origin_pending', 'new_document', 'none', 'same_document',
]);
const NO_AUTH_READ_SUBGOALS = new Set(['fill', 'inspect', 'navigate', 'read', 'select']);

export class RenderedStateContextGraphError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'RenderedStateContextGraphError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new RenderedStateContextGraphError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function compareCodeUnits(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('rendered_state_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function checkedBuildInput(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('rendered_state_shape_invalid', 'rendered-state build input has an invalid fixed shape');
  }
  try {
    canonicalJson(value);
  } catch {
    fail('rendered_state_canonical_invalid',
      'rendered-state build input must be strict plain canonical JSON');
  }
  exactKeys(value, ['goalContract', 'observation'], 'rendered-state build input');
  return value;
}

function checkedId(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    fail('rendered_state_identifier_invalid', `${field} must be a bounded identifier`);
  }
  return value;
}

function checkedSha256(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('rendered_state_commitment_invalid', `${field} must be a lowercase SHA-256 commitment`);
  }
  return value;
}

function checkedInteger(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('rendered_state_bound_invalid', `${field} is outside its fixed integer bound`);
  }
  return value;
}

function checkedText(value, field, {
  nullable = false,
  maximum = null,
  normalizeWhitespace = false,
  semanticText = false,
} = {}) {
  if (nullable && value === null) return null;
  const limit = maximum ?? RENDERED_STATE_LIMITS.maximumTextCharacters;
  if (typeof value !== 'string') {
    fail('rendered_state_text_invalid', `${field} must be nonempty bounded text`);
  }
  let normalized = value.normalize('NFC');
  if (semanticText) {
    normalized = normalized.replace(/[\u00ad\u180e\u200b\u2060\ufeff]/gu, '');
  }
  if (normalizeWhitespace) normalized = normalized.replace(/\s+/gu, ' ').trim();
  const disallowedFormat = semanticText
    ? [...normalized].some(character => (
      /\p{Cf}/u.test(character) && character !== '\u200c' && character !== '\u200d'
    ))
    : /\p{Cf}/u.test(normalized);
  if (normalized.length < 1 || normalized.length > limit
    || /\p{Cc}/u.test(normalized) || disallowedFormat) {
    fail('rendered_state_text_invalid', `${field} must be nonempty bounded text`);
  }
  return normalized;
}

function checkedVocabulary(value, allowed, field) {
  if (typeof value !== 'string' || !allowed.has(value)) {
    fail('rendered_state_vocabulary_invalid', `${field} is unsupported`);
  }
  return value;
}

function checkedSortedSet(value, {
  field,
  allowed = null,
  maximum,
  minimum = 0,
  item = entry => entry,
} = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail('rendered_state_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((entry, index) => item(entry, `${field}[${index}]`));
  if (new Set(normalized).size !== normalized.length
    || (allowed && normalized.some(entry => !allowed.has(entry)))) {
    fail('rendered_state_vocabulary_invalid', `${field} is duplicate or unsupported`);
  }
  return normalized.sort(compareCodeUnits);
}

function canonicalOrigin(value, field) {
  const text = checkedText(value, field, { maximum: 512 });
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    fail('rendered_state_origin_invalid', `${field} must be one exact HTTP(S) origin`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol)
    || parsed.username || parsed.password
    || text !== parsed.origin) {
    fail('rendered_state_origin_invalid', `${field} must be one canonical credential-free origin`);
  }
  return parsed.origin;
}

function canonicalUrl(value, expectedOrigin, field) {
  const text = checkedText(value, field, {
    maximum: RENDERED_STATE_LIMITS.maximumUrlCharacters,
  });
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    fail('rendered_state_url_invalid', `${field} must be one exact HTTP(S) URL`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol)
    || parsed.username || parsed.password || parsed.origin !== expectedOrigin
    || parsed.href !== text) {
    fail('rendered_state_url_invalid', `${field} must be canonical, credential-free, and origin-bound`);
  }
  return parsed.href;
}

export function renderedOriginSha256(value) {
  return sha256(canonicalOrigin(value, 'origin'));
}

function deterministicUuid(value) {
  const bytes = Buffer.from(value.slice(0, 32), 'hex');
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function checkedStringArray(value, field, maximum, options = {}) {
  if (!Array.isArray(value) || value.length > maximum) {
    fail('rendered_state_bound_invalid', `${field} is outside its fixed array bound`);
  }
  return value.map((entry, index) => checkedText(entry, `${field}[${index}]`, options));
}

function checkedTextSet(value, field, maximum) {
  const normalized = checkedStringArray(value, field, maximum, {
    normalizeWhitespace: true,
    semanticText: true,
  });
  if (new Set(normalized).size !== normalized.length) {
    fail('rendered_state_text_invalid', `${field} must not repeat values`);
  }
  return normalized.sort(compareCodeUnits);
}

function checkedOrderedIds(value, field, maximum) {
  if (!Array.isArray(value) || value.length > maximum) {
    fail('rendered_state_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map(
    (entry, index) => checkedId(entry, `${field}[${index}]`),
  );
  if (new Set(normalized).size !== normalized.length) {
    fail('rendered_state_identifier_invalid', `${field} must not repeat identifiers`);
  }
  return normalized;
}

function semanticCommitments(values, field) {
  const terms = new Set();
  for (const value of values.filter(item => item !== null)) {
    const normalized = value.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
    if (normalized.length > 0) terms.add(normalized.join(' '));
    for (const term of normalized) terms.add(term);
  }
  if (terms.size > RENDERED_STATE_LIMITS.maximumSemanticTokens) {
    fail('rendered_state_bound_invalid',
      `${field} exceeds the fixed semantic-token bound`);
  }
  return [...terms].map(sha256).sort(compareCodeUnits);
}

function valueCommitments(values) {
  return [...new Set(values.map(value => sha256(value)))].sort(compareCodeUnits);
}

function canonicalContextSource(value, index) {
  const field = `contexts[${index}]`;
  exactKeys(value, [
    'contextId', 'documentGeneration', 'frameLineage', 'openerContextId',
    'openerLineage', 'origin', 'parentContextId', 'tabId', 'url',
  ], field);
  const contextId = checkedId(value.contextId, `${field}.contextId`);
  const origin = canonicalOrigin(value.origin, `${field}.origin`);
  return {
    contextId,
    tabId: checkedId(value.tabId, `${field}.tabId`),
    parentContextId: checkedId(value.parentContextId, `${field}.parentContextId`, {
      nullable: true,
    }),
    openerContextId: checkedId(value.openerContextId, `${field}.openerContextId`, {
      nullable: true,
    }),
    openerLineage: checkedOrderedIds(value.openerLineage, `${field}.openerLineage`, 16),
    frameLineage: checkedOrderedIds(value.frameLineage, `${field}.frameLineage`, 32),
    origin,
    url: canonicalUrl(value.url, origin, `${field}.url`),
    documentGeneration: checkedInteger(
      value.documentGeneration, `${field}.documentGeneration`, 0, Number.MAX_SAFE_INTEGER,
    ),
  };
}

function normalizeContext(source, observation) {
  const normalized = {
    accountScopeSha256: null,
    contextId: source.contextId,
    tabId: source.tabId,
    parentContextId: source.parentContextId,
    openerContextId: source.openerContextId,
    openerLineage: source.openerLineage,
    frameLineage: source.frameLineage,
    exactOriginSha256: sha256(source.origin),
    urlSha256: sha256(source.url),
    documentGeneration: source.documentGeneration,
    contextViewGeneration: observation.viewGeneration,
  };
  normalized.sourceProvenanceSha256 = domainDigest(
    'APC-RENDERED-CONTEXT-PROVENANCE-V1',
    {
      observationSourceSha256: observation.sourceProvenanceSha256,
      observationDigest: observation.observationDigest,
      context: normalized,
    },
  );
  return normalized;
}

function canonicalTargetSource(value, index) {
  const field = `targets[${index}]`;
  exactKeys(value, [
    'accessibleName', 'contextId', 'effectHints', 'formBehaviorClass',
    'formRelation', 'geometryClass', 'goalSubjects', 'localText',
    'networkEffectClass', 'observedValues', 'occlusion', 'relationClasses',
    'role', 'semanticControlClass', 'sourceNodeId', 'state', 'visibility',
  ], field);
  const contextId = checkedId(value.contextId, `${field}.contextId`);
  const sourceNodeId = checkedId(value.sourceNodeId, `${field}.sourceNodeId`);
  const role = checkedVocabulary(value.role, ROLES, `${field}.role`);
  const accessibleName = checkedText(value.accessibleName, `${field}.accessibleName`, {
    nullable: true,
    normalizeWhitespace: true,
    semanticText: true,
  });
  const localText = checkedText(value.localText, `${field}.localText`, {
    nullable: true,
    normalizeWhitespace: true,
    semanticText: true,
  });
  const formRelation = checkedText(value.formRelation, `${field}.formRelation`, {
    nullable: true,
    normalizeWhitespace: true,
    semanticText: true,
  });
  const state = checkedSortedSet(value.state, {
    field: `${field}.state`, allowed: TARGET_STATES, maximum: TARGET_STATES.size,
  });
  const visibility = checkedVocabulary(value.visibility, VISIBILITY_CLASSES, `${field}.visibility`);
  const occlusion = checkedVocabulary(value.occlusion, OCCLUSION_CLASSES, `${field}.occlusion`);
  if ((state.includes('enabled') && state.includes('disabled'))
    || (visibility === 'hidden' && state.includes('visible'))
    || (visibility !== 'hidden' && !state.includes('visible'))) {
    fail('rendered_state_target_invalid', `${field} has contradictory current state`);
  }
  const effectHints = checkedSortedSet(value.effectHints, {
    field: `${field}.effectHints`, allowed: EFFECT_HINTS,
    minimum: 1, maximum: EFFECT_HINTS.size,
  });
  const goalSubjects = checkedTextSet(value.goalSubjects, `${field}.goalSubjects`, 128);
  const observedValues = checkedTextSet(value.observedValues, `${field}.observedValues`, 128);
  return {
    sourceNodeId,
    contextId,
    role,
    accessibleName,
    localText,
    formRelation,
    state,
    relationClasses: checkedSortedSet(value.relationClasses, {
      field: `${field}.relationClasses`, allowed: RELATION_CLASSES,
      maximum: RELATION_CLASSES.size,
    }),
    geometryClass: checkedVocabulary(
      value.geometryClass, GEOMETRY_CLASSES, `${field}.geometryClass`,
    ),
    visibility,
    occlusion,
    effectHints,
    formBehaviorClass: checkedVocabulary(
      value.formBehaviorClass, FORM_BEHAVIOR_CLASSES, `${field}.formBehaviorClass`,
    ),
    networkEffectClass: checkedVocabulary(
      value.networkEffectClass, NETWORK_EFFECT_CLASSES, `${field}.networkEffectClass`,
    ),
    semanticControlClass: checkedVocabulary(
      value.semanticControlClass, SEMANTIC_CONTROL_CLASSES, `${field}.semanticControlClass`,
    ),
    goalSubjects,
    observedValues,
  };
}

function normalizeTarget(sourceCore, observation, contextById) {
  const {
    accessibleName,
    contextId,
    effectHints,
    formRelation,
    goalSubjects,
    localText,
    observedValues,
    role,
    sourceNodeId,
    state,
    visibility,
    occlusion,
  } = sourceCore;
  const context = contextById.get(contextId);
  if (!context) {
    fail('rendered_state_context_invalid',
      `target ${contextId}:${sourceNodeId} references an absent context`);
  }
  const targetIdentitySha256 = domainDigest('APC-RENDERED-TARGET-IDENTITY-V1', {
    observationSourceSha256: observation.sourceProvenanceSha256,
    contextId,
    sourceNodeId,
  });
  const normalized = {
    schema: 'apc-candidate-target.v1',
    candidateId: `target-${targetIdentitySha256.slice(0, 32)}`,
    candidateViewGeneration: observation.viewGeneration,
    contextId,
    frameLineage: context.frameLineage,
    exactOriginSha256: context.exactOriginSha256,
    documentGeneration: context.documentGeneration,
    role,
    accessibleNameSha256: accessibleName === null ? null : sha256(accessibleName),
    state,
    formRelationSha256: formRelation === null ? null : sha256(formRelation),
    localTextSha256: localText === null ? null : sha256(localText),
    semanticTokenSha256: semanticCommitments(
      [accessibleName, localText, formRelation, ...goalSubjects],
      `target ${contextId}:${sourceNodeId}.semanticTokens`,
    ),
    relationClasses: sourceCore.relationClasses,
    geometryClass: sourceCore.geometryClass,
    visibility,
    occlusion,
    effectHints,
    formBehaviorClass: sourceCore.formBehaviorClass,
    networkEffectClass: sourceCore.networkEffectClass,
    semanticControlClass: sourceCore.semanticControlClass,
    goalSubjectSha256: valueCommitments(goalSubjects),
    observedValueSha256: valueCommitments(observedValues),
    resolverRecipeSha256: domainDigest('APC-RENDERED-TARGET-RESOLVER-RECIPE-V1', {
      observationSourceSha256: observation.sourceProvenanceSha256,
      contextId,
      sourceNodeId,
      role,
    }),
    sourceProvenanceSha256: domainDigest('APC-RENDERED-TARGET-PROVENANCE-V1', {
      observationSourceSha256: observation.sourceProvenanceSha256,
      observationDigest: observation.observationDigest,
      target: sourceCore,
    }),
  };
  const actionable = INTERACTIVE_ROLES.has(role)
    && visibility === 'visible'
    && occlusion === 'clear'
    && state.includes('visible')
    && state.includes('enabled')
    && !state.includes('disabled')
    && !state.includes('inert');
  return actionable ? normalized : null;
}

function canonicalDeltaSource(value, index) {
  const field = `deltas[${index}]`;
  exactKeys(value, [
    'afterViewGeneration', 'beforeViewGeneration', 'contextId', 'deltaId', 'kind',
  ], field);
  const normalized = {
    deltaId: checkedId(value.deltaId, `${field}.deltaId`),
    kind: checkedVocabulary(value.kind, DELTA_KINDS, `${field}.kind`),
    contextId: checkedId(value.contextId, `${field}.contextId`),
    beforeViewGeneration: checkedInteger(
      value.beforeViewGeneration, `${field}.beforeViewGeneration`, 0,
      Number.MAX_SAFE_INTEGER,
    ),
    afterViewGeneration: checkedInteger(
      value.afterViewGeneration, `${field}.afterViewGeneration`, 1,
      Number.MAX_SAFE_INTEGER,
    ),
  };
  if (normalized.afterViewGeneration <= normalized.beforeViewGeneration) {
    fail('rendered_state_generation_invalid', `${field} does not advance the view generation`);
  }
  return normalized;
}

function normalizeDelta(source, observation) {
  const normalized = { ...source };
  normalized.sourceProvenanceSha256 = domainDigest(
    'APC-RENDERED-DELTA-PROVENANCE-V1',
    {
      observationSourceSha256: observation.sourceProvenanceSha256,
      observationDigest: observation.observationDigest,
      delta: normalized,
    },
  );
  return normalized;
}

function splitsObservedUnit(outside, inside, { before = false } = {}) {
  const outsidePoints = [...outside];
  const insidePoints = [...inside];
  const adjacent = before ? outsidePoints.at(-1) : outsidePoints[0];
  const farther = before ? outsidePoints.at(-2) : outsidePoints[1];
  const edge = before ? insidePoints[0] : insidePoints.at(-1);
  const word = /[\p{L}\p{N}\p{M}\p{Pc}\u200c\u200d]/u;
  if (word.test(adjacent ?? '')) return true;
  // A decimal, grouping separator, or code/range separator is not a word
  // boundary when it connects two token components. Prefix and trailing
  // numeric signs belong to their value, including accounting notation.
  if (/[.,\u066b\u066c\p{Pd}]/u.test(adjacent ?? '')
    && word.test(edge ?? '') && word.test(farther ?? '')) return true;
  return /[+\u2212\p{Pd}]/u.test(adjacent ?? '') && /\p{N}/u.test(edge ?? '');
}

function containsObservedPhrase(text, phrase, { caseSensitive = false } = {}) {
  const source = caseSensitive ? text : text.toLowerCase();
  const expected = caseSensitive ? phrase : phrase.toLowerCase();
  let offset = source.indexOf(expected);
  while (offset !== -1) {
    const before = source.slice(0, offset);
    const after = source.slice(offset + expected.length);
    if (!splitsObservedUnit(before, expected, { before: true })
      && !splitsObservedUnit(after, expected)) return true;
    offset = source.indexOf(expected, offset + 1);
  }
  return false;
}

// Private producer utility: select literal query phrases without turning a
// requested phrase into observed evidence. This function grants no source or
// execution authority; the caller still owns capture, visibility and custody.
export function selectRenderedReadbackPhrases(value) {
  try { canonicalJson(value); } catch {
    fail('rendered_state_canonical_invalid', 'readback selection requires plain canonical data');
  }
  exactKeys(value, ['localText', 'goalSubjects', 'observedValues'], 'readback selection');
  const localText = checkedText(value.localText, 'localText', {
    normalizeWhitespace: true, semanticText: true,
  });
  const goalSubjects = checkedTextSet(value.goalSubjects, 'goalSubjects', 128)
    .filter(phrase => containsObservedPhrase(localText, phrase));
  const observedValues = checkedTextSet(value.observedValues, 'observedValues', 128)
    .filter(phrase => containsObservedPhrase(localText, phrase, { caseSensitive: true }));
  return Object.freeze({ localText,
    goalSubjects: Object.freeze(goalSubjects), observedValues: Object.freeze(observedValues) });
}

function canonicalReadbackSource(value, index) {
  const field = `readbackFacts[${index}]`;
  exactKeys(value, ['sourceNodeId', 'contextId', 'sourceKind', 'localText',
    'goalSubjects', 'observedValues', 'visibility', 'occlusion'], field);
  if (value.sourceKind !== 'noninteractive_text') {
    fail('rendered_state_readback_invalid', `${field} is not a static text evidence source`);
  }
  const localText = checkedText(value.localText, `${field}.localText`, {
    normalizeWhitespace: true, semanticText: true,
  });
  const goalSubjects = checkedTextSet(value.goalSubjects, `${field}.goalSubjects`, 128);
  const observedValues = checkedTextSet(value.observedValues, `${field}.observedValues`, 128);
  // These are literal text-readback candidates, not semantic conclusions. A
  // requested subject/value cannot become a fact merely by being in the goal.
  if (goalSubjects.length === 0
    || goalSubjects.some(subject => !containsObservedPhrase(localText, subject))
    || observedValues.some(item => !containsObservedPhrase(localText, item, { caseSensitive: true }))) {
    fail('rendered_state_readback_unbound', `${field} claims text absent from its one observed block`);
  }
  return {
    sourceNodeId: checkedId(value.sourceNodeId, `${field}.sourceNodeId`),
    contextId: checkedId(value.contextId, `${field}.contextId`),
    sourceKind: 'noninteractive_text', localText, goalSubjects, observedValues,
    visibility: checkedVocabulary(value.visibility, VISIBILITY_CLASSES, `${field}.visibility`),
    occlusion: checkedVocabulary(value.occlusion, OCCLUSION_CLASSES, `${field}.occlusion`),
  };
}

function normalizeReadback(source, observation, contextById) {
  const context = contextById.get(source.contextId);
  if (!context) fail('rendered_state_context_invalid', 'readback references an absent context');
  if (source.visibility !== 'visible' || source.occlusion !== 'clear') return null;
  const factId = `fact-${domainDigest('APC-RENDERED-READBACK-IDENTITY-V1', {
    observationSourceSha256: observation.sourceProvenanceSha256,
    contextId: source.contextId, sourceNodeId: source.sourceNodeId,
  }).slice(0, 32)}`;
  const fact = {
    schema: 'apc-context-readback-fact.v1', factId, contextId: source.contextId,
    exactOriginSha256: context.exactOriginSha256, documentGeneration: context.documentGeneration,
    viewGeneration: observation.viewGeneration,
    goalSubjectSha256: valueCommitments(source.goalSubjects),
    observedValueSha256: valueCommitments(source.observedValues),
    sourceProvenanceSha256: domainDigest('APC-RENDERED-READBACK-PROVENANCE-V1', {
      observationSourceSha256: observation.sourceProvenanceSha256,
      observationDigest: observation.observationDigest, source,
    }),
  };
  return fact;
}

export function validateNoAuthReadGoalContract(goalContract) {
  const goal = validateGoalContract(goalContract);
  if (goal.allowedEffectClasses.length !== 1 || goal.allowedEffectClasses[0] !== 'read'
    || goal.privateArgumentSlots.length !== 0
    || goal.subgoals.some(subgoal => !NO_AUTH_READ_SUBGOALS.has(subgoal.kind)
      || subgoal.allowedEffectClasses.length !== 1
      || subgoal.allowedEffectClasses[0] !== 'read')) {
    fail('rendered_state_goal_scope_invalid',
      'rendered-state production requires a private-value-free read-only GoalContract');
  }
  return goal;
}

export function renderedStateObservationDigest(value) {
  try {
    canonicalJson(value);
  } catch {
    fail('rendered_state_canonical_invalid',
      'rendered observation must be strict plain canonical JSON');
  }
  return domainDigest(value?.schema === RENDERED_STATE_READBACK_OBSERVATION_SCHEMA
    ? 'APC-RENDERED-STATE-OBSERVATION-V2' : 'APC-RENDERED-STATE-OBSERVATION-V1', value);
}

function checkedUniqueSorted(values, identity, code, message) {
  const sorted = [...values].sort((left, right) => (
    compareCodeUnits(identity(left), identity(right))
  ));
  if (new Set(sorted.map(identity)).size !== sorted.length) fail(code, message);
  return sorted;
}

export function buildNoAuthReadContextGraph(value) {
  const { goalContract, observation } = checkedBuildInput(value);
  const goal = validateNoAuthReadGoalContract(goalContract);
  try {
    canonicalJson(observation);
  } catch {
    fail('rendered_state_canonical_invalid',
      'rendered observation must be strict plain canonical JSON');
  }
  exactKeys(observation, [
    'browserAuthority', 'contexts', 'deltas', 'grantsAuthority',
    'observationEpoch', 'pendingNavigationClass', 'schema',
    'sourceProvenanceSha256', 'targets', 'topLevelContextId', 'viewGeneration',
    ...(observation.schema === RENDERED_STATE_READBACK_OBSERVATION_SCHEMA ? ['readbackFacts'] : []),
  ], 'rendered observation');
  const hasReadback = observation.schema === RENDERED_STATE_READBACK_OBSERVATION_SCHEMA;
  if (!hasReadback && observation.schema !== RENDERED_STATE_OBSERVATION_SCHEMA) {
    fail('rendered_state_schema_unsupported', 'rendered observation schema is unsupported');
  }
  if (observation.grantsAuthority !== false || observation.browserAuthority !== false) {
    fail('rendered_state_authority_forbidden',
      'rendered observation cannot grant authority or browser access');
  }
  const observationRoot = {
    schema: observation.schema,
    sourceProvenanceSha256: checkedSha256(
      observation.sourceProvenanceSha256, 'sourceProvenanceSha256',
    ),
    observationEpoch: checkedInteger(
      observation.observationEpoch, 'observationEpoch', 0, Number.MAX_SAFE_INTEGER,
    ),
    viewGeneration: checkedInteger(
      observation.viewGeneration, 'viewGeneration', 0, Number.MAX_SAFE_INTEGER,
    ),
    topLevelContextId: checkedId(observation.topLevelContextId, 'topLevelContextId'),
    pendingNavigationClass: checkedVocabulary(
      observation.pendingNavigationClass,
      PENDING_NAVIGATION_CLASSES,
      'pendingNavigationClass',
    ),
    grantsAuthority: false,
    browserAuthority: false,
  };
  if (!Array.isArray(observation.contexts)
    || observation.contexts.length < 1
    || observation.contexts.length > RENDERED_STATE_LIMITS.maximumContexts
    || !Array.isArray(observation.targets)
    || observation.targets.length > RENDERED_STATE_LIMITS.maximumTargets
    || !Array.isArray(observation.deltas)
    || observation.deltas.length > RENDERED_STATE_LIMITS.maximumDeltas
    || hasReadback && (!Array.isArray(observation.readbackFacts)
      || observation.readbackFacts.length > RENDERED_STATE_LIMITS.maximumReadbackFacts)) {
    fail('rendered_state_bound_invalid', 'rendered observation exceeds its fixed capture bounds');
  }
  const contextSources = checkedUniqueSorted(
    observation.contexts.map(canonicalContextSource),
    context => context.contextId,
    'rendered_state_context_invalid',
    'rendered observation contexts must have unique identifiers',
  );
  const contextIds = new Set(contextSources.map(context => context.contextId));
  if (!contextIds.has(observationRoot.topLevelContextId)) {
    fail('rendered_state_context_invalid',
      'topLevelContextId must identify one captured context');
  }
  const targetSources = checkedUniqueSorted(
    observation.targets.map(canonicalTargetSource),
    target => `${target.contextId}\0${target.sourceNodeId}`,
    'rendered_state_target_invalid',
    'rendered observation targets must have unique context and source-node identities',
  );
  if (targetSources.some(target => !contextIds.has(target.contextId))) {
    fail('rendered_state_context_invalid', 'rendered observation target references an absent context');
  }
  const readbackSources = hasReadback ? checkedUniqueSorted(
    observation.readbackFacts.map(canonicalReadbackSource),
    fact => `${fact.contextId}\0${fact.sourceNodeId}`,
    'rendered_state_readback_invalid', 'readback facts must have unique source nodes',
  ) : [];
  if (readbackSources.some(fact => !contextIds.has(fact.contextId)
    || targetSources.some(target => target.contextId === fact.contextId
      && target.sourceNodeId === fact.sourceNodeId))) {
    fail('rendered_state_readback_invalid', 'readback must name its own static source in an observed context');
  }
  const deltaSources = checkedUniqueSorted(
    observation.deltas.map(canonicalDeltaSource),
    delta => delta.deltaId,
    'rendered_state_generation_invalid',
    'rendered observation deltas must have unique identifiers',
  );
  if (deltaSources.some(delta => !contextIds.has(delta.contextId)
      || delta.afterViewGeneration > observationRoot.viewGeneration)) {
    fail('rendered_state_generation_invalid',
      'rendered observation delta is detached from its context or current view');
  }
  const canonicalObservation = {
    ...observationRoot,
    contexts: contextSources,
    targets: targetSources,
    deltas: deltaSources,
    ...(hasReadback ? { readbackFacts: readbackSources } : {}),
  };
  const normalizedObservation = {
    ...observationRoot,
    observationDigest: renderedStateObservationDigest(canonicalObservation),
  };
  const contexts = contextSources.map(context => normalizeContext(context, normalizedObservation));
  const contextById = new Map(contexts.map(context => [context.contextId, context]));
  const targets = targetSources
    .map(target => normalizeTarget(target, normalizedObservation, contextById))
    .filter(Boolean)
    .sort((left, right) => compareCodeUnits(left.candidateId, right.candidateId));
  const deltas = deltaSources.map(delta => normalizeDelta(delta, normalizedObservation));
  const readbackFacts = readbackSources
    .map(source => normalizeReadback(source, normalizedObservation, contextById))
    .filter(Boolean).sort((left, right) => compareCodeUnits(left.factId, right.factId));
  const graphSeedSha256 = domainDigest('APC-RENDERED-CONTEXT-GRAPH-ID-V1', {
    goalContractDigest: goalContractDigest(goal),
    observationDigest: normalizedObservation.observationDigest,
    observationSourceSha256: normalizedObservation.sourceProvenanceSha256,
  });
  const graph = {
    schema: hasReadback ? CONTEXT_GRAPH_READBACK_SCHEMA : CONTEXT_GRAPH_SCHEMA,
    graphId: deterministicUuid(graphSeedSha256),
    goalContractDigest: goalContractDigest(goal),
    observationEpoch: normalizedObservation.observationEpoch,
    observationDigest: normalizedObservation.observationDigest,
    viewGeneration: normalizedObservation.viewGeneration,
    topLevelContextId: observationRoot.topLevelContextId,
    contexts,
    targets,
    ...(hasReadback ? { readbackFacts } : {}),
    deltas,
    pendingNavigationClass: observationRoot.pendingNavigationClass,
    budgets: {
      maximumContexts: RENDERED_STATE_LIMITS.maximumContexts,
      maximumTargets: RENDERED_STATE_LIMITS.maximumTargets,
      maximumDeltas: RENDERED_STATE_LIMITS.maximumDeltas,
      capturedContexts: contexts.length,
      capturedTargets: targets.length,
      capturedDeltas: deltas.length,
      ...(hasReadback ? {
        maximumReadbackFacts: RENDERED_STATE_LIMITS.maximumReadbackFacts,
        capturedReadbackFacts: readbackFacts.length,
      } : {}),
    },
    taintLabels: ['application_content', 'page_claims_untrusted'],
    grantsAuthority: false,
    browserAuthority: false,
  };
  return validateContextGraph(graph, { goalContract: goal });
}
