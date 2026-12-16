import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

export const GOAL_CONTRACT_SCHEMA = 'apc-goal-contract.v1';

export const GOAL_CONTRACT_EFFECT_CLASSES = Object.freeze([
  'authentication',
  'read',
  'reversible',
  'consequential',
]);

export const GOAL_CONTRACT_VERIFIER_FEATURES = Object.freeze([
  'account_scope',
  'application_readback',
  'authenticated_resource',
  'browser_semantic_progress',
  'document_commit',
  'download_digest',
  'journal_settlement',
  'outer_response',
  'user_presence',
]);

export const GOAL_CONTRACT_PROCESS_EVIDENCE_REQUIREMENTS = Object.freeze([
  'browser_semantic_progress',
  'document_commit',
  'journal_settlement',
  'user_presence',
]);

export const GOAL_CONTRACT_OUTCOME_EVIDENCE_REQUIREMENTS = Object.freeze([
  'account_scope',
  'application_readback',
  'authenticated_resource',
  'document_commit',
  'download_digest',
  'journal_and_readback',
]);

export const GOAL_CONTRACT_REQUIRED_FEATURES = Object.freeze([
  'deterministic_resolution',
  'effect_classification',
  'frame_lineage',
  'independent_verification',
  'origin_lineage',
  'private_argument_slots',
  'same_document_views',
]);

const EFFECT_CLASSES = new Set(GOAL_CONTRACT_EFFECT_CLASSES);
const EFFECT_CLASS_RANK = new Map(
  GOAL_CONTRACT_EFFECT_CLASSES.map((effectClass, index) => [effectClass, index]),
);
const VERIFIER_FEATURES = new Set(GOAL_CONTRACT_VERIFIER_FEATURES);
const PROCESS_EVIDENCE = new Set(GOAL_CONTRACT_PROCESS_EVIDENCE_REQUIREMENTS);
const OUTCOME_EVIDENCE = new Set(GOAL_CONTRACT_OUTCOME_EVIDENCE_REQUIREMENTS);
const REQUIRED_FEATURES = new Set(GOAL_CONTRACT_REQUIRED_FEATURES);
const PUBLIC_VALUE_TYPES = new Set([
  'boolean', 'date', 'identifier', 'number', 'opaque_file', 'text',
]);
const PRIVATE_VALUE_TYPES = new Set([
  'account_reference', 'opaque_file', 'one_time_factor', 'password',
  'private_text', 'username',
]);
const SUBGOAL_KINDS = new Set([
  'authenticate', 'download', 'effect', 'fill', 'inspect', 'navigate',
  'read', 'select', 'upload',
]);
const SUBJECT_KINDS = new Set([
  'account', 'application', 'argument', 'effect', 'private_slot', 'resource',
  'subgoal',
]);
const OPERATORS = new Set([
  'absent', 'at_most_once', 'authenticated', 'contains', 'equals', 'exists',
  'matches_digest', 'ordered_before', 'settled',
]);
const EXPECTED_TYPES = new Set(['boolean', 'count', 'digest', 'identifier', 'none']);
const NO_EXPECTED_OPERATORS = new Set([
  'absent', 'at_most_once', 'authenticated', 'exists', 'settled',
]);
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

export class GoalContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GoalContractError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new GoalContractError(code, message);
}

function canonicalPreflight(value) {
  try {
    canonicalJson(value);
  } catch {
    fail('goal_contract_canonical_invalid', 'goal contract must be strict plain canonical JSON');
  }
}

function compareCodeUnits(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('goal_contract_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function checkedSha256(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('goal_contract_commitment_invalid', `${field} must be a lowercase SHA-256 commitment`);
  }
  return value;
}

function checkedId(value, field) {
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    fail('goal_contract_identifier_invalid', `${field} must be a bounded identifier`);
  }
  return value;
}

function checkedUuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('goal_contract_identifier_invalid', `${field} must be a UUID`);
  }
  return value;
}

function checkedInteger(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('goal_contract_bound_invalid', `${field} is outside its fixed integer bound`);
  }
  return value;
}

function checkedSortedSet(value, {
  field,
  allowed = null,
  minimum = 0,
  maximum,
  item = checkedId,
  rank = null,
} = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail('goal_contract_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((entry, index) => item(entry, `${field}[${index}]`));
  const expected = [...normalized].sort(rank
    ? (left, right) => rank.get(left) - rank.get(right)
    : compareCodeUnits);
  if (new Set(normalized).size !== normalized.length
    || expected.join('\0') !== normalized.join('\0')
    || (allowed && normalized.some(entry => !allowed.has(entry)))) {
    fail('goal_contract_vocabulary_invalid', `${field} is duplicate, unsorted, or unsupported`);
  }
  return Object.freeze(normalized);
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

function checkedStartApplication(value) {
  exactKeys(value, [
    'applicationSha256', 'originSha256', 'startUrlSha256',
  ], 'exactStartApplication');
  return {
    applicationSha256: checkedSha256(value.applicationSha256, 'exactStartApplication.applicationSha256'),
    startUrlSha256: checkedSha256(value.startUrlSha256, 'exactStartApplication.startUrlSha256'),
    originSha256: checkedSha256(value.originSha256, 'exactStartApplication.originSha256'),
  };
}

function checkedPublicArguments(value) {
  if (!Array.isArray(value) || value.length > 64) {
    fail('goal_contract_bound_invalid', 'typedPublicArguments exceed their fixed bound');
  }
  const normalized = value.map((argument, index) => {
    exactKeys(argument, ['argumentId', 'valueSha256', 'valueType'], `typedPublicArguments[${index}]`);
    if (!PUBLIC_VALUE_TYPES.has(argument.valueType)) {
      fail('goal_contract_vocabulary_invalid', `typedPublicArguments[${index}].valueType is unsupported`);
    }
    return {
      argumentId: checkedId(argument.argumentId, `typedPublicArguments[${index}].argumentId`),
      valueType: argument.valueType,
      valueSha256: checkedSha256(argument.valueSha256, `typedPublicArguments[${index}].valueSha256`),
    };
  });
  if (new Set(normalized.map(item => item.argumentId)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(a.argumentId, b.argumentId))
      .some((item, index) => item !== normalized[index])) {
    fail('goal_contract_identifier_invalid', 'typedPublicArguments must have unique sorted IDs');
  }
  return normalized;
}

function checkedPrivateSlots(value) {
  if (!Array.isArray(value) || value.length > 32) {
    fail('goal_contract_bound_invalid', 'privateArgumentSlots exceed their fixed bound');
  }
  const normalized = value.map((slot, index) => {
    exactKeys(slot, ['binding', 'slotId', 'valueType'], `privateArgumentSlots[${index}]`);
    exactKeys(slot.binding, ['kind', 'referenceId'], `privateArgumentSlots[${index}].binding`);
    if (!PRIVATE_VALUE_TYPES.has(slot.valueType)
      || slot.binding.kind !== 'private_reference') {
      fail('goal_contract_private_slot_invalid', `privateArgumentSlots[${index}] is unsupported`);
    }
    return {
      slotId: checkedId(slot.slotId, `privateArgumentSlots[${index}].slotId`),
      valueType: slot.valueType,
      binding: {
        kind: 'private_reference',
        referenceId: checkedUuid(
          slot.binding.referenceId,
          `privateArgumentSlots[${index}].binding.referenceId`,
        ),
      },
    };
  });
  if (new Set(normalized.map(item => item.slotId)).size !== normalized.length
    || new Set(normalized.map(item => item.binding.referenceId)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(a.slotId, b.slotId))
      .some((item, index) => item !== normalized[index])) {
    fail('goal_contract_private_slot_invalid', 'private slots must have distinct sorted IDs and references');
  }
  return normalized;
}

function checkedPredicate(value, index, { kind }) {
  const field = `${kind}Predicates[${index}]`;
  exactKeys(value, [
    'evidenceRequirement', 'expectedSha256', 'expectedType', 'operator',
    'predicateId', 'subjectKind', 'subjectRef', 'subjectSha256',
  ], field);
  if (!SUBJECT_KINDS.has(value.subjectKind)
    || !OPERATORS.has(value.operator)
    || !EXPECTED_TYPES.has(value.expectedType)) {
    fail('goal_contract_predicate_invalid', `${field} has unsupported typed semantics`);
  }
  const evidence = kind === 'process' ? PROCESS_EVIDENCE : OUTCOME_EVIDENCE;
  if (!evidence.has(value.evidenceRequirement)) {
    fail('goal_contract_predicate_invalid', `${field}.evidenceRequirement is unsupported`);
  }
  const expectedSha256 = checkedSha256(value.expectedSha256, `${field}.expectedSha256`, {
    nullable: true,
  });
  if (NO_EXPECTED_OPERATORS.has(value.operator)) {
    if (value.expectedType !== 'none' || expectedSha256 !== null) {
      fail('goal_contract_predicate_invalid', `${field} cannot carry an expected value`);
    }
  } else if (value.expectedType === 'none' || expectedSha256 === null) {
    fail('goal_contract_predicate_invalid', `${field} requires a typed expected commitment`);
  }
  return {
    predicateId: checkedId(value.predicateId, `${field}.predicateId`),
    subjectKind: value.subjectKind,
    subjectRef: checkedId(value.subjectRef, `${field}.subjectRef`),
    subjectSha256: checkedSha256(value.subjectSha256, `${field}.subjectSha256`),
    operator: value.operator,
    expectedType: value.expectedType,
    expectedSha256,
    evidenceRequirement: value.evidenceRequirement,
  };
}

function checkedPredicates(value, kind) {
  const minimum = kind === 'outcome' ? 1 : 0;
  if (!Array.isArray(value) || value.length < minimum || value.length > 128) {
    fail('goal_contract_bound_invalid', `${kind}Predicates exceed their fixed bound`);
  }
  const normalized = value.map((predicate, index) => checkedPredicate(predicate, index, { kind }));
  if (new Set(normalized.map(item => item.predicateId)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(a.predicateId, b.predicateId))
      .some((item, index) => item !== normalized[index])) {
    fail('goal_contract_predicate_invalid', `${kind} predicates must have unique sorted IDs`);
  }
  return normalized;
}

function checkedSubgoals(value, allowedEffects) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 64) {
    fail('goal_contract_bound_invalid', 'subgoals exceed their fixed bound');
  }
  const normalized = value.map((subgoal, index) => {
    exactKeys(subgoal, [
      'allowedEffectClasses', 'kind', 'order', 'outcomePredicateRefs',
      'privateArgumentRefs', 'processPredicateRefs', 'publicArgumentRefs', 'subgoalId',
    ], `subgoals[${index}]`);
    if (subgoal.order !== index || !SUBGOAL_KINDS.has(subgoal.kind)) {
      fail('goal_contract_subgoal_invalid', `subgoals[${index}] has invalid order or kind`);
    }
    const effects = checkedSortedSet(subgoal.allowedEffectClasses, {
      field: `subgoals[${index}].allowedEffectClasses`,
      allowed: EFFECT_CLASSES,
      minimum: 1,
      maximum: EFFECT_CLASSES.size,
      rank: EFFECT_CLASS_RANK,
    });
    if (effects.some(effect => !allowedEffects.has(effect))) {
      fail('goal_contract_effect_invalid', `subgoals[${index}] widens the goal effect scope`);
    }
    return {
      subgoalId: checkedId(subgoal.subgoalId, `subgoals[${index}].subgoalId`),
      order: index,
      kind: subgoal.kind,
      publicArgumentRefs: checkedSortedSet(subgoal.publicArgumentRefs, {
        field: `subgoals[${index}].publicArgumentRefs`, maximum: 64,
      }),
      privateArgumentRefs: checkedSortedSet(subgoal.privateArgumentRefs, {
        field: `subgoals[${index}].privateArgumentRefs`, maximum: 32,
      }),
      processPredicateRefs: checkedSortedSet(subgoal.processPredicateRefs, {
        field: `subgoals[${index}].processPredicateRefs`, maximum: 128,
      }),
      outcomePredicateRefs: checkedSortedSet(subgoal.outcomePredicateRefs, {
        field: `subgoals[${index}].outcomePredicateRefs`, minimum: 1, maximum: 128,
      }),
      allowedEffectClasses: effects,
    };
  });
  if (new Set(normalized.map(item => item.subgoalId)).size !== normalized.length) {
    fail('goal_contract_subgoal_invalid', 'subgoal IDs must be unique');
  }
  return normalized;
}

function checkedOriginPolicy(value, startApplication) {
  exactKeys(value, [
    'allowedOriginSha256', 'mode', 'startOriginSha256',
  ], 'originTransitionPolicy');
  if (!['allowlisted_transitions', 'same_origin_only'].includes(value.mode)) {
    fail('goal_contract_origin_policy_invalid', 'origin transition mode is unsupported');
  }
  const startOriginSha256 = checkedSha256(
    value.startOriginSha256,
    'originTransitionPolicy.startOriginSha256',
  );
  const allowedOriginSha256 = checkedSortedSet(value.allowedOriginSha256, {
    field: 'originTransitionPolicy.allowedOriginSha256',
    item: checkedSha256,
    minimum: 1,
    maximum: 32,
  });
  if (startOriginSha256 !== startApplication.originSha256
    || !allowedOriginSha256.includes(startOriginSha256)
    || (value.mode === 'same_origin_only'
      && (allowedOriginSha256.length !== 1 || allowedOriginSha256[0] !== startOriginSha256))) {
    fail('goal_contract_origin_policy_invalid', 'origin policy widens or detaches the exact start application');
  }
  return { mode: value.mode, startOriginSha256, allowedOriginSha256 };
}

function checkedBudgets(value) {
  exactKeys(value.deadline, ['wallTimeMs'], 'deadline');
  exactKeys(value.modelTokenBudget, [
    'calls', 'inputTokens', 'outputTokens',
  ], 'modelTokenBudget');
  exactKeys(value.visualBudget, ['captures', 'totalPixels'], 'visualBudget');
  const maximumTurns = checkedInteger(value.maximumTurns, 'maximumTurns', 1, 512);
  const deadline = {
    wallTimeMs: checkedInteger(value.deadline.wallTimeMs, 'deadline.wallTimeMs', 1, 3_600_000),
  };
  const modelTokenBudget = {
    calls: checkedInteger(value.modelTokenBudget.calls, 'modelTokenBudget.calls', 0, 32),
    inputTokens: checkedInteger(
      value.modelTokenBudget.inputTokens, 'modelTokenBudget.inputTokens', 0, 256_000,
    ),
    outputTokens: checkedInteger(
      value.modelTokenBudget.outputTokens, 'modelTokenBudget.outputTokens', 0, 32_000,
    ),
  };
  if ((modelTokenBudget.calls === 0)
    !== (modelTokenBudget.inputTokens === 0 && modelTokenBudget.outputTokens === 0)) {
    fail('goal_contract_bound_invalid', 'model token budget cannot detach calls from tokens');
  }
  const visualBudget = {
    captures: checkedInteger(value.visualBudget.captures, 'visualBudget.captures', 0, 64),
    totalPixels: checkedInteger(
      value.visualBudget.totalPixels, 'visualBudget.totalPixels', 0, 256_000_000,
    ),
  };
  if ((visualBudget.captures === 0) !== (visualBudget.totalPixels === 0)) {
    fail('goal_contract_bound_invalid', 'visual budget cannot detach captures from pixels');
  }
  return { maximumTurns, deadline, modelTokenBudget, visualBudget };
}

function assertReferences(contract) {
  const publicIds = new Set(contract.typedPublicArguments.map(item => item.argumentId));
  const privateIds = new Set(contract.privateArgumentSlots.map(item => item.slotId));
  const subgoalIds = new Set(contract.subgoals.map(item => item.subgoalId));
  const processIds = new Set(contract.processPredicates.map(item => item.predicateId));
  const outcomeIds = new Set(contract.outcomePredicates.map(item => item.predicateId));
  const referencedPublic = [];
  const referencedPrivate = [];
  const referencedProcess = [];
  const referencedOutcome = [];
  for (const subgoal of contract.subgoals) {
    for (const [refs, allowed, collected, label] of [
      [subgoal.publicArgumentRefs, publicIds, referencedPublic, 'public argument'],
      [subgoal.privateArgumentRefs, privateIds, referencedPrivate, 'private argument'],
      [subgoal.processPredicateRefs, processIds, referencedProcess, 'process predicate'],
      [subgoal.outcomePredicateRefs, outcomeIds, referencedOutcome, 'outcome predicate'],
    ]) {
      for (const ref of refs) {
        if (!allowed.has(ref)) fail('goal_contract_reference_invalid', `${label} reference is detached`);
        collected.push(ref);
      }
    }
  }
  for (const [all, used, label, exactlyOnce] of [
    [publicIds, referencedPublic, 'public argument', false],
    [privateIds, referencedPrivate, 'private argument', false],
    [processIds, referencedProcess, 'process predicate', true],
    [outcomeIds, referencedOutcome, 'outcome predicate', true],
  ]) {
    const usedSet = new Set(used);
    if (usedSet.size !== all.size || (exactlyOnce && used.length !== usedSet.size)) {
      fail('goal_contract_reference_invalid', exactlyOnce
        ? `${label}s must each be assigned exactly once`
        : `${label}s must each be assigned at least once`);
    }
  }
  for (const predicate of [...contract.processPredicates, ...contract.outcomePredicates]) {
    if ((predicate.subjectKind === 'argument' && !publicIds.has(predicate.subjectRef))
      || (predicate.subjectKind === 'private_slot' && !privateIds.has(predicate.subjectRef))
      || (predicate.subjectKind === 'subgoal' && !subgoalIds.has(predicate.subjectRef))) {
      fail('goal_contract_reference_invalid', 'predicate subject reference is detached');
    }
  }
  const predicates = [...contract.processPredicates, ...contract.outcomePredicates];
  if (new Set(predicates.map(predicate => predicate.predicateId)).size !== predicates.length) {
    fail('goal_contract_predicate_overlap', 'predicate IDs must be globally unique');
  }
  const signatures = predicates
    .map(predicate => canonicalJson({
      subjectKind: predicate.subjectKind,
      subjectRef: predicate.subjectRef,
      subjectSha256: predicate.subjectSha256,
    }));
  if (new Set(signatures).size !== signatures.length) {
    fail('goal_contract_predicate_overlap', 'predicates overlap on one committed subject');
  }
}

export function validateGoalContract(value) {
  canonicalPreflight(value);
  exactKeys(value, [
    'allowedEffectClasses', 'allowedVerifierFeatures', 'ambiguityPolicy',
    'browserAuthority', 'deadline', 'exactStartApplication', 'goalId',
    'grantsAuthority', 'instructionSha256', 'maximumTurns', 'modelTokenBudget',
    'originTransitionPolicy', 'outcomePredicates', 'privateArgumentSlots',
    'processPredicates', 'requiredFeatures', 'schema', 'subgoals',
    'typedPublicArguments', 'visualBudget',
  ], 'goal contract');
  if (value.schema !== GOAL_CONTRACT_SCHEMA) {
    fail('goal_contract_schema_unsupported', 'goal contract schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false) {
    fail('goal_contract_authority_forbidden', 'goal contract cannot grant authority or browser access');
  }
  const allowedEffectClasses = checkedSortedSet(value.allowedEffectClasses, {
    field: 'allowedEffectClasses', allowed: EFFECT_CLASSES, minimum: 1,
    maximum: EFFECT_CLASSES.size, rank: EFFECT_CLASS_RANK,
  });
  const allowedVerifierFeatures = checkedSortedSet(value.allowedVerifierFeatures, {
    field: 'allowedVerifierFeatures', allowed: VERIFIER_FEATURES, minimum: 1,
    maximum: VERIFIER_FEATURES.size,
  });
  const requiredFeatures = checkedSortedSet(value.requiredFeatures, {
    field: 'requiredFeatures', allowed: REQUIRED_FEATURES, minimum: 1,
    maximum: REQUIRED_FEATURES.size,
  });
  const exactStartApplication = checkedStartApplication(value.exactStartApplication);
  const typedPublicArguments = checkedPublicArguments(value.typedPublicArguments);
  const privateArgumentSlots = checkedPrivateSlots(value.privateArgumentSlots);
  if (requiredFeatures.length !== GOAL_CONTRACT_REQUIRED_FEATURES.length
    || requiredFeatures.some((feature, index) => feature !== GOAL_CONTRACT_REQUIRED_FEATURES[index])) {
    fail('goal_contract_feature_missing', 'goal contract must retain every v1 controller safety feature');
  }
  const processPredicates = checkedPredicates(value.processPredicates, 'process');
  const outcomePredicates = checkedPredicates(value.outcomePredicates, 'outcome');
  const subgoals = checkedSubgoals(value.subgoals, new Set(allowedEffectClasses));
  const originTransitionPolicy = checkedOriginPolicy(
    value.originTransitionPolicy, exactStartApplication,
  );
  if (!['refuse', 'replan'].includes(value.ambiguityPolicy)) {
    fail('goal_contract_vocabulary_invalid', 'ambiguityPolicy is unsupported');
  }
  const budgets = checkedBudgets(value);
  const normalized = {
    schema: GOAL_CONTRACT_SCHEMA,
    goalId: checkedUuid(value.goalId, 'goalId'),
    instructionSha256: checkedSha256(value.instructionSha256, 'instructionSha256'),
    exactStartApplication,
    typedPublicArguments,
    privateArgumentSlots,
    subgoals,
    processPredicates,
    outcomePredicates,
    allowedEffectClasses,
    allowedVerifierFeatures,
    originTransitionPolicy,
    maximumTurns: budgets.maximumTurns,
    deadline: budgets.deadline,
    modelTokenBudget: budgets.modelTokenBudget,
    visualBudget: budgets.visualBudget,
    ambiguityPolicy: value.ambiguityPolicy,
    requiredFeatures,
    grantsAuthority: false,
    browserAuthority: false,
  };
  assertReferences(normalized);
  for (const predicate of processPredicates) {
    if (!allowedVerifierFeatures.includes(predicate.evidenceRequirement)) {
      fail('goal_contract_predicate_invalid', 'process predicate requires a verifier feature outside the goal scope');
    }
  }
  const outcomeCompatibility = new Map([
    ['account_scope', ['account_scope']],
    ['application_readback', ['application_readback']],
    ['authenticated_resource', ['authenticated_resource']],
    ['document_commit', ['document_commit']],
    ['download_digest', ['download_digest']],
    ['journal_and_readback', ['application_readback', 'journal_settlement']],
  ]);
  for (const predicate of outcomePredicates) {
    if (outcomeCompatibility.get(predicate.evidenceRequirement)
      .some(feature => !allowedVerifierFeatures.includes(feature))) {
      fail('goal_contract_predicate_invalid', 'outcome predicate requires verifier features outside the goal scope');
    }
  }
  const outcomeById = new Map(outcomePredicates.map(predicate => [predicate.predicateId, predicate]));
  for (const subgoal of subgoals) {
    const evidenceRequirements = subgoal.outcomePredicateRefs
      .map(predicateId => outcomeById.get(predicateId)?.evidenceRequirement);
    if (subgoal.allowedEffectClasses.some(effect => (
      effect === 'reversible' || effect === 'consequential'
    )) && !evidenceRequirements.includes('journal_and_readback')) {
      fail('goal_contract_effect_verification_weak',
        'reversible and consequential outcomes require journal and independent readback');
    }
    if (subgoal.allowedEffectClasses.includes('authentication')
      && !evidenceRequirements.includes('authenticated_resource')) {
      fail('goal_contract_authentication_verification_weak',
        'authentication outcomes require an independently authenticated resource');
    }
  }
  return frozen(normalized);
}

export function goalContractDigest(value) {
  return createHash('sha256')
    .update(`APC-GOAL-CONTRACT-V1\0${canonicalJson(validateGoalContract(value))}`)
    .digest('hex');
}
