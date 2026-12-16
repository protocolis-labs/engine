import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  GOAL_CONTRACT_VERIFIER_FEATURES,
  goalContractDigest,
  validateGoalContract,
} from './goal-contract.mjs';

export const VERIFIER_PLAN_SCHEMA = 'apc-verifier-plan.v1';
export const VERIFIER_PLAN_ADMISSION_SCHEMA = 'apc-verifier-plan-admission.v1';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const VERIFIER_FEATURES = new Set(GOAL_CONTRACT_VERIFIER_FEATURES);
const FRESHNESS_CLASSES = new Set([
  'durable_settlement',
  'fresh_document',
  'post_action_readback',
  'same_observation',
  'user_present',
]);
const REQUIREMENT_FEATURES = new Map([
  ['account_scope', ['account_scope']],
  ['application_readback', ['application_readback']],
  ['authenticated_resource', ['authenticated_resource']],
  ['browser_semantic_progress', ['browser_semantic_progress']],
  ['document_commit', ['document_commit']],
  ['download_digest', ['download_digest']],
  ['journal_and_readback', ['application_readback', 'journal_settlement']],
  ['journal_settlement', ['journal_settlement']],
  ['user_presence', ['user_presence']],
]);
const FEATURE_FRESHNESS = new Map([
  ['account_scope', new Set(['fresh_document', 'post_action_readback'])],
  ['application_readback', new Set(['post_action_readback'])],
  ['authenticated_resource', new Set(['fresh_document', 'post_action_readback'])],
  ['browser_semantic_progress', new Set(['fresh_document', 'same_observation'])],
  ['document_commit', new Set(['fresh_document'])],
  ['download_digest', new Set(['post_action_readback'])],
  ['journal_settlement', new Set(['durable_settlement'])],
  ['outer_response', new Set(['fresh_document', 'post_action_readback'])],
  ['user_presence', new Set(['user_present'])],
]);
const FEATURE_INDEPENDENCE = new Map(
  GOAL_CONTRACT_VERIFIER_FEATURES.map(feature => [
    feature, feature !== 'browser_semantic_progress',
  ]),
);
const ADMISSIONS = new WeakSet();
const CONSUMED_ADMISSIONS = new WeakSet();

export class VerifierPlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VerifierPlanError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new VerifierPlanError(code, message);
}

function canonicalPreflight(value) {
  try {
    canonicalJson(value);
  } catch {
    fail('verifier_plan_canonical_invalid', 'verifier plan must be strict plain canonical JSON');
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
    fail('verifier_plan_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function checkedSha256(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('verifier_plan_commitment_invalid', `${field} must be a lowercase SHA-256 commitment`);
  }
  return value;
}

function checkedOptionalSha256(value, field) {
  return value === null ? null : checkedSha256(value, field);
}

function checkedId(value, field) {
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    fail('verifier_plan_identifier_invalid', `${field} must be a bounded identifier`);
  }
  return value;
}

function checkedUuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('verifier_plan_identifier_invalid', `${field} must be a UUID`);
  }
  return value;
}

function checkedInteger(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('verifier_plan_bound_invalid', `${field} is outside its fixed integer bound`);
  }
  return value;
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

function predicateDigest(kind, predicate) {
  return createHash('sha256')
    .update(`APC-GOAL-PREDICATE-V1\0${kind}\0${canonicalJson(predicate)}`)
    .digest('hex');
}

function checkedSortedCommitments(value, field, { minimum = 1, maximum = 32 } = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail('verifier_plan_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((entry, index) => checkedSha256(entry, `${field}[${index}]`));
  if (new Set(normalized).size !== normalized.length
    || [...normalized].sort().join('\0') !== normalized.join('\0')) {
    fail('verifier_plan_order_invalid', `${field} must be sorted and duplicate-free`);
  }
  return normalized;
}

function checkedClause(value, field, allowedFeatures) {
  exactKeys(value, [
    'acquisitionSha256', 'clauseId', 'freshnessClass', 'minimumEvidenceCount',
    'verifierFeature',
  ], field);
  if (!allowedFeatures.has(value.verifierFeature)
    || !VERIFIER_FEATURES.has(value.verifierFeature)
    || !FRESHNESS_CLASSES.has(value.freshnessClass)
    || !FEATURE_FRESHNESS.get(value.verifierFeature)?.has(value.freshnessClass)) {
    fail('verifier_plan_feature_invalid', `${field} uses an unsupported verifier feature or freshness class`);
  }
  return {
    clauseId: checkedId(value.clauseId, `${field}.clauseId`),
    verifierFeature: value.verifierFeature,
    acquisitionSha256: checkedSha256(value.acquisitionSha256, `${field}.acquisitionSha256`),
    freshnessClass: value.freshnessClass,
    minimumEvidenceCount: checkedInteger(
      value.minimumEvidenceCount, `${field}.minimumEvidenceCount`, 1, 8,
    ),
  };
}

function checkedChecks(value, {
  field,
  predicates,
  kind,
  allowedFeatures,
}) {
  if (!Array.isArray(value) || value.length !== predicates.length) {
    fail('verifier_plan_monotonicity_invalid', `${field} must preserve every goal predicate exactly once`);
  }
  const byId = new Map(predicates.map(predicate => [predicate.predicateId, predicate]));
  const normalized = value.map((check, index) => {
    exactKeys(check, ['clauses', 'predicateId', 'predicateSha256'], `${field}[${index}]`);
    const predicateId = checkedId(check.predicateId, `${field}[${index}].predicateId`);
    const predicate = byId.get(predicateId);
    if (!predicate || check.predicateSha256 !== predicateDigest(kind, predicate)) {
      fail('verifier_plan_monotonicity_invalid', `${field}[${index}] changes or detaches goal semantics`);
    }
    if (!Array.isArray(check.clauses) || check.clauses.length < 1 || check.clauses.length > 8) {
      fail('verifier_plan_bound_invalid', `${field}[${index}].clauses exceed their fixed bound`);
    }
    const clauses = check.clauses.map((clause, clauseIndex) => checkedClause(
      clause, `${field}[${index}].clauses[${clauseIndex}]`, allowedFeatures,
    ));
    if (new Set(clauses.map(clause => clause.clauseId)).size !== clauses.length
      || [...clauses].sort((a, b) => compareCodeUnits(a.clauseId, b.clauseId))
        .some((clause, clauseIndex) => clause !== clauses[clauseIndex])) {
      fail('verifier_plan_order_invalid', `${field}[${index}].clauses must have unique sorted IDs`);
    }
    const required = REQUIREMENT_FEATURES.get(predicate.evidenceRequirement);
    if (!required || required.some(feature => !clauses.some(clause => clause.verifierFeature === feature))) {
      fail('verifier_plan_monotonicity_invalid', `${field}[${index}] weakens its goal evidence requirement`);
    }
    if (kind === 'outcome'
      && clauses.every(clause => clause.verifierFeature === 'browser_semantic_progress')) {
      fail('verifier_plan_monotonicity_invalid', 'browser semantics alone cannot settle an outcome');
    }
    return { predicateId, predicateSha256: check.predicateSha256, clauses };
  });
  if (new Set(normalized.map(check => check.predicateId)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(a.predicateId, b.predicateId))
      .some((check, index) => check !== normalized[index])) {
    fail('verifier_plan_order_invalid', `${field} must have unique sorted predicate IDs`);
  }
  return normalized;
}

function checkedConditions(value, field, allowedFeatures) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 32) {
    fail('verifier_plan_bound_invalid', `${field} must contain bounded explicit conditions`);
  }
  const normalized = value.map((condition, index) => {
    exactKeys(condition, [
      'conditionId', 'conditionSha256', 'verifierFeature',
    ], `${field}[${index}]`);
    if (!allowedFeatures.has(condition.verifierFeature)
      || !VERIFIER_FEATURES.has(condition.verifierFeature)) {
      fail('verifier_plan_feature_invalid', `${field}[${index}] uses an unsupported feature`);
    }
    return {
      conditionId: checkedId(condition.conditionId, `${field}[${index}].conditionId`),
      verifierFeature: condition.verifierFeature,
      conditionSha256: checkedSha256(
        condition.conditionSha256, `${field}[${index}].conditionSha256`,
      ),
    };
  });
  if (new Set(normalized.map(condition => condition.conditionId)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(a.conditionId, b.conditionId))
      .some((condition, index) => condition !== normalized[index])) {
    fail('verifier_plan_order_invalid', `${field} must have unique sorted IDs`);
  }
  return normalized;
}

function witnessMaterial(plan) {
  return {
    goalContractDigest: plan.goalContractDigest,
    contextBindingSha256: plan.contextBindingSha256,
    controllerProgramSha256: plan.controllerProgramSha256,
    allowedOriginSha256: plan.allowedOriginSha256,
    processChecks: plan.processChecks,
    outcomeChecks: plan.outcomeChecks,
    failureConditions: plan.failureConditions,
    unknownConditions: plan.unknownConditions,
  };
}

function witnessProfileDigest(plan) {
  return createHash('sha256')
    .update(`APC-VERIFIER-WITNESS-PROFILE-V1\0${canonicalJson(witnessMaterial(plan))}`)
    .digest('hex');
}

function normalizePlan(value, {
  goalContract,
  nowMs = null,
  verifyProfile = true,
  contextBindingSha256 = null,
  controllerProgramSha256 = null,
} = {}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'allowedOriginSha256', 'browserAuthority', 'contextBindingSha256',
    'controllerProgramSha256', 'expiresAtMs', 'failureConditions',
    'goalContractDigest', 'grantsAuthority', 'issuedAtMs', 'outcomeChecks',
    'parentPlanSha256', 'planId', 'processChecks', 'revision', 'schema',
    'unknownConditions', 'witnessProfileSha256',
  ], 'verifier plan');
  if (value.schema !== VERIFIER_PLAN_SCHEMA) {
    fail('verifier_plan_schema_unsupported', 'verifier plan schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false) {
    fail('verifier_plan_authority_forbidden', 'verifier plan cannot grant authority or browser access');
  }
  let goal;
  try {
    goal = validateGoalContract(goalContract);
  } catch {
    fail('verifier_plan_goal_invalid', 'verifier plan requires one valid immutable goal contract');
  }
  const exactGoalDigest = goalContractDigest(goal);
  if (value.goalContractDigest !== exactGoalDigest) {
    fail('verifier_plan_goal_mismatch', 'verifier plan is detached from its exact goal contract');
  }
  const allowedOriginSha256 = checkedSortedCommitments(
    value.allowedOriginSha256, 'allowedOriginSha256',
  );
  const goalOrigins = new Set(goal.originTransitionPolicy.allowedOriginSha256);
  if (!allowedOriginSha256.includes(goal.originTransitionPolicy.startOriginSha256)
    || allowedOriginSha256.some(origin => !goalOrigins.has(origin))) {
    fail('verifier_plan_origin_widened', 'verifier plan widens or detaches the goal origin policy');
  }
  const allowedFeatures = new Set(goal.allowedVerifierFeatures);
  const processChecks = checkedChecks(value.processChecks, {
    field: 'processChecks', predicates: goal.processPredicates, kind: 'process', allowedFeatures,
  });
  const outcomeChecks = checkedChecks(value.outcomeChecks, {
    field: 'outcomeChecks', predicates: goal.outcomePredicates, kind: 'outcome', allowedFeatures,
  });
  const failureConditions = checkedConditions(
    value.failureConditions, 'failureConditions', allowedFeatures,
  );
  const unknownConditions = checkedConditions(
    value.unknownConditions, 'unknownConditions', allowedFeatures,
  );
  const issuedAtMs = checkedInteger(value.issuedAtMs, 'issuedAtMs', 0, Number.MAX_SAFE_INTEGER);
  const expiresAtMs = checkedInteger(value.expiresAtMs, 'expiresAtMs', 1, Number.MAX_SAFE_INTEGER);
  if (expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > goal.deadline.wallTimeMs) {
    fail('verifier_plan_lifetime_invalid', 'verifier plan lifetime exceeds the goal deadline');
  }
  if (nowMs !== null && (!Number.isSafeInteger(nowMs)
    || nowMs < issuedAtMs || nowMs >= expiresAtMs)) {
    fail('verifier_plan_not_current', 'verifier plan is not current at the trusted time');
  }
  const revision = checkedInteger(value.revision, 'revision', 0, 65_535);
  const parentPlanSha256 = checkedOptionalSha256(value.parentPlanSha256, 'parentPlanSha256');
  if ((revision === 0) !== (parentPlanSha256 === null)) {
    fail('verifier_plan_lineage_invalid',
      'initial plans have no parent and every refinement requires one exact parent');
  }
  const normalized = {
    schema: VERIFIER_PLAN_SCHEMA,
    planId: checkedUuid(value.planId, 'planId'),
    revision,
    parentPlanSha256,
    goalContractDigest: exactGoalDigest,
    contextBindingSha256: checkedSha256(value.contextBindingSha256, 'contextBindingSha256'),
    controllerProgramSha256: checkedSha256(
      value.controllerProgramSha256, 'controllerProgramSha256',
    ),
    allowedOriginSha256,
    witnessProfileSha256: checkedSha256(value.witnessProfileSha256, 'witnessProfileSha256'),
    processChecks,
    outcomeChecks,
    failureConditions,
    unknownConditions,
    issuedAtMs,
    expiresAtMs,
    grantsAuthority: false,
    browserAuthority: false,
  };
  if ((contextBindingSha256 !== null
      && normalized.contextBindingSha256 !== checkedSha256(
        contextBindingSha256, 'expected contextBindingSha256',
      ))
    || (controllerProgramSha256 !== null
      && normalized.controllerProgramSha256 !== checkedSha256(
        controllerProgramSha256, 'expected controllerProgramSha256',
      ))) {
    fail('verifier_plan_binding_mismatch', 'verifier plan is detached from its context or controller program');
  }
  if (verifyProfile && normalized.witnessProfileSha256 !== witnessProfileDigest(normalized)) {
    fail('verifier_plan_witness_profile_mismatch', 'verifier plan witness profile is detached');
  }
  return frozen(normalized);
}

export function verifierPlanWitnessProfileDigest(value, { goalContract } = {}) {
  return witnessProfileDigest(normalizePlan(value, { goalContract, verifyProfile: false }));
}

export function validateVerifierPlan(value, {
  goalContract,
  nowMs = null,
  contextBindingSha256 = null,
  controllerProgramSha256 = null,
} = {}) {
  return normalizePlan(value, {
    goalContract,
    nowMs,
    verifyProfile: true,
    contextBindingSha256,
    controllerProgramSha256,
  });
}

export function verifierPlanDigest(value, { goalContract } = {}) {
  return createHash('sha256')
    .update(`APC-VERIFIER-PLAN-V1\0${canonicalJson(validateVerifierPlan(value, { goalContract }))}`)
    .digest('hex');
}

function exactSubset(previous, next, { key, field, compare }) {
  const nextByKey = new Map(next.map(item => [item[key], item]));
  for (const item of previous) {
    const replacement = nextByKey.get(item[key]);
    if (!replacement || !compare(item, replacement)) {
      fail('verifier_plan_refinement_weakened', `${field} removes or weakens prior evidence`);
    }
  }
}

export function validateVerifierPlanRefinement(previousValue, nextValue, {
  goalContract,
  nowMs = null,
  contextBindingSha256 = null,
  controllerProgramSha256 = null,
} = {}) {
  const previous = validateVerifierPlan(previousValue, { goalContract });
  const next = validateVerifierPlan(nextValue, {
    goalContract,
    nowMs,
    contextBindingSha256,
    controllerProgramSha256,
  });
  if (next.planId === previous.planId
    || next.revision !== previous.revision + 1
    || next.parentPlanSha256 !== verifierPlanDigest(previous, { goalContract })
    || next.goalContractDigest !== previous.goalContractDigest
    || next.contextBindingSha256 !== previous.contextBindingSha256
    || next.controllerProgramSha256 !== previous.controllerProgramSha256
    || next.issuedAtMs < previous.issuedAtMs
    || next.expiresAtMs > previous.expiresAtMs
    || next.allowedOriginSha256.some(origin => !previous.allowedOriginSha256.includes(origin))) {
    fail('verifier_plan_refinement_weakened', 'verifier plan refinement changes its lineage or widens scope');
  }
  for (const [field, priorChecks, nextChecks] of [
    ['processChecks', previous.processChecks, next.processChecks],
    ['outcomeChecks', previous.outcomeChecks, next.outcomeChecks],
  ]) {
    const nextByPredicate = new Map(nextChecks.map(check => [check.predicateId, check]));
    for (const priorCheck of priorChecks) {
      const nextCheck = nextByPredicate.get(priorCheck.predicateId);
      if (!nextCheck || nextCheck.predicateSha256 !== priorCheck.predicateSha256) {
        fail('verifier_plan_refinement_weakened', `${field} changes a required predicate`);
      }
      exactSubset(priorCheck.clauses, nextCheck.clauses, {
        key: 'clauseId',
        field: `${field}.${priorCheck.predicateId}.clauses`,
        compare: (prior, replacement) => (
          replacement.verifierFeature === prior.verifierFeature
          && replacement.acquisitionSha256 === prior.acquisitionSha256
          && replacement.freshnessClass === prior.freshnessClass
          && replacement.minimumEvidenceCount >= prior.minimumEvidenceCount
        ),
      });
    }
  }
  const exactCondition = (prior, replacement) => (
    replacement.verifierFeature === prior.verifierFeature
    && replacement.conditionSha256 === prior.conditionSha256
  );
  exactSubset(previous.failureConditions, next.failureConditions, {
    key: 'conditionId', field: 'failureConditions', compare: exactCondition,
  });
  exactSubset(previous.unknownConditions, next.unknownConditions, {
    key: 'conditionId', field: 'unknownConditions', compare: exactCondition,
  });
  return next;
}

function checkedLocalAcquisitions(value) {
  canonicalPreflight(value);
  if (!Array.isArray(value) || value.length < 1 || value.length > 128) {
    fail('verifier_plan_acquisition_profile_invalid',
      'local acquisition profile must be a bounded nonempty array');
  }
  const normalized = value.map((acquisition, index) => {
    exactKeys(acquisition, [
      'acquisitionSha256', 'freshnessClass', 'verifierFeature',
    ], `localAcquisitions[${index}]`);
    if (!VERIFIER_FEATURES.has(acquisition.verifierFeature)
      || !FRESHNESS_CLASSES.has(acquisition.freshnessClass)
      || !FEATURE_FRESHNESS.get(acquisition.verifierFeature)?.has(acquisition.freshnessClass)) {
      fail('verifier_plan_acquisition_profile_invalid',
        `localAcquisitions[${index}] has unsupported source semantics`);
    }
    return {
      acquisitionSha256: checkedSha256(
        acquisition.acquisitionSha256, `localAcquisitions[${index}].acquisitionSha256`,
      ),
      verifierFeature: acquisition.verifierFeature,
      freshnessClass: acquisition.freshnessClass,
    };
  });
  if (new Set(normalized.map(item => item.acquisitionSha256)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(
      a.acquisitionSha256, b.acquisitionSha256,
    )).some((item, index) => item !== normalized[index])) {
    fail('verifier_plan_acquisition_profile_invalid',
      'local acquisitions must have unique sorted commitments');
  }
  return {
    normalized: frozen(normalized),
    bySha256: new Map(normalized.map(item => [item.acquisitionSha256, item])),
  };
}

function acquisitionProfileDigest(acquisitions) {
  return createHash('sha256')
    .update(`APC-VERIFIER-ACQUISITION-PROFILE-V1\0${canonicalJson(acquisitions)}`)
    .digest('hex');
}

export function verifierPlanAcquisitionProfileDigest(value) {
  return acquisitionProfileDigest(checkedLocalAcquisitions(value).normalized);
}

export function admitVerifierPlan(value, {
  goalContract,
  nowMs,
  supportedVerifierFeatures,
  localAcquisitions,
  admittedWitnessProfileSha256,
  admittedAcquisitionProfileSha256,
  contextBindingSha256,
  controllerProgramSha256,
  previousAdmission = null,
} = {}) {
  if (!Number.isSafeInteger(nowMs)) {
    fail('verifier_plan_time_invalid', 'verifier plan admission requires trusted current time');
  }
  let plan = validateVerifierPlan(value, {
    goalContract,
    nowMs,
    contextBindingSha256: checkedSha256(
      contextBindingSha256, 'expected contextBindingSha256',
    ),
    controllerProgramSha256: checkedSha256(
      controllerProgramSha256, 'expected controllerProgramSha256',
    ),
  });
  if (plan.revision === 0) {
    if (previousAdmission !== null) {
      fail('verifier_plan_lineage_invalid', 'initial verifier plan cannot carry a prior admission');
    }
  } else {
    if (!ADMISSIONS.has(previousAdmission) || CONSUMED_ADMISSIONS.has(previousAdmission)) {
      fail('verifier_plan_lineage_invalid',
        'refined verifier plan requires one live exact prior admission');
    }
    plan = validateVerifierPlanRefinement(previousAdmission.plan, plan, {
      goalContract,
      nowMs,
      contextBindingSha256,
      controllerProgramSha256,
    });
  }
  if (!Array.isArray(supportedVerifierFeatures)
    || supportedVerifierFeatures.length > VERIFIER_FEATURES.size
    || new Set(supportedVerifierFeatures).size !== supportedVerifierFeatures.length
    || [...supportedVerifierFeatures].sort().join('\0') !== supportedVerifierFeatures.join('\0')
    || supportedVerifierFeatures.some(feature => !VERIFIER_FEATURES.has(feature))) {
    fail('verifier_plan_support_invalid', 'verifier feature support is invalid');
  }
  const supported = new Set(supportedVerifierFeatures);
  const required = [
    ...plan.processChecks.flatMap(check => check.clauses.map(clause => clause.verifierFeature)),
    ...plan.outcomeChecks.flatMap(check => check.clauses.map(clause => clause.verifierFeature)),
    ...plan.failureConditions.map(condition => condition.verifierFeature),
    ...plan.unknownConditions.map(condition => condition.verifierFeature),
  ];
  if (required.some(feature => !supported.has(feature))) {
    fail('verifier_plan_unsupported', 'verifier plan requires an unsupported feature');
  }
  const acquisitions = checkedLocalAcquisitions(localAcquisitions);
  const requiredAcquisitionSha256 = new Set(plan.processChecks
    .concat(plan.outcomeChecks)
    .flatMap(check => check.clauses.map(clause => clause.acquisitionSha256)));
  if (acquisitions.bySha256.size !== requiredAcquisitionSha256.size
    || acquisitions.normalized.some(acquisition => (
      !requiredAcquisitionSha256.has(acquisition.acquisitionSha256)
    ))) {
    fail('verifier_plan_acquisition_unproved',
      'local acquisition profile must exactly match the verifier plan');
  }
  for (const [kind, checks] of [
    ['process', plan.processChecks], ['outcome', plan.outcomeChecks],
  ]) {
    for (const clause of checks.flatMap(check => check.clauses)) {
      const local = acquisitions.bySha256.get(clause.acquisitionSha256);
      if (!local
        || local.verifierFeature !== clause.verifierFeature
        || local.freshnessClass !== clause.freshnessClass
        || (kind === 'outcome' && FEATURE_INDEPENDENCE.get(local.verifierFeature) !== true)) {
        fail('verifier_plan_acquisition_unproved',
          'verifier plan acquisition is not proven by the local witness profile');
      }
    }
  }
  if (plan.witnessProfileSha256 !== checkedSha256(
    admittedWitnessProfileSha256, 'admittedWitnessProfileSha256',
  )) {
    fail('verifier_plan_witness_profile_unadmitted',
      'verifier plan witness profile is not the locally admitted profile');
  }
  const exactAcquisitionProfileSha256 = acquisitionProfileDigest(acquisitions.normalized);
  if (exactAcquisitionProfileSha256 !== checkedSha256(
    admittedAcquisitionProfileSha256, 'admittedAcquisitionProfileSha256',
  )) {
    fail('verifier_plan_acquisition_profile_unadmitted',
      'verifier plan acquisition profile is not the locally admitted profile');
  }
  const admission = frozen({
    schema: VERIFIER_PLAN_ADMISSION_SCHEMA,
    goalContractDigest: plan.goalContractDigest,
    verifierPlanSha256: verifierPlanDigest(plan, { goalContract }),
    contextBindingSha256: plan.contextBindingSha256,
    controllerProgramSha256: plan.controllerProgramSha256,
    witnessProfileSha256: plan.witnessProfileSha256,
    acquisitionProfileSha256: exactAcquisitionProfileSha256,
    plan,
    candidateOnly: true,
    maySettle: false,
    sourceAuthenticated: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
  ADMISSIONS.add(admission);
  if (previousAdmission !== null) CONSUMED_ADMISSIONS.add(previousAdmission);
  return admission;
}
