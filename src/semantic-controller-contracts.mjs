import { createHash, createPublicKey } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  GOAL_CONTRACT_EFFECT_CLASSES,
  GOAL_CONTRACT_REQUIRED_FEATURES,
  goalContractDigest,
  validateGoalContract,
} from './goal-contract.mjs';
import {
  admitVerifierPlan,
  validateVerifierPlan,
  verifierPlanDigest,
} from './verifier-plan.mjs';

export const CONTEXT_GRAPH_SCHEMA = 'apc-context-graph.v1';
export const CONTEXT_GRAPH_READBACK_SCHEMA = 'apc-context-graph.v2';
export const CONTEXT_READBACK_FACT_SCHEMA = 'apc-context-readback-fact.v1';
export const CANDIDATE_TARGET_SCHEMA = 'apc-candidate-target.v1';
export const SEMANTIC_SCORE_SPEC_SCHEMA = 'apc-semantic-score-spec.v1';
export const CONTROLLER_PROGRAM_SCHEMA = 'apc-controller-program.v1';
export const ACTION_PROPOSAL_SCHEMA = 'apc-action-proposal.v1';
export const PROGRESS_RECEIPT_SCHEMA = 'apc-progress-receipt.v1';
export const OUTCOME_RECEIPT_SCHEMA = 'apc-outcome-receipt.v1';
export const CONTROLLER_VERIFIER_ADMISSION_SCHEMA = 'apc-controller-verifier-admission.v1';
export const CANDIDATE_RESOLUTION_ADMISSION_SCHEMA = 'apc-candidate-resolution-admission.v1';
export const EFFECT_CLASSIFICATION_ADMISSION_SCHEMA = 'apc-effect-classification-admission.v1';
export const JOURNAL_PROVENANCE_ADMISSION_SCHEMA = 'apc-journal-provenance-admission.v1';
export const ACTION_EXECUTION_ADMISSION_SCHEMA = 'apc-action-execution-admission.v1';
export const APPROVAL_EFFECT_RELATION_ADMISSION_SCHEMA =
  'apc-approval-effect-relation-admission.v1';
export const OUTCOME_EVIDENCE_ADMISSION_SCHEMA = 'apc-outcome-evidence-admission.v1';
export const LOCAL_EVIDENCE_ISSUER_SCHEMA = 'apc-local-evidence-issuer.v1';
export const CONTROLLER_RUN_ADMISSION_SCHEMA = 'apc-controller-run-admission.v1';
export const VERIFIER_WITNESS_ADMISSION_SCHEMA = 'apc-verifier-witness-admission.v1';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const REGISTER = /^r[0-9]{1,3}$/u;
const EFFECT_CLASSES = new Set(GOAL_CONTRACT_EFFECT_CLASSES);
const EFFECT_CLASS_RANK = new Map(
  GOAL_CONTRACT_EFFECT_CLASSES.map((effectClass, index) => [effectClass, index]),
);
const ROLES = new Set([
  'button', 'checkbox', 'combobox', 'dialog', 'document', 'form', 'gridcell',
  'heading', 'link', 'listbox', 'menuitem', 'option', 'radio', 'row',
  'searchbox', 'switch', 'tab', 'textbox', 'treeitem', 'unknown',
]);
const TARGET_STATES = new Set([
  'checked', 'disabled', 'editable', 'enabled', 'expanded', 'focusable',
  'inert', 'pressed', 'readonly', 'required', 'selected', 'visible',
]);
const GEOMETRY_CLASSES = new Set([
  'dialog', 'document', 'fixed_overlay', 'inline', 'offscreen', 'virtualized',
]);
const VISIBILITY_CLASSES = new Set(['hidden', 'partially_visible', 'visible']);
const OCCLUSION_CLASSES = new Set(['clear', 'occluded', 'unknown']);
const TAINT_LABELS = new Set([
  'application_content', 'authenticated_business_content', 'cross_origin_content',
  'model_advisory', 'page_claims_untrusted', 'visual_observation',
]);
const DELTA_KINDS = new Set([
  'context_attached', 'context_detached', 'document_changed', 'hydrated',
  'same_document_history', 'target_set_changed', 'runtime_state_changed',
]);
const PENDING_NAVIGATION_CLASSES = new Set([
  'cross_origin_pending', 'new_document', 'none', 'same_document',
]);
const SCORE_RELATIONS = new Set([
  'ancestor_context', 'described_by', 'form_owner', 'labelled_by', 'same_group',
  'same_row',
]);
const SCORE_STATES = new Set(['actionable', 'enabled', 'focusable', 'visible']);
const PROGRAM_OPERATIONS = new Set([
  'activate', 'assert_state', 'branch_present', 'check', 'fill_slot', 'filter',
  'for_each', 'frame_focus', 'inspect', 'join', 'navigate', 'project',
  'query_top_k', 'query_unique', 'repeat_until', 'request_outcome_verifier',
  'scalar_transform', 'scroll', 'select_option', 'sort', 'tab_focus',
  'upload_opaque_file', 'verify_progress', 'wait_for',
]);
const ACTION_OPERATIONS = new Set([
  'activate', 'check', 'fill_slot', 'frame_focus', 'navigate', 'scroll',
  'select_option', 'tab_focus', 'upload_opaque_file',
]);
const CONTEXT_CHANGE_OPERATIONS = new Set(['frame_focus', 'navigate', 'tab_focus']);
const PRIVATE_ACTION_OPERATIONS = new Set(['fill_slot', 'upload_opaque_file']);
const CONTROL_OPERATIONS = new Set(['branch_present', 'for_each', 'repeat_until']);
const PURE_TRANSFORMS = new Set(['filter', 'join', 'project', 'scalar_transform', 'sort']);
const TERMINAL_KINDS = new Set([
  'branch_after_reobserve', 'halt_refused', 'halt_unknown', 'yield_action',
  'yield_reobserve', 'yield_verifier',
]);
const CONFIDENCE_BANDS = new Set(['high', 'low', 'medium']);
const STAGNATION_CLASSES = new Set(['progressed', 'stagnated', 'unknown']);
const OUTCOME_RESULTS = new Set([
  'refused', 'unknown_outcome', 'verified_no_effect', 'verified_result',
]);
const FORM_BEHAVIOR_CLASSES = new Set([
  'explicit_submit_only', 'no_implicit_effect', 'on_change_effect',
  'autosave_effect', 'unknown',
]);
const SEMANTIC_CONTROL_CLASSES = new Set([
  'file_input', 'form_control', 'generic', 'navigation_control', 'none',
]);
const NETWORK_EFFECT_CLASSES = new Set([
  'authentication', 'consequential', 'none', 'read', 'reversible', 'unknown',
]);
const INDEPENDENT_VERIFIER_FEATURES = new Set([
  'account_scope', 'application_readback', 'authenticated_resource',
  'document_commit', 'download_digest', 'journal_settlement', 'outer_response',
]);
const EFFECT_RISK = new Map([
  ['read', 0], ['authentication', 1], ['reversible', 2], ['consequential', 3],
]);
const LOCAL_EVIDENCE_ISSUERS = new WeakSet();
const CONTROLLER_VERIFIER_ADMISSIONS = new WeakSet();
const CANDIDATE_RESOLUTION_ADMISSIONS = new WeakSet();
const EFFECT_CLASSIFICATION_ADMISSIONS = new WeakSet();
const VALIDATED_ACTION_PROPOSALS = new WeakMap();
const JOURNAL_PROVENANCE_ADMISSIONS = new WeakSet();
const ACTION_EXECUTION_ADMISSIONS = new WeakSet();
const APPROVAL_EFFECT_RELATION_ADMISSIONS = new WeakSet();
const OUTCOME_EVIDENCE_ADMISSIONS = new WeakSet();
const CONTROLLER_RUN_ADMISSIONS = new WeakSet();
const VERIFIER_WITNESS_ADMISSIONS = new WeakSet();
const PROGRESS_RECEIPT_ADMISSIONS = new WeakSet();
const ADMISSION_ISSUERS = new WeakMap();
const CONSUMED_RUN_ROOTS = new WeakSet();
const CONSUMED_RESOLUTION_ACTIONS = new WeakSet();
const CONSUMED_JOURNALS = new WeakSet();
const CONSUMED_EXECUTIONS = new WeakSet();
const CONSUMED_APPROVAL_EFFECT_RELATIONS = new WeakSet();
const CONSUMED_PROGRESS_RECEIPTS = new WeakSet();
const CONSUMED_WITNESSES = new WeakSet();
const RESOLUTION_RUNS = new WeakMap();
const PROGRESS_EXECUTIONS = new WeakMap();
const PROGRESS_RESOLUTIONS = new WeakMap();
const WITNESS_EXECUTIONS = new WeakMap();
const APPROVAL_RELATION_EXECUTIONS = new WeakMap();
const WITNESS_APPROVAL_RELATIONS = new WeakMap();
const EXECUTION_APPROVAL_RELATIONS = new WeakMap();
const ISSUER_RUN_IDS = new Map();
const ISSUER_TRUST_DIGESTS = new WeakMap();
const ISSUER_RUN_INTENTS = new Map();
const ISSUER_DURABLE_INTENTS = new Map();
const APPROVAL_EFFECT_MAX_FRESHNESS_MS = 30_000;

export class SemanticControllerContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SemanticControllerContractError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new SemanticControllerContractError(code, message);
}

function canonicalPreflight(value) {
  try {
    canonicalJson(value);
  } catch {
    fail('semantic_controller_canonical_invalid',
      'semantic controller contract must be strict plain canonical JSON');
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
    fail('semantic_controller_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function checkedSha256(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('semantic_controller_commitment_invalid',
      `${field} must be a lowercase SHA-256 commitment`);
  }
  return value;
}

function checkedId(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    fail('semantic_controller_identifier_invalid', `${field} must be a bounded identifier`);
  }
  return value;
}

function checkedUuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('semantic_controller_identifier_invalid', `${field} must be a UUID`);
  }
  return value;
}

function checkedRegister(value, field) {
  if (typeof value !== 'string' || !REGISTER.test(value)) {
    fail('semantic_controller_register_invalid', `${field} must be a bounded typed register`);
  }
  return value;
}

function checkedInteger(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('semantic_controller_bound_invalid', `${field} is outside its fixed integer bound`);
  }
  return value;
}

function checkedVocabulary(value, allowed, field) {
  if (typeof value !== 'string' || !allowed.has(value)) {
    fail('semantic_controller_vocabulary_invalid', `${field} is unsupported`);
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
    fail('semantic_controller_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((entry, index) => item(entry, `${field}[${index}]`));
  const expected = [...normalized].sort(rank
    ? (left, right) => rank.get(left) - rank.get(right)
    : compareCodeUnits);
  if (new Set(normalized).size !== normalized.length
    || expected.join('\0') !== normalized.join('\0')
    || (allowed && normalized.some(entry => !allowed.has(entry)))) {
    fail('semantic_controller_vocabulary_invalid',
      `${field} is duplicate, unsorted, or unsupported`);
  }
  return normalized;
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

function domainDigest(domain, value) {
  return createHash('sha256')
    .update(`${domain}\0${canonicalJson(value)}`)
    .digest('hex');
}

function checkedGoal(goalContract) {
  try {
    return validateGoalContract(goalContract);
  } catch {
    fail('semantic_controller_goal_invalid',
      'semantic controller contract requires one valid immutable GoalContract');
  }
}

function checkedEffects(value, field, { minimum = 0 } = {}) {
  return checkedSortedSet(value, {
    field,
    allowed: EFFECT_CLASSES,
    minimum,
    maximum: EFFECT_CLASSES.size,
    rank: EFFECT_CLASS_RANK,
  });
}

export function createLocalEvidenceIssuer(value) {
  exactKeys(value, [
    'issuerId', 'privateKey', 'publicKey', 'sourceBinarySha256',
  ], 'local evidence issuer');
  if (!value.privateKey || !value.publicKey
    || value.privateKey.asymmetricKeyType !== 'ed25519'
    || value.publicKey.asymmetricKeyType !== 'ed25519'
    || !createPublicKey(value.privateKey).equals(value.publicKey)) {
    fail('semantic_controller_source_unadmitted',
      'local evidence issuer requires possession of one matching Ed25519 key pair');
  }
  const publicKeySpki = value.publicKey.export({ format: 'der', type: 'spki' });
  const publicKeySpkiSha256 = createHash('sha256').update(publicKeySpki).digest('hex');
  const issuer = frozen({
    schema: LOCAL_EVIDENCE_ISSUER_SCHEMA,
    issuerId: checkedUuid(value.issuerId, 'issuerId'),
    sourceBinarySha256: checkedSha256(value.sourceBinarySha256, 'sourceBinarySha256'),
    publicKeySpkiSha256,
  });
  LOCAL_EVIDENCE_ISSUERS.add(issuer);
  ISSUER_TRUST_DIGESTS.set(issuer, publicKeySpkiSha256);
  return issuer;
}

function checkedIssuer(value) {
  if (!LOCAL_EVIDENCE_ISSUERS.has(value)) {
    fail('semantic_controller_source_unadmitted',
      'evidence must come from one live module-branded local issuer');
  }
  return value;
}

function checkedIssuerTrust(issuer, trustedIssuerPublicKeySpkiSha256) {
  const expected = checkedSha256(
    trustedIssuerPublicKeySpkiSha256, 'trustedIssuerPublicKeySpkiSha256',
  );
  if (ISSUER_TRUST_DIGESTS.get(checkedIssuer(issuer)) !== expected) {
    fail('semantic_controller_source_untrusted',
      'local evidence source does not match the independently pinned issuer key');
  }
  return expected;
}

function issuerTrustRealm(issuer) {
  const source = checkedIssuer(issuer);
  return domainDigest('APC-LOCAL-EVIDENCE-TRUST-REALM-V1', {
    publicKeySpkiSha256: ISSUER_TRUST_DIGESTS.get(source),
  });
}

function checkedVerifierAccountScope(value, goal) {
  const accountScopeSha256 = checkedSha256(value, 'accountScopeSha256', {
    nullable: true,
  });
  if (accountScopeSha256 !== null) return accountScopeSha256;
  const accountlessSubgoalKinds = new Set([
    'fill', 'inspect', 'navigate', 'read', 'select',
  ]);
  const accountlessVerifierFeatures = new Set([
    'application_readback', 'browser_semantic_progress',
  ]);
  const accountlessPredicateSubjects = new Set([
    'application', 'argument', 'resource', 'subgoal',
  ]);
  const accountlessPredicateOperators = new Set([
    'absent', 'contains', 'equals', 'exists', 'matches_digest',
  ]);
  const accountlessPredicate = predicate => (
    accountlessPredicateSubjects.has(predicate.subjectKind)
    && accountlessPredicateOperators.has(predicate.operator)
  );
  const isStrictAccountlessRead = goal.privateArgumentSlots.length === 0
    && goal.allowedEffectClasses.length === 1
    && goal.allowedEffectClasses[0] === 'read'
    && goal.allowedVerifierFeatures.length === accountlessVerifierFeatures.size
    && goal.allowedVerifierFeatures.every(feature => accountlessVerifierFeatures.has(feature))
    && goal.processPredicates.length > 0
    && goal.subgoals.every(subgoal => accountlessSubgoalKinds.has(subgoal.kind)
      && subgoal.privateArgumentRefs.length === 0
      && subgoal.processPredicateRefs.length > 0
      && subgoal.allowedEffectClasses.length === 1
      && subgoal.allowedEffectClasses[0] === 'read')
    && goal.processPredicates.every(
      predicate => accountlessPredicate(predicate)
        && predicate.evidenceRequirement === 'browser_semantic_progress',
    )
    && goal.outcomePredicates.every(
      predicate => accountlessPredicate(predicate)
        && predicate.evidenceRequirement === 'application_readback',
    );
  if (!isStrictAccountlessRead) {
    fail('semantic_controller_account_mismatch',
      'an accountless verifier scope is limited to private-free read-only goals');
  }
  return null;
}

export function admitControllerVerifierPlan(value, options = {}) {
  const issuer = checkedIssuer(options.issuer);
  const goal = checkedGoal(options.goalContract);
  const trustedIssuerPublicKeySpkiSha256 = checkedIssuerTrust(
    issuer, options.trustedIssuerPublicKeySpkiSha256,
  );
  let localAdmission;
  try {
    localAdmission = admitVerifierPlan(value, options);
  } catch {
    fail('semantic_controller_verifier_plan_invalid',
      'controller verifier plan did not pass local deterministic admission');
  }
  const admission = frozen({
    schema: CONTROLLER_VERIFIER_ADMISSION_SCHEMA,
    issuerId: issuer.issuerId,
    sourceBinarySha256: issuer.sourceBinarySha256,
    goalContractDigest: localAdmission.goalContractDigest,
    verifierPlanSha256: localAdmission.verifierPlanSha256,
    contextBindingSha256: localAdmission.contextBindingSha256,
    controllerProgramSha256: localAdmission.controllerProgramSha256,
    witnessProfileSha256: localAdmission.witnessProfileSha256,
    acquisitionProfileSha256: localAdmission.acquisitionProfileSha256,
    accountScopeSha256: checkedVerifierAccountScope(options.accountScopeSha256, goal),
    trustedIssuerPublicKeySpkiSha256,
    plan: localAdmission.plan,
    candidateOnly: true,
    maySettle: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
  CONTROLLER_VERIFIER_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, issuer);
  return admission;
}

function checkedVerifierAdmission(value, goal, expectedIssuer = null) {
  if (!CONTROLLER_VERIFIER_ADMISSIONS.has(value)
    || value.goalContractDigest !== goalContractDigest(goal)
    || (expectedIssuer !== null && ADMISSION_ISSUERS.get(value) !== checkedIssuer(expectedIssuer))) {
    fail('semantic_controller_verifier_plan_unadmitted',
      'operation requires one live module-branded VerifierPlan admission');
  }
  return value;
}

function checkedLineage(value, field, { minimum = 1, maximum = 32 } = {}) {
  return checkedSortedOrOrderedIds(value, field, { minimum, maximum, unique: true });
}

function checkedSortedOrOrderedIds(value, field, {
  minimum = 0,
  maximum = 128,
  unique = true,
} = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail('semantic_controller_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((entry, index) => checkedId(entry, `${field}[${index}]`));
  if (unique && new Set(normalized).size !== normalized.length) {
    fail('semantic_controller_lineage_invalid', `${field} must not repeat identifiers`);
  }
  return normalized;
}

function normalizeCandidate(value, field = 'candidate target') {
  exactKeys(value, [
    'accessibleNameSha256', 'candidateId', 'candidateViewGeneration',
    'contextId', 'documentGeneration', 'effectHints', 'exactOriginSha256',
    'formBehaviorClass', 'formRelationSha256', 'frameLineage', 'geometryClass',
    'goalSubjectSha256', 'localTextSha256', 'networkEffectClass', 'observedValueSha256',
    'occlusion', 'resolverRecipeSha256', 'role', 'schema', 'semanticControlClass',
    'relationClasses', 'semanticTokenSha256', 'sourceProvenanceSha256', 'state', 'visibility',
  ], field);
  if (value.schema !== CANDIDATE_TARGET_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'candidate target schema is unsupported');
  }
  const state = checkedSortedSet(value.state, {
    field: `${field}.state`, allowed: TARGET_STATES, maximum: TARGET_STATES.size,
  });
  const visibility = checkedVocabulary(
    value.visibility, VISIBILITY_CLASSES, `${field}.visibility`,
  );
  if ((state.includes('enabled') && state.includes('disabled'))
    || (visibility === 'hidden' && state.includes('visible'))
    || (visibility !== 'hidden' && !state.includes('visible'))) {
    fail('semantic_controller_candidate_invalid', `${field} has contradictory current state`);
  }
  return {
    schema: CANDIDATE_TARGET_SCHEMA,
    candidateId: checkedId(value.candidateId, `${field}.candidateId`),
    candidateViewGeneration: checkedInteger(
      value.candidateViewGeneration, `${field}.candidateViewGeneration`, 0,
      Number.MAX_SAFE_INTEGER,
    ),
    contextId: checkedId(value.contextId, `${field}.contextId`),
    frameLineage: checkedLineage(value.frameLineage, `${field}.frameLineage`),
    exactOriginSha256: checkedSha256(value.exactOriginSha256, `${field}.exactOriginSha256`),
    documentGeneration: checkedInteger(
      value.documentGeneration, `${field}.documentGeneration`, 0, Number.MAX_SAFE_INTEGER,
    ),
    role: checkedVocabulary(value.role, ROLES, `${field}.role`),
    accessibleNameSha256: checkedSha256(
      value.accessibleNameSha256, `${field}.accessibleNameSha256`, { nullable: true },
    ),
    state,
    formRelationSha256: checkedSha256(
      value.formRelationSha256, `${field}.formRelationSha256`, { nullable: true },
    ),
    localTextSha256: checkedSha256(
      value.localTextSha256, `${field}.localTextSha256`, { nullable: true },
    ),
    semanticTokenSha256: checkedSortedSet(value.semanticTokenSha256, {
      field: `${field}.semanticTokenSha256`, item: checkedSha256, maximum: 64,
    }),
    relationClasses: checkedSortedSet(value.relationClasses, {
      field: `${field}.relationClasses`, allowed: SCORE_RELATIONS,
      maximum: SCORE_RELATIONS.size,
    }),
    geometryClass: checkedVocabulary(
      value.geometryClass, GEOMETRY_CLASSES, `${field}.geometryClass`,
    ),
    visibility,
    occlusion: checkedVocabulary(value.occlusion, OCCLUSION_CLASSES, `${field}.occlusion`),
    effectHints: checkedSortedSet(value.effectHints, {
      field: `${field}.effectHints`,
      allowed: new Set([...GOAL_CONTRACT_EFFECT_CLASSES, 'unknown']),
      minimum: 1,
      maximum: GOAL_CONTRACT_EFFECT_CLASSES.length + 1,
    }),
    formBehaviorClass: checkedVocabulary(
      value.formBehaviorClass, FORM_BEHAVIOR_CLASSES, `${field}.formBehaviorClass`,
    ),
    networkEffectClass: checkedVocabulary(
      value.networkEffectClass, NETWORK_EFFECT_CLASSES, `${field}.networkEffectClass`,
    ),
    semanticControlClass: checkedVocabulary(
      value.semanticControlClass, SEMANTIC_CONTROL_CLASSES, `${field}.semanticControlClass`,
    ),
    goalSubjectSha256: checkedSortedSet(value.goalSubjectSha256, {
      field: `${field}.goalSubjectSha256`, item: checkedSha256, maximum: 128,
    }),
    observedValueSha256: checkedSortedSet(value.observedValueSha256, {
      field: `${field}.observedValueSha256`, item: checkedSha256, maximum: 128,
    }),
    resolverRecipeSha256: checkedSha256(
      value.resolverRecipeSha256, `${field}.resolverRecipeSha256`,
    ),
    sourceProvenanceSha256: checkedSha256(
      value.sourceProvenanceSha256, `${field}.sourceProvenanceSha256`,
    ),
  };
}

function normalizeContext(value, field) {
  exactKeys(value, [
    'accountScopeSha256', 'contextId', 'contextViewGeneration', 'documentGeneration',
    'exactOriginSha256', 'frameLineage', 'openerContextId', 'openerLineage',
    'parentContextId', 'sourceProvenanceSha256', 'tabId', 'urlSha256',
  ], field);
  return {
    accountScopeSha256: checkedSha256(
      value.accountScopeSha256, `${field}.accountScopeSha256`, { nullable: true },
    ),
    contextId: checkedId(value.contextId, `${field}.contextId`),
    tabId: checkedId(value.tabId, `${field}.tabId`),
    parentContextId: checkedId(value.parentContextId, `${field}.parentContextId`, {
      nullable: true,
    }),
    openerContextId: checkedId(value.openerContextId, `${field}.openerContextId`, {
      nullable: true,
    }),
    openerLineage: checkedSortedOrOrderedIds(value.openerLineage, `${field}.openerLineage`, {
      maximum: 16,
    }),
    frameLineage: checkedLineage(value.frameLineage, `${field}.frameLineage`),
    exactOriginSha256: checkedSha256(value.exactOriginSha256, `${field}.exactOriginSha256`),
    urlSha256: checkedSha256(value.urlSha256, `${field}.urlSha256`),
    documentGeneration: checkedInteger(
      value.documentGeneration, `${field}.documentGeneration`, 0, Number.MAX_SAFE_INTEGER,
    ),
    contextViewGeneration: checkedInteger(
      value.contextViewGeneration, `${field}.contextViewGeneration`, 0,
      Number.MAX_SAFE_INTEGER,
    ),
    sourceProvenanceSha256: checkedSha256(
      value.sourceProvenanceSha256, `${field}.sourceProvenanceSha256`,
    ),
  };
}

function normalizeDelta(value, field) {
  exactKeys(value, [
    'afterViewGeneration', 'beforeViewGeneration', 'contextId', 'deltaId',
    'kind', 'sourceProvenanceSha256',
  ], field);
  const beforeViewGeneration = checkedInteger(
    value.beforeViewGeneration, `${field}.beforeViewGeneration`, 0, Number.MAX_SAFE_INTEGER,
  );
  const afterViewGeneration = checkedInteger(
    value.afterViewGeneration, `${field}.afterViewGeneration`, 1, Number.MAX_SAFE_INTEGER,
  );
  if (afterViewGeneration <= beforeViewGeneration) {
    fail('semantic_controller_generation_invalid', `${field} does not advance the view generation`);
  }
  return {
    deltaId: checkedId(value.deltaId, `${field}.deltaId`),
    kind: checkedVocabulary(value.kind, DELTA_KINDS, `${field}.kind`),
    contextId: checkedId(value.contextId, `${field}.contextId`),
    beforeViewGeneration,
    afterViewGeneration,
    sourceProvenanceSha256: checkedSha256(
      value.sourceProvenanceSha256, `${field}.sourceProvenanceSha256`,
    ),
  };
}

function normalizeReadbackFact(value, field, {
  contextById,
  viewGeneration,
} = {}) {
  exactKeys(value, [
    'contextId', 'documentGeneration', 'exactOriginSha256', 'factId',
    'goalSubjectSha256', 'observedValueSha256', 'schema', 'sourceProvenanceSha256',
    'viewGeneration',
  ], field);
  if (value.schema !== CONTEXT_READBACK_FACT_SCHEMA) {
    fail('semantic_controller_schema_unsupported', `${field} schema is unsupported`);
  }
  const contextId = checkedId(value.contextId, `${field}.contextId`);
  const context = contextById.get(contextId);
  const exactOriginSha256 = checkedSha256(
    value.exactOriginSha256, `${field}.exactOriginSha256`,
  );
  const documentGeneration = checkedInteger(
    value.documentGeneration, `${field}.documentGeneration`, 0, Number.MAX_SAFE_INTEGER,
  );
  const factViewGeneration = checkedInteger(
    value.viewGeneration, `${field}.viewGeneration`, 0, Number.MAX_SAFE_INTEGER,
  );
  if (!context || exactOriginSha256 !== context.exactOriginSha256
    || documentGeneration !== context.documentGeneration
    || factViewGeneration !== viewGeneration) {
    fail('semantic_controller_readback_stale',
      `${field} is detached from its exact current context, origin, document, or view`);
  }
  return {
    schema: CONTEXT_READBACK_FACT_SCHEMA,
    factId: checkedId(value.factId, `${field}.factId`),
    contextId,
    exactOriginSha256,
    documentGeneration,
    viewGeneration: factViewGeneration,
    goalSubjectSha256: checkedSortedSet(value.goalSubjectSha256, {
      field: `${field}.goalSubjectSha256`, item: checkedSha256, maximum: 128,
    }),
    observedValueSha256: checkedSortedSet(value.observedValueSha256, {
      field: `${field}.observedValueSha256`, item: checkedSha256, maximum: 128,
    }),
    sourceProvenanceSha256: checkedSha256(
      value.sourceProvenanceSha256, `${field}.sourceProvenanceSha256`,
    ),
  };
}

function normalizeContextGraph(value, { goalContract }) {
  canonicalPreflight(value);
  const schema = value.schema;
  const isReadbackGraph = schema === CONTEXT_GRAPH_READBACK_SCHEMA;
  // A bare historical v2 label was never a valid graph. Keep that obsolete
  // shape fail-closed rather than treating it as a partially admitted v2.
  if (isReadbackGraph && !Object.hasOwn(value, 'readbackFacts')) {
    fail('semantic_controller_schema_unsupported', 'context graph schema is unsupported');
  }
  exactKeys(value, isReadbackGraph ? [
    'browserAuthority', 'budgets', 'contexts', 'deltas', 'goalContractDigest',
    'grantsAuthority', 'graphId', 'observationDigest', 'observationEpoch',
    'pendingNavigationClass', 'readbackFacts', 'schema', 'taintLabels', 'targets',
    'topLevelContextId', 'viewGeneration',
  ] : [
    'browserAuthority', 'budgets', 'contexts', 'deltas', 'goalContractDigest',
    'grantsAuthority', 'graphId', 'observationDigest', 'observationEpoch',
    'pendingNavigationClass', 'schema', 'taintLabels', 'targets',
    'topLevelContextId', 'viewGeneration',
  ], 'context graph');
  if (schema !== CONTEXT_GRAPH_SCHEMA && schema !== CONTEXT_GRAPH_READBACK_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'context graph schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false) {
    fail('semantic_controller_authority_forbidden',
      'context graph cannot grant authority or browser access');
  }
  const goal = checkedGoal(goalContract);
  const exactGoalDigest = goalContractDigest(goal);
  if (value.goalContractDigest !== exactGoalDigest) {
    fail('semantic_controller_goal_mismatch', 'context graph is detached from its exact goal');
  }
  const viewGeneration = checkedInteger(
    value.viewGeneration, 'viewGeneration', 0, Number.MAX_SAFE_INTEGER,
  );
  if (!Array.isArray(value.contexts) || value.contexts.length < 1 || value.contexts.length > 64) {
    fail('semantic_controller_bound_invalid', 'contexts exceed their fixed bound');
  }
  const contexts = value.contexts.map((context, index) => (
    normalizeContext(context, `contexts[${index}]`)
  ));
  if (new Set(contexts.map(context => context.contextId)).size !== contexts.length
    || [...contexts].sort((a, b) => compareCodeUnits(a.contextId, b.contextId))
      .some((context, index) => context !== contexts[index])) {
    fail('semantic_controller_lineage_invalid', 'contexts must have unique sorted IDs');
  }
  const contextById = new Map(contexts.map(context => [context.contextId, context]));
  const topLevelContextId = checkedId(value.topLevelContextId, 'topLevelContextId');
  const top = contextById.get(topLevelContextId);
  if (!top || top.parentContextId !== null || top.openerContextId !== null
    || top.frameLineage.length !== 1 || top.frameLineage[0] !== top.contextId
    || top.openerLineage.length !== 0) {
    fail('semantic_controller_lineage_invalid',
      'topLevelContextId must name the closed root frame and opener lineage');
  }
  const allowedOrigins = new Set(goal.originTransitionPolicy.allowedOriginSha256);
  for (const context of contexts) {
    if (context.contextViewGeneration !== viewGeneration
      || !allowedOrigins.has(context.exactOriginSha256)) {
      fail('semantic_controller_generation_invalid',
        'context view generation or origin is outside the exact current goal scope');
    }
    if (context.parentContextId === null) {
      if (context.frameLineage.length !== 1 || context.frameLineage[0] !== context.contextId) {
        fail('semantic_controller_lineage_invalid', 'root context has an invalid frame lineage');
      }
      if (context.contextId !== topLevelContextId) {
        const opener = contextById.get(context.openerContextId);
        if (!opener || context.openerLineage.length < 1
          || context.openerLineage.at(-1) !== opener.contextId
          || canonicalJson(context.openerLineage)
            !== canonicalJson([...opener.openerLineage, opener.contextId])) {
          fail('semantic_controller_lineage_invalid', 'popup context has an invalid opener lineage');
        }
      }
    } else {
      const parent = contextById.get(context.parentContextId);
      if (!parent || parent.tabId !== context.tabId || context.openerContextId !== null
        || context.openerLineage.length !== 0
        || canonicalJson(context.frameLineage)
          !== canonicalJson([...parent.frameLineage, context.contextId])) {
        fail('semantic_controller_lineage_invalid', 'child context has an invalid frame lineage');
      }
    }
  }
  if (!Array.isArray(value.targets) || value.targets.length > 4096) {
    fail('semantic_controller_bound_invalid', 'targets exceed their fixed bound');
  }
  const targets = value.targets.map((target, index) => (
    normalizeCandidate(target, `targets[${index}]`)
  ));
  if (new Set(targets.map(target => target.candidateId)).size !== targets.length
    || [...targets].sort((a, b) => compareCodeUnits(a.candidateId, b.candidateId))
      .some((target, index) => target !== targets[index])) {
    fail('semantic_controller_candidate_invalid', 'candidate targets must have unique sorted IDs');
  }
  for (const target of targets) {
    const context = contextById.get(target.contextId);
    if (!context
      || target.candidateViewGeneration !== viewGeneration
      || target.documentGeneration !== context.documentGeneration
      || target.exactOriginSha256 !== context.exactOriginSha256
      || canonicalJson(target.frameLineage) !== canonicalJson(context.frameLineage)) {
      fail('semantic_controller_candidate_stale',
        'candidate target is detached from its exact frame, origin, document, or view');
    }
  }
  if (!Array.isArray(value.deltas) || value.deltas.length > 512) {
    fail('semantic_controller_bound_invalid', 'deltas exceed their fixed bound');
  }
  const deltas = value.deltas.map((delta, index) => normalizeDelta(delta, `deltas[${index}]`));
  if (new Set(deltas.map(delta => delta.deltaId)).size !== deltas.length
    || [...deltas].sort((a, b) => compareCodeUnits(a.deltaId, b.deltaId))
      .some((delta, index) => delta !== deltas[index])
    || deltas.some(delta => !contextById.has(delta.contextId)
      || delta.afterViewGeneration > viewGeneration)) {
    fail('semantic_controller_generation_invalid', 'context deltas are detached or unordered');
  }
  const readbackFacts = isReadbackGraph
    ? (() => {
      if (!Array.isArray(value.readbackFacts) || value.readbackFacts.length > 128) {
        fail('semantic_controller_bound_invalid', 'readback facts exceed their fixed capture bound');
      }
      const facts = value.readbackFacts.map((fact, index) => normalizeReadbackFact(
        fact, `readbackFacts[${index}]`, { contextById, viewGeneration },
      ));
      if (new Set(facts.map(fact => fact.factId)).size !== facts.length
        || [...facts].sort((left, right) => compareCodeUnits(left.factId, right.factId))
          .some((fact, index) => fact !== facts[index])) {
        fail('semantic_controller_readback_invalid',
          'readback facts must have unique sorted fixed identities');
      }
      return facts;
    })()
    : [];
  exactKeys(value.budgets, isReadbackGraph ? [
    'capturedContexts', 'capturedDeltas', 'capturedReadbackFacts', 'capturedTargets',
    'maximumContexts', 'maximumDeltas', 'maximumReadbackFacts', 'maximumTargets',
  ] : [
    'capturedContexts', 'capturedDeltas', 'capturedTargets', 'maximumContexts',
    'maximumDeltas', 'maximumTargets',
  ], 'budgets');
  const budgets = {
    maximumContexts: checkedInteger(value.budgets.maximumContexts, 'budgets.maximumContexts', 1, 64),
    maximumTargets: checkedInteger(value.budgets.maximumTargets, 'budgets.maximumTargets', 1, 4096),
    maximumDeltas: checkedInteger(value.budgets.maximumDeltas, 'budgets.maximumDeltas', 0, 512),
    capturedContexts: checkedInteger(value.budgets.capturedContexts, 'budgets.capturedContexts', 1, 64),
    capturedTargets: checkedInteger(value.budgets.capturedTargets, 'budgets.capturedTargets', 0, 4096),
    capturedDeltas: checkedInteger(value.budgets.capturedDeltas, 'budgets.capturedDeltas', 0, 512),
    ...(isReadbackGraph ? {
      maximumReadbackFacts: checkedInteger(
        value.budgets.maximumReadbackFacts, 'budgets.maximumReadbackFacts', 128, 128,
      ),
      capturedReadbackFacts: checkedInteger(
        value.budgets.capturedReadbackFacts, 'budgets.capturedReadbackFacts', 0, 128,
      ),
    } : {}),
  };
  if (budgets.capturedContexts !== contexts.length
    || budgets.capturedTargets !== targets.length
    || budgets.capturedDeltas !== deltas.length
    || isReadbackGraph && (budgets.capturedReadbackFacts !== readbackFacts.length
      || readbackFacts.length > budgets.maximumReadbackFacts)
    || contexts.length > budgets.maximumContexts
    || targets.length > budgets.maximumTargets
    || deltas.length > budgets.maximumDeltas) {
    fail('semantic_controller_bound_invalid', 'context graph exceeds or misstates its capture budget');
  }
  const taintLabels = checkedSortedSet(value.taintLabels, {
    field: 'taintLabels', allowed: TAINT_LABELS, minimum: 2, maximum: TAINT_LABELS.size,
  });
  if (!taintLabels.includes('application_content')
    || !taintLabels.includes('page_claims_untrusted')) {
    fail('semantic_controller_taint_invalid',
      'context graph must retain application and page-claim taint');
  }
  return frozen({
    schema,
    graphId: checkedUuid(value.graphId, 'graphId'),
    goalContractDigest: exactGoalDigest,
    observationEpoch: checkedInteger(
      value.observationEpoch, 'observationEpoch', 0, Number.MAX_SAFE_INTEGER,
    ),
    observationDigest: checkedSha256(value.observationDigest, 'observationDigest'),
    viewGeneration,
    topLevelContextId,
    contexts,
    targets,
    deltas,
    ...(isReadbackGraph ? { readbackFacts } : {}),
    pendingNavigationClass: checkedVocabulary(
      value.pendingNavigationClass, PENDING_NAVIGATION_CLASSES, 'pendingNavigationClass',
    ),
    budgets,
    taintLabels,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function validateContextGraph(value, { goalContract } = {}) {
  return normalizeContextGraph(value, { goalContract });
}

export function contextGraphDigest(value, { goalContract } = {}) {
  const graph = validateContextGraph(value, { goalContract });
  return domainDigest(
    graph.schema === CONTEXT_GRAPH_READBACK_SCHEMA
      ? 'APC-CONTEXT-GRAPH-V2' : 'APC-CONTEXT-GRAPH-V1',
    graph,
  );
}

export function validateCandidateTarget(value, { contextGraph, goalContract } = {}) {
  canonicalPreflight(value);
  const graph = validateContextGraph(contextGraph, { goalContract });
  const candidate = normalizeCandidate(value);
  const exact = graph.targets.find(target => target.candidateId === candidate.candidateId);
  if (!exact || canonicalJson(exact) !== canonicalJson(candidate)) {
    fail('semantic_controller_candidate_stale',
      'candidate target is not an exact member of the current ContextGraph');
  }
  return frozen(candidate);
}

export function candidateTargetDigest(value, { contextGraph, goalContract } = {}) {
  return domainDigest(
    'APC-CANDIDATE-TARGET-V1',
    validateCandidateTarget(value, { contextGraph, goalContract }),
  );
}

function checkedWeightedTerms(value, field, {
  minimum = 0,
  maximum = 64,
  sign = 'either',
} = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail('semantic_controller_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((term, index) => {
    exactKeys(term, ['termSha256', 'weight'], `${field}[${index}]`);
    return {
      termSha256: checkedSha256(term.termSha256, `${field}[${index}].termSha256`),
      weight: checkedInteger(term.weight, `${field}[${index}].weight`, -100, 100),
    };
  });
  if (normalized.some(term => term.weight === 0
      || (sign === 'positive' && term.weight < 0)
      || (sign === 'negative' && term.weight > 0))
    || new Set(normalized.map(term => term.termSha256)).size !== normalized.length
    || [...normalized].sort((a, b) => compareCodeUnits(a.termSha256, b.termSha256))
      .some((term, index) => term !== normalized[index])) {
    fail('semantic_controller_score_invalid', `${field} must be nonzero, unique, and sorted`);
  }
  return normalized;
}

function normalizeSemanticScoreSpec(value, { goalContract }) {
  canonicalPreflight(value);
  exactKeys(value, [
    'ambiguityMargin', 'browserAuthority', 'executable', 'forbiddenEffectClasses',
    'goalContractDigest', 'grantsAuthority', 'maximumCandidates',
    'negativeTerms', 'neighborhoodTerms', 'positiveTerms', 'requiredRelations',
    'roleWeights', 'schema', 'specId', 'stateRequirements', 'subgoalId',
    'unknownEffectsRefuse',
  ], 'semantic score spec');
  if (value.schema !== SEMANTIC_SCORE_SPEC_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'semantic score spec schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false
    || value.executable !== false || value.unknownEffectsRefuse !== true) {
    fail('semantic_controller_authority_forbidden',
      'semantic score spec must be non-executable and refuse unknown effects');
  }
  const goal = checkedGoal(goalContract);
  const exactGoalDigest = goalContractDigest(goal);
  if (value.goalContractDigest !== exactGoalDigest) {
    fail('semantic_controller_goal_mismatch', 'score spec is detached from its exact goal');
  }
  const subgoalId = checkedId(value.subgoalId, 'subgoalId');
  const subgoal = goal.subgoals.find(item => item.subgoalId === subgoalId);
  if (!subgoal) fail('semantic_controller_goal_mismatch', 'score spec subgoal is detached');
  const forbiddenEffectClasses = checkedEffects(value.forbiddenEffectClasses, 'forbiddenEffectClasses');
  const expectedForbidden = GOAL_CONTRACT_EFFECT_CLASSES.filter(
    effectClass => !subgoal.allowedEffectClasses.includes(effectClass),
  );
  if (canonicalJson(forbiddenEffectClasses) !== canonicalJson(expectedForbidden)) {
    fail('semantic_controller_effect_crossing',
      'score spec must forbid every effect outside its exact subgoal scope');
  }
  if (!Array.isArray(value.roleWeights) || value.roleWeights.length < 1
    || value.roleWeights.length > ROLES.size) {
    fail('semantic_controller_bound_invalid', 'roleWeights exceed their fixed bound');
  }
  const roleWeights = value.roleWeights.map((entry, index) => {
    exactKeys(entry, ['role', 'weight'], `roleWeights[${index}]`);
    return {
      role: checkedVocabulary(entry.role, ROLES, `roleWeights[${index}].role`),
      weight: checkedInteger(entry.weight, `roleWeights[${index}].weight`, -100, 100),
    };
  });
  if (roleWeights.some(item => item.weight === 0)
    || new Set(roleWeights.map(item => item.role)).size !== roleWeights.length
    || [...roleWeights].sort((a, b) => compareCodeUnits(a.role, b.role))
      .some((item, index) => item !== roleWeights[index])) {
    fail('semantic_controller_score_invalid', 'roleWeights must be nonzero, unique, and sorted');
  }
  const stateRequirements = checkedSortedSet(value.stateRequirements, {
    field: 'stateRequirements', allowed: SCORE_STATES, minimum: 2, maximum: SCORE_STATES.size,
  });
  if (!stateRequirements.includes('actionable') || !stateRequirements.includes('visible')) {
    fail('semantic_controller_score_invalid', 'scoring must retain actionability and visibility');
  }
  return frozen({
    schema: SEMANTIC_SCORE_SPEC_SCHEMA,
    specId: checkedUuid(value.specId, 'specId'),
    goalContractDigest: exactGoalDigest,
    subgoalId,
    positiveTerms: checkedWeightedTerms(value.positiveTerms, 'positiveTerms', {
      minimum: 1, sign: 'positive',
    }),
    negativeTerms: checkedWeightedTerms(value.negativeTerms, 'negativeTerms', {
      sign: 'negative',
    }),
    roleWeights,
    stateRequirements,
    neighborhoodTerms: checkedWeightedTerms(value.neighborhoodTerms, 'neighborhoodTerms'),
    requiredRelations: checkedSortedSet(value.requiredRelations, {
      field: 'requiredRelations', allowed: SCORE_RELATIONS, maximum: SCORE_RELATIONS.size,
    }),
    forbiddenEffectClasses,
    maximumCandidates: checkedInteger(value.maximumCandidates, 'maximumCandidates', 1, 20),
    ambiguityMargin: checkedInteger(value.ambiguityMargin, 'ambiguityMargin', 1, 100),
    unknownEffectsRefuse: true,
    executable: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function validateSemanticScoreSpec(value, { goalContract } = {}) {
  return normalizeSemanticScoreSpec(value, { goalContract });
}

export function semanticScoreSpecDigest(value, { goalContract } = {}) {
  return domainDigest(
    'APC-SEMANTIC-SCORE-SPEC-V1',
    validateSemanticScoreSpec(value, { goalContract }),
  );
}

function candidateMeetsStateRequirement(candidate, requirement) {
  if (requirement === 'actionable') {
    return candidate.visibility === 'visible'
      && candidate.occlusion === 'clear'
      && candidate.state.includes('visible')
      && candidate.state.includes('enabled')
      && !candidate.state.includes('disabled')
      && !candidate.state.includes('inert');
  }
  if (requirement === 'visible') {
    return candidate.visibility === 'visible' && candidate.state.includes('visible');
  }
  if (requirement === 'enabled') {
    return candidate.state.includes('enabled')
      && !candidate.state.includes('disabled')
      && !candidate.state.includes('inert');
  }
  return candidate.state.includes('focusable');
}

export function deterministicCandidateRanking({
  goalContract,
  contextGraph,
  semanticScoreSpec,
} = {}) {
  const goal = checkedGoal(goalContract);
  const graph = validateContextGraph(contextGraph, { goalContract: goal });
  const scoreSpec = validateSemanticScoreSpec(semanticScoreSpec, { goalContract: goal });
  const graphSha256 = contextGraphDigest(graph, { goalContract: goal });
  const scoreSpecSha256 = semanticScoreSpecDigest(scoreSpec, { goalContract: goal });
  const roleWeights = new Map(scoreSpec.roleWeights.map(item => [item.role, item.weight]));
  const evaluated = graph.targets.map(candidate => {
    const candidateDigest = candidateTargetDigest(candidate, {
      contextGraph: graph,
      goalContract: goal,
    });
    const rejectionCodes = [];
    if (scoreSpec.stateRequirements.some(
      requirement => !candidateMeetsStateRequirement(candidate, requirement),
    )) rejectionCodes.push('state_requirement');
    if (candidate.effectHints.includes('unknown')) rejectionCodes.push('unknown_effect');
    if (candidate.effectHints.some(
      effectClass => scoreSpec.forbiddenEffectClasses.includes(effectClass),
    )) rejectionCodes.push('forbidden_effect');
    if (scoreSpec.requiredRelations.some(
      relation => !candidate.relationClasses.includes(relation),
    )) rejectionCodes.push('missing_relation');
    const semanticTokens = new Set([
      ...candidate.semanticTokenSha256,
      candidate.accessibleNameSha256,
      candidate.formRelationSha256,
      candidate.localTextSha256,
    ].filter(value => value !== null));
    let score = roleWeights.get(candidate.role) ?? 0;
    let positiveSemanticMatches = 0;
    for (const term of scoreSpec.positiveTerms) {
      if (semanticTokens.has(term.termSha256)) {
        score += term.weight;
        positiveSemanticMatches += 1;
      }
    }
    for (const term of scoreSpec.negativeTerms) {
      if (semanticTokens.has(term.termSha256)) score += term.weight;
    }
    for (const term of scoreSpec.neighborhoodTerms) {
      if (semanticTokens.has(term.termSha256)) score += term.weight;
    }
    if (positiveSemanticMatches === 0) rejectionCodes.push('no_positive_semantic_match');
    if (score <= 0) rejectionCodes.push('non_positive_score');
    rejectionCodes.sort(compareCodeUnits);
    return {
      candidateId: candidate.candidateId,
      candidateDigest,
      score,
      eligible: rejectionCodes.length === 0,
      rejectionCodes,
    };
  }).sort((left, right) => compareCodeUnits(left.candidateId, right.candidateId));
  const completeRanking = evaluated
    .filter(item => item.eligible)
    .sort((left, right) => right.score - left.score
      || compareCodeUnits(left.candidateId, right.candidateId));
  const ranked = completeRanking.slice(0, scoreSpec.maximumCandidates);
  const uniqueMargin = completeRanking.length === 0 ? 0
    : completeRanking.length === 1
      ? 100_000 : completeRanking[0].score - completeRanking[1].score;
  const resolutionClass = completeRanking.length > 0
    && uniqueMargin >= scoreSpec.ambiguityMargin
    ? 'unique' : 'ambiguous_or_absent';
  const scoreEvidenceSha256 = domainDigest('APC-DETERMINISTIC-CANDIDATE-SCORE-V1', {
    goalContractDigest: goalContractDigest(goal),
    contextGraphSha256: graphSha256,
    scoreSpecSha256,
    evaluated,
    maximumCandidates: scoreSpec.maximumCandidates,
    ambiguityMargin: scoreSpec.ambiguityMargin,
  });
  return frozen({
    goalContractDigest: goalContractDigest(goal),
    contextGraphSha256: graphSha256,
    scoreSpecSha256,
    evaluatedCandidateCount: evaluated.length,
    orderedCandidateDigests: ranked.map(item => item.candidateDigest),
    orderedCandidateIds: ranked.map(item => item.candidateId),
    orderedScores: ranked.map(item => item.score),
    uniqueMargin,
    resolutionClass,
    scoreEvidenceSha256,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function controllerContextScopeDigest({ goalContract, semanticScoreSpec } = {}) {
  const goal = checkedGoal(goalContract);
  const scoreSpec = validateSemanticScoreSpec(semanticScoreSpec, { goalContract: goal });
  return domainDigest('APC-CONTROLLER-CONTEXT-SCOPE-V1', {
    goalContractDigest: goalContractDigest(goal),
    subgoalId: scoreSpec.subgoalId,
    originTransitionPolicy: goal.originTransitionPolicy,
    allowedEffectClasses: goal.subgoals.find(
      subgoal => subgoal.subgoalId === scoreSpec.subgoalId,
    ).allowedEffectClasses,
  });
}

export function contextObservationClassDigest(value, { goalContract } = {}) {
  const graph = validateContextGraph(value, { goalContract });
  const contextMaterial = graph.contexts.map(context => ({
    frameDepth: context.frameLineage.length,
    exactOriginSha256: context.exactOriginSha256,
    accountScopeSha256: context.accountScopeSha256,
  }));
  const targetMaterial = graph.targets.map(target => ({
    frameDepth: target.frameLineage.length,
    exactOriginSha256: target.exactOriginSha256,
    role: target.role,
    state: target.state,
    semanticTokenSha256: target.semanticTokenSha256,
    relationClasses: target.relationClasses,
    formRelationSha256: target.formRelationSha256,
    geometryClass: target.geometryClass,
    visibility: target.visibility,
    occlusion: target.occlusion,
    effectHints: target.effectHints,
    formBehaviorClass: target.formBehaviorClass,
    networkEffectClass: target.networkEffectClass,
    semanticControlClass: target.semanticControlClass,
    goalSubjectSha256: target.goalSubjectSha256,
    observedValueSha256: target.observedValueSha256,
  }));
  if (graph.schema === CONTEXT_GRAPH_SCHEMA) {
    // Keep the v1 material and domain byte-for-byte stable.
    return domainDigest('APC-CONTEXT-OBSERVATION-CLASS-V1', {
      pendingNavigationClass: graph.pendingNavigationClass,
      contexts: contextMaterial,
      targets: targetMaterial,
    });
  }
  const semanticTuple = value => canonicalJson(value);
  const readbackFacts = graph.readbackFacts.map(fact => {
    const context = graph.contexts.find(candidate => candidate.contextId === fact.contextId);
    return {
      frameDepth: context.frameLineage.length,
      exactOriginSha256: context.exactOriginSha256,
      accountScopeSha256: context.accountScopeSha256,
      goalSubjectSha256: fact.goalSubjectSha256,
      observedValueSha256: fact.observedValueSha256,
    };
  });
  return domainDigest('APC-CONTEXT-OBSERVATION-CLASS-V2', {
    pendingNavigationClass: graph.pendingNavigationClass,
    contexts: contextMaterial.sort((left, right) => (
      compareCodeUnits(semanticTuple(left), semanticTuple(right))
    )),
    targets: targetMaterial.sort((left, right) => (
      compareCodeUnits(semanticTuple(left), semanticTuple(right))
    )),
    readbackFacts: readbackFacts.sort((left, right) => (
      compareCodeUnits(semanticTuple(left), semanticTuple(right))
    )),
  });
}

function checkedOperationBase(value, field) {
  const operationId = checkedId(value.operationId, `${field}.operationId`);
  const op = checkedVocabulary(value.op, PROGRAM_OPERATIONS, `${field}.op`);
  return { operationId, op };
}

function normalizeOperation(value, field, {
  goal,
  subgoal,
  scoreSpecSha256,
}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('semantic_controller_shape_invalid', `${field} has an invalid fixed shape`);
  }
  const { operationId, op } = checkedOperationBase(value, field);
  if (op === 'inspect') {
    exactKeys(value, ['contextId', 'op', 'operationId', 'outputRegister'], field);
    return {
      operationId, op,
      contextId: checkedId(value.contextId, `${field}.contextId`),
      outputRegister: checkedRegister(value.outputRegister, `${field}.outputRegister`),
    };
  }
  if (op === 'query_unique') {
    exactKeys(value, ['op', 'operationId', 'outputRegister', 'scoreSpecSha256'], field);
    if (value.scoreSpecSha256 !== scoreSpecSha256) {
      fail('semantic_controller_binding_mismatch', `${field} changes its exact scoring spec`);
    }
    return {
      operationId, op,
      scoreSpecSha256,
      outputRegister: checkedRegister(value.outputRegister, `${field}.outputRegister`),
    };
  }
  if (op === 'query_top_k') {
    exactKeys(value, [
      'maximumCandidates', 'op', 'operationId', 'outputRegister', 'scoreSpecSha256',
    ], field);
    if (value.scoreSpecSha256 !== scoreSpecSha256) {
      fail('semantic_controller_binding_mismatch', `${field} changes its exact scoring spec`);
    }
    return {
      operationId, op,
      scoreSpecSha256,
      maximumCandidates: checkedInteger(
        value.maximumCandidates, `${field}.maximumCandidates`, 1, 20,
      ),
      outputRegister: checkedRegister(value.outputRegister, `${field}.outputRegister`),
    };
  }
  if (op === 'wait_for') {
    exactKeys(value, ['maximumWaitMs', 'op', 'operationId', 'predicateSha256'], field);
    return {
      operationId, op,
      predicateSha256: checkedSha256(value.predicateSha256, `${field}.predicateSha256`),
      maximumWaitMs: checkedInteger(value.maximumWaitMs, `${field}.maximumWaitMs`, 1, 30_000),
    };
  }
  if (op === 'assert_state') {
    exactKeys(value, ['op', 'operationId', 'predicateSha256'], field);
    return {
      operationId, op,
      predicateSha256: checkedSha256(value.predicateSha256, `${field}.predicateSha256`),
    };
  }
  if (op === 'branch_present') {
    exactKeys(value, ['candidateRegister', 'op', 'operationId'], field);
    return {
      operationId, op,
      candidateRegister: checkedRegister(value.candidateRegister, `${field}.candidateRegister`),
    };
  }
  if (op === 'repeat_until') {
    exactKeys(value, ['maximumIterations', 'op', 'operationId', 'predicateSha256'], field);
    return {
      operationId, op,
      predicateSha256: checkedSha256(value.predicateSha256, `${field}.predicateSha256`),
      maximumIterations: checkedInteger(
        value.maximumIterations, `${field}.maximumIterations`, 1, 16,
      ),
    };
  }
  if (op === 'for_each') {
    exactKeys(value, ['collectionRegister', 'maximumItems', 'op', 'operationId'], field);
    return {
      operationId, op,
      collectionRegister: checkedRegister(value.collectionRegister, `${field}.collectionRegister`),
      maximumItems: checkedInteger(value.maximumItems, `${field}.maximumItems`, 1, 16),
    };
  }
  if (PURE_TRANSFORMS.has(op)) {
    if (op === 'scalar_transform') {
      exactKeys(value, [
        'inputRegisters', 'op', 'operationId', 'outputRegister', 'transformKind',
      ], field);
      return {
        operationId, op,
        inputRegisters: checkedSortedSet(value.inputRegisters, {
          field: `${field}.inputRegisters`, item: checkedRegister, minimum: 1, maximum: 1,
        }),
        transformKind: checkedVocabulary(value.transformKind, new Set([
          'case_fold', 'date_normalize', 'number_normalize', 'trim',
        ]), `${field}.transformKind`),
        outputRegister: checkedRegister(value.outputRegister, `${field}.outputRegister`),
      };
    }
    const parameterKey = op === 'filter' ? 'predicateSha256'
      : op === 'project' ? 'projectionSha256'
        : op === 'sort' ? 'sortKeySha256' : 'joinKeySha256';
    const extraKeys = op === 'sort' ? ['direction'] : [];
    exactKeys(value, [
      'inputRegisters', 'op', 'operationId', 'outputRegister', parameterKey, ...extraKeys,
    ], field);
    const minimumInputs = op === 'join' ? 2 : 1;
    const normalized = {
      operationId, op,
      inputRegisters: checkedSortedSet(value.inputRegisters, {
        field: `${field}.inputRegisters`,
        item: checkedRegister,
        minimum: minimumInputs,
        maximum: op === 'join' ? 8 : 1,
      }),
      [parameterKey]: checkedSha256(value[parameterKey], `${field}.${parameterKey}`),
      outputRegister: checkedRegister(value.outputRegister, `${field}.outputRegister`),
    };
    if (op === 'sort') {
      normalized.direction = checkedVocabulary(
        value.direction, new Set(['ascending', 'descending']), `${field}.direction`,
      );
    }
    return normalized;
  }
  if (ACTION_OPERATIONS.has(op)) {
    const commonKeys = [
      'candidateRegister', 'effectClass', 'expectedProgressPredicateId', 'op',
      'operationId',
    ];
    const extraKeys = op === 'fill_slot' || op === 'upload_opaque_file'
      ? ['privateSlotRef']
      : op === 'select_option' ? ['publicArgumentRef'] : [];
    exactKeys(value, [...commonKeys, ...extraKeys], field);
    const effectClass = checkedVocabulary(
      value.effectClass, EFFECT_CLASSES, `${field}.effectClass`,
    );
    if (!subgoal.allowedEffectClasses.includes(effectClass)) {
      fail('semantic_controller_effect_crossing', `${field} exceeds its subgoal effect scope`);
    }
    const expectedProgressPredicateId = checkedId(
      value.expectedProgressPredicateId, `${field}.expectedProgressPredicateId`, { nullable: true },
    );
    if (expectedProgressPredicateId !== null
      && !subgoal.processPredicateRefs.includes(expectedProgressPredicateId)) {
      fail('semantic_controller_goal_mismatch', `${field} invents a process predicate`);
    }
    if ((effectClass === 'reversible' || effectClass === 'consequential')
      && expectedProgressPredicateId === null) {
      fail('semantic_controller_effect_crossing',
        `${field} effect lacks an exact expected process predicate`);
    }
    const normalized = {
      operationId, op,
      candidateRegister: checkedRegister(value.candidateRegister, `${field}.candidateRegister`),
      expectedProgressPredicateId,
      effectClass,
    };
    if (op === 'fill_slot' || op === 'upload_opaque_file') {
      const privateSlotRef = checkedId(value.privateSlotRef, `${field}.privateSlotRef`);
      if (!subgoal.privateArgumentRefs.includes(privateSlotRef)) {
        fail('semantic_controller_private_value_forbidden', `${field} invents a private value slot`);
      }
      const slot = goal.privateArgumentSlots.find(item => item.slotId === privateSlotRef);
    if (op === 'upload_opaque_file' && slot?.valueType !== 'opaque_file') {
      fail('semantic_controller_private_value_forbidden',
        `${field} requires an opaque-file private reference`);
    }
    if (op === 'fill_slot' && slot?.valueType === 'opaque_file') {
      fail('semantic_controller_private_value_forbidden',
        `${field} cannot lower an opaque file through a scalar fill operation`);
    }
      normalized.privateSlotRef = privateSlotRef;
    }
    if (op === 'select_option') {
      const publicArgumentRef = checkedId(value.publicArgumentRef, `${field}.publicArgumentRef`);
      if (!subgoal.publicArgumentRefs.includes(publicArgumentRef)) {
        fail('semantic_controller_goal_mismatch', `${field} invents a public argument`);
      }
      normalized.publicArgumentRef = publicArgumentRef;
    }
    return normalized;
  }
  if (op === 'verify_progress') {
    exactKeys(value, ['op', 'operationId', 'processPredicateId'], field);
    const processPredicateId = checkedId(value.processPredicateId, `${field}.processPredicateId`);
    if (!subgoal.processPredicateRefs.includes(processPredicateId)) {
      fail('semantic_controller_goal_mismatch', `${field} invents a process predicate`);
    }
    return { operationId, op, processPredicateId };
  }
  if (op === 'request_outcome_verifier') {
    exactKeys(value, ['op', 'operationId', 'outcomePredicateId'], field);
    const outcomePredicateId = checkedId(value.outcomePredicateId, `${field}.outcomePredicateId`);
    if (!subgoal.outcomePredicateRefs.includes(outcomePredicateId)) {
      fail('semantic_controller_goal_mismatch', `${field} invents an outcome predicate`);
    }
    return { operationId, op, outcomePredicateId };
  }
  fail('semantic_controller_opcode_unsupported', `${field} uses an unsupported opcode`);
}

function checkedBlockGuard(value, field, goalOrigins) {
  exactKeys(value, [
    'expectedFrameDepth', 'expectedFrameLineageSha256', 'expectedOriginSha256',
    'freshObservationRequired', 'invalidateTargetRegisters',
    'minimumObservationEpoch', 'minimumViewGeneration',
    'observationClassSha256',
  ], field);
  const expectedOriginSha256 = checkedSha256(
    value.expectedOriginSha256, `${field}.expectedOriginSha256`,
  );
  if (!goalOrigins.has(expectedOriginSha256)
    || value.freshObservationRequired !== true
    || value.invalidateTargetRegisters !== true) {
    fail('semantic_controller_guard_invalid',
      `${field} must remain origin-bound and invalidate stale target registers`);
  }
  return {
    observationClassSha256: checkedSha256(
      value.observationClassSha256, `${field}.observationClassSha256`,
    ),
    expectedOriginSha256,
    expectedFrameLineageSha256: checkedSha256(
      value.expectedFrameLineageSha256, `${field}.expectedFrameLineageSha256`, {
        nullable: true,
      },
    ),
    expectedFrameDepth: checkedInteger(
      value.expectedFrameDepth, `${field}.expectedFrameDepth`, 1, 32,
    ),
    minimumObservationEpoch: checkedInteger(
      value.minimumObservationEpoch, `${field}.minimumObservationEpoch`, 0,
      Number.MAX_SAFE_INTEGER,
    ),
    minimumViewGeneration: checkedInteger(
      value.minimumViewGeneration, `${field}.minimumViewGeneration`, 0,
      Number.MAX_SAFE_INTEGER,
    ),
    freshObservationRequired: true,
    invalidateTargetRegisters: true,
  };
}

function checkedTerminal(value, field) {
  exactKeys(value, ['kind', 'nextBlockIds'], field);
  const kind = checkedVocabulary(value.kind, TERMINAL_KINDS, `${field}.kind`);
  const nextBlockIds = checkedSortedSet(value.nextBlockIds, {
    field: `${field}.nextBlockIds`, maximum: 2,
  });
  const expectedCount = kind === 'branch_after_reobserve' ? 2
    : (kind === 'yield_action' || kind === 'yield_reobserve') ? [0, 1]
      : [0];
  if (Array.isArray(expectedCount)
    ? !expectedCount.includes(nextBlockIds.length)
    : nextBlockIds.length !== expectedCount) {
    fail('semantic_controller_control_flow_invalid', `${field} has an invalid continuation arity`);
  }
  return { kind, nextBlockIds };
}

function frameLineageDigest(lineage) {
  return domainDigest('APC-FRAME-LINEAGE-V1', lineage);
}

function normalizeProgramCore(value, {
  goalContract,
  semanticScoreSpec,
}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'allowedOriginSha256', 'blocks', 'browserAuthority', 'contextScopeSha256',
    'entryBlockId', 'goalContractDigest', 'grantsAuthority', 'maximumTransitions',
    'maximumTurns', 'mayDispatch', 'programId', 'requiredFeatures', 'schema',
    'semanticScoreSpecSha256', 'staticTransitionBound', 'subgoalId',
    'verifierPlanSha256',
  ], 'controller program');
  if (value.schema !== CONTROLLER_PROGRAM_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'controller program schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false
    || value.mayDispatch !== false) {
    fail('semantic_controller_authority_forbidden',
      'controller program is a non-dispatching proposal only');
  }
  const goal = checkedGoal(goalContract);
  const exactGoalDigest = goalContractDigest(goal);
  const scoreSpec = validateSemanticScoreSpec(semanticScoreSpec, { goalContract: goal });
  const scoreSpecSha256 = semanticScoreSpecDigest(scoreSpec, { goalContract: goal });
  const contextScopeSha256 = controllerContextScopeDigest({
    goalContract: goal,
    semanticScoreSpec: scoreSpec,
  });
  if (value.goalContractDigest !== exactGoalDigest
    || value.contextScopeSha256 !== contextScopeSha256
    || value.semanticScoreSpecSha256 !== scoreSpecSha256
    || value.subgoalId !== scoreSpec.subgoalId) {
    fail('semantic_controller_binding_mismatch',
      'controller program is detached from its immutable goal, scope, or scoring spec');
  }
  const subgoal = goal.subgoals.find(item => item.subgoalId === value.subgoalId);
  const goalOrigins = new Set(goal.originTransitionPolicy.allowedOriginSha256);
  const allowedOriginSha256 = checkedSortedSet(value.allowedOriginSha256, {
    field: 'allowedOriginSha256', item: checkedSha256, minimum: 1, maximum: 32,
  });
  if (!allowedOriginSha256.includes(goal.originTransitionPolicy.startOriginSha256)
    || allowedOriginSha256.some(origin => !goalOrigins.has(origin))) {
    fail('semantic_controller_origin_mismatch', 'controller program widens the goal origin scope');
  }
  const requiredFeatures = checkedSortedSet(value.requiredFeatures, {
    field: 'requiredFeatures',
    allowed: new Set(GOAL_CONTRACT_REQUIRED_FEATURES),
    minimum: GOAL_CONTRACT_REQUIRED_FEATURES.length,
    maximum: GOAL_CONTRACT_REQUIRED_FEATURES.length,
  });
  if (canonicalJson(requiredFeatures) !== canonicalJson(GOAL_CONTRACT_REQUIRED_FEATURES)) {
    fail('semantic_controller_feature_missing',
      'controller program must retain every v1 controller safety feature');
  }
  if (!Array.isArray(value.blocks) || value.blocks.length < 1 || value.blocks.length > 64) {
    fail('semantic_controller_bound_invalid', 'controller blocks exceed their fixed bound');
  }
  const blocks = value.blocks.map((block, blockIndex) => {
    const field = `blocks[${blockIndex}]`;
    exactKeys(block, ['blockId', 'guard', 'operations', 'terminal'], field);
    if (!Array.isArray(block.operations) || block.operations.length < 1
      || block.operations.length > 16) {
      fail('semantic_controller_bound_invalid', `${field}.operations exceed their fixed bound`);
    }
    const operations = block.operations.map((operation, operationIndex) => (
      normalizeOperation(operation, `${field}.operations[${operationIndex}]`, {
        goal, subgoal, scoreSpecSha256,
      })
    ));
    if (new Set(operations.map(operation => operation.operationId)).size !== operations.length) {
      fail('semantic_controller_control_flow_invalid', `${field} repeats an operation ID`);
    }
    const defined = new Set();
    for (const operation of operations) {
      const inputs = [];
      if (Object.hasOwn(operation, 'candidateRegister')) inputs.push(operation.candidateRegister);
      if (Object.hasOwn(operation, 'collectionRegister')) inputs.push(operation.collectionRegister);
      if (Object.hasOwn(operation, 'inputRegisters')) inputs.push(...operation.inputRegisters);
      if (inputs.some(register => !defined.has(register))) {
        fail('semantic_controller_register_invalid', `${field} reads a stale or undefined register`);
      }
      if (Object.hasOwn(operation, 'outputRegister')) {
        if (defined.has(operation.outputRegister)) {
          fail('semantic_controller_register_invalid', `${field} overwrites an SSA register`);
        }
        defined.add(operation.outputRegister);
      }
    }
    const terminal = checkedTerminal(block.terminal, `${field}.terminal`);
    const actions = operations.filter(operation => ACTION_OPERATIONS.has(operation.op));
    const verifierRequests = operations.filter(
      operation => operation.op === 'request_outcome_verifier',
    );
    const controls = operations.filter(operation => CONTROL_OPERATIONS.has(operation.op));
    if (actions.length > 1
      || (actions.length === 1 && operations.at(-1) !== actions[0])
      || (actions.length === 1 && terminal.kind !== 'yield_action')
      || (actions.length === 0 && terminal.kind === 'yield_action')
      || (verifierRequests.length > 1
        || (verifierRequests.length === 1
          && (operations.at(-1) !== verifierRequests[0] || terminal.kind !== 'yield_verifier')))
      || (terminal.kind === 'yield_verifier' && verifierRequests.length !== 1)
      || (controls.length > 1
        || (controls.length === 1
          && (operations.at(-1) !== controls[0]
            || terminal.kind !== 'branch_after_reobserve')))) {
      fail('semantic_controller_basic_block_invalid',
        `${field} crosses a one-block yield or authority boundary`);
    }
    return {
      blockId: checkedId(block.blockId, `${field}.blockId`),
      guard: checkedBlockGuard(block.guard, `${field}.guard`, goalOrigins),
      operations,
      terminal,
    };
  });
  if (new Set(blocks.map(block => block.blockId)).size !== blocks.length
    || [...blocks].sort((a, b) => compareCodeUnits(a.blockId, b.blockId))
      .some((block, index) => block !== blocks[index])) {
    fail('semantic_controller_control_flow_invalid', 'controller blocks must have unique sorted IDs');
  }
  const blockById = new Map(blocks.map(block => [block.blockId, block]));
  const entryBlockId = checkedId(value.entryBlockId, 'entryBlockId');
  if (!blockById.has(entryBlockId)
    || blocks.some(block => block.terminal.nextBlockIds.some(id => !blockById.has(id)))) {
    fail('semantic_controller_control_flow_invalid', 'controller edge is detached');
  }
  const visiting = new Set();
  const visited = new Set();
  function visit(blockId) {
    if (visiting.has(blockId)) {
      fail('semantic_controller_unbounded_flow', 'controller control flow contains a cycle');
    }
    if (visited.has(blockId)) return;
    visiting.add(blockId);
    for (const next of blockById.get(blockId).terminal.nextBlockIds) visit(next);
    visiting.delete(blockId);
    visited.add(blockId);
  }
  visit(entryBlockId);
  if (visited.size !== blocks.length) {
    fail('semantic_controller_control_flow_invalid', 'controller program contains unreachable blocks');
  }
  const staticTransitionBound = blocks.length + blocks.reduce((sum, block) => (
    sum + block.operations.reduce((inner, operation) => (
      inner + (operation.op === 'repeat_until' ? operation.maximumIterations
        : operation.op === 'for_each' ? operation.maximumItems : 0)
    ), 0)
  ), 0);
  const maximumTurns = checkedInteger(value.maximumTurns, 'maximumTurns', 1, goal.maximumTurns);
  const maximumTransitions = checkedInteger(
    value.maximumTransitions, 'maximumTransitions', 1, Math.min(goal.maximumTurns * 16, 8192),
  );
  if (value.staticTransitionBound !== staticTransitionBound
    || staticTransitionBound > maximumTransitions
    || blocks.length > maximumTurns) {
    fail('semantic_controller_unbounded_flow',
      'controller static transition bound is absent or exceeds its goal budget');
  }
  const core = {
    schema: CONTROLLER_PROGRAM_SCHEMA,
    programId: checkedUuid(value.programId, 'programId'),
    goalContractDigest: exactGoalDigest,
    subgoalId: subgoal.subgoalId,
    contextScopeSha256,
    semanticScoreSpecSha256: scoreSpecSha256,
    allowedOriginSha256,
    requiredFeatures,
    entryBlockId,
    maximumTurns,
    maximumTransitions,
    staticTransitionBound,
    blocks,
    grantsAuthority: false,
    mayDispatch: false,
    browserAuthority: false,
  };
  return {
    goal,
    scoreSpec,
    core: frozen(core),
    verifierPlanSha256: checkedSha256(value.verifierPlanSha256, 'verifierPlanSha256'),
  };
}

export function controllerProgramBindingDigest(value, {
  goalContract,
  semanticScoreSpec,
} = {}) {
  const { core } = normalizeProgramCore(value, {
    goalContract, semanticScoreSpec,
  });
  return domainDigest('APC-CONTROLLER-PROGRAM-BINDING-V1', core);
}

export function validateControllerProgram(value, {
  goalContract,
  verifierPlanAdmission,
  semanticScoreSpec,
} = {}) {
  const normalized = normalizeProgramCore(value, {
    goalContract, semanticScoreSpec,
  });
  const bindingSha256 = domainDigest('APC-CONTROLLER-PROGRAM-BINDING-V1', normalized.core);
  const admission = checkedVerifierAdmission(verifierPlanAdmission, normalized.goal);
  const plan = admission.plan;
  const exactPlanSha256 = verifierPlanDigest(plan, { goalContract: normalized.goal });
  if (admission.contextBindingSha256 !== normalized.core.contextScopeSha256
    || admission.controllerProgramSha256 !== bindingSha256
    || admission.verifierPlanSha256 !== exactPlanSha256
    || normalized.verifierPlanSha256 !== exactPlanSha256) {
    fail('semantic_controller_binding_mismatch',
      'controller program is detached from its exact VerifierPlan');
  }
  return frozen({
    ...normalized.core,
    verifierPlanSha256: exactPlanSha256,
  });
}

export function controllerProgramDigest(value, options = {}) {
  return domainDigest('APC-CONTROLLER-PROGRAM-V1', validateControllerProgram(value, options));
}

export function controllerRunAdmissionDigest(value) {
  if (!CONTROLLER_RUN_ADMISSIONS.has(value)) {
    fail('semantic_controller_run_unadmitted',
      'controller run is not a live module-branded admission');
  }
  return domainDigest('APC-CONTROLLER-RUN-ADMISSION-V1', value);
}

function exactControllerRunIntentDigest({
  goal,
  verifierAdmission,
  program,
}) {
  return domainDigest('APC-CONTROLLER-RUN-INTENT-V1', {
    goalContractDigest: goalContractDigest(goal),
    accountScopeSha256: verifierAdmission.accountScopeSha256,
    contextScopeSha256: program.contextScopeSha256,
    subgoalId: program.subgoalId,
  });
}

export function admitControllerRun(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  initialContextGraph,
  semanticScoreSpec,
  controllerProgram,
} = {}) {
  const source = checkedIssuer(issuer);
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  const graph = validateContextGraph(initialContextGraph, { goalContract: goal });
  const scoreSpec = validateSemanticScoreSpec(semanticScoreSpec, { goalContract: goal });
  const programOptions = {
    goalContract: goal,
    verifierPlanAdmission: verifierAdmission,
    semanticScoreSpec: scoreSpec,
  };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const programSha256 = controllerProgramDigest(program, programOptions);
  const graphSha256 = contextGraphDigest(graph, { goalContract: goal });
  const scoreSpecSha256 = semanticScoreSpecDigest(scoreSpec, { goalContract: goal });
  const entryBlock = program.blocks.find(block => block.blockId === program.entryBlockId);
  canonicalPreflight(value);
  exactKeys(value, [
    'browserAuthority', 'candidateOnly', 'contextScopeSha256',
    'controllerProgramSha256', 'entryBlockId', 'goalContractDigest',
    'grantsAuthority', 'initialContextGraphSha256', 'initialObservationDigest',
    'initialObservationEpoch', 'initialViewGeneration', 'issuerId',
    'maximumYields', 'runId', 'runIntentSha256', 'schema', 'semanticScoreSpecSha256',
    'sourceBinarySha256', 'verifierPlanSha256',
  ], 'controller run admission');
  const maximumYields = checkedInteger(
    value.maximumYields, 'maximumYields', 1,
    Math.min(program.maximumTurns, program.staticTransitionBound + 1),
  );
  const runIntentSha256 = exactControllerRunIntentDigest({
    goal,
    verifierAdmission,
    program,
  });
  if (value.schema !== CONTROLLER_RUN_ADMISSION_SCHEMA
    || value.candidateOnly !== true
    || value.grantsAuthority !== false
    || value.browserAuthority !== false
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256
    || value.goalContractDigest !== goalContractDigest(goal)
    || value.verifierPlanSha256 !== verifierAdmission.verifierPlanSha256
    || value.controllerProgramSha256 !== programSha256
    || value.contextScopeSha256 !== program.contextScopeSha256
    || value.semanticScoreSpecSha256 !== scoreSpecSha256
    || value.initialContextGraphSha256 !== graphSha256
    || value.initialObservationEpoch !== graph.observationEpoch
    || value.initialObservationDigest !== graph.observationDigest
    || value.initialViewGeneration !== graph.viewGeneration
    || value.entryBlockId !== program.entryBlockId
    || value.runIntentSha256 !== runIntentSha256
    || !entryBlock
    || entryBlock.guard.observationClassSha256
      !== contextObservationClassDigest(graph, { goalContract: goal })
    || graph.observationEpoch < entryBlock.guard.minimumObservationEpoch
    || graph.viewGeneration < entryBlock.guard.minimumViewGeneration) {
    fail('semantic_controller_run_unadmitted',
      'controller run is detached from its exact source, goal, plan, program, or first observation');
  }
  const runId = checkedUuid(value.runId, 'runId');
  const trustRealm = issuerTrustRealm(source);
  const issuedRunIds = ISSUER_RUN_IDS.get(trustRealm) ?? new Set();
  if (issuedRunIds.has(runId)) {
    fail('semantic_controller_run_replay',
      'one source realm cannot issue the same controller run identity twice');
  }
  const issuedRunIntents = ISSUER_RUN_INTENTS.get(trustRealm) ?? new Set();
  if (issuedRunIntents.has(runIntentSha256)) {
    fail('semantic_controller_run_replay',
      'one source realm cannot issue a second run for the same exact goal/effect intent');
  }
  const admission = frozen({
    schema: CONTROLLER_RUN_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    runId,
    runIntentSha256,
    goalContractDigest: goalContractDigest(goal),
    verifierPlanSha256: verifierAdmission.verifierPlanSha256,
    accountScopeSha256: verifierAdmission.accountScopeSha256,
    controllerProgramSha256: programSha256,
    contextScopeSha256: program.contextScopeSha256,
    semanticScoreSpecSha256: scoreSpecSha256,
    initialContextGraphSha256: graphSha256,
    initialObservationEpoch: graph.observationEpoch,
    initialObservationDigest: graph.observationDigest,
    initialViewGeneration: graph.viewGeneration,
    entryBlockId: program.entryBlockId,
    maximumYields,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
  CONTROLLER_RUN_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  issuedRunIds.add(runId);
  ISSUER_RUN_IDS.set(trustRealm, issuedRunIds);
  issuedRunIntents.add(runIntentSha256);
  ISSUER_RUN_INTENTS.set(trustRealm, issuedRunIntents);
  return admission;
}

function checkedControllerRunAdmission(value, {
  source,
  goal,
  verifierAdmission,
  programSha256,
  scoreSpecSha256,
}) {
  if (!CONTROLLER_RUN_ADMISSIONS.has(value)
    || ADMISSION_ISSUERS.get(value) !== source
    || value.goalContractDigest !== goalContractDigest(goal)
    || value.verifierPlanSha256 !== verifierAdmission.verifierPlanSha256
    || value.controllerProgramSha256 !== programSha256
    || value.semanticScoreSpecSha256 !== scoreSpecSha256) {
    fail('semantic_controller_run_unadmitted',
      'candidate resolution requires the exact live controller run');
  }
  return value;
}

function checkedOrderedCommitments(value, field, { minimum = 1, maximum = 20 } = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail('semantic_controller_bound_invalid', `${field} is outside its fixed array bound`);
  }
  const normalized = value.map((entry, index) => (
    checkedSha256(entry, `${field}[${index}]`)
  ));
  if (new Set(normalized).size !== normalized.length) {
    fail('semantic_controller_candidate_invalid', `${field} contains duplicate candidates`);
  }
  return normalized;
}

function candidateResolutionMaterial(admission) {
  const {
    contextGraph: _contextGraph,
    semanticScoreSpec: _semanticScoreSpec,
    ...material
  } = admission;
  return material;
}

export function candidateResolutionAdmissionDigest(value) {
  if (!CANDIDATE_RESOLUTION_ADMISSIONS.has(value)) {
    fail('semantic_controller_candidate_unadmitted',
      'candidate resolution is not a live module-branded admission');
  }
  return domainDigest('APC-CANDIDATE-RESOLUTION-ADMISSION-V1',
    candidateResolutionMaterial(value));
}

export function controllerActionIntentDigest({
  candidateResolutionAdmission,
  actionProposal,
  effectClass,
} = {}) {
  if (!CANDIDATE_RESOLUTION_ADMISSIONS.has(candidateResolutionAdmission)) {
    fail('semantic_controller_candidate_unadmitted',
      'durable action intent requires one exact candidate resolution');
  }
  canonicalPreflight(actionProposal);
  const candidate = candidateResolutionAdmission.contextGraph.targets.find(
    target => target.candidateId === candidateResolutionAdmission.candidateId,
  );
  const run = RESOLUTION_RUNS.get(candidateResolutionAdmission);
  if (!candidate || !run
    || actionProposal.candidateId !== candidate.candidateId
    || actionProposal.candidateDigest !== candidateResolutionAdmission.candidateDigest
    || actionProposal.subgoalId !== candidateResolutionAdmission.semanticScoreSpec.subgoalId
    || actionProposal.effectClass !== effectClass) {
    fail('semantic_controller_binding_mismatch',
      'durable action intent is detached from its semantic target or exact subgoal');
  }
  return domainDigest('APC-DURABLE-ACTION-INTENT-V1', {
    goalContractDigest: candidateResolutionAdmission.goalContractDigest,
    accountScopeSha256: run.accountScopeSha256,
    subgoalId: checkedId(actionProposal.subgoalId, 'subgoalId'),
    actionClass: checkedVocabulary(actionProposal.actionClass, ACTION_OPERATIONS, 'actionClass'),
    publicArgumentRef: checkedId(
      actionProposal.publicArgumentRef, 'publicArgumentRef', { nullable: true },
    ),
    privateSlotRef: checkedId(
      actionProposal.privateSlotRef, 'privateSlotRef', { nullable: true },
    ),
    expectedProgressPredicateId: checkedId(
      actionProposal.expectedProgressPredicateId, 'expectedProgressPredicateId', {
        nullable: true,
      },
    ),
    effectClass: checkedVocabulary(effectClass, EFFECT_CLASSES, 'effectClass'),
  });
}

export function admitCandidateResolution(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  contextGraph,
  semanticScoreSpec,
  controllerProgram,
  controllerRunAdmission,
  previousAdmission = null,
  previousProgressReceiptAdmission = null,
} = {}) {
  const source = checkedIssuer(issuer);
  canonicalPreflight(value);
  exactKeys(value, [
    'basicBlockId', 'browserAuthority', 'candidateDigest', 'candidateId',
    'candidateOnly', 'contextGraphSha256', 'controllerProgramSha256',
    'controllerRunSha256', 'goalContractDigest', 'grantsAuthority', 'issuerId',
    'observationDigest',
    'observationEpoch', 'orderedCandidateDigests', 'outputRegister',
    'parentYieldSha256', 'queryOperationId', 'resolutionClass',
    'scoreEvidenceSha256', 'scoreSpecSha256', 'schema',
    'sourceBinarySha256', 'transitionReceiptSha256', 'uniqueMargin',
    'viewGeneration', 'yieldSequence',
  ], 'candidate resolution admission');
  if (value.schema !== CANDIDATE_RESOLUTION_ADMISSION_SCHEMA
    || value.candidateOnly !== true || value.grantsAuthority !== false
    || value.browserAuthority !== false
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256) {
    fail('semantic_controller_candidate_unadmitted',
      'candidate resolution is not a non-authoritative source-owned admission');
  }
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  const graph = validateContextGraph(contextGraph, { goalContract: goal });
  const scoreSpec = validateSemanticScoreSpec(semanticScoreSpec, { goalContract: goal });
  const programOptions = {
    goalContract: goal,
    verifierPlanAdmission: verifierAdmission,
    semanticScoreSpec: scoreSpec,
  };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const programSha256 = controllerProgramDigest(program, programOptions);
  const graphSha256 = contextGraphDigest(graph, { goalContract: goal });
  const scoreSpecSha256 = semanticScoreSpecDigest(scoreSpec, { goalContract: goal });
  const run = checkedControllerRunAdmission(controllerRunAdmission, {
    source,
    goal,
    verifierAdmission,
    programSha256,
    scoreSpecSha256,
  });
  const runSha256 = controllerRunAdmissionDigest(run);
  const blockId = checkedId(value.basicBlockId, 'basicBlockId');
  const block = program.blocks.find(item => item.blockId === blockId);
  const queryOperationId = checkedId(value.queryOperationId, 'queryOperationId');
  const query = block?.operations.find(item => item.operationId === queryOperationId);
  if (!block || query?.op !== 'query_unique'
    || query.scoreSpecSha256 !== scoreSpecSha256
    || value.outputRegister !== query.outputRegister) {
    fail('semantic_controller_candidate_unadmitted',
      'candidate resolution is detached from the exact query register and score spec');
  }
  const candidateId = checkedId(value.candidateId, 'candidateId');
  const candidate = graph.targets.find(target => target.candidateId === candidateId);
  if (!candidate) {
    fail('semantic_controller_candidate_stale', 'resolved candidate is absent from this observation');
  }
  const candidateContext = graph.contexts.find(
    context => context.contextId === candidate.contextId,
  );
  const yieldingAction = block.operations.find(operation => ACTION_OPERATIONS.has(operation.op));
  const authenticationStart = candidateContext?.accountScopeSha256 === null
    && block.terminal.kind === 'yield_action'
    && yieldingAction?.effectClass === 'authentication';
  if (!candidateContext
    || (candidateContext.accountScopeSha256 !== verifierAdmission.accountScopeSha256
      && !authenticationStart)) {
    fail('semantic_controller_account_mismatch',
      'candidate resolution context is detached from the exact admitted account scope');
  }
  const candidateDigest = candidateTargetDigest(candidate, {
    contextGraph: graph,
    goalContract: goal,
  });
  const ranking = deterministicCandidateRanking({
    goalContract: goal,
    contextGraph: graph,
    semanticScoreSpec: scoreSpec,
  });
  const orderedCandidateDigests = checkedOrderedCommitments(
    value.orderedCandidateDigests, 'orderedCandidateDigests', {
      maximum: scoreSpec.maximumCandidates,
    },
  );
  if (value.resolutionClass !== 'unique'
    || ranking.resolutionClass !== 'unique'
    || value.candidateDigest !== candidateDigest
    || ranking.orderedCandidateIds[0] !== candidateId
    || ranking.orderedCandidateDigests[0] !== candidateDigest
    || canonicalJson(orderedCandidateDigests)
      !== canonicalJson(ranking.orderedCandidateDigests)
    || orderedCandidateDigests[0] !== candidateDigest
    || value.uniqueMargin !== ranking.uniqueMargin
    || value.scoreEvidenceSha256 !== ranking.scoreEvidenceSha256
    || value.goalContractDigest !== goalContractDigest(goal)
    || value.controllerProgramSha256 !== programSha256
    || value.controllerRunSha256 !== runSha256
    || value.contextGraphSha256 !== graphSha256
    || value.scoreSpecSha256 !== scoreSpecSha256
    || value.observationEpoch !== graph.observationEpoch
    || value.observationDigest !== graph.observationDigest
    || value.viewGeneration !== graph.viewGeneration
    || block.guard.observationClassSha256
      !== contextObservationClassDigest(graph, { goalContract: goal })
    || block.guard.expectedOriginSha256 !== candidate.exactOriginSha256
    || block.guard.expectedFrameDepth !== candidate.frameLineage.length
    || (block.guard.expectedFrameLineageSha256 !== null
      && block.guard.expectedFrameLineageSha256 !== frameLineageDigest(candidate.frameLineage))
    || graph.observationEpoch < block.guard.minimumObservationEpoch
    || graph.viewGeneration < block.guard.minimumViewGeneration) {
    fail('semantic_controller_candidate_unadmitted',
      'candidate resolution is stale, ambiguous, or outside its exact yield guard');
  }
  const uniqueMargin = checkedInteger(value.uniqueMargin, 'uniqueMargin', 1, 100_000);
  let yieldSequence;
  let parentYieldSha256;
  let transitionReceiptSha256;
  if (previousAdmission === null) {
    if (previousProgressReceiptAdmission !== null
      || CONSUMED_RUN_ROOTS.has(run)
      || graphSha256 !== run.initialContextGraphSha256
      || graph.observationDigest !== run.initialObservationDigest
      || graph.observationEpoch !== run.initialObservationEpoch
      || graph.viewGeneration !== run.initialViewGeneration
      || blockId !== run.entryBlockId) {
      fail('semantic_controller_yield_lineage_invalid',
        'initial resolution must consume the exact unstarted controller run root');
    }
    yieldSequence = checkedInteger(value.yieldSequence, 'yieldSequence', 0, 0);
    parentYieldSha256 = checkedSha256(value.parentYieldSha256, 'parentYieldSha256', {
      nullable: true,
    });
    transitionReceiptSha256 = checkedSha256(
      value.transitionReceiptSha256, 'transitionReceiptSha256', { nullable: true },
    );
    if (parentYieldSha256 !== null || transitionReceiptSha256 !== null) {
      fail('semantic_controller_yield_lineage_invalid', 'initial resolution cannot name a parent');
    }
  } else {
    if (!CANDIDATE_RESOLUTION_ADMISSIONS.has(previousAdmission)
      || previousAdmission.controllerProgramSha256 !== programSha256
      || ADMISSION_ISSUERS.get(previousAdmission) !== source
      || RESOLUTION_RUNS.get(previousAdmission) !== run
      || !PROGRESS_RECEIPT_ADMISSIONS.has(previousProgressReceiptAdmission)
      || ADMISSION_ISSUERS.get(previousProgressReceiptAdmission) !== source
      || !ACTION_EXECUTION_ADMISSIONS.has(
        PROGRESS_EXECUTIONS.get(previousProgressReceiptAdmission),
      )
      || PROGRESS_RESOLUTIONS.get(previousProgressReceiptAdmission) !== previousAdmission
      || CONSUMED_PROGRESS_RECEIPTS.has(previousProgressReceiptAdmission)) {
      fail('semantic_controller_yield_lineage_invalid',
        'fresh resolution requires one exact unconsumed post-action progress transition');
    }
    const previousBlock = program.blocks.find(
      blockItem => blockItem.blockId === previousAdmission.basicBlockId,
    );
    assertContextTransition(previousAdmission.contextGraph, graph);
    if (graph.observationEpoch <= previousAdmission.observationEpoch
      || graph.viewGeneration < previousAdmission.viewGeneration
      || previousProgressReceiptAdmission.afterContextGraphSha256 !== graphSha256
      || previousProgressReceiptAdmission.beforeContextGraphSha256
        !== previousAdmission.contextGraphSha256
      || !previousBlock?.terminal.nextBlockIds.includes(blockId)
      || value.yieldSequence !== previousAdmission.yieldSequence + 1
      || value.yieldSequence >= run.maximumYields
      || value.parentYieldSha256 !== candidateResolutionAdmissionDigest(previousAdmission)
      || value.transitionReceiptSha256
        !== progressReceiptAdmissionDigest(previousProgressReceiptAdmission)) {
      fail('semantic_controller_yield_lineage_invalid',
        'fresh resolution does not monotonically continue its exact prior yield');
    }
    yieldSequence = value.yieldSequence;
    parentYieldSha256 = value.parentYieldSha256;
    transitionReceiptSha256 = value.transitionReceiptSha256;
  }
  const admission = frozen({
    schema: CANDIDATE_RESOLUTION_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    goalContractDigest: goalContractDigest(goal),
    controllerProgramSha256: programSha256,
    controllerRunSha256: runSha256,
    basicBlockId: blockId,
    queryOperationId,
    outputRegister: query.outputRegister,
    contextGraphSha256: graphSha256,
    observationEpoch: graph.observationEpoch,
    observationDigest: graph.observationDigest,
    viewGeneration: graph.viewGeneration,
    scoreSpecSha256,
    scoreEvidenceSha256: checkedSha256(value.scoreEvidenceSha256, 'scoreEvidenceSha256'),
    orderedCandidateDigests,
    candidateId,
    candidateDigest,
    uniqueMargin,
    resolutionClass: 'unique',
    yieldSequence,
    parentYieldSha256,
    transitionReceiptSha256,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
    contextGraph: graph,
    semanticScoreSpec: scoreSpec,
  });
  CANDIDATE_RESOLUTION_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  RESOLUTION_RUNS.set(admission, run);
  if (previousAdmission === null) CONSUMED_RUN_ROOTS.add(run);
  else CONSUMED_PROGRESS_RECEIPTS.add(previousProgressReceiptAdmission);
  return admission;
}

function checkedOperationCompatibility(operation, candidate, formBehaviorClass, effectiveEffectClass) {
  const allowedRoles = new Map([
    ['activate', new Set(['button', 'link', 'menuitem', 'option', 'tab', 'treeitem'])],
    ['check', new Set(['checkbox', 'radio', 'switch'])],
    ['fill_slot', new Set(['combobox', 'searchbox', 'textbox'])],
    ['frame_focus', new Set(['document'])],
    ['navigate', new Set(['button', 'link', 'menuitem'])],
    ['scroll', new Set(['dialog', 'document', 'gridcell', 'listbox', 'row'])],
    ['select_option', new Set(['combobox', 'listbox', 'option', 'radio'])],
    ['tab_focus', new Set(['document', 'tab'])],
    ['upload_opaque_file', new Set(['button', 'textbox'])],
  ]);
  if (!allowedRoles.get(operation.op)?.has(candidate.role)) {
    fail('semantic_controller_operation_incompatible',
      'action operation is incompatible with the current semantic role');
  }
  if (['activate', 'check', 'fill_slot', 'navigate', 'select_option',
    'upload_opaque_file'].includes(operation.op)
    && formBehaviorClass === 'unknown') {
    fail('semantic_controller_effect_unknown',
      'form action requires an independent autosave/on-change classification');
  }
  if ((formBehaviorClass === 'autosave_effect' || formBehaviorClass === 'on_change_effect')
    && (effectiveEffectClass === 'read')) {
    fail('semantic_controller_effect_crossing',
      'autosave/on-change behavior cannot be classified as a read');
  }
  if (['frame_focus', 'scroll', 'tab_focus'].includes(operation.op)
    && effectiveEffectClass !== 'read') {
    fail('semantic_controller_effect_crossing',
      'pure focus/scroll actions cannot carry an application effect');
  }
  if (operation.op === 'fill_slot' && candidate.semanticControlClass === 'file_input') {
    fail('semantic_controller_operation_incompatible',
      'ordinary private text cannot be filled into an opaque file control');
  }
  if (operation.op === 'upload_opaque_file'
    && (candidate.semanticControlClass !== 'file_input'
      || !['reversible', 'consequential'].includes(effectiveEffectClass))) {
    fail('semantic_controller_effect_crossing',
      'file upload cannot be downgraded below a write effect');
  }
}

export function effectClassificationAdmissionDigest(value) {
  if (!EFFECT_CLASSIFICATION_ADMISSIONS.has(value)) {
    fail('semantic_controller_effect_unadmitted',
      'effect classification is not a live module-branded admission');
  }
  return domainDigest('APC-EFFECT-CLASSIFICATION-ADMISSION-V1', value);
}

export function admitIndependentEffectClassification(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  contextGraph,
  semanticScoreSpec,
  controllerProgram,
  candidateResolutionAdmission,
} = {}) {
  const source = checkedIssuer(issuer);
  if (!CANDIDATE_RESOLUTION_ADMISSIONS.has(candidateResolutionAdmission)) {
    fail('semantic_controller_candidate_unadmitted',
      'effect classification requires one exact admitted candidate resolution');
  }
  if (ADMISSION_ISSUERS.get(candidateResolutionAdmission) !== source) {
    fail('semantic_controller_source_unadmitted',
      'effect classification and candidate resolution must share one source owner');
  }
  canonicalPreflight(value);
  exactKeys(value, [
    'actionClass', 'basicBlockId', 'browserAuthority', 'candidateDigest',
    'candidateId', 'classificationEvidenceSha256', 'contextGraphSha256',
    'controllerProgramSha256', 'declaredEffectClass', 'effectiveEffectClass',
    'formBehaviorClass', 'grantsAuthority', 'issuerId', 'networkEffectClass',
    'operationId', 'schema', 'sourceBinarySha256',
  ], 'independent effect classification');
  if (value.schema !== EFFECT_CLASSIFICATION_ADMISSION_SCHEMA
    || value.grantsAuthority !== false || value.browserAuthority !== false
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256) {
    fail('semantic_controller_effect_unadmitted',
      'effect classification is not source-owned and non-authoritative');
  }
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  const graph = validateContextGraph(contextGraph, { goalContract: goal });
  const programOptions = {
    goalContract: goal,
    verifierPlanAdmission: verifierAdmission,
    semanticScoreSpec,
  };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const programSha256 = controllerProgramDigest(program, programOptions);
  const block = program.blocks.find(blockItem => blockItem.blockId === value.basicBlockId);
  const operation = block?.operations.find(item => item.operationId === value.operationId);
  const candidate = graph.targets.find(target => target.candidateId === value.candidateId);
  if (!operation || !ACTION_OPERATIONS.has(operation.op) || !candidate
    || candidateResolutionAdmission.candidateId !== candidate.candidateId
    || candidateResolutionAdmission.candidateDigest !== value.candidateDigest
    || candidateResolutionAdmission.contextGraphSha256
      !== contextGraphDigest(graph, { goalContract: goal })
    || candidateResolutionAdmission.controllerProgramSha256 !== programSha256
    || value.controllerProgramSha256 !== programSha256
    || value.contextGraphSha256 !== candidateResolutionAdmission.contextGraphSha256
    || value.actionClass !== operation.op
    || value.declaredEffectClass !== operation.effectClass) {
    fail('semantic_controller_effect_unadmitted',
      'effect classification is detached from its exact action and resolved candidate');
  }
  const claimedFormBehaviorClass = checkedVocabulary(
    value.formBehaviorClass, FORM_BEHAVIOR_CLASSES, 'formBehaviorClass',
  );
  const claimedNetworkEffectClass = checkedVocabulary(
    value.networkEffectClass, NETWORK_EFFECT_CLASSES, 'networkEffectClass',
  );
  const claimedEffectiveEffectClass = checkedVocabulary(
    value.effectiveEffectClass, EFFECT_CLASSES, 'effectiveEffectClass',
  );
  const formBehaviorClass = candidate.formBehaviorClass;
  const networkEffectClass = candidate.networkEffectClass;
  if (networkEffectClass === 'unknown' || candidate.effectHints.includes('unknown')) {
    fail('semantic_controller_effect_unknown', 'unknown effect evidence cannot be admitted');
  }
  const observedRisks = [networkEffectClass, ...candidate.effectHints]
    .filter(effectClass => EFFECT_RISK.has(effectClass))
    .map(effectClass => EFFECT_RISK.get(effectClass));
  if (formBehaviorClass === 'autosave_effect' || formBehaviorClass === 'on_change_effect') {
    observedRisks.push(EFFECT_RISK.get('reversible'));
  }
  const effectiveEffectClass = [...EFFECT_RISK.entries()].find(
    ([, risk]) => risk === Math.max(...observedRisks),
  )?.[0] ?? 'read';
  const classificationEvidenceSha256 = domainDigest(
    'APC-OBSERVED-EFFECT-CLASSIFICATION-V1', {
      contextGraphSha256: candidateResolutionAdmission.contextGraphSha256,
      candidateDigest: candidateResolutionAdmission.candidateDigest,
      candidateSourceProvenanceSha256: candidate.sourceProvenanceSha256,
      formBehaviorClass,
      networkEffectClass,
      effectHints: candidate.effectHints,
      semanticControlClass: candidate.semanticControlClass,
    },
  );
  if (claimedFormBehaviorClass !== formBehaviorClass
    || claimedNetworkEffectClass !== networkEffectClass
    || claimedEffectiveEffectClass !== effectiveEffectClass
    || value.classificationEvidenceSha256 !== classificationEvidenceSha256) {
    fail('semantic_controller_effect_unadmitted',
      'effect classification must be exactly derived from the resolved substrate observation');
  }
  if (effectiveEffectClass !== operation.effectClass) {
    fail('semantic_controller_effect_crossing',
      'independent effect join cannot downgrade or change the program effect claim');
  }
  checkedOperationCompatibility(operation, candidate, formBehaviorClass, effectiveEffectClass);
  const admission = frozen({
    schema: EFFECT_CLASSIFICATION_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    controllerProgramSha256: programSha256,
    basicBlockId: block.blockId,
    operationId: operation.operationId,
    actionClass: operation.op,
    contextGraphSha256: candidateResolutionAdmission.contextGraphSha256,
    candidateId: candidate.candidateId,
    candidateDigest: candidateResolutionAdmission.candidateDigest,
    declaredEffectClass: operation.effectClass,
    formBehaviorClass,
    networkEffectClass,
    effectiveEffectClass,
    classificationEvidenceSha256,
    grantsAuthority: false,
    browserAuthority: false,
  });
  EFFECT_CLASSIFICATION_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  return admission;
}

function normalizeActionProposal(value, {
  goalContract,
  verifierPlanAdmission,
  contextGraph,
  semanticScoreSpec,
  controllerProgram,
  candidateResolutionAdmission,
  effectClassificationAdmission,
}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'actionClass', 'basicBlockId', 'browserAuthority', 'candidateDigest',
    'candidateId', 'candidateOnly', 'candidateResolutionSha256', 'confidenceBand', 'contextId',
    'controllerProgramSha256', 'documentGeneration', 'effectClass',
    'effectClassificationSha256', 'exactOriginSha256', 'expectedProgressPredicateId',
    'frameLineage', 'goalContractDigest', 'grantsAuthority', 'mayDispatch',
    'observationDigest', 'observationEpoch', 'operationId', 'privateSlotRef',
    'proposalId', 'publicArgumentRef', 'reasonCodeSha256', 'schema',
    'subgoalId', 'viewGeneration',
  ], 'action proposal');
  if (value.schema !== ACTION_PROPOSAL_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'action proposal schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false
    || value.mayDispatch !== false || value.candidateOnly !== true) {
    fail('semantic_controller_authority_forbidden',
      'action proposal cannot authorize or dispatch an action');
  }
  const goal = checkedGoal(goalContract);
  const graph = validateContextGraph(contextGraph, { goalContract: goal });
  const verifierAdmission = checkedVerifierAdmission(verifierPlanAdmission, goal);
  const programOptions = {
    goalContract: goal, verifierPlanAdmission: verifierAdmission, semanticScoreSpec,
  };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const exactProgramSha256 = controllerProgramDigest(program, programOptions);
  if (!CANDIDATE_RESOLUTION_ADMISSIONS.has(candidateResolutionAdmission)
    || !EFFECT_CLASSIFICATION_ADMISSIONS.has(effectClassificationAdmission)) {
    fail('semantic_controller_source_unadmitted',
      'action proposal requires admitted resolution and independent effect evidence');
  }
  if (ADMISSION_ISSUERS.get(candidateResolutionAdmission)
      !== ADMISSION_ISSUERS.get(effectClassificationAdmission)
    || ADMISSION_ISSUERS.get(candidateResolutionAdmission)
      !== ADMISSION_ISSUERS.get(verifierAdmission)) {
    fail('semantic_controller_source_unadmitted',
      'proposal evidence must share one exact local source owner');
  }
  if (value.goalContractDigest !== goalContractDigest(goal)
    || value.controllerProgramSha256 !== exactProgramSha256
    || value.subgoalId !== program.subgoalId
    || value.observationEpoch !== graph.observationEpoch
    || value.observationDigest !== graph.observationDigest
    || value.viewGeneration !== graph.viewGeneration) {
    fail('semantic_controller_binding_mismatch',
      'action proposal is detached from its exact goal, program, or observation');
  }
  const blockId = checkedId(value.basicBlockId, 'basicBlockId');
  const block = program.blocks.find(item => item.blockId === blockId);
  const operationId = checkedId(value.operationId, 'operationId');
  const operation = block?.operations.find(item => item.operationId === operationId);
  if (!block || !operation || !ACTION_OPERATIONS.has(operation.op)
    || block.terminal.kind !== 'yield_action') {
    fail('semantic_controller_binding_mismatch',
      'action proposal does not name one yielding action operation');
  }
  const candidateId = checkedId(value.candidateId, 'candidateId');
  const candidate = graph.targets.find(target => target.candidateId === candidateId);
  if (!candidate) {
    fail('semantic_controller_candidate_stale', 'action proposal candidate is absent');
  }
  if (candidate.visibility !== 'visible' || candidate.occlusion !== 'clear'
    || !candidate.state.includes('visible') || !candidate.state.includes('enabled')
    || candidate.state.includes('disabled') || candidate.state.includes('inert')) {
    fail('semantic_controller_candidate_not_actionable',
      'action proposal candidate is not currently visible, enabled, and unobstructed');
  }
  const candidateContext = graph.contexts.find(
    context => context.contextId === candidate.contextId,
  );
  const authenticationStart = candidateContext?.accountScopeSha256 === null
    && operation.effectClass === 'authentication'
    && effectClassificationAdmission.effectiveEffectClass === 'authentication';
  if (!candidateContext
    || (candidateContext.accountScopeSha256 !== verifierAdmission.accountScopeSha256
      && !authenticationStart)) {
    fail('semantic_controller_account_mismatch',
      'action proposal context is detached from the exact admitted account scope');
  }
  const exactCandidateDigest = candidateTargetDigest(candidate, {
    contextGraph: graph,
    goalContract: goal,
  });
  const exactResolutionSha256 = candidateResolutionAdmissionDigest(
    candidateResolutionAdmission,
  );
  const expectedEffectClass = effectClassificationAdmission.effectiveEffectClass;
  const expectedEffectClassificationSha256 = effectClassificationAdmissionDigest(
    effectClassificationAdmission,
  );
  if (operation.op !== value.actionClass
    || operation.effectClass !== value.effectClass
    || value.effectClass !== expectedEffectClass
    || value.effectClassificationSha256 !== expectedEffectClassificationSha256
    || value.candidateResolutionSha256 !== exactResolutionSha256
    || value.candidateDigest !== exactCandidateDigest
    || value.contextId !== candidate.contextId
    || value.exactOriginSha256 !== candidate.exactOriginSha256
    || value.documentGeneration !== candidate.documentGeneration
    || canonicalJson(value.frameLineage) !== canonicalJson(candidate.frameLineage)
    || value.expectedProgressPredicateId !== operation.expectedProgressPredicateId
    || value.publicArgumentRef !== (operation.publicArgumentRef ?? null)
    || value.privateSlotRef !== (operation.privateSlotRef ?? null)
    || !program.allowedOriginSha256.includes(candidate.exactOriginSha256)
    || candidateResolutionAdmission.controllerProgramSha256 !== exactProgramSha256
    || candidateResolutionAdmission.contextGraphSha256
      !== contextGraphDigest(graph, { goalContract: goal })
    || candidateResolutionAdmission.basicBlockId !== blockId
    || candidateResolutionAdmission.outputRegister !== operation.candidateRegister
    || candidateResolutionAdmission.candidateId !== candidateId
    || candidateResolutionAdmission.candidateDigest !== exactCandidateDigest
    || effectClassificationAdmission.controllerProgramSha256 !== exactProgramSha256
    || effectClassificationAdmission.contextGraphSha256
      !== candidateResolutionAdmission.contextGraphSha256
    || effectClassificationAdmission.basicBlockId !== blockId
    || effectClassificationAdmission.operationId !== operationId
    || effectClassificationAdmission.candidateDigest !== exactCandidateDigest) {
    fail('semantic_controller_effect_crossing',
      'action proposal changes its target, effect, argument, lineage, or expected progress');
  }
  if (block.guard.observationClassSha256
      !== contextObservationClassDigest(graph, { goalContract: goal })
    || block.guard.expectedOriginSha256 !== candidate.exactOriginSha256
    || block.guard.expectedFrameDepth !== candidate.frameLineage.length
    || (block.guard.expectedFrameLineageSha256 !== null
      && block.guard.expectedFrameLineageSha256 !== frameLineageDigest(candidate.frameLineage))
    || graph.observationEpoch < block.guard.minimumObservationEpoch
    || graph.viewGeneration < block.guard.minimumViewGeneration) {
    fail('semantic_controller_guard_invalid', 'action proposal does not satisfy its fresh block guard');
  }
  const proposal = frozen({
    schema: ACTION_PROPOSAL_SCHEMA,
    proposalId: checkedUuid(value.proposalId, 'proposalId'),
    goalContractDigest: goalContractDigest(goal),
    subgoalId: program.subgoalId,
    controllerProgramSha256: exactProgramSha256,
    basicBlockId: blockId,
    operationId,
    observationEpoch: graph.observationEpoch,
    observationDigest: graph.observationDigest,
    viewGeneration: graph.viewGeneration,
    candidateId,
    candidateDigest: exactCandidateDigest,
    candidateResolutionSha256: exactResolutionSha256,
    contextId: candidate.contextId,
    frameLineage: candidate.frameLineage,
    exactOriginSha256: candidate.exactOriginSha256,
    documentGeneration: candidate.documentGeneration,
    actionClass: operation.op,
    publicArgumentRef: operation.publicArgumentRef ?? null,
    privateSlotRef: operation.privateSlotRef ?? null,
    expectedProgressPredicateId: operation.expectedProgressPredicateId,
    effectClass: expectedEffectClass,
    effectClassificationSha256: expectedEffectClassificationSha256,
    confidenceBand: checkedVocabulary(value.confidenceBand, CONFIDENCE_BANDS, 'confidenceBand'),
    reasonCodeSha256: checkedSortedSet(value.reasonCodeSha256, {
      field: 'reasonCodeSha256', item: checkedSha256, minimum: 1, maximum: 16,
    }),
    candidateOnly: true,
    grantsAuthority: false,
    mayDispatch: false,
    browserAuthority: false,
  });
  // Retain the exact evidence actually used above, not a second read of caller
  // options. This is validation provenance only, never an execution permit.
  VALIDATED_ACTION_PROPOSALS.set(proposal, Object.freeze({
    goalContractDigest: goalContractDigest(goal),
    verifierPlanAdmission: verifierAdmission,
    contextGraph: graph,
  }));
  return proposal;
}

export function validateActionProposal(value, options = {}) {
  return normalizeActionProposal(value, options);
}

export function readValidatedActionProposal(value, options) {
  const retained = VALIDATED_ACTION_PROPOSALS.get(value);
  if (arguments.length !== 2 || !retained) {
    fail('semantic_controller_action_unvalidated',
      'action readback requires the exact module-validated proposal object');
  }
  canonicalPreflight(options);
  exactKeys(options, ['goalContract', 'verifierPlanAdmission'], 'action validation readback options');
  const goal = checkedGoal(options.goalContract);
  const verifierAdmission = checkedVerifierAdmission(options.verifierPlanAdmission, goal);
  if (retained.goalContractDigest !== goalContractDigest(goal)
    || retained.verifierPlanAdmission !== verifierAdmission) {
    fail('semantic_controller_action_unvalidated',
      'action validation is detached from its original goal or verifier admission');
  }
  return Object.freeze({
    actionProposal: value,
    actionProposalSha256: domainDigest('APC-ACTION-PROPOSAL-V1', value),
    contextGraph: retained.contextGraph,
  });
}

export function actionProposalDigest(value, options = {}) {
  return domainDigest('APC-ACTION-PROPOSAL-V1', validateActionProposal(value, options));
}

function goalPredicateDigest(kind, predicate) {
  return createHash('sha256')
    .update(`APC-GOAL-PREDICATE-V1\0${kind}\0${canonicalJson(predicate)}`)
    .digest('hex');
}

function checkedApprovalRelationForPredicate({
  approvalEffectRelationAdmission,
  actionExecutionAdmission,
  verifierAdmission,
  goal,
  predicate,
  predicateKind,
  contextId,
  context,
  expectedAccountScopeSha256,
}) {
  if (approvalEffectRelationAdmission === null) return null;
  if (predicateKind !== 'process' || predicate.operator !== 'ordered_before'
    || !APPROVAL_EFFECT_RELATION_ADMISSIONS.has(approvalEffectRelationAdmission)
    || CONSUMED_APPROVAL_EFFECT_RELATIONS.has(approvalEffectRelationAdmission)
    || !ACTION_EXECUTION_ADMISSIONS.has(actionExecutionAdmission)
    || APPROVAL_RELATION_EXECUTIONS.get(approvalEffectRelationAdmission)
      !== actionExecutionAdmission
    || ADMISSION_ISSUERS.get(approvalEffectRelationAdmission)
      !== ADMISSION_ISSUERS.get(actionExecutionAdmission)
    || approvalEffectRelationAdmission.goalContractDigest !== goalContractDigest(goal)
    || approvalEffectRelationAdmission.verifierPlanSha256
      !== verifierAdmission?.verifierPlanSha256
    || approvalEffectRelationAdmission.actionExecutionSha256
      !== actionExecutionAdmissionDigest(actionExecutionAdmission)
    || approvalEffectRelationAdmission.actionProposalSha256
      !== actionExecutionAdmission.actionProposalSha256
    || approvalEffectRelationAdmission.predicateId !== predicate.predicateId
    || approvalEffectRelationAdmission.predicateSha256
      !== goalPredicateDigest(predicateKind, predicate)
    || approvalEffectRelationAdmission.targetSha256 !== predicate.expectedSha256
    || approvalEffectRelationAdmission.contextId !== contextId
    || approvalEffectRelationAdmission.exactOriginSha256 !== context.exactOriginSha256
    || approvalEffectRelationAdmission.accountScopeSha256
      !== expectedAccountScopeSha256) {
    fail('semantic_controller_approval_relation_unadmitted',
      'ordered-before observation requires its exact unconsumed approval event relation');
  }
  return approvalEffectRelationAdmission;
}

// This is a read-only normalized selector. It validates only structural/current
// binding already carried by the ContextGraph; it does not assert that the
// source which produced a readback fact was authoritative.
export function contextSubjectEvidence(value, {
  contextGraph,
  goalContract,
} = {}) {
  canonicalPreflight(value);
  exactKeys(value, ['contextId', 'subjectSha256'], 'context subject evidence input');
  const graph = validateContextGraph(contextGraph, { goalContract });
  const contextId = checkedId(value.contextId, 'contextId');
  const subjectSha256 = checkedSha256(value.subjectSha256, 'subjectSha256');
  const context = graph.contexts.find(candidate => candidate.contextId === contextId);
  if (!context) {
    fail('semantic_controller_witness_invalid',
      'subject evidence is detached from one current context');
  }
  const matchingFacts = graph.schema === CONTEXT_GRAPH_READBACK_SCHEMA
    ? graph.readbackFacts
      .filter(fact => fact.contextId === context.contextId
        && fact.exactOriginSha256 === context.exactOriginSha256
        && fact.goalSubjectSha256.includes(subjectSha256))
      .map(fact => ({
        evidenceId: fact.factId,
        observedValueSha256: fact.observedValueSha256,
        sourceProvenanceSha256: fact.sourceProvenanceSha256,
      }))
    : graph.targets
      .filter(target => target.contextId === context.contextId
        && target.exactOriginSha256 === context.exactOriginSha256
        && target.goalSubjectSha256.includes(subjectSha256))
      .map(target => ({
        evidenceId: target.candidateId,
        observedValueSha256: target.observedValueSha256,
        sourceProvenanceSha256: target.sourceProvenanceSha256,
      }));
  return frozen({
    contextId: context.contextId,
    exactOriginSha256: context.exactOriginSha256,
    subjectSha256,
    matchingFacts: matchingFacts.sort((left, right) => (
      compareCodeUnits(left.evidenceId, right.evidenceId)
    )),
  });
}

function exactPredicateObservation({
  goal,
  graph,
  predicateKind,
  predicateId,
  contextId,
  expectedAccountScopeSha256,
  verifierAdmission = null,
  actionExecutionAdmission = null,
  approvalEffectRelationAdmission = null,
  allowUnboundAccount = false,
}) {
  const predicates = predicateKind === 'process'
    ? goal.processPredicates : goal.outcomePredicates;
  const predicate = predicates.find(item => item.predicateId === predicateId);
  const context = graph.contexts.find(item => item.contextId === contextId);
  if (!predicate || !context
    || (context.accountScopeSha256 !== expectedAccountScopeSha256
      && !(allowUnboundAccount && context.accountScopeSha256 === null))) {
    fail('semantic_controller_witness_invalid',
      'predicate observation is detached from its exact predicate, context, or account');
  }
  const matchingFacts = contextSubjectEvidence({
    contextId,
    subjectSha256: predicate.subjectSha256,
  }, {
    contextGraph: graph,
    goalContract: goal,
  }).matchingFacts.map(fact => ({ observedValueSha256: fact.observedValueSha256 }))
    .sort((left, right) => compareCodeUnits(canonicalJson(left), canonicalJson(right)));
  const exactValueObserved = predicate.expectedSha256 !== null
    && matchingFacts.some(fact => fact.observedValueSha256.includes(predicate.expectedSha256));
  const approvalRelation = predicate.operator === 'ordered_before'
    ? checkedApprovalRelationForPredicate({
      approvalEffectRelationAdmission,
      actionExecutionAdmission,
      verifierAdmission,
      goal,
      predicate,
      predicateKind,
      contextId,
      context,
      expectedAccountScopeSha256,
    }) : null;
  if (predicate.operator !== 'ordered_before'
    && approvalEffectRelationAdmission !== null) {
    fail('semantic_controller_approval_relation_unadmitted',
      'approval event relation cannot be relabeled onto a non-relational predicate');
  }
  let satisfied = false;
  if (predicate.operator === 'exists') satisfied = matchingFacts.length > 0;
  else if (predicate.operator === 'absent') satisfied = matchingFacts.length === 0;
  else if (['contains', 'equals', 'matches_digest']
    .includes(predicate.operator)) satisfied = exactValueObserved;
  else if (predicate.operator === 'ordered_before') satisfied = approvalRelation !== null;
  else if (predicate.operator === 'authenticated') {
    satisfied = context.accountScopeSha256 !== null
      && (predicate.subjectSha256 === context.accountScopeSha256 || matchingFacts.length > 0);
  } else if (predicate.operator === 'at_most_once') {
    satisfied = matchingFacts.length > 0
      && actionExecutionAdmission?.dispatchCount <= 1;
  } else if (predicate.operator === 'settled') {
    satisfied = matchingFacts.length > 0
      && actionExecutionAdmission?.settlementState === 'settled';
  }
  const operatorEvidence = ['exists', 'absent'].includes(predicate.operator)
    ? { matchingSubjectCount: matchingFacts.length }
    : ['contains', 'equals', 'matches_digest'].includes(predicate.operator)
      ? { observedValueSha256: [...new Set(matchingFacts.flatMap(
        fact => fact.observedValueSha256,
      ))].sort(compareCodeUnits) }
      : predicate.operator === 'ordered_before'
        ? {
          approvalEffectRelationSha256: approvalRelation === null
            ? null : approvalEffectRelationAdmissionDigest(approvalRelation),
          approvalEventSha256: approvalRelation?.approvalEvent.eventSha256 ?? null,
          approvalSequence: approvalRelation?.approvalEvent.sequence ?? null,
          dispatchEventSha256: approvalRelation?.dispatchEvent.eventSha256 ?? null,
          dispatchSequence: approvalRelation?.dispatchEvent.sequence ?? null,
          eventStreamSha256: approvalRelation?.eventStreamSha256 ?? null,
        }
      : predicate.operator === 'authenticated'
        ? {
          accountScopeSha256: context.accountScopeSha256,
          matchingSubjectCount: matchingFacts.length,
        }
        : {
          matchingSubjectCount: matchingFacts.length,
          dispatchCount: actionExecutionAdmission?.dispatchCount ?? null,
          settlementState: actionExecutionAdmission?.settlementState ?? null,
        };
  const predicateObservationSha256 = domainDigest('APC-PREDICATE-OBSERVATION-V1', {
    predicateKind,
    predicateId,
    predicateSha256: goalPredicateDigest(predicateKind, predicate),
    contextId,
    exactOriginSha256: context.exactOriginSha256,
    accountScopeSha256: context.accountScopeSha256,
    operatorEvidence,
    satisfied,
  });
  return { predicate, context, matchingFacts, satisfied, predicateObservationSha256 };
}

function exactProgressEvidenceProjection({
  goal,
  verifierAdmission,
  before,
  after,
  actionProposal,
  predicateId,
  clauseId,
}) {
  if (before.schema !== after.schema) {
    fail('semantic_controller_schema_mismatch',
      'progress evidence cannot cross ContextGraph schema versions');
  }
  const check = verifierAdmission.plan.processChecks.find(
    item => item.predicateId === predicateId,
  );
  const clause = check?.clauses.find(item => item.clauseId === clauseId);
  if (!check || !clause || actionProposal.expectedProgressPredicateId !== predicateId) {
    fail('semantic_controller_witness_invalid',
      'progress evidence is detached from the action expected predicate or verifier clause');
  }
  const observationOptions = {
    goal,
    verifierAdmission,
    predicateKind: 'process',
    predicateId,
    contextId: actionProposal.contextId,
    expectedAccountScopeSha256: verifierAdmission.accountScopeSha256,
  };
  const beforeObservation = exactPredicateObservation({
    ...observationOptions, graph: before, allowUnboundAccount: true,
  });
  const afterObservation = exactPredicateObservation({
    ...observationOptions, graph: after,
  });
  const progressed = !beforeObservation.satisfied && afterObservation.satisfied;
  return {
    predicateId,
    predicateSha256: check.predicateSha256,
    clauseId,
    acquisitionSha256: clause.acquisitionSha256,
    verifierFeature: clause.verifierFeature,
    evidenceSha256: domainDigest('APC-PROGRESS-EVIDENCE-V1', {
      predicateId,
      predicateSha256: check.predicateSha256,
      clauseId,
      acquisitionSha256: clause.acquisitionSha256,
      verifierFeature: clause.verifierFeature,
      beforePredicateObservationSha256: beforeObservation.predicateObservationSha256,
      afterPredicateObservationSha256: afterObservation.predicateObservationSha256,
      progressed,
    }),
    progressed,
  };
}

export function progressEvidenceProjection(value, {
  goalContract,
  verifierPlanAdmission,
  beforeContextGraph,
  afterContextGraph,
  actionProposal,
} = {}) {
  canonicalPreflight(value);
  exactKeys(value, ['clauseId', 'predicateId'], 'progress evidence projection');
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(verifierPlanAdmission, goal);
  return frozen(exactProgressEvidenceProjection({
    goal,
    verifierAdmission,
    before: validateContextGraph(beforeContextGraph, { goalContract: goal }),
    after: validateContextGraph(afterContextGraph, { goalContract: goal }),
    actionProposal,
    predicateId: checkedId(value.predicateId, 'predicateId'),
    clauseId: checkedId(value.clauseId, 'clauseId'),
  }));
}

function checkedProgressEvidence(value, {
  goal,
  verifierAdmission,
  before,
  after,
  actionProposal,
}) {
  if (!Array.isArray(value) || value.length > goal.processPredicates.length * 8) {
    fail('semantic_controller_bound_invalid',
      'matchedProcessEvidence exceeds its fixed predicate bound');
  }
  const predicateById = new Map(
    goal.processPredicates.map(predicate => [predicate.predicateId, predicate]),
  );
  const checkById = new Map(
    verifierAdmission.plan.processChecks.map(check => [check.predicateId, check]),
  );
  const normalized = value.map((evidence, index) => {
    const field = `matchedProcessEvidence[${index}]`;
    exactKeys(evidence, [
      'acquisitionSha256', 'clauseId', 'evidenceSha256', 'predicateId',
      'predicateSha256', 'verifierFeature',
    ], field);
    const predicateId = checkedId(evidence.predicateId, `${field}.predicateId`);
    const predicate = predicateById.get(predicateId);
    const check = checkById.get(predicateId);
    const clauseId = checkedId(evidence.clauseId, `${field}.clauseId`);
    const clause = check?.clauses.find(item => item.clauseId === clauseId);
    if (!predicate || !clause
      || evidence.predicateSha256 !== goalPredicateDigest('process', predicate)
      || evidence.acquisitionSha256 !== clause.acquisitionSha256
      || evidence.verifierFeature !== clause.verifierFeature) {
      fail('semantic_controller_witness_invalid',
        `${field} does not prove an exact admitted process clause`);
    }
    const exactProjection = exactProgressEvidenceProjection({
      goal,
      verifierAdmission,
      before,
      after,
      actionProposal,
      predicateId,
      clauseId,
    });
    if (!exactProjection.progressed
      || evidence.evidenceSha256 !== exactProjection.evidenceSha256) {
      fail('semantic_controller_witness_invalid',
        `${field} is not derived from a predicate-specific semantic state transition`);
    }
    return {
      predicateId,
      predicateSha256: evidence.predicateSha256,
      clauseId,
      acquisitionSha256: clause.acquisitionSha256,
      verifierFeature: clause.verifierFeature,
      evidenceSha256: exactProjection.evidenceSha256,
    };
  });
  const keys = normalized.map(item => `${item.predicateId}\0${item.clauseId}`);
  if (new Set(keys).size !== keys.length
    || [...keys].sort().join('\0') !== keys.join('\0')) {
    fail('semantic_controller_witness_invalid',
      'matched process evidence must be unique and sorted');
  }
  return normalized;
}

function assertContextTransition(before, after) {
  if (before.schema !== after.schema) {
    fail('semantic_controller_schema_mismatch',
      'post-action observations cannot cross ContextGraph schema versions');
  }
  if (after.observationEpoch <= before.observationEpoch
    || after.observationDigest === before.observationDigest
    || after.graphId === before.graphId
    || after.viewGeneration < before.viewGeneration) {
    fail('semantic_controller_generation_invalid',
      'post-action observation must be a distinct monotonic graph and observation');
  }
  const afterById = new Map(after.contexts.map(context => [context.contextId, context]));
  for (const prior of before.contexts) {
    const current = afterById.get(prior.contextId);
    if (!current) continue;
    if (current.documentGeneration < prior.documentGeneration) {
      fail('semantic_controller_generation_invalid',
        'context document generation regressed across observations');
    }
    if (prior.accountScopeSha256 !== null
      && current.accountScopeSha256 !== prior.accountScopeSha256) {
      fail('semantic_controller_account_mismatch',
        'context account scope changed after it was bound');
    }
    if (current.documentGeneration === prior.documentGeneration
      && (current.tabId !== prior.tabId
        || current.parentContextId !== prior.parentContextId
        || current.openerContextId !== prior.openerContextId
        || current.exactOriginSha256 !== prior.exactOriginSha256
        || canonicalJson(current.frameLineage) !== canonicalJson(prior.frameLineage)
        || canonicalJson(current.openerLineage) !== canonicalJson(prior.openerLineage))) {
      fail('semantic_controller_lineage_invalid',
        'same-document context changed its frame, opener, tab, or origin lineage');
    }
  }
  const beforeContextById = new Map(
    before.contexts.map(context => [context.contextId, context]),
  );
  const contextProvenanceAdvanced = after.contexts.some(context => {
    const prior = beforeContextById.get(context.contextId);
    return !prior
      || context.sourceProvenanceSha256 !== prior.sourceProvenanceSha256
      || context.documentGeneration !== prior.documentGeneration
      || context.contextViewGeneration !== prior.contextViewGeneration;
  });
  const priorDeltas = new Set(before.deltas.map(delta => canonicalJson(delta)));
  const deltaProvenanceAdvanced = after.deltas.some(
    delta => !priorDeltas.has(canonicalJson(delta)),
  );
  if (!contextProvenanceAdvanced && !deltaProvenanceAdvanced) {
    fail('semantic_controller_generation_invalid',
      'post-action observation lacks fresh context or delta provenance');
  }
}

function normalizeProgressReceipt(value, {
  goalContract,
  verifierPlanAdmission,
  beforeContextGraph,
  afterContextGraph,
  semanticScoreSpec,
  controllerProgram,
  actionProposal,
  candidateResolutionAdmission,
  effectClassificationAdmission,
}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'actionProposalSha256', 'afterContextGraphSha256', 'afterObservationEpoch',
    'afterViewGeneration', 'beforeContextGraphSha256', 'beforeObservationEpoch',
    'beforeViewGeneration', 'browserAuthority', 'candidateOnly',
    'controllerProgramSha256', 'goalContractDigest', 'grantsAuthority',
    'matchedProcessEvidence', 'maySettle', 'receiptId', 'remainingSubgoalIds',
    'schema', 'stagnationClass',
  ], 'progress receipt');
  if (value.schema !== PROGRESS_RECEIPT_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'progress receipt schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false
    || value.candidateOnly !== true || value.maySettle !== false) {
    fail('semantic_controller_progress_settlement_forbidden',
      'progress receipt is structurally unable to authorize or settle an outcome');
  }
  const goal = checkedGoal(goalContract);
  const before = validateContextGraph(beforeContextGraph, { goalContract: goal });
  const after = validateContextGraph(afterContextGraph, { goalContract: goal });
  const admission = checkedVerifierAdmission(verifierPlanAdmission, goal);
  const plan = admission.plan;
  const programOptions = { goalContract: goal, verifierPlanAdmission: admission, semanticScoreSpec };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const proposalOptions = {
    goalContract: goal,
    verifierPlanAdmission: admission,
    contextGraph: before,
    semanticScoreSpec,
    controllerProgram: program,
    candidateResolutionAdmission,
    effectClassificationAdmission,
  };
  const proposal = validateActionProposal(actionProposal, proposalOptions);
  const exactProgramSha256 = controllerProgramDigest(program, programOptions);
  const beforeSha256 = contextGraphDigest(before, { goalContract: goal });
  const afterSha256 = contextGraphDigest(after, { goalContract: goal });
  const exactProposalSha256 = actionProposalDigest(proposal, proposalOptions);
  assertContextTransition(before, after);
  if (value.goalContractDigest !== goalContractDigest(goal)
    || value.controllerProgramSha256 !== exactProgramSha256
    || value.actionProposalSha256 !== exactProposalSha256
    || value.beforeContextGraphSha256 !== beforeSha256
    || value.afterContextGraphSha256 !== afterSha256
    || value.beforeObservationEpoch !== before.observationEpoch
    || value.afterObservationEpoch !== after.observationEpoch
    || value.beforeViewGeneration !== before.viewGeneration
    || value.afterViewGeneration !== after.viewGeneration
    || after.observationEpoch <= before.observationEpoch
    || after.viewGeneration < before.viewGeneration) {
    fail('semantic_controller_generation_invalid',
      'progress receipt is detached from its exact before/after observations');
  }
  const remainingSubgoalIds = checkedSortedSet(value.remainingSubgoalIds, {
    field: 'remainingSubgoalIds', maximum: goal.subgoals.length,
  });
  const goalSubgoals = new Set(goal.subgoals.map(subgoal => subgoal.subgoalId));
  if (remainingSubgoalIds.some(subgoalId => !goalSubgoals.has(subgoalId))) {
    fail('semantic_controller_goal_mismatch', 'progress receipt invents a remaining subgoal');
  }
  const matchedProcessEvidence = checkedProgressEvidence(value.matchedProcessEvidence, {
    goal,
    verifierAdmission: admission,
    before,
    after,
    actionProposal: proposal,
  });
  const stagnationClass = matchedProcessEvidence.length > 0 ? 'progressed' : 'stagnated';
  if (checkedVocabulary(value.stagnationClass, STAGNATION_CLASSES, 'stagnationClass')
    !== stagnationClass) {
    fail('semantic_controller_progress_unadmitted',
      'stagnation class must be derived from predicate-specific transition evidence');
  }
  return frozen({
    schema: PROGRESS_RECEIPT_SCHEMA,
    receiptId: checkedUuid(value.receiptId, 'receiptId'),
    goalContractDigest: goalContractDigest(goal),
    controllerProgramSha256: exactProgramSha256,
    actionProposalSha256: exactProposalSha256,
    beforeContextGraphSha256: beforeSha256,
    afterContextGraphSha256: afterSha256,
    beforeObservationEpoch: before.observationEpoch,
    afterObservationEpoch: after.observationEpoch,
    beforeViewGeneration: before.viewGeneration,
    afterViewGeneration: after.viewGeneration,
    matchedProcessEvidence,
    remainingSubgoalIds,
    stagnationClass,
    candidateOnly: true,
    maySettle: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function validateProgressReceipt(value, options = {}) {
  return normalizeProgressReceipt(value, options);
}

export function progressReceiptDigest(value, options = {}) {
  return domainDigest('APC-PROGRESS-RECEIPT-V1', validateProgressReceipt(value, options));
}

export function progressReceiptAdmissionDigest(value) {
  if (!PROGRESS_RECEIPT_ADMISSIONS.has(value)) {
    fail('semantic_controller_progress_unadmitted',
      'progress receipt is not a live source-owned transition admission');
  }
  return domainDigest('APC-PROGRESS-RECEIPT-ADMISSION-V1', value);
}

export function admitProgressReceipt(value, {
  issuer,
  actionExecutionAdmission,
  ...options
} = {}) {
  const source = checkedIssuer(issuer);
  const goal = checkedGoal(options.goalContract);
  checkedVerifierAdmission(options.verifierPlanAdmission, goal, source);
  if (!ACTION_EXECUTION_ADMISSIONS.has(actionExecutionAdmission)
    || ADMISSION_ISSUERS.get(actionExecutionAdmission) !== source
    || CONSUMED_EXECUTIONS.has(actionExecutionAdmission)
    || actionExecutionAdmission.settlementState !== 'uncertain'
    || actionExecutionAdmission.dispatchCount !== 1
    || !CANDIDATE_RESOLUTION_ADMISSIONS.has(options.candidateResolutionAdmission)
    || ADMISSION_ISSUERS.get(options.candidateResolutionAdmission) !== source
    || !EFFECT_CLASSIFICATION_ADMISSIONS.has(options.effectClassificationAdmission)
    || ADMISSION_ISSUERS.get(options.effectClassificationAdmission) !== source) {
    fail('semantic_controller_progress_unadmitted',
      'progress transition requires one exact unconsumed uncertain action execution');
  }
  const receipt = normalizeProgressReceipt(value, options);
  const expectedProgressPredicateId = actionExecutionAdmission
    .actionProposal.expectedProgressPredicateId;
  const expectedProgressCheck = options.verifierPlanAdmission.plan.processChecks.find(
    check => check.predicateId === expectedProgressPredicateId,
  );
  if (receipt.controllerProgramSha256 !== actionExecutionAdmission.controllerProgramSha256
    || receipt.actionProposalSha256 !== actionExecutionAdmission.actionProposalSha256
    || receipt.beforeContextGraphSha256
      !== actionExecutionAdmission.beforeContextGraphSha256
    || receipt.afterContextGraphSha256
      !== actionExecutionAdmission.afterContextGraphSha256
    || receipt.beforeObservationEpoch !== actionExecutionAdmission.beforeObservationEpoch
    || receipt.afterObservationEpoch !== actionExecutionAdmission.afterObservationEpoch
    || receipt.stagnationClass !== 'progressed'
    || expectedProgressPredicateId === null
    || !expectedProgressCheck
    || receipt.matchedProcessEvidence.length !== expectedProgressCheck.clauses.length
    || receipt.matchedProcessEvidence.some(
      evidence => evidence.predicateId !== expectedProgressPredicateId,
    )) {
    fail('semantic_controller_progress_unadmitted',
      'progress transition is detached from its exact action execution');
  }
  PROGRESS_RECEIPT_ADMISSIONS.add(receipt);
  ADMISSION_ISSUERS.set(receipt, source);
  PROGRESS_EXECUTIONS.set(receipt, actionExecutionAdmission);
  PROGRESS_RESOLUTIONS.set(receipt, options.candidateResolutionAdmission);
  CONSUMED_EXECUTIONS.add(actionExecutionAdmission);
  return receipt;
}

function admissionMaterial(value, omittedKeys) {
  return Object.fromEntries(Object.entries(value).filter(([key]) => !omittedKeys.has(key)));
}

export function journalProvenanceAdmissionDigest(value) {
  if (!JOURNAL_PROVENANCE_ADMISSIONS.has(value)) {
    fail('semantic_controller_journal_unadmitted',
      'journal provenance is not a live source-owned admission');
  }
  return domainDigest('APC-JOURNAL-PROVENANCE-ADMISSION-V1', admissionMaterial(value,
    new Set(['actionProposal', 'afterContextGraph', 'beforeContextGraph'])));
}

export function admitJournalProvenance(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  beforeContextGraph,
  afterContextGraph,
  semanticScoreSpec,
  controllerProgram,
  actionProposal,
  candidateResolutionAdmission,
  effectClassificationAdmission,
} = {}) {
  const source = checkedIssuer(issuer);
  if (!CANDIDATE_RESOLUTION_ADMISSIONS.has(candidateResolutionAdmission)
    || ADMISSION_ISSUERS.get(candidateResolutionAdmission) !== source
    || CONSUMED_RESOLUTION_ACTIONS.has(candidateResolutionAdmission)) {
    fail('semantic_controller_execution_replay',
      'journal requires one exact unconsumed candidate resolution');
  }
  canonicalPreflight(value);
  exactKeys(value, [
    'actionProposalSha256', 'afterContextGraphSha256', 'afterObservationEpoch',
    'beforeContextGraphSha256', 'beforeObservationEpoch', 'browserAuthority',
    'controllerProgramSha256', 'dispatchCount', 'durableIntentSha256',
    'effectClass', 'goalContractDigest', 'grantsAuthority', 'issuerId',
    'journalEvidenceSha256', 'schema', 'settlementState', 'sourceBinarySha256',
    'verifierPlanSha256',
  ], 'journal provenance admission');
  if (value.schema !== JOURNAL_PROVENANCE_ADMISSION_SCHEMA
    || value.grantsAuthority !== false || value.browserAuthority !== false
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256) {
    fail('semantic_controller_journal_unadmitted',
      'journal provenance is not source-owned and non-authoritative');
  }
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  const before = validateContextGraph(beforeContextGraph, { goalContract: goal });
  const after = validateContextGraph(afterContextGraph, { goalContract: goal });
  assertContextTransition(before, after);
  if (after.observationEpoch <= before.observationEpoch
    || after.viewGeneration < before.viewGeneration) {
    fail('semantic_controller_generation_invalid',
      'journal settlement requires one fresh post-action observation');
  }
  const programOptions = {
    goalContract: goal, verifierPlanAdmission: verifierAdmission, semanticScoreSpec,
  };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const proposalOptions = {
    goalContract: goal,
    verifierPlanAdmission: verifierAdmission,
    contextGraph: before,
    semanticScoreSpec,
    controllerProgram: program,
    candidateResolutionAdmission,
    effectClassificationAdmission,
  };
  const proposal = validateActionProposal(actionProposal, proposalOptions);
  const afterActionContext = after.contexts.find(
    context => context.contextId === proposal.contextId,
  );
  if (!afterActionContext
    || afterActionContext.accountScopeSha256 !== verifierAdmission.accountScopeSha256) {
    fail('semantic_controller_account_mismatch',
      'post-action context is detached from the exact admitted account scope');
  }
  const programSha256 = controllerProgramDigest(program, programOptions);
  const proposalSha256 = actionProposalDigest(proposal, proposalOptions);
  const beforeSha256 = contextGraphDigest(before, { goalContract: goal });
  const afterSha256 = contextGraphDigest(after, { goalContract: goal });
  const durableIntentSha256 = controllerActionIntentDigest({
    candidateResolutionAdmission,
    actionProposal: proposal,
    effectClass: proposal.effectClass,
  });
  const trustRealm = issuerTrustRealm(source);
  const durableIntents = ISSUER_DURABLE_INTENTS.get(trustRealm) ?? new Set();
  const dispatchCount = checkedInteger(value.dispatchCount, 'dispatchCount', 0, 1);
  const settlementState = checkedVocabulary(
    value.settlementState,
    new Set(['settled', 'uncertain', 'verified_no_effect']),
    'settlementState',
  );
  if ((settlementState === 'settled' && dispatchCount !== 1)
    || value.goalContractDigest !== goalContractDigest(goal)
    || value.verifierPlanSha256 !== verifierAdmission.verifierPlanSha256
    || value.controllerProgramSha256 !== programSha256
    || value.actionProposalSha256 !== proposalSha256
    || value.beforeContextGraphSha256 !== beforeSha256
    || value.afterContextGraphSha256 !== afterSha256
    || value.beforeObservationEpoch !== before.observationEpoch
    || value.afterObservationEpoch !== after.observationEpoch
    || value.effectClass !== proposal.effectClass
    || value.durableIntentSha256 !== durableIntentSha256
    || durableIntents.has(durableIntentSha256)) {
    fail('semantic_controller_journal_unadmitted',
      'journal provenance is detached, replayed, or inconsistent with the action');
  }
  const admission = frozen({
    schema: JOURNAL_PROVENANCE_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    goalContractDigest: goalContractDigest(goal),
    verifierPlanSha256: verifierAdmission.verifierPlanSha256,
    controllerProgramSha256: programSha256,
    actionProposalSha256: proposalSha256,
    beforeContextGraphSha256: beforeSha256,
    afterContextGraphSha256: afterSha256,
    beforeObservationEpoch: before.observationEpoch,
    afterObservationEpoch: after.observationEpoch,
    effectClass: proposal.effectClass,
    dispatchCount,
    settlementState,
    durableIntentSha256,
    journalEvidenceSha256: checkedSha256(value.journalEvidenceSha256, 'journalEvidenceSha256'),
    grantsAuthority: false,
    browserAuthority: false,
    actionProposal: proposal,
    beforeContextGraph: before,
    afterContextGraph: after,
  });
  JOURNAL_PROVENANCE_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  CONSUMED_RESOLUTION_ACTIONS.add(candidateResolutionAdmission);
  durableIntents.add(durableIntentSha256);
  ISSUER_DURABLE_INTENTS.set(trustRealm, durableIntents);
  return admission;
}

export function actionExecutionAdmissionDigest(value) {
  if (!ACTION_EXECUTION_ADMISSIONS.has(value)) {
    fail('semantic_controller_execution_unadmitted',
      'action execution is not a live source-owned admission');
  }
  return domainDigest('APC-ACTION-EXECUTION-ADMISSION-V1', admissionMaterial(value,
    new Set(['actionProposal', 'afterContextGraph', 'beforeContextGraph'])));
}

export function admitActionExecution(value, { issuer, journalProvenanceAdmission } = {}) {
  const source = checkedIssuer(issuer);
  if (!JOURNAL_PROVENANCE_ADMISSIONS.has(journalProvenanceAdmission)) {
    fail('semantic_controller_journal_unadmitted',
      'action execution requires one live source-owned journal admission');
  }
  if (CONSUMED_JOURNALS.has(journalProvenanceAdmission)) {
    fail('semantic_controller_execution_replay',
      'one journal admission cannot create a second execution receipt');
  }
  if (ADMISSION_ISSUERS.get(journalProvenanceAdmission) !== source) {
    fail('semantic_controller_source_unadmitted',
      'action execution and journal must share one local source owner');
  }
  canonicalPreflight(value);
  exactKeys(value, [
    'actionEvidenceSha256', 'actionProposalSha256', 'afterContextGraphSha256',
    'afterObservationEpoch', 'beforeContextGraphSha256', 'beforeObservationEpoch',
    'browserAuthority', 'controllerProgramSha256', 'dispatchCount', 'effectClass',
    'goalContractDigest', 'grantsAuthority', 'issuerId',
    'journalProvenanceSha256', 'schema', 'settlementState', 'sourceBinarySha256',
  ], 'action execution admission');
  const journal = journalProvenanceAdmission;
  if (value.schema !== ACTION_EXECUTION_ADMISSION_SCHEMA
    || value.grantsAuthority !== false || value.browserAuthority !== false
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256
    || value.goalContractDigest !== journal.goalContractDigest
    || value.controllerProgramSha256 !== journal.controllerProgramSha256
    || value.actionProposalSha256 !== journal.actionProposalSha256
    || value.beforeContextGraphSha256 !== journal.beforeContextGraphSha256
    || value.afterContextGraphSha256 !== journal.afterContextGraphSha256
    || value.beforeObservationEpoch !== journal.beforeObservationEpoch
    || value.afterObservationEpoch !== journal.afterObservationEpoch
    || value.effectClass !== journal.effectClass
    || value.dispatchCount !== journal.dispatchCount
    || value.settlementState !== journal.settlementState
    || value.journalProvenanceSha256 !== journalProvenanceAdmissionDigest(journal)) {
    fail('semantic_controller_execution_unadmitted',
      'action execution is detached from its exact source-owned journal and action');
  }
  const admission = frozen({
    schema: ACTION_EXECUTION_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    goalContractDigest: journal.goalContractDigest,
    verifierPlanSha256: journal.verifierPlanSha256,
    controllerProgramSha256: journal.controllerProgramSha256,
    actionProposalSha256: journal.actionProposalSha256,
    beforeContextGraphSha256: journal.beforeContextGraphSha256,
    afterContextGraphSha256: journal.afterContextGraphSha256,
    beforeObservationEpoch: journal.beforeObservationEpoch,
    afterObservationEpoch: journal.afterObservationEpoch,
    effectClass: journal.effectClass,
    dispatchCount: journal.dispatchCount,
    settlementState: journal.settlementState,
    journalProvenanceSha256: journalProvenanceAdmissionDigest(journal),
    actionEvidenceSha256: checkedSha256(value.actionEvidenceSha256, 'actionEvidenceSha256'),
    grantsAuthority: false,
    browserAuthority: false,
    actionProposal: journal.actionProposal,
    beforeContextGraph: journal.beforeContextGraph,
    afterContextGraph: journal.afterContextGraph,
  });
  ACTION_EXECUTION_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  CONSUMED_JOURNALS.add(journalProvenanceAdmission);
  return admission;
}

function exactApprovalEffectRelationProjection({
  relationId,
  predicateId,
  approvalEventId,
  approvalSequence,
  approvalObservedAtMs,
  approvalExpiresAtMs,
  approvalPredecessorEventSha256,
  approvalEvidenceSha256,
  dispatchEventId,
  dispatchSequence,
  dispatchObservedAtMs,
}, {
  source,
  goal,
  verifierAdmission,
  actionExecutionAdmission,
}) {
  if (!ACTION_EXECUTION_ADMISSIONS.has(actionExecutionAdmission)
    || ADMISSION_ISSUERS.get(actionExecutionAdmission) !== source
    || actionExecutionAdmission.goalContractDigest !== goalContractDigest(goal)
    || actionExecutionAdmission.verifierPlanSha256
      !== verifierAdmission.verifierPlanSha256
    || actionExecutionAdmission.dispatchCount !== 1) {
    fail('semantic_controller_approval_relation_unadmitted',
      'approval ordering requires one exact source-owned dispatched action execution');
  }
  const exactPredicateId = checkedId(predicateId, 'predicateId');
  const predicate = goal.processPredicates.find(
    item => item.predicateId === exactPredicateId,
  );
  const check = verifierAdmission.plan.processChecks.find(
    item => item.predicateId === exactPredicateId,
  );
  const clause = check?.clauses[0];
  const proposal = actionExecutionAdmission.actionProposal;
  const subgoal = goal.subgoals.find(item => item.subgoalId === proposal.subgoalId);
  const context = actionExecutionAdmission.beforeContextGraph.contexts.find(
    item => item.contextId === proposal.contextId,
  );
  const candidate = actionExecutionAdmission.beforeContextGraph.targets.find(
    item => item.candidateId === proposal.candidateId
      && item.contextId === proposal.contextId
      && item.exactOriginSha256 === proposal.exactOriginSha256
      && item.documentGeneration === proposal.documentGeneration
      && item.candidateViewGeneration === proposal.viewGeneration,
  );
  if (!predicate || predicate.operator !== 'ordered_before'
    || predicate.expectedSha256 === null
    || predicate.evidenceRequirement !== 'user_presence'
    || !subgoal?.processPredicateRefs.includes(exactPredicateId)
    || !check || check.clauses.length !== 1
    || clause.verifierFeature !== 'user_presence'
    || clause.freshnessClass !== 'user_present'
    || clause.minimumEvidenceCount !== 1
    || !context || !candidate
    || context.accountScopeSha256 !== verifierAdmission.accountScopeSha256
    || context.exactOriginSha256 !== proposal.exactOriginSha256
    || !candidate.goalSubjectSha256.includes(predicate.expectedSha256)) {
    fail('semantic_controller_approval_relation_unadmitted',
      'approval ordering is detached from its exact predicate, action, target, or account');
  }
  const exactRelationId = checkedId(relationId, 'relationId');
  const exactApprovalEventId = checkedId(approvalEventId, 'approvalEventId');
  const exactDispatchEventId = checkedId(dispatchEventId, 'dispatchEventId');
  const exactApprovalSequence = checkedInteger(
    approvalSequence, 'approvalSequence', 0, Number.MAX_SAFE_INTEGER - 1,
  );
  const exactDispatchSequence = checkedInteger(
    dispatchSequence, 'dispatchSequence', 1, Number.MAX_SAFE_INTEGER,
  );
  const exactApprovalObservedAtMs = checkedInteger(
    approvalObservedAtMs, 'approvalObservedAtMs', 0, Number.MAX_SAFE_INTEGER,
  );
  const exactApprovalExpiresAtMs = checkedInteger(
    approvalExpiresAtMs, 'approvalExpiresAtMs', 1, Number.MAX_SAFE_INTEGER,
  );
  const exactDispatchObservedAtMs = checkedInteger(
    dispatchObservedAtMs, 'dispatchObservedAtMs', 1, Number.MAX_SAFE_INTEGER,
  );
  if (exactApprovalEventId === exactDispatchEventId
    || exactDispatchSequence !== exactApprovalSequence + 1
    || exactDispatchObservedAtMs <= exactApprovalObservedAtMs
    || exactApprovalObservedAtMs < verifierAdmission.plan.issuedAtMs
    || exactDispatchObservedAtMs > verifierAdmission.plan.expiresAtMs
    || exactApprovalExpiresAtMs < exactDispatchObservedAtMs
    || exactApprovalExpiresAtMs - exactApprovalObservedAtMs
      > APPROVAL_EFFECT_MAX_FRESHNESS_MS
    || exactDispatchObservedAtMs - exactApprovalObservedAtMs
      > APPROVAL_EFFECT_MAX_FRESHNESS_MS) {
    fail('semantic_controller_approval_relation_stale',
      'approval must be fresh and the immediate strict predecessor of dispatch');
  }
  const goalSha256 = goalContractDigest(goal);
  const proposalSha256 = actionExecutionAdmission.actionProposalSha256;
  const executionSha256 = actionExecutionAdmissionDigest(actionExecutionAdmission);
  const targetSha256 = predicate.expectedSha256;
  const approvalEventCore = {
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    eventId: exactApprovalEventId,
    eventClass: 'user_presence_approval',
    sequence: exactApprovalSequence,
    observedAtMs: exactApprovalObservedAtMs,
    expiresAtMs: exactApprovalExpiresAtMs,
    predecessorEventSha256: checkedSha256(
      approvalPredecessorEventSha256, 'approvalPredecessorEventSha256',
    ),
    goalContractDigest: goalSha256,
    actionProposalSha256: proposalSha256,
    predicateSha256: check.predicateSha256,
    targetSha256,
    acquisitionSha256: clause.acquisitionSha256,
    freshnessClass: clause.freshnessClass,
    evidenceSha256: checkedSha256(approvalEvidenceSha256, 'approvalEvidenceSha256'),
  };
  const approvalEvent = {
    ...approvalEventCore,
    eventSha256: domainDigest('APC-USER-PRESENCE-APPROVAL-EVENT-V1', approvalEventCore),
  };
  const dispatchEventCore = {
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    eventId: exactDispatchEventId,
    eventClass: 'effect_dispatch',
    sequence: exactDispatchSequence,
    observedAtMs: exactDispatchObservedAtMs,
    predecessorEventSha256: approvalEvent.eventSha256,
    goalContractDigest: goalSha256,
    actionProposalSha256: proposalSha256,
    actionExecutionSha256: executionSha256,
    predicateSha256: check.predicateSha256,
    targetSha256,
    effectClass: actionExecutionAdmission.effectClass,
    dispatchCount: actionExecutionAdmission.dispatchCount,
    journalProvenanceSha256: actionExecutionAdmission.journalProvenanceSha256,
    actionEvidenceSha256: actionExecutionAdmission.actionEvidenceSha256,
  };
  const dispatchEvent = {
    ...dispatchEventCore,
    eventSha256: domainDigest('APC-EFFECT-DISPATCH-EVENT-V1', dispatchEventCore),
  };
  const eventStreamSha256 = domainDigest('APC-APPROVAL-EFFECT-EVENT-STREAM-V1', {
    approvalEvent,
    dispatchEvent,
  });
  const relationCore = {
    relationId: exactRelationId,
    goalContractDigest: goalSha256,
    verifierPlanSha256: verifierAdmission.verifierPlanSha256,
    actionProposalSha256: proposalSha256,
    actionExecutionSha256: executionSha256,
    predicateId: exactPredicateId,
    predicateSha256: check.predicateSha256,
    targetSha256,
    contextId: proposal.contextId,
    exactOriginSha256: proposal.exactOriginSha256,
    accountScopeSha256: verifierAdmission.accountScopeSha256,
    freshnessWindowMs: APPROVAL_EFFECT_MAX_FRESHNESS_MS,
    approvalEvent,
    dispatchEvent,
    eventStreamSha256,
  };
  return frozen({
    schema: APPROVAL_EFFECT_RELATION_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    ...relationCore,
    relationEvidenceSha256: domainDigest('APC-APPROVAL-EFFECT-RELATION-EVIDENCE-V1',
      relationCore),
    candidateOnly: true,
    maySettle: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function approvalEffectRelationProjection(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  actionExecutionAdmission,
} = {}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'approvalEventId', 'approvalEvidenceSha256', 'approvalExpiresAtMs',
    'approvalObservedAtMs', 'approvalPredecessorEventSha256', 'approvalSequence',
    'dispatchEventId', 'dispatchObservedAtMs', 'dispatchSequence', 'predicateId',
    'relationId',
  ], 'approval effect relation projection');
  const source = checkedIssuer(issuer);
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  return exactApprovalEffectRelationProjection(value, {
    source, goal, verifierAdmission, actionExecutionAdmission,
  });
}

export function approvalEffectRelationAdmissionDigest(value) {
  if (!APPROVAL_EFFECT_RELATION_ADMISSIONS.has(value)) {
    fail('semantic_controller_approval_relation_unadmitted',
      'approval effect relation is not a live source-owned admission');
  }
  return domainDigest('APC-APPROVAL-EFFECT-RELATION-ADMISSION-V1', value);
}

export function admitApprovalEffectRelation(value, options = {}) {
  const source = checkedIssuer(options.issuer);
  const goal = checkedGoal(options.goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    options.verifierPlanAdmission, goal, source,
  );
  const actionExecutionAdmission = options.actionExecutionAdmission;
  canonicalPreflight(value);
  exactKeys(value, [
    'accountScopeSha256', 'actionExecutionSha256', 'actionProposalSha256',
    'approvalEvent', 'browserAuthority', 'candidateOnly', 'contextId',
    'dispatchEvent', 'eventStreamSha256', 'exactOriginSha256',
    'freshnessWindowMs', 'goalContractDigest', 'grantsAuthority', 'issuerId',
    'maySettle', 'predicateId', 'predicateSha256', 'relationEvidenceSha256',
    'relationId', 'schema', 'sourceBinarySha256', 'targetSha256',
    'verifierPlanSha256',
  ], 'approval effect relation admission');
  exactKeys(value.approvalEvent, [
    'acquisitionSha256', 'actionProposalSha256', 'eventClass', 'eventId',
    'eventSha256', 'evidenceSha256', 'expiresAtMs', 'freshnessClass',
    'goalContractDigest', 'issuerId', 'observedAtMs', 'predicateSha256',
    'predecessorEventSha256', 'sequence', 'sourceBinarySha256', 'targetSha256',
  ], 'approval event');
  exactKeys(value.dispatchEvent, [
    'actionEvidenceSha256', 'actionExecutionSha256', 'actionProposalSha256',
    'dispatchCount', 'effectClass', 'eventClass', 'eventId', 'eventSha256',
    'goalContractDigest', 'issuerId', 'journalProvenanceSha256', 'observedAtMs',
    'predicateSha256', 'predecessorEventSha256', 'sequence',
    'sourceBinarySha256', 'targetSha256',
  ], 'dispatch event');
  const exact = exactApprovalEffectRelationProjection({
    relationId: value.relationId,
    predicateId: value.predicateId,
    approvalEventId: value.approvalEvent.eventId,
    approvalSequence: value.approvalEvent.sequence,
    approvalObservedAtMs: value.approvalEvent.observedAtMs,
    approvalExpiresAtMs: value.approvalEvent.expiresAtMs,
    approvalPredecessorEventSha256: value.approvalEvent.predecessorEventSha256,
    approvalEvidenceSha256: value.approvalEvent.evidenceSha256,
    dispatchEventId: value.dispatchEvent.eventId,
    dispatchSequence: value.dispatchEvent.sequence,
    dispatchObservedAtMs: value.dispatchEvent.observedAtMs,
  }, { source, goal, verifierAdmission, actionExecutionAdmission });
  const priorRelations = EXECUTION_APPROVAL_RELATIONS.get(actionExecutionAdmission)
    ?? new Map();
  if (canonicalJson(value) !== canonicalJson(exact)
    || priorRelations.has(exact.predicateId)) {
    fail('semantic_controller_approval_relation_unadmitted',
      'approval relation is altered, replayed, or detached from its exact event chain');
  }
  APPROVAL_EFFECT_RELATION_ADMISSIONS.add(exact);
  ADMISSION_ISSUERS.set(exact, source);
  APPROVAL_RELATION_EXECUTIONS.set(exact, actionExecutionAdmission);
  priorRelations.set(exact.predicateId, exact);
  EXECUTION_APPROVAL_RELATIONS.set(actionExecutionAdmission, priorRelations);
  return exact;
}

function checkedEvidenceDigests(value, field, minimum) {
  return checkedSortedSet(value, {
    field,
    item: checkedSha256,
    minimum,
    maximum: 8,
  });
}

function checkedConditionRefs(value, field, conditions) {
  const normalized = checkedSortedSet(value, {
    field,
    maximum: conditions.length,
  });
  const allowed = new Set(conditions.map(condition => condition.conditionId));
  if (normalized.some(conditionId => !allowed.has(conditionId))) {
    fail('semantic_controller_witness_invalid', `${field} invents a verifier condition`);
  }
  return normalized;
}

export function verifierWitnessAdmissionDigest(value) {
  if (!VERIFIER_WITNESS_ADMISSIONS.has(value)) {
    fail('semantic_controller_witness_unadmitted',
      'verifier witness is not a live source-owned admission');
  }
  return domainDigest('APC-VERIFIER-WITNESS-ADMISSION-V1', value);
}

function exactVerifierWitnessEvidenceProjection({
  goal,
  verifierAdmission,
  actionExecutionAdmission,
  approvalEffectRelationAdmission,
  predicateKind,
  predicateId,
  clauseId,
  contextId,
}) {
  if (!ACTION_EXECUTION_ADMISSIONS.has(actionExecutionAdmission)) {
    fail('semantic_controller_witness_unadmitted',
      'verifier evidence projection requires one admitted action execution');
  }
  if (actionExecutionAdmission.verifierPlanSha256
    !== verifierAdmission.verifierPlanSha256) {
    fail('semantic_controller_verifier_plan_unadmitted',
      'verifier evidence cannot relabel an action admitted under a different plan');
  }
  const checks = predicateKind === 'process'
    ? verifierAdmission.plan.processChecks : verifierAdmission.plan.outcomeChecks;
  const predicates = predicateKind === 'process'
    ? goal.processPredicates : goal.outcomePredicates;
  const check = checks.find(item => item.predicateId === predicateId);
  const predicate = predicates.find(item => item.predicateId === predicateId);
  const clause = check?.clauses.find(item => item.clauseId === clauseId);
  const context = actionExecutionAdmission.afterContextGraph.contexts.find(
    item => item.contextId === contextId,
  );
  if (!check || !predicate || !clause || !context
    || contextId !== actionExecutionAdmission.actionProposal.contextId) {
    fail('semantic_controller_witness_invalid',
      'verifier evidence projection is detached from its predicate, clause, or action context');
  }
  const predicateObservation = exactPredicateObservation({
    goal,
    graph: actionExecutionAdmission.afterContextGraph,
    predicateKind,
    predicateId,
    contextId,
    expectedAccountScopeSha256: verifierAdmission.accountScopeSha256,
    verifierAdmission,
    actionExecutionAdmission,
    approvalEffectRelationAdmission,
  });
  const sourceEvidenceSha256 = domainDigest('APC-VERIFIER-OBSERVATION-EVIDENCE-V1', {
    actionExecutionSha256: actionExecutionAdmissionDigest(actionExecutionAdmission),
    actionEvidenceSha256: actionExecutionAdmission.actionEvidenceSha256,
    journalProvenanceSha256: actionExecutionAdmission.journalProvenanceSha256,
    beforeContextGraphSha256: actionExecutionAdmission.beforeContextGraphSha256,
    settledContextGraphSha256: actionExecutionAdmission.afterContextGraphSha256,
    observationProvenanceSha256:
      actionExecutionAdmission.afterContextGraph.observationDigest,
    contextSourceProvenanceSha256: context.sourceProvenanceSha256,
    contextId,
    exactOriginSha256: context.exactOriginSha256,
    accountScopeSha256: verifierAdmission.accountScopeSha256,
    predicateKind,
    predicateId,
    predicateSha256: check.predicateSha256,
    resourceSha256: predicate.subjectSha256,
    clauseId,
    acquisitionSha256: clause.acquisitionSha256,
    verifierFeature: clause.verifierFeature,
    freshnessClass: clause.freshnessClass,
    predicateObservationSha256: predicateObservation.predicateObservationSha256,
    satisfied: predicateObservation.satisfied,
  });
  return frozen({
    sourceEvidenceSha256,
    predicateObservationSha256: predicateObservation.predicateObservationSha256,
    approvalEffectRelationSha256: approvalEffectRelationAdmission === null
      ? null : approvalEffectRelationAdmissionDigest(approvalEffectRelationAdmission),
    satisfied: predicateObservation.satisfied,
    evidenceSha256: Array.from({ length: clause.minimumEvidenceCount }, (_, index) => (
      domainDigest('APC-VERIFIER-OBSERVATION-EVIDENCE-ITEM-V1', {
        sourceEvidenceSha256,
        evidenceIndex: index,
      })
    )).sort(compareCodeUnits),
  });
}

export function verifierWitnessEvidenceProjection(value, {
  goalContract,
  verifierPlanAdmission,
  actionExecutionAdmission,
  approvalEffectRelationAdmission = null,
} = {}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'clauseId', 'contextId', 'predicateId', 'predicateKind',
  ], 'verifier witness evidence projection');
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(verifierPlanAdmission, goal);
  return exactVerifierWitnessEvidenceProjection({
    goal,
    verifierAdmission,
    actionExecutionAdmission,
    approvalEffectRelationAdmission,
    predicateKind: checkedVocabulary(
      value.predicateKind, new Set(['outcome', 'process']), 'predicateKind',
    ),
    predicateId: checkedId(value.predicateId, 'predicateId'),
    clauseId: checkedId(value.clauseId, 'clauseId'),
    contextId: checkedId(value.contextId, 'contextId'),
  });
}

export function admitVerifierWitness(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  actionExecutionAdmission,
  approvalEffectRelationAdmission = null,
} = {}) {
  const source = checkedIssuer(issuer);
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  if (!ACTION_EXECUTION_ADMISSIONS.has(actionExecutionAdmission)
    || ADMISSION_ISSUERS.get(actionExecutionAdmission) !== source
    || CONSUMED_EXECUTIONS.has(actionExecutionAdmission)) {
    fail('semantic_controller_execution_unadmitted',
      'verifier witness requires one exact live unconsumed action execution');
  }
  const before = actionExecutionAdmission.beforeContextGraph;
  const settledGraph = actionExecutionAdmission.afterContextGraph;
  assertContextTransition(before, settledGraph);
  canonicalPreflight(value);
  exactKeys(value, [
    'accountScopeSha256', 'acquisitionSha256', 'actionExecutionSha256',
    'browserAuthority', 'candidateOnly', 'clauseId', 'contextId',
    'evidenceSha256', 'exactOriginSha256', 'freshnessClass',
    'goalContractDigest', 'grantsAuthority', 'issuerId', 'maySettle',
    'observationProvenanceSha256', 'predicateId', 'predicateKind',
    'predicateSha256', 'resourceSha256', 'satisfied', 'schema',
    'settledContextGraphSha256', 'sourceBinarySha256',
    'sourceEvidenceSha256', 'verifierFeature', 'verifierPlanSha256',
    'witnessId',
  ], 'verifier witness admission');
  const predicateKind = checkedVocabulary(
    value.predicateKind, new Set(['outcome', 'process']), 'predicateKind',
  );
  const checks = predicateKind === 'process'
    ? verifierAdmission.plan.processChecks : verifierAdmission.plan.outcomeChecks;
  const predicates = predicateKind === 'process'
    ? goal.processPredicates : goal.outcomePredicates;
  const predicateId = checkedId(value.predicateId, 'predicateId');
  const check = checks.find(item => item.predicateId === predicateId);
  const predicate = predicates.find(item => item.predicateId === predicateId);
  const clauseId = checkedId(value.clauseId, 'clauseId');
  const clause = check?.clauses.find(item => item.clauseId === clauseId);
  const contextId = checkedId(value.contextId, 'contextId');
  const context = settledGraph.contexts.find(item => item.contextId === contextId);
  const evidenceSha256 = clause ? checkedEvidenceDigests(
    value.evidenceSha256, 'evidenceSha256', clause.minimumEvidenceCount,
  ) : [];
  const sourceEvidenceSha256 = checkedSha256(
    value.sourceEvidenceSha256, 'sourceEvidenceSha256',
  );
  const evidenceProjection = check && predicate && clause && context
    ? exactVerifierWitnessEvidenceProjection({
      goal,
      verifierAdmission,
      actionExecutionAdmission,
      approvalEffectRelationAdmission,
      predicateKind,
      predicateId,
      clauseId,
      contextId,
    }) : null;
  if (value.schema !== VERIFIER_WITNESS_ADMISSION_SCHEMA
    || value.candidateOnly !== true
    || value.maySettle !== false
    || value.grantsAuthority !== false
    || value.browserAuthority !== false
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256
    || !check || !predicate || !clause || !context
    || contextId !== actionExecutionAdmission.actionProposal.contextId
    || value.goalContractDigest !== goalContractDigest(goal)
    || value.verifierPlanSha256 !== verifierAdmission.verifierPlanSha256
    || value.actionExecutionSha256
      !== actionExecutionAdmissionDigest(actionExecutionAdmission)
    || value.predicateSha256 !== check.predicateSha256
    || value.predicateSha256 !== goalPredicateDigest(predicateKind, predicate)
    || value.acquisitionSha256 !== clause.acquisitionSha256
    || value.verifierFeature !== clause.verifierFeature
    || value.freshnessClass !== clause.freshnessClass
    || (predicateKind === 'outcome'
      && !INDEPENDENT_VERIFIER_FEATURES.has(clause.verifierFeature))
    || value.exactOriginSha256 !== context.exactOriginSha256
    || !verifierAdmission.plan.allowedOriginSha256.includes(context.exactOriginSha256)
    || value.accountScopeSha256 !== verifierAdmission.accountScopeSha256
    || context.accountScopeSha256 !== verifierAdmission.accountScopeSha256
    || value.resourceSha256 !== predicate.subjectSha256
    || value.settledContextGraphSha256 !== actionExecutionAdmission.afterContextGraphSha256
    || value.observationProvenanceSha256 !== settledGraph.observationDigest
    || sourceEvidenceSha256 !== evidenceProjection?.sourceEvidenceSha256
    || canonicalJson(evidenceSha256)
      !== canonicalJson(evidenceProjection?.evidenceSha256)
    || value.satisfied !== evidenceProjection?.satisfied) {
    fail('semantic_controller_witness_invalid',
      'verifier witness is stale, relabeled, wrong-scope, or detached from its exact clause');
  }
  const admission = frozen({
    schema: VERIFIER_WITNESS_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    witnessId: checkedId(value.witnessId, 'witnessId'),
    goalContractDigest: goalContractDigest(goal),
    verifierPlanSha256: verifierAdmission.verifierPlanSha256,
    actionExecutionSha256: actionExecutionAdmissionDigest(actionExecutionAdmission),
    predicateKind,
    predicateId,
    predicateSha256: check.predicateSha256,
    clauseId,
    acquisitionSha256: clause.acquisitionSha256,
    verifierFeature: clause.verifierFeature,
    freshnessClass: clause.freshnessClass,
    contextId,
    exactOriginSha256: context.exactOriginSha256,
    accountScopeSha256: verifierAdmission.accountScopeSha256,
    resourceSha256: predicate.subjectSha256,
    settledContextGraphSha256: actionExecutionAdmission.afterContextGraphSha256,
    observationProvenanceSha256: settledGraph.observationDigest,
    sourceEvidenceSha256,
    evidenceSha256,
    predicateObservationSha256: evidenceProjection.predicateObservationSha256,
    approvalEffectRelationSha256: evidenceProjection.approvalEffectRelationSha256,
    satisfied: evidenceProjection.satisfied,
    candidateOnly: true,
    maySettle: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
  VERIFIER_WITNESS_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  WITNESS_EXECUTIONS.set(admission, actionExecutionAdmission);
  if (approvalEffectRelationAdmission !== null) {
    WITNESS_APPROVAL_RELATIONS.set(admission, approvalEffectRelationAdmission);
    CONSUMED_APPROVAL_EFFECT_RELATIONS.add(approvalEffectRelationAdmission);
  }
  return admission;
}

function deriveEvidenceFromWitnessAdmissions(witnessAdmissions, {
  field,
  predicateKind,
  source,
  goal,
  verifierAdmission,
  actionExecutionAdmission,
}) {
  const checks = predicateKind === 'process'
    ? verifierAdmission.plan.processChecks : verifierAdmission.plan.outcomeChecks;
  const predicates = predicateKind === 'process'
    ? goal.processPredicates : goal.outcomePredicates;
  const expectedCount = checks.reduce((count, check) => count + check.clauses.length, 0);
  if (!Array.isArray(witnessAdmissions) || witnessAdmissions.length !== expectedCount) {
    fail('semantic_controller_outcome_unsettled',
      `${field} must exactly cover every admitted ${predicateKind} clause`);
  }
  const byKey = new Map();
  const witnessIds = [];
  const sourceEvidence = new Set();
  for (const witness of witnessAdmissions) {
    if (!VERIFIER_WITNESS_ADMISSIONS.has(witness)
      || ADMISSION_ISSUERS.get(witness) !== source
      || WITNESS_EXECUTIONS.get(witness) !== actionExecutionAdmission
      || CONSUMED_WITNESSES.has(witness)
      || witness.predicateKind !== predicateKind
      || witness.goalContractDigest !== goalContractDigest(goal)
      || witness.verifierPlanSha256 !== verifierAdmission.verifierPlanSha256) {
      fail('semantic_controller_witness_unadmitted',
        `${field} contains an unbranded, replayed, or cross-execution witness`);
    }
    const predicate = predicates.find(item => item.predicateId === witness.predicateId);
    const approvalRelation = WITNESS_APPROVAL_RELATIONS.get(witness) ?? null;
    if (!predicate
      || (predicate.operator === 'ordered_before'
        && (!APPROVAL_EFFECT_RELATION_ADMISSIONS.has(approvalRelation)
          || APPROVAL_RELATION_EXECUTIONS.get(approvalRelation)
            !== actionExecutionAdmission
          || witness.approvalEffectRelationSha256
            !== approvalEffectRelationAdmissionDigest(approvalRelation)))
      || (predicate.operator !== 'ordered_before' && approvalRelation !== null)) {
      fail('semantic_controller_witness_invalid',
        `${field} detaches relational evidence from its exact predicate and execution`);
    }
    const key = `${witness.predicateId}\0${witness.clauseId}`;
    if (byKey.has(key) || sourceEvidence.has(witness.sourceEvidenceSha256)) {
      fail('semantic_controller_witness_invalid',
        `${field} duplicates a verifier clause or relabels source evidence`);
    }
    byKey.set(key, witness);
    sourceEvidence.add(witness.sourceEvidenceSha256);
    witnessIds.push(witness.witnessId);
  }
  if (new Set(witnessIds).size !== witnessIds.length
    || [...witnessIds].sort(compareCodeUnits).join('\0') !== witnessIds.join('\0')) {
    fail('semantic_controller_witness_invalid',
      `${field} witness IDs must be unique and sorted`);
  }
  return checks.map(check => {
    const predicate = predicates.find(item => item.predicateId === check.predicateId);
    if (!predicate) {
      fail('semantic_controller_witness_invalid', `${field} has a detached predicate`);
    }
    return {
      predicateId: check.predicateId,
      predicateSha256: check.predicateSha256,
      clauses: check.clauses.map(clause => {
        const witness = byKey.get(`${check.predicateId}\0${clause.clauseId}`);
        if (!witness) {
          fail('semantic_controller_outcome_unsettled', `${field} omits an exact clause`);
        }
        return {
          clauseId: clause.clauseId,
          acquisitionSha256: clause.acquisitionSha256,
          verifierFeature: clause.verifierFeature,
          freshnessClass: clause.freshnessClass,
          evidenceSha256: witness.evidenceSha256,
          sourceEvidenceSha256: witness.sourceEvidenceSha256,
          verifierWitnessSha256: verifierWitnessAdmissionDigest(witness),
          satisfied: witness.satisfied,
        };
      }),
    };
  });
}

export function outcomeEvidenceAdmissionDigest(value) {
  if (!OUTCOME_EVIDENCE_ADMISSIONS.has(value)) {
    fail('semantic_controller_outcome_evidence_unadmitted',
      'outcome evidence is not a live source-owned admission');
  }
  return domainDigest('APC-OUTCOME-EVIDENCE-ADMISSION-V1', admissionMaterial(value,
    new Set(['actionExecutionAdmission', 'settledContextGraph'])));
}

export function admitOutcomeEvidence(value, {
  issuer,
  goalContract,
  verifierPlanAdmission,
  actionExecutionAdmission,
  processWitnessAdmissions,
  outcomeWitnessAdmissions,
} = {}) {
  const source = checkedIssuer(issuer);
  const goal = checkedGoal(goalContract);
  const verifierAdmission = checkedVerifierAdmission(
    verifierPlanAdmission, goal, source,
  );
  if (!ACTION_EXECUTION_ADMISSIONS.has(actionExecutionAdmission)
    || actionExecutionAdmission.goalContractDigest !== goalContractDigest(goal)
    || actionExecutionAdmission.verifierPlanSha256
      !== verifierAdmission.verifierPlanSha256
    || ADMISSION_ISSUERS.get(actionExecutionAdmission) !== source) {
    fail('semantic_controller_execution_unadmitted',
      'outcome evidence requires one exact source-owned action execution');
  }
  if (CONSUMED_EXECUTIONS.has(actionExecutionAdmission)) {
    fail('semantic_controller_execution_replay',
      'one action execution cannot produce a second settlement evidence admission');
  }
  canonicalPreflight(value);
  exactKeys(value, [
    'accountScopeSha256', 'actionExecutionSha256', 'browserAuthority',
    'controllerProgramSha256', 'goalContractDigest', 'grantsAuthority',
    'independentlySettled', 'issuerId', 'journalProvenanceSha256',
    'outcomeEvidence', 'processEvidence', 'result', 'schema',
    'settledContextGraphSha256', 'sourceBinarySha256',
    'systemOfRecordWitnesses', 'verifierPlanSha256',
  ], 'outcome evidence admission');
  if (value.schema !== OUTCOME_EVIDENCE_ADMISSION_SCHEMA
    || value.grantsAuthority !== false || value.browserAuthority !== false
    || value.independentlySettled !== true
    || value.issuerId !== source.issuerId
    || value.sourceBinarySha256 !== source.sourceBinarySha256) {
    fail('semantic_controller_outcome_evidence_unadmitted',
      'outcome evidence is not source-owned independent settlement evidence');
  }
  const settledGraph = actionExecutionAdmission.afterContextGraph;
  const expectedAccount = verifierAdmission.accountScopeSha256;
  const result = checkedVocabulary(value.result,
    new Set(['verified_no_effect', 'verified_result']), 'result');
  const actionContextId = actionExecutionAdmission.actionProposal.contextId;
  const outcomePredicateTransitions = goal.outcomePredicates.map(predicate => {
    const observationOptions = {
      goal,
      predicateKind: 'outcome',
      predicateId: predicate.predicateId,
      contextId: actionContextId,
      expectedAccountScopeSha256: expectedAccount,
      verifierAdmission,
      actionExecutionAdmission,
    };
    const beforeObservation = exactPredicateObservation({
      ...observationOptions,
      graph: actionExecutionAdmission.beforeContextGraph,
      allowUnboundAccount: true,
      actionExecutionAdmission: null,
    });
    const afterObservation = exactPredicateObservation({
      ...observationOptions,
      graph: settledGraph,
    });
    return {
      beforeSatisfied: beforeObservation.satisfied,
      afterSatisfied: afterObservation.satisfied,
    };
  });
  const processEvidence = deriveEvidenceFromWitnessAdmissions(
    processWitnessAdmissions,
    {
      field: 'processWitnessAdmissions',
      predicateKind: 'process',
      source,
      goal,
      verifierAdmission,
      actionExecutionAdmission,
    },
  );
  const outcomeEvidence = deriveEvidenceFromWitnessAdmissions(
    outcomeWitnessAdmissions,
    {
      field: 'outcomeWitnessAdmissions',
      predicateKind: 'outcome',
      source,
      goal,
      verifierAdmission,
      actionExecutionAdmission,
    },
  );
  const allWitnessAdmissions = [
    ...processWitnessAdmissions,
    ...outcomeWitnessAdmissions,
  ];
  if (new Set(allWitnessAdmissions).size !== allWitnessAdmissions.length
    || new Set(allWitnessAdmissions.map(witness => witness.witnessId)).size
      !== allWitnessAdmissions.length
    || new Set(allWitnessAdmissions.map(witness => witness.sourceEvidenceSha256)).size
      !== allWitnessAdmissions.length) {
    fail('semantic_controller_witness_invalid',
      'one source observation cannot be replayed or relabeled across verifier clauses');
  }
  const systemOfRecordWitnesses = outcomeWitnessAdmissions.map(witness => ({
    witnessId: witness.witnessId,
    predicateId: witness.predicateId,
    predicateSha256: witness.predicateSha256,
    clauseId: witness.clauseId,
    acquisitionSha256: witness.acquisitionSha256,
    verifierFeature: witness.verifierFeature,
    freshnessClass: witness.freshnessClass,
    contextId: witness.contextId,
    exactOriginSha256: witness.exactOriginSha256,
    accountScopeSha256: witness.accountScopeSha256,
    resourceSha256: witness.resourceSha256,
    settledContextGraphSha256: witness.settledContextGraphSha256,
    observationProvenanceSha256: witness.observationProvenanceSha256,
    sourceEvidenceSha256: witness.sourceEvidenceSha256,
    evidenceSha256: witness.evidenceSha256,
    verifierWitnessSha256: verifierWitnessAdmissionDigest(witness),
    satisfied: witness.satisfied,
  }));
  if (canonicalJson(value.processEvidence) !== canonicalJson(processEvidence)
    || canonicalJson(value.outcomeEvidence) !== canonicalJson(outcomeEvidence)
    || canonicalJson(value.systemOfRecordWitnesses)
      !== canonicalJson(systemOfRecordWitnesses)) {
    fail('semantic_controller_outcome_evidence_unadmitted',
      'outcome evidence must be exactly derived from its branded verifier witnesses');
  }
  if (processEvidence.some(evidence => evidence.clauses.some(clause => !clause.satisfied))
    || (result === 'verified_result'
      && outcomeEvidence.some(evidence => evidence.clauses.some(clause => !clause.satisfied)))
    || (result === 'verified_no_effect'
      && (outcomeEvidence.length === 0
        || outcomeEvidence.some(evidence => evidence.clauses.some(clause => clause.satisfied))))
    || (result === 'verified_result'
      && actionExecutionAdmission.dispatchCount !== 1)
    || (result === 'verified_result'
      && actionExecutionAdmission.settlementState !== 'settled')
    || (result === 'verified_no_effect'
      && actionExecutionAdmission.settlementState !== 'verified_no_effect')
    || (result === 'verified_result'
      && outcomePredicateTransitions.some(
        transition => transition.beforeSatisfied || !transition.afterSatisfied,
      ))
    || (result === 'verified_no_effect'
      && outcomePredicateTransitions.some(
        transition => transition.beforeSatisfied || transition.afterSatisfied,
      ))
    || value.goalContractDigest !== goalContractDigest(goal)
    || value.verifierPlanSha256 !== verifierAdmission.verifierPlanSha256
    || value.controllerProgramSha256 !== actionExecutionAdmission.controllerProgramSha256
    || value.actionExecutionSha256 !== actionExecutionAdmissionDigest(actionExecutionAdmission)
    || value.journalProvenanceSha256 !== actionExecutionAdmission.journalProvenanceSha256
    || value.settledContextGraphSha256 !== actionExecutionAdmission.afterContextGraphSha256
    || value.accountScopeSha256 !== expectedAccount) {
    fail('semantic_controller_outcome_evidence_unadmitted',
      'outcome evidence is partial, stale, or detached from action/journal settlement');
  }
  const admission = frozen({
    schema: OUTCOME_EVIDENCE_ADMISSION_SCHEMA,
    issuerId: source.issuerId,
    sourceBinarySha256: source.sourceBinarySha256,
    goalContractDigest: goalContractDigest(goal),
    verifierPlanSha256: verifierAdmission.verifierPlanSha256,
    controllerProgramSha256: actionExecutionAdmission.controllerProgramSha256,
    actionExecutionSha256: actionExecutionAdmissionDigest(actionExecutionAdmission),
    journalProvenanceSha256: actionExecutionAdmission.journalProvenanceSha256,
    settledContextGraphSha256: actionExecutionAdmission.afterContextGraphSha256,
    accountScopeSha256: expectedAccount,
    processEvidence,
    outcomeEvidence,
    systemOfRecordWitnesses,
    result,
    independentlySettled: true,
    grantsAuthority: false,
    browserAuthority: false,
    actionExecutionAdmission,
    settledContextGraph: settledGraph,
  });
  OUTCOME_EVIDENCE_ADMISSIONS.add(admission);
  ADMISSION_ISSUERS.set(admission, source);
  for (const witness of allWitnessAdmissions) {
    CONSUMED_WITNESSES.add(witness);
  }
  CONSUMED_EXECUTIONS.add(actionExecutionAdmission);
  return admission;
}

function normalizeOutcomeReceipt(value, {
  issuer,
  trustedIssuerPublicKeySpkiSha256,
  goalContract,
  verifierPlanAdmission,
  semanticScoreSpec,
  controllerProgram,
  outcomeEvidenceAdmission = null,
}) {
  canonicalPreflight(value);
  exactKeys(value, [
    'accountScopeSha256', 'actionExecutionSha256', 'browserAuthority', 'candidateOnly',
    'controllerProgramBindingSha256', 'controllerProgramSha256',
    'failureConditionRefs', 'goalContractDigest', 'grantsAuthority',
    'independentlySettled', 'journalProvenanceSha256', 'outcomeEvidence',
    'outcomeEvidenceAdmissionSha256', 'processEvidence', 'receiptId',
    'result', 'schema', 'settledContextGraphSha256',
    'systemOfRecordWitnesses', 'unknownConditionRefs', 'verifierPlanSha256',
  ], 'outcome receipt');
  if (value.schema !== OUTCOME_RECEIPT_SCHEMA) {
    fail('semantic_controller_schema_unsupported', 'outcome receipt schema is unsupported');
  }
  if (value.grantsAuthority !== false || value.browserAuthority !== false
    || value.candidateOnly !== false) {
    fail('semantic_controller_authority_forbidden',
      'outcome receipt records settlement but grants no authority');
  }
  const source = checkedIssuer(issuer);
  const exactTrust = checkedIssuerTrust(source, trustedIssuerPublicKeySpkiSha256);
  const goal = checkedGoal(goalContract);
  const admission = checkedVerifierAdmission(verifierPlanAdmission, goal, source);
  if (admission.trustedIssuerPublicKeySpkiSha256 !== exactTrust) {
    fail('semantic_controller_source_untrusted',
      'outcome receipt verifier admission is detached from pinned source trust');
  }
  const plan = admission.plan;
  const expectedAccount = admission.accountScopeSha256;
  const programOptions = {
    goalContract: goal,
    verifierPlanAdmission: admission,
    semanticScoreSpec,
  };
  const program = validateControllerProgram(controllerProgram, programOptions);
  const programSha256 = controllerProgramDigest(program, programOptions);
  const bindingSha256 = controllerProgramBindingDigest(program, {
    goalContract: goal,
    semanticScoreSpec,
  });
  const planSha256 = admission.verifierPlanSha256;
  if (value.goalContractDigest !== goalContractDigest(goal)
    || value.verifierPlanSha256 !== planSha256
    || value.controllerProgramSha256 !== programSha256
    || value.controllerProgramBindingSha256 !== bindingSha256
    || value.accountScopeSha256 !== expectedAccount
    || plan.contextBindingSha256 !== program.contextScopeSha256
    || plan.controllerProgramSha256 !== bindingSha256) {
    fail('semantic_controller_binding_mismatch',
      'outcome receipt is detached from its exact goal, plan, program, context, or account');
  }
  const result = checkedVocabulary(value.result, OUTCOME_RESULTS, 'result');
  const verified = result === 'verified_result' || result === 'verified_no_effect';
  if (value.independentlySettled !== verified) {
    fail('semantic_controller_outcome_unsettled',
      'only exact verified outcomes can be independently settled');
  }
  const failureConditionRefs = checkedConditionRefs(
    value.failureConditionRefs, 'failureConditionRefs', plan.failureConditions,
  );
  const unknownConditionRefs = checkedConditionRefs(
    value.unknownConditionRefs, 'unknownConditionRefs', plan.unknownConditions,
  );
  let processEvidence = [];
  let outcomeEvidence = [];
  let systemOfRecordWitnesses = [];
  let settledGraphSha256 = null;
  let actionExecutionSha256 = null;
  let journalProvenanceSha256 = null;
  let outcomeEvidenceAdmissionSha256 = null;
  if (verified) {
    if (!OUTCOME_EVIDENCE_ADMISSIONS.has(outcomeEvidenceAdmission)
      || ADMISSION_ISSUERS.get(outcomeEvidenceAdmission) !== source
      || outcomeEvidenceAdmission.goalContractDigest !== goalContractDigest(goal)
      || outcomeEvidenceAdmission.verifierPlanSha256 !== planSha256
      || outcomeEvidenceAdmission.controllerProgramSha256 !== programSha256
      || outcomeEvidenceAdmission.accountScopeSha256 !== expectedAccount
      || outcomeEvidenceAdmission.result !== result
      || failureConditionRefs.length !== 0 || unknownConditionRefs.length !== 0) {
      fail('semantic_controller_outcome_unsettled',
        'verified receipt lacks exact branded action/journal/outcome evidence');
    }
    processEvidence = outcomeEvidenceAdmission.processEvidence;
    outcomeEvidence = outcomeEvidenceAdmission.outcomeEvidence;
    systemOfRecordWitnesses = outcomeEvidenceAdmission.systemOfRecordWitnesses;
    settledGraphSha256 = outcomeEvidenceAdmission.settledContextGraphSha256;
    actionExecutionSha256 = outcomeEvidenceAdmission.actionExecutionSha256;
    journalProvenanceSha256 = outcomeEvidenceAdmission.journalProvenanceSha256;
    outcomeEvidenceAdmissionSha256 = outcomeEvidenceAdmissionDigest(outcomeEvidenceAdmission);
    if (canonicalJson(value.processEvidence) !== canonicalJson(processEvidence)
      || canonicalJson(value.outcomeEvidence) !== canonicalJson(outcomeEvidence)
      || canonicalJson(value.systemOfRecordWitnesses)
        !== canonicalJson(systemOfRecordWitnesses)
      || value.settledContextGraphSha256 !== settledGraphSha256
      || value.actionExecutionSha256 !== actionExecutionSha256
      || value.journalProvenanceSha256 !== journalProvenanceSha256
      || value.outcomeEvidenceAdmissionSha256 !== outcomeEvidenceAdmissionSha256) {
      fail('semantic_controller_outcome_unsettled',
        'verified receipt changes its exact branded settlement evidence');
    }
  } else {
    if (value.processEvidence.length !== 0 || value.outcomeEvidence.length !== 0
      || value.systemOfRecordWitnesses.length !== 0
      || value.settledContextGraphSha256 !== null
      || value.actionExecutionSha256 !== null
      || value.journalProvenanceSha256 !== null
      || value.outcomeEvidenceAdmissionSha256 !== null
      || outcomeEvidenceAdmission !== null
      || (result === 'refused'
        && (failureConditionRefs.length < 1 || unknownConditionRefs.length !== 0))
      || (result === 'unknown_outcome'
        && (unknownConditionRefs.length < 1 || failureConditionRefs.length !== 0))) {
      fail('semantic_controller_outcome_unsettled',
        'non-verified receipt must name only its exact failure or unknown condition');
    }
  }
  return frozen({
    schema: OUTCOME_RECEIPT_SCHEMA,
    receiptId: checkedUuid(value.receiptId, 'receiptId'),
    goalContractDigest: goalContractDigest(goal),
    verifierPlanSha256: planSha256,
    controllerProgramBindingSha256: bindingSha256,
    controllerProgramSha256: programSha256,
    settledContextGraphSha256: settledGraphSha256,
    actionExecutionSha256,
    journalProvenanceSha256,
    outcomeEvidenceAdmissionSha256,
    accountScopeSha256: expectedAccount,
    processEvidence,
    outcomeEvidence,
    systemOfRecordWitnesses,
    failureConditionRefs,
    unknownConditionRefs,
    result,
    independentlySettled: verified,
    candidateOnly: false,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function validateOutcomeReceipt(value, options = {}) {
  return normalizeOutcomeReceipt(value, options);
}

export function outcomeReceiptDigest(value, options = {}) {
  return domainDigest('APC-OUTCOME-RECEIPT-V1', validateOutcomeReceipt(value, options));
}
