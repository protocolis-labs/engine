import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  GOAL_CONTRACT_REQUIRED_FEATURES,
  goalContractDigest,
  validateGoalContract,
} from './goal-contract.mjs';

export const NO_AUTH_READ_R2_FIXTURE_REQUEST_SCHEMA =
  'apc-no-auth-read-r2-fixture-request.v1';
export const NO_AUTH_READ_R2_STUB_PROPOSAL_SCHEMA =
  'apc-no-auth-read-r2-stub-proposal.v1';
export const NO_AUTH_READ_R2_STUB_PROPOSER_ENVELOPE_SCHEMA =
  'apc-no-auth-read-r2-stub-proposer-envelope.v1';
export const NO_AUTH_READ_R2_STUB_PROPOSAL_ADMISSION_SCHEMA =
  'apc-no-auth-read-r2-stub-proposal-admission.v1';

const MAX_CANONICAL_BYTES = 65_536;
const MAX_INSTRUCTION_CHARACTERS = 4_096;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const FIXTURE_INSTRUCTION = 'read the quarterly public record';

export class NoAuthReadR2StubProposerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'NoAuthReadR2StubProposerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new NoAuthReadR2StubProposerError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function deterministicUuid(domain, value) {
  const hex = domainDigest(domain, value);
  const variant = ['8', '9', 'a', 'b'][Number.parseInt(hex[16], 16) % 4];
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('no_auth_read_stub_proposal_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function parseCanonicalJson(value, field) {
  if (typeof value !== 'string'
    || Buffer.byteLength(value, 'utf8') < 2
    || Buffer.byteLength(value, 'utf8') > MAX_CANONICAL_BYTES) {
    fail('no_auth_read_stub_proposal_canonical_invalid',
      `${field} must be one bounded canonical JSON string`);
  }
  try {
    const parsed = JSON.parse(value);
    if (canonicalJson(parsed) !== value) throw new Error('noncanonical');
    return parsed;
  } catch {
    fail('no_auth_read_stub_proposal_canonical_invalid',
      `${field} must be one bounded canonical JSON string`);
  }
}

function checkedSha256(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('no_auth_read_stub_proposal_request_invalid',
      `${field} must be one lowercase SHA-256 commitment`);
  }
  return value;
}

function checkedInstruction(value) {
  if (typeof value !== 'string' || value.length < 1
    || value.length > MAX_INSTRUCTION_CHARACTERS
    || value.normalize('NFC') !== value
    || /[\p{Cc}\p{Cf}]/u.test(value)) {
    fail('no_auth_read_stub_proposal_instruction_invalid',
      'R2 stub proposer requires one bounded public canonical instruction');
  }
  if (value !== FIXTURE_INSTRUCTION) {
    fail('no_auth_read_stub_proposal_request_out_of_lane',
      'R2 stub proposer accepts only its exact public synthetic fixture instruction');
  }
  return value;
}

function scenarioIdForRequest(request) {
  return `public-read-${domainDigest(
    'APC-NO-AUTH-READ-R2-SCENARIO-ID-V1', request,
  ).slice(0, 16)}`;
}

function checkedExactStartApplication(value) {
  exactKeys(value, [
    'applicationSha256', 'originSha256', 'startUrlSha256',
  ], 'R2 fixture exactStartApplication');
  return {
    applicationSha256: checkedSha256(
      value.applicationSha256, 'exactStartApplication.applicationSha256',
    ),
    startUrlSha256: checkedSha256(
      value.startUrlSha256, 'exactStartApplication.startUrlSha256',
    ),
    originSha256: checkedSha256(
      value.originSha256, 'exactStartApplication.originSha256',
    ),
  };
}

function checkedPublicBindings(value) {
  if (!Array.isArray(value) || value.length !== 1) {
    fail('no_auth_read_stub_proposal_request_invalid',
      'R2 fixture requires exactly one public target binding');
  }
  exactKeys(value[0], [
    'argumentId', 'valueSha256', 'valueType',
  ], 'R2 fixture target binding');
  if (value[0].argumentId !== 'target-query' || value[0].valueType !== 'text') {
    fail('no_auth_read_stub_proposal_request_invalid',
      'R2 fixture public binding is outside the fixed target-query lane');
  }
  return [{
    argumentId: 'target-query',
    valueType: 'text',
    valueSha256: checkedSha256(value[0].valueSha256, 'target-query.valueSha256'),
  }];
}

function checkedPolicy(value, exactStartApplication) {
  exactKeys(value, [
    'allowedEffectClasses', 'allowedVerifierFeatures', 'ambiguityPolicy',
    'browserAuthority', 'deadline', 'grantsAuthority', 'maximumTurns',
    'modelTokenBudget', 'originTransitionPolicy', 'requiredFeatures',
    'visualBudget',
  ], 'R2 fixture policy');
  exactKeys(value.deadline, ['wallTimeMs'], 'R2 fixture deadline');
  exactKeys(value.modelTokenBudget, [
    'calls', 'inputTokens', 'outputTokens',
  ], 'R2 fixture modelTokenBudget');
  exactKeys(value.visualBudget, [
    'captures', 'totalPixels',
  ], 'R2 fixture visualBudget');
  exactKeys(value.originTransitionPolicy, [
    'allowedOriginSha256', 'mode', 'startOriginSha256',
  ], 'R2 fixture originTransitionPolicy');
  const expectedOriginPolicy = {
    mode: 'same_origin_only',
    startOriginSha256: exactStartApplication.originSha256,
    allowedOriginSha256: [exactStartApplication.originSha256],
  };
  if (canonicalJson(value.allowedEffectClasses) !== canonicalJson(['read'])
    || canonicalJson(value.allowedVerifierFeatures)
      !== canonicalJson(['application_readback', 'browser_semantic_progress'])
    || value.ambiguityPolicy !== 'refuse'
    || value.maximumTurns !== 2
    || value.deadline.wallTimeMs !== 30_000
    || canonicalJson(value.modelTokenBudget)
      !== canonicalJson({ calls: 0, inputTokens: 0, outputTokens: 0 })
    || canonicalJson(value.visualBudget)
      !== canonicalJson({ captures: 0, totalPixels: 0 })
    || canonicalJson(value.originTransitionPolicy) !== canonicalJson(expectedOriginPolicy)
    || canonicalJson(value.requiredFeatures) !== canonicalJson(GOAL_CONTRACT_REQUIRED_FEATURES)
    || value.grantsAuthority !== false
    || value.browserAuthority !== false) {
    fail('no_auth_read_stub_proposal_request_out_of_lane',
      'R2 fixture policy exceeds the fixed public no-auth read lane');
  }
  return frozen({
    allowedEffectClasses: ['read'],
    allowedVerifierFeatures: ['application_readback', 'browser_semantic_progress'],
    originTransitionPolicy: expectedOriginPolicy,
    maximumTurns: 2,
    deadline: { wallTimeMs: 30_000 },
    modelTokenBudget: { calls: 0, inputTokens: 0, outputTokens: 0 },
    visualBudget: { captures: 0, totalPixels: 0 },
    ambiguityPolicy: 'refuse',
    requiredFeatures: GOAL_CONTRACT_REQUIRED_FEATURES,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

function checkedCompileRequest(value) {
  exactKeys(value, [
    'exactStartApplication', 'instruction', 'policy', 'privateReferenceBindings',
    'schema', 'typedPublicBindings',
  ], 'R2 fixture request');
  if (value.schema !== NO_AUTH_READ_R2_FIXTURE_REQUEST_SCHEMA
    || !Array.isArray(value.privateReferenceBindings)
    || value.privateReferenceBindings.length !== 0) {
    fail('no_auth_read_stub_proposal_request_invalid',
      'R2 fixture request schema or private bindings are invalid');
  }
  const exactStartApplication = checkedExactStartApplication(value.exactStartApplication);
  return frozen({
    schema: NO_AUTH_READ_R2_FIXTURE_REQUEST_SCHEMA,
    instruction: checkedInstruction(value.instruction),
    exactStartApplication,
    typedPublicBindings: checkedPublicBindings(value.typedPublicBindings),
    privateReferenceBindings: [],
    policy: checkedPolicy(value.policy, exactStartApplication),
  });
}

function compileRequest(canonicalRequestJson) {
  return checkedCompileRequest(parseCanonicalJson(canonicalRequestJson, 'R2 fixture request'));
}

export function compilePublicSyntheticNoAuthReadR2GoalProposal(canonicalRequestJson) {
  const request = compileRequest(canonicalRequestJson);
  const target = request.typedPublicBindings[0];
  const goalContract = validateGoalContract({
    schema: 'apc-goal-contract.v1',
    goalId: deterministicUuid('APC-NO-AUTH-READ-R2-GOAL-ID-V1', request),
    instructionSha256: sha256(request.instruction),
    exactStartApplication: request.exactStartApplication,
    typedPublicArguments: request.typedPublicBindings,
    privateArgumentSlots: [],
    subgoals: [{
      subgoalId: 'read-public-record',
      order: 0,
      kind: 'read',
      publicArgumentRefs: ['target-query'],
      privateArgumentRefs: [],
      processPredicateRefs: ['process-index-opened', 'process-record-opened'],
      outcomePredicateRefs: ['outcome-public-record'],
      allowedEffectClasses: ['read'],
    }],
    processPredicates: [{
      predicateId: 'process-index-opened',
      subjectKind: 'subgoal',
      subjectRef: 'read-public-record',
      subjectSha256: sha256('reports index opened'),
      operator: 'exists',
      expectedType: 'none',
      expectedSha256: null,
      evidenceRequirement: 'browser_semantic_progress',
    }, {
      predicateId: 'process-record-opened',
      subjectKind: 'resource',
      subjectRef: 'public-record-page',
      subjectSha256: sha256('record page opened'),
      operator: 'exists',
      expectedType: 'none',
      expectedSha256: null,
      evidenceRequirement: 'browser_semantic_progress',
    }],
    outcomePredicates: [{
      predicateId: 'outcome-public-record',
      subjectKind: 'argument',
      subjectRef: 'target-query',
      subjectSha256: target.valueSha256,
      operator: 'exists',
      expectedType: 'none',
      expectedSha256: null,
      evidenceRequirement: 'application_readback',
    }],
    allowedEffectClasses: request.policy.allowedEffectClasses,
    allowedVerifierFeatures: request.policy.allowedVerifierFeatures,
    originTransitionPolicy: request.policy.originTransitionPolicy,
    maximumTurns: request.policy.maximumTurns,
    deadline: request.policy.deadline,
    modelTokenBudget: request.policy.modelTokenBudget,
    visualBudget: request.policy.visualBudget,
    ambiguityPolicy: request.policy.ambiguityPolicy,
    requiredFeatures: request.policy.requiredFeatures,
    grantsAuthority: false,
    browserAuthority: false,
  });
  return frozen({
    schema: NO_AUTH_READ_R2_STUB_PROPOSAL_SCHEMA,
    scenarioId: scenarioIdForRequest(request),
    status: 'compiled',
    refusalCode: null,
    instructionSha256: goalContract.instructionSha256,
    goalContract,
    goalContractSha256: goalContractDigest(goalContract),
    modelMetrics: { calls: 0, inputTokens: 0, outputTokens: 0 },
    candidateOnly: true,
    grantsAuthority: false,
    mayDispatch: false,
    browserAuthority: false,
  });
}

export function admitPublicSyntheticNoAuthReadGoalProposal(canonicalEnvelopeJson) {
  const envelope = parseCanonicalJson(canonicalEnvelopeJson, 'R2 stub proposer envelope');
  exactKeys(envelope, [
    'compileRequest', 'schema', 'submittedResult',
  ], 'R2 stub proposer envelope');
  if (envelope.schema !== NO_AUTH_READ_R2_STUB_PROPOSER_ENVELOPE_SCHEMA) {
    fail('no_auth_read_stub_proposal_shape_invalid',
      'R2 stub proposer envelope schema is invalid');
  }
  const baseline = compilePublicSyntheticNoAuthReadR2GoalProposal(
    canonicalJson(envelope.compileRequest),
  );
  if (canonicalJson(envelope.submittedResult) !== canonicalJson(baseline)) {
    fail('no_auth_read_stub_proposal_mismatch',
      'R2 stub proposer result differs from the deterministic full-result baseline');
  }
  return frozen({
    schema: NO_AUTH_READ_R2_STUB_PROPOSAL_ADMISSION_SCHEMA,
    scenarioId: baseline.scenarioId,
    instructionSha256: baseline.instructionSha256,
    submittedGoalContractSha256: baseline.goalContractSha256,
    goalContract: baseline.goalContract,
    compileRequestSha256: domainDigest(
      'APC-NO-AUTH-READ-R2-FIXTURE-REQUEST-V1', envelope.compileRequest,
    ),
    proposalSha256: sha256(
      `APC-NO-AUTH-READ-R2-STUB-PROPOSER-ENVELOPE-V1\0${canonicalEnvelopeJson}`,
    ),
    publicSyntheticOnly: true,
    externalCallCount: 0,
    candidateOnly: true,
    grantsAuthority: false,
    mayDispatch: false,
    browserAuthority: false,
  });
}
