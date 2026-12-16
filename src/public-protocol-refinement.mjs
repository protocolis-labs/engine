import { createHash } from 'node:crypto';

import { verifyCapability, CapabilityArtifactError } from './capability-artifact.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  PublicProtocolError,
  validatePublicProtocolHypothesisSet,
} from './public-protocol.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const REFINABLE_CLASSIFICATIONS = new Set(['application_refused', 'response_contract_mismatch']);

export class PublicProtocolRefinementError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PublicProtocolRefinementError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function invalid(code, message) {
  throw new PublicProtocolRefinementError(code, message);
}

function verifyCounterexample(counterexample) {
  if (counterexample?.schema !== 'apc-public-response-counterexample.v1'
    || !REFINABLE_CLASSIFICATIONS.has(counterexample.classification)
    || !SHA256_HEX.test(counterexample.counterexampleSha256 ?? '')
    || !SHA256_HEX.test(counterexample.responseBodySha256 ?? '')
    || !Number.isInteger(counterexample.responseStatus)
    || !Number.isInteger(counterexample.responseBodyBytes)
    || counterexample.responseBodyBytes < 0
    || !Array.isArray(counterexample.projectionObservations)
    || !counterexample.falsifiedBindings
    || counterexample.refinementAuthority !== 'eliminate_or_narrow_only'
    || counterexample.automaticRedispatch !== false
    || counterexample.rawBodyPersisted !== false) {
    invalid('public_refinement_counterexample_invalid', 'public response counterexample is invalid');
  }
  const { counterexampleSha256, ...value } = counterexample;
  if (sha256(canonicalJson(value)) !== counterexampleSha256) {
    invalid('public_refinement_counterexample_invalid', 'public response counterexample digest is invalid');
  }
  return JSON.parse(canonicalJson(counterexample));
}

function verifyReceiptEnvelope(receipt, counterexample) {
  if (receipt?.schema !== 'apc-public-protocol-query-execution.v1'
    || receipt.status !== 'verification_failed'
    || receipt.dispatchCount !== 1
    || receipt.automaticRedispatch !== false
    || receipt.credentialAccess !== false
    || receipt.userCredentialAccess !== false
    || receipt.mutationAuthority !== false
    || receipt.productionEffectAuthority !== false
    || receipt.derivation?.schema !== 'uwc-public-protocol-derivation.v1'
    || receipt.derivation.dispatched !== false
    || receipt.derivation.targetCodeExecuted !== false
    || receipt.derivation.credentialAccess !== false
    || receipt.derivation.browserUsed !== false
    || receipt.derivation.domUsed !== false
    || receipt.responseStatus !== counterexample.responseStatus
    || receipt.responseSha256 !== counterexample.responseBodySha256
    || receipt.responseBytes !== counterexample.responseBodyBytes
    || receipt.failureEvidence?.schema !== 'apc-public-response-failure-evidence.v2'
    || receipt.failureEvidence.bodySha256 !== counterexample.responseBodySha256
    || receipt.failureEvidence.bodyBytes !== counterexample.responseBodyBytes
    || receipt.failureEvidence.rawBodyPersisted !== false) {
    invalid('public_refinement_receipt_invalid', 'public failure receipt is detached from its counterexample');
  }
  const expectedReason = counterexample.classification === 'application_refused'
    ? 'public_query_application_refused'
    : new Set(['public_query_data_missing', 'public_query_projection_missing']);
  if ((typeof expectedReason === 'string' && receipt.reasonCode !== expectedReason)
    || (expectedReason instanceof Set && !expectedReason.has(receipt.reasonCode))) {
    invalid('public_refinement_receipt_invalid', 'counterexample classification and receipt reason are inconsistent');
  }
}

function verifyBindings(receipt, capabilityBody, hypothesisSet, selected, counterexample) {
  const operation = capabilityBody.operationGraph.operations[0];
  const bindings = counterexample.falsifiedBindings;
  if (receipt.requestDigest !== operation.requestDigest
    || receipt.fetchContextSha256 !== operation.fetchContext.contextSha256
    || operation.id !== hypothesisSet.selectedCandidateId
    || capabilityBody.provenance.hypothesisSetSchema !== hypothesisSet.schema
    || capabilityBody.provenance.hypothesisSetSha256 !== hypothesisSet.hypothesisSetSha256
    || capabilityBody.provenance.selectedHypothesisSha256 !== selected.hypothesisSha256
    || bindings.capabilityId !== receipt.capability.capabilityId
    || bindings.requestDigest !== operation.requestDigest
    || bindings.artifactDigest !== capabilityBody.artifactDigest
    || bindings.candidateDigest !== capabilityBody.candidateDigest
    || bindings.formFingerprint !== capabilityBody.provenance.formFingerprint
    || bindings.fetchContextSha256 !== operation.fetchContext.contextSha256
    || bindings.hypothesisSetSha256 !== hypothesisSet.hypothesisSetSha256) {
    invalid('public_refinement_binding_invalid', 'counterexample, capability, and finite hypothesis bindings differ');
  }
}

function nextProofObligations(classification, counterexample) {
  if (classification === 'application_refused') {
    return [
      {
        id: 'publisher_declared_server_validation_or_schema',
        acceptableEvidence: ['current_html_constraint', 'current_openapi_schema', 'current_json_schema'],
        grantsProtocolFacts: false,
      },
      {
        id: 'ambient_prerequisite_or_transform_evidence',
        acceptableEvidence: ['current_artifact_data_flow', 'current_fetch_context', 'verified_prior_response_binding'],
        grantsProtocolFacts: false,
      },
      {
        id: 'independently_predictive_candidate_partition',
        acceptableEvidence: ['artifact_derived_response_partition', 'declared_schema_partition'],
        grantsProtocolFacts: false,
      },
      ...(counterexample.standardProblemMembers
        ? [{
            id: 'current_problem_representation_reconciliation',
            acceptableEvidence: ['declared_problem_schema', 'source_derived_problem_projection'],
            grantsProtocolFacts: false,
          }] : []),
    ];
  }
  return [
    {
      id: 'response_projection_reconciliation',
      acceptableEvidence: ['current_source_projection', 'current_declared_response_schema'],
      grantsProtocolFacts: false,
    },
    {
      id: 'independently_predictive_candidate_partition',
      acceptableEvidence: ['artifact_derived_response_partition', 'declared_schema_partition'],
      grantsProtocolFacts: false,
    },
  ];
}

export function compilePublicCounterexampleRefinement({ receipt, trustedKeyIds } = {}) {
  if (!Array.isArray(trustedKeyIds) || trustedKeyIds.length === 0
    || trustedKeyIds.some(value => typeof value !== 'string' || value.length === 0)) {
    invalid('public_refinement_trust_required', 'public refinement requires at least one trusted capability key ID');
  }
  const counterexample = verifyCounterexample(receipt?.failureEvidence?.counterexample);
  verifyReceiptEnvelope(receipt, counterexample);
  let capabilityBody;
  try {
    capabilityBody = verifyCapability(receipt.capability, { trustedKeyIds });
  } catch (error) {
    if (error instanceof CapabilityArtifactError) {
      invalid('public_refinement_capability_invalid', error.message);
    }
    throw error;
  }
  let hypothesisSet;
  try {
    hypothesisSet = validatePublicProtocolHypothesisSet(receipt?.derivation?.derivation?.hypothesisSet);
  } catch (error) {
    if (error instanceof PublicProtocolError) {
      invalid('public_refinement_hypothesis_set_invalid', error.message);
    }
    throw error;
  }
  const selected = hypothesisSet.candidates.find(candidate => candidate.selected);
  verifyBindings(receipt, capabilityBody, hypothesisSet, selected, counterexample);

  const selectedInstanceStatus = counterexample.classification === 'application_refused'
    ? 'refuted_for_exact_application_context'
    : 'refuted_for_exact_response_contract';
  const candidateStates = hypothesisSet.candidates.map(hypothesis => ({
    id: hypothesis.id,
    rank: hypothesis.rank,
    hypothesisSha256: hypothesis.hypothesisSha256,
    templateSha256: hypothesis.templateSha256,
    requestInstanceSha256: hypothesis.requestInstanceSha256,
    instanceStatus: hypothesis.selected ? selectedInstanceStatus : 'unobserved',
    operationTemplateStatus: 'retained_unproved',
    eligibleForAutomaticPromotion: false,
  }));
  const adapterTestValue = {
    schema: 'apc-adapter-counterexample-test-candidate.v1',
    scope: 'exact_capability_request_context_only',
    capabilityId: receipt.capability.capabilityId,
    selectedHypothesisSha256: selected.hypothesisSha256,
    templateSha256: selected.templateSha256,
    requestInstanceSha256: selected.requestInstanceSha256,
    counterexampleSha256: counterexample.counterexampleSha256,
    assertions: [
      'exact_failed_capability_must_not_be_promoted_as_verified',
      'automatic_redispatch_must_remain_false',
      'unobserved_alternative_must_not_be_promoted',
    ],
    dispatchAuthority: false,
  };
  const adapterTestCandidate = {
    ...adapterTestValue,
    adapterTestSha256: sha256(canonicalJson(adapterTestValue)),
  };
  const value = {
    schema: 'apc-public-protocol-refinement.v1',
    status: 'exact_scope_refinement_compiled',
    classification: counterexample.classification,
    scope: 'exact_authorization_request_response_context',
    capabilityId: receipt.capability.capabilityId,
    counterexampleSha256: counterexample.counterexampleSha256,
    hypothesisSetSha256: hypothesisSet.hypothesisSetSha256,
    selectedCandidateId: selected.id,
    selectedHypothesisSha256: selected.hypothesisSha256,
    candidateStates,
    exactInstanceEliminations: 1,
    operationTemplateEliminations: 0,
    remainingTemplateHypotheses: hypothesisSet.candidates.length,
    nextProofObligations: nextProofObligations(counterexample.classification, counterexample),
    adapterTestCandidate,
    networkRequests: 0,
    modelCalls: 0,
    targetCodeExecuted: false,
    browserUsed: false,
    domUsed: false,
    dispatchAuthority: false,
    mutationAuthority: false,
    automaticRedispatch: false,
    rawInputsPersisted: false,
    rawResponsePersisted: false,
  };
  return { ...value, refinementSha256: sha256(canonicalJson(value)) };
}
