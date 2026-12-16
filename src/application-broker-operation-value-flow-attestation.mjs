import { createHash } from 'node:crypto';

import {
  validateApplicationSecurityCompilerLineage,
} from './application-security-split-join.mjs';
import {
  validateApplicationSecurityLifecyclePhaseLineage,
} from './application-broker-operation-erasure.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowBrokerErasedOperationValueFlowProof,
} from './client-flow-lifecycle-value-flow.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.application-broker-operation-value-flow-attestation.v1+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/application-broker-operation-value-flow/v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationBrokerOperationValueFlowAttestationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationBrokerOperationValueFlowAttestationError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value, field = 'broker operation value-flow attestation') {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      'application_broker_operation_value_flow_attestation_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      'application_broker_operation_value_flow_attestation_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    materializationAuthority: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function checkedAttestedProof(input, trustedKeyIds) {
  const proof = clone(input, 'broker operation value-flow proof');
  exactKeys(proof, [
    'adapterSha256', 'authority', 'bodyEncodingCompared', 'candidateSha256',
    'compilerLineageSha256', 'declaredPublicHeaderTreeCompared',
    'erasureProofSha256', 'formalBindings', 'graphDigest', 'graphNodeId',
    'graphRequestProjectionSha256', 'implicitTransportAuthorityCompared',
    'jsonSemanticTreeCompared', 'mappingAuthority', 'mappingAuthorityScope',
    'methodCompared', 'normalizedRequestSha256', 'operationId',
    'operationProjectionSha256', 'originCompared', 'programSha256',
    'proofSha256', 'protocolCompared', 'reconciliation',
    'reconciliationSha256', 'requestBodyBytesCompared',
    'responseSourceCausalityCompared', 'schema', 'securityErasureCompared',
    'securityMaterializationCompared', 'status', 'targetRequests',
    'transportCompared', 'urlBindingValueFlowCompared',
    'urlSlotCodecCompared', 'urlTemplateCompared',
  ], 'attested broker operation value-flow proof');
  const reconciliation = proof.reconciliation;
  const lifecycleLineage = reconciliation?.schema
    === 'apc-application-broker-operation-erasure-reconciliation.v2';
  exactKeys(reconciliation, [
    'ambientTransportProofSha256', 'authority', 'authorityHeaderNames',
    'coldArtifactSetSha256', 'coldCandidateSha256', 'compilerLineage',
    'compilerLineageSha256', 'credentialsMode', 'erasureProof',
    'erasureProofSha256', 'family', 'fetchContractSha256', 'graphDigest',
    'graphNodeId', 'implicitTransportAuthorityCompared',
    'lineageProjectionSha256', 'method', 'operationId',
    'operationProjectionSha256', 'programSha256', 'publicHeaderTree',
    'publicHeaderTreeSha256', 'rawAuthorityValuesIncluded',
    'reconciliationSha256', 'requestTemplateSha256', 'schema',
    'securityErasureCompared', 'securityIntentSha256',
    'securityMaterializationCompared', 'status', 'targetRequests',
    'urlTemplate',
    ...(lifecycleLineage ? [
      'lifecycleDigest', 'phaseIndex', 'phaseRole',
    ] : []),
  ], 'attested broker operation erasure reconciliation');
  let lineage;
  try {
    lineage = lifecycleLineage
      ? validateApplicationSecurityLifecyclePhaseLineage(
          reconciliation.compilerLineage,
          { trustedKeyIds },
        )
      : validateApplicationSecurityCompilerLineage(
          reconciliation.compilerLineage,
          { trustedKeyIds, erasureProof: reconciliation.erasureProof },
        );
  } catch (error) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      error.code ?? 'application_broker_operation_value_flow_lineage_invalid',
      `attested broker operation D1 lineage is invalid: ${error.message}`,
    );
  }
  const reconciliationCore = clone(reconciliation);
  delete reconciliationCore.reconciliationSha256;
  const expectedReconciliationSha256 = sha256(
    `${lifecycleLineage
      ? 'APC-APPLICATION-BROKER-OPERATION-ERASURE-RECONCILIATION-V2'
      : 'APC-APPLICATION-BROKER-OPERATION-ERASURE-RECONCILIATION-V1'}\0${productJson(reconciliationCore)}`,
  );
  const proofCore = clone(proof);
  delete proofCore.proofSha256;
  const expectedProofSha256 = sha256(
    `APC-CLIENT-FLOW-BROKER-ERASED-OPERATION-VALUE-FLOW-PROOF-V1\0${productJson(proofCore)}`,
  );
  if (proof.schema
      !== 'apc-client-flow-broker-erased-operation-value-flow-proof.v1'
    || proof.status !== 'typed_request_value_flow_reconciled_after_d1b_erasure'
    || proof.mappingAuthority !== true
    || proof.mappingAuthorityScope
      !== 'typed_request_value_flow_after_d1_authority_erasure'
    || proof.securityErasureCompared !== true
    || proof.securityMaterializationCompared !== false
    || proof.implicitTransportAuthorityCompared !== false
    || proof.requestBodyBytesCompared !== false
    || proof.responseSourceCausalityCompared !== false
    || proof.targetRequests !== 0
    || !sameJson(proof.authority, {
      dispatchAuthority: false,
      capabilityAuthority: false,
      warmInstallationAuthority: false,
      promotionAuthority: false,
      liveShadowAuthority: false,
      realOriginQualificationAuthority: false,
    })
    || ![
      'apc-application-broker-operation-erasure-reconciliation.v1',
      'apc-application-broker-operation-erasure-reconciliation.v2',
    ].includes(reconciliation.schema)
    || reconciliation.status
      !== 'cold_operation_d1b_authority_erasure_reconciled'
    || reconciliation.family !== (lifecycleLineage
      ? 'd1b_ambient_cookie_lifecycle_phase' : 'd1b_ambient_cookie')
    || reconciliation.securityErasureCompared !== true
    || reconciliation.securityMaterializationCompared !== false
    || reconciliation.implicitTransportAuthorityCompared !== false
    || reconciliation.rawAuthorityValuesIncluded !== false
    || reconciliation.targetRequests !== 0
    || !sameJson(reconciliation.authority, authorityBoundary())
    || proof.candidateSha256 !== reconciliation.coldCandidateSha256
    || proof.compilerLineageSha256 !== reconciliation.compilerLineageSha256
    || proof.erasureProofSha256 !== reconciliation.erasureProofSha256
    || proof.graphDigest !== reconciliation.graphDigest
    || proof.graphNodeId !== reconciliation.graphNodeId
    || proof.operationId !== reconciliation.operationId
    || proof.operationProjectionSha256
      !== reconciliation.operationProjectionSha256
    || proof.programSha256 !== reconciliation.programSha256
    || reconciliation.compilerLineageSha256
      !== lineage.artifact.compilerLineageSha256
    || reconciliation.erasureProofSha256
      !== lineage.erasureProof.erasureProofSha256
    || reconciliation.reconciliationSha256 !== expectedReconciliationSha256
    || proof.proofSha256 !== expectedProofSha256) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      'application_broker_operation_value_flow_proof_invalid',
      'attested broker operation proof is stale, detached, or authoritative',
    );
  }
  return { proof, reconciliation, lineage };
}

function statement({ proof, createdAtMs, expiresAtMs }) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:broker-erased-operation-value-flow',
      digest: { sha256: proof.proofSha256 },
    }, {
      name: 'apc:broker-operation-erasure-reconciliation',
      digest: { sha256: proof.reconciliationSha256 },
    }, {
      name: 'apc:d1-compiler-lineage',
      digest: { sha256: proof.compilerLineageSha256 },
    }, {
      name: 'apc:operation-graph',
      digest: { sha256: proof.graphDigest },
    }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-broker-operation-value-flow-attestation-predicate.v1',
      status: 'signed_broker_erased_typed_operation_value_flow',
      proof,
      proofSha256: proof.proofSha256,
      reconciliationSha256: proof.reconciliationSha256,
      compilerLineageSha256: proof.compilerLineageSha256,
      erasureProofSha256: proof.erasureProofSha256,
      graphDigest: proof.graphDigest,
      graphNodeId: proof.graphNodeId,
      operationId: proof.operationId,
      operationProjectionSha256: proof.operationProjectionSha256,
      programSha256: proof.programSha256,
      createdAtMs,
      expiresAtMs,
      targetRequests: 0,
      authority: authorityBoundary(),
    },
  };
}

export function compileApplicationBrokerOperationValueFlowAttestation({
  proof: proofInput,
  coldCandidate,
  graph,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs,
} = {}) {
  let proof;
  try {
    proof = validateClientFlowBrokerErasedOperationValueFlowProof(proofInput, {
      coldCandidate,
      graph,
      trustedKeyIds: [signer?.keyId],
    });
  } catch (error) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      error.code ?? 'application_broker_operation_value_flow_proof_invalid',
      `broker operation value-flow proof is invalid: ${error.message}`,
    );
  }
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      'application_broker_operation_value_flow_lifetime_invalid',
      'broker operation value-flow attestation lifetime is invalid',
    );
  }
  const value = statement({ proof, createdAtMs, expiresAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value,
    signer,
  });
  const artifact = {
    schema: 'apc-application-broker-operation-value-flow-attestation.v1',
    status: 'signed_broker_erased_typed_operation_value_flow',
    proofSha256: proof.proofSha256,
    compilerLineageSha256: proof.compilerLineageSha256,
    graphDigest: proof.graphDigest,
    graphNodeId: proof.graphNodeId,
    envelope,
    attestationSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  validateApplicationBrokerOperationValueFlowAttestation(artifact, {
    trustedKeyIds: [signer.keyId],
    nowMs: createdAtMs,
  });
  return artifact;
}

export function validateApplicationBrokerOperationValueFlowAttestation(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
  compilerLineageSha256 = null,
  graphDigest = null,
  graphNodeId = null,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'attestationSha256', 'authority', 'compilerLineageSha256', 'envelope',
    'graphDigest', 'graphNodeId', 'proofSha256', 'schema', 'status',
    'targetRequests',
  ], 'broker operation value-flow attestation');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      error.code ?? 'application_broker_operation_value_flow_signature_invalid',
      `broker operation value-flow signature is invalid: ${error.message}`,
    );
  }
  const statementValue = verified.value;
  exactKeys(statementValue, ['_type', 'predicate', 'predicateType', 'subject'],
    'broker operation value-flow statement');
  const predicate = statementValue.predicate;
  exactKeys(predicate, [
    'authority', 'compilerLineageSha256', 'createdAtMs', 'erasureProofSha256',
    'expiresAtMs', 'graphDigest', 'graphNodeId', 'operationId',
    'operationProjectionSha256', 'programSha256', 'proof', 'proofSha256',
    'reconciliationSha256', 'schema', 'status', 'targetRequests',
  ], 'broker operation value-flow predicate');
  const checked = checkedAttestedProof(predicate.proof, trustedKeyIds);
  const expected = statement({
    proof: checked.proof,
    createdAtMs: predicate.createdAtMs,
    expiresAtMs: predicate.expiresAtMs,
  });
  const subjectByName = new Map(statementValue.subject
    .map(item => [item?.name, item?.digest?.sha256]));
  if (value.schema
      !== 'apc-application-broker-operation-value-flow-attestation.v1'
    || value.status !== 'signed_broker_erased_typed_operation_value_flow'
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || statementValue._type !== STATEMENT_TYPE
    || statementValue.predicateType !== PREDICATE_TYPE
    || !Array.isArray(statementValue.subject)
    || statementValue.subject.length !== 4
    || subjectByName.size !== 4
    || [...subjectByName.values()].some(digest => !SHA256_HEX.test(digest ?? ''))
    || predicate.schema
      !== 'apc-application-broker-operation-value-flow-attestation-predicate.v1'
    || predicate.status !== value.status
    || !Number.isSafeInteger(predicate.createdAtMs) || predicate.createdAtMs < 0
    || !Number.isSafeInteger(predicate.expiresAtMs)
    || predicate.expiresAtMs <= predicate.createdAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < predicate.createdAtMs
    || !allowExpired && nowMs > predicate.expiresAtMs
    || predicate.targetRequests !== 0
    || !sameJson(predicate.authority, authorityBoundary())
    || predicate.proofSha256 !== checked.proof.proofSha256
    || predicate.reconciliationSha256
      !== checked.proof.reconciliationSha256
    || predicate.compilerLineageSha256
      !== checked.proof.compilerLineageSha256
    || predicate.erasureProofSha256 !== checked.proof.erasureProofSha256
    || predicate.graphDigest !== checked.proof.graphDigest
    || predicate.graphNodeId !== checked.proof.graphNodeId
    || predicate.operationId !== checked.proof.operationId
    || predicate.operationProjectionSha256
      !== checked.proof.operationProjectionSha256
    || predicate.programSha256 !== checked.proof.programSha256
    || value.proofSha256 !== predicate.proofSha256
    || value.compilerLineageSha256 !== predicate.compilerLineageSha256
    || value.graphDigest !== predicate.graphDigest
    || value.graphNodeId !== predicate.graphNodeId
    || compilerLineageSha256 !== null
      && value.compilerLineageSha256 !== compilerLineageSha256
    || graphDigest !== null && value.graphDigest !== graphDigest
    || graphNodeId !== null && value.graphNodeId !== graphNodeId
    || subjectByName.get('apc:broker-erased-operation-value-flow')
      !== predicate.proofSha256
    || subjectByName.get('apc:broker-operation-erasure-reconciliation')
      !== predicate.reconciliationSha256
    || subjectByName.get('apc:d1-compiler-lineage')
      !== predicate.compilerLineageSha256
    || subjectByName.get('apc:operation-graph') !== predicate.graphDigest
    || value.attestationSha256 !== verified.payloadSha256
    || !sameJson(statementValue, expected)) {
    throw new ApplicationBrokerOperationValueFlowAttestationError(
      'application_broker_operation_value_flow_attestation_invalid',
      'broker operation value-flow attestation is stale, detached, expired, or authoritative',
    );
  }
  return {
    artifact: value,
    statement: statementValue,
    predicate,
    proof: checked.proof,
    lineage: checked.lineage,
    signerKeyId: verified.keyId,
  };
}

export const applicationBrokerOperationValueFlowAttestationConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
});
