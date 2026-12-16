import { createHash } from 'node:crypto';

import {
  validateApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  validateApplicationBrokerLifecycleReadSecurityAttestation,
} from './application-broker-lifecycle-read-security.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowBrokerMaterializedLifecycleValueFlowProof,
} from './client-flow-lifecycle-value-flow.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.application-broker-lifecycle-value-flow-attestation.v1+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/application-broker-lifecycle-value-flow/v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationBrokerLifecycleValueFlowAttestationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationBrokerLifecycleValueFlowAttestationError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 4_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value) {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      'application_broker_lifecycle_value_flow_attestation_invalid',
      `broker lifecycle attestation is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      'application_broker_lifecycle_value_flow_attestation_shape_invalid',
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

function proofDigest(proof) {
  const core = clone(proof);
  delete core.proofSha256;
  return sha256(
    `APC-CLIENT-FLOW-BROKER-MATERIALIZED-LIFECYCLE-VALUE-FLOW-PROOF-V1\0${productJson(core)}`,
  );
}

function validateSelfContainedProof(proofInput, trustedKeyIds) {
  const proof = clone(proofInput);
  if (proof.schema
      !== 'apc-client-flow-broker-materialized-lifecycle-value-flow-proof.v1'
    || proof.status
      !== 'typed_lifecycle_value_flow_reconciled_after_d1b_erasure'
    || ![
      'r44g-e-b5i1b1-d3b2-broker-lifecycle-value-flow-v1',
      'r44g-e-b5i1b1-d3b4-broker-lifecycle-read-security-v2',
    ].includes(proof.proofVersion)
    || ![
      proof.proofSha256, proof.candidateSha256, proof.adapterSha256,
      proof.bridgeStatementSha256, proof.topologyBindingSha256,
      proof.graphDigest, proof.lifecycleDigest,
      proof.valueFlowSemanticsSha256,
    ].every(digest => SHA256_HEX.test(digest ?? ''))
    || proof.proofSha256 !== proofDigest(proof)
    || proof.scope?.mappingAuthority !== true
    || proof.scope?.mappingAuthorityScope
      !== 'typed_lifecycle_value_flow_after_d1_authority_erasure'
    || proof.scope?.securityErasureCompared !== true
    || proof.scope?.securityMaterializationCompared !== false
    || proof.scope?.brokerMaterializationValuesCompared !== false
    || proof.targetRequests !== 0
    || proof.authority?.dispatchAuthority !== false
    || !Array.isArray(proof.comparisons) || proof.comparisons.length < 3
    || !Array.isArray(proof.brokerOperationEvidence)
    || proof.brokerOperationEvidence.length < 1
    || !Array.isArray(proof.brokerOperationValueFlowAttestations)
    || proof.brokerOperationValueFlowAttestations.length
      !== proof.brokerOperationEvidence.length) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      'application_broker_lifecycle_value_flow_proof_invalid',
      'broker lifecycle value-flow proof header, digest, scope, or cardinality is invalid',
    );
  }
  const readSecurityVersion = proof.proofVersion
    === 'r44g-e-b5i1b1-d3b4-broker-lifecycle-read-security-v2';
  if (readSecurityVersion !== (
    Array.isArray(proof.brokerReadSecurityAttestations)
      && proof.brokerReadSecurityAttestations.length > 0
      && Array.isArray(proof.brokerReadSecurityEvidence)
      && proof.brokerReadSecurityEvidence.length
        === proof.brokerReadSecurityAttestations.length
  ) || !readSecurityVersion && (
    proof.brokerReadSecurityAttestations !== undefined
      || proof.brokerReadSecurityEvidence !== undefined
  )) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      'application_broker_lifecycle_value_flow_read_security_invalid',
      'broker lifecycle read security version and evidence cardinality differ',
    );
  }
  const attestedByDigest = new Map();
  for (const artifact of proof.brokerOperationValueFlowAttestations) {
    let attested;
    try {
      attested = validateApplicationBrokerOperationValueFlowAttestation(artifact, {
        trustedKeyIds,
        nowMs: Number.MAX_SAFE_INTEGER,
        allowExpired: true,
      });
    } catch (error) {
      throw new ApplicationBrokerLifecycleValueFlowAttestationError(
        error.code ?? 'application_broker_lifecycle_value_flow_operation_invalid',
        `embedded broker operation attestation is invalid: ${error.message}`,
      );
    }
    if (attested.proof.candidateSha256 !== proof.candidateSha256
      || attested.signerKeyId !== proof.brokerAttestationSignerKeyId
      || attestedByDigest.has(attested.artifact.attestationSha256)) {
      throw new ApplicationBrokerLifecycleValueFlowAttestationError(
        'application_broker_lifecycle_value_flow_operation_detached',
        'embedded broker operation attestations differ in source, signer, or identity',
      );
    }
    attestedByDigest.set(attested.artifact.attestationSha256, attested);
  }
  for (const evidence of proof.brokerOperationEvidence) {
    const attested = attestedByDigest.get(evidence.attestationSha256);
    const comparison = proof.comparisons.find(item => (
      item.phaseIndex === evidence.phaseIndex
      && item.mappingKind === 'effect'
      && item.graphNodeId === evidence.graphNodeId
    ));
    if (!attested || !comparison
      || evidence.phaseRole !== comparison.phaseRole
      || evidence.operationId !== comparison.operationId
      || evidence.operationProjectionSha256
        !== comparison.operationProjectionSha256
      || evidence.programSha256 !== comparison.programSha256
      || evidence.brokerErasureReconciliationSha256
        !== comparison.brokerErasureReconciliationSha256
      || evidence.compilerLineageSha256 !== comparison.compilerLineageSha256
      || evidence.erasureProofSha256 !== comparison.erasureProofSha256
      || evidence.operationProjectionSha256
        !== attested.proof.operationProjectionSha256
      || evidence.brokerErasureReconciliationSha256
        !== attested.proof.reconciliationSha256
      || evidence.compilerLineageSha256
        !== attested.proof.compilerLineageSha256
      || evidence.erasureProofSha256 !== attested.proof.erasureProofSha256) {
      throw new ApplicationBrokerLifecycleValueFlowAttestationError(
        'application_broker_lifecycle_value_flow_operation_detached',
        'broker operation evidence differs from its signed operation and lifecycle comparison',
      );
    }
  }
  if (readSecurityVersion) {
    const readAttestedByDigest = new Map();
    for (const artifact of proof.brokerReadSecurityAttestations) {
      let attested;
      try {
        attested = validateApplicationBrokerLifecycleReadSecurityAttestation(
          artifact,
          {
            trustedKeyIds,
            nowMs: Number.MAX_SAFE_INTEGER,
            allowExpired: true,
          },
        );
      } catch (error) {
        throw new ApplicationBrokerLifecycleValueFlowAttestationError(
          error.code ?? 'application_broker_lifecycle_value_flow_read_security_invalid',
          `embedded lifecycle read security attestation is invalid: ${error.message}`,
        );
      }
      if (attested.reconciliation.coldCandidateSha256
          !== proof.candidateSha256
        || attested.reconciliation.graphDigest !== proof.graphDigest
        || attested.reconciliation.lifecycleDigest !== proof.lifecycleDigest
        || attested.signerKeyId !== proof.brokerAttestationSignerKeyId
        || readAttestedByDigest.has(attested.artifact.attestationSha256)) {
        throw new ApplicationBrokerLifecycleValueFlowAttestationError(
          'application_broker_lifecycle_value_flow_read_security_detached',
          'embedded lifecycle read security attestations differ in source, topology, signer, or identity',
        );
      }
      readAttestedByDigest.set(attested.artifact.attestationSha256, attested);
    }
    for (const evidence of proof.brokerReadSecurityEvidence) {
      const attested = readAttestedByDigest.get(evidence.attestationSha256);
      const reconciliation = attested?.reconciliation;
      const comparison = proof.comparisons.find(item => (
        item.phaseIndex === evidence.phaseIndex
          && item.mappingKind === evidence.mappingKind
          && item.graphNodeId === evidence.graphNodeId
      ));
      if (!attested || !comparison || evidence.mappingKind === 'effect'
        || evidence.phaseRole !== comparison.phaseRole
        || evidence.operationId !== comparison.operationId
        || evidence.operationProjectionSha256
          !== comparison.operationProjectionSha256
        || evidence.programSha256 !== comparison.programSha256
        || evidence.brokerErasureReconciliationSha256
          !== comparison.brokerErasureReconciliationSha256
        || evidence.compilerLineageSha256 !== comparison.compilerLineageSha256
        || evidence.erasureProofSha256 !== comparison.erasureProofSha256
        || evidence.brokerErasureReconciliationSha256
          !== reconciliation.reconciliationSha256
        || evidence.operationProjectionSha256
          !== reconciliation.operationProjectionSha256
        || evidence.credentialsMode !== reconciliation.credentialsMode
        || evidence.fetchContractSha256 !== reconciliation.fetchContractSha256
        || evidence.securityIntentSha256 !== reconciliation.securityIntentSha256
        || evidence.ambientTransportProofSha256
          !== reconciliation.ambientTransportProofSha256
        || evidence.publicHeaderTreeSha256
          !== reconciliation.publicHeaderTreeSha256
        || evidence.argumentDigest !== reconciliation.argumentDigest) {
        throw new ApplicationBrokerLifecycleValueFlowAttestationError(
          'application_broker_lifecycle_value_flow_read_security_detached',
          'lifecycle read security evidence differs from its signed read and comparison',
        );
      }
    }
    const evidencedReadDigests = proof.brokerReadSecurityEvidence
      .map(item => item.attestationSha256);
    if (new Set(evidencedReadDigests).size !== evidencedReadDigests.length
      || [...readAttestedByDigest.keys()]
        .some(digest => !evidencedReadDigests.includes(digest))) {
      throw new ApplicationBrokerLifecycleValueFlowAttestationError(
        'application_broker_lifecycle_value_flow_read_security_detached',
        'lifecycle read security evidence does not consume every embedded attestation exactly once',
      );
    }
  }
  return proof;
}

function statement({ proof, createdAtMs, expiresAtMs }) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:broker-materialized-lifecycle-value-flow',
      digest: { sha256: proof.proofSha256 },
    }, {
      name: 'apc:client-flow-candidate',
      digest: { sha256: proof.candidateSha256 },
    }, {
      name: 'apc:operation-graph',
      digest: { sha256: proof.graphDigest },
    }, {
      name: 'apc:declared-lifecycle',
      digest: { sha256: proof.lifecycleDigest },
    }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-broker-lifecycle-value-flow-predicate.v1',
      status: 'signed_broker_materialized_lifecycle_value_flow',
      proof,
      proofSha256: proof.proofSha256,
      candidateSha256: proof.candidateSha256,
      graphDigest: proof.graphDigest,
      lifecycleDigest: proof.lifecycleDigest,
      bridgeStatementSha256: proof.bridgeStatementSha256,
      topologyBindingSha256: proof.topologyBindingSha256,
      valueFlowSemanticsSha256: proof.valueFlowSemanticsSha256,
      brokerOperationAttestationSha256s: proof.brokerOperationEvidence
        .map(item => item.attestationSha256).sort(),
      ...(proof.brokerReadSecurityEvidence === undefined ? {} : {
        brokerReadAttestationSha256s: proof.brokerReadSecurityEvidence
          .map(item => item.attestationSha256).sort(),
      }),
      createdAtMs,
      expiresAtMs,
      targetRequests: 0,
      authority: authorityBoundary(),
    },
  };
}

export function compileApplicationBrokerLifecycleValueFlowAttestation({
  proof: proofInput,
  coldCandidate,
  bridge,
  graph,
  lifecycle,
  brokerOperationValueFlowAttestations,
  brokerReadSecurityAttestations = [],
  signer,
  createdAtMs = Date.now(),
  expiresAtMs,
} = {}) {
  let proof;
  try {
    proof = validateClientFlowBrokerMaterializedLifecycleValueFlowProof(
      proofInput,
      {
        coldCandidate,
        bridge,
        graph,
        lifecycle,
        brokerOperationValueFlowAttestations,
        brokerReadSecurityAttestations,
        trustedKeyIds: [signer?.keyId],
        nowMs: createdAtMs,
      },
    );
  } catch (error) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      error.code ?? 'application_broker_lifecycle_value_flow_proof_invalid',
      `broker lifecycle value-flow proof is invalid: ${error.message}`,
    );
  }
  if (!signer?.keyId || !Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      'application_broker_lifecycle_value_flow_lifetime_invalid',
      'broker lifecycle value-flow signer or lifetime is invalid',
    );
  }
  const value = statement({ proof, createdAtMs, expiresAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value,
    signer,
  });
  const artifact = {
    schema: 'apc-application-broker-lifecycle-value-flow-attestation.v1',
    status: 'signed_broker_materialized_lifecycle_value_flow',
    proofSha256: proof.proofSha256,
    candidateSha256: proof.candidateSha256,
    graphDigest: proof.graphDigest,
    lifecycleDigest: proof.lifecycleDigest,
    envelope,
    attestationSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  validateApplicationBrokerLifecycleValueFlowAttestation(artifact, {
    trustedKeyIds: [signer.keyId],
    nowMs: createdAtMs,
  });
  return artifact;
}

export function validateApplicationBrokerLifecycleValueFlowAttestation(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
  candidateSha256 = null,
  graphDigest = null,
  lifecycleDigest = null,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'attestationSha256', 'authority', 'candidateSha256', 'envelope',
    'graphDigest', 'lifecycleDigest', 'proofSha256', 'schema', 'status',
    'targetRequests',
  ], 'broker lifecycle value-flow attestation');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      error.code ?? 'application_broker_lifecycle_value_flow_signature_invalid',
      `broker lifecycle signature is invalid: ${error.message}`,
    );
  }
  const statementValue = verified.value;
  exactKeys(statementValue, ['_type', 'predicate', 'predicateType', 'subject'],
    'broker lifecycle statement');
  const predicate = statementValue.predicate;
  const predicateKeys = [
    'authority', 'bridgeStatementSha256',
    'brokerOperationAttestationSha256s', 'candidateSha256', 'createdAtMs',
    'expiresAtMs', 'graphDigest', 'lifecycleDigest', 'proof', 'proofSha256',
    'schema', 'status', 'targetRequests', 'topologyBindingSha256',
    'valueFlowSemanticsSha256',
  ];
  if (predicate.brokerReadAttestationSha256s !== undefined) {
    predicateKeys.push('brokerReadAttestationSha256s');
  }
  exactKeys(predicate, predicateKeys, 'broker lifecycle predicate');
  const proof = validateSelfContainedProof(predicate.proof, trustedKeyIds);
  const expected = statement({
    proof,
    createdAtMs: predicate.createdAtMs,
    expiresAtMs: predicate.expiresAtMs,
  });
  if (value.schema
      !== 'apc-application-broker-lifecycle-value-flow-attestation.v1'
    || value.status !== 'signed_broker_materialized_lifecycle_value_flow'
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || statementValue._type !== STATEMENT_TYPE
    || statementValue.predicateType !== PREDICATE_TYPE
    || predicate.schema
      !== 'apc-application-broker-lifecycle-value-flow-predicate.v1'
    || predicate.status !== value.status
    || !Number.isSafeInteger(predicate.createdAtMs) || predicate.createdAtMs < 0
    || !Number.isSafeInteger(predicate.expiresAtMs)
    || predicate.expiresAtMs <= predicate.createdAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < predicate.createdAtMs
    || !allowExpired && nowMs > predicate.expiresAtMs
    || predicate.targetRequests !== 0
    || !sameJson(predicate.authority, authorityBoundary())
    || value.proofSha256 !== proof.proofSha256
    || value.candidateSha256 !== proof.candidateSha256
    || value.graphDigest !== proof.graphDigest
    || value.lifecycleDigest !== proof.lifecycleDigest
    || predicate.proofSha256 !== proof.proofSha256
    || predicate.candidateSha256 !== proof.candidateSha256
    || predicate.graphDigest !== proof.graphDigest
    || predicate.lifecycleDigest !== proof.lifecycleDigest
    || predicate.bridgeStatementSha256 !== proof.bridgeStatementSha256
    || predicate.topologyBindingSha256 !== proof.topologyBindingSha256
    || predicate.valueFlowSemanticsSha256 !== proof.valueFlowSemanticsSha256
    || candidateSha256 !== null && value.candidateSha256 !== candidateSha256
    || graphDigest !== null && value.graphDigest !== graphDigest
    || lifecycleDigest !== null && value.lifecycleDigest !== lifecycleDigest
    || value.attestationSha256 !== verified.payloadSha256
    || !sameJson(statementValue, expected)) {
    throw new ApplicationBrokerLifecycleValueFlowAttestationError(
      'application_broker_lifecycle_value_flow_attestation_invalid',
      'broker lifecycle attestation is stale, detached, expired, or authoritative',
    );
  }
  return {
    artifact: value,
    statement: statementValue,
    predicate,
    proof,
    signerKeyId: verified.keyId,
  };
}

export const applicationBrokerLifecycleValueFlowAttestationConstants =
  Object.freeze({ payloadType: PAYLOAD_TYPE, predicateType: PREDICATE_TYPE });
