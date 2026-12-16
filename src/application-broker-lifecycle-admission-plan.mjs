import { createHash } from 'node:crypto';

import {
  compileApplicationBrokerLifecycleOperationErasureReconciliation,
} from './application-broker-operation-erasure.mjs';
import {
  compileApplicationBrokerLifecycleReadSecurityAttestation,
  validateApplicationBrokerLifecycleReadSecurityAttestation,
} from './application-broker-lifecycle-read-security.mjs';
import {
  compileApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  compileApplicationBrokerLifecycleValueFlowAttestation,
  validateApplicationBrokerLifecycleValueFlowAttestation,
} from './application-broker-lifecycle-value-flow-attestation.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileClientFlowLifecycleAdmissionBridge,
  validateClientFlowLifecycleEvidenceBridge,
} from './client-flow-lifecycle-evidence-bridge.mjs';
import {
  compileClientFlowBrokerErasedOperationValueFlowProof,
  compileClientFlowBrokerMaterializedLifecycleValueFlowProof,
  validateClientFlowBrokerMaterializedLifecycleValueFlowProof,
} from './client-flow-lifecycle-value-flow.mjs';
import { validateClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import {
  materializeOperationGraphActionRequest,
} from './operation-graph-action-lowering.mjs';
import {
  compilePublicOmitFetchContractReconciliation,
} from './public-omit-fetch-reconciliation.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationBrokerLifecycleAdmissionPlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationBrokerLifecycleAdmissionPlanError';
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

function clone(value, field = 'lifecycle admission plan') {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_plan_invalid',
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
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_plan_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    admissionAuthority: false,
    materializationAuthority: false,
    approvalAuthority: false,
    applyAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function effectAdmission(attestation) {
  if (!attestation?.artifact || !attestation?.proof) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_effect_invalid',
      'effect admission requires one checked operation attestation',
    );
  }
  const checked = attestation;
  const reconciliation = checked.proof.reconciliation;
  const erasure = reconciliation.erasureProof;
  return {
    phaseIndex: reconciliation.phaseIndex,
    phaseRole: reconciliation.phaseRole,
    graphNodeId: reconciliation.graphNodeId,
    operationId: reconciliation.operationId,
    operationProjectionSha256: reconciliation.operationProjectionSha256,
    programSha256: reconciliation.programSha256,
    attestationSha256: checked.artifact.attestationSha256,
    reconciliationSha256: reconciliation.reconciliationSha256,
    compilerLineageSha256: reconciliation.compilerLineageSha256,
    erasureProofSha256: reconciliation.erasureProofSha256,
    argumentDigest: erasure.invocationArgumentsSha256,
    method: erasure.method,
    targetUrlSha256: erasure.targetUrlSha256,
    bodySha256: erasure.bodySha256,
    bodyBytes: erasure.bodyBytes,
    requestDigest: erasure.requestDigest,
  };
}

function effectOperationIds(operationBindings, lifecycle) {
  if (!Array.isArray(operationBindings)) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_binding_invalid',
      'lifecycle admission requires exact operation bindings',
    );
  }
  return lifecycle.phases.map(phase => {
    const matches = operationBindings.filter(binding => (
      binding?.phaseIndex === phase.index
      && binding?.mappingKind === 'effect'
      && binding?.graphNodeId === phase.effectNodeId
      && typeof binding?.operationId === 'string'
    ));
    if (matches.length !== 1) {
      throw new ApplicationBrokerLifecycleAdmissionPlanError(
        'application_broker_lifecycle_admission_binding_invalid',
        `phase ${phase.index} does not have one exact effect operation binding`,
      );
    }
    return matches[0].operationId;
  });
}

function lifecycleReadBindings(operationBindings, lifecycle, coldCandidate) {
  const reads = [];
  for (const phase of lifecycle.phases) {
    for (const mappingKind of ['guard', 'readback']) {
      const graphNodeId = mappingKind === 'guard'
        ? phase.guard.nodeId : phase.readbackNodeId;
      const matches = operationBindings.filter(binding => (
        binding?.phaseIndex === phase.index
          && binding?.mappingKind === mappingKind
          && binding?.graphNodeId === graphNodeId
          && typeof binding?.operationId === 'string'
      ));
      if (matches.length !== 1) {
        throw new ApplicationBrokerLifecycleAdmissionPlanError(
          'application_broker_lifecycle_admission_binding_invalid',
          `phase ${phase.index} does not have one exact ${mappingKind} operation binding`,
        );
      }
      const programs = coldCandidate.protocolPrograms.flatMap(program => (
        program.aliases
          .filter(alias => alias.operationId === matches[0].operationId)
          .map(alias => ({ alias, program }))
      ));
      if (programs.length !== 1) {
        throw new ApplicationBrokerLifecycleAdmissionPlanError(
          'application_broker_lifecycle_admission_binding_invalid',
          `phase ${phase.index} ${mappingKind} has no exact cold protocol program`,
        );
      }
      if (compilePublicOmitFetchContractReconciliation(programs[0].program) === null) {
        reads.push({
          phaseIndex: phase.index,
          mappingKind,
          operationId: matches[0].operationId,
        });
      }
    }
  }
  return reads;
}

function readSecurityAdmission(checked) {
  const reconciliation = checked.reconciliation;
  return {
    phaseIndex: reconciliation.phaseIndex,
    phaseRole: reconciliation.phaseRole,
    mappingKind: reconciliation.mappingKind,
    graphNodeId: reconciliation.graphNodeId,
    operationId: reconciliation.operationId,
    operationProjectionSha256: reconciliation.operationProjectionSha256,
    programSha256: reconciliation.programSha256,
    attestationSha256: checked.artifact.attestationSha256,
    reconciliationSha256: checked.statement.reconciliationSha256,
    compilerLineageSha256: reconciliation.compilerLineageSha256,
    erasureProofSha256: reconciliation.erasureProofSha256,
    argumentDigest: reconciliation.argumentDigest,
    method: reconciliation.method,
    credentialsMode: reconciliation.credentialsMode,
    fetchContractSha256: reconciliation.fetchContractSha256,
    securityIntentSha256: reconciliation.securityIntentSha256,
    ambientTransportProofSha256: reconciliation.ambientTransportProofSha256,
    publicHeaderTreeSha256: reconciliation.publicHeaderTreeSha256,
  };
}

function assertMaterializedEffect(reconciliation, graph, runtimeArguments) {
  const erasure = reconciliation.erasureProof;
  let request;
  try {
    request = materializeOperationGraphActionRequest(graph, {
      nodeId: reconciliation.graphNodeId,
      arguments: runtimeArguments,
    });
  } catch (error) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      error.code === 'operation_graph_response_missing'
        ? 'application_broker_lifecycle_admission_effect_response_open'
        : error.code ?? 'application_broker_lifecycle_admission_effect_invalid',
      `effect request is not statically closed: ${error.message}`,
    );
  }
  if (request.method !== erasure.method
    || sha256(request.url) !== erasure.targetUrlSha256
    || request.bodySha256 !== erasure.bodySha256
    || request.bodyBytes !== erasure.bodyBytes
    || request.requestDigest !== erasure.requestDigest
    || sha256(productJson(runtimeArguments))
      !== erasure.invocationArgumentsSha256) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_effect_detached',
      'locally materialized effect differs from its signed D1b erasure request',
    );
  }
  return request;
}

function checkedTopology(coldInput, graphInput, lifecycleInput) {
  let coldCandidate;
  let graph;
  let lifecycle;
  try {
    coldCandidate = validateClientFlowAdapterCandidate(coldInput);
    graph = validateOperationGraph(graphInput);
    lifecycle = validateDeclaredPhaseLifecycle(graph, lifecycleInput);
  } catch (error) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      error.code ?? 'application_broker_lifecycle_admission_topology_invalid',
      `lifecycle admission topology is invalid: ${error.message}`,
    );
  }
  return { coldCandidate, graph, lifecycle };
}

export function compileApplicationBrokerLifecycleAdmissionPlan({
  coldCandidate: coldInput,
  graph: graphInput,
  lifecycle: lifecycleInput,
  operationBindings,
  arguments: runtimeArguments = {},
  signer,
  createdAtMs = Date.now(),
  expiresAtMs = createdAtMs + 15 * 60_000,
} = {}) {
  const { coldCandidate, graph, lifecycle } = checkedTopology(
    coldInput,
    graphInput,
    lifecycleInput,
  );
  if (!signer?.keyId || !Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_lifetime_invalid',
      'lifecycle admission signer or lifetime is invalid',
    );
  }
  const operationIds = effectOperationIds(operationBindings, lifecycle);
  const operationAttestations = [];
  const effectAdmissions = [];
  for (const phase of lifecycle.phases) {
    let reconciliation;
    let operationProof;
    let operationAttestation;
    try {
      reconciliation =
        compileApplicationBrokerLifecycleOperationErasureReconciliation({
          coldCandidate,
          graph,
          lifecycle,
          phaseIndex: phase.index,
          operationId: operationIds[phase.index],
          arguments: runtimeArguments,
          signer,
        });
      operationProof = compileClientFlowBrokerErasedOperationValueFlowProof({
        coldCandidate,
        graph,
        reconciliation,
        trustedKeyIds: [signer.keyId],
      });
      operationAttestation =
        compileApplicationBrokerOperationValueFlowAttestation({
          proof: operationProof,
          coldCandidate,
          graph,
          signer,
          createdAtMs,
          expiresAtMs,
        });
    } catch (error) {
      throw new ApplicationBrokerLifecycleAdmissionPlanError(
        error.code ?? 'application_broker_lifecycle_admission_effect_invalid',
        `phase ${phase.index} D1b admission failed: ${error.message}`,
      );
    }
    assertMaterializedEffect(reconciliation, graph, runtimeArguments);
    const checkedOperation = {
      artifact: operationAttestation,
      proof: operationProof,
    };
    operationAttestations.push(operationAttestation);
    effectAdmissions.push(effectAdmission(checkedOperation));
  }
  const argumentDigest = sha256(productJson(runtimeArguments));
  const readSecurityAttestations = [];
  const readSecurityAdmissions = [];
  for (const binding of lifecycleReadBindings(
    operationBindings,
    lifecycle,
    coldCandidate,
  )) {
    let artifact;
    let checked;
    try {
      artifact = compileApplicationBrokerLifecycleReadSecurityAttestation({
        coldCandidate,
        graph,
        lifecycle,
        ...binding,
        argumentDigest,
        signer,
        createdAtMs,
        expiresAtMs,
      });
      checked = validateApplicationBrokerLifecycleReadSecurityAttestation(
        artifact,
        {
          coldCandidate,
          graph,
          lifecycle,
          argumentDigest,
          trustedKeyIds: [signer.keyId],
          nowMs: createdAtMs,
        },
      );
    } catch (error) {
      throw new ApplicationBrokerLifecycleAdmissionPlanError(
        error.code ?? 'application_broker_lifecycle_admission_read_security_invalid',
        `phase ${binding.phaseIndex} ${binding.mappingKind} D1r admission failed: ${error.message}`,
      );
    }
    readSecurityAttestations.push(artifact);
    readSecurityAdmissions.push(readSecurityAdmission(checked));
  }
  let admissionBridge;
  let lifecycleProof;
  let lifecycleValueFlowAttestation;
  try {
    admissionBridge = compileClientFlowLifecycleAdmissionBridge({
      coldCandidate,
      graph,
      lifecycle,
      operationBindings,
      argumentDigest,
      effectAdmissions,
      readSecurityAdmissions,
      signer,
    });
    lifecycleProof =
      compileClientFlowBrokerMaterializedLifecycleValueFlowProof({
        coldCandidate,
        bridge: admissionBridge,
        graph,
        lifecycle,
        brokerOperationValueFlowAttestations: operationAttestations,
        brokerReadSecurityAttestations: readSecurityAttestations,
        trustedKeyIds: [signer.keyId],
        nowMs: createdAtMs,
      });
    lifecycleValueFlowAttestation =
      compileApplicationBrokerLifecycleValueFlowAttestation({
        proof: lifecycleProof,
        coldCandidate,
        bridge: admissionBridge,
        graph,
        lifecycle,
        brokerOperationValueFlowAttestations: operationAttestations,
        brokerReadSecurityAttestations: readSecurityAttestations,
        signer,
        createdAtMs,
        expiresAtMs,
      });
  } catch (error) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      error.code ?? 'application_broker_lifecycle_admission_value_flow_invalid',
      `lifecycle admission value-flow compilation failed: ${error.message}`,
    );
  }
  const core = {
    schema: 'apc-application-broker-lifecycle-admission-plan.v1',
    status: 'signed_zero_mutation_lifecycle_plan',
    candidateSha256: coldCandidate.candidateSha256,
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    argumentDigest,
    bridgeStatementSha256: admissionBridge.body.bridgeStatementSha256,
    lifecycleValueFlowAttestationSha256:
      lifecycleValueFlowAttestation.attestationSha256,
    admissionBridge,
    lifecycleValueFlowAttestation,
    createdAtMs,
    expiresAtMs,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const plan = {
    ...core,
    planSha256: sha256(
      `APC-APPLICATION-BROKER-LIFECYCLE-ADMISSION-PLAN-V1\0${productJson(core)}`,
    ),
  };
  return validateApplicationBrokerLifecycleAdmissionPlan(plan, {
    coldCandidate,
    graph,
    lifecycle,
    arguments: runtimeArguments,
    trustedKeyIds: [signer.keyId],
    nowMs: createdAtMs,
  }).plan;
}

export function validateApplicationBrokerLifecycleAdmissionPlan(input, {
  coldCandidate: coldInput,
  graph: graphInput,
  lifecycle: lifecycleInput,
  arguments: runtimeArguments = null,
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'admissionBridge', 'argumentDigest', 'authority', 'bridgeStatementSha256',
    'candidateSha256', 'createdAtMs', 'expiresAtMs', 'graphDigest',
    'lifecycleDigest', 'lifecycleValueFlowAttestation',
    'lifecycleValueFlowAttestationSha256', 'planSha256', 'schema', 'status',
    'targetRequests',
  ], 'lifecycle admission plan');
  const { coldCandidate, graph, lifecycle } = checkedTopology(
    coldInput,
    graphInput,
    lifecycleInput,
  );
  let bridge;
  let lifecycleAttestation;
  let proof;
  try {
    bridge = validateClientFlowLifecycleEvidenceBridge(value.admissionBridge, {
      trustedKeyIds,
    });
    lifecycleAttestation =
      validateApplicationBrokerLifecycleValueFlowAttestation(
        value.lifecycleValueFlowAttestation,
        {
          trustedKeyIds,
          nowMs,
          allowExpired,
          candidateSha256: coldCandidate.candidateSha256,
          graphDigest: graph.graphDigest,
          lifecycleDigest: lifecycle.lifecycleDigest,
        },
      );
    proof = validateClientFlowBrokerMaterializedLifecycleValueFlowProof(
      lifecycleAttestation.proof,
      {
        coldCandidate,
        bridge,
        graph,
        lifecycle,
        brokerOperationValueFlowAttestations:
          lifecycleAttestation.proof.brokerOperationValueFlowAttestations,
        brokerReadSecurityAttestations:
          lifecycleAttestation.proof.brokerReadSecurityAttestations ?? [],
        trustedKeyIds,
        nowMs,
      },
    );
  } catch (error) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      error.code ?? 'application_broker_lifecycle_admission_plan_invalid',
      `lifecycle admission proof is invalid: ${error.message}`,
    );
  }
  const admission = bridge.body.subject.admission;
  const core = clone(value);
  delete core.planSha256;
  if (value.schema !== 'apc-application-broker-lifecycle-admission-plan.v1'
    || value.status !== 'signed_zero_mutation_lifecycle_plan'
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || !Number.isSafeInteger(value.createdAtMs) || value.createdAtMs < 0
    || !Number.isSafeInteger(value.expiresAtMs)
    || value.expiresAtMs <= value.createdAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < value.createdAtMs
    || !allowExpired && nowMs > value.expiresAtMs
    || [
      value.argumentDigest, value.bridgeStatementSha256,
      value.candidateSha256, value.graphDigest, value.lifecycleDigest,
      value.lifecycleValueFlowAttestationSha256, value.planSha256,
    ].some(digest => !SHA256_HEX.test(digest ?? ''))
    || value.candidateSha256 !== coldCandidate.candidateSha256
    || value.graphDigest !== graph.graphDigest
    || value.lifecycleDigest !== lifecycle.lifecycleDigest
    || value.argumentDigest !== admission.argumentDigest
    || value.bridgeStatementSha256 !== bridge.body.bridgeStatementSha256
    || value.lifecycleValueFlowAttestationSha256
      !== lifecycleAttestation.artifact.attestationSha256
    || value.createdAtMs !== lifecycleAttestation.predicate.createdAtMs
    || value.expiresAtMs !== lifecycleAttestation.predicate.expiresAtMs
    || proof.bridgeStatementSha256 !== value.bridgeStatementSha256
    || value.planSha256 !== sha256(
      `APC-APPLICATION-BROKER-LIFECYCLE-ADMISSION-PLAN-V1\0${productJson(core)}`,
    )) {
    throw new ApplicationBrokerLifecycleAdmissionPlanError(
      'application_broker_lifecycle_admission_plan_invalid',
      'lifecycle admission plan is stale, detached, expired, or authoritative',
    );
  }
  if (runtimeArguments !== null) {
    if (sha256(productJson(runtimeArguments)) !== value.argumentDigest) {
      throw new ApplicationBrokerLifecycleAdmissionPlanError(
        'application_broker_lifecycle_admission_arguments_mismatch',
        'runtime arguments differ from the zero-mutation admission plan',
      );
    }
    for (const effect of admission.effectAdmissions) {
      let request;
      try {
        request = materializeOperationGraphActionRequest(graph, {
          nodeId: effect.graphNodeId,
          arguments: runtimeArguments,
        });
      } catch (error) {
        throw new ApplicationBrokerLifecycleAdmissionPlanError(
          error.code === 'operation_graph_response_missing'
            ? 'application_broker_lifecycle_admission_effect_response_open'
            : error.code
              ?? 'application_broker_lifecycle_admission_effect_invalid',
          `fresh effect materialization failed: ${error.message}`,
        );
      }
      if (request.method !== effect.method
        || sha256(request.url) !== effect.targetUrlSha256
        || request.bodySha256 !== effect.bodySha256
        || request.bodyBytes !== effect.bodyBytes
        || request.requestDigest !== effect.requestDigest) {
        throw new ApplicationBrokerLifecycleAdmissionPlanError(
          'application_broker_lifecycle_admission_effect_detached',
          'freshly materialized effect differs from its admission commitment',
        );
      }
    }
  }
  return {
    plan: value,
    bridge,
    lifecycleAttestation,
    proof,
    signerKeyId: lifecycleAttestation.signerKeyId,
  };
}

export const applicationBrokerLifecycleAdmissionPlanConstants = Object.freeze({
  schema: 'apc-application-broker-lifecycle-admission-plan.v1',
  status: 'signed_zero_mutation_lifecycle_plan',
});
