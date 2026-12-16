import path from 'node:path';

import {
  compileApplicationBrokerOperationErasureReconciliation,
} from './application-broker-operation-erasure.mjs';
import {
  compileApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  AuthenticatedDeploymentForgeInputStore,
} from './authenticated-deployment-forge-input.mjs';
import {
  authenticatedDeploymentAccountBindingSha256,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  compileApplicationSecurityCompilerLineage,
} from './application-security-split-join.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileClientFlowBrokerErasedOperationValueFlowProof,
} from './client-flow-lifecycle-value-flow.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;

export class ApplicationSecurityForgeConsumerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecurityForgeConsumerError';
    this.code = code;
  }
}

function canonicalOrigin(value, field) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new ApplicationSecurityForgeConsumerError(
      'application_security_forge_origin_invalid',
      `${field} is not a valid application origin`,
    );
  }
  if (url.origin !== value) {
    throw new ApplicationSecurityForgeConsumerError(
      'application_security_forge_origin_invalid',
      `${field} is not a canonical application origin`,
    );
  }
  return value;
}

export async function consumeApplicationSecurityForgeInput({
  storeRoot,
  inputId,
  applicationPackage,
  targetUrl,
  accountBinding,
  signer,
  trustedIdempotencyKeyIds = [signer?.keyId].filter(Boolean),
  nowMs = Date.now(),
} = {}) {
  if (!SHA256_HEX.test(inputId ?? '') || !signer?.keyId
    || typeof storeRoot !== 'string' || !path.isAbsolute(storeRoot)
    || !Array.isArray(trustedIdempotencyKeyIds)
    || trustedIdempotencyKeyIds.length < 1
    || !Number.isSafeInteger(nowMs) || nowMs < 0
    || !applicationPackage || typeof applicationPackage !== 'object'
    || !accountBinding || typeof accountBinding !== 'object') {
    throw new ApplicationSecurityForgeConsumerError(
      'application_security_forge_input_invalid',
      'application security forge input reference or binding context is invalid',
    );
  }
  const trustedKeyIds = [signer.keyId];
  const forgeInput = await new AuthenticatedDeploymentForgeInputStore(storeRoot, {
    access: 'existing-read-only',
  }).get(
    inputId,
    { trustedKeyIds, nowMs },
  );
  const targetOrigin = new URL(targetUrl).origin;
  const packageOrigin = new URL(applicationPackage.invocation.entryUrl).origin;
  const graphOrigin = canonicalOrigin(
    applicationPackage.application.lowering.graph.origin,
    'application package graph origin',
  );
  const sourceWitness = validateAuthenticatedDeploymentWitness(
    forgeInput.body.provenance.witness,
    { trustedKeyIds, nowMs },
  );
  const currentAccountBindingSha256 =
    authenticatedDeploymentAccountBindingSha256(accountBinding);
  if (forgeInput.body.applicationOrigin !== targetOrigin
    || packageOrigin !== targetOrigin || graphOrigin !== targetOrigin
    || sourceWitness.statement.predicate.accountBindingSha256
      !== currentAccountBindingSha256
    || canonicalJson(applicationPackage.application.lowering.graph.accountBinding)
      !== canonicalJson(accountBinding)) {
    throw new ApplicationSecurityForgeConsumerError(
      'application_security_forge_invocation_mismatch',
      'forge evidence, package, broker account, and target do not describe one invocation',
    );
  }
  const payload = forgeInput.body.payload;
  let compilerLineage;
  try {
    compilerLineage = compileApplicationSecurityCompilerLineage({
      coldCandidate: payload.candidate,
      artifacts: payload.artifacts,
      result: payload.result,
      seed: payload.seed,
      applicationPackage,
      signer,
      trustedIdempotencyKeyIds,
      nowMs,
    });
  } catch (error) {
    throw new ApplicationSecurityForgeConsumerError(
      typeof error?.code === 'string' && error.code.startsWith('application_security_')
        ? error.code
        : 'application_security_compiler_lineage_mismatch',
      'forge evidence does not reproduce the exact signed application package',
    );
  }
  let brokerOperationErasureReconciliation = null;
  let brokerOperationValueFlowProof = null;
  let brokerOperationValueFlowAttestation = null;
  if (compilerLineage.erasureProof.schema
      === 'apc-application-security-erasure-proof.v2') {
    try {
      brokerOperationErasureReconciliation =
        compileApplicationBrokerOperationErasureReconciliation({
          coldCandidate: payload.candidate,
          graph: applicationPackage.application.lowering.graph,
          compilerLineage: compilerLineage.artifact,
          erasureProof: compilerLineage.erasureProof,
          trustedKeyIds,
        });
      brokerOperationValueFlowProof =
        compileClientFlowBrokerErasedOperationValueFlowProof({
          coldCandidate: payload.candidate,
          graph: applicationPackage.application.lowering.graph,
          reconciliation: brokerOperationErasureReconciliation,
          trustedKeyIds,
        });
      brokerOperationValueFlowAttestation =
        compileApplicationBrokerOperationValueFlowAttestation({
          proof: brokerOperationValueFlowProof,
          coldCandidate: payload.candidate,
          graph: applicationPackage.application.lowering.graph,
          signer,
          createdAtMs: nowMs,
          expiresAtMs: forgeInput.body.expiresAtMs,
        });
    } catch (error) {
      throw new ApplicationSecurityForgeConsumerError(
        typeof error?.code === 'string'
          ? error.code : 'application_security_broker_value_flow_mismatch',
        'forge evidence does not close broker-erased typed request value flow',
      );
    }
  }
  return {
    schema: 'apc-application-security-forge-consumption.v1',
    status: 'compiler_lineage_reconciled',
    forgeInputId: forgeInput.body.inputId,
    applicationOrigin: targetOrigin,
    artifactSetSha256: forgeInput.body.artifactSetSha256,
    candidateSha256: forgeInput.body.candidateSha256,
    sourceAccountBindingSha256:
      sourceWitness.statement.predicate.accountBindingSha256,
    expiresAtMs: forgeInput.body.expiresAtMs,
    compilerLineage,
    brokerOperationErasureReconciliation,
    brokerOperationValueFlowProof,
    brokerOperationValueFlowAttestation,
    targetRequests: 0,
    dispatchAuthority: false,
  };
}
