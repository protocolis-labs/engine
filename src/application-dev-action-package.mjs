import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  lowerApplicationProtocolHypothesis,
  validateApplicationHypothesisLowering,
} from './application-hypothesis-lowering.mjs';
import { validateApplicationOperationRelationshipSet } from './application-operation-relationship.mjs';
import { validateDevActionManifest } from './dev-action-manifest.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_LIFETIME_MS = 24 * 60 * 60 * 1_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationDevActionPackageError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationDevActionPackageError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function canonicalEntryUrl(value, origin) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new ApplicationDevActionPackageError(
      'application_action_package_entry_invalid',
      'application action entry URL is invalid',
    );
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== origin
    || parsed.username || parsed.password || parsed.hash) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_entry_invalid',
      'application action entry URL must remain on the exact compiled origin',
    );
  }
  return parsed.href;
}

function typedArguments(input, names) {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || canonicalJson(Object.keys(input).sort()) !== canonicalJson(names)) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_arguments_invalid',
      'application action arguments must exactly satisfy the graph input contract',
    );
  }
  const output = {};
  for (const name of names) {
    const value = input[name];
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 4_096) {
      throw new ApplicationDevActionPackageError(
        'application_action_package_arguments_invalid',
        `application action argument ${name} must be a bounded string`,
      );
    }
    output[name] = value;
  }
  return output;
}

function boundedIntent(value) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > 2_048) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_intent_invalid',
      'application action intent must be a bounded nonempty string',
    );
  }
  return value;
}

function provisionSubset(lowering, relationships) {
  const policy = lowering.effectPolicy;
  const graph = lowering.graph;
  const settlement = lowering.settlement;
  const relationshipCandidate = relationships.candidates
    .find(candidate => candidate.id === policy?.relationshipId);
  const relationship = relationshipCandidate?.relationship;
  const effect = graph?.nodes?.find(node => node.id === settlement?.effectNodeId);
  const readback = graph?.nodes?.find(node => node.id === settlement?.readbackNodeId);
  if (lowering.status !== 'lowered'
    || policy?.schema !== 'apc-application-provider-effect-policy.v1'
    || policy.method !== 'POST' || policy.role !== 'provision'
    || effect?.role !== 'provision' || effect.method !== 'POST'
    || readback?.role !== 'readback' || readback.method !== 'GET'
    || relationship?.consumer?.method !== 'GET'
    || !relationship.consumer.declaredResponseStatuses.includes('404')
    || relationship.recoveryIndependentOfMutationResponse !== true
    || relationship.relationshipDigest !== policy.relationshipDigest
    || canonicalJson(policy.accountBinding) !== canonicalJson(graph.accountBinding)
    || policy.semantics?.automaticRedispatch !== false
    || policy.mutationResponseMaySettleEffect !== false) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_precondition_unproved',
      'D2 application packaging requires one request-recoverable POST, its exact GET readback, and a publisher-declared 404 precondition',
    );
  }
  return { policy, graph, settlement, relationship };
}

function absencePrecondition({ settlement, relationship }) {
  const core = {
    schema: 'apc-application-absence-precondition.v1',
    nodeId: settlement.readbackNodeId,
    method: 'GET',
    expectedStatus: 404,
    interpretation: 'same_account_current_representation_unavailable',
    protocolClaimDigest: relationship.consumer.protocolClaimDigest,
    relationshipDigest: relationship.relationshipDigest,
    descriptionUrl: relationship.source.descriptionUrl,
    descriptionSha256: relationship.source.descriptionSha256,
    httpSemantics: 'rfc9110-15.5.5',
    mutationDispatchesBeforeObservation: 0,
    dispatchAuthority: false,
  };
  return { ...core, preconditionDigest: sha256(canonicalJson(core)) };
}

export function compileApplicationDevActionPackage({
  hypothesisSet,
  operationRelationshipSet,
  lowering,
  securityPreflights = [],
  entryUrl,
  intent,
  arguments: suppliedArguments,
  expiresMs,
  trustedIdempotencyKeyIds,
  nowMs = Date.now(),
} = {}) {
  const relationships = validateApplicationOperationRelationshipSet(operationRelationshipSet, {
    hypothesisSet,
  });
  const checkedLowering = validateApplicationHypothesisLowering(lowering, {
    hypothesisSet,
    operationRelationshipSet: relationships,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  if (!Array.isArray(securityPreflights)) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_security_preflights_invalid',
      'application action security preflights must be an array',
    );
  }
  const checkedSecurityPreflights = JSON.parse(canonicalJson(securityPreflights));
  const reconstructedLowering = lowerApplicationProtocolHypothesis({
    hypothesisSet,
    candidateId: checkedLowering.candidateId,
    accountBinding: checkedLowering.graph?.accountBinding,
    argumentNames: checkedLowering.graph?.inputContract?.names,
    securityPreflights: checkedSecurityPreflights,
    effectPolicy: checkedLowering.effectPolicy,
    operationRelationshipSet: relationships,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  if (canonicalJson(reconstructedLowering) !== canonicalJson(checkedLowering)) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_lowering_evidence_detached',
      'application action lowering cannot be reproduced from its retained security preflight evidence',
    );
  }
  const { policy, graph, settlement, relationship } = provisionSubset(checkedLowering, relationships);
  const requiredSecurityCandidates = [policy.effectCandidateId, policy.readbackCandidateId]
    .filter(candidateId => hypothesisSet.candidates
      .find(candidate => candidate.id === candidateId)?.template?.headerSecurityIntent)
    .sort();
  const suppliedSecurityCandidates = checkedSecurityPreflights
    .map(preflight => preflight?.candidateId).sort();
  if (canonicalJson(requiredSecurityCandidates) !== canonicalJson(suppliedSecurityCandidates)) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_security_preflights_invalid',
      'application action package must retain exactly the effect and readback security preflights it used',
    );
  }
  const canonicalUrl = canonicalEntryUrl(entryUrl, graph.origin);
  const actionIntent = boundedIntent(intent);
  const args = typedArguments(suppliedArguments, graph.inputContract.names);
  if (!Number.isSafeInteger(expiresMs) || expiresMs <= nowMs
    || expiresMs - nowMs > MAX_LIFETIME_MS
    || expiresMs > policy.idempotencyProof.body.expiresMs) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_expiry_invalid',
      'application action package must expire while its signed idempotency proof remains current',
    );
  }
  const manifest = {
    schema: 'apc-dev-action-manifest.v2',
    target: {
      entryUrl: canonicalUrl,
      allowedOrigins: [graph.origin],
      account: JSON.parse(canonicalJson(graph.accountBinding)),
    },
    action: {
      tier: 'D2',
      intent: actionIntent,
      arguments: args,
      resource: { class: policy.resourceClass, maximumCardinality: 1 },
      semantics: {
        mode: 'idempotent_write',
        externalConsequence: true,
        financialValue: false,
        finality: 'temporary',
        declarationEvidenceSha256: policy.semantics.contractDigest,
      },
    },
    limits: { maximumMutationDispatches: 1, maximumEffects: 1 },
    evidence: {
      beforeReadback: true,
      afterReadback: true,
      independentReadback: true,
      exactStateEquality: false,
    },
    approval: { required: true, mode: 'exact_challenge' },
    expiresMs,
    idempotencyProof: JSON.parse(canonicalJson(policy.idempotencyProof)),
  };
  const validatedManifest = validateDevActionManifest(manifest, {
    nowMs,
    trustedKeyIds: trustedIdempotencyKeyIds,
  });
  const precondition = absencePrecondition({ settlement, relationship });
  const core = {
    schema: 'apc-application-dev-action-package.v1',
    status: 'ready_for_session_preflight',
    application: {
      hypothesisSet: JSON.parse(canonicalJson(hypothesisSet)),
      operationRelationshipSet: relationships,
      lowering: checkedLowering,
      securityPreflights: checkedSecurityPreflights,
    },
    invocation: { entryUrl: canonicalUrl, intent: actionIntent, arguments: args },
    manifest: validatedManifest.body,
    manifestDigest: validatedManifest.manifestDigest,
    precondition,
    execution: {
      kernel: 'verified-action-start-graph-job-v1',
      tier: 'D2',
      approval: 'exact_challenge',
      maximumMutationDispatches: 1,
      maximumEffects: 1,
      automaticRedispatch: false,
      mutationResponseMaySettleEffect: false,
      sessionRequired: true,
      dispatchAuthority: false,
    },
    dispatchAuthority: false,
  };
  return { ...core, packageDigest: sha256(canonicalJson(core)) };
}

export function validateApplicationDevActionPackage(input, {
  trustedIdempotencyKeyIds,
  nowMs = Date.now(),
} = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationDevActionPackageError('application_action_package_invalid', error.message);
  }
  exactKeys(value, [
    'application', 'dispatchAuthority', 'execution', 'invocation', 'manifest',
    'manifestDigest', 'packageDigest', 'precondition', 'schema', 'status',
  ], 'applicationActionPackage');
  exactKeys(value.application, [
    'hypothesisSet', 'lowering', 'operationRelationshipSet', 'securityPreflights',
  ], 'applicationActionPackage.application');
  exactKeys(value.invocation, ['arguments', 'entryUrl', 'intent'], 'applicationActionPackage.invocation');
  exactKeys(value.execution, [
    'approval', 'automaticRedispatch', 'dispatchAuthority', 'kernel', 'maximumEffects',
    'maximumMutationDispatches', 'mutationResponseMaySettleEffect', 'sessionRequired', 'tier',
  ], 'applicationActionPackage.execution');
  exactKeys(value.precondition, [
    'descriptionSha256', 'descriptionUrl', 'dispatchAuthority', 'expectedStatus',
    'httpSemantics', 'interpretation', 'method', 'mutationDispatchesBeforeObservation',
    'nodeId', 'preconditionDigest', 'protocolClaimDigest', 'relationshipDigest', 'schema',
  ], 'applicationActionPackage.precondition');
  if (value.schema !== 'apc-application-dev-action-package.v1'
    || value.status !== 'ready_for_session_preflight'
    || value.dispatchAuthority !== false || !SHA256_HEX.test(value.packageDigest ?? '')
    || !SHA256_HEX.test(value.manifestDigest ?? '')
    || value.execution.kernel !== 'verified-action-start-graph-job-v1'
    || value.execution.tier !== 'D2' || value.execution.approval !== 'exact_challenge'
    || value.execution.maximumMutationDispatches !== 1 || value.execution.maximumEffects !== 1
    || value.execution.automaticRedispatch !== false
    || value.execution.mutationResponseMaySettleEffect !== false
    || value.execution.sessionRequired !== true || value.execution.dispatchAuthority !== false
    || value.precondition.schema !== 'apc-application-absence-precondition.v1'
    || value.precondition.method !== 'GET' || value.precondition.expectedStatus !== 404
    || value.precondition.interpretation !== 'same_account_current_representation_unavailable'
    || value.precondition.httpSemantics !== 'rfc9110-15.5.5'
    || value.precondition.mutationDispatchesBeforeObservation !== 0
    || value.precondition.dispatchAuthority !== false
    || !SHA256_HEX.test(value.precondition.preconditionDigest ?? '')) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_invalid',
      'application action package envelope is invalid',
    );
  }
  const { preconditionDigest, ...preconditionCore } = value.precondition;
  if (preconditionDigest !== sha256(canonicalJson(preconditionCore))) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_precondition_invalid',
      'application action precondition digest is invalid',
    );
  }
  const reconstructed = compileApplicationDevActionPackage({
    hypothesisSet: value.application.hypothesisSet,
    operationRelationshipSet: value.application.operationRelationshipSet,
    lowering: value.application.lowering,
    securityPreflights: value.application.securityPreflights,
    entryUrl: value.invocation.entryUrl,
    intent: value.invocation.intent,
    arguments: value.invocation.arguments,
    expiresMs: value.manifest?.expiresMs,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  if (canonicalJson(reconstructed) !== canonicalJson(value)) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_noncanonical',
      'application action package is detached from its compiler inputs',
    );
  }
  return value;
}

export function validateApplicationDevActionPackageForRecovery(input, {
  trustedIdempotencyKeyIds,
} = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationDevActionPackageError('application_action_package_invalid', error.message);
  }
  const expiresMs = value?.manifest?.expiresMs;
  const issuedAtMs = value?.application?.lowering?.effectPolicy
    ?.idempotencyProof?.body?.issuedAtMs;
  if (!Number.isSafeInteger(expiresMs) || !Number.isSafeInteger(issuedAtMs)) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_recovery_time_invalid',
      'application action recovery package lacks its signed historical validity window',
    );
  }
  const historicalValidationMs = Math.max(issuedAtMs, expiresMs - MAX_LIFETIME_MS);
  if (historicalValidationMs >= expiresMs) {
    throw new ApplicationDevActionPackageError(
      'application_action_package_recovery_time_invalid',
      'application action recovery package has no valid historical instant',
    );
  }
  return validateApplicationDevActionPackage(value, {
    trustedIdempotencyKeyIds,
    nowMs: historicalValidationMs,
  });
}
