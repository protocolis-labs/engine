import { createHash } from 'node:crypto';

import {
  validateApplicationAmbientSessionTransportProof,
} from './application-ambient-session-transport.mjs';
import {
  validateApplicationHeaderSecurityIntent,
} from './application-header-security-intent.mjs';
import { materializeApplicationUrl } from './application-url-bindings.mjs';
import {
  authenticatedDeploymentAccountBindingSha256,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  validateAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateAuthenticatedClientFlowLifecycleMotifSet,
} from './client-flow-lifecycle-motif.mjs';
import {
  signCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { compileExactReadCapability } from './exact-read-capability.mjs';
import { publicRequestHeadersAreAuthorityFree } from './public-request-authority.mjs';
import {
  ClientFlowLifecycleBaselineError,
  clientFlowLifecycleBaselineAuthorityBoundary,
  clientFlowLifecycleBaselineConstants,
  fingerprintClientFlowLifecycleOutcome,
  validateAuthenticatedClientFlowLifecycleBaselineReceipt,
} from './client-flow-lifecycle-baseline-evidence.mjs';

export {
  ClientFlowLifecycleBaselineError,
  clientFlowLifecycleBaselineConstants,
  compileClientFlowLifecycleBaselineEvidence,
  fingerprintClientFlowLifecycleOutcome,
  validateAuthenticatedClientFlowLifecycleBaselineReceipt,
  validateClientFlowLifecycleBaselineEvidence,
} from './client-flow-lifecycle-baseline-evidence.mjs';

const PAYLOAD_TYPE = clientFlowLifecycleBaselineConstants.payloadType;
const ABSENCE_BASELINE_STATUS = new Set(
  clientFlowLifecycleBaselineConstants.acceptedBaselineStatuses,
);
const sha256 = value => createHash('sha256').update(value).digest('hex');

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 64 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function selectedCandidate(motifSet) {
  if (motifSet.status !== 'selected_with_obligations'
    || typeof motifSet.selection.candidateId !== 'string') {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_motif_unselected',
      'baseline observation requires one deterministically selected motif',
    );
  }
  const candidate = motifSet.candidates.find(item =>
    item.candidateId === motifSet.selection.candidateId);
  if (!candidate || candidate.baselineProbe?.observationRequired !== true
    || candidate.baselineProbe.dispatchAuthority !== false
    || candidate.baselineProbe.lifecycleAuthority !== false) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_probe_invalid',
      'selected motif does not contain one non-authoritative baseline probe',
    );
  }
  return candidate;
}

function baselineStatuses(candidate) {
  const outcomes = candidate.baselineProbe.declaredCandidateOutcomes;
  const standard = candidate.baselineProbe.standardCandidateStatuses ?? [];
  const statuses = [...new Set([
    ...outcomes.map(outcome => outcome.status),
    ...standard,
  ])]
    .sort((left, right) => left - right);
  if (statuses.length < 1
    || statuses.some(status => !ABSENCE_BASELINE_STATUS.has(status))) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_outcome_unsupported',
      'baseline candidates must be explicit 404 or 410 absence-shaped outcomes',
    );
  }
  return statuses;
}

function literalHeaders(operation) {
  const template = operation.requestTemplate;
  if (template?.transportClosure !== 'proved'
    || !Array.isArray(template.unresolvedProofObligations)
    || template.unresolvedProofObligations.length !== 0
    || template.body !== null || template.bodyEncoding !== null
    || template.headers?.kind !== 'object'
    || !Array.isArray(template.headers.fields)) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_request_open',
      'baseline read requires one closed bodyless request template',
    );
  }
  const headers = {};
  for (const field of template.headers.fields) {
    const name = String(field?.key ?? '').toLowerCase();
    if (Object.hasOwn(headers, name) || field?.value?.kind !== 'literal'
      || typeof field.value.value !== 'string') {
      throw new ClientFlowLifecycleBaselineError(
        'client_flow_lifecycle_baseline_headers_open',
        'baseline read headers are dynamic, duplicate, or malformed',
      );
    }
    headers[name] = field.value.value;
  }
  const canonical = Object.fromEntries(Object.entries(headers)
    .sort(([left], [right]) => left.localeCompare(right)));
  if (!publicRequestHeadersAreAuthorityFree(canonical)) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_headers_authoritative',
      'baseline read contains an unclassified or authority-bearing public header',
    );
  }
  return canonical;
}

function sourceReadOperation(forgeInput, candidate) {
  const operations = forgeInput.body.payload.result.operations.filter(operation =>
    operation.id === candidate.operations.readback.operationId);
  if (operations.length !== 1) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_operation_missing',
      'selected baseline read is not exact-one in the current cold result',
    );
  }
  const operation = operations[0];
  let ambient;
  let intent;
  try {
    ambient = validateApplicationAmbientSessionTransportProof(
      operation.ambientSessionTransportProof,
      { operation },
    );
    intent = validateApplicationHeaderSecurityIntent(operation.headerSecurityIntent);
  } catch (error) {
    throw new ClientFlowLifecycleBaselineError(
      error.code ?? 'client_flow_lifecycle_baseline_security_invalid',
      `baseline read security is invalid: ${error.message}`,
    );
  }
  const recipes = intent.intents.filter(item =>
    item.kind === 'ambient_session_cookie_transport');
  if (operation.method !== 'GET' || operation.effectClass !== 'read'
    || operation.destinationProof?.status !== 'proved'
    || operation.destinationProof.targetOrigin !== forgeInput.body.applicationOrigin
    || operation.securityMode !== 'opaque-session'
    || !['same-origin', 'include'].includes(ambient.fetchContract.credentialsMode)
    || recipes.length !== 1
    || recipes[0].credentialsMode !== ambient.fetchContract.credentialsMode
    || recipes[0].transportProofSha256 !== ambient.proofSha256
    || intent.operationId !== operation.id) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_security_detached',
      'baseline read is not one exact current same-origin authenticated operation',
    );
  }
  return { operation, ambient, intent };
}

function materializedRequest(operation, suppliedArguments) {
  let url;
  try {
    url = materializeApplicationUrl({
      urlTemplate: operation.urlTemplate,
      urlBindings: operation.urlBindings ?? [],
      arguments: suppliedArguments,
    });
  } catch (error) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_arguments_invalid',
      `baseline URL arguments are invalid: ${error.message}`,
    );
  }
  const headers = literalHeaders(operation);
  if (!url) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_arguments_unresolved',
      'baseline read URL has unresolved typed arguments',
    );
  }
  const core = {
    nodeId: operation.id,
    method: 'GET',
    url,
    headers,
    bodySha256: sha256(Buffer.alloc(0)),
    bodyBytes: 0,
  };
  return {
    operationId: operation.id,
    method: 'GET',
    url,
    headers,
    body: null,
    bodySha256: core.bodySha256,
    bodyBytes: 0,
    requestDigest: sha256(productJson(core)),
  };
}

function observedOutcome(execution, candidate) {
  const fingerprint = fingerprintClientFlowLifecycleOutcome({
    status: execution.responseStatus,
    body: execution.responseBody,
    headers: execution.responseHeaders,
  });
  if (fingerprint.bodySha256 !== execution.responseSha256
    || fingerprint.decodedBytes !== execution.responseBytes) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_response_detached',
      'baseline response fingerprint differs from verified-read evidence',
    );
  }
  const declared = candidate.baselineProbe.declaredCandidateOutcomes
    .filter(outcome => outcome.status === execution.responseStatus);
  const declaredRepresentations = [...new Set(declared.map(outcome =>
    outcome.representation))].sort();
  const declarationDisposition = declaredRepresentations.includes(
    fingerprint.observedRepresentation,
  )
    ? 'matched_current_declaration'
    : 'live_representation_quarantines_weaker_declaration';
  return {
    ...fingerprint,
    declaredRepresentations,
    declarationDisposition,
  };
}

function checkedSession(session, forgeInput, trustedKeyIds, nowMs) {
  const witness = validateAuthenticatedDeploymentWitness(
    forgeInput.body.provenance.witness,
    { trustedKeyIds, nowMs },
  );
  if (!session || typeof session.dispatch !== 'function'
    || typeof session.sessionScopeId !== 'string'
    || session.sessionScopeId.length < 16 || !session.accountBinding
    || session.origin !== forgeInput.body.applicationOrigin || session.closed === true) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_session_invalid',
      'baseline observation requires the current broker-owned application session',
    );
  }
  const accountBindingSha256 = authenticatedDeploymentAccountBindingSha256(
    session.accountBinding,
  );
  if (accountBindingSha256 !== witness.statement.predicate.accountBindingSha256) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_account_mismatch',
      'baseline session account differs from the authenticated source witness',
    );
  }
  return { witness, accountBindingSha256 };
}

function baselineBinding({
  forgeInput,
  motifSet,
  candidate,
  source,
  request,
  session,
  accountBindingSha256,
  acceptedStatuses,
}) {
  const core = {
    schema: 'apc-client-flow-lifecycle-baseline-binding.v1',
    forgeInputId: forgeInput.body.inputId,
    candidateSha256: forgeInput.body.candidateSha256,
    artifactSetSha256: forgeInput.body.artifactSetSha256,
    motifSetSha256: motifSet.motifSetSha256,
    motifCandidateId: candidate.candidateId,
    motifCandidateDigest: candidate.candidateDigest,
    baselineProbeDigest: candidate.baselineProbe.probeDigest,
    operationId: source.operation.id,
    operationProjectionSha256: candidate.operations.readback.operationProjectionSha256,
    programSha256: candidate.operations.readback.programSha256,
    requestDigest: request.requestDigest,
    targetUrlSha256: sha256(request.url),
    publicHeadersSha256: sha256(productJson(request.headers)),
    credentialsMode: source.ambient.fetchContract.credentialsMode,
    ambientTransportProofSha256: source.ambient.proofSha256,
    securityIntentSha256: source.intent.intentSha256,
    accountBindingSha256,
    sessionScopeId: session.sessionScopeId,
    acceptedStatuses,
    targetRequests: 0,
    authority: clientFlowLifecycleBaselineAuthorityBoundary(),
  };
  return {
    ...core,
    bindingDigest: sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-BINDING-V1\0${productJson(core)}`,
    ),
  };
}

export async function observeAuthenticatedClientFlowLifecycleBaseline({
  forgeInput: forgeInputValue,
  motifSet: motifSetValue,
  intent,
  arguments: suppliedArguments = {},
  trustedKeyIds,
  nowMs = Date.now(),
  session,
  signer,
  readEngine,
} = {}) {
  let forgeInput;
  let motifSet;
  try {
    forgeInput = validateAuthenticatedDeploymentForgeInput(forgeInputValue, {
      trustedKeyIds,
      nowMs,
    });
    motifSet = validateAuthenticatedClientFlowLifecycleMotifSet(motifSetValue, {
      forgeInput,
      intent,
      arguments: suppliedArguments,
      trustedKeyIds,
      nowMs,
    });
  } catch (error) {
    throw new ClientFlowLifecycleBaselineError(
      error.code ?? 'client_flow_lifecycle_baseline_source_invalid',
      `baseline source is invalid: ${error.message}`,
    );
  }
  if (!signer || !readEngine || typeof readEngine.executeExactRead !== 'function') {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_runtime_invalid',
      'baseline observation requires the APC signer and verified-read engine',
    );
  }
  const candidate = selectedCandidate(motifSet);
  const acceptedStatuses = baselineStatuses(candidate);
  const source = sourceReadOperation(forgeInput, candidate);
  const request = materializedRequest(source.operation, suppliedArguments);
  const { witness, accountBindingSha256 } = checkedSession(
    session,
    forgeInput,
    trustedKeyIds,
    nowMs,
  );
  const binding = baselineBinding({
    forgeInput,
    motifSet,
    candidate,
    source,
    request,
    session,
    accountBindingSha256,
    acceptedStatuses,
  });
  const proposalDigest = sha256(
    `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-PROPOSAL-V1\0${productJson(binding)}`,
  );
  const capability = compileExactReadCapability({
    sourceOperation: source.operation,
    request,
    acceptedStatuses,
    origin: forgeInput.body.applicationOrigin,
    sessionScopeId: session.sessionScopeId,
    artifactDigest: forgeInput.body.artifactSetSha256,
    proposalDigest,
    proofStateSchema: 'apc-client-flow-lifecycle-baseline-proof.v1',
    proofBinding: binding,
    bindingField: 'baselineBinding',
    signer,
  });
  const client = {
    dispatch: input => session.dispatch({
      ...input,
      credentialsMode: source.ambient.fetchContract.credentialsMode,
    }),
  };
  let execution;
  try {
    execution = await readEngine.executeExactRead({
      capability,
      origin: forgeInput.body.applicationOrigin,
      sessionScopeId: session.sessionScopeId,
      artifactDigest: forgeInput.body.artifactSetSha256,
      request,
      client,
    });
  } catch (error) {
    throw new ClientFlowLifecycleBaselineError(
      error.code ?? 'client_flow_lifecycle_baseline_read_failed',
      `baseline exact read failed: ${error.message}`,
    );
  }
  const outcome = observedOutcome(execution, candidate);
  const payloadCore = {
    schema: 'apc-client-flow-lifecycle-baseline-receipt-payload.v1',
    status: 'observed_pre_effect_baseline',
    observedAtMs: nowMs,
    forgeInputId: forgeInput.body.inputId,
    witnessSha256: witness.witnessSha256,
    motifSetSha256: motifSet.motifSetSha256,
    motifCandidateId: candidate.candidateId,
    baselineProbeDigest: candidate.baselineProbe.probeDigest,
    bindingDigest: binding.bindingDigest,
    accountBindingSha256,
    sessionScopeId: session.sessionScopeId,
    argumentDigest: motifSet.arguments.argumentDigest,
    operationId: source.operation.id,
    requestDigest: request.requestDigest,
    targetUrlSha256: sha256(request.url),
    capabilityId: capability.capabilityId,
    journalAttemptId: execution.attemptId,
    credentialsMode: source.ambient.fetchContract.credentialsMode,
    outcome,
    relation:
      'non_success_baseline_then_verified_requested_state_then_restore_same_outcome',
    declarationPrecedence:
      'verified_live_behavior_over_shipped_artifact_over_current_description_over_inference',
    targetRequests: 1,
    mutationRequests: 0,
    automaticRedispatch: false,
    rawArgumentValuesIncluded: false,
    rawResponseBodyIncluded: false,
    authority: clientFlowLifecycleBaselineAuthorityBoundary(),
  };
  const payload = {
    ...payloadCore,
    payloadDigest: sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-RECEIPT-V1\0${productJson(payloadCore)}`,
    ),
  };
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: payload,
    signer,
  });
  return validateAuthenticatedClientFlowLifecycleBaselineReceipt({
    schema: 'apc-client-flow-lifecycle-baseline-receipt.v1',
    status: 'observed_pre_effect_baseline',
    envelope,
    receiptSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 1,
    mutationRequests: 0,
    authority: clientFlowLifecycleBaselineAuthorityBoundary(),
  }, { trustedKeyIds: [signer.keyId] });
}
