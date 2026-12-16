import { createHash } from 'node:crypto';

import {
  checkAdapterCurrentEvidence,
  validateAdapterCurrentEvidenceCheck,
} from './adapter-current-evidence.mjs';
import {
  validateAdapterLiveShadowReceipt,
} from './adapter-live-shadow.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateOperationGraphLifecycleRunRecord,
} from './operation-graph-lifecycle-run.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const ROLE_ORDER = ['provision', 'mutate', 'compensate', 'cleanup'];
const VERIFIER_VERSION = 'r37-lifecycle-shadow-v1';
const DECLARED_VERIFIER_VERSION = 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function lifecyclePhases(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1'
    ? lifecycle.phases
    : lifecycle.phaseContracts;
}

export class AdapterLiveShadowLifecycleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterLiveShadowLifecycleError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function currentProgram(currentEvidenceCheck, payload) {
  validateAdapterCurrentEvidenceCheck(currentEvidenceCheck);
  if (currentEvidenceCheck.status !== 'current_evidence_matched_candidate'
    || currentEvidenceCheck.decision.mayProceedToLiveShadow !== true) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_current_match_required',
      'lifecycle accumulation requires a positive current-evidence check',
    );
  }
  const regenerated = checkAdapterCurrentEvidence({
    falsified: currentEvidenceCheck.sourceFalsification,
    currentGraph: payload.graph,
    currentLifecycle: payload.lifecycle,
  });
  if (regenerated.currentEvidenceCheckDigest !== currentEvidenceCheck.currentEvidenceCheckDigest
    || canonicalJson(regenerated) !== canonicalJson(currentEvidenceCheck)) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_current_check_stale',
      'current-evidence check does not reproduce against the sealed lifecycle parent',
    );
  }
  return currentEvidenceCheck.sourceFalsification.sourceMinimization.portableProgram;
}

function validatedParent(journal, runId) {
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || typeof journal.readAdapterLiveShadowReceipts !== 'function') {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_journal_invalid',
      'lifecycle shadow accumulation requires an APC attempt journal',
    );
  }
  if (!UUID.test(runId ?? '')) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_run_invalid',
      'lifecycle shadow run ID is invalid',
    );
  }
  const row = journal.readLifecycleRun(runId);
  if (!row) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_run_not_found',
      'lifecycle shadow parent run does not exist',
    );
  }
  let payload;
  try {
    payload = validateOperationGraphLifecycleRunRecord(row);
  } catch (error) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_parent_invalid',
      `lifecycle shadow parent is invalid: ${error.message}`,
    );
  }
  return { row, payload };
}

function phaseBinding({ journal, row, payload, phaseIndex, receipt, currentEvidenceCheck, program }) {
  const phases = lifecyclePhases(payload.lifecycle);
  if (!Number.isInteger(phaseIndex) || phaseIndex < 0 || phaseIndex >= phases.length) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_phase_invalid',
      'lifecycle shadow phase index is invalid',
    );
  }
  try {
    validateAdapterLiveShadowReceipt(receipt);
  } catch (error) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_receipt_invalid',
      `lifecycle shadow receipt is invalid: ${error.message}`,
    );
  }
  const phase = phases[phaseIndex];
  const edge = payload.settledEdges[phaseIndex];
  const projection = payload.verifiedResponseProjections[phaseIndex];
  const responseEnvelope = payload.verifiedResponseEnvelopes?.[phaseIndex] ?? null;
  if (!phase || !edge || !projection) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_phase_unsettled',
      `lifecycle shadow phase ${phaseIndex} is not durably settled`,
    );
  }
  const programReadback = program.graph.nodes.find(node => node.id === phase.readbackNodeId);
  const settlement = program.lifecycle.settlements
    .find(item => item.effectNodeId === phase.effectNodeId);
  const declared = payload.lifecycle.schema === 'apc-operation-graph-declared-lifecycle.v1';
  const expectedVerifierVersion = declared
    ? settlement?.schema === 'apc-operation-graph-status-settlement.v1'
      ? 'r43f4-declared-status-live-shadow-v1'
      : settlement?.schema === 'apc-operation-graph-correlation-settlement.v1'
        ? 'r44g-e-b5i1p2b-declared-absence-correlation-live-shadow-v1'
      : 'r43f3-declared-correlation-live-shadow-v1'
    : 'r36-live-shadow-v1';
  const expectedCorrelationDigest = programReadback?.response?.correlation
    ? sha256(canonicalJson(programReadback.response.correlation))
    : null;
  const mismatches = [
    ['edge.phaseIndex', edge.phaseIndex === phaseIndex],
    ['edge.effectRole', edge.effectRole === phase.role],
    ['edge.effectNodeId', edge.effectNodeId === phase.effectNodeId],
    ['edge.projectionNodeId', edge.projectionNodeId === phase.readbackNodeId],
    ['receipt.effectNodeId', receipt.effectNodeId === phase.effectNodeId],
    ['receipt.readbackNodeId', receipt.readbackNodeId === phase.readbackNodeId],
    ['receipt.sourceCapabilityId', receipt.sourceCapabilityId === edge.capabilityId],
    ['receipt.currentEvidenceCheckDigest', receipt.currentEvidenceCheckDigest
      === currentEvidenceCheck.currentEvidenceCheckDigest],
    ['receipt.currentGraphDigest', receipt.currentGraphDigest === row.graphDigest],
    ['receipt.currentLifecycleDigest', receipt.currentLifecycleDigest === row.lifecycleDigest],
    ['receipt.portableProgramDigest', receipt.portableProgramDigest === program.portableProgramDigest],
    ['receipt.verifierVersion', receipt.verifierVersion === expectedVerifierVersion],
    ['receipt.correlationContractDigest', expectedCorrelationDigest === null
      ? receipt.comparison.correlation === undefined
      : receipt.comparison.correlation?.contractDigest === expectedCorrelationDigest],
    ['receipt.control.requestDigest', receipt.control.requestDigest === projection.requestDigest],
    ['receipt.control.responseSha256', receipt.control.responseSha256 === projection.responseSha256],
    ['responseEnvelope', !declared || (responseEnvelope?.nodeId === phase.readbackNodeId
      && responseEnvelope?.requestDigest === projection.requestDigest
      && responseEnvelope?.responseSha256 === projection.responseSha256
      && responseEnvelope?.verified === true
      && edge.responseEnvelopeDigest === sha256(canonicalJson(responseEnvelope)))],
    ['receipt.control.statusEnvelopeDigest', !declared || settlement?.schema
      !== 'apc-operation-graph-status-settlement.v1'
      || receipt.control.statusEnvelopeDigest === sha256(canonicalJson(responseEnvelope))],
  ].filter(([, matched]) => !matched).map(([field]) => field);
  if (mismatches.length > 0) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_binding_mismatch',
      `lifecycle shadow receipt does not bind to settled phase ${phaseIndex}: ${mismatches.join(', ')}`,
    );
  }
  if (receipt.status === 'live_shadow_matched_edge') {
    const attempt = journal.read(receipt.candidate.journalAttemptId);
    const binding = journal.readReadBinding(receipt.candidate.journalAttemptId);
    const authorization = journal.readOneShotReadAuthorization(receipt.shadowCapabilityId);
    const responseEvent = attempt?.events?.find(item => item.phase === 'response_recorded');
    const verifiedEvent = attempt?.events?.find(item => item.phase === 'verified');
    if (attempt?.kind !== 'read' || attempt.phase !== 'verified'
      || attempt.inputSha256 !== receipt.candidate.requestDigest
      || binding?.capabilityId !== receipt.shadowCapabilityId
      || binding?.operationId !== receipt.readbackNodeId
      || binding?.resolvedRequestSha256 !== receipt.candidate.requestDigest
      || binding?.sessionScopeId !== row.sessionScopeId
      || authorization?.attemptId !== receipt.candidate.journalAttemptId
      || authorization?.operationId !== receipt.readbackNodeId
      || authorization?.resolvedRequestSha256 !== receipt.candidate.requestDigest
      || authorization?.sessionScopeId !== row.sessionScopeId
      || responseEvent?.detail?.status !== receipt.candidate.responseStatus
      || responseEvent?.detail?.bodySha256 !== receipt.candidate.responseSha256
      || responseEvent?.detail?.decodedBytes !== receipt.candidate.responseBytes
      || verifiedEvent?.detail?.bodySha256 !== receipt.candidate.responseSha256) {
      throw new AdapterLiveShadowLifecycleError(
        'adapter_shadow_lifecycle_attempt_binding_mismatch',
        `lifecycle shadow receipt is detached from its verified one-shot read at phase ${phaseIndex}`,
      );
    }
  }
  return { phase, edge, projection, responseEnvelope, settlement };
}

export function recordAdapterLiveShadowReceipt({
  journal,
  runId,
  phaseIndex,
  currentEvidenceCheck,
  receipt,
} = {}) {
  const { row, payload } = validatedParent(journal, runId);
  const program = currentProgram(currentEvidenceCheck, payload);
  const { edge } = phaseBinding({
    journal,
    row,
    payload,
    phaseIndex,
    receipt,
    currentEvidenceCheck,
    program,
  });
  if (typeof journal.appendAdapterLiveShadowReceipt !== 'function') {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_journal_invalid',
      'attempt journal cannot append lifecycle shadow receipts',
    );
  }
  journal.appendAdapterLiveShadowReceipt({
    runId,
    phaseIndex,
    effectNodeId: receipt.effectNodeId,
    readbackNodeId: receipt.readbackNodeId,
    childJobId: edge.childJobId,
    sourceCapabilityId: receipt.sourceCapabilityId,
    currentEvidenceCheckDigest: receipt.currentEvidenceCheckDigest,
    portableProgramDigest: receipt.portableProgramDigest,
    receiptDigest: receipt.liveShadowReceiptDigest,
    receipt,
  });
  return {
    schema: 'apc-adapter-live-shadow-ledger-entry.v1',
    runId,
    phaseIndex,
    effectNodeId: receipt.effectNodeId,
    readbackNodeId: receipt.readbackNodeId,
    childJobId: edge.childJobId,
    sourceCapabilityId: receipt.sourceCapabilityId,
    receiptDigest: receipt.liveShadowReceiptDigest,
    status: receipt.status,
  };
}

function phaseStatement({ journal, row, payload, stored, receipt, currentEvidenceCheck, program }) {
  const phaseIndex = stored.phaseIndex;
  const { phase, edge, responseEnvelope, settlement } = phaseBinding({
    journal,
    row,
    payload,
    phaseIndex,
    receipt,
    currentEvidenceCheck,
    program,
  });
  if (stored.runId !== row.runId || stored.effectNodeId !== phase.effectNodeId
    || stored.readbackNodeId !== phase.readbackNodeId
    || stored.childJobId !== edge.childJobId
    || stored.sourceCapabilityId !== edge.capabilityId
    || stored.currentEvidenceCheckDigest !== currentEvidenceCheck.currentEvidenceCheckDigest
    || stored.portableProgramDigest !== program.portableProgramDigest
    || stored.receiptDigest !== receipt.liveShadowReceiptDigest) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_ledger_binding_mismatch',
      `durable lifecycle shadow row ${phaseIndex} is detached from its receipt or parent`,
    );
  }
  if (receipt.status !== 'live_shadow_matched_edge'
    || receipt.decision.mayAccumulatePromotionEvidence !== true) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_edge_invalidated',
      `lifecycle shadow phase ${phaseIndex} did not match`,
    );
  }
  const declared = payload.lifecycle.schema === 'apc-operation-graph-declared-lifecycle.v1';
  const candidateResponseEnvelope = declared ? {
    nodeId: phase.readbackNodeId,
    requestDigest: receipt.candidate.requestDigest,
    responseSha256: receipt.candidate.responseSha256,
    status: receipt.candidate.responseStatus,
    verified: true,
  } : null;
  return {
    schema: 'apc-adapter-live-shadow-lifecycle-phase.v1',
    phaseIndex,
    role: declared ? phase.role : ROLE_ORDER[phaseIndex],
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    childJobId: edge.childJobId,
    sourceCapabilityId: edge.capabilityId,
    shadowCapabilityId: receipt.shadowCapabilityId,
    settlementDigest: phase.settlementDigest,
    controlRequestDigest: receipt.control.requestDigest,
    controlProjectionDigest: receipt.control.projectionDigest,
    candidateProjectionDigest: receipt.candidate.projectionDigest,
    planDigest: receipt.planDigest,
    receiptDigest: receipt.liveShadowReceiptDigest,
    status: 'shadow_match',
    ...(declared ? {
      settlementSchema: settlement.schema,
      controlResponseEnvelopeDigest: sha256(canonicalJson(responseEnvelope)),
      candidateResponseEnvelopeDigest: sha256(canonicalJson(candidateResponseEnvelope)),
    } : {}),
  };
}

function parentSubject(row, payload) {
  const declared = payload.lifecycle.schema === 'apc-operation-graph-declared-lifecycle.v1';
  return {
    schema: 'apc-adapter-live-shadow-lifecycle-subject.v1',
    runId: row.runId,
    graphDigest: row.graphDigest,
    lifecycleDigest: row.lifecycleDigest,
    parentPayloadDigest: payload.payloadDigest,
    settledEdgesDigest: sha256(canonicalJson(payload.settledEdges)),
    verifiedProjectionRootDigest: sha256(canonicalJson(payload.verifiedResponseProjections)),
    ...(declared ? {
      verifiedResponseEnvelopeRootDigest: sha256(canonicalJson(payload.verifiedResponseEnvelopes)),
    } : {}),
    inputBindingDigest: row.inputSha256,
    accountBindingDigest: row.accountBindingSha256,
    sessionScopeDigest: sha256(row.sessionScopeId),
    ownerGenerationDigest: sha256(row.ownerGeneration),
  };
}

export function accumulateAdapterLiveShadowLifecycle({
  journal,
  runId,
  currentEvidenceCheck,
} = {}) {
  const { row, payload } = validatedParent(journal, runId);
  const declared = payload.lifecycle.schema === 'apc-operation-graph-declared-lifecycle.v1';
  const expectedPhases = lifecyclePhases(payload.lifecycle).length;
  if (row.phase !== 'complete' || payload.nextPhaseIndex !== expectedPhases
    || payload.settledEdges.length !== expectedPhases
    || payload.verifiedResponseProjections.length !== expectedPhases
    || (declared && payload.verifiedResponseEnvelopes?.length !== expectedPhases)) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_parent_incomplete',
      'lifecycle shadow accumulation requires one sealed completed parent',
    );
  }
  const program = currentProgram(currentEvidenceCheck, payload);
  const stored = journal.readAdapterLiveShadowReceipts(runId);
  if (!Array.isArray(stored) || stored.length !== expectedPhases
    || stored.some((item, index) => item.phaseIndex !== index)) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_receipts_incomplete',
      'lifecycle shadow accumulation requires exactly one ordered receipt per phase',
    );
  }
  const phases = stored.map(item => phaseStatement({
    journal,
    row,
    payload,
    stored: item,
    receipt: item.receipt,
    currentEvidenceCheck,
    program,
  }));
  const phaseEvidenceRootDigest = sha256(canonicalJson(phases));
  const core = {
    schema: 'apc-adapter-live-shadow-lifecycle.v1',
    status: 'complete_lifecycle_shadow_matched',
    verifierVersion: declared ? DECLARED_VERIFIER_VERSION : VERIFIER_VERSION,
    subject: parentSubject(row, payload),
    currentEvidenceCheckDigest: currentEvidenceCheck.currentEvidenceCheckDigest,
    portableProgramDigest: program.portableProgramDigest,
    phases,
    phaseEvidenceRootDigest,
    observedShadowTargetRequests: phases.length,
    accumulationTargetRequests: 0,
    accumulationMutationRequests: 0,
    rawObservedValuesIncluded: false,
    materializedRequestsIncluded: false,
    sessionReferenceIncluded: false,
    decision: {
      schema: 'apc-adapter-live-shadow-lifecycle-decision.v1',
      status: 'lifecycle_shadow_match',
      completeLifecycleShadowMatched: true,
      mayProceedToIndependentTrial: true,
      independentDeploymentMatched: false,
      requiresExplicitPromotion: true,
      mayIssueCapability: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
    },
  };
  const result = {
    ...core,
    lifecycleShadowDigest: sha256(canonicalJson(core)),
  };
  validateAdapterLiveShadowLifecycle(result);
  return result;
}

export function validateAdapterLiveShadowLifecycle(result) {
  const declared = result?.verifierVersion === DECLARED_VERIFIER_VERSION;
  exactKeys(result, [
    'accumulationMutationRequests', 'accumulationTargetRequests',
    'currentEvidenceCheckDigest', 'decision', 'lifecycleShadowDigest',
    'materializedRequestsIncluded', 'observedShadowTargetRequests',
    'phaseEvidenceRootDigest', 'phases', 'portableProgramDigest',
    'rawObservedValuesIncluded', 'schema', 'sessionReferenceIncluded', 'status',
    'subject', 'verifierVersion',
  ], 'lifecycle shadow');
  if (result.schema !== 'apc-adapter-live-shadow-lifecycle.v1'
    || result.status !== 'complete_lifecycle_shadow_matched'
    || !new Set([VERIFIER_VERSION, DECLARED_VERIFIER_VERSION]).has(result.verifierVersion)
    || [result.currentEvidenceCheckDigest, result.portableProgramDigest,
      result.phaseEvidenceRootDigest, result.lifecycleShadowDigest]
      .some(value => !SHA256_HEX.test(value ?? ''))
    || result.observedShadowTargetRequests !== result.phases?.length
    || result.accumulationTargetRequests !== 0 || result.accumulationMutationRequests !== 0
    || result.rawObservedValuesIncluded !== false
    || result.materializedRequestsIncluded !== false
    || result.sessionReferenceIncluded !== false
    || !Array.isArray(result.phases)
    || (declared
      ? result.phases.length < 2 || result.phases.length > ROLE_ORDER.length
      : result.phases.length !== ROLE_ORDER.length)) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_artifact_invalid',
      'lifecycle shadow artifact header is invalid',
    );
  }
  exactKeys(result.subject, [
    'accountBindingDigest', 'graphDigest', 'inputBindingDigest', 'lifecycleDigest',
    'ownerGenerationDigest', 'parentPayloadDigest', 'runId', 'schema',
    'sessionScopeDigest', 'settledEdgesDigest', 'verifiedProjectionRootDigest',
    ...(declared ? ['verifiedResponseEnvelopeRootDigest'] : []),
  ], 'lifecycle shadow subject');
  if (result.subject.schema !== 'apc-adapter-live-shadow-lifecycle-subject.v1'
    || !UUID.test(result.subject.runId ?? '')
    || Object.entries(result.subject)
      .filter(([key]) => !['schema', 'runId'].includes(key))
      .some(([, value]) => !SHA256_HEX.test(value ?? ''))) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_subject_invalid',
      'lifecycle shadow subject is invalid',
    );
  }
  for (const [index, phase] of result.phases.entries()) {
    exactKeys(phase, [
      'candidateProjectionDigest', 'childJobId', 'controlProjectionDigest',
      'controlRequestDigest', 'effectNodeId', 'phaseIndex', 'planDigest',
      'readbackNodeId', 'receiptDigest', 'role', 'schema', 'settlementDigest',
      'shadowCapabilityId', 'sourceCapabilityId', 'status',
      ...(declared ? [
        'candidateResponseEnvelopeDigest', 'controlResponseEnvelopeDigest', 'settlementSchema',
      ] : []),
    ], `lifecycle shadow phase ${index}`);
    if (phase.schema !== 'apc-adapter-live-shadow-lifecycle-phase.v1'
      || phase.phaseIndex !== index || (declared
        ? !ROLE_ORDER.includes(phase.role)
        : phase.role !== ROLE_ORDER[index])
      || phase.status !== 'shadow_match' || !NAME.test(phase.effectNodeId ?? '')
      || !NAME.test(phase.readbackNodeId ?? '') || !UUID.test(phase.childJobId ?? '')
      || !CAPABILITY_ID.test(phase.sourceCapabilityId ?? '')
      || !CAPABILITY_ID.test(phase.shadowCapabilityId ?? '')
      || [phase.settlementDigest, phase.controlRequestDigest,
        phase.controlProjectionDigest,
        ...(phase.candidateProjectionDigest === null && declared ? [] : [phase.candidateProjectionDigest]),
        phase.planDigest, phase.receiptDigest]
        .some(value => !SHA256_HEX.test(value ?? ''))
      || (declared && (![
        'apc-operation-graph-settlement.v1',
        'apc-operation-graph-status-settlement.v1',
        'apc-operation-graph-correlation-settlement.v1',
      ].includes(phase.settlementSchema)
        || !SHA256_HEX.test(phase.controlResponseEnvelopeDigest ?? '')
        || !SHA256_HEX.test(phase.candidateResponseEnvelopeDigest ?? '')
        || (['apc-operation-graph-settlement.v1',
          'apc-operation-graph-correlation-settlement.v1'].includes(phase.settlementSchema)
          && !SHA256_HEX.test(phase.candidateProjectionDigest ?? ''))
        || (phase.settlementSchema === 'apc-operation-graph-status-settlement.v1'
          && phase.candidateProjectionDigest !== null)))) {
      throw new AdapterLiveShadowLifecycleError(
        'adapter_shadow_lifecycle_phase_invalid',
        `lifecycle shadow phase ${index} is invalid`,
      );
    }
  }
  if (declared) {
    const roles = result.phases.map(phase => phase.role);
    if (roles[0] !== 'provision' || roles.at(-1) !== 'cleanup'
      || new Set(roles).size !== roles.length) {
      throw new AdapterLiveShadowLifecycleError(
        'adapter_shadow_lifecycle_phase_invalid',
        'declared lifecycle shadow roles are not one ordered provision-to-cleanup phase set',
      );
    }
  }
  if (result.phaseEvidenceRootDigest !== sha256(canonicalJson(result.phases))) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_phase_root_invalid',
      'lifecycle shadow phase evidence root is invalid',
    );
  }
  exactKeys(result.decision, [
    'completeLifecycleShadowMatched', 'effectDispatchAuthority',
    'independentDeploymentMatched', 'mayIssueCapability',
    'mayProceedToIndependentTrial', 'requiresExplicitPromotion', 'schema',
    'status', 'warmReuseAuthority',
  ], 'lifecycle shadow decision');
  if (result.decision.schema !== 'apc-adapter-live-shadow-lifecycle-decision.v1'
    || result.decision.status !== 'lifecycle_shadow_match'
    || result.decision.completeLifecycleShadowMatched !== true
    || result.decision.mayProceedToIndependentTrial !== true
    || result.decision.independentDeploymentMatched !== false
    || result.decision.requiresExplicitPromotion !== true
    || result.decision.mayIssueCapability !== false
    || result.decision.warmReuseAuthority !== false
    || result.decision.effectDispatchAuthority !== false) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_authority_invalid',
      'lifecycle shadow decision exceeds its authority boundary',
    );
  }
  const core = clone(result);
  delete core.lifecycleShadowDigest;
  if (sha256(canonicalJson(core)) !== result.lifecycleShadowDigest) {
    throw new AdapterLiveShadowLifecycleError(
      'adapter_shadow_lifecycle_digest_invalid',
      'lifecycle shadow artifact digest is invalid',
    );
  }
  canonicalJson(result, { maxBytes: 512 * 1024 });
  return result;
}

export const adapterLiveShadowLifecycleVerifierVersion = () => VERIFIER_VERSION;
export const declaredAdapterLiveShadowLifecycleVerifierVersion = () => DECLARED_VERIFIER_VERSION;
