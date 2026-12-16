import { createHash } from 'node:crypto';

import {
  compileEvidenceBackedApplicationActionAdapterCandidate,
} from './adapter-candidate.mjs';
import {
  checkAdapterCurrentEvidence,
  validateAdapterCurrentEvidenceCheck,
} from './adapter-current-evidence.mjs';
import {
  falsifyEvidenceBackedApplicationActionAdapter,
} from './adapter-falsification.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowEvidenceBridge,
  validateClientFlowEvidenceBridgeResult,
} from './client-flow-evidence-bridge.mjs';

const MINIMUM_BRIDGES = 2;
const MAXIMUM_BRIDGES = 16;
const SPINE_ENTRY_VERSION = 'r44g-e-b5h-independent-spine-entry-v1';
const SHA256_RE = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function clone(value) {
  return JSON.parse(canonicalJson(value));
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    liveShadowAuthority: false,
  };
}

function sortedUnique(values) {
  return values.length === new Set(values).size
    && canonicalJson(values) === canonicalJson([...values].sort());
}

function mappingSemantics(envelope) {
  return envelope.body.predicate.mappings.map(mapping => ({
    role: mapping.role,
    graphNodeId: mapping.graphNodeId,
    hypothesisCandidateId: mapping.hypothesisCandidateId,
    hypothesisSha256: mapping.hypothesisSha256,
    operationId: mapping.operationId,
    programSha256: mapping.programSha256,
    requestIdentitySha256: mapping.requestIdentitySha256,
  })).sort((left, right) => left.role.localeCompare(right.role));
}

function coldSemantics(envelope) {
  const core = {
    schema: 'apc-client-flow-spine-cold-semantics.v1',
    adapterSha256: envelope.body.subject.cold.adapterSha256,
    mappings: mappingSemantics(envelope),
  };
  return {
    ...core,
    coldSemanticsSha256: digestCore('APC-CLIENT-FLOW-SPINE-COLD-SEMANTICS-V1', core),
  };
}

function matureSemantics(envelope) {
  const mature = envelope.body.subject.mature;
  const core = {
    schema: 'apc-client-flow-spine-mature-semantics.v1',
    adapterDigest: mature.adapterDigest,
    portableProgramDigest: mature.portableProgramDigest,
    graphDigest: mature.graphDigest,
    lifecycleDigest: mature.lifecycleDigest,
    settlementDigest: mature.settlementDigest,
    hypothesisSetSha256: mature.hypothesisSetSha256,
    effectPolicySha256: mature.effectPolicySha256,
  };
  return {
    ...core,
    matureSemanticsSha256: digestCore('APC-CLIENT-FLOW-SPINE-MATURE-SEMANTICS-V1', core),
  };
}

function evidenceReference(envelope) {
  const mature = envelope.body.subject.mature;
  return {
    jobId: mature.jobId,
    bridgeStatementSha256: envelope.body.bridgeStatementSha256,
    coldCandidateSha256: envelope.body.subject.cold.candidateSha256,
    coldSourceSha256: envelope.body.subject.cold.sourceSha256,
    matureCandidateDigest: mature.candidateDigest,
    matureSourceDigest: mature.sourceDigest,
    evidenceLoopRootDigest: mature.evidenceLoopRootDigest,
    aliasEvidence: envelope.body.predicate.mappings.map(mapping => ({
      role: mapping.role,
      operationProjectionSha256: mapping.operationProjectionSha256,
      closureSha256s: mapping.closureSha256s,
    })).sort((left, right) => left.role.localeCompare(right.role)),
  };
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function requireIndependent(records, selector, code, message) {
  if (new Set(records.map(selector)).size !== records.length) {
    throw new ClientFlowSpineEntryError(code, message);
  }
}

function validateBridgeCount(bridgeResults) {
  if (!Array.isArray(bridgeResults)
    || bridgeResults.length < MINIMUM_BRIDGES
    || bridgeResults.length > MAXIMUM_BRIDGES) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_bridge_count_invalid',
      `client-flow spine entry requires ${MINIMUM_BRIDGES}-${MAXIMUM_BRIDGES} bridge results`,
    );
  }
}

export class ClientFlowSpineEntryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowSpineEntryError';
    this.code = code;
  }
}

export function compileClientFlowSpineEntry({
  bridgeResults,
  journal,
  currentGraph,
  currentLifecycle,
  trustedKeyIds,
} = {}) {
  validateBridgeCount(bridgeResults);
  if (!journal || typeof journal.readJob !== 'function'
    || typeof journal.readGraphJobRecovery !== 'function'
    || typeof journal.readEvidenceLoop !== 'function') {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_journal_invalid',
      'client-flow spine entry requires one readable APC attempt journal',
    );
  }
  if (!Array.isArray(trustedKeyIds) || trustedKeyIds.length < 1
    || trustedKeyIds.some(value => typeof value !== 'string')) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_trust_invalid',
      'client-flow spine entry requires explicit trusted bridge signer identities',
    );
  }

  let records;
  try {
    records = bridgeResults.map(input => {
      const result = validateClientFlowEvidenceBridgeResult(input, { trustedKeyIds });
      const envelope = result.bridge;
      const jobId = envelope.body.subject.mature.jobId;
      const row = journal.readJob(jobId);
      const recompiled = compileEvidenceBackedApplicationActionAdapterCandidate({ journal, jobId });
      if (!row || !sameJson(recompiled, result.matureCandidate)
        || envelope.body.subject.mature.candidateDigest !== recompiled.candidateDigest
        || envelope.body.subject.mature.adapterDigest !== recompiled.adapterDigest
        || envelope.body.subject.mature.sourceDigest !== recompiled.source.sourceDigest
        || envelope.body.subject.mature.portableProgramDigest
          !== recompiled.portableProgram.portableProgramDigest) {
        throw new ClientFlowSpineEntryError(
          'client_flow_spine_entry_journal_detached',
          `bridge for action job ${jobId} does not reproduce from the durable journal`,
        );
      }
      return { envelope, jobId, row, recompiled };
    }).sort((left, right) => left.jobId.localeCompare(right.jobId));
  } catch (error) {
    if (error instanceof ClientFlowSpineEntryError) throw error;
    throw new ClientFlowSpineEntryError(
      error.code ?? 'client_flow_spine_entry_bridge_invalid',
      error.message,
    );
  }

  requireIndependent(records, record => record.jobId,
    'client_flow_spine_entry_job_duplicate',
    'client-flow spine entry refuses duplicate action jobs');
  requireIndependent(records, record => record.envelope.body.bridgeStatementSha256,
    'client_flow_spine_entry_bridge_duplicate',
    'client-flow spine entry refuses duplicate bridge statements');
  requireIndependent(records, record => record.recompiled.candidateDigest,
    'client_flow_spine_entry_candidate_duplicate',
    'client-flow spine entry requires independently forged mature candidates');
  requireIndependent(records, record => record.recompiled.source.sourceDigest,
    'client_flow_spine_entry_source_duplicate',
    'client-flow spine entry requires independently settled mature evidence sources');
  requireIndependent(records, record => record.envelope.body.subject.mature.evidenceLoopRootDigest,
    'client_flow_spine_entry_evidence_duplicate',
    'client-flow spine entry requires independent evidence-loop roots');
  requireIndependent(records, record => record.row.sessionScopeId,
    'client_flow_spine_entry_session_duplicate',
    'client-flow spine entry requires distinct private session bindings');
  requireIndependent(records, record => record.row.inputSha256,
    'client_flow_spine_entry_input_duplicate',
    'client-flow spine entry requires distinct private job-input bindings');

  const expectedCold = coldSemantics(records[0].envelope);
  const expectedMature = matureSemantics(records[0].envelope);
  for (const record of records.slice(1)) {
    if (!sameJson(coldSemantics(record.envelope), expectedCold)) {
      throw new ClientFlowSpineEntryError(
        'client_flow_spine_entry_cold_semantics_mismatch',
        'bridges do not describe the same exact cold protocol-program semantics',
      );
    }
    if (!sameJson(matureSemantics(record.envelope), expectedMature)) {
      throw new ClientFlowSpineEntryError(
        'client_flow_spine_entry_mature_semantics_mismatch',
        'bridges do not reproduce one exact mature action-adapter identity',
      );
    }
  }

  const jobIds = records.map(record => record.jobId);
  let currentEvidence;
  try {
    const falsified = falsifyEvidenceBackedApplicationActionAdapter({ journal, jobIds });
    currentEvidence = checkAdapterCurrentEvidence({
      falsified,
      currentGraph,
      currentLifecycle,
    });
  } catch (error) {
    throw new ClientFlowSpineEntryError(
      error.code ?? 'client_flow_spine_entry_native_spine_failed',
      `unchanged native action spine refused admission: ${error.message}`,
    );
  }

  const falsified = currentEvidence.sourceFalsification;
  const minimized = falsified.sourceMinimization;
  const reconciled = minimized.sourceReconciliation;
  if (reconciled.adapter.adapterDigest !== expectedMature.adapterDigest
    || reconciled.adapter.portableProgram.portableProgramDigest
      !== expectedMature.portableProgramDigest
    || reconciled.independence.distinctInputBindings < MINIMUM_BRIDGES) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_native_spine_detached',
      'native R32 reconciliation did not preserve the admitted mature adapter identity',
    );
  }

  const bridgeStatementSha256s = records
    .map(record => record.envelope.body.bridgeStatementSha256);
  const admission = {
    schema: 'apc-client-flow-spine-admission.v1',
    status: 'independent_matching_bridges_admitted',
    bridgeCount: records.length,
    jobIds,
    bridgeStatementSha256s,
    coldSemantics: expectedCold,
    matureSemantics: expectedMature,
    evidenceReferences: records.map(record => evidenceReference(record.envelope)),
    independence: {
      distinctActionJobs: records.length,
      distinctSessionBindings: records.length,
      distinctPrivateInputBindings: reconciled.independence.distinctInputBindings,
      distinctMatureCandidates: records.length,
      distinctMatureEvidenceSources: records.length,
      distinctEvidenceLoopRoots: records.length,
      privateInputValuesIncluded: false,
      privateInputCommitmentsIncluded: false,
      sessionBindingsIncluded: false,
      verifiedPrivately: true,
    },
    bridgeIsCorrelationEvidenceOnly: true,
    nativeCandidateConstructorUnchanged: true,
    nativeReconciliationInputKind: 'action_job_ids',
  };
  const nativeSpine = {
    schema: 'apc-client-flow-native-action-spine.v1',
    status: currentEvidence.status,
    inputKind: 'mature_journal_action_jobs_only',
    r32ReconciliationDigest: reconciled.reconciliationDigest,
    r33MinimizationDigest: minimized.minimizationDigest,
    r34FalsificationDigest: falsified.falsificationDigest,
    r35CurrentEvidenceCheckDigest: currentEvidence.currentEvidenceCheckDigest,
    actionSpineImplementationsUnchanged: true,
    directNativeProductsIncludedTransitively: true,
    targetRequests: 0,
  };
  const decision = {
    schema: 'apc-client-flow-spine-entry-decision.v1',
    status: currentEvidence.status,
    independentBridgesAdmitted: true,
    historicalReplayPassed: true,
    behavioralMinimizationPassed: true,
    targetedAdversarialFalsificationPassed: true,
    currentEvidenceMatched: currentEvidence.comparison.matched,
    mayProceedToLiveShadow: currentEvidence.decision.mayProceedToLiveShadow,
    mayIssueCapability: false,
    mayInstallWarmAdapter: false,
    mayDispatch: false,
  };
  const core = {
    schema: 'apc-client-flow-spine-entry.v1',
    status: currentEvidence.status,
    spineEntryVersion: SPINE_ENTRY_VERSION,
    targetRequests: 0,
    authority: authorityBoundary(),
    admission,
    admittedBridges: records.map(record => clone(record.envelope)),
    nativeSpine,
    currentEvidence,
    decision,
  };
  const result = {
    ...core,
    spineEntrySha256: digestCore('APC-CLIENT-FLOW-SPINE-ENTRY-V1', core),
  };
  validateClientFlowSpineEntry(result, { trustedKeyIds });
  return result;
}

export function validateClientFlowSpineEntry(input, { trustedKeyIds } = {}) {
  const value = clone(input);
  exactKeys(value, [
    'admission', 'admittedBridges', 'authority', 'currentEvidence', 'decision',
    'nativeSpine', 'schema', 'spineEntrySha256', 'spineEntryVersion', 'status',
    'targetRequests',
  ], 'client-flow spine entry');
  if (value.schema !== 'apc-client-flow-spine-entry.v1'
    || !['current_evidence_matched_candidate', 'invalidated_current_evidence'].includes(value.status)
    || value.spineEntryVersion !== SPINE_ENTRY_VERSION || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_invalid',
      'client-flow spine entry header or authority boundary is invalid',
    );
  }
  validateBridgeCount(value.admittedBridges);
  const bridges = value.admittedBridges.map(envelope =>
    validateClientFlowEvidenceBridge(envelope, { trustedKeyIds }));
  const current = validateAdapterCurrentEvidenceCheck(value.currentEvidence);
  const falsified = current.sourceFalsification;
  const minimized = falsified.sourceMinimization;
  const reconciled = minimized.sourceReconciliation;

  exactKeys(value.admission, [
    'bridgeCount', 'bridgeIsCorrelationEvidenceOnly', 'bridgeStatementSha256s',
    'coldSemantics', 'evidenceReferences', 'independence', 'jobIds', 'matureSemantics',
    'nativeCandidateConstructorUnchanged', 'nativeReconciliationInputKind', 'schema', 'status',
  ], 'client-flow spine admission');
  exactKeys(value.admission.independence, [
    'distinctActionJobs', 'distinctEvidenceLoopRoots', 'distinctMatureCandidates',
    'distinctMatureEvidenceSources', 'distinctPrivateInputBindings', 'distinctSessionBindings',
    'privateInputCommitmentsIncluded', 'privateInputValuesIncluded', 'sessionBindingsIncluded',
    'verifiedPrivately',
  ], 'client-flow spine independence');
  const sortedBridges = [...bridges].sort((left, right) =>
    left.body.subject.mature.jobId.localeCompare(right.body.subject.mature.jobId));
  const jobIds = sortedBridges.map(envelope => envelope.body.subject.mature.jobId);
  const bridgeDigests = sortedBridges.map(envelope => envelope.body.bridgeStatementSha256);
  const independence = value.admission.independence;
  if (value.admission.schema !== 'apc-client-flow-spine-admission.v1'
    || value.admission.status !== 'independent_matching_bridges_admitted'
    || value.admission.bridgeCount !== bridges.length
    || !sortedUnique(jobIds) || new Set(bridgeDigests).size !== bridgeDigests.length
    || !sameJson(value.admission.jobIds, jobIds)
    || !sameJson(value.admission.bridgeStatementSha256s, bridgeDigests)
    || !sameJson(value.admission.coldSemantics, coldSemantics(sortedBridges[0]))
    || !sameJson(value.admission.matureSemantics, matureSemantics(sortedBridges[0]))
    || sortedBridges.some(envelope =>
      !sameJson(coldSemantics(envelope), value.admission.coldSemantics)
      || !sameJson(matureSemantics(envelope), value.admission.matureSemantics))
    || !sameJson(value.admission.evidenceReferences,
      sortedBridges.map(envelope => evidenceReference(envelope)))
    || value.admission.bridgeIsCorrelationEvidenceOnly !== true
    || value.admission.nativeCandidateConstructorUnchanged !== true
    || value.admission.nativeReconciliationInputKind !== 'action_job_ids'
    || independence.distinctActionJobs !== bridges.length
    || independence.distinctSessionBindings !== bridges.length
    || independence.distinctPrivateInputBindings !== reconciled.independence.distinctInputBindings
    || independence.distinctPrivateInputBindings < MINIMUM_BRIDGES
    || independence.distinctMatureCandidates !== bridges.length
    || independence.distinctMatureEvidenceSources !== bridges.length
    || independence.distinctEvidenceLoopRoots !== bridges.length
    || independence.privateInputValuesIncluded !== false
    || independence.privateInputCommitmentsIncluded !== false
    || independence.sessionBindingsIncluded !== false
    || independence.verifiedPrivately !== true) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_admission_invalid',
      'client-flow spine admission is stale or not independently bound',
    );
  }

  exactKeys(value.nativeSpine, [
    'actionSpineImplementationsUnchanged', 'directNativeProductsIncludedTransitively',
    'inputKind', 'r32ReconciliationDigest', 'r33MinimizationDigest',
    'r34FalsificationDigest', 'r35CurrentEvidenceCheckDigest', 'schema', 'status',
    'targetRequests',
  ], 'client-flow native action spine');
  if (value.nativeSpine.schema !== 'apc-client-flow-native-action-spine.v1'
    || value.nativeSpine.status !== current.status
    || value.nativeSpine.inputKind !== 'mature_journal_action_jobs_only'
    || value.nativeSpine.r32ReconciliationDigest !== reconciled.reconciliationDigest
    || value.nativeSpine.r33MinimizationDigest !== minimized.minimizationDigest
    || value.nativeSpine.r34FalsificationDigest !== falsified.falsificationDigest
    || value.nativeSpine.r35CurrentEvidenceCheckDigest !== current.currentEvidenceCheckDigest
    || value.nativeSpine.actionSpineImplementationsUnchanged !== true
    || value.nativeSpine.directNativeProductsIncludedTransitively !== true
    || value.nativeSpine.targetRequests !== 0
    || reconciled.adapter.adapterDigest !== value.admission.matureSemantics.adapterDigest
    || reconciled.adapter.portableProgram.portableProgramDigest
      !== value.admission.matureSemantics.portableProgramDigest) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_native_spine_invalid',
      'client-flow spine entry is detached from the native R32-R35 products',
    );
  }

  exactKeys(value.decision, [
    'behavioralMinimizationPassed', 'currentEvidenceMatched', 'historicalReplayPassed',
    'independentBridgesAdmitted', 'mayDispatch', 'mayInstallWarmAdapter',
    'mayIssueCapability', 'mayProceedToLiveShadow', 'schema', 'status',
    'targetedAdversarialFalsificationPassed',
  ], 'client-flow spine entry decision');
  if (value.status !== current.status || value.decision.status !== current.status
    || value.decision.schema !== 'apc-client-flow-spine-entry-decision.v1'
    || value.decision.independentBridgesAdmitted !== true
    || value.decision.historicalReplayPassed !== true
    || value.decision.behavioralMinimizationPassed !== true
    || value.decision.targetedAdversarialFalsificationPassed !== true
    || value.decision.currentEvidenceMatched !== current.comparison.matched
    || value.decision.mayProceedToLiveShadow !== current.decision.mayProceedToLiveShadow
    || value.decision.mayIssueCapability !== false
    || value.decision.mayInstallWarmAdapter !== false
    || value.decision.mayDispatch !== false) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_decision_invalid',
      'client-flow spine entry decision is stale or authoritative',
    );
  }
  const core = { ...value };
  delete core.spineEntrySha256;
  if (!SHA256_RE.test(value.spineEntrySha256 ?? '')
    || value.spineEntrySha256 !== digestCore('APC-CLIENT-FLOW-SPINE-ENTRY-V1', core)) {
    throw new ClientFlowSpineEntryError(
      'client_flow_spine_entry_digest_invalid',
      'client-flow spine entry digest is invalid',
    );
  }
  return value;
}

export const clientFlowSpineEntryVersion = () => SPINE_ENTRY_VERSION;
