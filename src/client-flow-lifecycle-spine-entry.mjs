import { createHash } from 'node:crypto';

import { compileEvidenceBackedAdapterCandidate } from './adapter-candidate.mjs';
import {
  validateAdapterCurrentEvidenceCheck,
} from './adapter-current-evidence.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowLifecycleEvidenceBridge,
  validateClientFlowLifecycleEvidenceBridgeResult,
} from './client-flow-lifecycle-evidence-bridge.mjs';
import { compileDeclaredLifecycleNativeSpine } from './declared-lifecycle-native-spine.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';

const MINIMUM_BRIDGES = 2;
const MAXIMUM_BRIDGES = 16;
const SPINE_ENTRY_VERSION = 'r44g-e-b5i0-declared-lifecycle-spine-entry-v1';
const SHA256_RE = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || productJson(Object.keys(value).sort()) !== productJson([...expected].sort())) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function sortedUnique(values) {
  return Array.isArray(values) && values.length === new Set(values).size
    && sameJson(values, [...values].sort());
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

function validateBridgeCount(bridgeResults) {
  if (!Array.isArray(bridgeResults)
    || bridgeResults.length < MINIMUM_BRIDGES
    || bridgeResults.length > MAXIMUM_BRIDGES) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_bridge_count_invalid',
      `declared-lifecycle spine entry requires ${MINIMUM_BRIDGES}-${MAXIMUM_BRIDGES} bridge results`,
    );
  }
}

function requireIndependent(records, selector, code, message) {
  if (new Set(records.map(selector)).size !== records.length) {
    throw new ClientFlowLifecycleSpineEntryError(code, message);
  }
}

function mappingSemantics(envelope) {
  return envelope.body.predicate.mappings.map(mapping => ({
    phaseIndex: mapping.phaseIndex,
    phaseRole: mapping.phaseRole,
    mappingKind: mapping.mappingKind,
    graphNodeId: mapping.graphNodeId,
    operationId: mapping.operationId,
    programSha256: mapping.programSha256,
    requestSemanticsSha256: mapping.requestSemanticsSha256,
  })).sort((left, right) => (
    left.phaseIndex - right.phaseIndex
      || left.mappingKind.localeCompare(right.mappingKind)
  ));
}

function coldSemantics(envelope) {
  const core = {
    schema: 'apc-client-flow-lifecycle-spine-cold-semantics.v1',
    adapterSha256: envelope.body.subject.cold.adapterSha256,
    mappings: mappingSemantics(envelope),
  };
  return {
    ...core,
    coldSemanticsSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-SPINE-COLD-SEMANTICS-V1',
      core,
    ),
  };
}

function matureSemantics(envelope) {
  const mature = envelope.body.subject.mature;
  const core = {
    schema: 'apc-client-flow-lifecycle-spine-mature-semantics.v1',
    adapterDigest: mature.adapterDigest,
    portableProgramDigest: mature.portableProgramDigest,
    graphDigest: mature.graphDigest,
    lifecycleDigest: mature.lifecycleDigest,
    artifactDigest: mature.artifactDigest,
    phaseCount: mature.phaseCount,
  };
  return {
    ...core,
    matureSemanticsSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-SPINE-MATURE-SEMANTICS-V1',
      core,
    ),
  };
}

function evidenceReference(envelope) {
  const mature = envelope.body.subject.mature;
  return {
    runId: mature.runId,
    bridgeStatementSha256: envelope.body.bridgeStatementSha256,
    coldCandidateSha256: envelope.body.subject.cold.candidateSha256,
    coldSourceSha256: envelope.body.subject.cold.sourceSha256,
    matureCandidateDigest: mature.candidateDigest,
    matureSourceDigest: mature.sourceDigest,
    evidenceLoopRootDigests: mature.evidenceLoopRootDigests,
    aliasEvidence: envelope.body.predicate.mappings.map(mapping => ({
      phaseIndex: mapping.phaseIndex,
      mappingKind: mapping.mappingKind,
      operationProjectionSha256: mapping.operationProjectionSha256,
      closureSha256s: mapping.closureSha256s,
    })).sort((left, right) => (
      left.phaseIndex - right.phaseIndex
        || left.mappingKind.localeCompare(right.mappingKind)
    )),
  };
}

function lifecycleEvidenceSetDigest(candidate) {
  return digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-SPINE-MATURE-EVIDENCE-SET-V1',
    candidate.source.evidence.map(item => item.evidenceLoopRootDigest).sort(),
  );
}

function typedArgumentDigest(payload) {
  if (!payload || payload.typedArguments === null
    || typeof payload.typedArguments !== 'object' || Array.isArray(payload.typedArguments)) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_private_input_unavailable',
      'declared-lifecycle spine entry requires locally inspectable sealed typed arguments',
    );
  }
  return digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-SPINE-PRIVATE-INPUT-V1',
    payload.typedArguments,
  );
}

export class ClientFlowLifecycleSpineEntryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowLifecycleSpineEntryError';
    this.code = code;
  }
}

export function compileClientFlowLifecycleSpineEntry({
  bridgeResults,
  journal,
  currentGraph,
  currentLifecycle,
  trustedKeyIds,
} = {}) {
  validateBridgeCount(bridgeResults);
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || typeof journal.readJob !== 'function'
    || typeof journal.readEvidenceLoop !== 'function') {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_journal_invalid',
      'declared-lifecycle spine entry requires one readable APC attempt journal',
    );
  }
  if (!Array.isArray(trustedKeyIds) || trustedKeyIds.length < 1
    || trustedKeyIds.some(value => typeof value !== 'string')) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_trust_invalid',
      'declared-lifecycle spine entry requires explicit trusted bridge signer identities',
    );
  }

  let records;
  try {
    records = bridgeResults.map(input => {
      const result = validateClientFlowLifecycleEvidenceBridgeResult(input, { trustedKeyIds });
      const envelope = result.bridge;
      const runId = envelope.body.subject.mature.runId;
      const row = journal.readLifecycleRun(runId);
      if (!row) {
        throw new ClientFlowLifecycleSpineEntryError(
          'client_flow_lifecycle_spine_run_missing',
          `declared lifecycle run ${runId} does not exist`,
        );
      }
      const payload = validateOperationGraphLifecycleRunRecord(row);
      const recompiled = compileEvidenceBackedAdapterCandidate({ journal, runId });
      if (!sameJson(recompiled, result.matureCandidate)
        || envelope.body.subject.mature.candidateDigest !== recompiled.candidateDigest
        || envelope.body.subject.mature.adapterDigest !== recompiled.adapterDigest
        || envelope.body.subject.mature.sourceDigest !== recompiled.source.sourceDigest
        || envelope.body.subject.mature.portableProgramDigest
          !== recompiled.portableProgram.portableProgramDigest) {
        throw new ClientFlowLifecycleSpineEntryError(
          'client_flow_lifecycle_spine_journal_detached',
          `bridge for lifecycle run ${runId} does not reproduce from the durable journal`,
        );
      }
      return {
        envelope,
        runId,
        row,
        payload,
        recompiled,
        privateTypedArgumentDigest: typedArgumentDigest(payload),
        privateEvidenceSetDigest: lifecycleEvidenceSetDigest(recompiled),
      };
    }).sort((left, right) => left.runId.localeCompare(right.runId));
  } catch (error) {
    if (error instanceof ClientFlowLifecycleSpineEntryError) throw error;
    throw new ClientFlowLifecycleSpineEntryError(
      error.code ?? 'client_flow_lifecycle_spine_bridge_invalid',
      error.message,
    );
  }

  requireIndependent(records, record => record.runId,
    'client_flow_lifecycle_spine_run_duplicate',
    'declared-lifecycle spine entry refuses duplicate lifecycle runs');
  requireIndependent(records, record => record.envelope.body.bridgeStatementSha256,
    'client_flow_lifecycle_spine_bridge_duplicate',
    'declared-lifecycle spine entry refuses duplicate bridge statements');
  requireIndependent(records, record => record.recompiled.candidateDigest,
    'client_flow_lifecycle_spine_candidate_duplicate',
    'declared-lifecycle spine entry requires independently forged mature candidates');
  requireIndependent(records, record => record.recompiled.source.sourceDigest,
    'client_flow_lifecycle_spine_source_duplicate',
    'declared-lifecycle spine entry requires independent mature evidence sources');
  requireIndependent(records, record => record.privateEvidenceSetDigest,
    'client_flow_lifecycle_spine_evidence_duplicate',
    'declared-lifecycle spine entry requires independent lifecycle evidence-loop sets');
  requireIndependent(records, record => record.row.sessionScopeId,
    'client_flow_lifecycle_spine_session_duplicate',
    'declared-lifecycle spine entry requires distinct private session bindings');
  requireIndependent(records, record => record.privateTypedArgumentDigest,
    'client_flow_lifecycle_spine_input_duplicate',
    'declared-lifecycle spine entry requires distinct private typed argument bindings');

  const expectedCold = coldSemantics(records[0].envelope);
  const expectedMature = matureSemantics(records[0].envelope);
  for (const record of records.slice(1)) {
    if (!sameJson(coldSemantics(record.envelope), expectedCold)) {
      throw new ClientFlowLifecycleSpineEntryError(
        'client_flow_lifecycle_spine_cold_semantics_mismatch',
        'bridges do not describe the same exact cold protocol-program semantics',
      );
    }
    if (!sameJson(matureSemantics(record.envelope), expectedMature)) {
      throw new ClientFlowLifecycleSpineEntryError(
        'client_flow_lifecycle_spine_mature_semantics_mismatch',
        'bridges do not reproduce one exact declared-lifecycle adapter identity',
      );
    }
  }

  const runIds = records.map(record => record.runId);
  let nativeResult;
  try {
    nativeResult = compileDeclaredLifecycleNativeSpine({
      journal,
      runIds,
      currentGraph,
      currentLifecycle,
      expectedAdapterDigest: expectedMature.adapterDigest,
      expectedPortableProgramDigest: expectedMature.portableProgramDigest,
    });
  } catch (error) {
    throw new ClientFlowLifecycleSpineEntryError(
      error.code ?? 'client_flow_lifecycle_spine_native_spine_failed',
      `unchanged native declared-lifecycle spine refused admission: ${error.message}`,
    );
  }
  const {
    reconciled,
    minimized,
    falsified,
    currentEvidence,
  } = nativeResult;

  const bridgeStatementSha256s = records
    .map(record => record.envelope.body.bridgeStatementSha256);
  const admission = {
    schema: 'apc-client-flow-lifecycle-spine-admission.v1',
    status: 'independent_matching_lifecycle_bridges_admitted',
    bridgeCount: records.length,
    runIds,
    bridgeStatementSha256s,
    coldSemantics: expectedCold,
    matureSemantics: expectedMature,
    evidenceReferences: records.map(record => evidenceReference(record.envelope)),
    independence: {
      distinctLifecycleRuns: records.length,
      distinctSessionBindings: records.length,
      distinctPrivateInputBindings: reconciled.independence.distinctInputBindings,
      distinctMatureCandidates: records.length,
      distinctMatureEvidenceSources: records.length,
      distinctLifecycleEvidenceSets: records.length,
      privateInputValuesIncluded: false,
      privateInputCommitmentsIncluded: false,
      sessionBindingsIncluded: false,
      verifiedPrivately: true,
    },
    bridgeIsCorrelationEvidenceOnly: true,
    nativeCandidateConstructorUnchanged: true,
    nativeReconciliationInputKind: 'lifecycle_run_ids',
  };
  const nativeSpine = {
    schema: 'apc-client-flow-native-declared-lifecycle-spine.v1',
    status: currentEvidence.status,
    inputKind: 'mature_journal_lifecycle_runs_only',
    r32ReconciliationDigest: reconciled.reconciliationDigest,
    r33MinimizationDigest: minimized.minimizationDigest,
    r34FalsificationDigest: falsified.falsificationDigest,
    r35CurrentEvidenceCheckDigest: currentEvidence.currentEvidenceCheckDigest,
    declaredLifecycleSpineImplementationsUnchanged: true,
    directNativeProductsRecomputedAndMatched: true,
    directNativeProductsIncludedTransitively: true,
    targetRequests: 0,
  };
  const decision = {
    schema: 'apc-client-flow-lifecycle-spine-entry-decision.v1',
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
    schema: 'apc-client-flow-lifecycle-spine-entry.v1',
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
  const entry = {
    ...core,
    spineEntrySha256: digestCore('APC-CLIENT-FLOW-LIFECYCLE-SPINE-ENTRY-V1', core),
  };
  validateClientFlowLifecycleSpineEntry(entry, { trustedKeyIds });
  return entry;
}

export function validateClientFlowLifecycleSpineEntry(input, { trustedKeyIds } = {}) {
  const value = clone(input);
  exactKeys(value, [
    'admission', 'admittedBridges', 'authority', 'currentEvidence', 'decision',
    'nativeSpine', 'schema', 'spineEntrySha256', 'spineEntryVersion', 'status',
    'targetRequests',
  ], 'declared-lifecycle spine entry');
  if (value.schema !== 'apc-client-flow-lifecycle-spine-entry.v1'
    || !['current_evidence_matched_candidate', 'invalidated_current_evidence'].includes(value.status)
    || value.spineEntryVersion !== SPINE_ENTRY_VERSION || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_invalid',
      'declared-lifecycle spine entry header or authority boundary is invalid',
    );
  }
  validateBridgeCount(value.admittedBridges);
  const bridges = value.admittedBridges.map(envelope =>
    validateClientFlowLifecycleEvidenceBridge(envelope, { trustedKeyIds }));
  const current = validateAdapterCurrentEvidenceCheck(value.currentEvidence);
  const falsified = current.sourceFalsification;
  const minimized = falsified.sourceMinimization;
  const reconciled = minimized.sourceReconciliation;

  exactKeys(value.admission, [
    'bridgeCount', 'bridgeIsCorrelationEvidenceOnly', 'bridgeStatementSha256s',
    'coldSemantics', 'evidenceReferences', 'independence', 'matureSemantics',
    'nativeCandidateConstructorUnchanged', 'nativeReconciliationInputKind', 'runIds',
    'schema', 'status',
  ], 'declared-lifecycle spine admission');
  exactKeys(value.admission.independence, [
    'distinctLifecycleEvidenceSets', 'distinctLifecycleRuns', 'distinctMatureCandidates',
    'distinctMatureEvidenceSources', 'distinctPrivateInputBindings',
    'distinctSessionBindings', 'privateInputCommitmentsIncluded',
    'privateInputValuesIncluded', 'sessionBindingsIncluded', 'verifiedPrivately',
  ], 'declared-lifecycle spine independence');
  const sortedBridges = [...bridges].sort((left, right) =>
    left.body.subject.mature.runId.localeCompare(right.body.subject.mature.runId));
  const runIds = sortedBridges.map(envelope => envelope.body.subject.mature.runId);
  const bridgeDigests = sortedBridges.map(envelope => envelope.body.bridgeStatementSha256);
  const matureCandidateDigests = sortedBridges
    .map(envelope => envelope.body.subject.mature.candidateDigest);
  const matureSourceDigests = sortedBridges
    .map(envelope => envelope.body.subject.mature.sourceDigest);
  const lifecycleEvidenceSetDigests = sortedBridges.map(envelope => digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-SPINE-MATURE-EVIDENCE-SET-V1',
    envelope.body.subject.mature.evidenceLoopRootDigests,
  ));
  const independence = value.admission.independence;
  if (value.admission.schema !== 'apc-client-flow-lifecycle-spine-admission.v1'
    || value.admission.status !== 'independent_matching_lifecycle_bridges_admitted'
    || value.admission.bridgeCount !== bridges.length
    || !sortedUnique(runIds) || new Set(bridgeDigests).size !== bridgeDigests.length
    || new Set(matureCandidateDigests).size !== bridges.length
    || new Set(matureSourceDigests).size !== bridges.length
    || new Set(lifecycleEvidenceSetDigests).size !== bridges.length
    || !sameJson(value.admission.runIds, runIds)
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
    || value.admission.nativeReconciliationInputKind !== 'lifecycle_run_ids'
    || independence.distinctLifecycleRuns !== bridges.length
    || independence.distinctSessionBindings !== bridges.length
    || independence.distinctPrivateInputBindings !== reconciled.independence.distinctInputBindings
    || independence.distinctPrivateInputBindings < MINIMUM_BRIDGES
    || independence.distinctMatureCandidates !== bridges.length
    || independence.distinctMatureEvidenceSources !== bridges.length
    || independence.distinctLifecycleEvidenceSets !== bridges.length
    || independence.privateInputValuesIncluded !== false
    || independence.privateInputCommitmentsIncluded !== false
    || independence.sessionBindingsIncluded !== false
    || independence.verifiedPrivately !== true) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_admission_invalid',
      'declared-lifecycle spine admission is stale or not independently bound',
    );
  }

  exactKeys(value.nativeSpine, [
    'declaredLifecycleSpineImplementationsUnchanged',
    'directNativeProductsIncludedTransitively', 'directNativeProductsRecomputedAndMatched',
    'inputKind', 'r32ReconciliationDigest', 'r33MinimizationDigest',
    'r34FalsificationDigest', 'r35CurrentEvidenceCheckDigest', 'schema', 'status',
    'targetRequests',
  ], 'client-flow native declared-lifecycle spine');
  if (value.nativeSpine.schema !== 'apc-client-flow-native-declared-lifecycle-spine.v1'
    || value.nativeSpine.status !== current.status
    || value.nativeSpine.inputKind !== 'mature_journal_lifecycle_runs_only'
    || value.nativeSpine.r32ReconciliationDigest !== reconciled.reconciliationDigest
    || value.nativeSpine.r33MinimizationDigest !== minimized.minimizationDigest
    || value.nativeSpine.r34FalsificationDigest !== falsified.falsificationDigest
    || value.nativeSpine.r35CurrentEvidenceCheckDigest !== current.currentEvidenceCheckDigest
    || value.nativeSpine.declaredLifecycleSpineImplementationsUnchanged !== true
    || value.nativeSpine.directNativeProductsRecomputedAndMatched !== true
    || value.nativeSpine.directNativeProductsIncludedTransitively !== true
    || value.nativeSpine.targetRequests !== 0
    || reconciled.adapter.adapterDigest !== value.admission.matureSemantics.adapterDigest
    || reconciled.adapter.portableProgram.portableProgramDigest
      !== value.admission.matureSemantics.portableProgramDigest) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_native_spine_invalid',
      'declared-lifecycle spine entry is detached from native R32-R35 products',
    );
  }

  exactKeys(value.decision, [
    'behavioralMinimizationPassed', 'currentEvidenceMatched', 'historicalReplayPassed',
    'independentBridgesAdmitted', 'mayDispatch', 'mayInstallWarmAdapter',
    'mayIssueCapability', 'mayProceedToLiveShadow', 'schema', 'status',
    'targetedAdversarialFalsificationPassed',
  ], 'declared-lifecycle spine decision');
  if (value.status !== current.status || value.decision.status !== current.status
    || value.decision.schema !== 'apc-client-flow-lifecycle-spine-entry-decision.v1'
    || value.decision.independentBridgesAdmitted !== true
    || value.decision.historicalReplayPassed !== true
    || value.decision.behavioralMinimizationPassed !== true
    || value.decision.targetedAdversarialFalsificationPassed !== true
    || value.decision.currentEvidenceMatched !== current.comparison.matched
    || value.decision.mayProceedToLiveShadow !== current.decision.mayProceedToLiveShadow
    || value.decision.mayIssueCapability !== false
    || value.decision.mayInstallWarmAdapter !== false
    || value.decision.mayDispatch !== false) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_decision_invalid',
      'declared-lifecycle spine decision is stale or authoritative',
    );
  }
  const core = { ...value };
  delete core.spineEntrySha256;
  if (!SHA256_RE.test(value.spineEntrySha256 ?? '')
    || value.spineEntrySha256 !== digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-SPINE-ENTRY-V1',
      core,
    )) {
    throw new ClientFlowLifecycleSpineEntryError(
      'client_flow_lifecycle_spine_digest_invalid',
      'declared-lifecycle spine entry digest is invalid',
    );
  }
  return value;
}

export const clientFlowLifecycleSpineEntryVersion = () => SPINE_ENTRY_VERSION;
