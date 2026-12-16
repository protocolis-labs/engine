import { createHash } from 'node:crypto';

import {
  compileEvidenceBackedAdapterCandidate,
  validateAdapterCandidate,
} from './adapter-candidate.mjs';
import { validateAdapterCurrentEvidenceCheck } from './adapter-current-evidence.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileDeclaredLifecycleNativeSpine,
  declaredLifecycleNativeSpineLimits,
} from './declared-lifecycle-native-spine.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';
import {
  projectPublisherProtocolLifecycleSource,
  validateProtocolLifecycleEvidenceBridge,
  validateProtocolLifecycleEvidenceBridgeResult,
} from './protocol-lifecycle-evidence-bridge.mjs';
import { recompilePublisherSdkLifecycleCandidate } from './publisher-sdk-lifecycle.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const SPINE_VERSION = 'r44g-e-b5i1p1-protocol-lifecycle-spine-entry-v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ProtocolLifecycleSpineEntryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProtocolLifecycleSpineEntryError';
    this.code = code;
  }
}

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
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_shape_invalid',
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
  return Array.isArray(values) && values.length === new Set(values).size
    && sameJson(values, [...values].sort());
}

function requireIndependent(records, selector, code, message) {
  if (new Set(records.map(selector)).size !== records.length) {
    throw new ProtocolLifecycleSpineEntryError(code, message);
  }
}

function typedArgumentDigest(payload) {
  if (!payload || payload.typedArguments === null
    || typeof payload.typedArguments !== 'object' || Array.isArray(payload.typedArguments)) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_private_input_unavailable',
      'protocol lifecycle spine requires locally inspectable sealed typed arguments',
    );
  }
  return digestCore('APC-PROTOCOL-LIFECYCLE-SPINE-PRIVATE-INPUT-V1', payload.typedArguments);
}

function matureEvidenceSetDigest(candidate) {
  return digestCore(
    'APC-PROTOCOL-LIFECYCLE-SPINE-MATURE-EVIDENCE-SET-V1',
    candidate.source.evidence.map(item => item.evidenceLoopRootDigest).sort(),
  );
}

function matureSemantics(mature) {
  const core = {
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
      'APC-PROTOCOL-LIFECYCLE-SPINE-MATURE-SEMANTICS-V1',
      core,
    ),
  };
}

function matureSubject(candidate, runId) {
  return {
    runId,
    candidateDigest: candidate.candidateDigest,
    adapterDigest: candidate.adapterDigest,
    sourceDigest: candidate.source.sourceDigest,
    graphDigest: candidate.source.graphDigest,
    lifecycleDigest: candidate.source.lifecycleDigest,
    artifactDigest: candidate.source.artifactDigest,
    portableProgramDigest: candidate.portableProgram.portableProgramDigest,
    phaseCount: candidate.portableProgram.lifecycle.phases.length,
    evidenceLoopRootDigests: candidate.source.evidence
      .map(item => item.evidenceLoopRootDigest).sort(),
  };
}

function evidenceReference(envelope) {
  const mature = envelope.body.subject.mature;
  return {
    runId: mature.runId,
    bridgeStatementSha256: envelope.body.bridgeStatementSha256,
    sourceCandidateDigest: envelope.body.subject.source.candidateDigest,
    sourceProtocolSha256: envelope.body.subject.source.sourceProtocolSha256,
    matureCandidateDigest: mature.candidateDigest,
    matureSourceDigest: mature.sourceDigest,
    evidenceLoopRootDigests: mature.evidenceLoopRootDigests,
    mappingSha256s: envelope.body.predicate.mappings
      .map(mapping => mapping.mappingSha256).sort(),
  };
}

function validateBridgeCount(bridgeResults) {
  const { minimumRuns, maximumRuns } = declaredLifecycleNativeSpineLimits;
  if (!Array.isArray(bridgeResults) || bridgeResults.length < minimumRuns
    || bridgeResults.length > maximumRuns) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_bridge_count_invalid',
      `protocol lifecycle spine requires ${minimumRuns}-${maximumRuns} bridge results`,
    );
  }
}

export function compileProtocolLifecycleSpineEntry({
  sourceCandidate,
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
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_journal_invalid',
      'protocol lifecycle spine requires one readable APC attempt journal',
    );
  }
  if (!Array.isArray(trustedKeyIds) || trustedKeyIds.length < 1
    || trustedKeyIds.some(value => typeof value !== 'string')) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_trust_invalid',
      'protocol lifecycle spine requires explicit trusted signer identities',
    );
  }
  let sourceProjection;
  try {
    sourceProjection = projectPublisherProtocolLifecycleSource(sourceCandidate);
  } catch (error) {
    throw new ProtocolLifecycleSpineEntryError(
      error.code ?? 'protocol_lifecycle_spine_source_invalid',
      error.message,
    );
  }

  let records;
  try {
    records = bridgeResults.map(input => {
      const result = validateProtocolLifecycleEvidenceBridgeResult(input, { trustedKeyIds });
      const envelope = result.bridge;
      const runId = envelope.body.subject.mature.runId;
      if (!sameJson(envelope.body.subject.source, sourceProjection.source)
        || !sameJson(envelope.body.predicate.mappings, sourceProjection.mappings)) {
        throw new ProtocolLifecycleSpineEntryError(
          'protocol_lifecycle_spine_source_detached',
          `bridge ${runId} does not reproduce from the supplied source candidate`,
        );
      }
      const row = journal.readLifecycleRun(runId);
      if (!row) {
        throw new ProtocolLifecycleSpineEntryError(
          'protocol_lifecycle_spine_run_missing',
          `protocol lifecycle run ${runId} is missing`,
        );
      }
      const payload = validateOperationGraphLifecycleRunRecord(row);
      const current = recompilePublisherSdkLifecycleCandidate(sourceProjection.candidate, {
        accountBinding: payload.graph.accountBinding,
      });
      const recompiled = compileEvidenceBackedAdapterCandidate({ journal, runId });
      validateAdapterCandidate(recompiled);
      if (!sameJson(current.graph, payload.graph)
        || !sameJson(current.lifecycle, payload.lifecycle)
        || !sameJson(recompiled, result.matureCandidate)
        || !sameJson(matureSubject(recompiled, runId), envelope.body.subject.mature)) {
        throw new ProtocolLifecycleSpineEntryError(
          'protocol_lifecycle_spine_journal_detached',
          `bridge ${runId} does not reproduce from the durable lifecycle journal`,
        );
      }
      return {
        envelope,
        runId,
        row,
        payload,
        recompiled,
        privateTypedArgumentDigest: typedArgumentDigest(payload),
        privateEvidenceSetDigest: matureEvidenceSetDigest(recompiled),
      };
    }).sort((left, right) => left.runId.localeCompare(right.runId));
  } catch (error) {
    if (error instanceof ProtocolLifecycleSpineEntryError) throw error;
    throw new ProtocolLifecycleSpineEntryError(
      error.code ?? 'protocol_lifecycle_spine_bridge_invalid',
      error.message,
    );
  }

  requireIndependent(records, record => record.runId,
    'protocol_lifecycle_spine_run_duplicate',
    'protocol lifecycle spine refuses duplicate lifecycle runs');
  requireIndependent(records, record => record.envelope.body.bridgeStatementSha256,
    'protocol_lifecycle_spine_bridge_duplicate',
    'protocol lifecycle spine refuses duplicate bridge statements');
  requireIndependent(records, record => record.recompiled.candidateDigest,
    'protocol_lifecycle_spine_candidate_duplicate',
    'protocol lifecycle spine requires independently forged mature candidates');
  requireIndependent(records, record => record.recompiled.source.sourceDigest,
    'protocol_lifecycle_spine_source_duplicate',
    'protocol lifecycle spine requires independent mature evidence sources');
  requireIndependent(records, record => record.privateEvidenceSetDigest,
    'protocol_lifecycle_spine_evidence_duplicate',
    'protocol lifecycle spine requires independent lifecycle evidence sets');
  requireIndependent(records, record => record.row.sessionScopeId,
    'protocol_lifecycle_spine_session_duplicate',
    'protocol lifecycle spine requires distinct private session bindings');
  requireIndependent(records, record => record.privateTypedArgumentDigest,
    'protocol_lifecycle_spine_input_duplicate',
    'protocol lifecycle spine requires distinct private typed inputs');

  const expectedMature = matureSemantics(records[0].envelope.body.subject.mature);
  if (records.slice(1).some(record => !sameJson(
    matureSemantics(record.envelope.body.subject.mature),
    expectedMature,
  ))) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_mature_semantics_mismatch',
      'protocol lifecycle bridges do not reproduce one portable mature adapter identity',
    );
  }

  const runIds = records.map(record => record.runId);
  const nativeResult = compileDeclaredLifecycleNativeSpine({
    journal,
    runIds,
    currentGraph,
    currentLifecycle,
    expectedAdapterDigest: expectedMature.adapterDigest,
    expectedPortableProgramDigest: expectedMature.portableProgramDigest,
  });
  const { reconciled, minimized, falsified, currentEvidence } = nativeResult;
  const bridgeStatementSha256s = records
    .map(record => record.envelope.body.bridgeStatementSha256);
  const admission = {
    schema: 'apc-protocol-lifecycle-spine-admission.v1',
    status: 'independent_matching_source_lifecycle_bridges_admitted',
    bridgeCount: records.length,
    runIds,
    bridgeStatementSha256s,
    sourceSemantics: sourceProjection.source,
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
    sourceCandidateIncludedByReferenceOnly: true,
    bridgeIsAttestationEvidenceOnly: true,
    nativeCandidateConstructorUnchanged: true,
    nativeReconciliationInputKind: 'lifecycle_run_ids',
  };
  const nativeSpine = {
    schema: 'apc-native-declared-lifecycle-spine.v1',
    status: currentEvidence.status,
    inputKind: 'mature_journal_lifecycle_runs_only',
    r32ReconciliationDigest: reconciled.reconciliationDigest,
    r33MinimizationDigest: minimized.minimizationDigest,
    r34FalsificationDigest: falsified.falsificationDigest,
    r35CurrentEvidenceCheckDigest: currentEvidence.currentEvidenceCheckDigest,
    nativeSpineHelper: 'declared-lifecycle-native-spine',
    declaredLifecycleSpineImplementationsUnchanged: true,
    directNativeProductsRecomputedAndMatched: true,
    directNativeProductsIncludedTransitively: true,
    targetRequests: 0,
  };
  const decision = {
    schema: 'apc-protocol-lifecycle-spine-entry-decision.v1',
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
    schema: 'apc-protocol-lifecycle-spine-entry.v1',
    status: currentEvidence.status,
    spineEntryVersion: SPINE_VERSION,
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
    spineEntrySha256: digestCore('APC-PROTOCOL-LIFECYCLE-SPINE-ENTRY-V1', core),
  };
  validateProtocolLifecycleSpineEntry(entry, {
    trustedKeyIds,
    sourceCandidate: sourceProjection.candidate,
  });
  return entry;
}

export function validateProtocolLifecycleSpineEntry(input, {
  trustedKeyIds,
  sourceCandidate,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'admission', 'admittedBridges', 'authority', 'currentEvidence', 'decision',
    'nativeSpine', 'schema', 'spineEntrySha256', 'spineEntryVersion', 'status',
    'targetRequests',
  ], 'protocol lifecycle spine entry');
  if (value.schema !== 'apc-protocol-lifecycle-spine-entry.v1'
    || !['current_evidence_matched_candidate', 'invalidated_current_evidence']
      .includes(value.status)
    || value.spineEntryVersion !== SPINE_VERSION || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_invalid',
      'protocol lifecycle spine header or authority boundary is invalid',
    );
  }
  validateBridgeCount(value.admittedBridges);
  const bridges = value.admittedBridges.map(envelope =>
    validateProtocolLifecycleEvidenceBridge(envelope, { trustedKeyIds }));
  const sourceProjection = projectPublisherProtocolLifecycleSource(sourceCandidate);
  const current = validateAdapterCurrentEvidenceCheck(value.currentEvidence);
  const falsified = current.sourceFalsification;
  const minimized = falsified.sourceMinimization;
  const reconciled = minimized.sourceReconciliation;

  exactKeys(value.admission, [
    'bridgeCount', 'bridgeIsAttestationEvidenceOnly', 'bridgeStatementSha256s',
    'evidenceReferences', 'independence', 'matureSemantics',
    'nativeCandidateConstructorUnchanged', 'nativeReconciliationInputKind', 'runIds',
    'schema', 'sourceCandidateIncludedByReferenceOnly', 'sourceSemantics', 'status',
  ], 'protocol lifecycle spine admission');
  exactKeys(value.admission.independence, [
    'distinctLifecycleEvidenceSets', 'distinctLifecycleRuns', 'distinctMatureCandidates',
    'distinctMatureEvidenceSources', 'distinctPrivateInputBindings',
    'distinctSessionBindings', 'privateInputCommitmentsIncluded',
    'privateInputValuesIncluded', 'sessionBindingsIncluded', 'verifiedPrivately',
  ], 'protocol lifecycle spine independence');
  const sortedBridges = [...bridges].sort((left, right) =>
    left.body.subject.mature.runId.localeCompare(right.body.subject.mature.runId));
  const runIds = sortedBridges.map(envelope => envelope.body.subject.mature.runId);
  const bridgeDigests = sortedBridges.map(envelope => envelope.body.bridgeStatementSha256);
  const matureCandidateDigests = sortedBridges
    .map(envelope => envelope.body.subject.mature.candidateDigest);
  const matureSourceDigests = sortedBridges
    .map(envelope => envelope.body.subject.mature.sourceDigest);
  const evidenceSetDigests = sortedBridges.map(envelope => digestCore(
    'APC-PROTOCOL-LIFECYCLE-SPINE-MATURE-EVIDENCE-SET-V1',
    envelope.body.subject.mature.evidenceLoopRootDigests,
  ));
  const expectedMature = matureSemantics(sortedBridges[0].body.subject.mature);
  const independence = value.admission.independence;
  if (value.admission.schema !== 'apc-protocol-lifecycle-spine-admission.v1'
    || value.admission.status
      !== 'independent_matching_source_lifecycle_bridges_admitted'
    || value.admission.bridgeCount !== bridges.length
    || !sortedUnique(runIds) || new Set(bridgeDigests).size !== bridges.length
    || new Set(matureCandidateDigests).size !== bridges.length
    || new Set(matureSourceDigests).size !== bridges.length
    || new Set(evidenceSetDigests).size !== bridges.length
    || !sameJson(value.admission.runIds, runIds)
    || !sameJson(value.admission.bridgeStatementSha256s, bridgeDigests)
    || !sameJson(value.admission.sourceSemantics, sourceProjection.source)
    || !sameJson(value.admission.matureSemantics, expectedMature)
    || sortedBridges.some(envelope =>
      !sameJson(envelope.body.subject.source, sourceProjection.source)
      || !sameJson(envelope.body.predicate.mappings, sourceProjection.mappings)
      || !sameJson(matureSemantics(envelope.body.subject.mature), expectedMature))
    || !sameJson(value.admission.evidenceReferences,
      sortedBridges.map(envelope => evidenceReference(envelope)))
    || value.admission.sourceCandidateIncludedByReferenceOnly !== true
    || value.admission.bridgeIsAttestationEvidenceOnly !== true
    || value.admission.nativeCandidateConstructorUnchanged !== true
    || value.admission.nativeReconciliationInputKind !== 'lifecycle_run_ids'
    || independence.distinctLifecycleRuns !== bridges.length
    || independence.distinctSessionBindings !== bridges.length
    || independence.distinctPrivateInputBindings !== reconciled.independence.distinctInputBindings
    || independence.distinctPrivateInputBindings < declaredLifecycleNativeSpineLimits.minimumRuns
    || independence.distinctMatureCandidates !== bridges.length
    || independence.distinctMatureEvidenceSources !== bridges.length
    || independence.distinctLifecycleEvidenceSets !== bridges.length
    || independence.privateInputValuesIncluded !== false
    || independence.privateInputCommitmentsIncluded !== false
    || independence.sessionBindingsIncluded !== false
    || independence.verifiedPrivately !== true) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_admission_invalid',
      'protocol lifecycle spine admission is stale or not independently bound',
    );
  }

  exactKeys(value.nativeSpine, [
    'declaredLifecycleSpineImplementationsUnchanged',
    'directNativeProductsIncludedTransitively', 'directNativeProductsRecomputedAndMatched',
    'inputKind', 'nativeSpineHelper', 'r32ReconciliationDigest',
    'r33MinimizationDigest', 'r34FalsificationDigest', 'r35CurrentEvidenceCheckDigest',
    'schema', 'status', 'targetRequests',
  ], 'native declared lifecycle spine');
  if (value.nativeSpine.schema !== 'apc-native-declared-lifecycle-spine.v1'
    || value.nativeSpine.status !== current.status
    || value.nativeSpine.inputKind !== 'mature_journal_lifecycle_runs_only'
    || value.nativeSpine.nativeSpineHelper !== 'declared-lifecycle-native-spine'
    || value.nativeSpine.r32ReconciliationDigest !== reconciled.reconciliationDigest
    || value.nativeSpine.r33MinimizationDigest !== minimized.minimizationDigest
    || value.nativeSpine.r34FalsificationDigest !== falsified.falsificationDigest
    || value.nativeSpine.r35CurrentEvidenceCheckDigest !== current.currentEvidenceCheckDigest
    || value.nativeSpine.declaredLifecycleSpineImplementationsUnchanged !== true
    || value.nativeSpine.directNativeProductsRecomputedAndMatched !== true
    || value.nativeSpine.directNativeProductsIncludedTransitively !== true
    || value.nativeSpine.targetRequests !== 0
    || reconciled.adapter.adapterDigest !== expectedMature.adapterDigest
    || reconciled.adapter.portableProgram.portableProgramDigest
      !== expectedMature.portableProgramDigest) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_native_invalid',
      'protocol lifecycle spine is detached from native R32-R35 products',
    );
  }

  exactKeys(value.decision, [
    'behavioralMinimizationPassed', 'currentEvidenceMatched', 'historicalReplayPassed',
    'independentBridgesAdmitted', 'mayDispatch', 'mayInstallWarmAdapter',
    'mayIssueCapability', 'mayProceedToLiveShadow', 'schema', 'status',
    'targetedAdversarialFalsificationPassed',
  ], 'protocol lifecycle spine decision');
  if (value.status !== current.status || value.decision.status !== current.status
    || value.decision.schema !== 'apc-protocol-lifecycle-spine-entry-decision.v1'
    || value.decision.independentBridgesAdmitted !== true
    || value.decision.historicalReplayPassed !== true
    || value.decision.behavioralMinimizationPassed !== true
    || value.decision.targetedAdversarialFalsificationPassed !== true
    || value.decision.currentEvidenceMatched !== current.comparison.matched
    || value.decision.mayProceedToLiveShadow !== current.decision.mayProceedToLiveShadow
    || value.decision.mayIssueCapability !== false
    || value.decision.mayInstallWarmAdapter !== false
    || value.decision.mayDispatch !== false) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_decision_invalid',
      'protocol lifecycle spine decision is stale or authoritative',
    );
  }
  const core = { ...value };
  delete core.spineEntrySha256;
  if (!SHA256_RE.test(value.spineEntrySha256 ?? '')
    || value.spineEntrySha256 !== digestCore(
      'APC-PROTOCOL-LIFECYCLE-SPINE-ENTRY-V1',
      core,
    )) {
    throw new ProtocolLifecycleSpineEntryError(
      'protocol_lifecycle_spine_digest_invalid',
      'protocol lifecycle spine digest is invalid',
    );
  }
  return value;
}

export const protocolLifecycleSpineEntryVersion = () => SPINE_VERSION;
