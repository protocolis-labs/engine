import { createHash } from 'node:crypto';

import {
  validateApplicationSecurityPhaseIntent,
  validateApplicationSecurityPhaseSettlement,
} from './application-security-phase-evidence.mjs';
import {
  validateAuthenticatedBrokerFreshCaptureClosure,
} from './authenticated-broker-fresh-capture-closure.mjs';
import {
  validateAuthenticatedSourceBrokerSecurityClosure,
} from './authenticated-source-broker-security-closure.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateActionEvidenceLoop } from './dev-action-manifest.mjs';
import {
  destinationTransportWitnessSha256,
  validateDestinationTransportWitness,
} from './destination-fault-adapter.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-application-family-qualification.v1+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-application-family-qualification/v1';
const EVIDENCE_KINDS = [
  'intended_action',
  'authorized_request',
  'before_observation',
  'response',
  'state_change',
  'independent_readback',
  'settlement',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedApplicationFamilyQualificationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedApplicationFamilyQualificationError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 8_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value, field) {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_qualification_invalid',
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
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_qualification_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    productionAuthority: false,
  };
}

function qualificationBoundary() {
  return {
    qualificationOnly: true,
    independentTrialCount: 2,
    completeD3Revalidated: true,
    publicHttpsTransportRevalidated: true,
    terminalCleanupRevalidated: true,
    realOriginQualified: true,
    productionAuthority: false,
  };
}

function argumentDigest(run) {
  if (SHA256_HEX.test(run.payload?.argumentDigest ?? '')) {
    return run.payload.argumentDigest;
  }
  return sha256(productJson(run.payload?.typedArguments));
}

function readTrialContext({ journal, runId, trustedKeyIds }) {
  if (!journal || !UUID.test(runId ?? '') || !Array.isArray(trustedKeyIds)
    || trustedKeyIds.length < 1) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_input_invalid',
      'D4 trial loading requires one exact journal, run ID, and trust root',
    );
  }
  let lifecycleRun;
  let sourceSandwich;
  let chronology;
  let brokerLifecycleEvidence;
  let durableD3b;
  let durableD3c;
  try {
    lifecycleRun = journal.readLifecycleRun(runId);
    sourceSandwich = journal.readAuthenticatedSourceSandwich(runId);
    chronology = journal.authenticatedSourceSandwichClosureContext(runId);
    brokerLifecycleEvidence = journal
      .readApplicationBrokerLifecycleValueFlowEvidence(runId);
    durableD3b = journal.readAuthenticatedSourceSecurityClosure(runId);
    durableD3c = journal.readAuthenticatedFreshCaptureClosure(runId);
  } catch (error) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      error.code ?? 'authenticated_application_family_trial_durable_invalid',
      `D4 trial durable read failed: ${error.message}`,
    );
  }
  const edges = lifecycleRun?.payload?.settledEdges ?? [];
  const phaseEvidenceRecords = edges.map(edge => (
    journal.readApplicationSecurityPhaseEvidence(edge.childJobId)
  ));
  const operationEvidenceRecords = edges.map(edge => (
    journal.readApplicationBrokerOperationValueFlowEvidence(edge.childJobId)
  ));
  if (lifecycleRun?.phase !== 'complete'
    || lifecycleRun.publicState?.lifecycleComplete !== true
    || lifecycleRun.publicState?.cleanupAbsenceProved !== true
    || lifecycleRun.payload?.lifecycle?.phases?.length !== edges.length
    || edges.length < 2
    || edges.at(-1)?.effectRole !== 'cleanup'
    || !sourceSandwich || !brokerLifecycleEvidence || !durableD3b || !durableD3c) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_incomplete',
      'D4 requires one complete D3B2 lifecycle with durable terminal cleanup',
    );
  }
  let d3b;
  let d3c;
  try {
    d3b = validateAuthenticatedSourceBrokerSecurityClosure(
      durableD3b.closure,
      {
        lifecycleRun,
        sourceSandwich,
        chronology,
        brokerLifecycleEvidence,
        phaseEvidenceRecords,
        operationEvidenceRecords,
        trustedKeyIds,
      },
    );
    d3c = validateAuthenticatedBrokerFreshCaptureClosure(
      durableD3c.closure,
      {
        lifecycleRun,
        sourceSandwich,
        chronology,
        brokerLifecycleEvidence,
        phaseEvidenceRecords,
        operationEvidenceRecords,
        d3bClosure: durableD3b.closure,
        preCapture: durableD3c.preCapture,
        postCapture: durableD3c.postCapture,
        trustedKeyIds,
      },
    );
  } catch (error) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      error.code ?? 'authenticated_application_family_trial_d3_invalid',
      `D4 trial D3 revalidation failed: ${error.message}`,
    );
  }
  return {
    journal,
    lifecycleRun,
    sourceSandwich,
    chronology,
    brokerLifecycleEvidence,
    durableD3b,
    durableD3c,
    d3b,
    d3c,
    phaseEvidenceRecords,
  };
}

function sourceFamily(source) {
  return {
    applicationOrigin: source.applicationOrigin,
    authenticatedEntryUrl: source.authenticatedEntry.url,
    sourceCandidateSha256: source.candidateSha256,
    sourceCandidateSourceSha256: source.candidateSourceSha256,
    sourceArtifactSetSha256: source.artifactSetSha256,
    sourceCausalClosureSha256: source.causalClosureSha256,
    sourceProtocolProjectionSha256: source.protocolProjectionSha256,
    sourceSubjectsSha256: sha256(productJson(source.subjects)),
    sourceProgramsSha256: sha256(productJson(source.protocolPrograms)),
  };
}

function phaseTrialSummary(context, phase, index) {
  const { journal, lifecycleRun, phaseEvidenceRecords } = context;
  const edge = lifecycleRun.payload.settledEdges[index];
  const record = phaseEvidenceRecords[index];
  let intent;
  let settlement;
  let witness;
  let evidence;
  try {
    intent = validateApplicationSecurityPhaseIntent(record?.phaseIntent, {
      trustedKeyIds: [context.d3b.keyId],
      nowMs: Number.MAX_SAFE_INTEGER,
      allowExpired: true,
    });
    settlement = validateApplicationSecurityPhaseSettlement(
      record?.phaseSettlement,
      {
        phaseIntent: record?.phaseIntent,
        trustedKeyIds: [context.d3b.keyId],
      },
    );
    witness = validateDestinationTransportWitness(intent.job?.witness);
    evidence = journal.readEvidenceLoop(edge.evidenceLoopRootDigest);
    validateActionEvidenceLoop(evidence?.loop);
  } catch (error) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      error.code ?? 'authenticated_application_family_trial_phase_invalid',
      `D4 trial phase ${index} is invalid: ${error.message}`,
    );
  }
  const binding = journal.readSettlementBinding(record.attemptId);
  const bindings = journal.readSettlementBindingsForJob(edge.childJobId);
  const attempt = journal.read(record.attemptId);
  const job = journal.readJob(edge.childJobId);
  const d3Phase = context.d3b.phases[index];
  const exactDispatchIntentCount = attempt?.events?.filter(
    event => event.phase === 'dispatch_intent_durable',
  ).length;
  const exactJobDispatchIntentCount = job?.events?.filter(
    event => event.phase === 'dispatch_intent_durable',
  ).length;
  const evidenceKinds = evidence?.loop?.events?.map(event => event.kind);
  if (!binding || bindings.length !== 1 || binding.attemptId !== record.attemptId
    || binding.jobId !== edge.childJobId
    || binding.approvalSha256 !== intent.identity.approvalSha256
    || binding.resolvedRequestSha256 !== intent.identity.requestDigest
    || binding.sessionScopeId !== lifecycleRun.sessionScopeId
    || attempt?.kind !== 'settlement' || attempt.phase !== 'settled_success'
    || exactDispatchIntentCount !== 1 || job?.phase !== 'verified'
    || exactJobDispatchIntentCount !== 1
    || evidence?.kind !== 'dev_action'
    || evidence.attemptId !== record.attemptId
    || evidence.jobId !== edge.childJobId
    || evidence.rootDigest !== edge.evidenceLoopRootDigest
    || !sameJson(evidenceKinds, EVIDENCE_KINDS)
    || settlement.predicate.terminalStatus !== 'verified'
    || settlement.predicate.mutationDispatches !== 1
    || settlement.predicate.automaticRedispatch !== false
    || witness.targetClass !== 'public_https'
    || witness.targetOrigin !== lifecycleRun.payload.graph.origin
    || new URL(witness.targetOrigin).protocol !== 'https:'
    || phase.index !== index || phase.role !== edge.effectRole
    || d3Phase.phaseIndex !== index || d3Phase.phaseRole !== phase.role) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      witness?.targetClass === 'numeric_loopback_conformance'
        ? 'authenticated_application_family_trial_real_origin_required'
        : 'authenticated_application_family_trial_phase_detached',
      'D4 phase lacks one public-HTTPS mutation, independent readback, or exact durable join',
    );
  }
  return {
    schema: 'apc-authenticated-application-family-trial-phase.v1',
    phaseIndex: index,
    phaseRole: phase.role,
    effectNodeId: phase.effectNodeId,
    childJobId: edge.childJobId,
    attemptId: record.attemptId,
    approvalSha256: binding.approvalSha256,
    requestDigest: intent.identity.requestDigest,
    operationProjectionSha256: d3Phase.operationProjectionSha256,
    operationValueFlowAttestationSha256:
      d3Phase.operationValueFlowAttestationSha256,
    phaseIntentSha256: d3Phase.phaseIntentSha256,
    phaseSettlementSha256: d3Phase.phaseSettlementSha256,
    evidenceLoopRootDigest: edge.evidenceLoopRootDigest,
    destinationTransportWitnessSha256:
      destinationTransportWitnessSha256(witness),
    targetClass: witness.targetClass,
    targetOrigin: witness.targetOrigin,
    mutationDispatches: 1,
    automaticRedispatch: false,
    independentReadbackVerified: true,
  };
}

function checkedTrialSummary(input, field = 'D4 trial') {
  const value = clone(input, field);
  exactKeys(value, [
    'accountBindingSha256', 'applicationOrigin', 'argumentDigest',
    'authenticatedEntryUrl', 'd3aClosureSha256', 'd3bClosureSha256',
    'd3cClosureSha256', 'd3cPostCaptureSha256', 'd3cPreCaptureSha256',
    'completedAtMs', 'graphDigest', 'lifecycleDigest',
    'lifecycleValueFlowAttestationSha256',
    'operationFamilySha256', 'phaseCount', 'phases', 'runId', 'schema',
    'sessionRefDigest', 'sessionScopeId', 'signerKeyId',
    'sourceArtifactSetSha256', 'sourceCandidateSha256',
    'sourceCandidateSourceSha256', 'sourceCausalClosureSha256',
    'sourceCurrentAtAdmission', 'sourceFamilySha256',
    'sourceProgramsSha256', 'sourceProtocolProjectionSha256',
    'sourceSubjectsSha256', 'status', 'terminalCleanupAbsenceProved',
    'terminalRole', 'valueFlowSemanticsSha256',
  ], field);
  if (value.schema !== 'apc-authenticated-application-family-trial.v1'
    || value.status !== 'complete_real_origin_d3_revalidated'
    || !UUID.test(value.runId ?? '')
    || !KEY_ID.test(value.signerKeyId ?? '')
    || typeof value.sessionScopeId !== 'string' || value.sessionScopeId.length < 16
    || typeof value.applicationOrigin !== 'string'
    || typeof value.authenticatedEntryUrl !== 'string'
    || value.sourceCurrentAtAdmission !== true
    || value.terminalCleanupAbsenceProved !== true
    || value.terminalRole !== 'cleanup'
    || !Number.isSafeInteger(value.completedAtMs) || value.completedAtMs < 0
    || !Number.isSafeInteger(value.phaseCount) || value.phaseCount < 2
    || !Array.isArray(value.phases) || value.phases.length !== value.phaseCount
    || [
      value.accountBindingSha256, value.argumentDigest, value.d3aClosureSha256,
      value.d3bClosureSha256, value.d3cClosureSha256,
      value.d3cPostCaptureSha256, value.d3cPreCaptureSha256,
      value.graphDigest, value.lifecycleDigest,
      value.lifecycleValueFlowAttestationSha256, value.operationFamilySha256,
      value.sessionRefDigest, value.sourceArtifactSetSha256,
      value.sourceCandidateSha256, value.sourceCandidateSourceSha256,
      value.sourceCausalClosureSha256, value.sourceFamilySha256,
      value.sourceProgramsSha256, value.sourceProtocolProjectionSha256,
      value.sourceSubjectsSha256, value.valueFlowSemanticsSha256,
    ].some(digest => !SHA256_HEX.test(digest ?? ''))) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_summary_invalid',
      `${field} header is invalid or incomplete`,
    );
  }
  let origin;
  let entry;
  try {
    origin = new URL(value.applicationOrigin);
    entry = new URL(value.authenticatedEntryUrl);
  } catch {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_origin_invalid',
      `${field} origin is invalid`,
    );
  }
  if (origin.protocol !== 'https:' || origin.origin !== value.applicationOrigin
    || entry.protocol !== 'https:' || entry.origin !== value.applicationOrigin) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_real_origin_required',
      `${field} is not one exact public HTTPS application family`,
    );
  }
  for (const [index, phase] of value.phases.entries()) {
    exactKeys(phase, [
      'approvalSha256', 'attemptId', 'automaticRedispatch', 'childJobId',
      'destinationTransportWitnessSha256', 'effectNodeId',
      'evidenceLoopRootDigest', 'independentReadbackVerified',
      'mutationDispatches', 'operationProjectionSha256',
      'operationValueFlowAttestationSha256', 'phaseIndex', 'phaseIntentSha256',
      'phaseRole', 'phaseSettlementSha256', 'requestDigest', 'schema',
      'targetClass', 'targetOrigin',
    ], `${field} phase ${index}`);
    if (phase.schema !== 'apc-authenticated-application-family-trial-phase.v1'
      || phase.phaseIndex !== index || typeof phase.phaseRole !== 'string'
      || phase.phaseRole.length < 1 || typeof phase.effectNodeId !== 'string'
      || phase.effectNodeId.length < 1 || !UUID.test(phase.childJobId ?? '')
      || !UUID.test(phase.attemptId ?? '')
      || [
        phase.approvalSha256, phase.destinationTransportWitnessSha256,
        phase.evidenceLoopRootDigest, phase.operationProjectionSha256,
        phase.operationValueFlowAttestationSha256, phase.phaseIntentSha256,
        phase.phaseSettlementSha256, phase.requestDigest,
      ].some(digest => !SHA256_HEX.test(digest ?? ''))
      || phase.targetClass !== 'public_https'
      || phase.targetOrigin !== value.applicationOrigin
      || phase.mutationDispatches !== 1 || phase.automaticRedispatch !== false
      || phase.independentReadbackVerified !== true) {
      throw new AuthenticatedApplicationFamilyQualificationError(
        'authenticated_application_family_trial_phase_summary_invalid',
        `${field} phase ${index} is invalid, non-public, or incomplete`,
      );
    }
  }
  const sourceFamilyValue = {
    applicationOrigin: value.applicationOrigin,
    authenticatedEntryUrl: value.authenticatedEntryUrl,
    sourceCandidateSha256: value.sourceCandidateSha256,
    sourceCandidateSourceSha256: value.sourceCandidateSourceSha256,
    sourceArtifactSetSha256: value.sourceArtifactSetSha256,
    sourceCausalClosureSha256: value.sourceCausalClosureSha256,
    sourceProtocolProjectionSha256: value.sourceProtocolProjectionSha256,
    sourceSubjectsSha256: value.sourceSubjectsSha256,
    sourceProgramsSha256: value.sourceProgramsSha256,
  };
  const operationFamily = value.phases.map(phase => ({
    phaseIndex: phase.phaseIndex,
    phaseRole: phase.phaseRole,
    effectNodeId: phase.effectNodeId,
    operationProjectionSha256: phase.operationProjectionSha256,
  }));
  if (value.sourceFamilySha256 !== sha256(productJson(sourceFamilyValue))
    || value.operationFamilySha256 !== sha256(productJson(operationFamily))) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_family_digest_invalid',
      `${field} source or operation family digest is stale`,
    );
  }
  return value;
}

export function loadAuthenticatedApplicationFamilyTrialEvidence(input = {}) {
  const context = readTrialContext(input);
  const { lifecycleRun, d3b, d3c, durableD3b, durableD3c } = context;
  const source = d3b.d3a.pre.sourceProjection;
  const family = sourceFamily(source);
  const phases = lifecycleRun.payload.lifecycle.phases.map((phase, index) => (
    phaseTrialSummary(context, phase, index)
  ));
  const prePredicate = d3b.d3a.pre.pair.source.statement.predicate;
  const preRevalidation = d3b.d3a.pre.pair.revalidation.statement.predicate;
  const acceptedAtMs = d3b.d3a.pre.preEvidence.acceptedAtMs;
  const sourceCurrentAtAdmission = prePredicate.createdAtMs <= acceptedAtMs
    && acceptedAtMs <= prePredicate.expiresAtMs
    && preRevalidation.revalidatedAtMs <= acceptedAtMs
    && acceptedAtMs <= preRevalidation.expiresAtMs;
  const trial = {
    schema: 'apc-authenticated-application-family-trial.v1',
    status: 'complete_real_origin_d3_revalidated',
    runId: lifecycleRun.runId,
    applicationOrigin: family.applicationOrigin,
    authenticatedEntryUrl: family.authenticatedEntryUrl,
    graphDigest: lifecycleRun.graphDigest,
    lifecycleDigest: lifecycleRun.lifecycleDigest,
    accountBindingSha256: lifecycleRun.accountBindingSha256,
    sessionScopeId: lifecycleRun.sessionScopeId,
    sessionRefDigest: lifecycleRun.payload.sessionRefDigest,
    argumentDigest: argumentDigest(lifecycleRun),
    sourceCandidateSha256: family.sourceCandidateSha256,
    sourceCandidateSourceSha256: family.sourceCandidateSourceSha256,
    sourceArtifactSetSha256: family.sourceArtifactSetSha256,
    sourceCausalClosureSha256: family.sourceCausalClosureSha256,
    sourceProtocolProjectionSha256: family.sourceProtocolProjectionSha256,
    sourceSubjectsSha256: family.sourceSubjectsSha256,
    sourceProgramsSha256: family.sourceProgramsSha256,
    sourceFamilySha256: sha256(productJson(family)),
    lifecycleValueFlowAttestationSha256:
      d3b.lifecycleValueFlow.artifact.attestationSha256,
    valueFlowSemanticsSha256: d3b.lifecycleValueFlow.proof.valueFlowSemanticsSha256,
    operationFamilySha256: sha256(productJson(phases.map(phase => ({
      phaseIndex: phase.phaseIndex,
      phaseRole: phase.phaseRole,
      effectNodeId: phase.effectNodeId,
      operationProjectionSha256: phase.operationProjectionSha256,
    })))),
    d3aClosureSha256: d3b.d3a.closure.closureSha256,
    d3bClosureSha256: durableD3b.closureSha256,
    d3cClosureSha256: durableD3c.closure.closureSha256,
    d3cPreCaptureSha256: d3c.preCapture.captureSha256,
    d3cPostCaptureSha256: d3c.postCapture.captureSha256,
    completedAtMs: durableD3c.createdMs,
    signerKeyId: d3c.keyId,
    phaseCount: phases.length,
    phases,
    terminalRole: lifecycleRun.payload.settledEdges.at(-1).effectRole,
    terminalCleanupAbsenceProved: true,
    sourceCurrentAtAdmission,
  };
  return checkedTrialSummary(trial);
}

function distinct(values, field) {
  if (new Set(values).size !== values.length) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trials_not_independent',
      `D4 trials reuse ${field}`,
    );
  }
}

function checkedTrials(input) {
  if (!Array.isArray(input) || input.length !== 2) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_cardinality',
      'D4 requires exactly two independently operated real-origin trials',
    );
  }
  const trials = input.map((trial, index) => checkedTrialSummary(
    trial,
    `D4 trial ${index}`,
  ));
  const equalityFields = [
    'applicationOrigin', 'authenticatedEntryUrl', 'graphDigest',
    'lifecycleDigest', 'accountBindingSha256', 'sourceCandidateSha256',
    'sourceCandidateSourceSha256', 'sourceArtifactSetSha256',
    'sourceCausalClosureSha256', 'sourceProtocolProjectionSha256',
    'sourceSubjectsSha256', 'sourceProgramsSha256', 'sourceFamilySha256',
    'valueFlowSemanticsSha256', 'operationFamilySha256', 'signerKeyId',
    'phaseCount',
  ];
  for (const field of equalityFields) {
    if (trials[0][field] !== trials[1][field]) {
      throw new AuthenticatedApplicationFamilyQualificationError(
        'authenticated_application_family_trials_family_mismatch',
        `D4 trials differ in ${field}`,
      );
    }
  }
  for (const [index, phase] of trials[0].phases.entries()) {
    const other = trials[1].phases[index];
    for (const field of [
      'phaseIndex', 'phaseRole', 'effectNodeId', 'operationProjectionSha256',
      'targetClass', 'targetOrigin',
    ]) {
      if (phase[field] !== other[field]) {
        throw new AuthenticatedApplicationFamilyQualificationError(
          'authenticated_application_family_trials_operation_mismatch',
          `D4 trials differ in phase ${index} ${field}`,
        );
      }
    }
  }
  for (const field of [
    'runId', 'sessionScopeId', 'sessionRefDigest', 'argumentDigest',
    'd3aClosureSha256', 'd3bClosureSha256', 'd3cClosureSha256',
    'd3cPreCaptureSha256', 'd3cPostCaptureSha256',
  ]) distinct(trials.map(trial => trial[field]), field);
  for (const field of [
    'childJobId', 'attemptId', 'approvalSha256', 'evidenceLoopRootDigest',
    'phaseIntentSha256', 'phaseSettlementSha256',
  ]) distinct(trials.flatMap(trial => trial.phases.map(phase => phase[field])), field);
  return trials;
}

function qualificationStatement({ trials, createdAtMs }) {
  const subjects = trials.flatMap((trial, index) => [{
    name: `apc:authenticated-application-family-trial/${index}/d3a`,
    digest: { sha256: trial.d3aClosureSha256 },
  }, {
    name: `apc:authenticated-application-family-trial/${index}/d3b`,
    digest: { sha256: trial.d3bClosureSha256 },
  }, {
    name: `apc:authenticated-application-family-trial/${index}/d3c`,
    digest: { sha256: trial.d3cClosureSha256 },
  }]);
  return {
    _type: STATEMENT_TYPE,
    subject: subjects,
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-application-family-qualification-predicate.v1',
      status: 'independent_real_origin_trials_qualified',
      qualificationOnly: true,
      trialCount: 2,
      applicationOrigin: trials[0].applicationOrigin,
      graphDigest: trials[0].graphDigest,
      lifecycleDigest: trials[0].lifecycleDigest,
      sourceFamilySha256: trials[0].sourceFamilySha256,
      operationFamilySha256: trials[0].operationFamilySha256,
      accountBindingSha256: trials[0].accountBindingSha256,
      trials,
      createdAtMs,
      realOriginQualified: true,
      productionAuthority: false,
      dispatchAuthority: false,
      promotionAuthority: false,
      warmInstallationAuthority: false,
      boundary: qualificationBoundary(),
      authority: authorityBoundary(),
    },
  };
}

function verifyClaim(input, trustedKeyIds) {
  const value = clone(input, 'D4 qualification');
  exactKeys(value, [
    'authority', 'boundary', 'dispatchAuthority', 'envelope',
    'productionAuthority', 'promotionAuthority', 'qualificationOnly',
    'qualificationSha256', 'realOriginQualified', 'schema', 'status',
    'trialCount', 'warmInstallationAuthority',
  ], 'D4 qualification');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      error.code ?? 'authenticated_application_family_qualification_signature_invalid',
      `D4 qualification signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'],
    'D4 in-toto statement');
  const predicate = statement.predicate;
  exactKeys(predicate, [
    'accountBindingSha256', 'applicationOrigin', 'authority', 'boundary',
    'createdAtMs', 'dispatchAuthority', 'graphDigest', 'lifecycleDigest',
    'operationFamilySha256', 'productionAuthority', 'promotionAuthority',
    'qualificationOnly', 'realOriginQualified', 'schema',
    'sourceFamilySha256', 'status', 'trialCount', 'trials',
    'warmInstallationAuthority',
  ], 'D4 qualification predicate');
  const trials = checkedTrials(predicate.trials);
  const expected = qualificationStatement({ trials, createdAtMs: predicate.createdAtMs });
  const expectedSubjects = trials.flatMap((trial, index) => [
    ['d3a', trial.d3aClosureSha256],
    ['d3b', trial.d3bClosureSha256],
    ['d3c', trial.d3cClosureSha256],
  ].map(([phase, digest]) => ({
    name: `apc:authenticated-application-family-trial/${index}/${phase}`,
    digest: { sha256: digest },
  })));
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== PREDICATE_TYPE
    || !sameJson(statement.subject, expectedSubjects)
    || !Number.isSafeInteger(predicate.createdAtMs) || predicate.createdAtMs < 0
    || predicate.schema
      !== 'apc-authenticated-application-family-qualification-predicate.v1'
    || predicate.status !== 'independent_real_origin_trials_qualified'
    || predicate.qualificationOnly !== true || predicate.trialCount !== 2
    || predicate.applicationOrigin !== trials[0].applicationOrigin
    || predicate.graphDigest !== trials[0].graphDigest
    || predicate.lifecycleDigest !== trials[0].lifecycleDigest
    || predicate.sourceFamilySha256 !== trials[0].sourceFamilySha256
    || predicate.operationFamilySha256 !== trials[0].operationFamilySha256
    || predicate.accountBindingSha256 !== trials[0].accountBindingSha256
    || predicate.realOriginQualified !== true
    || predicate.productionAuthority !== false
    || predicate.dispatchAuthority !== false
    || predicate.promotionAuthority !== false
    || predicate.warmInstallationAuthority !== false
    || !sameJson(predicate.boundary, qualificationBoundary())
    || !sameJson(predicate.authority, authorityBoundary())
    || !sameJson(statement, expected)
    || value.schema !== 'apc-authenticated-application-family-qualification.v1'
    || value.status !== 'independent_real_origin_trials_qualified'
    || value.qualificationOnly !== true || value.trialCount !== 2
    || value.realOriginQualified !== true
    || value.productionAuthority !== false || value.dispatchAuthority !== false
    || value.promotionAuthority !== false
    || value.warmInstallationAuthority !== false
    || !sameJson(value.boundary, qualificationBoundary())
    || !sameJson(value.authority, authorityBoundary())
    || value.qualificationSha256 !== verified.payloadSha256
    || verified.keyId !== trials[0].signerKeyId) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_qualification_detached',
      'D4 qualification is stale, contradictory, authoritative, or trial-detached',
    );
  }
  return { qualification: value, statement, predicate, trials, keyId: verified.keyId };
}

export function compileAuthenticatedApplicationFamilyQualification({
  trialInputs,
  trustedKeyIds,
  signer,
  createdAtMs = Date.now(),
} = {}) {
  if (!Array.isArray(trialInputs)) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_cardinality',
      'D4 qualification requires exactly two durable trial inputs',
    );
  }
  const trials = checkedTrials(trialInputs.map(input => (
    loadAuthenticatedApplicationFamilyTrialEvidence({
      ...input,
      trustedKeyIds,
    })
  )));
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || trials.some(trial => createdAtMs < trial.completedAtMs)
    || signer?.keyId !== trials[0].signerKeyId
    || !trustedKeyIds?.includes(signer?.keyId)) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_qualification_signer_invalid',
      'D4 qualification requires the exact shared D3 Ed25519 trust identity',
    );
  }
  const statement = qualificationStatement({ trials, createdAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const qualification = {
    schema: 'apc-authenticated-application-family-qualification.v1',
    status: 'independent_real_origin_trials_qualified',
    qualificationOnly: true,
    trialCount: 2,
    realOriginQualified: true,
    productionAuthority: false,
    dispatchAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    envelope,
    qualificationSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    boundary: qualificationBoundary(),
    authority: authorityBoundary(),
  };
  validateAuthenticatedApplicationFamilyQualification(qualification, {
    trialInputs,
    trustedKeyIds,
  });
  return qualification;
}

export function verifyAuthenticatedApplicationFamilyQualificationClaim(
  input,
  { trustedKeyIds } = {},
) {
  return verifyClaim(input, trustedKeyIds);
}

export function validateAuthenticatedApplicationFamilyQualification(
  input,
  { trialInputs, trustedKeyIds } = {},
) {
  const verified = verifyClaim(input, trustedKeyIds);
  if (!Array.isArray(trialInputs) || trialInputs.length !== 2) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_trial_context_required',
      'full D4 validation requires both fresh durable trial contexts',
    );
  }
  const durableTrials = checkedTrials(trialInputs.map(trial => (
    loadAuthenticatedApplicationFamilyTrialEvidence({
      ...trial,
      trustedKeyIds,
    })
  )));
  if (!sameJson(verified.trials, durableTrials)) {
    throw new AuthenticatedApplicationFamilyQualificationError(
      'authenticated_application_family_qualification_durable_mismatch',
      'signed D4 trials differ from the fresh durable journal evidence',
    );
  }
  return { ...verified, durableTrials };
}

export const authenticatedApplicationFamilyQualificationConstants = Object.freeze({
  statementType: STATEMENT_TYPE,
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
});
