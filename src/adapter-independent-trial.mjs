import { createHash } from 'node:crypto';

import { validateAdapterCurrentEvidenceCheck } from './adapter-current-evidence.mjs';
import {
  accumulateAdapterLiveShadowLifecycle,
  validateAdapterLiveShadowLifecycle,
} from './adapter-live-shadow-lifecycle.mjs';
import {
  accumulateApplicationActionLiveShadowTrial,
  validateApplicationActionLiveShadowTrial,
} from './application-action-live-shadow-evidence.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateDeploymentWitnessTrust,
  verifyDeploymentWitness,
} from './deployment-witness.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const ISSUER_ID = /^apc_deployment_issuer_sha256:[a-f0-9]{64}$/u;
const WITNESS_ID = /^apc_deployment_witness_sha256:[a-f0-9]{64}$/u;
const VERIFIER_VERSION = 'r38-independent-trial-v1';
const DECLARED_VERIFIER_VERSION = 'r43f5-declared-independent-trial-v1';
const ACTION_VERIFIER_VERSION = 'r43f30-action-independent-trial-v1';
const DECLARED_LIFECYCLE_SHADOW_VERSION =
  'r43f4-declared-mixed-settlement-lifecycle-shadow-v1';
const ACTION_SHADOW_VERSION = 'r43f30-action-shadow-trial-v1';
const MIN_TRIALS = 2;
const MAX_TRIALS = 8;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function declaredLifecycleShadow(lifecycle) {
  return lifecycle?.verifierVersion === DECLARED_LIFECYCLE_SHADOW_VERSION;
}

function declaredTopologyDigest(lifecycle) {
  return sha256(canonicalJson(lifecycle.phases.map(phase => ({
    phaseIndex: phase.phaseIndex,
    role: phase.role,
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    settlementSchema: phase.settlementSchema,
  }))));
}

function actionCurrentEvidence(check) {
  return check?.sourceFalsification?.sourceMinimization?.portableProgram
    ?.lifecycle?.schema === 'apc-operation-graph-action-program.v1';
}

function proofModel(row) {
  if (row?.actionShadowVerifierVersion !== undefined) return 'action';
  if (row?.lifecycleShadowVerifierVersion !== undefined) return 'declared';
  return 'legacy';
}

function proofDigest(row) {
  return proofModel(row) === 'action' ? row.actionShadowDigest : row.lifecycleShadowDigest;
}

export class AdapterIndependentTrialError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterIndependentTrialError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function stableAdapterIdentity(currentEvidenceCheck) {
  const falsified = currentEvidenceCheck.sourceFalsification;
  const minimized = falsified.sourceMinimization;
  const adapter = minimized.sourceReconciliation.adapter;
  const identity = {
    adapterDigest: adapter.adapterDigest,
    falsificationDigest: falsified.falsificationDigest,
    portableProgramDigest: minimized.portableProgram.portableProgramDigest,
    currentArtifactDigest: currentEvidenceCheck.currentSnapshot.currentArtifactDigest,
    currentOriginDigest: currentEvidenceCheck.currentSnapshot.currentOriginDigest,
    retainedSemanticRootsDigest: sha256(canonicalJson(currentEvidenceCheck.currentSnapshot.currentRoots)),
  };
  for (const [field, value] of Object.entries(identity)) requireSha256(value, field);
  return identity;
}

function actionTrialEvidence({
  journal,
  runId,
  currentEvidenceCheck,
  deploymentWitness,
  trust,
}) {
  const action = accumulateApplicationActionLiveShadowTrial({
    journal,
    jobId: runId,
    currentEvidenceCheck,
  });
  validateApplicationActionLiveShadowTrial(action);
  const witness = verifyDeploymentWitness(deploymentWitness, trust);
  const snapshot = currentEvidenceCheck.currentSnapshot;
  if (witness.currentArtifactDigest !== snapshot.currentArtifactDigest
    || witness.currentOriginDigest !== snapshot.currentOriginDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_witness_binding_mismatch',
      'deployment witness is not bound to the trial current artifact and origin',
    );
  }
  if (action.subject.jobId !== runId
    || action.subject.graphDigest !== snapshot.currentGraphDigest
    || action.subject.lifecycleDigest !== snapshot.currentLifecycleDigest
    || action.currentEvidenceCheckDigest !== currentEvidenceCheck.currentEvidenceCheckDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_action_binding_mismatch',
      'action shadow proof is not bound to the trial current-evidence snapshot',
    );
  }
  const stable = stableAdapterIdentity(currentEvidenceCheck);
  if (action.portableProgramDigest !== stable.portableProgramDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_program_mismatch',
      'action shadow proof does not reproduce the trial portable program',
    );
  }
  const core = {
    schema: 'apc-adapter-independent-trial-evidence.v1',
    runId,
    adapterDigest: stable.adapterDigest,
    falsificationDigest: stable.falsificationDigest,
    portableProgramDigest: stable.portableProgramDigest,
    currentArtifactDigest: stable.currentArtifactDigest,
    currentOriginDigest: stable.currentOriginDigest,
    retainedSemanticRootsDigest: stable.retainedSemanticRootsDigest,
    currentEvidenceCheckDigest: currentEvidenceCheck.currentEvidenceCheckDigest,
    currentSnapshotDigest: snapshot.snapshotDigest,
    actionShadowVerifierVersion: action.verifierVersion,
    actionTopologyDigest: action.actionTopologyDigest,
    actionShadowDigest: action.actionShadowDigest,
    actionEvidenceRootDigest: action.actionEvidenceRootDigest,
    inputPartitionDigest: action.inputPartitionDigest,
    sessionPartitionDigest: action.subject.sessionScopeDigest,
    deploymentIdentityDigest: witness.deploymentIdentityDigest,
    deploymentWitnessId: deploymentWitness.witnessId,
    deploymentIssuerId: witness.issuerId,
    deploymentGeneration: witness.issuedAtGeneration,
    matchedActionPhases: 1,
    observedShadowTargetRequests: action.observedShadowTargetRequests,
    verificationTargetRequests: 0,
    verificationMutationRequests: 0,
    rawValuesIncluded: false,
    materializedRequestsIncluded: false,
    sessionReferencesIncluded: false,
    deploymentIdentitiesIncluded: false,
    status: 'independent_trial_matched',
  };
  return { ...core, trialEvidenceDigest: sha256(canonicalJson(core)) };
}

function trialEvidence({ journal, runId, currentEvidenceCheck, deploymentWitness, trust }) {
  if (!journal || typeof journal.readLifecycleRun !== 'function') {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_journal_invalid',
      'independent trial requires an APC attempt journal',
    );
  }
  if (!UUID.test(runId ?? '')) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_run_invalid',
      'independent trial run ID is invalid',
    );
  }
  validateAdapterCurrentEvidenceCheck(currentEvidenceCheck);
  if (actionCurrentEvidence(currentEvidenceCheck)) {
    return actionTrialEvidence({
      journal,
      runId,
      currentEvidenceCheck,
      deploymentWitness,
      trust,
    });
  }
  const lifecycle = accumulateAdapterLiveShadowLifecycle({
    journal,
    runId,
    currentEvidenceCheck,
  });
  validateAdapterLiveShadowLifecycle(lifecycle);
  const lifecycleRun = journal.readLifecycleRun(runId);
  const inputPartitionDigest = sha256(canonicalJson(lifecycleRun.payload.typedArguments));
  const witness = verifyDeploymentWitness(deploymentWitness, trust);
  const snapshot = currentEvidenceCheck.currentSnapshot;
  if (witness.currentArtifactDigest !== snapshot.currentArtifactDigest
    || witness.currentOriginDigest !== snapshot.currentOriginDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_witness_binding_mismatch',
      'deployment witness is not bound to the trial current artifact and origin',
    );
  }
  if (lifecycle.subject.runId !== runId
    || lifecycle.subject.graphDigest !== snapshot.currentGraphDigest
    || lifecycle.subject.lifecycleDigest !== snapshot.currentLifecycleDigest
    || lifecycle.currentEvidenceCheckDigest !== currentEvidenceCheck.currentEvidenceCheckDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_lifecycle_binding_mismatch',
      'lifecycle proof is not bound to the trial current-evidence snapshot',
    );
  }
  const stable = stableAdapterIdentity(currentEvidenceCheck);
  if (lifecycle.portableProgramDigest !== stable.portableProgramDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_program_mismatch',
      'lifecycle proof does not reproduce the trial portable program',
    );
  }
  const declared = declaredLifecycleShadow(lifecycle);
  const core = {
    schema: 'apc-adapter-independent-trial-evidence.v1',
    runId,
    adapterDigest: stable.adapterDigest,
    falsificationDigest: stable.falsificationDigest,
    portableProgramDigest: stable.portableProgramDigest,
    currentArtifactDigest: stable.currentArtifactDigest,
    currentOriginDigest: stable.currentOriginDigest,
    retainedSemanticRootsDigest: stable.retainedSemanticRootsDigest,
    currentEvidenceCheckDigest: currentEvidenceCheck.currentEvidenceCheckDigest,
    currentSnapshotDigest: snapshot.snapshotDigest,
    lifecycleShadowDigest: lifecycle.lifecycleShadowDigest,
    phaseEvidenceRootDigest: lifecycle.phaseEvidenceRootDigest,
    inputPartitionDigest,
    sessionPartitionDigest: lifecycle.subject.sessionScopeDigest,
    deploymentIdentityDigest: witness.deploymentIdentityDigest,
    deploymentWitnessId: deploymentWitness.witnessId,
    deploymentIssuerId: witness.issuerId,
    deploymentGeneration: witness.issuedAtGeneration,
    matchedLifecyclePhases: lifecycle.phases.length,
    observedShadowTargetRequests: lifecycle.observedShadowTargetRequests,
    ...(declared ? {
      lifecycleShadowVerifierVersion: lifecycle.verifierVersion,
      lifecycleTopologyDigest: declaredTopologyDigest(lifecycle),
      responseEnvelopeEvidenceRootDigest:
        lifecycle.subject.verifiedResponseEnvelopeRootDigest,
    } : {}),
    verificationTargetRequests: 0,
    verificationMutationRequests: 0,
    rawValuesIncluded: false,
    materializedRequestsIncluded: false,
    sessionReferencesIncluded: false,
    deploymentIdentitiesIncluded: false,
    status: 'independent_trial_matched',
  };
  return { ...core, trialEvidenceDigest: sha256(canonicalJson(core)) };
}

export function verifyAdapterIndependentTrial({
  journal,
  runId,
  currentEvidenceCheck,
  deploymentWitness,
  deploymentTrust,
} = {}) {
  validateDeploymentWitnessTrust(deploymentTrust);
  return trialEvidence({
    journal,
    runId,
    currentEvidenceCheck,
    deploymentWitness,
    trust: deploymentTrust,
  });
}

function allDistinct(rows, field) {
  return new Set(rows.map(row => row[field])).size === rows.length;
}

function commonSubject(rows) {
  const first = rows[0];
  const model = proofModel(first);
  if (rows.some(row => proofModel(row) !== model)) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_proof_model_mismatch',
      'independent trials mix lifecycle and action proof models',
    );
  }
  const fields = [
    'adapterDigest', 'falsificationDigest', 'portableProgramDigest',
    'currentArtifactDigest', 'currentOriginDigest', 'retainedSemanticRootsDigest',
    ...(model === 'declared'
      ? ['lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest'] : []),
    ...(model === 'action'
      ? ['actionShadowVerifierVersion', 'actionTopologyDigest'] : []),
  ];
  const mismatches = fields.filter(field => rows.some(row => row[field] !== first[field]));
  if (mismatches.length > 0) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_subject_mismatch',
      `independent trials do not share one exact adapter subject: ${mismatches.join(', ')}`,
    );
  }
  return {
    schema: 'apc-adapter-promotion-subject.v1',
    adapterDigest: first.adapterDigest,
    falsificationDigest: first.falsificationDigest,
    portableProgramDigest: first.portableProgramDigest,
    currentArtifactDigest: first.currentArtifactDigest,
    currentOriginDigest: first.currentOriginDigest,
    retainedSemanticRootsDigest: first.retainedSemanticRootsDigest,
    ...(model === 'declared' ? {
      lifecycleShadowVerifierVersion: first.lifecycleShadowVerifierVersion,
      lifecycleTopologyDigest: first.lifecycleTopologyDigest,
    } : {}),
    ...(model === 'action' ? {
      actionShadowVerifierVersion: first.actionShadowVerifierVersion,
      actionTopologyDigest: first.actionTopologyDigest,
    } : {}),
  };
}

export function proposeAdapterPromotionFromVerifiedEvidence(verifiedTrials) {
  if (!Array.isArray(verifiedTrials)
    || verifiedTrials.length < MIN_TRIALS || verifiedTrials.length > MAX_TRIALS) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_count_invalid',
      `promotion proposal requires ${MIN_TRIALS} to ${MAX_TRIALS} trials`,
    );
  }
  const unsorted = verifiedTrials.map(row => clone(row));
  const subject = commonSubject(unsorted);
  unsorted.forEach((row, index) => validateTrialEvidence(row, index, subject));
  const rows = unsorted
    .sort((left, right) => proofDigest(left).localeCompare(proofDigest(right)));
  const model = proofModel(rows[0]);
  const distinctFields = [
    'runId', model === 'action' ? 'actionShadowDigest' : 'lifecycleShadowDigest',
    'inputPartitionDigest', 'sessionPartitionDigest', 'deploymentIdentityDigest',
    'deploymentWitnessId',
  ];
  const repeated = distinctFields.filter(field => !allDistinct(rows, field));
  if (repeated.length > 0) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_not_distinct',
      `independent trial commitments are repeated: ${repeated.join(', ')}`,
    );
  }
  const trialEvidenceRootDigest = sha256(canonicalJson(rows));
  const core = {
    schema: 'apc-adapter-promotion-proposal.v1',
    status: 'adapter_promotion_proposed',
    verifierVersion: model === 'action'
      ? ACTION_VERIFIER_VERSION
      : model === 'declared' ? DECLARED_VERIFIER_VERSION : VERIFIER_VERSION,
    subject,
    trials: rows,
    trialCount: rows.length,
    trialEvidenceRootDigest,
    observedShadowTargetRequests: rows.reduce(
      (sum, row) => sum + row.observedShadowTargetRequests,
      0,
    ),
    proposalTargetRequests: 0,
    proposalMutationRequests: 0,
    rawObservedValuesIncluded: false,
    materializedRequestsIncluded: false,
    sessionReferencesIncluded: false,
    deploymentIdentitiesIncluded: false,
    trialDescriptorPathsIncluded: false,
    decision: {
      schema: 'apc-adapter-promotion-proposal-decision.v1',
      status: 'proposal_only',
      independentInputPartitionsVerified: true,
      independentSessionsVerified: true,
      trustedDeploymentWitnessesVerified: true,
      distinctDeploymentsVerified: true,
      currentEvidenceRecheckedEveryTrial: true,
      ...(model === 'action'
        ? { completeActionShadowRecheckedEveryTrial: true }
        : { completeLifecycleShadowRecheckedEveryTrial: true }),
      mayProposePromotion: true,
      requiresExplicitPromotion: true,
      mayPromoteAdapter: false,
      maySignPromotedAdapter: false,
      mayIssueCapability: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
    },
  };
  const proposal = { ...core, promotionProposalDigest: sha256(canonicalJson(core)) };
  validateAdapterPromotionProposal(proposal);
  return proposal;
}

export function proposeAdapterPromotion({ trials, deploymentTrust } = {}) {
  validateDeploymentWitnessTrust(deploymentTrust);
  if (!Array.isArray(trials) || trials.length < MIN_TRIALS || trials.length > MAX_TRIALS) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_count_invalid',
      `promotion proposal requires ${MIN_TRIALS} to ${MAX_TRIALS} trials`,
    );
  }
  const rows = trials.map(trial => verifyAdapterIndependentTrial({
    ...trial,
    deploymentTrust,
  }));
  return proposeAdapterPromotionFromVerifiedEvidence(rows);
}

function validateTrialEvidence(row, index, subject) {
  const model = proofModel(row);
  exactKeys(row, [
    'adapterDigest', 'currentArtifactDigest', 'currentEvidenceCheckDigest',
    'currentOriginDigest', 'currentSnapshotDigest', 'deploymentGeneration',
    'deploymentIdentitiesIncluded', 'deploymentIdentityDigest', 'deploymentIssuerId',
    'deploymentWitnessId', 'falsificationDigest', 'inputPartitionDigest',
    'materializedRequestsIncluded', 'observedShadowTargetRequests', 'portableProgramDigest',
    'rawValuesIncluded', 'retainedSemanticRootsDigest', 'runId', 'schema',
    'sessionPartitionDigest', 'sessionReferencesIncluded', 'status',
    'trialEvidenceDigest', 'verificationMutationRequests', 'verificationTargetRequests',
    ...(model === 'action' ? [
      'actionEvidenceRootDigest', 'actionShadowDigest', 'actionShadowVerifierVersion',
      'actionTopologyDigest', 'matchedActionPhases',
    ] : [
      'lifecycleShadowDigest', 'matchedLifecyclePhases', 'phaseEvidenceRootDigest',
    ]),
    ...(model === 'declared' ? [
      'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest',
      'responseEnvelopeEvidenceRootDigest',
    ] : []),
  ], `independent trial ${index}`);
  if (row.schema !== 'apc-adapter-independent-trial-evidence.v1'
    || row.status !== 'independent_trial_matched' || !UUID.test(row.runId ?? '')
    || !ISSUER_ID.test(row.deploymentIssuerId ?? '')
    || !WITNESS_ID.test(row.deploymentWitnessId ?? '')
    || !Number.isInteger(row.deploymentGeneration) || row.deploymentGeneration < 1
    || (model === 'action'
      ? row.actionShadowVerifierVersion !== ACTION_SHADOW_VERSION
        || row.matchedActionPhases !== 1 || row.observedShadowTargetRequests !== 1
      : model === 'declared'
      ? row.lifecycleShadowVerifierVersion !== DECLARED_LIFECYCLE_SHADOW_VERSION
        || !Number.isInteger(row.matchedLifecyclePhases)
        || row.matchedLifecyclePhases < 2 || row.matchedLifecyclePhases > 4
        || row.observedShadowTargetRequests !== row.matchedLifecyclePhases
      : row.matchedLifecyclePhases !== 4 || row.observedShadowTargetRequests !== 4)
    || row.verificationTargetRequests !== 0 || row.verificationMutationRequests !== 0
    || row.rawValuesIncluded !== false || row.materializedRequestsIncluded !== false
    || row.sessionReferencesIncluded !== false || row.deploymentIdentitiesIncluded !== false) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_trial_invalid',
      `independent trial ${index} header is invalid`,
    );
  }
  for (const [field, value] of Object.entries(row)) {
    if (field.endsWith('Digest')) requireSha256(value, `trials[${index}].${field}`);
  }
  for (const field of [
    'adapterDigest', 'falsificationDigest', 'portableProgramDigest',
    'currentArtifactDigest', 'currentOriginDigest', 'retainedSemanticRootsDigest',
    ...(model === 'declared' ? ['lifecycleTopologyDigest'] : []),
    ...(model === 'action' ? ['actionTopologyDigest'] : []),
  ]) {
    if (row[field] !== subject[field]) {
      throw new AdapterIndependentTrialError(
        'adapter_promotion_proposal_subject_mismatch',
        `independent trial ${index} diverges from promotion subject at ${field}`,
      );
    }
  }
  const subjectProofVersion = model === 'action'
    ? subject.actionShadowVerifierVersion : subject.lifecycleShadowVerifierVersion;
  const rowProofVersion = model === 'action'
    ? row.actionShadowVerifierVersion : row.lifecycleShadowVerifierVersion;
  if (model !== 'legacy' && subjectProofVersion !== rowProofVersion) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_subject_mismatch',
      `independent trial ${index} diverges from promotion proof model`,
    );
  }
  const core = clone(row);
  delete core.trialEvidenceDigest;
  if (sha256(canonicalJson(core)) !== row.trialEvidenceDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_trial_digest_invalid',
      `independent trial ${index} digest is invalid`,
    );
  }
}

export function validateAdapterPromotionProposal(proposal) {
  const model = proposal?.verifierVersion === ACTION_VERIFIER_VERSION
    ? 'action'
    : proposal?.verifierVersion === DECLARED_VERIFIER_VERSION ? 'declared' : 'legacy';
  exactKeys(proposal, [
    'decision', 'deploymentIdentitiesIncluded', 'materializedRequestsIncluded',
    'observedShadowTargetRequests', 'promotionProposalDigest', 'proposalMutationRequests',
    'proposalTargetRequests', 'rawObservedValuesIncluded', 'schema',
    'sessionReferencesIncluded', 'status', 'subject', 'trialCount',
    'trialDescriptorPathsIncluded', 'trialEvidenceRootDigest', 'trials', 'verifierVersion',
  ], 'adapter promotion proposal');
  if (proposal.schema !== 'apc-adapter-promotion-proposal.v1'
    || proposal.status !== 'adapter_promotion_proposed'
    || !new Set([
      VERIFIER_VERSION,
      DECLARED_VERIFIER_VERSION,
      ACTION_VERIFIER_VERSION,
    ]).has(proposal.verifierVersion)
    || !Array.isArray(proposal.trials)
    || proposal.trialCount !== proposal.trials.length
    || proposal.trialCount < MIN_TRIALS || proposal.trialCount > MAX_TRIALS
    || proposal.observedShadowTargetRequests !== proposal.trials
      .reduce((sum, row) => sum + row.observedShadowTargetRequests, 0)
    || proposal.proposalTargetRequests !== 0 || proposal.proposalMutationRequests !== 0
    || proposal.rawObservedValuesIncluded !== false
    || proposal.materializedRequestsIncluded !== false
    || proposal.sessionReferencesIncluded !== false
    || proposal.deploymentIdentitiesIncluded !== false
    || proposal.trialDescriptorPathsIncluded !== false) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_invalid',
      'adapter promotion proposal header is invalid',
    );
  }
  exactKeys(proposal.subject, [
    'adapterDigest', 'currentArtifactDigest', 'currentOriginDigest',
    'falsificationDigest', 'portableProgramDigest', 'retainedSemanticRootsDigest', 'schema',
    ...(model === 'declared'
      ? ['lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest'] : []),
    ...(model === 'action'
      ? ['actionShadowVerifierVersion', 'actionTopologyDigest'] : []),
  ], 'adapter promotion subject');
  if (proposal.subject.schema !== 'apc-adapter-promotion-subject.v1') {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_subject_invalid',
      'adapter promotion subject is invalid',
    );
  }
  for (const [field, value] of Object.entries(proposal.subject)) {
    if (!['schema', 'lifecycleShadowVerifierVersion', 'actionShadowVerifierVersion']
      .includes(field)) {
      requireSha256(value, `proposal.subject.${field}`);
    }
  }
  if (model === 'declared'
    && proposal.subject.lifecycleShadowVerifierVersion !== DECLARED_LIFECYCLE_SHADOW_VERSION) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_subject_invalid',
      'declared promotion subject has an invalid lifecycle proof model',
    );
  }
  if (model === 'action'
    && proposal.subject.actionShadowVerifierVersion !== ACTION_SHADOW_VERSION) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_subject_invalid',
      'action promotion subject has an invalid action proof model',
    );
  }
  for (const [index, row] of proposal.trials.entries()) {
    if (proofModel(row) !== model) {
      throw new AdapterIndependentTrialError(
        'adapter_independent_trial_proof_model_mismatch',
        'promotion proposal trial proof models are mixed',
      );
    }
    validateTrialEvidence(row, index, proposal.subject);
    if (index > 0 && proofDigest(proposal.trials[index - 1]) >= proofDigest(row)) {
      throw new AdapterIndependentTrialError(
        'adapter_promotion_proposal_order_invalid',
        'adapter promotion trials are not in canonical order',
      );
    }
  }
  for (const field of [
    'runId', model === 'action' ? 'actionShadowDigest' : 'lifecycleShadowDigest',
    'inputPartitionDigest', 'sessionPartitionDigest', 'deploymentIdentityDigest',
    'deploymentWitnessId',
  ]) {
    if (!allDistinct(proposal.trials, field)) {
      throw new AdapterIndependentTrialError(
        'adapter_promotion_proposal_independence_invalid',
        `adapter promotion trials repeat ${field}`,
      );
    }
  }
  requireSha256(proposal.trialEvidenceRootDigest, 'proposal.trialEvidenceRootDigest');
  requireSha256(proposal.promotionProposalDigest, 'proposal.promotionProposalDigest');
  if (proposal.trialEvidenceRootDigest !== sha256(canonicalJson(proposal.trials))) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_trial_root_invalid',
      'adapter promotion trial evidence root is invalid',
    );
  }
  exactKeys(proposal.decision, [
    'currentEvidenceRecheckedEveryTrial',
    'distinctDeploymentsVerified', 'effectDispatchAuthority',
    'independentInputPartitionsVerified', 'independentSessionsVerified',
    'mayIssueCapability', 'mayPromoteAdapter', 'mayProposePromotion',
    'maySignPromotedAdapter', 'requiresExplicitPromotion', 'schema', 'status',
    'trustedDeploymentWitnessesVerified', 'warmReuseAuthority',
    ...(model === 'action'
      ? ['completeActionShadowRecheckedEveryTrial']
      : ['completeLifecycleShadowRecheckedEveryTrial']),
  ], 'adapter promotion proposal decision');
  const decision = proposal.decision;
  if (decision.schema !== 'apc-adapter-promotion-proposal-decision.v1'
    || decision.status !== 'proposal_only'
    || decision.independentInputPartitionsVerified !== true
    || decision.independentSessionsVerified !== true
    || decision.trustedDeploymentWitnessesVerified !== true
    || decision.distinctDeploymentsVerified !== true
    || decision.currentEvidenceRecheckedEveryTrial !== true
    || (model === 'action'
      ? decision.completeActionShadowRecheckedEveryTrial !== true
      : decision.completeLifecycleShadowRecheckedEveryTrial !== true)
    || decision.mayProposePromotion !== true
    || decision.requiresExplicitPromotion !== true
    || decision.mayPromoteAdapter !== false
    || decision.maySignPromotedAdapter !== false
    || decision.mayIssueCapability !== false
    || decision.warmReuseAuthority !== false
    || decision.effectDispatchAuthority !== false) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_authority_invalid',
      'adapter promotion proposal exceeds its authority boundary',
    );
  }
  const core = clone(proposal);
  delete core.promotionProposalDigest;
  if (sha256(canonicalJson(core)) !== proposal.promotionProposalDigest) {
    throw new AdapterIndependentTrialError(
      'adapter_promotion_proposal_digest_invalid',
      'adapter promotion proposal digest is invalid',
    );
  }
  canonicalJson(proposal, { maxBytes: 512 * 1024 });
  return proposal;
}

export function validateIndependentTrialDescriptor(descriptor) {
  const action = descriptor?.schema === 'apc-application-action-independent-trial-input.v1';
  exactKeys(descriptor, [
    'currentCheck', 'deploymentWitness', 'journal', action ? 'jobId' : 'runId', 'schema',
  ], 'independent trial descriptor');
  if (!new Set([
    'apc-adapter-independent-trial-input.v1',
    'apc-application-action-independent-trial-input.v1',
  ]).has(descriptor.schema)
    || !UUID.test(action ? descriptor.jobId : descriptor.runId)) {
    throw new AdapterIndependentTrialError(
      'adapter_independent_trial_descriptor_invalid',
      'independent trial descriptor header is invalid',
    );
  }
  for (const field of ['journal', 'currentCheck', 'deploymentWitness']) {
    if (typeof descriptor[field] !== 'string' || descriptor[field].length === 0
      || Buffer.byteLength(descriptor[field], 'utf8') > 4096) {
      throw new AdapterIndependentTrialError(
        'adapter_independent_trial_descriptor_invalid',
        `independent trial descriptor ${field} is invalid`,
      );
    }
  }
  return descriptor;
}

export const adapterIndependentTrialVerifierVersion = () => VERIFIER_VERSION;
export const applicationActionIndependentTrialVerifierVersion = () => ACTION_VERIFIER_VERSION;
