import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; private installed composition owns operations. */
export const BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.target-allocator-requirements-input.v1';
export const BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.target-allocator-requirements-candidate.v1';

export const BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS = Object.freeze([
  'private_installed_exact_target_allocation_composition_required',
  'private_all_eight_requested_sources_and_lineage_qualification_required',
  'private_candidate_lineage_verification_required',
  'private_grant_lease_flow_component_image_profile_origin_account_custody_binding_required',
  'private_target_admission_ownership_required',
  'private_reverse_channel_cancellation_quarantine_ownership_required',
  'independent_process_vm_network_profile_resource_attestation_required',
  'private_native_admission_and_seccomp_verification_required',
  'private_zero_listener_proxy_only_transport_required',
  'apc_only_policy_journal_session_effect_authority_required',
  'private_replay_and_ambiguous_result_refusal_required',
  'private_cancellation_quarantine_no_replay_recovery_required',
  'private_one_use_custody_required',
  'independent_readiness_and_containment_witness_required',
  'independent_all_nine_teardown_facts_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_and_reconciliation_required',
  'private_synchronous_revocation_zeroization_before_external_teardown_required',
  'ordered_worker_target_observer_containment_outer_teardown_zeroization_recovery_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  authorized: false, installedAuthority: false, contractAuthority: false,
  runtimeAuthority: false, targetAllocatorAuthority: false, targetHostAuthority: false,
  launchGrantAuthority: false, privateMultiplexAuthority: false,
  reverseChannelAuthority: false, outerTeardownAttestationAuthority: false,
  failedLaunchRecoveryAuthority: false, supervisorAuthority: false,
  targetCompositionAuthority: false, allocationAuthority: false,
  targetAuthority: false, streamAuthority: false, workerAuthority: false,
  processAuthority: false, containerAuthority: false, gvisorAuthority: false,
  firecrackerAuthority: false, microVmAuthority: false, jailerAuthority: false,
  cgroupAuthority: false, networkNamespaceAuthority: false, vsockAuthority: false,
  listenerAuthority: false, resourceAuthority: false, seccompAuthority: false,
  custodyAuthority: false, credentialAuthority: false, factorAuthority: false,
  sessionAuthority: false, policyAuthority: false, originAuthority: false,
  effectAuthority: false, journalAuthority: false, callbackAuthority: false,
  clockAuthority: false, identityAuthority: false, filesystemAuthority: false,
  environmentAuthority: false, networkAuthority: false, nativeAuthority: false,
  providerAuthority: false, browserAuthority: false, controllerAuthority: false,
  pageAuthority: false, readinessAuthority: false, witnessAuthority: false,
  acknowledgementAuthority: false, reconciliationAuthority: false,
  replayAuthority: false, oneUseAuthority: false, settlementAuthority: false,
  lifecycleAuthority: false, closeAuthority: false, teardownAuthority: false,
  zeroizationAuthority: false, recoveryAuthority: false, quarantineAuthority: false,
  runtimeAvailable: false, allocationPerformed: false, authorizationPerformed: false,
  launchGrantAccepted: false, targetHostInvoked: false, targetStreamCreated: false,
  workerCreated: false, processStarted: false, containerStarted: false,
  gvisorStarted: false, firecrackerStarted: false, browserStarted: false,
  callbackInvoked: false, clockRead: false, identityRead: false,
  custodyAccessed: false, credentialAccessed: false, factorAccessed: false,
  sessionAccessed: false, reverseChannelOpened: false, policyApplied: false,
  originApplied: false, effectApplied: false, journalWritten: false,
  filesystemAccessed: false, processAccessed: false, environmentAccessed: false,
  networkAccessed: false, nativeAccessed: false, providerAccessed: false,
  controllerStarted: false, pageStarted: false, readinessAttested: false,
  currentnessAttested: false, freshnessAttested: false, lineageAttested: false,
  grantBindingAttested: false, requestBindingAttested: false,
  planBindingAttested: false, instanceIdentityAttested: false,
  processIdentityAttested: false, artifactAttested: false,
  hostPreflightAttested: false, resourceAttested: false,
  seccompAttested: false, networkAttested: false, profileAttested: false,
  containmentAttested: false, teardownFactsAttested: false,
  replayChecked: false, oneUseAttested: false,
  acknowledgementAttested: false, reconciliationAttested: false,
  settlementAttested: false, teardownAttested: false, zeroizationAttested: false,
  recoveryAttested: false, quarantineAttested: false, handleIncluded: false,
  privateHandlesIncluded: false, launchGrantIncluded: false,
  requestIncluded: false, planIncluded: false, instanceIdentityIncluded: false,
  processIdentityIncluded: false, callbackIncluded: false, clockIncluded: false,
  identityIncluded: false, custodyValueIncluded: false, credentialValueIncluded: false,
  factorValueIncluded: false, sessionValueIncluded: false,
  allocationHandleIncluded: false, runtimeHandleIncluded: false, closeHandleIncluded: false,
  targetHandleIncluded: false, streamHandleIncluded: false, workerHandleIncluded: false,
  resultIncluded: false, valueIncluded: false, privateValueIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledExactTargetAllocationCompositionRequired: true,
  privateAllEightRequestedSourcesAndLineageQualificationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateGrantLeaseFlowComponentImageProfileOriginAccountCustodyBindingRequired: true,
  privateTargetAdmissionOwnershipRequired: true,
  privateReverseChannelCancellationQuarantineOwnershipRequired: true,
  independentProcessVmNetworkProfileResourceAttestationRequired: true,
  privateNativeAdmissionAndSeccompVerificationRequired: true,
  privateZeroListenerProxyOnlyTransportRequired: true,
  apcOnlyPolicyJournalSessionEffectAuthorityRequired: true,
  privateReplayAndAmbiguousResultRefusalRequired: true,
  privateCancellationQuarantineNoReplayRecoveryRequired: true,
  privateOneUseCustodyRequired: true,
  independentReadinessAndContainmentWitnessRequired: true,
  independentAllNineTeardownFactsRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementAndReconciliationRequired: true,
  privateSynchronousRevocationZeroizationBeforeExternalTeardownRequired: true,
  orderedWorkerTargetObserverContainmentOuterTeardownZeroizationRecoveryRequired: true,
});

const REFERENCE_FIELDS = Object.freeze([
  'requestedTargetHostSourceSha256',
  'requestedLaunchGrantAuthoritySourceSha256',
  'requestedPrivateMultiplexSourceSha256',
  'requestedReverseChannelSourceSetSha256',
  'requestedOuterTeardownAttestationSourceSha256',
  'requestedFailedLaunchRecoverySourceSha256',
  'requestedSupervisorOwnershipSourceSha256',
  'requestedTargetCompositionSourceSha256',
]);
const INPUT_KEYS = Object.freeze(['schema', ...REFERENCE_FIELDS, ...Object.keys(CANDIDATE_FLAGS)]);

export class BrowserKernelTargetAllocatorError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_target_allocator_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'target allocator error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelTargetAllocatorError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelTargetAllocatorError.prototype);
Object.freeze(BrowserKernelTargetAllocatorError);

function fail(code, message) {
  throw new BrowserKernelTargetAllocatorError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_target_allocator_runtime_unavailable',
    'target allocator requires the private installed composition root',
  );
}

// Legacy import only. This rejects before inspecting any supplied value.
export const validateBrowserKernelTargetLaunchGrant = Object.freeze(() => unavailable());

function exactRecord(value, keys, code, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(code, `${field} contains malformed inert data`), code, field,
  });
}

function candidateFlags(value, field) {
  for (const [name, expected] of Object.entries(CANDIDATE_FLAGS)) {
    if (value[name] !== expected) {
      fail('browser_kernel_target_allocator_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_target_allocator_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`);
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(value, INPUT_KEYS,
    'browser_kernel_target_allocator_requirements_input_invalid',
    'target allocator requirements input');
  if (input.schema !== BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_target_allocator_requirements_input_invalid',
      'input schema is not the target allocator requirements schema');
  }
  candidateFlags(input, 'input');
  return Object.freeze(Object.fromEntries(
    REFERENCE_FIELDS.map(field => [field, sha256(input[field], field)]),
  ));
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail('browser_kernel_target_allocator_requirements_candidate_invalid',
      'candidate material cannot be serialized');
  }
  return createHash('sha256').update(
    `APC-BROWSER-KERNEL-TARGET-ALLOCATOR-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
    'utf8',
  ).digest('hex');
}

/** Evaluates inert comparison metadata; it performs no target operation. */
export function evaluateBrowserKernelTargetAllocatorRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail('browser_kernel_target_allocator_requirements_input_invalid',
      'one exact input argument is required');
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_TARGET_ALLOCATOR_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateTargetAllocatorRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelTargetAllocatorRequirementsCandidate);

export class BrowserKernelTargetAllocator {
  constructor() { unavailable(); }
  static [Symbol.hasInstance]() { return false; }
}
Object.freeze(BrowserKernelTargetAllocator.prototype);
Object.freeze(BrowserKernelTargetAllocator);

export const browserKernelTargetAllocatorVersion = Object.freeze(
  () => 'candidate-browser-kernel-target-allocator-requirements-v1',
);
