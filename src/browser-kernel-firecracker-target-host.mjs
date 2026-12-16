import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; the installed private root owns a target host. */
export const BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.firecracker-target-host-requirements-input.v1';
export const BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.firecracker-target-host-requirements-candidate.v1';

export const BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS = Object.freeze([
  'private_installed_exact_firecracker_target_host_composition_required',
  'private_all_six_requested_sources_and_lineage_qualification_required',
  'private_candidate_lineage_verification_required',
  'private_exact_grant_request_plan_instance_process_identity_binding_required',
  'private_artifact_host_preflight_resource_seccomp_attestation_required',
  'private_native_port_and_target_allocator_ownership_required',
  'private_zero_listener_proxy_only_transport_required',
  'private_custody_policy_journal_cancellation_no_replay_recovery_ownership_required',
  'independent_readiness_and_all_nine_outer_teardown_facts_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_and_zeroization_required',
  'private_synchronous_revocation_zeroization_before_external_teardown_required',
  'ordered_target_containment_outer_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const REFERENCE_FIELDS = Object.freeze([
  'requestedTargetLaunchAuthoritySourceSha256',
  'requestedFirecrackerPlanSourceSha256',
  'requestedWorkerBootstrapSourceSha256',
  'requestedNativeTargetPortSourceSha256',
  'requestedTargetAllocatorSourceSha256',
  'requestedOuterTeardownAttestationSourceSha256',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  authorized: false,
  runtimeAvailable: false,
  installedAuthority: false,
  contractAuthority: false,
  runtimeAuthority: false,
  firecrackerTargetHostAuthority: false,
  targetAllocatorAuthority: false,
  productTargetAuthority: false,
  launchRequestAuthority: false,
  launchGrantAuthority: false,
  clockAuthority: false,
  identityAuthority: false,
  planAuthority: false,
  planAdmissionAuthority: false,
  nativePortAuthority: false,
  workerBootstrapAuthority: false,
  streamAuthority: false,
  targetAuthority: false,
  workerAuthority: false,
  observerAuthority: false,
  allocationAuthority: false,
  registrationAuthority: false,
  processAuthority: false,
  containerAuthority: false,
  gvisorAuthority: false,
  microvmAuthority: false,
  jailerAuthority: false,
  cgroupAuthority: false,
  networkNamespaceAuthority: false,
  vsockAuthority: false,
  listenerAuthority: false,
  resourceAuthority: false,
  seccompAuthority: false,
  filesystemAuthority: false,
  pathAuthority: false,
  environmentAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  browserAuthority: false,
  controllerAuthority: false,
  pageAuthority: false,
  custodyAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  sessionAuthority: false,
  policyAuthority: false,
  originAuthority: false,
  effectAuthority: false,
  proxyAuthority: false,
  authorityRegistryAuthority: false,
  navigationAuthority: false,
  authenticatedReadAuthority: false,
  authenticatedFollowAuthority: false,
  productStartAuthority: false,
  authenticationAuthority: false,
  sessionVerifierAuthority: false,
  callbackAuthority: false,
  readinessAuthority: false,
  witnessAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  journalAuthority: false,
  settlementAuthority: false,
  lifecycleAuthority: false,
  closeAuthority: false,
  revocationAuthority: false,
  terminationAuthority: false,
  emergencyStopAuthority: false,
  recoveryAuthority: false,
  quarantineAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  providerAuthority: false,
  currentnessAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  launchRequestValidated: false,
  launchGrantValidated: false,
  clockRead: false,
  randomIdentityRead: false,
  planCreated: false,
  planAdmitted: false,
  nativePortInvoked: false,
  workerBootstrapInvoked: false,
  streamCreated: false,
  targetAllocated: false,
  targetRegistered: false,
  processStarted: false,
  microvmStarted: false,
  jailerStarted: false,
  cgroupCreated: false,
  networkNamespaceCreated: false,
  vsockCreated: false,
  listenerCreated: false,
  resourceApplied: false,
  seccompApplied: false,
  filesystemAccessed: false,
  pathAccessed: false,
  environmentAccessed: false,
  transportOpened: false,
  networkAccessed: false,
  browserStarted: false,
  controllerStarted: false,
  pageStarted: false,
  custodyAccessed: false,
  credentialAccessed: false,
  factorAccessed: false,
  sessionAccessed: false,
  policyApplied: false,
  callbackInvoked: false,
  readinessAttested: false,
  witnessAttested: false,
  dispatchPerformed: false,
  resultIncluded: false,
  journalWritten: false,
  settlementAttested: false,
  terminationPerformed: false,
  emergencyStopPerformed: false,
  recoveryPerformed: false,
  teardownAttested: false,
  zeroizationAttested: false,
  providerAccessed: false,
  currentnessAttested: false,
  replayChecked: false,
  oneUseAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  providerAuthorizationAttested: false,
  revocationAttested: false,
  recoveryAttested: false,
  quarantineAttested: false,
  grantBindingAttested: false,
  requestBindingAttested: false,
  planBindingAttested: false,
  instanceIdentityAttested: false,
  processIdentityAttested: false,
  artifactAttested: false,
  hostPreflightAttested: false,
  resourceAttested: false,
  seccompAttested: false,
  networkAttested: false,
  profileAttested: false,
  containmentAttested: false,
  teardownFactsAttested: false,
  handleIncluded: false,
  privateHandlesIncluded: false,
  allocationHandleIncluded: false,
  runtimeHandleIncluded: false,
  closeHandleIncluded: false,
  launchGrantIncluded: false,
  requestIncluded: false,
  planIncluded: false,
  instanceIdentityIncluded: false,
  processIdentityIncluded: false,
  callbackIncluded: false,
  clockIncluded: false,
  identityIncluded: false,
  targetHandleIncluded: false,
  nativePortHandleIncluded: false,
  bootstrapHandleIncluded: false,
  streamHandleIncluded: false,
  processHandleIncluded: false,
  microvmHandleIncluded: false,
  jailerHandleIncluded: false,
  cgroupHandleIncluded: false,
  networkNamespaceHandleIncluded: false,
  vsockHandleIncluded: false,
  listenerHandleIncluded: false,
  resourceHandleIncluded: false,
  valueIncluded: false,
  privateValuesIncluded: false,
  privateValueIncluded: false,
  custodyValueIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  sessionValueIncluded: false,
  resultValueIncluded: false,
  launchRequestAttestationIncluded: false,
  launchGrantAttestationIncluded: false,
  planAttestationIncluded: false,
  nativePortAttestationIncluded: false,
  bootstrapAttestationIncluded: false,
  resourceAttestationIncluded: false,
  seccompAttestationIncluded: false,
  readinessAttestationIncluded: false,
  witnessAttestationIncluded: false,
  currentnessAttestationIncluded: false,
  replayAttestationIncluded: false,
  oneUseAttestationIncluded: false,
  acknowledgementAttestationIncluded: false,
  reconciliationAttestationIncluded: false,
  settlementAttestationIncluded: false,
  teardownAttestationIncluded: false,
  zeroizationAttestationIncluded: false,
  recoveryAttestationIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledExactFirecrackerTargetHostCompositionRequired: true,
  privateAllSixRequestedSourcesAndLineageQualificationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateExactGrantRequestPlanInstanceProcessIdentityBindingRequired: true,
  privateArtifactHostPreflightResourceSeccompAttestationRequired: true,
  privateNativePortAndTargetAllocatorOwnershipRequired: true,
  privateZeroListenerProxyOnlyTransportRequired: true,
  privateCustodyPolicyJournalCancellationNoReplayRecoveryOwnershipRequired: true,
  independentReadinessAndAllNineOuterTeardownFactsRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementAndZeroizationRequired: true,
  privateSynchronousRevocationZeroizationBeforeExternalTeardownRequired: true,
  orderedTargetContainmentOuterTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema', ...REFERENCE_FIELDS, ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelFirecrackerTargetHostError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_firecracker_target_host_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'Firecracker target host error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelFirecrackerTargetHostError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelFirecrackerTargetHostError.prototype);
Object.freeze(BrowserKernelFirecrackerTargetHostError);

function fail(code, message) {
  throw new BrowserKernelFirecrackerTargetHostError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_firecracker_target_host_runtime_unavailable',
    'Firecracker target hosting requires the private installed composition root',
  );
}

// Legacy linkage only. Construction refuses before examining an old native
// port, plan source, bootstrap, callback, clock, identity, or host input.
export class BrowserKernelFirecrackerTargetHost {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    unavailable();
  }
}
Object.freeze(BrowserKernelFirecrackerTargetHost.prototype);
Object.freeze(BrowserKernelFirecrackerTargetHost);

function exactRecord(value, keys, code, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(code, `${field} contains malformed inert data`),
    code,
    field,
  });
}

function candidateFlags(value, field) {
  for (const [name, expected] of Object.entries(CANDIDATE_FLAGS)) {
    if (value[name] !== expected) {
      fail(
        'browser_kernel_firecracker_target_host_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_firecracker_target_host_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_firecracker_target_host_requirements_input_invalid',
    'Firecracker target host requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_firecracker_target_host_requirements_input_invalid',
      'input schema is not the Firecracker target host requirements schema',
    );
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
      inputSchema: BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_firecracker_target_host_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256').update(
    `APC-BROWSER-KERNEL-FIRECRACKER-TARGET-HOST-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
    'utf8',
  ).digest('hex');
}

/** Evaluates inert comparison metadata; it constructs no target host. */
export function evaluateBrowserKernelFirecrackerTargetHostRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_firecracker_target_host_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_FIRECRACKER_TARGET_HOST_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateFirecrackerTargetHostRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelFirecrackerTargetHostRequirementsCandidate);

export const browserKernelFirecrackerTargetHostVersion = Object.freeze(
  () => 'candidate-browser-kernel-firecracker-target-host-requirements-v1',
);
