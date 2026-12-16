import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; no native/runtime host is constructed here. */
export const BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.product-runtime-host-requirements-input.v1';
export const BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.product-runtime-host-requirements-candidate.v1';

export const BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_product_runtime_host_composition_required',
  'private_product_start_binding_required',
  'private_native_host_configuration_source_qualification_required',
  'private_host_admission_and_containment_source_qualification_required',
  'private_runtime_plan_factory_source_qualification_required',
  'private_runtime_bundle_source_qualification_required',
  'private_target_allocator_source_qualification_required',
  'private_candidate_lineage_verification_required',
  'private_test_compose_override_exclusion_required',
  'private_host_preflight_admission_required',
  'private_containment_binding_required',
  'private_trusted_artifact_binding_required',
  'private_jailer_spawn_binding_required',
  'private_outer_teardown_attester_binding_required',
  'private_source_owned_authorization_proxy_and_prelaunch_ports_required',
  'private_target_allocator_composition_required',
  'private_runtime_factory_composition_required',
  'private_atomic_runtime_bundle_and_journal_required',
  'private_product_request_to_allocation_binding_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_custody_transfer_required',
  'private_readiness_witness_required',
  'independent_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_owned_allocation_close_and_failed_launch_drain_required',
  'private_ordered_target_containment_outer_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  runtimeHostAuthority: false,
  productStartAuthority: false,
  nativeHostConfigurationAuthority: false,
  hostAdmissionAuthority: false,
  preflightAuthority: false,
  containmentAuthority: false,
  planAuthority: false,
  artifactAuthority: false,
  jailerSpawnAuthority: false,
  outerTeardownAttesterAuthority: false,
  authorizationPortAuthority: false,
  proxyPortAuthority: false,
  prelaunchPortAuthority: false,
  targetAuthority: false,
  targetAllocatorAuthority: false,
  runtimePlanFactoryAuthority: false,
  runtimeFactoryAuthority: false,
  runtimeBundleAuthority: false,
  journalAuthority: false,
  allocationAuthority: false,
  flowAuthority: false,
  custodyAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  sessionAuthority: false,
  policyAuthority: false,
  authenticationAuthority: false,
  requestAuthority: false,
  responseAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  callbackAuthority: false,
  composeOverrideAuthority: false,
  clockAuthority: false,
  identityAuthority: false,
  pathAuthority: false,
  filesystemAuthority: false,
  processAuthority: false,
  environmentAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  browserAuthority: false,
  controllerAuthority: false,
  pageAuthority: false,
  readinessAuthority: false,
  witnessAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  settlementAuthority: false,
  lifecycleAuthority: false,
  closeAuthority: false,
  failedLaunchDrainAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  readinessAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  oneUseAttested: false,
  settlementAttested: false,
  teardownAttested: false,
  zeroizationAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
  privateHandlesIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  sessionValueIncluded: false,
  callbackIncluded: false,
  configurationIncluded: false,
  pathIncluded: false,
  journalPathIncluded: false,
  closeHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactProductRuntimeHostCompositionRequired: true,
  privateProductStartBindingRequired: true,
  privateNativeHostConfigurationSourceQualificationRequired: true,
  privateHostAdmissionAndContainmentSourceQualificationRequired: true,
  privateRuntimePlanFactorySourceQualificationRequired: true,
  privateRuntimeBundleSourceQualificationRequired: true,
  privateTargetAllocatorSourceQualificationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateTestComposeOverrideExclusionRequired: true,
  privateHostPreflightAdmissionRequired: true,
  privateContainmentBindingRequired: true,
  privateTrustedArtifactBindingRequired: true,
  privateJailerSpawnBindingRequired: true,
  privateOuterTeardownAttesterBindingRequired: true,
  privateSourceOwnedAuthorizationProxyAndPrelaunchPortsRequired: true,
  privateTargetAllocatorCompositionRequired: true,
  privateRuntimeFactoryCompositionRequired: true,
  privateAtomicRuntimeBundleAndJournalRequired: true,
  privateProductRequestToAllocationBindingRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseCustodyTransferRequired: true,
  privateReadinessWitnessRequired: true,
  independentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOwnedAllocationCloseAndFailedLaunchDrainRequired: true,
  privateOrderedTargetContainmentOuterTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'requestedProductStartSha256',
  'requestedNativeHostConfigurationSourceSha256',
  'requestedHostAdmissionAndContainmentSourceSetSha256',
  'requestedRuntimePlanFactorySourceSha256',
  'requestedRuntimeBundleSourceSha256',
  'requestedTargetAllocatorSourceSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelProductRuntimeHostError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_product_runtime_host_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'product runtime host error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelProductRuntimeHostError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelProductRuntimeHostError.prototype);
Object.freeze(BrowserKernelProductRuntimeHostError);

function fail(code, message) {
  throw new BrowserKernelProductRuntimeHostError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_product_runtime_host_runtime_unavailable',
    'product runtime host requires the private installed composition root',
  );
}

// Legacy import only. The frozen async arrow rejects before inspecting any
// request, option, callback, native source, clock, identity, or runtime handle.
export const createBrowserKernelProductOwnerAllocateFlow = Object.freeze(
  async () => unavailable(),
);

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
        'browser_kernel_product_runtime_host_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_product_runtime_host_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_product_runtime_host_requirements_input_invalid',
    'product runtime host requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_product_runtime_host_requirements_input_invalid',
      'input schema is not the product runtime host requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    requestedProductStartSha256: sha256(
      input.requestedProductStartSha256,
      'requestedProductStartSha256',
    ),
    requestedNativeHostConfigurationSourceSha256: sha256(
      input.requestedNativeHostConfigurationSourceSha256,
      'requestedNativeHostConfigurationSourceSha256',
    ),
    requestedHostAdmissionAndContainmentSourceSetSha256: sha256(
      input.requestedHostAdmissionAndContainmentSourceSetSha256,
      'requestedHostAdmissionAndContainmentSourceSetSha256',
    ),
    requestedRuntimePlanFactorySourceSha256: sha256(
      input.requestedRuntimePlanFactorySourceSha256,
      'requestedRuntimePlanFactorySourceSha256',
    ),
    requestedRuntimeBundleSourceSha256: sha256(
      input.requestedRuntimeBundleSourceSha256,
      'requestedRuntimeBundleSourceSha256',
    ),
    requestedTargetAllocatorSourceSha256: sha256(
      input.requestedTargetAllocatorSourceSha256,
      'requestedTargetAllocatorSourceSha256',
    ),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_product_runtime_host_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-PRODUCT-RUNTIME-HOST-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it performs no host composition. */
export function evaluateBrowserKernelProductRuntimeHostRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_product_runtime_host_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_PRODUCT_RUNTIME_HOST_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateProductRuntimeHostRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelProductRuntimeHostRequirementsCandidate);

export const browserKernelProductRuntimeHostVersion = Object.freeze(
  () => 'candidate-browser-kernel-product-runtime-host-requirements-v1',
);
