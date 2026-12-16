import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; no runtime allocation is constructed here. */
export const BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.product-runtime-allocation-requirements-input.v1';
export const BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.product-runtime-allocation-requirements-candidate.v1';

export const BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_product_runtime_allocation_composition_required',
  'private_allocation_input_contract_qualification_required',
  'private_runtime_plan_and_bundle_source_set_qualification_required',
  'private_target_allocator_source_qualification_required',
  'private_private_flow_supervisor_authentication_source_set_qualification_required',
  'private_custody_policy_proxy_containment_channel_source_set_qualification_required',
  'private_journal_witness_authority_registry_source_set_qualification_required',
  'private_product_start_read_follow_validation_source_set_qualification_required',
  'private_session_effectiveness_verifier_source_qualification_required',
  'private_candidate_lineage_verification_required',
  'private_allocation_input_binding_required',
  'private_account_origin_custody_binding_required',
  'private_flow_grant_and_worker_authority_binding_required',
  'private_navigation_and_authenticated_read_authority_binding_required',
  'private_target_ownership_required',
  'private_atomic_plan_bundle_and_journal_required',
  'private_reverse_channel_confinement_required',
  'private_private_flow_supervisor_authentication_composition_required',
  'private_session_custody_and_effectiveness_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_custody_transfer_required',
  'private_readiness_witness_required',
  'independent_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_owned_allocation_close_required',
  'private_ordered_worker_target_observer_containment_outer_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  allocationAuthority: false,
  runtimePlanAuthority: false,
  runtimeBundleAuthority: false,
  targetAuthority: false,
  targetAllocatorAuthority: false,
  flowAuthority: false,
  privateFlowAuthority: false,
  supervisorAuthority: false,
  authenticationAuthority: false,
  sessionVerifierAuthority: false,
  custodyAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  sessionAuthority: false,
  policyAuthority: false,
  containmentAuthority: false,
  proxyAuthority: false,
  journalAuthority: false,
  witnessAuthority: false,
  authorityRegistryAuthority: false,
  workerAuthority: false,
  observerAuthority: false,
  navigationAuthority: false,
  authenticatedReadAuthority: false,
  authenticatedFollowAuthority: false,
  productStartAuthority: false,
  requestAuthority: false,
  responseAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  callbackAuthority: false,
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
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  settlementAuthority: false,
  lifecycleAuthority: false,
  closeAuthority: false,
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
  clockIncluded: false,
  identityIncluded: false,
  allocationInputIncluded: false,
  runtimeHandleIncluded: false,
  closeHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactProductRuntimeAllocationCompositionRequired: true,
  privateAllocationInputContractQualificationRequired: true,
  privateRuntimePlanAndBundleSourceSetQualificationRequired: true,
  privateTargetAllocatorSourceQualificationRequired: true,
  privatePrivateFlowSupervisorAuthenticationSourceSetQualificationRequired: true,
  privateCustodyPolicyProxyContainmentChannelSourceSetQualificationRequired: true,
  privateJournalWitnessAuthorityRegistrySourceSetQualificationRequired: true,
  privateProductStartReadFollowValidationSourceSetQualificationRequired: true,
  privateSessionEffectivenessVerifierSourceQualificationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateAllocationInputBindingRequired: true,
  privateAccountOriginCustodyBindingRequired: true,
  privateFlowGrantAndWorkerAuthorityBindingRequired: true,
  privateNavigationAndAuthenticatedReadAuthorityBindingRequired: true,
  privateTargetOwnershipRequired: true,
  privateAtomicPlanBundleAndJournalRequired: true,
  privateReverseChannelConfinementRequired: true,
  privatePrivateFlowSupervisorAuthenticationCompositionRequired: true,
  privateSessionCustodyAndEffectivenessRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseCustodyTransferRequired: true,
  privateReadinessWitnessRequired: true,
  independentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOwnedAllocationCloseRequired: true,
  privateOrderedWorkerTargetObserverContainmentOuterTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'requestedAllocationInputContractSha256',
  'requestedRuntimePlanAndBundleSourceSetSha256',
  'requestedTargetAllocatorSourceSha256',
  'requestedPrivateFlowSupervisorAuthenticationSourceSetSha256',
  'requestedCustodyPolicyProxyContainmentChannelSourceSetSha256',
  'requestedJournalWitnessAuthorityRegistrySourceSetSha256',
  'requestedProductStartReadFollowValidationSourceSetSha256',
  'requestedSessionEffectivenessVerifierSourceSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelProductRuntimeAllocationError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_product_runtime_allocation_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'product runtime allocation error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelProductRuntimeAllocationError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelProductRuntimeAllocationError.prototype);
Object.freeze(BrowserKernelProductRuntimeAllocationError);

function fail(code, message) {
  throw new BrowserKernelProductRuntimeAllocationError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_product_runtime_allocation_runtime_unavailable',
    'product runtime allocation requires the private installed composition root',
  );
}

// Legacy import only. Construction refuses before inspecting allocation,
// custody, plan, target, callback, clock, identity, or runtime handles.
export class BrowserKernelProductRuntimeAllocator {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    unavailable();
  }
}
Object.freeze(BrowserKernelProductRuntimeAllocator.prototype);
Object.freeze(BrowserKernelProductRuntimeAllocator);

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
        'browser_kernel_product_runtime_allocation_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_product_runtime_allocation_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_product_runtime_allocation_requirements_input_invalid',
    'product runtime allocation requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_product_runtime_allocation_requirements_input_invalid',
      'input schema is not the product runtime allocation requirements schema',
    );
  }
  candidateFlags(input, 'input');
  const output = {};
  for (const field of INPUT_KEYS.slice(1, 9)) output[field] = sha256(input[field], field);
  return Object.freeze(output);
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_product_runtime_allocation_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-PRODUCT-RUNTIME-ALLOCATION-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it performs no runtime allocation. */
export function evaluateBrowserKernelProductRuntimeAllocationRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_product_runtime_allocation_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_PRODUCT_RUNTIME_ALLOCATION_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateProductRuntimeAllocationRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelProductRuntimeAllocationRequirementsCandidate);

export const browserKernelProductRuntimeAllocationVersion = Object.freeze(
  () => 'candidate-browser-kernel-product-runtime-allocation-requirements-v1',
);
