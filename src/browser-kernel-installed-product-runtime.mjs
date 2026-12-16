import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. Actual installed composition requires a private
 * root that owns foundations, outer infrastructure, runtime host/bundle,
 * journal, allocation, custody, settlement, and ordered teardown.
 */
export const BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.installed-product-runtime-requirements-input.v1';
export const BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.installed-product-runtime-requirements-candidate.v1';

export const BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_product_owner_process_candidate_recomputation_required',
  'private_candidate_lineage_verification_required',
  'private_runtime_host_source_qualification_required',
  'private_installed_runtime_bundle_source_qualification_required',
  'private_native_foundations_source_set_qualification_required',
  'private_outer_infrastructure_source_set_qualification_required',
  'private_exact_installed_product_runtime_composition_required',
  'private_fixed_source_provenance_required',
  'private_test_override_exclusion_required',
  'private_host_admission_required',
  'private_containment_binding_required',
  'private_target_allocator_composition_required',
  'private_runtime_factory_composition_required',
  'private_atomic_runtime_bundle_and_journal_required',
  'private_outer_infrastructure_custody_required',
  'private_credential_factor_session_custody_required',
  'private_policy_and_authority_binding_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_custody_transfer_required',
  'private_readiness_witness_required',
  'independent_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_owned_allocation_close_required',
  'private_ordered_runtime_containment_outer_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  compositionRootAuthority: false,
  ownerProcessAuthority: false,
  runtimeHostAuthority: false,
  runtimeBundleAuthority: false,
  nativeFoundationsAuthority: false,
  outerInfrastructureAuthority: false,
  planAuthority: false,
  preflightAuthority: false,
  artifactAuthority: false,
  jailerSpawnAuthority: false,
  containmentAuthority: false,
  teardownAttesterAuthority: false,
  componentManifestAuthority: false,
  journalAuthority: false,
  proxyAuthority: false,
  observerAuthority: false,
  workerAuthority: false,
  targetAuthority: false,
  runtimeFactoryAuthority: false,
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
  testOverrideAuthority: false,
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
  pathIncluded: false,
  journalPathIncluded: false,
  processObjectIncluded: false,
  environmentIncluded: false,
  closeHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactProductOwnerProcessCandidateRecomputationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateRuntimeHostSourceQualificationRequired: true,
  privateInstalledRuntimeBundleSourceQualificationRequired: true,
  privateNativeFoundationsSourceSetQualificationRequired: true,
  privateOuterInfrastructureSourceSetQualificationRequired: true,
  privateExactInstalledProductRuntimeCompositionRequired: true,
  privateFixedSourceProvenanceRequired: true,
  privateTestOverrideExclusionRequired: true,
  privateHostAdmissionRequired: true,
  privateContainmentBindingRequired: true,
  privateTargetAllocatorCompositionRequired: true,
  privateRuntimeFactoryCompositionRequired: true,
  privateAtomicRuntimeBundleAndJournalRequired: true,
  privateOuterInfrastructureCustodyRequired: true,
  privateCredentialFactorSessionCustodyRequired: true,
  privatePolicyAndAuthorityBindingRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseCustodyTransferRequired: true,
  privateReadinessWitnessRequired: true,
  independentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOwnedAllocationCloseRequired: true,
  privateOrderedRuntimeContainmentOuterTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'candidateProductOwnerProcessRequirementsSha256',
  'requestedProductRuntimeHostSourceSha256',
  'requestedInstalledRuntimeBundleSourceSha256',
  'requestedNativeFoundationsSourceSetSha256',
  'requestedOuterInfrastructureSourceSetSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelInstalledProductRuntimeError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_installed_product_runtime_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'installed product runtime error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelInstalledProductRuntimeError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelInstalledProductRuntimeError.prototype);
Object.freeze(BrowserKernelInstalledProductRuntimeError);

function fail(code, message) {
  throw new BrowserKernelInstalledProductRuntimeError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_installed_product_runtime_unavailable',
    'installed product runtime requires the private installed composition root',
  );
}

// Legacy import only. The frozen async arrow rejects before inspecting any
// request, option, override, callback, source, environment, or runtime handle.
export const createBrowserKernelInstalledProductOwnerAllocateFlow = Object.freeze(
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
        'browser_kernel_installed_product_runtime_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_installed_product_runtime_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_installed_product_runtime_requirements_input_invalid',
    'installed product runtime requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_installed_product_runtime_requirements_input_invalid',
      'input schema is not the installed product runtime requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateProductOwnerProcessRequirementsSha256: sha256(
      input.candidateProductOwnerProcessRequirementsSha256,
      'candidateProductOwnerProcessRequirementsSha256',
    ),
    requestedProductRuntimeHostSourceSha256: sha256(
      input.requestedProductRuntimeHostSourceSha256,
      'requestedProductRuntimeHostSourceSha256',
    ),
    requestedInstalledRuntimeBundleSourceSha256: sha256(
      input.requestedInstalledRuntimeBundleSourceSha256,
      'requestedInstalledRuntimeBundleSourceSha256',
    ),
    requestedNativeFoundationsSourceSetSha256: sha256(
      input.requestedNativeFoundationsSourceSetSha256,
      'requestedNativeFoundationsSourceSetSha256',
    ),
    requestedOuterInfrastructureSourceSetSha256: sha256(
      input.requestedOuterInfrastructureSourceSetSha256,
      'requestedOuterInfrastructureSourceSetSha256',
    ),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_installed_product_runtime_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-INSTALLED-PRODUCT-RUNTIME-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it performs no runtime composition. */
export function evaluateBrowserKernelInstalledProductRuntimeRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_installed_product_runtime_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_INSTALLED_PRODUCT_RUNTIME_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateInstalledProductRuntimeRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelInstalledProductRuntimeRequirementsCandidate);

export const browserKernelInstalledProductRuntimeVersion = Object.freeze(
  () => 'candidate-browser-kernel-installed-product-runtime-requirements-v1',
);
