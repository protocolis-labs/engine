import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; private installation is deliberately absent. */
export const BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.installed-runtime-bundle-requirements-input.v1';
export const BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.installed-runtime-bundle-requirements-candidate.v1';

export const BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS = Object.freeze([
  'private_installed_exact_runtime_bundle_composition_required',
  'private_artifact_and_reference_qualification_required',
  'private_candidate_lineage_verification_required',
  'private_no_public_authority_minting_required',
  'private_sealed_composition_root_required',
  'private_actual_body_pin_provenance_currentness_verification_required',
  'private_canonical_journal_trusted_time_key_registry_ownership_required',
  'private_origin_effect_one_use_replay_policy_required',
  'private_custody_no_duplicate_submission_required',
  'independent_readiness_containment_effect_witness_and_verification_required',
  'private_native_containment_qualification_required',
  'private_explicit_provider_authorization_required',
  'private_settlement_reconciliation_required',
  'private_synchronous_revocation_zeroization_before_external_teardown_required',
  'private_owned_ordered_teardown_and_recovery_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true, runtimeAvailable: false, authorized: false,
  installedAuthority: false, runtimeAuthority: false, artifactAuthority: false,
  referenceAuthority: false, contractAuthority: false, compositionRootAuthority: false,
  productRuntimeFactoryAuthority: false, runtimePlanFactoryAuthority: false,
  runtimePlanAuthority: false, runtimeBundleAuthority: false,
  runtimeAllocatorAuthority: false, allocationAuthority: false,
  targetAllocatorAuthority: false, targetAuthority: false, flowAuthority: false,
  privateFlowAuthority: false, supervisorAuthority: false,
  authenticationAuthority: false, sessionVerifierAuthority: false,
  componentAuthority: false, sourceAuthority: false, provenanceAuthority: false,
  currentnessAuthority: false, journalAuthority: false, leaseAuthority: false,
  clockAuthority: false, keyAuthority: false, registryAuthority: false,
  policyAuthority: false, originAuthority: false, effectAuthority: false,
  proxyAuthority: false, authorityRegistryAuthority: false, workerAuthority: false,
  observerAuthority: false, navigationAuthority: false,
  authenticatedReadAuthority: false, authenticatedFollowAuthority: false,
  productStartAuthority: false,
  oneUseAuthority: false, replayAuthority: false, custodyAuthority: false,
  credentialAuthority: false, factorAuthority: false, credentialDispatchAuthority: false,
  grantAuthority: false, permitAuthority: false, transitionAuthority: false,
  observationAuthority: false, sessionAuthority: false, readinessAuthority: false,
  witnessAuthority: false, outerInfrastructureAuthority: false, outerBoundaryAuthority: false,
  containmentAuthority: false, browserAuthority: false, controllerAuthority: false,
  pageAuthority: false, nativeAuthority: false, nativeResourceAuthority: false,
  providerAuthority: false, providerContactAuthority: false, requestAuthority: false,
  responseAuthority: false, dispatchAuthority: false, resultAuthority: false,
  acknowledgementAuthority: false, settlementAuthority: false,
  reconciliationAuthority: false, lifecycleAuthority: false, closeAuthority: false,
  revocationAuthority: false, zeroizationAuthority: false, teardownAuthority: false,
  recoveryAuthority: false, ownerAuthority: false, callbackAuthority: false,
  filesystemAuthority: false, processAuthority: false, networkAuthority: false,
  transportAuthority: false, environmentAuthority: false, pathAuthority: false,
  identityAuthority: false,
  actualBodyAttested: false, pinAttested: false, provenanceAttested: false,
  currentnessAttested: false, freshnessAttested: false, lineageAttested: false,
  authenticationAttested: false, acknowledgementAttested: false,
  journalAttested: false, leaseAttested: false, clockAttested: false, keyAttested: false,
  registryAttested: false, originAttested: false, effectAttested: false,
  oneUseAttested: false, replayChecked: false, custodyAttested: false,
  noDuplicateSubmissionAttested: false, readinessAttested: false,
  containmentAttested: false, effectWitnessAttested: false,
  nativeContainmentAttested: false, providerAuthorizationAttested: false,
  settlementAttested: false, reconciliationAttested: false, revocationAttested: false,
  zeroizationAttested: false, teardownAttested: false, recoveryAttested: false,
  privateValuesIncluded: false, privateHandlesIncluded: false,
  allocationInputIncluded: false, allocationHandleIncluded: false,
  installedRuntimeIncluded: false, runtimeIncluded: false, artifactIncluded: false,
  referenceIncluded: false, actualBodyIncluded: false, pinIncluded: false,
  provenanceIncluded: false, journalIncluded: false, leaseIncluded: false,
  clockIncluded: false, keyIncluded: false, registryIncluded: false,
  grantIncluded: false, permitIncluded: false, transitionIncluded: false,
  observationIncluded: false, sessionIncluded: false, outerInfrastructureIncluded: false,
  containmentIncluded: false, browserIncluded: false, nativeResourceIncluded: false,
  providerContactIncluded: false, credentialValueIncluded: false,
  factorValueIncluded: false, credentialDispatchIncluded: false, effectIncluded: false,
  settlementIncluded: false, teardownIncluded: false, recoveryIncluded: false,
  callbackIncluded: false, ownerIncluded: false, resourceIncluded: false,
  closeHandleIncluded: false, teardownHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledExactRuntimeBundleCompositionRequired: true,
  privateArtifactAndReferenceQualificationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateNoPublicAuthorityMintingRequired: true,
  privateSealedCompositionRootRequired: true,
  privateActualBodyPinProvenanceCurrentnessVerificationRequired: true,
  privateCanonicalJournalTrustedTimeKeyRegistryOwnershipRequired: true,
  privateOriginEffectOneUseReplayPolicyRequired: true,
  privateCustodyNoDuplicateSubmissionRequired: true,
  independentReadinessContainmentEffectWitnessAndVerificationRequired: true,
  privateNativeContainmentQualificationRequired: true,
  privateExplicitProviderAuthorizationRequired: true,
  privateSettlementReconciliationRequired: true,
  privateSynchronousRevocationZeroizationBeforeExternalTeardownRequired: true,
  privateOwnedOrderedTeardownAndRecoveryRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema', 'requestedArtifactSha256', 'requestedReferenceSha256', ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelInstalledRuntimeBundleError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code : 'browser_kernel_installed_runtime_bundle_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message : 'installed runtime bundle error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelInstalledRuntimeBundleError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelInstalledRuntimeBundleError.prototype);
Object.freeze(BrowserKernelInstalledRuntimeBundleError);

function fail(code, message) {
  throw new BrowserKernelInstalledRuntimeBundleError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_installed_runtime_bundle_runtime_unavailable',
    'installed runtime bundle requires the private installed composition root',
  );
}

function exactRecord(value, keys, code, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(code, `${field} contains malformed inert data`), code, field,
  });
}

function candidateFlags(value, field) {
  for (const [name, expected] of Object.entries(CANDIDATE_FLAGS)) {
    if (value[name] !== expected) {
      fail('browser_kernel_installed_runtime_bundle_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_installed_runtime_bundle_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`);
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(value, INPUT_KEYS,
    'browser_kernel_installed_runtime_bundle_requirements_input_invalid',
    'installed runtime bundle requirements input');
  if (input.schema !== BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_installed_runtime_bundle_requirements_input_invalid',
      'input schema is not the installed runtime bundle requirements schema');
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    requestedArtifactSha256: sha256(input.requestedArtifactSha256, 'requestedArtifactSha256'),
    requestedReferenceSha256: sha256(input.requestedReferenceSha256, 'requestedReferenceSha256'),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail('browser_kernel_installed_runtime_bundle_requirements_candidate_invalid',
      'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-INSTALLED-RUNTIME-BUNDLE-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it constructs no installed runtime. */
export function evaluateBrowserKernelInstalledRuntimeBundleRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail('browser_kernel_installed_runtime_bundle_requirements_input_invalid',
      'one exact input argument is required');
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_INSTALLED_RUNTIME_BUNDLE_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateInstalledRuntimeBundleRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelInstalledRuntimeBundleRequirementsCandidate);

// Legacy imports only. Each frozen arrow refuses before inspecting any input.
export const createBrowserKernelInstalledComponentManifest = Object.freeze(() => unavailable());
export const createBrowserKernelInstalledJournalStore = Object.freeze(() => unavailable());
export const createBrowserKernelInstalledOuterInfrastructureSource = Object.freeze(() => unavailable());
export const createBrowserKernelInstalledRuntimeBundleSource = Object.freeze(() => unavailable());
export const createBrowserKernelInstalledSessionCustodySource = Object.freeze(() => unavailable());
export const browserKernelInstalledRuntimeBundleVersion = Object.freeze(
  () => 'candidate-browser-kernel-installed-runtime-bundle-requirements-v1',
);
