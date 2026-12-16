import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; no runtime-bundle source is constructed here. */
export const BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.product-runtime-bundle-source-requirements-input.v1';
export const BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.product-runtime-bundle-source-requirements-candidate.v1';

export const BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS = Object.freeze([
  'private_installed_exact_runtime_bundle_composition_required',
  'private_component_source_qualification_and_lineage_required',
  'private_authority_custody_source_qualification_and_lineage_required',
  'private_journal_source_qualification_and_lineage_required',
  'private_outer_boundary_source_qualification_and_lineage_required',
  'private_session_custody_source_qualification_and_lineage_required',
  'private_environment_source_qualification_and_lineage_required',
  'private_atomic_runtime_bundle_composition_required',
  'private_current_request_account_origin_intent_custody_binding_required',
  'private_value_blind_no_private_projection_required',
  'private_one_use_no_duplicate_credential_factor_submission_required',
  'private_sealed_environment_required',
  'private_policy_journal_supervisor_outer_boundary_ownership_required',
  'private_flow_and_session_custody_required',
  'private_currentness_and_replay_refusal_required',
  'independent_readiness_witness_required',
  'independent_containment_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_contributor_and_resource_ownership_required',
  'private_ordered_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  productRuntimeFactoryAuthority: false,
  runtimePlanFactoryAuthority: false,
  runtimePlanAuthority: false,
  runtimeBundleSourceAuthority: false,
  runtimeBundleAuthority: false,
  runtimeAllocatorAuthority: false,
  allocationAuthority: false,
  targetAllocatorAuthority: false,
  targetAuthority: false,
  componentSourceAuthority: false,
  authorityCustodySourceAuthority: false,
  journalSourceAuthority: false,
  outerBoundarySourceAuthority: false,
  sessionCustodySourceAuthority: false,
  environmentSourceAuthority: false,
  componentAuthority: false,
  authorityAuthority: false,
  custodyAuthority: false,
  journalAuthority: false,
  outerBoundaryAuthority: false,
  environmentAuthority: false,
  policyAuthority: false,
  proxyAuthority: false,
  supervisorAuthority: false,
  flowAuthority: false,
  privateFlowAuthority: false,
  authenticationAuthority: false,
  sessionVerifierAuthority: false,
  sessionAuthority: false,
  authorityRegistryAuthority: false,
  workerAuthority: false,
  observerAuthority: false,
  navigationAuthority: false,
  authenticatedReadAuthority: false,
  authenticatedFollowAuthority: false,
  productStartAuthority: false,
  accountAuthority: false,
  originAuthority: false,
  intentAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  currentnessAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  readinessAuthority: false,
  containmentAuthority: false,
  witnessAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  settlementAuthority: false,
  lifecycleAuthority: false,
  closeAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  contributorAuthority: false,
  resourceAuthority: false,
  browserAuthority: false,
  controllerAuthority: false,
  pageAuthority: false,
  callbackAuthority: false,
  clockAuthority: false,
  identityAuthority: false,
  pathAuthority: false,
  requestAuthority: false,
  responseAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  filesystemAuthority: false,
  processAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  sourceProvenanceAttested: false,
  accountBindingAttested: false,
  originBindingAttested: false,
  intentBindingAttested: false,
  custodyBindingAttested: false,
  readinessAttested: false,
  containmentAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  replayChecked: false,
  oneUseAttested: false,
  settlementAttested: false,
  teardownAttested: false,
  zeroizationAttested: false,
  privateValuesIncluded: false,
  privateHandlesIncluded: false,
  credentialRefIncluded: false,
  credentialSlotMetadataIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  sessionValueIncluded: false,
  callbackIncluded: false,
  componentIncluded: false,
  authorityCustodyIncluded: false,
  journalIncluded: false,
  outerBoundaryIncluded: false,
  environmentIncluded: false,
  allocationInputIncluded: false,
  allocationHandleIncluded: false,
  runtimeHandleIncluded: false,
  resourceIncluded: false,
  ownerIncluded: false,
  teardownHandleIncluded: false,
  closeHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledExactRuntimeBundleCompositionRequired: true,
  privateComponentSourceQualificationAndLineageRequired: true,
  privateAuthorityCustodySourceQualificationAndLineageRequired: true,
  privateJournalSourceQualificationAndLineageRequired: true,
  privateOuterBoundarySourceQualificationAndLineageRequired: true,
  privateSessionCustodySourceQualificationAndLineageRequired: true,
  privateEnvironmentSourceQualificationAndLineageRequired: true,
  privateAtomicRuntimeBundleCompositionRequired: true,
  privateCurrentRequestAccountOriginIntentCustodyBindingRequired: true,
  privateValueBlindNoPrivateProjectionRequired: true,
  privateOneUseNoDuplicateCredentialFactorSubmissionRequired: true,
  privateSealedEnvironmentRequired: true,
  privatePolicyJournalSupervisorOuterBoundaryOwnershipRequired: true,
  privateFlowAndSessionCustodyRequired: true,
  privateCurrentnessAndReplayRefusalRequired: true,
  independentReadinessWitnessRequired: true,
  independentContainmentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateContributorAndResourceOwnershipRequired: true,
  privateOrderedTeardownRequired: true,
});

const REFERENCE_FIELDS = Object.freeze([
  'requestedComponentSourceSha256',
  'requestedAuthorityCustodySourceSha256',
  'requestedJournalSourceSha256',
  'requestedOuterBoundarySourceSha256',
  'requestedSessionCustodySourceSha256',
  'requestedEnvironmentSourceSha256',
]);
const INPUT_KEYS = Object.freeze(['schema', ...REFERENCE_FIELDS, ...Object.keys(CANDIDATE_FLAGS)]);

export class BrowserKernelProductRuntimeBundleSourceError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_product_runtime_bundle_source_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'runtime bundle source error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelProductRuntimeBundleSourceError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelProductRuntimeBundleSourceError.prototype);
Object.freeze(BrowserKernelProductRuntimeBundleSourceError);

function fail(code, message) {
  throw new BrowserKernelProductRuntimeBundleSourceError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_product_runtime_bundle_source_runtime_unavailable',
    'runtime bundle source requires the private installed composition root',
  );
}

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
        'browser_kernel_product_runtime_bundle_source_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_product_runtime_bundle_source_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_product_runtime_bundle_source_requirements_input_invalid',
    'runtime bundle source requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_product_runtime_bundle_source_requirements_input_invalid',
      'input schema is not the runtime bundle source requirements schema',
    );
  }
  candidateFlags(input, 'input');
  const output = {};
  for (const field of REFERENCE_FIELDS) output[field] = sha256(input[field], field);
  return Object.freeze(output);
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_product_runtime_bundle_source_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-PRODUCT-RUNTIME-BUNDLE-SOURCE-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it constructs no runtime-bundle source. */
export function evaluateBrowserKernelProductRuntimeBundleSourceRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_product_runtime_bundle_source_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_PRODUCT_RUNTIME_BUNDLE_SOURCE_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateRuntimeBundleSourceRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelProductRuntimeBundleSourceRequirementsCandidate);

// Legacy imports only. Each entry refuses before inspecting configuration,
// callbacks, source objects, request data, credentials, factors, or handles.
export const browserKernelProductAllowedOriginGraphSha256 = Object.freeze(() => unavailable());
export const createBrowserKernelProductComponentSource = Object.freeze(() => unavailable());
export const createBrowserKernelProductAuthorityCustodySource = Object.freeze(() => unavailable());
export const createBrowserKernelProductJournalSource = Object.freeze(() => unavailable());
export const createBrowserKernelProductOuterBoundarySource = Object.freeze(() => unavailable());
export const createBrowserKernelProductSessionCustodySource = Object.freeze(() => unavailable());
export const createBrowserKernelProductEnvironmentSource = Object.freeze(() => unavailable());
export const createBrowserKernelProductRuntimeBundleSource = Object.freeze(() => unavailable());
export const isBrowserKernelProductRuntimeBundleSource = Object.freeze(() => false);
export const browserKernelProductRuntimeBundleSourceVersion = Object.freeze(
  () => 'candidate-browser-kernel-product-runtime-bundle-source-requirements-v1',
);
