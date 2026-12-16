import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; no runtime plan factory is constructed here. */
export const BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.runtime-plan-factory-requirements-input.v1';
export const BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.runtime-plan-factory-requirements-candidate.v1';

export const BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_runtime_plan_factory_composition_required',
  'private_allocation_input_contract_qualification_required',
  'private_runtime_bundle_source_qualification_required',
  'private_authority_issuance_source_set_qualification_required',
  'private_infrastructure_preparation_source_set_qualification_required',
  'private_runtime_owner_teardown_source_set_qualification_required',
  'private_product_runtime_factory_allocator_source_set_qualification_required',
  'private_architecture_checkpoint_source_set_qualification_required',
  'private_independent_qualification_and_lineage_required',
  'private_value_blind_context_required',
  'private_browser_authority_refusal_required',
  'private_exact_flow_intent_origin_allowed_origin_custody_account_binding_required',
  'private_credential_slot_metadata_only_required',
  'private_atomic_runtime_bundle_required',
  'private_source_provenance_required',
  'private_expanded_surface_refusal_required',
  'private_no_duplicate_credential_factor_submission_required',
  'private_sealed_environment_qualification_required',
  'private_policy_journal_supervisor_outer_boundary_ownership_required',
  'private_flow_and_session_custody_required',
  'private_owned_coupled_retryable_teardown_required',
  'private_final_authority_registry_teardown_coupling_required',
  'private_contributor_resource_ownership_required',
  'private_allocator_supervisor_admission_required',
  'private_currentness_replay_one_use_required',
  'independent_readiness_witness_required',
  'independent_containment_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_ordered_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  allocationInputContractAuthority: false,
  allocationAuthority: false,
  runtimePlanFactoryAuthority: false,
  runtimePlanAuthority: false,
  runtimeBundleAuthority: false,
  authorityIssuanceAuthority: false,
  infrastructurePreparationAuthority: false,
  runtimeOwnerAuthority: false,
  teardownAuthority: false,
  productRuntimeFactoryAuthority: false,
  allocatorAuthority: false,
  targetAllocatorAuthority: false,
  targetAuthority: false,
  supervisorAuthority: false,
  flowAuthority: false,
  privateFlowAuthority: false,
  authenticationAuthority: false,
  sessionVerifierAuthority: false,
  intentAuthority: false,
  originAuthority: false,
  allowedOriginAuthority: false,
  custodyAuthority: false,
  accountAuthority: false,
  credentialAuthority: false,
  credentialValueAuthority: false,
  factorAuthority: false,
  sessionAuthority: false,
  policyAuthority: false,
  containmentAuthority: false,
  proxyAuthority: false,
  journalAuthority: false,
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
  witnessAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  settlementAuthority: false,
  lifecycleAuthority: false,
  closeAuthority: false,
  zeroizationAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  sourceProvenanceAttested: false,
  flowBindingAttested: false,
  intentBindingAttested: false,
  originBindingAttested: false,
  allowedOriginBindingAttested: false,
  custodyBindingAttested: false,
  accountBindingAttested: false,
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
  credentialSlotMetadataIncluded: false,
  allocationInputIncluded: false,
  allocationHandleIncluded: false,
  runtimeBundleIncluded: false,
  runtimeHandleIncluded: false,
  authorityBundleIncluded: false,
  infrastructureIncluded: false,
  runtimeOwnerIncluded: false,
  credentialSlotValueIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  sessionValueIncluded: false,
  callbackIncluded: false,
  clockIncluded: false,
  identityIncluded: false,
  teardownHandleIncluded: false,
  closeHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactRuntimePlanFactoryCompositionRequired: true,
  privateAllocationInputContractQualificationRequired: true,
  privateRuntimeBundleSourceQualificationRequired: true,
  privateAuthorityIssuanceSourceSetQualificationRequired: true,
  privateInfrastructurePreparationSourceSetQualificationRequired: true,
  privateRuntimeOwnerTeardownSourceSetQualificationRequired: true,
  privateProductRuntimeFactoryAllocatorSourceSetQualificationRequired: true,
  privateArchitectureCheckpointSourceSetQualificationRequired: true,
  privateIndependentQualificationAndLineageRequired: true,
  privateValueBlindContextRequired: true,
  privateBrowserAuthorityRefusalRequired: true,
  privateExactFlowIntentOriginAllowedOriginCustodyAccountBindingRequired: true,
  privateCredentialSlotMetadataOnlyRequired: true,
  privateAtomicRuntimeBundleRequired: true,
  privateSourceProvenanceRequired: true,
  privateExpandedSurfaceRefusalRequired: true,
  privateNoDuplicateCredentialFactorSubmissionRequired: true,
  privateSealedEnvironmentQualificationRequired: true,
  privatePolicyJournalSupervisorOuterBoundaryOwnershipRequired: true,
  privateFlowAndSessionCustodyRequired: true,
  privateOwnedCoupledRetryableTeardownRequired: true,
  privateFinalAuthorityRegistryTeardownCouplingRequired: true,
  privateContributorResourceOwnershipRequired: true,
  privateAllocatorSupervisorAdmissionRequired: true,
  privateCurrentnessReplayOneUseRequired: true,
  independentReadinessWitnessRequired: true,
  independentContainmentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOrderedTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'requestedAllocationInputContractSha256',
  'requestedRuntimeBundleSourceSha256',
  'requestedAuthorityIssuanceSourceSetSha256',
  'requestedInfrastructurePreparationSourceSetSha256',
  'requestedRuntimeOwnerTeardownSourceSetSha256',
  'requestedProductRuntimeFactoryAllocatorSourceSetSha256',
  'requestedArchitectureCheckpointSourceSetSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelRuntimePlanFactoryError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_runtime_plan_factory_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'runtime plan factory error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelRuntimePlanFactoryError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelRuntimePlanFactoryError.prototype);
Object.freeze(BrowserKernelRuntimePlanFactoryError);

function fail(code, message) {
  throw new BrowserKernelRuntimePlanFactoryError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_runtime_plan_factory_runtime_unavailable',
    'runtime plan factory requires the private installed composition root',
  );
}

// Legacy import only. Construction refuses before inspecting options, bundles,
// authority, infrastructure, custody, credentials, callbacks, or handles.
export class BrowserKernelRuntimePlanFactory {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    unavailable();
  }
}
Object.freeze(BrowserKernelRuntimePlanFactory.prototype);
Object.freeze(BrowserKernelRuntimePlanFactory);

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
        'browser_kernel_runtime_plan_factory_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_runtime_plan_factory_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_runtime_plan_factory_requirements_input_invalid',
    'runtime plan factory requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_runtime_plan_factory_requirements_input_invalid',
      'input schema is not the runtime plan factory requirements schema',
    );
  }
  candidateFlags(input, 'input');
  const output = {};
  for (const field of INPUT_KEYS.slice(1, 8)) output[field] = sha256(input[field], field);
  return Object.freeze(output);
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_runtime_plan_factory_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-RUNTIME-PLAN-FACTORY-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it constructs no runtime plan factory. */
export function evaluateBrowserKernelRuntimePlanFactoryRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_runtime_plan_factory_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_RUNTIME_PLAN_FACTORY_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateRuntimePlanFactoryRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelRuntimePlanFactoryRequirementsCandidate);

export const browserKernelRuntimePlanFactoryVersion = Object.freeze(
  () => 'candidate-browser-kernel-runtime-plan-factory-requirements-v1',
);
