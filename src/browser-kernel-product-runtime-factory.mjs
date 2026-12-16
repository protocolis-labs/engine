import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/** Public comparison data only; no runtime factory or allocator is constructed. */
export const BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.product-runtime-factory-requirements-input.v1';
export const BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.product-runtime-factory-requirements-candidate.v1';

export const BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_product_runtime_factory_composition_required',
  'private_product_runtime_allocation_source_qualification_required',
  'private_runtime_plan_factory_source_qualification_required',
  'private_runtime_bundle_source_qualification_required',
  'private_target_allocator_source_qualification_required',
  'private_candidate_lineage_verification_required',
  'private_target_allocator_ownership_required',
  'private_runtime_bundle_atomicity_required',
  'private_runtime_plan_account_origin_custody_binding_required',
  'private_allocation_input_binding_required',
  'private_clock_and_identity_source_binding_required',
  'private_supervisor_policy_and_journal_binding_required',
  'private_flow_and_session_custody_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_custody_transfer_required',
  'private_readiness_witness_required',
  'independent_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_owned_allocation_close_required',
  'private_ordered_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  runtimeFactoryAuthority: false,
  runtimeAllocatorAuthority: false,
  runtimePlanFactoryAuthority: false,
  runtimeBundleAuthority: false,
  targetAuthority: false,
  targetAllocatorAuthority: false,
  allocationAuthority: false,
  flowAuthority: false,
  supervisorAuthority: false,
  privateFlowAuthority: false,
  custodyAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  sessionAuthority: false,
  policyAuthority: false,
  journalAuthority: false,
  authenticationAuthority: false,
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
  allocationIncluded: false,
  closeHandleIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactProductRuntimeFactoryCompositionRequired: true,
  privateProductRuntimeAllocationSourceQualificationRequired: true,
  privateRuntimePlanFactorySourceQualificationRequired: true,
  privateRuntimeBundleSourceQualificationRequired: true,
  privateTargetAllocatorSourceQualificationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateTargetAllocatorOwnershipRequired: true,
  privateRuntimeBundleAtomicityRequired: true,
  privateRuntimePlanAccountOriginCustodyBindingRequired: true,
  privateAllocationInputBindingRequired: true,
  privateClockAndIdentitySourceBindingRequired: true,
  privateSupervisorPolicyAndJournalBindingRequired: true,
  privateFlowAndSessionCustodyRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseCustodyTransferRequired: true,
  privateReadinessWitnessRequired: true,
  independentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOwnedAllocationCloseRequired: true,
  privateOrderedTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'requestedProductRuntimeAllocationSourceSha256',
  'requestedRuntimePlanFactorySourceSha256',
  'requestedRuntimeBundleSourceSha256',
  'requestedTargetAllocatorSourceSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelProductRuntimeFactoryError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_product_runtime_factory_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'product runtime factory error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelProductRuntimeFactoryError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelProductRuntimeFactoryError.prototype);
Object.freeze(BrowserKernelProductRuntimeFactoryError);

function fail(code, message) {
  throw new BrowserKernelProductRuntimeFactoryError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_product_runtime_factory_runtime_unavailable',
    'product runtime factory requires the private installed composition root',
  );
}

// Legacy import only. Construction refuses before inspecting options, target
// allocators, bundles, callbacks, clocks, identities, or allocation inputs.
export class BrowserKernelProductRuntimeFactory {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    unavailable();
  }
}
Object.freeze(BrowserKernelProductRuntimeFactory.prototype);
Object.freeze(BrowserKernelProductRuntimeFactory);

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
        'browser_kernel_product_runtime_factory_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_product_runtime_factory_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_product_runtime_factory_requirements_input_invalid',
    'product runtime factory requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_product_runtime_factory_requirements_input_invalid',
      'input schema is not the product runtime factory requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    requestedProductRuntimeAllocationSourceSha256: sha256(
      input.requestedProductRuntimeAllocationSourceSha256,
      'requestedProductRuntimeAllocationSourceSha256',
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
      inputSchema: BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_product_runtime_factory_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-PRODUCT-RUNTIME-FACTORY-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it constructs no factory or allocator. */
export function evaluateBrowserKernelProductRuntimeFactoryRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_product_runtime_factory_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_PRODUCT_RUNTIME_FACTORY_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateProductRuntimeFactoryRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelProductRuntimeFactoryRequirementsCandidate);

export const browserKernelProductRuntimeFactoryVersion = Object.freeze(
  () => 'candidate-browser-kernel-product-runtime-factory-requirements-v1',
);
