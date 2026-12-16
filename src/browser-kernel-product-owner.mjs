import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed composition root alone may
 * resolve or materialize credential/factor references, own descriptors and
 * keys, compose an owner, allocate a flow, attest readiness, settle, or tear
 * down exact resources.
 */
export const BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.product-owner-requirements-input.v1';
export const BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.product-owner-requirements-candidate.v1';

export const BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_factor_broker_candidate_recomputation_required',
  'private_exact_product_owner_launch_candidate_recomputation_required',
  'private_exact_product_owner_composition_required',
  'private_product_start_binding_required',
  'private_credential_reference_binding_required',
  'private_owner_generation_binding_required',
  'private_credential_descriptor_custody_required',
  'private_channel_key_descriptor_custody_required',
  'private_credential_materialization_required',
  'private_factor_reference_resolution_required',
  'private_factor_value_materialization_required',
  'private_factor_challenge_currentness_required',
  'private_one_use_custody_transfer_required',
  'private_product_bootstrap_composition_required',
  'private_coordinator_endpoint_journal_and_key_custody_required',
  'private_factor_endpoint_and_channel_key_custody_required',
  'private_runtime_allocation_binding_required',
  'private_product_flow_binding_required',
  'private_owner_lifecycle_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_readiness_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'independent_witness_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_ordered_teardown_required',
  'private_runtime_quarantine_drain_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  launchAuthority: false,
  productOwnerAuthority: false,
  ownerAuthority: false,
  productStartAuthority: false,
  bootstrapAuthority: false,
  managerAuthority: false,
  coordinatorAuthority: false,
  serverAuthority: false,
  factorBrokerAuthority: false,
  brokerAuthority: false,
  channelAuthority: false,
  factorInboxAuthority: false,
  factorRequirementsAuthority: false,
  factorDeliveryAuthority: false,
  credentialAuthority: false,
  credentialReferenceAuthority: false,
  credentialCustodyAuthority: false,
  factorAuthority: false,
  factorReferenceAuthority: false,
  factorResolutionAuthority: false,
  factorMaterializationAuthority: false,
  factorCustodyAuthority: false,
  flowAuthority: false,
  challengeAuthority: false,
  runtimeAuthority: false,
  allocationAuthority: false,
  custodyAuthority: false,
  channelKeyAuthority: false,
  ownerGenerationAuthority: false,
  descriptorAuthority: false,
  environmentAuthority: false,
  processAuthority: false,
  pathAuthority: false,
  socketAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  recipientAuthority: false,
  requestAuthority: false,
  responseAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  authenticationAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  readinessAuthority: false,
  journalAuthority: false,
  witnessAuthority: false,
  settlementAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  publicBrowserApi: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  deliveryAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  readinessAttested: false,
  oneUseAttested: false,
  settlementAttested: false,
  zeroizationAttested: false,
  teardownAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  channelKeyIncluded: false,
  descriptorIncluded: false,
  socketPathIncluded: false,
  journalPathIncluded: false,
  keyPathIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactFactorBrokerCandidateRecomputationRequired: true,
  privateExactProductOwnerLaunchCandidateRecomputationRequired: true,
  privateExactProductOwnerCompositionRequired: true,
  privateProductStartBindingRequired: true,
  privateCredentialReferenceBindingRequired: true,
  privateOwnerGenerationBindingRequired: true,
  privateCredentialDescriptorCustodyRequired: true,
  privateChannelKeyDescriptorCustodyRequired: true,
  privateCredentialMaterializationRequired: true,
  privateFactorReferenceResolutionRequired: true,
  privateFactorValueMaterializationRequired: true,
  privateFactorChallengeCurrentnessRequired: true,
  privateOneUseCustodyTransferRequired: true,
  privateProductBootstrapCompositionRequired: true,
  privateCoordinatorEndpointJournalAndKeyCustodyRequired: true,
  privateFactorEndpointAndChannelKeyCustodyRequired: true,
  privateRuntimeAllocationBindingRequired: true,
  privateProductFlowBindingRequired: true,
  privateOwnerLifecycleRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateReadinessWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  independentWitnessRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOrderedTeardownRequired: true,
  privateRuntimeQuarantineDrainRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'candidateFactorBrokerRequirementsSha256',
  'candidateProductOwnerLaunchRequirementsSha256',
  'requestedProductStartSha256',
  'candidateProductRuntimeAllocationRequirementsSha256',
  'candidateProductFlowRequirementsSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelProductOwnerError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_product_owner_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'product-owner error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelProductOwnerError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelProductOwnerError.prototype);
Object.freeze(BrowserKernelProductOwnerError);

function fail(code, message) {
  throw new BrowserKernelProductOwnerError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_product_owner_runtime_unavailable',
    'product owner requires the private installed composition root',
  );
}

// Legacy import only. Construction refuses before inspecting any argument,
// credential, key, descriptor, callback, environment, or inherited resource.
export class BrowserKernelProductOwner {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    unavailable();
  }
}
Object.freeze(BrowserKernelProductOwner.prototype);
Object.freeze(BrowserKernelProductOwner);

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
        'browser_kernel_product_owner_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_product_owner_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_product_owner_requirements_input_invalid',
    'product-owner requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_product_owner_requirements_input_invalid',
      'input schema is not the product-owner requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateFactorBrokerRequirementsSha256: sha256(
      input.candidateFactorBrokerRequirementsSha256,
      'candidateFactorBrokerRequirementsSha256',
    ),
    candidateProductOwnerLaunchRequirementsSha256: sha256(
      input.candidateProductOwnerLaunchRequirementsSha256,
      'candidateProductOwnerLaunchRequirementsSha256',
    ),
    requestedProductStartSha256: sha256(
      input.requestedProductStartSha256,
      'requestedProductStartSha256',
    ),
    candidateProductRuntimeAllocationRequirementsSha256: sha256(
      input.candidateProductRuntimeAllocationRequirementsSha256,
      'candidateProductRuntimeAllocationRequirementsSha256',
    ),
    candidateProductFlowRequirementsSha256: sha256(
      input.candidateProductFlowRequirementsSha256,
      'candidateProductFlowRequirementsSha256',
    ),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_product_owner_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-PRODUCT-OWNER-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/**
 * Evaluates exact comparison metadata only. The result cannot materialize
 * custody, compose an owner, start endpoints, allocate a flow, or attest it.
 */
export function evaluateBrowserKernelProductOwnerRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_product_owner_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_PRODUCT_OWNER_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateProductOwnerRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelProductOwnerRequirementsCandidate);

// Legacy import surface only. This is candidate compatibility metadata, not
// an installed owner/runtime version.
export const browserKernelProductOwnerVersion = Object.freeze(
  () => 'candidate-browser-kernel-product-owner-requirements-v1',
);
