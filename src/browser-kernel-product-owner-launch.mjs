import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed composition root alone may
 * read credential or channel-key descriptors, materialize custody, construct a
 * product owner, allocate a flow, attest readiness, settle, or tear down it.
 */
export const BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.product-owner-launch-requirements-input.v1';
export const BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.product-owner-launch-requirements-candidate.v1';

export const BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_factor_broker_candidate_recomputation_required',
  'private_factor_broker_candidate_lineage_verification_required',
  'private_product_start_binding_required',
  'private_credential_reference_binding_required',
  'private_credential_reference_resolution_required',
  'private_owner_generation_binding_required',
  'private_credential_descriptor_custody_required',
  'private_channel_key_descriptor_custody_required',
  'private_credential_materialization_required',
  'private_channel_key_materialization_required',
  'private_exact_product_owner_composition_required',
  'private_flow_binding_required',
  'private_runtime_allocation_binding_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_enforcement_required',
  'private_readiness_witness_required',
  'private_readiness_commit_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  launchAuthority: false,
  productOwnerAuthority: false,
  productStartAuthority: false,
  credentialAuthority: false,
  credentialReferenceAuthority: false,
  credentialReferenceResolutionAuthority: false,
  credentialMaterializationAuthority: false,
  factorAuthority: false,
  factorBrokerAuthority: false,
  factorBrokerCandidateLineageVerificationAuthority: false,
  channelKeyAuthority: false,
  channelKeyMaterializationAuthority: false,
  ownerGenerationAuthority: false,
  descriptorAuthority: false,
  environmentAuthority: false,
  processAuthority: false,
  flowAuthority: false,
  runtimeAuthority: false,
  allocationAuthority: false,
  coordinatorAuthority: false,
  serverAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  requestAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  readinessAuthority: false,
  readinessCommitAuthority: false,
  journalAuthority: false,
  witnessAuthority: false,
  settlementAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  readinessAttested: false,
  readinessCommitAttested: false,
  oneUseAttested: false,
  settlementAttested: false,
  zeroizationAttested: false,
  teardownAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
  credentialValueIncluded: false,
  channelKeyIncluded: false,
  descriptorIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactFactorBrokerCandidateRecomputationRequired: true,
  privateFactorBrokerCandidateLineageVerificationRequired: true,
  privateProductStartBindingRequired: true,
  privateCredentialReferenceBindingRequired: true,
  privateCredentialReferenceResolutionRequired: true,
  privateOwnerGenerationBindingRequired: true,
  privateCredentialDescriptorCustodyRequired: true,
  privateChannelKeyDescriptorCustodyRequired: true,
  privateCredentialMaterializationRequired: true,
  privateChannelKeyMaterializationRequired: true,
  privateExactProductOwnerCompositionRequired: true,
  privateFlowBindingRequired: true,
  privateRuntimeAllocationBindingRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseEnforcementRequired: true,
  privateReadinessWitnessRequired: true,
  privateReadinessCommitRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'candidateFactorBrokerRequirementsSha256',
  'requestedProductStartSha256',
  'requestedCredentialReferenceSha256',
  'requestedOwnerGenerationSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelProductOwnerLaunchError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_product_owner_launch_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'product-owner launch error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelProductOwnerLaunchError';
    this.code = safeCode;
    this.exitCode = 10;
  }
}
Object.freeze(BrowserKernelProductOwnerLaunchError.prototype);
Object.freeze(BrowserKernelProductOwnerLaunchError);

function fail(code, message) {
  throw new BrowserKernelProductOwnerLaunchError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_product_owner_launch_runtime_unavailable',
    'product-owner launch requires the private installed composition root',
  );
}

// Legacy import only. The frozen arrow is non-constructable and refuses before
// inspecting any argument, environment, descriptor, or inherited resource.
export const readInheritedBrowserKernelFactorKey = Object.freeze(() => unavailable());

// Legacy async linkage only. The frozen arrow rejects before inspecting input
// or configuration and never invokes cleanup or another caller-supplied method.
export const startBrowserKernelProductOwnerFromInheritedCustody = Object.freeze(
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
        'browser_kernel_product_owner_launch_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_product_owner_launch_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_product_owner_launch_requirements_input_invalid',
    'product-owner launch requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_product_owner_launch_requirements_input_invalid',
      'input schema is not the product-owner launch requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateFactorBrokerRequirementsSha256: sha256(
      input.candidateFactorBrokerRequirementsSha256,
      'candidateFactorBrokerRequirementsSha256',
    ),
    requestedProductStartSha256: sha256(
      input.requestedProductStartSha256,
      'requestedProductStartSha256',
    ),
    requestedCredentialReferenceSha256: sha256(
      input.requestedCredentialReferenceSha256,
      'requestedCredentialReferenceSha256',
    ),
    requestedOwnerGenerationSha256: sha256(
      input.requestedOwnerGenerationSha256,
      'requestedOwnerGenerationSha256',
    ),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_product_owner_launch_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-PRODUCT-OWNER-LAUNCH-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/**
 * Evaluates exact comparison metadata only. The result cannot read inherited
 * custody, construct an owner, allocate a flow, attest readiness, or settle it.
 */
export function evaluateBrowserKernelProductOwnerLaunchRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_product_owner_launch_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_PRODUCT_OWNER_LAUNCH_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateProductOwnerLaunchRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelProductOwnerLaunchRequirementsCandidate);

// Legacy import surface only. This is the candidate compatibility version, not
// an installed launch version.
export const browserKernelProductOwnerLaunchVersion = Object.freeze(
  () => 'candidate-browser-kernel-product-owner-launch-requirements-v1',
);
