import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed owner alone can resolve a
 * factor reference, materialize its value, receive custody, deliver it, or
 * decide whether any delivery acknowledgement settles a Browser Kernel flow.
 */
export const BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.factor-delivery-requirements-input.v1';
export const BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.factor-delivery-requirements-candidate.v1';

export const BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_tracked_factor_requirements_digest_revalidation_required',
  'private_flow_binding_required',
  'private_challenge_binding_required',
  'private_owner_generation_binding_required',
  'private_factor_reference_binding_required',
  'private_challenge_currentness_required',
  'private_challenge_replay_refusal_required',
  'private_factor_reference_resolution_required',
  'private_factor_value_materialization_required',
  'private_delivery_target_custody_required',
  'private_descriptor_custody_required',
  'private_channel_key_custody_required',
  'private_transport_custody_required',
  'private_one_use_enforcement_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'independent_witness_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const INPUT_KEYS = Object.freeze([
  'acknowledgementAuthority',
  'authorized',
  'browserAuthority',
  'candidateFactorRequirementsSha256',
  'candidateOnly',
  'challengeAuthority',
  'channelKeyAuthority',
  'channelKeyIncluded',
  'credentialAuthority',
  'currentnessAttested',
  'custodyAuthority',
  'deliveryAttested',
  'deliveryAuthority',
  'deliveryTargetAuthority',
  'descriptorAuthority',
  'descriptorIncluded',
  'dispatchAuthority',
  'environmentAuthority',
  'factorAuthority',
  'factorMaterializationAuthority',
  'factorReferenceAuthority',
  'factorRequirementsAuthority',
  'factorResolutionAuthority',
  'factorValueIncluded',
  'flowAuthority',
  'freshnessAttested',
  'installedAuthority',
  'journalAuthority',
  'nativeAuthority',
  'networkAuthority',
  'oneUseAttested',
  'oneUseAuthority',
  'ownerAuthority',
  'ownerGenerationAuthority',
  'privateValuesIncluded',
  'processAuthority',
  'providerAuthority',
  'recipientAuthority',
  'reconciliationAuthority',
  'replayChecked',
  'requestAuthority',
  'requestedChallengeSha256',
  'requestedFactorReferenceSha256',
  'requestedFlowSha256',
  'requestedOwnerGenerationSha256',
  'resultAuthority',
  'schema',
  'settlementAttested',
  'settlementAuthority',
  'teardownAuthority',
  'transportAuthority',
  'witnessAuthority',
  'zeroizationAttested',
  'zeroizationAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  acknowledgementAuthority: false,
  authorized: false,
  installedAuthority: false,
  browserAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  factorMaterializationAuthority: false,
  factorReferenceAuthority: false,
  factorRequirementsAuthority: false,
  factorResolutionAuthority: false,
  flowAuthority: false,
  challengeAuthority: false,
  channelKeyAuthority: false,
  ownerAuthority: false,
  ownerGenerationAuthority: false,
  custodyAuthority: false,
  deliveryAuthority: false,
  deliveryTargetAuthority: false,
  descriptorAuthority: false,
  environmentAuthority: false,
  processAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  recipientAuthority: false,
  reconciliationAuthority: false,
  requestAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  journalAuthority: false,
  witnessAuthority: false,
  settlementAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  replayChecked: false,
  oneUseAttested: false,
  oneUseAuthority: false,
  deliveryAttested: false,
  settlementAttested: false,
  zeroizationAttested: false,
  privateValuesIncluded: false,
  factorValueIncluded: false,
  channelKeyIncluded: false,
  descriptorIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateTrackedFactorRequirementsDigestRevalidationRequired: true,
  privateFlowBindingRequired: true,
  privateChallengeBindingRequired: true,
  privateOwnerGenerationBindingRequired: true,
  privateFactorReferenceBindingRequired: true,
  privateChallengeCurrentnessRequired: true,
  privateChallengeReplayRefusalRequired: true,
  privateFactorReferenceResolutionRequired: true,
  privateFactorValueMaterializationRequired: true,
  privateDeliveryTargetCustodyRequired: true,
  privateDescriptorCustodyRequired: true,
  privateChannelKeyCustodyRequired: true,
  privateTransportCustodyRequired: true,
  privateOneUseEnforcementRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateWitnessRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateTeardownRequired: true,
});

export class BrowserKernelFactorDeliveryProcessError extends Error {
  constructor(code, message, exitCode = 10) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_factor_delivery_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'factor delivery error metadata is invalid';
    const safeExitCode = Number.isSafeInteger(exitCode) && exitCode > 0 ? exitCode : 10;
    super(safeMessage);
    this.name = 'BrowserKernelFactorDeliveryProcessError';
    this.code = safeCode;
    this.exitCode = safeExitCode;
  }
}
Object.freeze(BrowserKernelFactorDeliveryProcessError.prototype);
Object.freeze(BrowserKernelFactorDeliveryProcessError);

function fail(code, message, exitCode = 10) {
  throw new BrowserKernelFactorDeliveryProcessError(code, message, exitCode);
}

function unavailable() {
  fail(
    'browser_kernel_factor_delivery_runtime_unavailable',
    'factor delivery requires the private installed product root',
    10,
  );
}

// Legacy import only. This non-constructable callable inspects no argument,
// environment, descriptor, or inherited resource before refusing.
export const readInheritedBrowserKernelFactorDeliveryCustody = Object.freeze(() => unavailable());

// Legacy async linkage only. It rejects before inspecting an input/configuration
// or invoking any supplied callback.
export const runBrowserKernelFactorDeliveryProcess = Object.freeze(async () => unavailable());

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
      fail('browser_kernel_factor_delivery_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_factor_delivery_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
  }
  return value;
}

function candidateRecord(value) {
  return Object.freeze({ ...value, ...CANDIDATE_FLAGS, ...PRIVATE_OBLIGATION_FLAGS });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(material);
  } catch {
    fail('browser_kernel_factor_delivery_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-FACTOR-DELIVERY-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_factor_delivery_requirements_input_invalid',
    'factor delivery requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_factor_delivery_requirements_input_invalid', 'input schema is not the factor delivery requirements schema');
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateFactorRequirementsSha256: sha256(
      input.candidateFactorRequirementsSha256,
      'candidateFactorRequirementsSha256',
    ),
    requestedFlowSha256: sha256(input.requestedFlowSha256, 'requestedFlowSha256'),
    requestedChallengeSha256: sha256(input.requestedChallengeSha256, 'requestedChallengeSha256'),
    requestedFactorReferenceSha256: sha256(
      input.requestedFactorReferenceSha256,
      'requestedFactorReferenceSha256',
    ),
    requestedOwnerGenerationSha256: sha256(
      input.requestedOwnerGenerationSha256,
      'requestedOwnerGenerationSha256',
    ),
  });
}

/**
 * Evaluates exact candidate metadata only. The result is comparison data; it
 * cannot resolve/materialize/deliver a factor or acknowledge a live outcome.
 */
export function evaluateBrowserKernelFactorDeliveryRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail('browser_kernel_factor_delivery_requirements_input_invalid', 'one exact input argument is required');
  }
  const input = validateInput(value);
  const requirements = Object.freeze(
    BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS.map(requirement => candidateRecord({
      schema: BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS_CANDIDATE_SCHEMA,
      requirement,
      ...input,
    })),
  );
  const material = Object.freeze({
    schema: BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_FACTOR_DELIVERY_REQUIREMENTS,
  });
  return candidateRecord({
    ...material,
    requirements,
    candidateFactorDeliveryRequirementsSha256: candidateDigest(material),
  });
}

// Legacy import surface only. The frozen arrow is non-constructable and names
// this candidate compatibility surface, not an installed delivery runtime.
export const browserKernelFactorDeliveryProcessVersion = Object.freeze(
  () => 'candidate-browser-kernel-factor-delivery-requirements-v1',
);
