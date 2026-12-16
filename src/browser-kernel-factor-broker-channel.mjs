import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed owner alone can recompute
 * upstream candidates, bind live factor identities, materialize value custody,
 * communicate with a peer, reconcile an acknowledgement, or settle teardown.
 */
export const BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.factor-broker-requirements-input.v1';
export const BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.factor-broker-requirements-candidate.v1';

export const BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_tracked_factor_requirements_digest_recomputation_required',
  'private_tracked_factor_delivery_requirements_digest_recomputation_required',
  'private_candidate_lineage_verification_required',
  'private_flow_binding_required',
  'private_challenge_binding_required',
  'private_owner_generation_binding_required',
  'private_factor_reference_binding_required',
  'private_challenge_currentness_required',
  'private_challenge_replay_exclusion_required',
  'private_factor_reference_resolution_required',
  'private_factor_value_materialization_required',
  'private_delivery_target_custody_required',
  'private_endpoint_custody_required',
  'private_descriptor_custody_required',
  'private_channel_key_custody_required',
  'private_transport_custody_required',
  'private_peer_authentication_required',
  'private_request_authentication_required',
  'private_response_authentication_required',
  'private_one_use_enforcement_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'independent_witness_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const INPUT_KEYS = Object.freeze([
  'acknowledgementAttested',
  'acknowledgementAuthority',
  'authenticationAttested',
  'authenticationAuthority',
  'authorized',
  'browserAuthority',
  'brokerAuthority',
  'candidateFactorDeliveryRequirementsSha256',
  'candidateFactorRequirementsSha256',
  'candidateOnly',
  'challengeAuthority',
  'channelAuthority',
  'channelKeyAuthority',
  'channelKeyIncluded',
  'contractAuthority',
  'credentialAuthority',
  'currentnessAttested',
  'custodyAuthority',
  'deliveryAttested',
  'descriptorAuthority',
  'descriptorIncluded',
  'dispatchAuthority',
  'environmentAuthority',
  'factorAuthority',
  'factorDeliveryAuthority',
  'factorMaterializationAuthority',
  'factorReferenceAuthority',
  'factorRequirementsAuthority',
  'factorResolutionAuthority',
  'factorValueIncluded',
  'flowAuthority',
  'freshnessAttested',
  'installedAuthority',
  'journalAuthority',
  'lineageAttested',
  'nativeAuthority',
  'networkAuthority',
  'oneUseAttested',
  'oneUseAuthority',
  'ownerAuthority',
  'ownerGenerationAuthority',
  'pathAuthority',
  'privateValuesIncluded',
  'processAuthority',
  'providerAuthority',
  'recipientAuthority',
  'reconciliationAuthority',
  'replayAuthority',
  'replayChecked',
  'requestAuthority',
  'responseAuthority',
  'resultAuthority',
  'runtimeAvailable',
  'schema',
  'settlementAttested',
  'settlementAuthority',
  'socketAuthority',
  'socketPathIncluded',
  'teardownAuthority',
  'transportAuthority',
  'witnessAuthority',
  'zeroizationAttested',
  'zeroizationAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  factorRequirementsAuthority: false,
  factorDeliveryAuthority: false,
  brokerAuthority: false,
  channelAuthority: false,
  browserAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  factorReferenceAuthority: false,
  factorResolutionAuthority: false,
  factorMaterializationAuthority: false,
  flowAuthority: false,
  challengeAuthority: false,
  ownerAuthority: false,
  ownerGenerationAuthority: false,
  custodyAuthority: false,
  channelKeyAuthority: false,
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
  journalAuthority: false,
  witnessAuthority: false,
  settlementAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  deliveryAttested: false,
  acknowledgementAttested: false,
  oneUseAttested: false,
  settlementAttested: false,
  zeroizationAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
  factorValueIncluded: false,
  channelKeyIncluded: false,
  descriptorIncluded: false,
  socketPathIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateTrackedFactorRequirementsDigestRecomputationRequired: true,
  privateTrackedFactorDeliveryRequirementsDigestRecomputationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateFlowBindingRequired: true,
  privateChallengeBindingRequired: true,
  privateOwnerGenerationBindingRequired: true,
  privateFactorReferenceBindingRequired: true,
  privateChallengeCurrentnessRequired: true,
  privateChallengeReplayExclusionRequired: true,
  privateFactorReferenceResolutionRequired: true,
  privateFactorValueMaterializationRequired: true,
  privateDeliveryTargetCustodyRequired: true,
  privateEndpointCustodyRequired: true,
  privateDescriptorCustodyRequired: true,
  privateChannelKeyCustodyRequired: true,
  privateTransportCustodyRequired: true,
  privatePeerAuthenticationRequired: true,
  privateRequestAuthenticationRequired: true,
  privateResponseAuthenticationRequired: true,
  privateOneUseEnforcementRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateWitnessRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateTeardownRequired: true,
});

const CANDIDATE_CONTRACT_MATERIAL = Object.freeze({
  inputSchema: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_INPUT_SCHEMA,
  candidateSchema: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_CANDIDATE_SCHEMA,
  requirements: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS,
  candidateFlags: CANDIDATE_FLAGS,
  privateObligations: PRIVATE_OBLIGATION_FLAGS,
});

/** Fixed non-live digest of this candidate grammar; it is not a broker contract. */
export const BROWSER_KERNEL_FACTOR_BROKER_CONTRACT_SHA256 = createHash('sha256')
  .update(
    `APC-BROWSER-KERNEL-FACTOR-BROKER-CANDIDATE-REQUIREMENTS-CONTRACT-V1\u0000${canonicalJson(CANDIDATE_CONTRACT_MATERIAL)}`,
    'utf8',
  )
  .digest('hex');

export class BrowserKernelFactorBrokerChannelError extends Error {
  constructor(code, message, exitCode = 10) {
    const stableCode = typeof code === 'string'
      ? code : 'browser_kernel_factor_broker_runtime_unavailable';
    const stableMessage = typeof message === 'string'
      ? message : 'factor broker requires the private installed product root';
    super(stableMessage);
    this.name = 'BrowserKernelFactorBrokerChannelError';
    this.code = stableCode;
    this.exitCode = 10;
  }
}
Object.freeze(BrowserKernelFactorBrokerChannelError.prototype);
Object.freeze(BrowserKernelFactorBrokerChannelError);

function fail(code, message, exitCode = 10) {
  throw new BrowserKernelFactorBrokerChannelError(code, message, exitCode);
}

function unavailable() {
  fail(
    'browser_kernel_factor_broker_runtime_unavailable',
    'factor broker requires the private installed product root',
    10,
  );
}

// Frozen, non-constructable legacy linkages. They reject before inspecting
// arguments or invoking a supplied callback.
export const startBrowserKernelFactorBrokerServer = Object.freeze(async () => unavailable());
export const deliverBrowserKernelFactor = Object.freeze(async () => unavailable());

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
      fail('browser_kernel_factor_broker_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_factor_broker_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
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
    fail('browser_kernel_factor_broker_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-FACTOR-BROKER-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_factor_broker_requirements_input_invalid',
    'factor broker requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_factor_broker_requirements_input_invalid', 'input schema is not the factor broker requirements schema');
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateFactorRequirementsSha256: sha256(
      input.candidateFactorRequirementsSha256,
      'candidateFactorRequirementsSha256',
    ),
    candidateFactorDeliveryRequirementsSha256: sha256(
      input.candidateFactorDeliveryRequirementsSha256,
      'candidateFactorDeliveryRequirementsSha256',
    ),
  });
}

/**
 * Evaluates structural candidate metadata only. The output cannot start a
 * broker, contact a peer, transmit a factor, authenticate a response, or
 * establish a live installation/settlement result.
 */
export function evaluateBrowserKernelFactorBrokerRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail('browser_kernel_factor_broker_requirements_input_invalid', 'one exact input argument is required');
  }
  const input = validateInput(value);
  const requirements = Object.freeze(
    BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS.map(requirement => candidateRecord({
      schema: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_CANDIDATE_SCHEMA,
      ...input,
      requirement,
    })),
  );
  const material = Object.freeze({
    inputSchema: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_INPUT_SCHEMA,
    schema: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_CANDIDATE_SCHEMA,
    candidateFactorRequirementsSha256: input.candidateFactorRequirementsSha256,
    candidateFactorDeliveryRequirementsSha256: input.candidateFactorDeliveryRequirementsSha256,
    requirements: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS,
    candidateFlags: CANDIDATE_FLAGS,
    privateObligations: PRIVATE_OBLIGATION_FLAGS,
  });
  return candidateRecord({
    schema: BROWSER_KERNEL_FACTOR_BROKER_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    candidateRequirementsContractSha256: BROWSER_KERNEL_FACTOR_BROKER_CONTRACT_SHA256,
    requirements,
    candidateFactorBrokerRequirementsSha256: candidateDigest(material),
  });
}

// Legacy import surface only. It identifies the candidate grammar, not a live
// broker implementation, and is non-constructable by construction.
export const browserKernelFactorBrokerChannelVersion = Object.freeze(
  () => 'candidate-browser-kernel-factor-broker-requirements-v1',
);

// Legacy import surface only. This frozen synchronous shim refuses before any
// caller argument is examined; the static digest above is explicitly non-live.
export const browserKernelFactorBrokerContract = Object.freeze(() => unavailable());
