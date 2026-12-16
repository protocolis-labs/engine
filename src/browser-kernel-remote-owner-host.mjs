import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed composition root alone may
 * authenticate ingress, materialize custody, spawn and supervise the exact
 * owner child, commit readiness, change socket ownership, or tear down state.
 */
export const BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.remote-owner-host-requirements-input.v1';
export const BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.remote-owner-host-requirements-candidate.v1';

export const BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_remote_owner_bridge_candidate_recomputation_required',
  'private_exact_product_owner_process_candidate_recomputation_required',
  'private_exact_factor_broker_candidate_recomputation_required',
  'private_candidate_lineage_verification_required',
  'private_exact_remote_owner_host_composition_required',
  'private_authenticated_bounded_ingress_required',
  'private_inherited_descriptor_binding_required',
  'private_bounded_descriptor_read_required',
  'private_descriptor_close_required',
  'private_credential_descriptor_custody_required',
  'private_factor_descriptor_custody_required',
  'private_channel_key_descriptor_custody_required',
  'private_credential_materialization_required',
  'private_factor_materialization_required',
  'private_channel_key_materialization_required',
  'private_canonical_bootstrap_binding_required',
  'private_flow_root_and_path_binding_required',
  'private_pinned_executable_and_cwd_provenance_required',
  'private_remote_identity_binding_required',
  'private_ssh_and_tunnel_endpoint_binding_required',
  'private_exact_child_identity_required',
  'private_root_uid_gid_binding_required',
  'private_no_follow_socket_identity_type_mode_verification_required',
  'private_child_lifecycle_and_reaping_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_custody_transfer_required',
  'private_flow_nonce_endpoint_readiness_binding_required',
  'private_readiness_witness_required',
  'private_readiness_commit_required',
  'independent_witness_required',
  'private_ambiguous_acknowledgement_reconciliation_required',
  'private_settlement_required',
  'private_zeroization_required',
  'private_ordered_local_and_remote_teardown_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  runtimeAvailable: false,
  authorized: false,
  installedAuthority: false,
  contractAuthority: false,
  hostAuthority: false,
  bridgeAuthority: false,
  remoteOwnerAuthority: false,
  ownerProcessAuthority: false,
  sshAuthority: false,
  tunnelAuthority: false,
  rawFrameAuthority: false,
  ingressAuthority: false,
  credentialAuthority: false,
  credentialReferenceAuthority: false,
  credentialMaterializationAuthority: false,
  credentialCustodyAuthority: false,
  factorAuthority: false,
  factorReferenceAuthority: false,
  factorMaterializationAuthority: false,
  factorCustodyAuthority: false,
  channelKeyAuthority: false,
  channelKeyMaterializationAuthority: false,
  bootstrapAuthority: false,
  descriptorAuthority: false,
  descriptorReadAuthority: false,
  descriptorCloseAuthority: false,
  fdAuthority: false,
  environmentAuthority: false,
  localPathAuthority: false,
  remotePathAuthority: false,
  filesystemAuthority: false,
  socketAuthority: false,
  journalAuthority: false,
  pidAuthority: false,
  spawnAuthority: false,
  childAuthority: false,
  processAuthority: false,
  rootAuthority: false,
  uidAuthority: false,
  gidAuthority: false,
  chownAuthority: false,
  chmodAuthority: false,
  executableAuthority: false,
  cwdAuthority: false,
  signalAuthority: false,
  timerAuthority: false,
  lifecycleAuthority: false,
  readinessAuthority: false,
  readinessWriteAuthority: false,
  readinessCommitAuthority: false,
  witnessAuthority: false,
  authenticationAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  settlementAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  publicBrowserApi: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  replayAttested: false,
  oneUseAttested: false,
  readinessAttested: false,
  readinessCommitAttested: false,
  settlementAttested: false,
  teardownAttested: false,
  zeroizationAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  channelKeyIncluded: false,
  bootstrapIncluded: false,
  descriptorIncluded: false,
  descriptorValueIncluded: false,
  fdIncluded: false,
  environmentIncluded: false,
  processObjectIncluded: false,
  localPathIncluded: false,
  remotePathIncluded: false,
  socketPathIncluded: false,
  executablePathIncluded: false,
  cwdIncluded: false,
  uidGidIncluded: false,
  readinessRecordIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactRemoteOwnerBridgeCandidateRecomputationRequired: true,
  privateExactProductOwnerProcessCandidateRecomputationRequired: true,
  privateExactFactorBrokerCandidateRecomputationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateExactRemoteOwnerHostCompositionRequired: true,
  privateAuthenticatedBoundedIngressRequired: true,
  privateInheritedDescriptorBindingRequired: true,
  privateBoundedDescriptorReadRequired: true,
  privateDescriptorCloseRequired: true,
  privateCredentialDescriptorCustodyRequired: true,
  privateFactorDescriptorCustodyRequired: true,
  privateChannelKeyDescriptorCustodyRequired: true,
  privateCredentialMaterializationRequired: true,
  privateFactorMaterializationRequired: true,
  privateChannelKeyMaterializationRequired: true,
  privateCanonicalBootstrapBindingRequired: true,
  privateFlowRootAndPathBindingRequired: true,
  privatePinnedExecutableAndCwdProvenanceRequired: true,
  privateRemoteIdentityBindingRequired: true,
  privateSshAndTunnelEndpointBindingRequired: true,
  privateExactChildIdentityRequired: true,
  privateRootUidGidBindingRequired: true,
  privateNoFollowSocketIdentityTypeModeVerificationRequired: true,
  privateChildLifecycleAndReapingRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseCustodyTransferRequired: true,
  privateFlowNonceEndpointReadinessBindingRequired: true,
  privateReadinessWitnessRequired: true,
  privateReadinessCommitRequired: true,
  independentWitnessRequired: true,
  privateAmbiguousAcknowledgementReconciliationRequired: true,
  privateSettlementRequired: true,
  privateZeroizationRequired: true,
  privateOrderedLocalAndRemoteTeardownRequired: true,
});

const INPUT_KEYS = Object.freeze([
  'schema',
  'candidateRemoteOwnerBridgeRequirementsSha256',
  'candidateProductOwnerProcessRequirementsSha256',
  'candidateFactorBrokerRequirementsSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelRemoteOwnerHostError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_remote_owner_host_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'remote-owner host error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelRemoteOwnerHostError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelRemoteOwnerHostError.prototype);
Object.freeze(BrowserKernelRemoteOwnerHostError);

function fail(code, message) {
  throw new BrowserKernelRemoteOwnerHostError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_remote_owner_host_runtime_unavailable',
    'remote-owner host requires the private installed composition root',
  );
}

// Frozen legacy import surfaces. They refuse before inspecting child handles,
// streams, descriptors, environment, paths, callbacks, or process state.
export const superviseBrowserKernelRemoteOwnerChild = Object.freeze(
  () => unavailable(),
);
export const runBrowserKernelRemoteOwnerHost = Object.freeze(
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
        'browser_kernel_remote_owner_host_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_remote_owner_host_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_remote_owner_host_requirements_input_invalid',
    'remote-owner host requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_remote_owner_host_requirements_input_invalid',
      'input schema is not the remote-owner host requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateRemoteOwnerBridgeRequirementsSha256: sha256(
      input.candidateRemoteOwnerBridgeRequirementsSha256,
      'candidateRemoteOwnerBridgeRequirementsSha256',
    ),
    candidateProductOwnerProcessRequirementsSha256: sha256(
      input.candidateProductOwnerProcessRequirementsSha256,
      'candidateProductOwnerProcessRequirementsSha256',
    ),
    candidateFactorBrokerRequirementsSha256: sha256(
      input.candidateFactorBrokerRequirementsSha256,
      'candidateFactorBrokerRequirementsSha256',
    ),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_remote_owner_host_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-REMOTE-OWNER-HOST-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it performs no host operation. */
export function evaluateBrowserKernelRemoteOwnerHostRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_remote_owner_host_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_REMOTE_OWNER_HOST_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateRemoteOwnerHostRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelRemoteOwnerHostRequirementsCandidate);

export const browserKernelRemoteOwnerHostVersion = Object.freeze(
  () => 'candidate-browser-kernel-remote-owner-host-requirements-v1',
);
