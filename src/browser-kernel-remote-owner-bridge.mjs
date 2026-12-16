import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed composition root alone may
 * read descriptors, materialize custody, bind a remote identity, create an SSH
 * owner/tunnel, commit readiness, or tear down exact local and remote resources.
 */
export const BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.remote-owner-bridge-requirements-input.v1';
export const BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.remote-owner-bridge-requirements-candidate.v1';

export const BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS = Object.freeze([
  'private_installed_composition_required',
  'private_exact_factor_broker_candidate_recomputation_required',
  'private_exact_product_owner_process_candidate_recomputation_required',
  'private_candidate_lineage_verification_required',
  'private_exact_remote_owner_bridge_composition_required',
  'private_remote_owner_host_separate_qualification_required',
  'private_product_start_binding_required',
  'private_credential_reference_binding_required',
  'private_credential_reference_resolution_required',
  'private_credential_descriptor_custody_required',
  'private_factor_descriptor_custody_required',
  'private_channel_key_descriptor_custody_required',
  'private_credential_materialization_required',
  'private_factor_materialization_required',
  'private_channel_key_materialization_required',
  'private_inherited_descriptor_binding_required',
  'private_bounded_descriptor_read_required',
  'private_descriptor_close_required',
  'private_root_scoped_bootstrap_path_binding_required',
  'private_remote_identity_binding_required',
  'private_ssh_key_and_known_hosts_custody_required',
  'private_tunnel_endpoint_binding_required',
  'private_remote_owner_child_lifecycle_and_reaping_required',
  'private_currentness_required',
  'private_replay_refusal_required',
  'private_one_use_custody_transfer_required',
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
  bridgeAuthority: false,
  productOwnerAuthority: false,
  ownerProcessAuthority: false,
  remoteOwnerAuthority: false,
  remoteOwnerHostAuthority: false,
  remoteAuthority: false,
  tunnelAuthority: false,
  sshAuthority: false,
  jumpHostAuthority: false,
  sshKeyAuthority: false,
  knownHostsAuthority: false,
  credentialAuthority: false,
  credentialReferenceAuthority: false,
  credentialReferenceResolutionAuthority: false,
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
  localPathAuthority: false,
  remotePathAuthority: false,
  filesystemAuthority: false,
  socketAuthority: false,
  pidAuthority: false,
  journalAuthority: false,
  transportAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  childAuthority: false,
  processAuthority: false,
  environmentAuthority: false,
  signalAuthority: false,
  timerAuthority: false,
  lifecycleAuthority: false,
  closeAuthority: false,
  teardownAuthority: false,
  zeroizationAuthority: false,
  readinessAuthority: false,
  readinessWriteAuthority: false,
  readinessCommitAuthority: false,
  witnessAuthority: false,
  authenticationAuthority: false,
  currentnessAuthority: false,
  acknowledgementAuthority: false,
  reconciliationAuthority: false,
  replayAuthority: false,
  oneUseAuthority: false,
  settlementAuthority: false,
  publicBrowserApi: false,
  currentnessAttested: false,
  freshnessAttested: false,
  lineageAttested: false,
  authenticationAttested: false,
  acknowledgementAttested: false,
  reconciliationAttested: false,
  readinessAttested: false,
  readinessCommitAttested: false,
  oneUseAttested: false,
  settlementAttested: false,
  teardownAttested: false,
  zeroizationAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
  credentialValueIncluded: false,
  factorValueIncluded: false,
  channelKeyIncluded: false,
  descriptorIncluded: false,
  descriptorValueIncluded: false,
  fdIncluded: false,
  environmentIncluded: false,
  processObjectIncluded: false,
  localPathIncluded: false,
  remotePathIncluded: false,
  sshEndpointIncluded: false,
  readinessRecordIncluded: false,
});

const PRIVATE_OBLIGATION_FLAGS = Object.freeze({
  privateInstalledCompositionRequired: true,
  privateExactFactorBrokerCandidateRecomputationRequired: true,
  privateExactProductOwnerProcessCandidateRecomputationRequired: true,
  privateCandidateLineageVerificationRequired: true,
  privateExactRemoteOwnerBridgeCompositionRequired: true,
  privateRemoteOwnerHostSeparateQualificationRequired: true,
  privateProductStartBindingRequired: true,
  privateCredentialReferenceBindingRequired: true,
  privateCredentialReferenceResolutionRequired: true,
  privateCredentialDescriptorCustodyRequired: true,
  privateFactorDescriptorCustodyRequired: true,
  privateChannelKeyDescriptorCustodyRequired: true,
  privateCredentialMaterializationRequired: true,
  privateFactorMaterializationRequired: true,
  privateChannelKeyMaterializationRequired: true,
  privateInheritedDescriptorBindingRequired: true,
  privateBoundedDescriptorReadRequired: true,
  privateDescriptorCloseRequired: true,
  privateRootScopedBootstrapPathBindingRequired: true,
  privateRemoteIdentityBindingRequired: true,
  privateSshKeyAndKnownHostsCustodyRequired: true,
  privateTunnelEndpointBindingRequired: true,
  privateRemoteOwnerChildLifecycleAndReapingRequired: true,
  privateCurrentnessRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseCustodyTransferRequired: true,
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
  'candidateFactorBrokerRequirementsSha256',
  'candidateProductOwnerProcessRequirementsSha256',
  ...Object.keys(CANDIDATE_FLAGS),
]);

export class BrowserKernelRemoteOwnerBridgeError extends Error {
  constructor(code, message) {
    const safeCode = typeof code === 'string'
      ? code
      : 'browser_kernel_remote_owner_bridge_error_invalid';
    const safeMessage = typeof message === 'string'
      ? message
      : 'remote-owner bridge error metadata is invalid';
    super(safeMessage);
    this.name = 'BrowserKernelRemoteOwnerBridgeError';
    this.code = safeCode;
    this.exitCode = 10;
    Object.freeze(this);
  }
}
Object.freeze(BrowserKernelRemoteOwnerBridgeError.prototype);
Object.freeze(BrowserKernelRemoteOwnerBridgeError);

function fail(code, message) {
  throw new BrowserKernelRemoteOwnerBridgeError(code, message);
}

function unavailable() {
  fail(
    'browser_kernel_remote_owner_bridge_runtime_unavailable',
    'remote-owner bridge requires the private installed composition root',
  );
}

// Legacy import only. The frozen async arrow rejects before inspecting any
// argument, environment, descriptor, path, callback, process, or remote state.
export const runBrowserKernelRemoteOwnerBridge = Object.freeze(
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
        'browser_kernel_remote_owner_bridge_requirements_flags_invalid',
        `${field}.${name} is not candidate-only`,
      );
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(
      'browser_kernel_remote_owner_bridge_requirements_input_invalid',
      `${field} is not a canonical SHA-256 reference`,
    );
  }
  return value;
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_remote_owner_bridge_requirements_input_invalid',
    'remote-owner bridge requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS_INPUT_SCHEMA) {
    fail(
      'browser_kernel_remote_owner_bridge_requirements_input_invalid',
      'input schema is not the remote-owner bridge requirements schema',
    );
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    candidateFactorBrokerRequirementsSha256: sha256(
      input.candidateFactorBrokerRequirementsSha256,
      'candidateFactorBrokerRequirementsSha256',
    ),
    candidateProductOwnerProcessRequirementsSha256: sha256(
      input.candidateProductOwnerProcessRequirementsSha256,
      'candidateProductOwnerProcessRequirementsSha256',
    ),
  });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(Object.freeze({
      inputSchema: BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS_INPUT_SCHEMA,
      ...material,
    }));
  } catch {
    fail(
      'browser_kernel_remote_owner_bridge_requirements_candidate_invalid',
      'candidate material cannot be serialized',
    );
  }
  return createHash('sha256')
    .update(
      `APC-BROWSER-KERNEL-REMOTE-OWNER-BRIDGE-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`,
      'utf8',
    )
    .digest('hex');
}

/** Evaluates inert comparison metadata; it performs no bridge operation. */
export function evaluateBrowserKernelRemoteOwnerBridgeRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_remote_owner_bridge_requirements_input_invalid',
      'one exact input argument is required',
    );
  }
  const input = validateInput(value);
  const material = Object.freeze({
    schema: BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS_CANDIDATE_SCHEMA,
    ...input,
    requirements: BROWSER_KERNEL_REMOTE_OWNER_BRIDGE_REQUIREMENTS,
    ...CANDIDATE_FLAGS,
    ...PRIVATE_OBLIGATION_FLAGS,
  });
  return Object.freeze({
    ...material,
    candidateRemoteOwnerBridgeRequirementsSha256: candidateDigest(material),
  });
}
Object.freeze(evaluateBrowserKernelRemoteOwnerBridgeRequirementsCandidate);

export const browserKernelRemoteOwnerBridgeVersion = Object.freeze(
  () => 'candidate-browser-kernel-remote-owner-bridge-requirements-v1',
);
