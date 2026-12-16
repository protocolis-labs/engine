import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private outer boundary alone may receive an
 * observation frame/body, bind it to a live lease/target, order it, attest
 * provenance/currentness, or decide whether it affects a Browser Kernel flow.
 */
export const BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.outer-observation-requirements-input.v1';
export const BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.outer-observation-requirements-candidate.v1';

export const BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS = Object.freeze([
  'private_source_authentication_required',
  'private_outer_boundary_binding_required',
  'private_lease_binding_required',
  'private_target_binding_required',
  'private_observation_body_verification_required',
  'private_observer_provenance_verification_required',
  'private_target_and_lease_currentness_required',
  'private_freshness_revalidation_required',
  'private_sequence_and_replay_verification_required',
  'private_one_use_enforcement_required',
  'private_transport_isolation_required',
  'independent_witness_required',
  'private_recipient_commit_required',
  'private_settlement_required',
  'private_teardown_and_revocation_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const OBSERVATION_KINDS = new Set(['document', 'egress']);
const INPUT_KEYS = Object.freeze([
  'browserAuthority',
  'candidateOnly',
  'currentnessAttested',
  'dispatchAuthority',
  'documentAuthority',
  'egressAuthority',
  'flowAuthority',
  'frameAuthority',
  'freshnessAttested',
  'journalAuthority',
  'leaseAuthority',
  'nativeAuthority',
  'networkAuthority',
  'observationAuthority',
  'observationKind',
  'observerAuthority',
  'oneUseAttested',
  'outerBoundaryAuthority',
  'privateValuesIncluded',
  'provenanceAttested',
  'providerAuthority',
  'recipientAuthority',
  'reportedEventSha256',
  'replayChecked',
  'requestAuthority',
  'requestedLeaseSha256',
  'requestedOuterBoundarySha256',
  'requestedTargetSha256',
  'responseAuthority',
  'resultAuthority',
  'schema',
  'sequenceAttested',
  'settlementAuthority',
  'targetAuthority',
  'teardownAuthority',
  'transportAuthority',
  'witnessAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  browserAuthority: false,
  dispatchAuthority: false,
  documentAuthority: false,
  egressAuthority: false,
  flowAuthority: false,
  frameAuthority: false,
  journalAuthority: false,
  leaseAuthority: false,
  nativeAuthority: false,
  networkAuthority: false,
  observationAuthority: false,
  observerAuthority: false,
  outerBoundaryAuthority: false,
  providerAuthority: false,
  recipientAuthority: false,
  requestAuthority: false,
  responseAuthority: false,
  resultAuthority: false,
  settlementAuthority: false,
  targetAuthority: false,
  teardownAuthority: false,
  transportAuthority: false,
  witnessAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  oneUseAttested: false,
  provenanceAttested: false,
  replayChecked: false,
  sequenceAttested: false,
  privateValuesIncluded: false,
});

const PRIVATE_CHECK_FLAGS = Object.freeze({
  privateSourceAuthenticationRequired: true,
  privateOuterBoundaryBindingRequired: true,
  privateLeaseBindingRequired: true,
  privateTargetBindingRequired: true,
  privateObservationBodyVerificationRequired: true,
  privateObserverProvenanceVerificationRequired: true,
  privateTargetAndLeaseCurrentnessRequired: true,
  privateFreshnessRevalidationRequired: true,
  privateSequenceAndReplayVerificationRequired: true,
  privateOneUseEnforcementRequired: true,
  privateTransportIsolationRequired: true,
  privateWitnessRequired: true,
  privateRecipientCommitRequired: true,
  privateSettlementRequired: true,
  privateTeardownAndRevocationRequired: true,
});

export class BrowserKernelOuterObservationRequirementsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelOuterObservationRequirementsError';
    this.code = code;
  }
}

export {
  BrowserKernelOuterObservationRequirementsError as BrowserKernelOuterObserverChannelError,
};
Object.freeze(BrowserKernelOuterObservationRequirementsError.prototype);
Object.freeze(BrowserKernelOuterObservationRequirementsError);

function fail(code, message) {
  throw new BrowserKernelOuterObservationRequirementsError(code, message);
}

class BrowserKernelOuterObserverCompatibilityRefusal {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    fail(
      'browser_kernel_outer_observer_runtime_unavailable',
      'outer observation transport requires the private installed outer boundary',
    );
  }
}
Object.freeze(BrowserKernelOuterObserverCompatibilityRefusal.prototype);
Object.freeze(BrowserKernelOuterObserverCompatibilityRefusal);

// Legacy linkage only. Neither class reads a caller configuration, retains a
// transport, accepts/encodes/decodes a frame, exposes a status, or brands an
// object as a usable observer endpoint.
export class BrowserKernelOuterObserverChannelClient extends BrowserKernelOuterObserverCompatibilityRefusal {}
export class BrowserKernelOuterObserverChannelServer extends BrowserKernelOuterObserverCompatibilityRefusal {}
Object.freeze(BrowserKernelOuterObserverChannelClient.prototype);
Object.freeze(BrowserKernelOuterObserverChannelClient);
Object.freeze(BrowserKernelOuterObserverChannelServer.prototype);
Object.freeze(BrowserKernelOuterObserverChannelServer);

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
      fail('browser_kernel_outer_observation_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_outer_observation_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
  }
  return value;
}

function candidateRecord(value) {
  return Object.freeze({ ...value, ...CANDIDATE_FLAGS, ...PRIVATE_CHECK_FLAGS });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(material);
  } catch {
    fail('browser_kernel_outer_observation_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-OUTER-OBSERVATION-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_outer_observation_requirements_input_invalid',
    'outer observation requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_outer_observation_requirements_input_invalid', 'input schema is not the outer observation requirements schema');
  }
  candidateFlags(input, 'input');
  if (!OBSERVATION_KINDS.has(input.observationKind)) {
    fail(
      'browser_kernel_outer_observation_requirements_input_invalid',
      'observationKind is unsupported',
    );
  }
  return Object.freeze({
    observationKind: input.observationKind,
    reportedEventSha256: sha256(input.reportedEventSha256, 'reportedEventSha256'),
    requestedLeaseSha256: sha256(input.requestedLeaseSha256, 'requestedLeaseSha256'),
    requestedOuterBoundarySha256: sha256(
      input.requestedOuterBoundarySha256,
      'requestedOuterBoundarySha256',
    ),
    requestedTargetSha256: sha256(input.requestedTargetSha256, 'requestedTargetSha256'),
  });
}

/**
 * Evaluates structural hash metadata only. The returned data cannot accept an
 * event, determine a status, order an observation, or settle an outer effect.
 */
export function evaluateBrowserKernelOuterObservationRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail('browser_kernel_outer_observation_requirements_input_invalid', 'one exact input argument is required');
  }
  const input = validateInput(value);
  const requirements = Object.freeze(
    BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS.map(requirement => candidateRecord({
      schema: BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS_CANDIDATE_SCHEMA,
      requirement,
      observationKind: input.observationKind,
      reportedEventSha256: input.reportedEventSha256,
      requestedLeaseSha256: input.requestedLeaseSha256,
      requestedOuterBoundarySha256: input.requestedOuterBoundarySha256,
      requestedTargetSha256: input.requestedTargetSha256,
    })),
  );
  const material = Object.freeze({
    schema: BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS_CANDIDATE_SCHEMA,
    observationKind: input.observationKind,
    reportedEventSha256: input.reportedEventSha256,
    requestedLeaseSha256: input.requestedLeaseSha256,
    requestedOuterBoundarySha256: input.requestedOuterBoundarySha256,
    requestedTargetSha256: input.requestedTargetSha256,
    requirements: BROWSER_KERNEL_OUTER_OBSERVATION_REQUIREMENTS,
  });
  return candidateRecord({
    ...material,
    requirements,
    candidateOuterObservationRequirementsSha256: candidateDigest(material),
  });
}

export function browserKernelOuterObservationRequirementsCandidateVersion() {
  return 'candidate-browser-kernel-outer-observation-requirements-v1';
}
