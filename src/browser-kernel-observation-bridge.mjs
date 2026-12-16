import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private APC owner alone can obtain or join a
 * live observation and document, bind it to a flow/lease, order it, verify it,
 * or decide whether it changes authoritative Browser Kernel state.
 */
export const BROWSER_KERNEL_OBSERVATION_JOIN_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.observation-join-requirements-input.v1';
export const BROWSER_KERNEL_OBSERVATION_JOIN_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.observation-join-requirements-candidate.v1';

export const BROWSER_KERNEL_OBSERVATION_JOIN_KINDS = Object.freeze([
  'observe',
  'resolve',
  'revalidate',
  'await',
  'session_probe',
]);

const COMMON_REQUIREMENTS = Object.freeze([
  'private_worker_exchange_authentication_required',
  'private_flow_binding_required',
  'private_lease_binding_required',
  'private_observation_provenance_verification_required',
  'private_currentness_and_freshness_revalidation_required',
  'private_sequence_and_replay_verification_required',
  'private_one_use_enforcement_required',
  'private_transport_isolation_required',
  'independent_witness_required',
  'private_recipient_commit_required',
  'private_settlement_required',
  'private_teardown_and_revocation_required',
]);
const DOCUMENT_REQUIREMENTS = Object.freeze([
  'private_observation_body_verification_required',
  'private_document_witness_verification_required',
  'private_document_join_verification_required',
]);
const TARGET_REQUIREMENTS = Object.freeze([
  'private_target_binding_required',
]);
const SESSION_REQUIREMENTS = Object.freeze([
  'private_session_effectiveness_verification_required',
]);

export const BROWSER_KERNEL_OBSERVATION_JOIN_REQUIREMENTS = Object.freeze([
  ...COMMON_REQUIREMENTS,
  ...DOCUMENT_REQUIREMENTS,
  ...TARGET_REQUIREMENTS,
  ...SESSION_REQUIREMENTS,
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const INPUT_KEYS = Object.freeze([
  'adapterAuthority',
  'authenticationAuthority',
  'authorized',
  'browserAuthority',
  'candidateOnly',
  'clientAuthority',
  'commandAuthority',
  'currentnessAttested',
  'dispatchAuthority',
  'documentAuthority',
  'documentWitnessAuthority',
  'effectAuthority',
  'exchangeAuthority',
  'flowAuthority',
  'freshnessAttested',
  'journalAuthority',
  'joinAuthority',
  'leaseAuthority',
  'nativeAuthority',
  'networkAuthority',
  'observationAuthority',
  'observationKind',
  'oneUseAttested',
  'privateValuesIncluded',
  'provenanceAttested',
  'providerAuthority',
  'probeAuthority',
  'recipientAuthority',
  'replayChecked',
  'requestAuthority',
  'reportedDocumentWitnessSha256',
  'reportedObservationSha256',
  'resultAuthority',
  'responseAuthority',
  'requestedFlowSha256',
  'requestedLeaseSha256',
  'requestedTargetSha256',
  'schema',
  'sequenceAttested',
  'sessionAuthority',
  'settlementAuthority',
  'supervisorAuthority',
  'targetAuthority',
  'teardownAuthority',
  'transportAuthority',
  'witnessAuthority',
  'workerAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  adapterAuthority: false,
  authenticationAuthority: false,
  authorized: false,
  browserAuthority: false,
  clientAuthority: false,
  commandAuthority: false,
  dispatchAuthority: false,
  documentAuthority: false,
  documentWitnessAuthority: false,
  effectAuthority: false,
  exchangeAuthority: false,
  flowAuthority: false,
  journalAuthority: false,
  joinAuthority: false,
  leaseAuthority: false,
  nativeAuthority: false,
  networkAuthority: false,
  observationAuthority: false,
  providerAuthority: false,
  probeAuthority: false,
  recipientAuthority: false,
  requestAuthority: false,
  resultAuthority: false,
  responseAuthority: false,
  sessionAuthority: false,
  settlementAuthority: false,
  supervisorAuthority: false,
  targetAuthority: false,
  teardownAuthority: false,
  transportAuthority: false,
  witnessAuthority: false,
  workerAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  oneUseAttested: false,
  provenanceAttested: false,
  replayChecked: false,
  sequenceAttested: false,
  privateValuesIncluded: false,
});

const COMMON_PRIVATE_CHECK_FLAGS = Object.freeze({
  privateWorkerExchangeAuthenticationRequired: true,
  privateFlowBindingRequired: true,
  privateLeaseBindingRequired: true,
  privateObservationProvenanceVerificationRequired: true,
  privateCurrentnessAndFreshnessRevalidationRequired: true,
  privateSequenceAndReplayVerificationRequired: true,
  privateOneUseEnforcementRequired: true,
  privateTransportIsolationRequired: true,
  privateWitnessRequired: true,
  privateRecipientCommitRequired: true,
  privateSettlementRequired: true,
  privateTeardownAndRevocationRequired: true,
});

export class BrowserKernelObservationBridgeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelObservationBridgeError';
    this.code = code;
  }
}
Object.freeze(BrowserKernelObservationBridgeError.prototype);
Object.freeze(BrowserKernelObservationBridgeError);

function fail(code, message) {
  throw new BrowserKernelObservationBridgeError(code, message);
}

// Legacy linkage only. Construction deliberately reads no caller argument and
// can neither receive a client/adapter/supervisor nor create a live join.
export class BrowserKernelObservationBridge {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    fail(
      'browser_kernel_observation_bridge_runtime_unavailable',
      'observation joining requires the private installed flow owner',
    );
  }
}
Object.freeze(BrowserKernelObservationBridge.prototype);
Object.freeze(BrowserKernelObservationBridge);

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
      fail('browser_kernel_observation_join_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_observation_join_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
  }
  return value;
}

function kindRequirements(observationKind) {
  const targetRequired = observationKind === 'resolve'
    || observationKind === 'revalidate'
    || observationKind === 'session_probe';
  const sessionRequired = observationKind === 'session_probe';
  const requirements = [
    ...COMMON_REQUIREMENTS,
    ...DOCUMENT_REQUIREMENTS,
    ...(targetRequired ? TARGET_REQUIREMENTS : []),
    ...(sessionRequired ? SESSION_REQUIREMENTS : []),
  ];
  const privateChecks = Object.freeze({
    ...COMMON_PRIVATE_CHECK_FLAGS,
    privateObservationBodyVerificationRequired: true,
    privateDocumentWitnessVerificationRequired: true,
    privateDocumentJoinVerificationRequired: true,
    privateTargetBindingRequired: targetRequired,
    privateSessionEffectivenessVerificationRequired: sessionRequired,
  });
  return Object.freeze({
    privateChecks,
    requirements: Object.freeze(requirements),
  });
}

function candidateRecord(value, privateChecks) {
  return Object.freeze({ ...value, ...CANDIDATE_FLAGS, ...privateChecks });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(material);
  } catch {
    fail('browser_kernel_observation_join_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-OBSERVATION-JOIN-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_observation_join_requirements_input_invalid',
    'observation join requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_OBSERVATION_JOIN_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_observation_join_requirements_input_invalid', 'input schema is not the observation join requirements schema');
  }
  candidateFlags(input, 'input');
  if (!BROWSER_KERNEL_OBSERVATION_JOIN_KINDS.includes(input.observationKind)) {
    fail('browser_kernel_observation_join_requirements_input_invalid', 'observationKind is unsupported');
  }
  const targetRequired = input.observationKind === 'resolve'
    || input.observationKind === 'revalidate'
    || input.observationKind === 'session_probe';
  const reportedDocumentWitnessSha256 = sha256(
    input.reportedDocumentWitnessSha256,
    'reportedDocumentWitnessSha256',
  );
  const requestedTargetSha256 = targetRequired
    ? sha256(input.requestedTargetSha256, 'requestedTargetSha256')
    : input.requestedTargetSha256;
  if (!targetRequired && requestedTargetSha256 !== null) {
    fail('browser_kernel_observation_join_requirements_input_invalid', 'requestedTargetSha256 must be null for this observationKind');
  }
  return Object.freeze({
    observationKind: input.observationKind,
    reportedObservationSha256: sha256(input.reportedObservationSha256, 'reportedObservationSha256'),
    reportedDocumentWitnessSha256,
    requestedFlowSha256: sha256(input.requestedFlowSha256, 'requestedFlowSha256'),
    requestedLeaseSha256: sha256(input.requestedLeaseSha256, 'requestedLeaseSha256'),
    requestedTargetSha256,
  });
}

/**
 * Evaluates structural references only. The output cannot observe, resolve,
 * revalidate, await, probe a session, bind a document, or settle a result.
 */
export function evaluateBrowserKernelObservationJoinRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail('browser_kernel_observation_join_requirements_input_invalid', 'one exact input argument is required');
  }
  const input = validateInput(value);
  const { privateChecks, requirements: requiredNames } = kindRequirements(input.observationKind);
  const requirements = Object.freeze(
    requiredNames.map(requirement => candidateRecord({
      schema: BROWSER_KERNEL_OBSERVATION_JOIN_REQUIREMENTS_CANDIDATE_SCHEMA,
      requirement,
      observationKind: input.observationKind,
      reportedObservationSha256: input.reportedObservationSha256,
      reportedDocumentWitnessSha256: input.reportedDocumentWitnessSha256,
      requestedFlowSha256: input.requestedFlowSha256,
      requestedLeaseSha256: input.requestedLeaseSha256,
      requestedTargetSha256: input.requestedTargetSha256,
    }, privateChecks)),
  );
  const material = Object.freeze({
    schema: BROWSER_KERNEL_OBSERVATION_JOIN_REQUIREMENTS_CANDIDATE_SCHEMA,
    observationKind: input.observationKind,
    reportedObservationSha256: input.reportedObservationSha256,
    reportedDocumentWitnessSha256: input.reportedDocumentWitnessSha256,
    requestedFlowSha256: input.requestedFlowSha256,
    requestedLeaseSha256: input.requestedLeaseSha256,
    requestedTargetSha256: input.requestedTargetSha256,
    requirements: requiredNames,
  });
  return candidateRecord({
    ...material,
    requirements,
    candidateObservationJoinRequirementsSha256: candidateDigest(material),
  }, privateChecks);
}

// Legacy import surface only; this identifies the compatibility refusal, not
// an installed bridge or a successful observation join. An arrow is retained
// specifically so this export cannot be used as a constructor or nominal brand.
export const browserKernelObservationBridgeVersion = Object.freeze(
  () => 'candidate-browser-kernel-observation-join-requirements-v1',
);
