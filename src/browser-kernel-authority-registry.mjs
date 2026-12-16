import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public comparison data only. A private installed owner alone can inspect an
 * artifact body, bind provenance/currentness, mint or consume one-use state,
 * settle, destroy, or authorize Browser Kernel work.
 */
export const BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.authority-artifact-requirements-input.v1';
export const BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.authority-artifact-requirements-candidate.v1';

export const BROWSER_KERNEL_AUTHORITY_ARTIFACT_CLASSES = Object.freeze([
  'flow_grant',
  'sterile_attestation',
  'action_grant',
  'observation',
  'teardown_attestation',
  'attempt_verification',
  'attempt_settlement',
  'authentication_verification',
  'authentication_settlement',
]);

export const BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS = Object.freeze([
  'private_owner_binding_required',
  'private_artifact_body_verification_required',
  'private_provenance_verification_required',
  'private_currentness_revalidation_required',
  'private_freshness_revalidation_required',
  'private_replay_refusal_required',
  'private_one_use_enforcement_required',
  'independent_witness_required',
  'private_settlement_required',
  'private_teardown_and_revocation_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const INPUT_KEYS = Object.freeze([
  'artifactAuthority',
  'artifactClass',
  'authenticationAuthority',
  'browserAuthority',
  'candidateOnly',
  'challengeAuthority',
  'credentialAuthority',
  'currentnessAttested',
  'dispatchAuthority',
  'flowAuthority',
  'freshnessAttested',
  'issuanceAuthority',
  'journalAuthority',
  'nativeAuthority',
  'networkAuthority',
  'oneUseAuthority',
  'oneUseAttested',
  'privateValuesIncluded',
  'provenanceAuthority',
  'provenanceAttested',
  'providerAuthority',
  'replayAuthority',
  'replayChecked',
  'requestAuthority',
  'requestedArtifactSha256',
  'requestedReferenceSha256',
  'resultAuthority',
  'schema',
  'settlementAuthority',
  'teardownAuthority',
  'verificationAuthority',
  'witnessAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  artifactAuthority: false,
  authenticationAuthority: false,
  browserAuthority: false,
  challengeAuthority: false,
  credentialAuthority: false,
  dispatchAuthority: false,
  flowAuthority: false,
  issuanceAuthority: false,
  journalAuthority: false,
  nativeAuthority: false,
  networkAuthority: false,
  oneUseAuthority: false,
  provenanceAuthority: false,
  providerAuthority: false,
  replayAuthority: false,
  requestAuthority: false,
  resultAuthority: false,
  settlementAuthority: false,
  teardownAuthority: false,
  verificationAuthority: false,
  witnessAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  oneUseAttested: false,
  provenanceAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
});

const PRIVATE_CHECK_FLAGS = Object.freeze({
  privateOwnerBindingRequired: true,
  privateArtifactBodyVerificationRequired: true,
  privateProvenanceVerificationRequired: true,
  privateCurrentnessRevalidationRequired: true,
  privateFreshnessRevalidationRequired: true,
  privateReplayRefusalRequired: true,
  privateOneUseEnforcementRequired: true,
  privateWitnessRequired: true,
  privateSettlementRequired: true,
  privateTeardownAndRevocationRequired: true,
});

export class BrowserKernelAuthorityArtifactRequirementsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelAuthorityArtifactRequirementsError';
    this.code = code;
  }
}

export {
  BrowserKernelAuthorityArtifactRequirementsError as BrowserKernelAuthorityRegistryError,
};
Object.freeze(BrowserKernelAuthorityArtifactRequirementsError.prototype);
Object.freeze(BrowserKernelAuthorityArtifactRequirementsError);

function fail(code, message) {
  throw new BrowserKernelAuthorityArtifactRequirementsError(code, message);
}

// Legacy linkage only. Construction deliberately reads no argument and cannot
// receive a key, retain mutable state, issue/verify an artifact, or form a
// forgeable nominal brand.
export class BrowserKernelAuthorityRegistry {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    fail(
      'browser_kernel_authority_registry_runtime_unavailable',
      'authority artifact handling requires the private installed product root',
    );
  }
}
Object.freeze(BrowserKernelAuthorityRegistry.prototype);
Object.freeze(BrowserKernelAuthorityRegistry);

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
      fail('browser_kernel_authority_artifact_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_authority_artifact_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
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
    fail('browser_kernel_authority_artifact_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-AUTHORITY-ARTIFACT-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_authority_artifact_requirements_input_invalid',
    'authority artifact requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_authority_artifact_requirements_input_invalid', 'input schema is not the authority artifact requirements schema');
  }
  candidateFlags(input, 'input');
  if (!BROWSER_KERNEL_AUTHORITY_ARTIFACT_CLASSES.includes(input.artifactClass)) {
    fail('browser_kernel_authority_artifact_requirements_input_invalid', 'artifactClass is unsupported');
  }
  return Object.freeze({
    artifactClass: input.artifactClass,
    requestedArtifactSha256: sha256(input.requestedArtifactSha256, 'requestedArtifactSha256'),
    requestedReferenceSha256: sha256(input.requestedReferenceSha256, 'requestedReferenceSha256'),
  });
}

/**
 * Evaluates structural metadata only. The return value is comparison data; a
 * private owner independently decides whether an artifact exists, is current,
 * has provenance, is replayed, or may be consumed/settled.
 */
export function evaluateBrowserKernelAuthorityArtifactRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_authority_artifact_requirements_input_invalid',
      'authority artifact requirements evaluator accepts exactly one input',
    );
  }
  const input = validateInput(value);
  const requirements = Object.freeze(
    BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS.map(requirement => candidateRecord({
      schema: BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS_CANDIDATE_SCHEMA,
      requirement,
      artifactClass: input.artifactClass,
      requestedArtifactSha256: input.requestedArtifactSha256,
      requestedReferenceSha256: input.requestedReferenceSha256,
    })),
  );
  const material = Object.freeze({
    schema: BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS_CANDIDATE_SCHEMA,
    artifactClass: input.artifactClass,
    requestedArtifactSha256: input.requestedArtifactSha256,
    requestedReferenceSha256: input.requestedReferenceSha256,
    requirements: BROWSER_KERNEL_AUTHORITY_ARTIFACT_REQUIREMENTS,
  });
  return candidateRecord({
    ...material,
    requirements,
    candidateAuthorityArtifactRequirementsSha256: candidateDigest(material),
  });
}

export function browserKernelAuthorityArtifactRequirementsCandidateVersion() {
  return 'candidate-browser-kernel-authority-artifact-requirements-v1';
}
