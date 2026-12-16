import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * Public-data factor requirements only. A private APC owner alone may bind a
 * live flow/challenge, materialize custody, consume a factor, or settle it.
 */
export const BROWSER_KERNEL_FACTOR_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.factor-requirements-input.v1';
export const BROWSER_KERNEL_FACTOR_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.factor-requirements-candidate.v1';

export const BROWSER_KERNEL_FACTOR_REQUIREMENTS = Object.freeze([
  'private_flow_binding_required',
  'private_challenge_currentness_required',
  'private_factor_custody_materialization_required',
  'private_one_use_factor_consumption_required',
  'independent_witness_required',
  'private_settlement_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const FACTOR_REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const INPUT_KEYS = Object.freeze([
  'browserAuthority',
  'candidateOnly',
  'challengeAuthority',
  'credentialAuthority',
  'currentnessAttested',
  'custodyAuthority',
  'dispatchAuthority',
  'factorAuthority',
  'factorRef',
  'flowAuthority',
  'freshnessAttested',
  'journalAuthority',
  'nativeAuthority',
  'networkAuthority',
  'oneUseAttested',
  'privateValuesIncluded',
  'providerAuthority',
  'replayChecked',
  'requestAuthority',
  'requestedChallengeSha256',
  'requestedFlowSha256',
  'resultAuthority',
  'schema',
  'settlementAuthority',
  'witnessAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  browserAuthority: false,
  credentialAuthority: false,
  factorAuthority: false,
  flowAuthority: false,
  challengeAuthority: false,
  custodyAuthority: false,
  requestAuthority: false,
  dispatchAuthority: false,
  resultAuthority: false,
  journalAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  settlementAuthority: false,
  witnessAuthority: false,
  currentnessAttested: false,
  freshnessAttested: false,
  oneUseAttested: false,
  replayChecked: false,
  privateValuesIncluded: false,
});

export class BrowserKernelFactorRequirementsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFactorRequirementsError';
    this.code = code;
  }
}

export {
  BrowserKernelFactorRequirementsError as BrowserKernelFactorInboxError,
};

function fail(code, message) {
  throw new BrowserKernelFactorRequirementsError(code, message);
}

// Legacy linkage only. The constructor deliberately reads no argument and can
// neither receive nor return factor custody, values, slots, or lifecycle state.
export class BrowserKernelFactorInbox {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    fail(
      'browser_kernel_factor_runtime_unavailable',
      'factor custody requires the private installed product root',
    );
  }
}
Object.freeze(BrowserKernelFactorInbox.prototype);
Object.freeze(BrowserKernelFactorInbox);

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
      fail('browser_kernel_factor_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_factor_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
  }
  return value;
}

function factorReference(value) {
  if (typeof value !== 'string' || !FACTOR_REF.test(value)) {
    fail('browser_kernel_factor_requirements_input_invalid', 'factorRef is not opaque KeeVault metadata');
  }
  return value;
}

function candidateRecord(value) {
  return Object.freeze({ ...value, ...CANDIDATE_FLAGS });
}

function candidateDigest(material) {
  let serialized;
  try {
    serialized = canonicalJson(material);
  } catch {
    fail('browser_kernel_factor_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-FACTOR-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_factor_requirements_input_invalid',
    'factor requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_FACTOR_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_factor_requirements_input_invalid', 'input schema is not the factor requirements schema');
  }
  candidateFlags(input, 'input');
  return Object.freeze({
    requestedFlowSha256: sha256(input.requestedFlowSha256, 'requestedFlowSha256'),
    requestedChallengeSha256: sha256(input.requestedChallengeSha256, 'requestedChallengeSha256'),
    factorRef: factorReference(input.factorRef),
  });
}

/**
 * Evaluates structural candidate metadata only. The returned list records work
 * which remains exclusively private; it cannot attest currentness or one-use.
 */
export function evaluateBrowserKernelFactorRequirementsCandidate(value) {
  if (arguments.length !== 1) {
    fail(
      'browser_kernel_factor_requirements_input_invalid',
      'factor requirements evaluator accepts exactly one input',
    );
  }
  const input = validateInput(value);
  const requirements = Object.freeze(BROWSER_KERNEL_FACTOR_REQUIREMENTS.map(requirement =>
    candidateRecord({
      schema: BROWSER_KERNEL_FACTOR_REQUIREMENTS_CANDIDATE_SCHEMA,
      requirement,
      requestedFlowSha256: input.requestedFlowSha256,
      requestedChallengeSha256: input.requestedChallengeSha256,
      factorRef: input.factorRef,
    })));
  const material = Object.freeze({
    schema: BROWSER_KERNEL_FACTOR_REQUIREMENTS_CANDIDATE_SCHEMA,
    requestedFlowSha256: input.requestedFlowSha256,
    requestedChallengeSha256: input.requestedChallengeSha256,
    factorRef: input.factorRef,
    requirements: BROWSER_KERNEL_FACTOR_REQUIREMENTS,
  });
  return candidateRecord({
    ...material,
    requirements,
    candidateFactorRequirementsSha256: candidateDigest(material),
  });
}

export function browserKernelFactorRequirementsCandidateVersion() {
  return 'candidate-browser-kernel-factor-requirements-v1';
}
