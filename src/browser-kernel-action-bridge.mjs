import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * This module is intentionally a public-data reducer. It describes what a
 * private APC owner would still need to establish; it cannot establish any of
 * those facts or produce an executable action.
 */
export const BROWSER_KERNEL_ACTION_REQUIREMENTS_INPUT_SCHEMA =
  'apc.browser-kernel.action-requirements-input.v1';
export const BROWSER_KERNEL_ACTION_REQUIREMENTS_CANDIDATE_SCHEMA =
  'apc.browser-kernel.action-requirements-candidate.v1';

export const BROWSER_KERNEL_ACTION_CLASSES = Object.freeze([
  'credential',
  'factor_selection',
  'factor',
  'read',
  'application',
]);

export const BROWSER_KERNEL_ACTION_REQUIREMENTS = Object.freeze([
  'private_flow_binding_required',
  'private_target_revalidation_required',
  'private_credential_custody_required',
  'private_factor_custody_required',
  'private_effect_authorization_required',
  'independent_witness_required',
  'private_settlement_required',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const INPUT_KEYS = Object.freeze([
  'actionAuthority',
  'actionClass',
  'browserAuthority',
  'candidateOnly',
  'credentialAuthority',
  'dispatchAuthority',
  'effectAuthority',
  'factorAuthority',
  'flowAuthority',
  'journalAuthority',
  'nativeAuthority',
  'networkAuthority',
  'observationReferenceSha256',
  'providerAuthority',
  'requestedActionSha256',
  'requestAuthority',
  'resultAuthority',
  'schema',
  'settlementAuthority',
  'targetAuthority',
  'targetReferenceSha256',
  'witnessAuthority',
]);

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  actionAuthority: false,
  browserAuthority: false,
  credentialAuthority: false,
  dispatchAuthority: false,
  effectAuthority: false,
  factorAuthority: false,
  flowAuthority: false,
  requestAuthority: false,
  resultAuthority: false,
  journalAuthority: false,
  networkAuthority: false,
  nativeAuthority: false,
  providerAuthority: false,
  settlementAuthority: false,
  targetAuthority: false,
  witnessAuthority: false,
});

const REQUIREMENTS_BY_ACTION_CLASS = Object.freeze({
  credential: Object.freeze([
    'private_flow_binding_required',
    'private_target_revalidation_required',
    'private_credential_custody_required',
    'private_effect_authorization_required',
    'independent_witness_required',
    'private_settlement_required',
  ]),
  factor_selection: Object.freeze([
    'private_flow_binding_required',
    'private_target_revalidation_required',
    'private_factor_custody_required',
    'private_effect_authorization_required',
    'independent_witness_required',
    'private_settlement_required',
  ]),
  factor: Object.freeze([
    'private_flow_binding_required',
    'private_target_revalidation_required',
    'private_factor_custody_required',
    'private_effect_authorization_required',
    'independent_witness_required',
    'private_settlement_required',
  ]),
  read: Object.freeze([
    'private_flow_binding_required',
    'private_target_revalidation_required',
    'private_effect_authorization_required',
    'independent_witness_required',
    'private_settlement_required',
  ]),
  application: Object.freeze([
    'private_flow_binding_required',
    'private_target_revalidation_required',
    'private_effect_authorization_required',
    'independent_witness_required',
    'private_settlement_required',
  ]),
});

export class BrowserKernelActionRequirementsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelActionRequirementsError';
    this.code = code;
  }
}

export {
  BrowserKernelActionRequirementsError as BrowserKernelActionBridgeError,
};

function fail(code, message) {
  throw new BrowserKernelActionRequirementsError(code, message);
}

// Legacy linkage only. Construction cannot inspect old adapter/client/
// supervisor options or create an executable bridge, and the class cannot be
// used as a forgeable nominal brand by excluded consumers.
export class BrowserKernelActionBridge {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    fail(
      'browser_kernel_action_runtime_unavailable',
      'action execution requires the private installed product root',
    );
  }
}
Object.freeze(BrowserKernelActionBridge.prototype);
Object.freeze(BrowserKernelActionBridge);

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
      fail('browser_kernel_action_requirements_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_action_requirements_input_invalid', `${field} is not a canonical SHA-256 reference`);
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
    fail('browser_kernel_action_requirements_candidate_invalid', 'candidate material cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-ACTION-REQUIREMENTS-CANDIDATE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

function validateInput(value) {
  const input = exactRecord(
    value,
    INPUT_KEYS,
    'browser_kernel_action_requirements_input_invalid',
    'action requirements input',
  );
  if (input.schema !== BROWSER_KERNEL_ACTION_REQUIREMENTS_INPUT_SCHEMA) {
    fail('browser_kernel_action_requirements_input_invalid', 'input schema is not the candidate requirements schema');
  }
  candidateFlags(input, 'input');
  if (!BROWSER_KERNEL_ACTION_CLASSES.includes(input.actionClass)) {
    fail('browser_kernel_action_requirements_input_invalid', 'actionClass is unsupported');
  }
  return Object.freeze({
    actionClass: input.actionClass,
    requestedActionSha256: sha256(input.requestedActionSha256, 'requestedActionSha256'),
    targetReferenceSha256: sha256(input.targetReferenceSha256, 'targetReferenceSha256'),
    observationReferenceSha256: sha256(
      input.observationReferenceSha256,
      'observationReferenceSha256',
    ),
  });
}

/**
 * Evaluates only the structural candidate grammar. The returned requirements
 * are comparison data; a private owner must independently bind every
 * reference and decide whether any action is admissible.
 */
export function evaluateBrowserKernelActionRequirementsCandidate(value) {
  const input = validateInput(value);
  const requirements = Object.freeze(
    REQUIREMENTS_BY_ACTION_CLASS[input.actionClass].map(requirement => candidateRecord({
      schema: BROWSER_KERNEL_ACTION_REQUIREMENTS_CANDIDATE_SCHEMA,
      requirement,
      actionClass: input.actionClass,
      requestedActionSha256: input.requestedActionSha256,
      targetReferenceSha256: input.targetReferenceSha256,
      observationReferenceSha256: input.observationReferenceSha256,
    })),
  );
  const material = Object.freeze({
    schema: BROWSER_KERNEL_ACTION_REQUIREMENTS_CANDIDATE_SCHEMA,
    actionClass: input.actionClass,
    requestedActionSha256: input.requestedActionSha256,
    targetReferenceSha256: input.targetReferenceSha256,
    observationReferenceSha256: input.observationReferenceSha256,
    requirements: requirements.map(requirement => requirement.requirement),
  });
  return candidateRecord({
    ...material,
    requirements,
    candidateRequirementsSha256: candidateDigest(material),
  });
}

export function browserKernelActionRequirementsCandidateVersion() {
  return 'candidate-browser-kernel-action-requirements-v1';
}
