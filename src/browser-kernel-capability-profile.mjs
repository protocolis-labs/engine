import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

export const BROWSER_KERNEL_CAPABILITY_PROFILE_SCHEMA =
  'apc-browser-kernel-capability-profile.v2';

const CANDIDATE_EVALUATION_SCHEMA =
  'apc-browser-kernel-capability-profile-candidate-evaluation.v1';
const PROFILE_KEYS = Object.freeze([
  'schema', 'profileId', 'requiredFeatures', 'publicBrowserApi', 'browserAuthority', 'candidateOnly',
]);

export const BROWSER_KERNEL_AUTHENTICATION_PROFILE = Object.freeze({
  schema: BROWSER_KERNEL_CAPABILITY_PROFILE_SCHEMA,
  profileId: 'authentication_bootstrap.v1',
  requiredFeatures: Object.freeze([
    'credential_atomic_dispatch',
    'factor_inventory',
    'factor_selection',
    'navigation_entry',
    'otp_atomic_dispatch',
    'same_context_authenticated_read',
    'semantic_observation',
  ]),
  publicBrowserApi: false,
  browserAuthority: false,
  candidateOnly: true,
});

const AUTHENTICATION_PROFILE_CANONICAL_JSON = canonicalJson(BROWSER_KERNEL_AUTHENTICATION_PROFILE);
const AUTHENTICATION_FEATURES = new Set(BROWSER_KERNEL_AUTHENTICATION_PROFILE.requiredFeatures);

export class BrowserKernelCapabilityProfileError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelCapabilityProfileError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelCapabilityProfileError(code, message);
}

function snapshotExactProfile(profile) {
  const snapshot = snapshotBrowserKernelExactRecord(profile, PROFILE_KEYS, {
    fail: () => fail(
      'browser_kernel_capability_profile_invalid',
      'profile contains malformed inert data',
    ),
    code: 'browser_kernel_capability_profile_invalid',
    field: 'profile',
  });
  if (canonicalJson(snapshot) !== AUTHENTICATION_PROFILE_CANONICAL_JSON) {
    fail('browser_kernel_capability_profile_unrecognized',
      'capability profile is not an APC-owned candidate specification');
  }
  return snapshot;
}

function snapshotSupportedFeatures(input) {
  const request = snapshotBrowserKernelExactRecord(input, ['supportedFeatures'], {
    fail: () => fail(
      'browser_kernel_capability_support_invalid',
      'candidateInput contains malformed inert data',
    ),
    code: 'browser_kernel_capability_support_invalid',
    field: 'candidateInput',
  });
  const supportedFeatures = snapshotBrowserKernelPlainData(request.supportedFeatures, {
    fail: () => fail(
      'browser_kernel_capability_support_invalid',
      'supportedFeatures contains malformed inert data',
    ),
    code: 'browser_kernel_capability_support_invalid',
    field: 'supportedFeatures',
  });
  if (!Array.isArray(supportedFeatures)
    || supportedFeatures.length > AUTHENTICATION_FEATURES.size
    || supportedFeatures.some(feature => typeof feature !== 'string'
      || !AUTHENTICATION_FEATURES.has(feature))
    || new Set(supportedFeatures).size !== supportedFeatures.length
    || supportedFeatures.some((feature, index) => index > 0
      && supportedFeatures[index - 1] >= feature)) {
    fail('browser_kernel_capability_support_invalid',
      'candidate worker features are not a canonical authentication subset');
  }
  return supportedFeatures;
}

export function validateBrowserKernelCapabilityProfile(profile) {
  return snapshotExactProfile(profile);
}

export function browserKernelCapabilityProfileDigest(profile) {
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-CAPABILITY-PROFILE-CANDIDATE-V2\0${canonicalJson(
      snapshotExactProfile(profile),
    )}`)
    .digest('hex');
}

/**
 * Evaluates one closed, inert APC-owned candidate specification. This is not
 * admission, installation, or attestation: it cannot authorize a browser,
 * dispatch an operation, or prove a worker has been installed. Provenance,
 * worker identity, freshness, lease, nonce, and one-use semantics belong only
 * to a separate sealed APC attestation and must never be added to this result.
 */
export function evaluateBrowserKernelCapabilityProfileCandidate(profile, input) {
  const normalized = snapshotExactProfile(profile);
  const supportedFeatures = snapshotSupportedFeatures(input);
  const missingFeatures = Object.freeze(normalized.requiredFeatures.filter(
    feature => !supportedFeatures.includes(feature),
  ));
  return Object.freeze({
    schema: CANDIDATE_EVALUATION_SCHEMA,
    profile: normalized,
    candidateProfileSha256: browserKernelCapabilityProfileDigest(normalized),
    supported: missingFeatures.length === 0,
    missingFeatures,
    candidateOnly: true,
    workerAttested: false,
    browserAuthority: false,
    dispatchAuthority: false,
  });
}
