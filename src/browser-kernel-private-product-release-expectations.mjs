import { BROWSER_KERNEL_AUTHENTICATION_PROFILE, browserKernelCapabilityProfileDigest } from './browser-kernel-capability-profile.mjs';
import { BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS, createPinnedBrowserKernelFirecrackerWorkerBootstrapSource } from './browser-kernel-firecracker-worker-bootstrap.mjs';
import { BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS, createInstalledBrowserKernelGuardianWorkerBootstrapSource } from './browser-kernel-guardian-worker-bootstrap-source.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const COMPONENT_IDENTITY_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256', 'imageSha256',
]);

function invalid() {
  const error = new Error('product release component identity is not one exact source-owned flavor');
  error.code = 'browser_kernel_private_product_release_expectations_invalid';
  throw error;
}

// Expected specifications, not measurements of installed or loaded code.
// APC build identity needs separate complete deployment/runtime evidence.
const EXPECTATIONS = Object.freeze({
  ...BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS,
  imageSha256: BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS.workerImageSha256,
  capabilityProfileSha256: browserKernelCapabilityProfileDigest(BROWSER_KERNEL_AUTHENTICATION_PROFILE),
  environmentProfileSha256: createPinnedBrowserKernelFirecrackerWorkerBootstrapSource({
    proxyTrustSpkiSha256Base64: null,
  }).expectation.environment.profileSha256,
});

export function readBrowserKernelPrivateProductReleaseExpectations() {
  if (arguments.length !== 0) {
    const error = new Error('product release expectations accept no caller input');
    error.code = 'browser_kernel_private_product_release_expectations_invalid';
    throw error;
  }
  return EXPECTATIONS;
}

/** Guardian has a distinct image/release tuple. Read lazily because its
 * bootstrap imports the private allocation graph. Construction is inert: this
 * does not read an installed artifact, start a host, or admit a browser. */
export function readBrowserKernelPrivateGuardianProductReleaseExpectations() {
  if (arguments.length !== 0) invalid();
  return Object.freeze({
    ...BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS,
    imageSha256: BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS.workerImageSha256,
    capabilityProfileSha256: browserKernelCapabilityProfileDigest(BROWSER_KERNEL_AUTHENTICATION_PROFILE),
    environmentProfileSha256: createInstalledBrowserKernelGuardianWorkerBootstrapSource()
      .expectation.environment.profileSha256,
  });
}

/** The already-admitted identity selects a fixed implementation, never a
 * fallback after a failed launch. Mixed tuples and caller-selected flavors
 * cannot dispatch to either foundation. All remaining signed identity fields
 * still need the consumer's exact comparison against these specifications. */
export function selectBrowserKernelPrivateProductReleaseExpectations(value) {
  if (arguments.length !== 1) invalid();
  const identity = snapshotBrowserKernelExactRecord(value, COMPONENT_IDENTITY_KEYS, {
    fail: invalid, code: 'browser_kernel_private_product_release_expectations_invalid',
    field: 'product release component identity',
  });
  const variants = [
    ['legacy', EXPECTATIONS],
    ['guardian', { ...BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS,
      imageSha256: BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS.workerImageSha256 }],
  ];
  const matches = variants.filter(([, expected]) => COMPONENT_IDENTITY_KEYS
    .every(key => identity[key] === expected[key]));
  if (matches.length !== 1) invalid();
  const [flavor] = matches[0];
  // Resolve profile/bootstrap specifications only for the selected flavor.
  // A Guardian constructor failure cannot break an exact legacy selection.
  const expectations = flavor === 'legacy' ? EXPECTATIONS
    : readBrowserKernelPrivateGuardianProductReleaseExpectations();
  return Object.freeze({ flavor, expectations });
}
