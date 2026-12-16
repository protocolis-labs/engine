// Inert private target-grant metadata validation. This leaf does not issue or
// consume authority: authorization, reservations, custody, and lifecycle state
// remain in the private allocator. A valid copied grant is not launch authority.
import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;

export class BrowserKernelTargetAllocatorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelTargetAllocatorError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelTargetAllocatorError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail,
    code: 'browser_kernel_target_allocation_shape_invalid',
    field,
  });
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_target_allocation_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_target_allocation_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

// Shared private shape checks retain one implementation and one error class.
export {
  fail as failBrowserKernelTargetAllocation,
  exact as snapshotBrowserKernelTargetAllocationRecord,
  identity as validateBrowserKernelTargetAllocationIdentity,
  digest as validateBrowserKernelTargetAllocationDigest,
};

export function validateBrowserKernelTargetLaunchGrant(value, { nowMs } = {}) {
  exact(value, [
    'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
    'imageSha256', 'capabilityProfileSha256', 'expiresAtMs',
    'browserAuthority', 'publicBrowserApi',
  ], 'target launch grant');
  if (value.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(value.expiresAtMs)
    || value.expiresAtMs <= nowMs || value.expiresAtMs > nowMs + 5 * 60_000
    || value.browserAuthority !== false || value.publicBrowserApi !== false) {
    fail('browser_kernel_target_allocation_grant_invalid', 'target launch grant is invalid or expired');
  }
  return Object.freeze({
    schema: value.schema,
    slotId: identity(value.slotId, 'slotId'),
    leaseId: identity(value.leaseId, 'leaseId'),
    flowGrantSha256: digest(value.flowGrantSha256, 'flowGrantSha256'),
    componentSetSha256: digest(value.componentSetSha256, 'componentSetSha256'),
    imageSha256: digest(value.imageSha256, 'imageSha256'),
    capabilityProfileSha256: digest(value.capabilityProfileSha256, 'capabilityProfileSha256'),
    expiresAtMs: value.expiresAtMs,
    browserAuthority: false,
    publicBrowserApi: false,
  });
}
