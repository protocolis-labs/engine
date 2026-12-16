// Cross-language consistency contract only. Even a completely matching record
// remains an unverified candidate until the host joins its exact admitted VM,
// image/release and owned connection. No public data constructor grants trust.
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { createBrowserKernelGuardianLaunchIdentity } from './browser-kernel-guardian-launch-identity.mjs';

function fail() {
  const error = new Error('guardian root identity is invalid');
  error.code = 'browser_kernel_guardian_root_identity_invalid';
  throw error;
}
function exact(value, keys) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_root_identity_invalid', field: 'guardian root identity',
  });
}
function integer(value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) fail();
}

export function validateBrowserKernelGuardianTransportBinding(value) {
  const out = exact(value, ['hostCid', 'hostPort', 'guestPort', 'proxyPort']);
  if (out.hostCid !== 2) fail();
  integer(out.hostPort, 1, 4_294_967_295);
  integer(out.guestPort, 1, 1023);
  integer(out.proxyPort, 1024, 65535);
  return out;
}

export function validateBrowserKernelGuardianRootIdentity(value) {
  const out = exact(value, ['schema', 'release', 'releaseSha256', 'transport']);
  if (out.schema !== 'apc-browser-kernel-guardian-root-identity.v1') fail();
  let launch;
  try { launch = createBrowserKernelGuardianLaunchIdentity(out.release); } catch { fail(); }
  if (out.releaseSha256 !== launch.guardianReleaseSha256) fail();
  validateBrowserKernelGuardianTransportBinding(out.transport);
  return out;
}

export function browserKernelGuardianRootIdentityDigest(value) {
  const identity = validateBrowserKernelGuardianRootIdentity(value);
  return createHash('sha256').update('APC-BROWSER-KERNEL-GUARDIAN-ROOT-IDENTITY-V1\0')
    .update(canonicalJson(identity)).digest('hex');
}
