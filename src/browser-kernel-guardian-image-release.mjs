import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { createBrowserKernelGuardianLaunchIdentity } from './browser-kernel-guardian-launch-identity.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelShallowRecord } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_ROOTFS_BYTES = 8 * 1024 ** 3;
const MAX_MANIFEST_BYTES = 16 * 1024;
const V1 = 'apc-browser-kernel-guardian-image-release.v1';
const V2 = 'apc-browser-kernel-guardian-image-release.v2';
export const BROWSER_KERNEL_GUARDIAN_STARTUP_PROTOCOL = 'apc-guardian-control-ready.v1';

function fail() {
  const error = new Error('guardian image release is invalid');
  error.code = 'browser_kernel_guardian_image_release_invalid';
  throw error;
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_image_release_invalid', field,
  });
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function port(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail();
  return value;
}

/**
 * Validates inert package metadata only. The host must independently pin and
 * admit the sidecar and rootfs; an image builder must independently verify
 * that this release record is a member of that rootfs package.
 */
export function validateBrowserKernelGuardianImageRelease(value) {
  // Select the version only from an inert own-data snapshot: even schema may
  // be an accessor or belong to a Proxy on the caller's original record.
  const header = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_guardian_image_release_invalid', field: 'guardian image release',
  });
  if (header.schema !== V1 && header.schema !== V2) fail();
  const out = exact(header, [
    'schema', 'platform', 'rootfs', 'release', 'guardianReleaseSha256',
    'guestInitSha256', 'guestSourceClosureSha256', 'ports',
    ...(header.schema === V2 ? ['startupProtocol'] : []),
  ], 'guardian image release');
  if (out.platform !== 'linux-arm64'
    || (out.schema === V2 && out.startupProtocol !== BROWSER_KERNEL_GUARDIAN_STARTUP_PROTOCOL)) fail();
  const rootfs = exact(out.rootfs, ['bytes', 'sha256'], 'guardian image rootfs');
  if (!Number.isSafeInteger(rootfs.bytes) || rootfs.bytes < 1 || rootfs.bytes > MAX_ROOTFS_BYTES) fail();
  const release = exact(out.release, [
    'schema', 'nodeSha256', 'workerEntrypointSha256', 'chromiumSha256',
    'shimSha256', 'guardianSha256', 'controllerSha256', 'contractSha256',
  ], 'guardian image release record');
  let launch;
  try { launch = createBrowserKernelGuardianLaunchIdentity(release); } catch { fail(); }
  const guardianReleaseSha256 = digest(out.guardianReleaseSha256);
  if (guardianReleaseSha256 !== launch.guardianReleaseSha256) fail();
  const ports = exact(out.ports, ['controlPort', 'guardianPort', 'proxyPort'], 'guardian image ports');
  const controlPort = port(ports.controlPort, 1_024, 65_535);
  const guardianPort = port(ports.guardianPort, 1, 1_023);
  const proxyPort = port(ports.proxyPort, 1_024, 65_535);
  if (controlPort === proxyPort) fail();
  return Object.freeze({
    schema: out.schema,
    platform: out.platform,
    rootfs: Object.freeze({ bytes: rootfs.bytes, sha256: digest(rootfs.sha256) }),
    release,
    guardianReleaseSha256,
    guestInitSha256: digest(out.guestInitSha256),
    guestSourceClosureSha256: digest(out.guestSourceClosureSha256),
    ports: Object.freeze({ controlPort, guardianPort, proxyPort }),
    ...(out.schema === V2 ? { startupProtocol: out.startupProtocol } : {}),
  });
}

/**
 * Requires readiness-capable inert metadata, not a trusted/ready guest. A
 * runtime caller must obtain this record from its independently admitted,
 * pinned plan release; this function grants no authority or launch permission.
 */
export function requireBrowserKernelGuardianStartupRelease(value) {
  const release = validateBrowserKernelGuardianImageRelease(value);
  if (release.schema !== V2) {
    const error = new Error('guardian startup protocol release is required');
    error.code = 'browser_kernel_guardian_startup_release_required';
    throw error;
  }
  return release;
}

export function parseBrowserKernelGuardianImageRelease(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > MAX_MANIFEST_BYTES) fail();
  let text;
  let value;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    value = validateBrowserKernelGuardianImageRelease(JSON.parse(text));
  } catch { fail(); }
  if (canonicalJson(value) !== text) fail();
  return value;
}

/** Raw SHA-256 of the canonical sidecar bytes; this is not a trust grant. */
export function browserKernelGuardianImageReleaseDigest(value) {
  const imageRelease = validateBrowserKernelGuardianImageRelease(value);
  return createHash('sha256').update(canonicalJson(imageRelease), 'utf8').digest('hex');
}
