import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const RELEASE_KEYS = Object.freeze(['schema', 'nodeSha256', 'workerEntrypointSha256',
  'chromiumSha256', 'shimSha256', 'guardianSha256', 'controllerSha256', 'contractSha256']);
export const BROWSER_KERNEL_GUARDIAN_RELEASE_PATH = '/opt/apc/browser-kernel/guardian-release.json';
export const BROWSER_KERNEL_GUARDIAN_SHIM_PATH = '/opt/apc/browser-kernel/bin/apc-browser-kernel-guardian-shim';
export const BROWSER_KERNEL_GUARDIAN_CHROMIUM_PATH = '/opt/apc/browser-kernel/chrome-linux/chrome';
export const BROWSER_KERNEL_GUARDIAN_RELEASE_MAX_BYTES = 4096;

function fail() {
  const error = new Error('guardian launch identity is invalid');
  error.code = 'browser_kernel_guardian_launch_identity_invalid';
  throw error;
}
function exact(value, keys) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_launch_identity_invalid', field: 'guardian launch identity',
  });
}
function digest(value) { if (typeof value !== 'string' || !SHA256.test(value)) fail(); return value; }
function release(value) {
  const out = exact(value, RELEASE_KEYS);
  if (out.schema !== 'apc-browser-kernel-guardian-release.v1') fail();
  for (const key of RELEASE_KEYS.slice(1)) digest(out[key]);
  return out;
}

// Matches the Go guardian's exact canonical record. A parsed record or hash is
// identity data only: neither self-attests a guest image or a root connection.
export function parseBrowserKernelGuardianRelease(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > BROWSER_KERNEL_GUARDIAN_RELEASE_MAX_BYTES) fail();
  let text, out;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    out = release(JSON.parse(text));
  } catch { fail(); }
  if (canonicalJson(out) !== text) fail();
  return out;
}

export function createBrowserKernelGuardianLaunchIdentity(value) {
  const pin = release(value);
  return validateBrowserKernelGuardianLaunchIdentity({
    schema: 'apc-browser-kernel-guardian-launch-identity.v1',
    guardianReleaseSha256: createHash('sha256').update(canonicalJson(pin)).digest('hex'),
    guardianBinarySha256: pin.guardianSha256,
    launchExecutable: { path: BROWSER_KERNEL_GUARDIAN_SHIM_PATH, sha256: pin.shimSha256 },
    observedChromium: { path: BROWSER_KERNEL_GUARDIAN_CHROMIUM_PATH, sha256: pin.chromiumSha256 },
  });
}

export function validateBrowserKernelGuardianLaunchIdentity(value) {
  const out = exact(value, ['schema', 'guardianReleaseSha256', 'guardianBinarySha256', 'launchExecutable', 'observedChromium']);
  if (out.schema !== 'apc-browser-kernel-guardian-launch-identity.v1') fail();
  digest(out.guardianReleaseSha256); digest(out.guardianBinarySha256);
  for (const [key, path] of [['launchExecutable', BROWSER_KERNEL_GUARDIAN_SHIM_PATH], ['observedChromium', BROWSER_KERNEL_GUARDIAN_CHROMIUM_PATH]]) {
    const executable = exact(out[key], ['path', 'sha256']);
    if (executable.path !== path) fail();
    digest(executable.sha256);
  }
  return out;
}

export function validateBrowserKernelGuardianLaunchCandidate(identity, launchOptions, components) {
  const out = validateBrowserKernelGuardianLaunchIdentity(identity);
  if (launchOptions.executablePath !== out.launchExecutable.path
    || components.browserBinarySha256 !== out.observedChromium.sha256) fail();
  return out;
}
