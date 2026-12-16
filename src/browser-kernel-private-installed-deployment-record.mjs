// Fixed deployment binding for an already trusted service-manager launch. This
// reader does not attest to the currently loaded process or kernel mapping.
import { createHash } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import process from 'node:process';

import { canonicalJson } from './canonical-json.mjs';
import { readBrowserKernelPrivateInstalledProductSourceRelease } from './browser-kernel-private-installed-product-source-release.mjs';
import { selectBrowserKernelPrivateProductReleaseExpectations } from './browser-kernel-private-product-release-expectations.mjs';

const RECORD_PATH = '/etc/apc/deployment.json';
const ANCESTORS = Object.freeze(['/', '/etc', '/etc/apc']);
const MAX_BYTES = 4 * 1024;
const SHA256 = /^[a-f0-9]{64}$/u;
const KEYS = Object.freeze([
  'schema', 'rootImageSha256', 'verityTreeSha256', 'rootHash',
  'apcSourceReleaseSha256', 'platform', 'architecture',
]);
const SOURCE_IDENTITY_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  'imageSha256', 'capabilityProfileSha256', 'environmentProfileSha256', 'apcSourceReleaseSha256',
]);
const OPEN_FLAGS = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0o400000);

export class BrowserKernelPrivateInstalledDeploymentRecordError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledDeploymentRecordError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateInstalledDeploymentRecordError(code, message);
}

function snapshot(stat, field, directory) {
  if (!stat || typeof stat.isDirectory !== 'function' || typeof stat.isFile !== 'function'
    || typeof stat.isSymbolicLink !== 'function' || !Number.isSafeInteger(stat.uid)
    || !Number.isSafeInteger(stat.gid) || !Number.isSafeInteger(stat.mode)
    || !Number.isSafeInteger(stat.size) || !Number.isSafeInteger(stat.nlink)
    || !Number.isSafeInteger(stat.dev) || !Number.isSafeInteger(stat.ino)
    || stat.uid !== 0 || stat.dev < 0 || stat.ino < 1 || stat.size < 0
    || !Number.isFinite(stat.mtimeMs) || !Number.isFinite(stat.ctimeMs)
    || stat.isSymbolicLink() || (directory ? (!stat.isDirectory() || (stat.mode & 0o022) !== 0)
      : (!stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > MAX_BYTES || (stat.mode & 0o222) !== 0))) {
    fail('browser_kernel_private_installed_deployment_record_unsafe', `${field} is not a safe root-owned deployment record path`);
  }
  return Object.freeze({
    dev: String(stat.dev), ino: String(stat.ino), uid: stat.uid, gid: stat.gid,
    mode: stat.mode, size: stat.size, nlink: stat.nlink,
    mtimeMs: Number(stat.mtimeMs), ctimeMs: Number(stat.ctimeMs),
  });
}

function same(left, right) {
  return Object.keys(left).every(key => left[key] === right[key]);
}

function checkedAncestors() {
  return Object.freeze(ANCESTORS.map(path => Object.freeze({ path, stat: snapshot(lstatSync(path), path, true) })));
}

function assertAncestorsCurrent(ancestors) {
  for (const ancestor of ancestors) {
    if (!same(ancestor.stat, snapshot(lstatSync(ancestor.path), ancestor.path, true))) {
      fail('browser_kernel_private_installed_deployment_record_drift', 'a deployment record ancestor changed during verification');
    }
  }
}

function readRecord(ancestors) {
  const before = snapshot(lstatSync(RECORD_PATH), RECORD_PATH, false);
  const bytes = Buffer.alloc(before.size);
  let descriptor = null;
  try {
    descriptor = openSync(RECORD_PATH, OPEN_FLAGS);
    if (!same(before, snapshot(fstatSync(descriptor), RECORD_PATH, false))) {
      fail('browser_kernel_private_installed_deployment_record_drift', 'deployment record changed before descriptor verification');
    }
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (!Number.isSafeInteger(count) || count < 1) {
        fail('browser_kernel_private_installed_deployment_record_drift', 'deployment record could not be read exactly');
      }
      offset += count;
    }
    if (!same(before, snapshot(fstatSync(descriptor), RECORD_PATH, false))
      || !same(before, snapshot(lstatSync(RECORD_PATH), RECORD_PATH, false))) {
      fail('browser_kernel_private_installed_deployment_record_drift', 'deployment record changed during verification');
    }
    assertAncestorsCurrent(ancestors);
    return Object.freeze({ bytes, stat: before });
  } finally {
    if (descriptor !== null) closeSync(descriptor);
  }
}

function exact(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record is invalid');
  }
  const actual = Reflect.ownKeys(value).sort();
  if (actual.length !== KEYS.length || actual.some((key, index) => key !== [...KEYS].sort()[index])) {
    fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record has an invalid field set');
  }
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) {
      fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record has an invalid field');
    }
  }
  return value;
}

function recordFrom(bytes) {
  let value;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    value = JSON.parse(text);
    exact(value);
    const canonical = canonicalJson(value);
    if (text !== canonical && text !== `${canonical}\n`) fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record is not canonical JSON');
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledDeploymentRecordError) throw error;
    fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record is not valid UTF-8 JSON');
  }
  if (value.schema !== 'apc-browser-kernel-deployment.v1' || value.platform !== 'linux'
    || !['x64', 'arm64'].includes(value.architecture)
    || ['rootImageSha256', 'verityTreeSha256', 'rootHash', 'apcSourceReleaseSha256'].some(key => typeof value[key] !== 'string' || !SHA256.test(value[key]))) {
    fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record has invalid immutable release pins');
  }
  return Object.freeze(Object.fromEntries(KEYS.map(key => [key, value[key]])));
}

function checkedSourceIdentity(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== SOURCE_IDENTITY_KEYS.length
    || SOURCE_IDENTITY_KEYS.some(key => !Object.hasOwn(value, key) || typeof value[key] !== 'string' || !SHA256.test(value[key]))) {
    fail('browser_kernel_private_installed_deployment_record_detached', 'fixed source release did not return its exact identity');
  }
  return Object.freeze(Object.fromEntries(SOURCE_IDENTITY_KEYS.map(key => [key, value[key]])));
}

/**
 * Reads one fixed deployment record and joins it to the source-owned release.
 * The trusted service manager must have selected and verified its RootImage /
 * RootVerity / RootHash before Node starts; this function cannot prove that.
 */
export function readBrowserKernelPrivateInstalledDeploymentRecord(...arguments_) {
  if (arguments_.length !== 0) {
    fail('browser_kernel_private_installed_deployment_record_invalid', 'deployment record accepts no caller input');
  }
  const ancestors = checkedAncestors();
  const captured = readRecord(ancestors);
  let deployment;
  try { deployment = recordFrom(captured.bytes); } finally { captured.bytes.fill(0); }
  if (deployment.platform !== process.platform || deployment.architecture !== process.arch) {
    fail('browser_kernel_private_installed_deployment_record_detached', 'deployment differs from the running platform or architecture');
  }
  const sourceIdentity = checkedSourceIdentity(readBrowserKernelPrivateInstalledProductSourceRelease());
  if (sourceIdentity.apcSourceReleaseSha256 !== deployment.apcSourceReleaseSha256) {
    fail('browser_kernel_private_installed_deployment_record_detached', 'deployment record differs from the fixed source release');
  }
  // Architecture follows the verified installed component tuple, never a
  // caller option or a fallback after a failed native launch. ARM Guardian
  // and legacy x64 share this deployment/owner contract, not two authorities.
  let release;
  try {
    release = selectBrowserKernelPrivateProductReleaseExpectations(Object.fromEntries([
      'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256', 'imageSha256',
    ].map(key => [key, sourceIdentity[key]])));
  } catch (error) {
    if (error?.code !== 'browser_kernel_private_product_release_expectations_invalid') throw error;
    fail('browser_kernel_private_installed_deployment_record_detached', 'deployment source has an unknown or mixed release tuple');
  }
  const architecture = release.flavor === 'guardian' ? 'arm64' : 'x64';
  if (deployment.architecture !== architecture
    || Object.entries(release.expectations).some(([key, value]) => sourceIdentity[key] !== value)) {
    fail('browser_kernel_private_installed_deployment_record_detached', 'deployment architecture or profiles differ from the fixed source flavor');
  }
  if (!same(captured.stat, snapshot(lstatSync(RECORD_PATH), RECORD_PATH, false))) {
    fail('browser_kernel_private_installed_deployment_record_drift', 'deployment record changed after source-release verification');
  }
  assertAncestorsCurrent(ancestors);
  const { apcSourceReleaseSha256: _sourceRelease, ...profiles } = sourceIdentity;
  return Object.freeze({
    installedIdentity: Object.freeze({ ...profiles, apcBuildSha256: deployment.rootImageSha256 }),
    deployment,
    deploymentRecordSha256: createHash('sha256').update(canonicalJson(deployment), 'utf8').digest('hex'),
  });
}
