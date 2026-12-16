import { createHash } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicalJson } from './canonical-json.mjs';
import { selectBrowserKernelPrivateProductReleaseExpectations } from './browser-kernel-private-product-release-expectations.mjs';
import {
  browserKernelPrivateGuardianNativeBuildSpec,
  browserKernelPrivateNativeBuildSpec,
  browserKernelPrivateBrokerBridgeNativeBuildSpec,
} from './browser-kernel-private-native-build-spec.mjs';
import { browserKernelPrivateNativeUpstreamBuildSpec } from './browser-kernel-private-native-upstream-build-spec.mjs';

const ROOT = '/opt/apc/runtime';
const MANIFEST_PATH = `${ROOT}/browser-kernel-source-release.json`;
const EXPECTED_ENTRYPOINT_PATH = `${ROOT}/src/browser-kernel-private-installed-product-source-release.mjs`;
const ENTRYPOINT_PATH = fileURLToPath(import.meta.url);
const MAX_MANIFEST_BYTES = 1_024 * 1_024;
const MAX_FILE_BYTES = 4 * 1_024 * 1_024;
const MAX_TOTAL_BYTES = 64 * 1_024 * 1_024;
const MAX_FILES = 2_048;
const MAX_GUARDIAN_DIRECTORY_ENTRIES = 128;
const SHA256 = /^[a-f0-9]{64}$/u;
const GUARDIAN_GO_FILE = /^src\/native\/browser-kernel-guardian\/[a-zA-Z0-9][a-zA-Z0-9._-]*\.go$/u;
const GUARDIAN_DIRECTORY = `${ROOT}/src/native/browser-kernel-guardian`;
const OPEN_FLAGS = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0o400000);
const REQUIRED_PACKAGE_FILES = Object.freeze(['package.json', 'package-lock.json']);
// The release flavor selects a fixed inert recipe, not manifest-supplied paths.
// Derive membership from that same recipe used by the native package reader.
const LEGACY_NATIVE_FILES = Object.freeze(browserKernelPrivateNativeBuildSpec().artifacts
  .flatMap(artifact => [artifact.sourcePath, ...(artifact.sourceDependencies ?? [])]));
const GUARDIAN_NATIVE_FILES = Object.freeze([...browserKernelPrivateGuardianNativeBuildSpec().artifacts
  .flatMap(artifact => [artifact.sourcePath, ...(artifact.sourceDependencies ?? [])])
  .filter(path => !LEGACY_NATIVE_FILES.includes(path)),
  ...browserKernelPrivateBrokerBridgeNativeBuildSpec().artifacts.map(artifact => artifact.sourcePath)]);
const GUARDIAN_UPSTREAM_FILES = browserKernelPrivateNativeUpstreamBuildSpec().sourcePaths;
const UPSTREAM_DIRECTORY = `${ROOT}/src/native/browser-kernel-upstream`;
const KNOWN_NATIVE_FILES = Object.freeze([
  ...LEGACY_NATIVE_FILES, ...GUARDIAN_NATIVE_FILES, ...GUARDIAN_UPSTREAM_FILES,
]);
const REQUIRED_RESEARCH_FILES = Object.freeze([
  'research/experiments/exp11-reactive-safe-probing/controllers/common/core.mjs',
  'research/experiments/exp11-reactive-safe-probing/posthoc/controllers/proof-voi-equivalence/proof-voi-equivalence.mjs',
]);
const REQUIRED_CORE_FILES = Object.freeze([
  'src/browser-kernel-capability-profile.mjs',
  'src/browser-kernel-firecracker-worker-bootstrap.mjs',
  'src/browser-kernel-private-installed-product-source-release.mjs',
  'src/browser-kernel-private-native-build-spec.mjs',
  'src/browser-kernel-private-native-upstream-build-spec.mjs',
  'src/browser-kernel-private-product-release-expectations.mjs',
  'src/browser-kernel-private-installed-product-runtime.mjs',
  'src/browser-kernel-private-installed-product-owner.mjs',
  'src/apc.mjs',
  'src/canonical-json.mjs',
]);
const SOURCE_IDENTITY_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  'imageSha256', 'capabilityProfileSha256', 'environmentProfileSha256', 'apcSourceReleaseSha256',
]);

export class BrowserKernelPrivateInstalledProductSourceReleaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledProductSourceReleaseError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateInstalledProductSourceReleaseError(code, message);
}

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', `${field} is invalid`);
  }
  const actual = Reflect.ownKeys(value);
  const expected = [...keys].sort();
  if (actual.some(key => typeof key !== 'string') || actual.length !== expected.length
    || actual.sort().some((key, index) => key !== expected[index])) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', `${field} is invalid`);
  }
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) {
      fail('browser_kernel_private_installed_product_source_release_manifest_invalid', `${field} is invalid`);
    }
  }
  return value;
}

function checkedDigest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', `${field} is invalid`);
  }
  return value;
}

function statSnapshot(stat, field, directory) {
  if (!stat || typeof stat.isDirectory !== 'function' || typeof stat.isFile !== 'function'
    || typeof stat.isSymbolicLink !== 'function' || !Number.isSafeInteger(stat.uid)
    || !Number.isSafeInteger(stat.gid) || !Number.isSafeInteger(stat.mode)
    || !Number.isSafeInteger(stat.size) || !Number.isSafeInteger(stat.nlink)
    || !Number.isSafeInteger(stat.dev) || !Number.isSafeInteger(stat.ino)
    || stat.dev < 0 || stat.ino < 1 || stat.size < 0 || !Number.isFinite(stat.mtimeMs)
    || !Number.isFinite(stat.ctimeMs) || stat.uid !== 0
    || (directory ? stat.mode & 0o022 : stat.mode & 0o222) !== 0
    || stat.isSymbolicLink() || directory && !stat.isDirectory()
    || !directory && (!stat.isFile() || stat.nlink !== 1)) {
    fail('browser_kernel_private_installed_product_source_release_unsafe', `${field} is not a root-owned permission-checked ${directory ? 'directory' : 'file'}`);
  }
  return Object.freeze({
    dev: String(stat.dev), ino: String(stat.ino), uid: stat.uid, gid: stat.gid,
    mode: stat.mode, size: stat.size, nlink: stat.nlink,
    mtimeMs: Number(stat.mtimeMs), ctimeMs: Number(stat.ctimeMs),
  });
}

function sameStat(left, right) {
  return Object.keys(left).every(key => left[key] === right[key]);
}

function safeDirectory(path) { return statSnapshot(lstatSync(path), path, true); }

function checkedAncestors() {
  const paths = ['/', '/opt', '/opt/apc', ROOT, `${ROOT}/src`, `${ROOT}/src/native`, GUARDIAN_DIRECTORY, `${ROOT}/research`,
    `${ROOT}/research/experiments`, `${ROOT}/research/experiments/exp11-reactive-safe-probing`,
    `${ROOT}/research/experiments/exp11-reactive-safe-probing/controllers`,
    `${ROOT}/research/experiments/exp11-reactive-safe-probing/controllers/common`,
    `${ROOT}/research/experiments/exp11-reactive-safe-probing/posthoc`,
    `${ROOT}/research/experiments/exp11-reactive-safe-probing/posthoc/controllers`,
    `${ROOT}/research/experiments/exp11-reactive-safe-probing/posthoc/controllers/proof-voi-equivalence`];
  return Object.freeze(paths.map(path => Object.freeze({ path, stat: safeDirectory(path) })));
}

function assertAncestorsCurrent(snapshot) {
  for (const item of snapshot) {
    if (!sameStat(item.stat, safeDirectory(item.path))) {
      fail('browser_kernel_private_installed_product_source_release_drift', 'a source-release ancestor changed during verification');
    }
  }
}

function safeRelativePath(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 1_024
    || value.includes('\\') || value.includes('\0') || value.startsWith('/')
    || value.split('/').some(part => part.length === 0 || part === '.' || part === '..')) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'release file path is invalid');
  }
  if (value === 'package.json' || value === 'package-lock.json'
    || value.startsWith('src/') && /^src\/[^/]+\.mjs$/u.test(value)
    || GUARDIAN_GO_FILE.test(value) && !value.endsWith('_test.go')
    || REQUIRED_RESEARCH_FILES.includes(value) || KNOWN_NATIVE_FILES.includes(value)) return value;
  fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'release file path is outside the source-release allowlist');
}

function safePath(relativePath) {
  const resolved = resolve(ROOT, relativePath);
  if (relative(ROOT, resolved) !== relativePath || dirname(resolved) === ROOT && relativePath.includes('/')) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'release file path is detached');
  }
  return resolved;
}

function listSourceModules() {
  const paths = [];
  for (const entry of readdirSync(`${ROOT}/src`, { withFileTypes: true })) {
    if (!entry || typeof entry.name !== 'string' || !entry.name.endsWith('.mjs')) continue;
    if (typeof entry.isFile !== 'function' || typeof entry.isSymbolicLink !== 'function' || !entry.isFile() || entry.isSymbolicLink()) {
      fail('browser_kernel_private_installed_product_source_release_unsafe', 'src contains a non-regular module entry');
    }
    paths.push(`src/${entry.name}`);
  }
  paths.sort();
  if (paths.length === 0 || new Set(paths).size !== paths.length) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source module enumeration is invalid');
  }
  return Object.freeze(paths);
}

function listGuardianProductionSources() {
  const paths = [];
  const entries = readdirSync(GUARDIAN_DIRECTORY, { withFileTypes: true });
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_GUARDIAN_DIRECTORY_ENTRIES) {
    fail('browser_kernel_private_installed_product_source_release_unsafe', 'guardian source directory inventory is invalid');
  }
  for (const entry of entries) {
    if (!entry || typeof entry.name !== 'string' || typeof entry.isFile !== 'function'
      || typeof entry.isSymbolicLink !== 'function' || !entry.isFile() || entry.isSymbolicLink()
      || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*\.go$/u.test(entry.name)) {
      fail('browser_kernel_private_installed_product_source_release_unsafe', 'guardian source directory contains an unsafe entry');
    }
    const path = `${GUARDIAN_DIRECTORY}/${entry.name}`;
    statSnapshot(lstatSync(path), path, false);
    if (!entry.name.endsWith('_test.go')) paths.push(`src/native/browser-kernel-guardian/${entry.name}`);
  }
  paths.sort();
  if (paths.length === 0 || new Set(paths).size !== paths.length) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'guardian production source enumeration is invalid');
  }
  return Object.freeze(paths);
}

function readVerified(path, maximum, expected, state) {
  const before = statSnapshot(lstatSync(path), path, false);
  if (before.size > maximum || expected !== null && before.size !== expected.bytes) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release file length is invalid');
  }
  const bytes = Buffer.alloc(before.size);
  let descriptor = null;
  try {
    descriptor = openSync(path, OPEN_FLAGS);
    if (!sameStat(before, statSnapshot(fstatSync(descriptor), path, false))) {
      fail('browser_kernel_private_installed_product_source_release_drift', 'source-release file changed before descriptor verification');
    }
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (!Number.isSafeInteger(count) || count < 1) {
        fail('browser_kernel_private_installed_product_source_release_drift', 'source-release file could not be read exactly');
      }
      offset += count;
    }
    if (!sameStat(before, statSnapshot(fstatSync(descriptor), path, false))
      || !sameStat(before, statSnapshot(lstatSync(path), path, false))) {
      fail('browser_kernel_private_installed_product_source_release_drift', 'source-release file changed during verification');
    }
    if (expected !== null && digest(bytes) !== expected.sha256) {
      fail('browser_kernel_private_installed_product_source_release_drift', 'source-release file digest differs from the manifest');
    }
    state.files.set(path, before);
    return bytes;
  } finally {
    if (descriptor !== null) closeSync(descriptor);
  }
}

function checkedFiles(value, state) {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_FILES) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release files are invalid');
  }
  let total = 0;
  const files = value.map((entry, index) => {
    exact(entry, ['path', 'bytes', 'sha256'], `release files[${index}]`);
    const path = safeRelativePath(entry.path);
    if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 1 || entry.bytes > MAX_FILE_BYTES) {
      fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release file length is invalid');
    }
    total += entry.bytes;
    if (total > MAX_TOTAL_BYTES) fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release files exceed their total bound');
    return Object.freeze({ path, bytes: entry.bytes, sha256: checkedDigest(entry.sha256, 'release file digest') });
  });
  if (files.some((file, index) => index > 0 && files[index - 1].path >= file.path)
    || new Set(files.map(file => file.path)).size !== files.length) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release files are not canonically sorted and unique');
  }
  const listed = new Set(files.map(file => file.path));
  for (const path of [...REQUIRED_PACKAGE_FILES, ...REQUIRED_RESEARCH_FILES, ...LEGACY_NATIVE_FILES, ...REQUIRED_CORE_FILES]) {
    if (!listed.has(path)) fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release manifest omits a required source file');
  }
  const sourceFiles = listSourceModules();
  if (sourceFiles.some(path => !listed.has(path)) || files.filter(file => /^src\/[^/]+\.mjs$/u.test(file.path)).length !== sourceFiles.length) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release manifest does not cover the complete src module set');
  }
  const guardianSources = listGuardianProductionSources();
  const listedGuardianSources = files.filter(file => file.path.startsWith('src/native/browser-kernel-guardian/')).map(file => file.path);
  if (canonicalJson(listedGuardianSources) !== canonicalJson(guardianSources)) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release manifest does not cover the complete guardian production source set');
  }
  state.sourceModules = sourceFiles;
  state.guardianSources = guardianSources;
  // This directory is part of the Guardian helper closure, not a requirement
  // for legacy releases. Retain its identity before opening any helper member.
  if (GUARDIAN_UPSTREAM_FILES.some(path => listed.has(path))) {
    state.ancestors = Object.freeze([...state.ancestors,
      Object.freeze({ path: UPSTREAM_DIRECTORY, stat: safeDirectory(UPSTREAM_DIRECTORY) })]);
  }
  return Object.freeze(files);
}

function assertExactNativeReleaseMembership(files, flavor) {
  const expected = (flavor === 'guardian'
    ? [...LEGACY_NATIVE_FILES, ...GUARDIAN_NATIVE_FILES, ...GUARDIAN_UPSTREAM_FILES]
    : [...LEGACY_NATIVE_FILES]).sort();
  const actual = files.filter(file => KNOWN_NATIVE_FILES.includes(file.path)).map(file => file.path);
  if (canonicalJson(actual) !== canonicalJson(expected)) {
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release native source membership does not match the selected release flavor');
  }
}

function checkedSourceIdentity(value, files) {
  exact(value, SOURCE_IDENTITY_KEYS, 'source identity');
  const identity = Object.freeze(Object.fromEntries(SOURCE_IDENTITY_KEYS.map(key => [key, checkedDigest(value[key], `source identity.${key}`)])));
  let release;
  try {
    release = selectBrowserKernelPrivateProductReleaseExpectations(Object.fromEntries([
      'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256', 'imageSha256',
    ].map(key => [key, identity[key]])));
  } catch (error) {
    // A mixed component tuple is an expected selector refusal. Do not hide an
    // unexpected bootstrap or implementation failure behind that detached
    // classification: its caller needs the original cause to retain recovery.
    if (error?.code === 'browser_kernel_private_product_release_expectations_invalid') {
      fail('browser_kernel_private_installed_product_source_release_detached', 'source identity has an unknown or mixed release tuple');
    }
    throw error;
  }
  // The component tuple selects this fixed source membership. Public manifest
  // contents never select a flavor: a legacy release cannot smuggle in, nor a
  // Guardian release omit, any of its fixed native backends or dependencies.
  assertExactNativeReleaseMembership(files, release.flavor);
  const expected = Object.freeze({
    ...release.expectations,
    apcSourceReleaseSha256: digest(`APC-BROWSER-KERNEL-PRODUCT-RELEASE-V1\0${canonicalJson(files)}`),
  });
  if (SOURCE_IDENTITY_KEYS.some(key => identity[key] !== expected[key])) {
    fail('browser_kernel_private_installed_product_source_release_detached', 'source identity differs from source-owned release expectations');
  }
  return identity;
}

function assertFinalSnapshot(state) {
  assertAncestorsCurrent(state.ancestors);
  for (const [path, snapshot] of state.files) {
    if (!sameStat(snapshot, statSnapshot(lstatSync(path), path, false))) {
      fail('browser_kernel_private_installed_product_source_release_drift', 'a verified source-release file changed after verification');
    }
  }
  if (canonicalJson(listSourceModules()) !== canonicalJson(state.sourceModules)) {
    fail('browser_kernel_private_installed_product_source_release_drift', 'the source module set changed during verification');
  }
  if (canonicalJson(listGuardianProductionSources()) !== canonicalJson(state.guardianSources)) {
    fail('browser_kernel_private_installed_product_source_release_drift', 'the guardian production source set changed during verification');
  }
}

/** Verifies a fixed source-release inventory; it is not installed-runtime attestation. */
export function readBrowserKernelPrivateInstalledProductSourceRelease(...arguments_) {
  if (arguments_.length !== 0) fail('browser_kernel_private_installed_product_source_release_invalid', 'source release accepts no caller input');
  if (ENTRYPOINT_PATH !== EXPECTED_ENTRYPOINT_PATH) fail('browser_kernel_private_installed_product_source_release_detached', 'source release is not executing from the fixed runtime root');
  const state = { ancestors: checkedAncestors(), files: new Map(), sourceModules: null, guardianSources: null };
  const manifestBytes = readVerified(MANIFEST_PATH, MAX_MANIFEST_BYTES, null, state);
  let manifest;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(manifestBytes);
    manifest = JSON.parse(text);
    exact(manifest, ['schema', 'files', 'sourceIdentity'], 'source-release manifest');
    const canonical = canonicalJson(manifest);
    if (text !== canonical && text !== `${canonical}\n`) fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release manifest is not canonical UTF-8 JSON with an optional terminal newline');
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledProductSourceReleaseError) throw error;
    fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release manifest is not JSON');
  } finally {
    manifestBytes.fill(0);
  }
  if (manifest.schema !== 'apc-browser-kernel-product-source-release.v1') fail('browser_kernel_private_installed_product_source_release_manifest_invalid', 'source-release manifest schema is invalid');
  const files = checkedFiles(manifest.files, state);
  for (const file of files) {
    const bytes = readVerified(safePath(file.path), MAX_FILE_BYTES, file, state);
    bytes.fill(0);
  }
  const sourceIdentity = checkedSourceIdentity(manifest.sourceIdentity, files);
  assertFinalSnapshot(state);
  return Object.freeze({ ...sourceIdentity });
}
