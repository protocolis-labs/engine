// Fixed installed-native provenance reader. It verifies package files before
// native loading; it does not attest the loaded mapping, kernel, or broker.
import { createHash } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import process from 'node:process';

import { canonicalJson } from './canonical-json.mjs';
import {
  BrowserKernelPrivateInstalledNativeReleaseError,
  browserKernelPrivateGuardianNativeBuildSpec,
  browserKernelPrivateNativeBuildSpec,
  browserKernelPrivateBrokerBridgeNativeBuildSpec,
} from './browser-kernel-private-native-build-spec.mjs';
import { readBrowserKernelPrivateInstalledProductSourceRelease } from './browser-kernel-private-installed-product-source-release.mjs';
import { selectBrowserKernelPrivateProductReleaseExpectations } from './browser-kernel-private-product-release-expectations.mjs';

const ROOT = '/opt/apc/runtime';
const NATIVE = `${ROOT}/native`;
const SOURCE_NATIVE = `${ROOT}/src/native`;
const MANIFEST = `${NATIVE}/native-release.json`;
const LEGACY_LIBRARY_ROOT = '/usr/lib/x86_64-linux-gnu';
const GUARDIAN_LIBRARY_ROOT = '/usr/lib/aarch64-linux-gnu';
const MAX_MANIFEST = 32 * 1024;
const MAX_FILE = 128 * 1024 * 1024;
const MAX_LIBRARIES = 64;
const SHA256 = /^[a-f0-9]{64}$/u;
const OPEN_FLAGS = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0o400000);
const SPEC = browserKernelPrivateNativeBuildSpec();
const GUARDIAN_SPEC = browserKernelPrivateGuardianNativeBuildSpec();
const BRIDGE_SPEC = browserKernelPrivateBrokerBridgeNativeBuildSpec();
export {
  BrowserKernelPrivateInstalledNativeReleaseError,
  browserKernelPrivateGuardianNativeBuildSpec,
  browserKernelPrivateNativeBuildSpec,
};
function fail(suffix, message) { throw new BrowserKernelPrivateInstalledNativeReleaseError(`browser_kernel_private_installed_native_release_${suffix}`, message); }
function mode(stat) { return stat.mode & 0o777; }
function same(left, right) { return Object.keys(left).every(key => left[key] === right[key]); }
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }

function directory(path) {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0 || stat.gid !== 0 || !Number.isFinite(stat.mtimeMs) || !Number.isFinite(stat.ctimeMs) || (mode(stat) & 0o022) !== 0) fail('unsafe', `unsafe native directory: ${path}`);
  return Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), uid: stat.uid, gid: stat.gid, mode: mode(stat), mtimeMs: Number(stat.mtimeMs), ctimeMs: Number(stat.ctimeMs) });
}
function file(stat, path, maximum = MAX_FILE) {
  if (!stat.isFile() || stat.isSymbolicLink() || stat.uid !== 0 || stat.gid !== 0 || stat.nlink !== 1 || !Number.isFinite(stat.mtimeMs) || !Number.isFinite(stat.ctimeMs) || stat.size < 1 || stat.size > maximum || (mode(stat) & 0o222) !== 0) fail('unsafe', `unsafe native file: ${path}`);
  return Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), uid: stat.uid, gid: stat.gid, mode: mode(stat), nlink: stat.nlink, size: stat.size, mtimeMs: Number(stat.mtimeMs), ctimeMs: Number(stat.ctimeMs) });
}
function readVerified(path, maximum, expected = null, state = null) {
  const before = file(lstatSync(path), path, maximum);
  if (expected && (before.size !== expected.bytes)) fail('detached', `native file size differs: ${path}`);
  const bytes = Buffer.alloc(before.size);
  let fd = null;
  try {
    fd = openSync(path, OPEN_FLAGS);
    if (!same(before, file(fstatSync(fd), path, maximum))) fail('drift', `native file changed before read: ${path}`);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      if (!Number.isSafeInteger(count) || count < 1) fail('drift', `native file read failed: ${path}`);
      offset += count;
    }
    if (!same(before, file(fstatSync(fd), path, maximum)) || !same(before, file(lstatSync(path), path, maximum))) fail('drift', `native file changed during read: ${path}`);
    if (expected && digest(bytes) !== expected.sha256) fail('detached', `native file hash differs: ${path}`);
    state?.files.set(path, before);
    return Object.freeze({ bytes, stat: before });
  } finally { if (fd !== null) closeSync(fd); }
}
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) fail('invalid', 'native release record is malformed');
  const actual = Reflect.ownKeys(value).sort(), expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) fail('invalid', 'native release record has an invalid shape');
  for (const key of actual) { const descriptor = Object.getOwnPropertyDescriptor(value, key); if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) fail('invalid', 'native release record has an accessor'); }
  return value;
}
function sha(value) { if (typeof value !== 'string' || !SHA256.test(value)) fail('invalid', 'native release digest is invalid'); return value; }
function ancestors(libraryRoot) {
  const paths = ['/', '/opt', '/opt/apc', ROOT, `${ROOT}/src`, SOURCE_NATIVE, NATIVE, '/usr', '/usr/lib', libraryRoot];
  return Object.freeze(paths.map(path => Object.freeze({ path, stat: directory(path) })));
}
function assertAncestors(snapshot) { for (const item of snapshot) if (!same(item.stat, directory(item.path))) fail('drift', `native directory changed: ${item.path}`); }
function assertFiles(state) { for (const [path, snapshot] of state.files) if (!same(snapshot, file(lstatSync(path), path))) fail('drift', 'native release file changed after verification'); }
function sourcePath(path) { return `${ROOT}/${path}`; }
function outputPath(path) { return `${ROOT}/${path}`; }
function libraryPath(path, libraryRoot) {
  if (typeof path !== 'string' || !path.startsWith(`${libraryRoot}/`) || path.slice(libraryRoot.length + 1).includes('/') || path.length > 512) fail('invalid', 'native library path is invalid');
  return path;
}
function parse(bytes, spec) {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const value = JSON.parse(text); exact(value, ['schema', 'sourceReleaseSha256', 'buildSpec', 'artifacts']);
    const canonical = canonicalJson(value); if (text !== canonical && text !== `${canonical}\n`) fail('invalid', 'native release manifest is not canonical');
    if (value.schema !== 'apc-private-native-release.v1') fail('invalid', 'native release schema is invalid');
    sha(value.sourceReleaseSha256); if (canonicalJson(value.buildSpec) !== canonicalJson(spec)) fail('detached', 'native build specification differs');
    if (!Array.isArray(value.artifacts) || value.artifacts.length !== spec.artifacts.length) fail('invalid', 'native artifact list is invalid');
    return value;
  } catch (error) { if (error instanceof BrowserKernelPrivateInstalledNativeReleaseError) throw error; fail('invalid', 'native release manifest is invalid JSON'); }
}
function artifact(value, spec, libraryRoot) {
  const dependencyPaths = spec.sourceDependencies ?? [];
  exact(value, dependencyPaths.length === 0
    ? ['name', 'sourceSha256', 'bytes', 'sha256', 'libraries']
    : ['name', 'sourceSha256', 'sourceDependencies', 'bytes', 'sha256', 'libraries']);
  if (value.name !== spec.name || !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > MAX_FILE) fail('invalid', 'native artifact fields are invalid');
  sha(value.sourceSha256); sha(value.sha256);
  const sourceDependencies = dependencyPaths.length === 0 ? [] : (() => {
    if (!Array.isArray(value.sourceDependencies) || value.sourceDependencies.length !== dependencyPaths.length) {
      fail('invalid', 'native source dependency closure is invalid');
    }
    return value.sourceDependencies.map((entry, index) => {
      exact(entry, ['path', 'bytes', 'sha256']);
      if (entry.path !== dependencyPaths[index] || !Number.isSafeInteger(entry.bytes)
        || entry.bytes < 1 || entry.bytes > MAX_FILE) {
        fail('invalid', 'native source dependency closure is invalid');
      }
      return Object.freeze({ path: entry.path, bytes: entry.bytes, sha256: sha(entry.sha256) });
    });
  })();
  if (!Array.isArray(value.libraries) || value.libraries.length < 1 || value.libraries.length > MAX_LIBRARIES) fail('invalid', 'native library closure is invalid');
  let prior = '';
  const libraries = value.libraries.map(entry => {
    exact(entry, ['path', 'bytes', 'sha256']); const path = libraryPath(entry.path, libraryRoot);
    if (path <= prior || !Number.isSafeInteger(entry.bytes) || entry.bytes < 1 || entry.bytes > MAX_FILE) fail('invalid', 'native library closure is not ordered');
    prior = path; sha(entry.sha256); return Object.freeze({ path, bytes: entry.bytes, sha256: entry.sha256 });
  });
  const declared = { name: value.name, sourceSha256: value.sourceSha256,
    bytes: value.bytes, sha256: value.sha256, libraries };
  if (dependencyPaths.length !== 0) declared.sourceDependencies = Object.freeze(sourceDependencies);
  return Object.freeze(declared);
}

function selectedInstalledNativeSpec() {
  const sourceIdentity = readBrowserKernelPrivateInstalledProductSourceRelease();
  let selected;
  try {
    selected = selectBrowserKernelPrivateProductReleaseExpectations(Object.fromEntries([
      'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256', 'imageSha256',
    ].map(key => [key, sourceIdentity?.[key]])));
  } catch (error) {
    if (error?.code === 'browser_kernel_private_product_release_expectations_invalid') {
      fail('detached', 'installed source identity has an unknown or mixed release tuple');
    }
    throw error;
  }
  const expected = selected.expectations;
  if (!sourceIdentity || ['workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
    'imageSha256', 'capabilityProfileSha256', 'environmentProfileSha256']
    .some(key => sourceIdentity[key] !== expected[key])) {
    fail('detached', 'installed source identity differs from its exact release expectations');
  }
  return Object.freeze(selected.flavor === 'guardian'
    ? { sourceIdentity, spec: GUARDIAN_SPEC, architecture: 'arm64', libraryRoot: GUARDIAN_LIBRARY_ROOT }
    : { sourceIdentity, spec: SPEC, architecture: 'x64', libraryRoot: LEGACY_LIBRARY_ROOT });
}

/** Verify installed native package bytes before a fixed source wrapper requires either addon. */
export function readBrowserKernelPrivateInstalledNativeRelease(...arguments_) {
  if (arguments_.length !== 0) fail('invalid', 'native release accepts no arguments');
  if (process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch)) {
    fail('platform', 'native release platform is unsupported');
  }
  const selected = selectedInstalledNativeSpec();
  const { sourceIdentity, spec, architecture, libraryRoot } = selected;
  if (process.platform !== 'linux' || process.arch !== architecture || process.version !== spec.nodeVersion
    || process.versions.modules !== spec.nodeModuleAbi || process.versions.napi !== spec.napiVersion) {
    fail('platform', 'native release platform differs from fixed build specification');
  }
  return readNativeSet(MANIFEST, spec, libraryRoot, sourceIdentity, false);
}

// Called only by the fixed Linux service before spawning either executable.
// This verifies installed bytes under the trusted image premise; it does not
// authenticate a VM or prove the presently loaded process mapping.
export function readBrowserKernelPrivateInstalledBrokerBridgeNativeRelease(...arguments_) {
  if (arguments_.length !== 0) fail('invalid', 'broker bridge release accepts no arguments');
  if (process.platform !== 'linux' || process.arch !== 'arm64') fail('platform', 'broker bridge release requires Linux ARM64');
  const selected = selectedInstalledNativeSpec();
  if (selected.architecture !== 'arm64' || selected.spec !== GUARDIAN_SPEC) fail('detached', 'broker bridge differs from Guardian source flavor');
  return readNativeSet(`${NATIVE}/broker-bridge-release.json`, BRIDGE_SPEC,
    selected.libraryRoot, selected.sourceIdentity, true);
}

function readNativeSet(manifestPath, spec, libraryRoot, sourceIdentity, executable) {
  try {
    const roots = ancestors(libraryRoot), state = { files: new Map() };
    const manifest = readVerified(manifestPath, MAX_MANIFEST, null, state);
    let parsed;
    try { parsed = parse(manifest.bytes, spec); } finally { manifest.bytes.fill(0); }
    if (!sourceIdentity || parsed.sourceReleaseSha256 !== sourceIdentity.apcSourceReleaseSha256) fail('detached', 'native release differs from installed source identity');
    const artifacts = [];
    for (let index = 0; index < spec.artifacts.length; index += 1) {
      const artifactSpec = spec.artifacts[index], declared = artifact(parsed.artifacts[index], artifactSpec, libraryRoot);
      const source = readVerified(sourcePath(artifactSpec.sourcePath), MAX_FILE, { bytes: lstatSync(sourcePath(artifactSpec.sourcePath)).size, sha256: declared.sourceSha256 }, state);
      source.bytes.fill(0);
      for (const dependency of declared.sourceDependencies ?? []) {
        const checked = readVerified(sourcePath(dependency.path), MAX_FILE, dependency, state);
        checked.bytes.fill(0);
      }
      const output = readVerified(outputPath(artifactSpec.outputPath), MAX_FILE, declared, state); output.bytes.fill(0);
      if (executable && (output.stat.mode & 0o111) === 0) fail('unsafe', 'broker bridge artifact is not executable');
      const libraries = [];
      for (const library of declared.libraries) { const checked = readVerified(library.path, MAX_FILE, library, state); checked.bytes.fill(0); libraries.push(library); }
      artifacts.push(Object.freeze({ ...declared, libraries: Object.freeze(libraries) }));
    }
    assertAncestors(roots); assertFiles(state);
    return Object.freeze({ schema: parsed.schema, sourceReleaseSha256: parsed.sourceReleaseSha256, buildSpec: spec, artifacts: Object.freeze(artifacts) });
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledNativeReleaseError) throw error;
    fail('unavailable', 'native release files are unavailable');
  }
}
