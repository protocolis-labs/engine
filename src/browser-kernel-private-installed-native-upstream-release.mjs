// Fixed package provenance for the Go upstream transport, never a N-API or
// loaded-mapping attestation. The owner must separately match installedIdentity
// to its admitted policy and revalidate immediately before each fixed-path spawn.
// Build settings are immutable package declarations; this reader does not
// independently rebuild the binary or inspect Go's embedded build information.
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import process from 'node:process';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { readBrowserKernelPrivateInstalledDeploymentRecord } from './browser-kernel-private-installed-deployment-record.mjs';
import { readBrowserKernelPrivateInstalledProductSourceRelease } from './browser-kernel-private-installed-product-source-release.mjs';
import { readBrowserKernelPrivateGuardianProductReleaseExpectations } from './browser-kernel-private-product-release-expectations.mjs';
import { browserKernelPrivateNativeUpstreamBuildSpec } from './browser-kernel-private-native-upstream-build-spec.mjs';

const ROOT = '/opt/apc/runtime';
const BINARY = `${ROOT}/native/upstream`;
const MANIFEST = `${ROOT}/native/upstream-release.json`;
const DIRECTORIES = Object.freeze(['/', '/opt', '/opt/apc', ROOT, `${ROOT}/native`,
  `${ROOT}/src`, `${ROOT}/src/native`, `${ROOT}/src/native/browser-kernel-upstream`]);
const MAX_MANIFEST = 32 * 1024;
const MAX_SOURCE = 4 * 1024 * 1024;
const MAX_BINARY = 64 * 1024 * 1024;
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0o400000);
const SHA256 = /^[a-f0-9]{64}$/u;
const RELEASES = new WeakMap();
const SPEC = browserKernelPrivateNativeUpstreamBuildSpec();
const IDENTITY_KEYS = Object.freeze(['workerImageSha256', 'browserBinarySha256', 'controllerSha256',
  'contractSha256', 'imageSha256', 'capabilityProfileSha256', 'environmentProfileSha256', 'apcBuildSha256']);
const SOURCE_IDENTITY_KEYS = Object.freeze([
  ...IDENTITY_KEYS.filter(key => key !== 'apcBuildSha256'), 'apcSourceReleaseSha256',
]);
const DEPLOYMENT_KEYS = Object.freeze(['schema', 'rootImageSha256', 'verityTreeSha256', 'rootHash',
  'apcSourceReleaseSha256', 'platform', 'architecture']);

export class BrowserKernelPrivateInstalledNativeUpstreamReleaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledNativeUpstreamReleaseError';
    this.code = code;
  }
}
function fail(suffix, message) {
  throw new BrowserKernelPrivateInstalledNativeUpstreamReleaseError(
    `browser_kernel_private_installed_native_upstream_release_${suffix}`, message);
}
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const equal = (a, b) => canonicalJson(a) === canonicalJson(b);
function exact(value, keys) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) fail('invalid', 'release record must be an inert exact object');
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) {
    fail('invalid', 'release record has an invalid field set');
  }
  for (const key of actual) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !Object.hasOwn(field, 'value') || !field.enumerable) fail('invalid', 'release record has an accessor');
  }
  return value;
}
function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail('invalid', 'release digest is invalid');
  return value;
}
function statSnapshot(stat, { directory = false, maximum = MAX_BINARY, executable = false } = {}) {
  if (!stat || !['uid', 'gid', 'mode', 'size', 'nlink', 'dev', 'ino'].every(key => Number.isSafeInteger(stat[key]))
    || stat.uid !== 0 || stat.gid !== 0 || stat.dev < 0 || stat.ino < 1 || stat.size < 0
    || !Number.isFinite(stat.mtimeMs) || !Number.isFinite(stat.ctimeMs)
    || typeof stat.isDirectory !== 'function' || typeof stat.isFile !== 'function'
    || typeof stat.isSymbolicLink !== 'function' || stat.isSymbolicLink()
    || (stat.mode & 0o7000) !== 0
    || (directory ? !stat.isDirectory() || (stat.mode & 0o022) !== 0
      : !stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > maximum
        || (stat.mode & 0o222) !== 0 || executable && (stat.mode & 0o100) === 0)) {
    fail('unsafe', 'release path is not a root-owned permission-checked regular file or directory');
  }
  return Object.freeze(Object.fromEntries(['dev', 'ino', 'uid', 'gid', 'mode', 'size', 'nlink', 'mtimeMs', 'ctimeMs']
    .map(key => [key, stat[key]])));
}
function assertPathsCurrent(paths) {
  for (const [path, item] of paths) {
    if (!equal(item.stat, statSnapshot(lstatSync(path), item.options))) fail('drift', 'release path changed during verification');
  }
}
function readVerified(path, maximum, expected, paths, executable = false) {
  const options = Object.freeze({ maximum, executable });
  const before = statSnapshot(lstatSync(path), options);
  if (expected && before.size !== expected.bytes) fail('detached', 'release file size differs from its manifest');
  const bytes = Buffer.alloc(before.size);
  let fd;
  let returned = false;
  try {
    fd = openSync(path, OPEN_FLAGS);
    if (!equal(before, statSnapshot(fstatSync(fd), options))) fail('drift', 'release descriptor differs from its path');
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      if (!Number.isSafeInteger(count) || count < 1 || count > bytes.length - offset) fail('drift', 'release read was incomplete');
      offset += count;
    }
    if (!equal(before, statSnapshot(fstatSync(fd), options))
      || !equal(before, statSnapshot(lstatSync(path), options))) fail('drift', 'release file changed during verification');
    if (expected && hash(bytes) !== expected.sha256) fail('detached', 'release file digest differs from its manifest');
    paths.set(path, Object.freeze({ options, stat: before }));
    returned = true;
    return bytes;
  } finally {
    if (!returned) bytes.fill(0);
    if (fd !== undefined) {
      try { closeSync(fd); } catch (error) { bytes.fill(0); throw error; }
    }
  }
}
function parsedManifest(bytes) {
  let value;
  try {
    // ignoreBOM:true leaves a BOM in the decoded string so JSON rejects it.
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    value = JSON.parse(text);
    exact(value, ['schema', 'sourceReleaseSha256', 'buildSpec', 'sources', 'artifact']);
    const canonical = canonicalJson(value);
    if (text !== canonical && text !== `${canonical}\n`) fail('invalid', 'release manifest is not canonical UTF-8 JSON');
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledNativeUpstreamReleaseError) throw error;
    fail('invalid', 'release manifest is not canonical UTF-8 JSON');
  }
  if (value.schema !== 'apc-private-native-upstream-release.v1') fail('invalid', 'release manifest schema is invalid');
  digest(value.sourceReleaseSha256);
  if (!equal(value.buildSpec, SPEC)) fail('detached', 'release build specification differs from the fixed recipe');
  if (!Array.isArray(value.sources) || value.sources.length !== SPEC.sourcePaths.length) fail('invalid', 'source dependency closure is invalid');
  const sources = value.sources.map((source, index) => {
    exact(source, ['path', 'bytes', 'sha256']);
    if (source.path !== SPEC.sourcePaths[index] || !Number.isSafeInteger(source.bytes)
      || source.bytes < 1 || source.bytes > MAX_SOURCE) fail('invalid', 'source dependency identity is invalid');
    return Object.freeze({ path: source.path, bytes: source.bytes, sha256: digest(source.sha256) });
  });
  exact(value.artifact, ['bytes', 'sha256']);
  if (!Number.isSafeInteger(value.artifact.bytes) || value.artifact.bytes < 64 || value.artifact.bytes > MAX_BINARY) {
    fail('invalid', 'upstream artifact size is invalid');
  }
  return Object.freeze({ sourceReleaseSha256: value.sourceReleaseSha256, sources: Object.freeze(sources),
    artifact: Object.freeze({ bytes: value.artifact.bytes, sha256: digest(value.artifact.sha256) }) });
}
function validateStaticArmElf(bytes) {
  if (bytes.length < 64 || bytes.readUInt32BE(0) !== 0x7f454c46 || bytes[4] !== 2 || bytes[5] !== 1
    || bytes[6] !== 1 || ![0, 3].includes(bytes[7]) || bytes[8] !== 0
    || bytes.readUInt16LE(16) !== 2 || bytes.readUInt16LE(18) !== 183 || bytes.readUInt32LE(20) !== 1
    || bytes.readUInt16LE(52) !== 64 || bytes.readUInt16LE(54) !== 56) {
    fail('detached', 'upstream artifact is not the fixed static ELF64 little-endian AArch64 executable');
  }
  const offset = bytes.readBigUInt64LE(32), count = bytes.readUInt16LE(56), entry = bytes.readBigUInt64LE(24);
  if (offset < 64n || count < 1 || count > 128 || offset + BigInt(count * 56) > BigInt(bytes.length)) {
    fail('detached', 'upstream ELF program table is invalid');
  }
  let executableEntry = false;
  for (let index = 0; index < count; index += 1) {
    const at = Number(offset) + index * 56;
    const type = bytes.readUInt32LE(at), flags = bytes.readUInt32LE(at + 4);
    const fileOffset = bytes.readBigUInt64LE(at + 8), address = bytes.readBigUInt64LE(at + 16);
    const fileSize = bytes.readBigUInt64LE(at + 32), memorySize = bytes.readBigUInt64LE(at + 40);
    if (type === 2 || type === 3 || fileOffset + fileSize > BigInt(bytes.length)
      || type === 1 && (memorySize < fileSize || address + memorySize > 0xffffffffffffffffn)) {
      fail('detached', 'upstream ELF is dynamic or has an invalid program segment');
    }
    if (type === 1 && (flags & 1) === 1 && entry >= address && entry < address + fileSize) executableEntry = true;
  }
  if (!executableEntry) fail('detached', 'upstream ELF entry is not in a file-backed executable load segment');
}
function deploymentIdentity() {
  const result = readBrowserKernelPrivateInstalledDeploymentRecord();
  exact(result, ['installedIdentity', 'deployment', 'deploymentRecordSha256']);
  exact(result.installedIdentity, IDENTITY_KEYS);
  exact(result.deployment, DEPLOYMENT_KEYS);
  for (const key of IDENTITY_KEYS) digest(result.installedIdentity[key]);
  for (const key of ['rootImageSha256', 'verityTreeSha256', 'rootHash', 'apcSourceReleaseSha256']) digest(result.deployment[key]);
  if (result.deployment.schema !== 'apc-browser-kernel-deployment.v1'
    || result.deployment.platform !== 'linux' || result.deployment.architecture !== 'arm64'
    || result.installedIdentity.apcBuildSha256 !== result.deployment.rootImageSha256
    || digest(result.deploymentRecordSha256) !== hash(canonicalJson(result.deployment))) {
    fail('detached', 'native release is detached from the fixed installed deployment');
  }
  return Object.freeze({ installedIdentity: Object.freeze({ ...result.installedIdentity }),
    deployment: Object.freeze({ ...result.deployment }), deploymentRecordSha256: result.deploymentRecordSha256 });
}
// Shared package checks are private and cannot select a root or mint runtime
// authority. Their expected source digest comes only from a fixed source owner.
function capturePackage(expectedSourceReleaseSha256) {
  const paths = new Map(DIRECTORIES.map(path => [path,
    Object.freeze({ options: Object.freeze({ directory: true }), stat: statSnapshot(lstatSync(path), { directory: true }) })]));
  const manifestBytes = readVerified(MANIFEST, MAX_MANIFEST, null, paths);
  const manifestSize = manifestBytes.length;
  let manifest, manifestSha256;
  try { manifest = parsedManifest(manifestBytes); manifestSha256 = hash(manifestBytes); } finally { manifestBytes.fill(0); }
  if (manifest.sourceReleaseSha256 !== expectedSourceReleaseSha256) {
    fail('detached', 'native manifest differs from the fixed source release');
  }
  for (const source of manifest.sources) {
    const bytes = readVerified(`${ROOT}/${source.path}`, MAX_SOURCE, source, paths);
    bytes.fill(0);
  }
  const binary = readVerified(BINARY, MAX_BINARY, manifest.artifact, paths, true);
  try { validateStaticArmElf(binary); } finally { binary.fill(0); }
  assertPathsCurrent(paths);
  return { paths, package: Object.freeze({ sourceReleaseSha256: manifest.sourceReleaseSha256, buildSpec: SPEC,
    binary: Object.freeze({ path: BINARY, bytes: manifest.artifact.bytes, sha256: manifest.artifact.sha256 }),
    manifest: Object.freeze({ path: MANIFEST, bytes: manifestSize, sha256: manifestSha256 }), sources: manifest.sources }) };
}
function requireArmLinux() {
  if (process.platform !== 'linux' || process.arch !== 'arm64') fail('platform', 'native upstream requires fixed Linux ARM64 package files');
}
function capture() {
  requireArmLinux();
  try {
    const deployment = deploymentIdentity();
    const captured = capturePackage(deployment.deployment.apcSourceReleaseSha256);
    // Re-running the fixed deployment reader also revalidates the full source
    // inventory after our own dependency reads. No caller DTO chooses a root.
    if (!equal(deployment, deploymentIdentity())) fail('drift', 'installed deployment changed during native verification');
    assertPathsCurrent(captured.paths);
    return { paths: captured.paths, release: Object.freeze({
      schema: 'apc-browser-kernel-installed-native-upstream-release.v1', qualificationScope: 'installed-deployment-files',
      binaryPath: BINARY, binarySha256: captured.package.binary.sha256, binaryBytes: captured.package.binary.bytes,
      manifestSha256: captured.package.manifest.sha256, sourceReleaseSha256: captured.package.sourceReleaseSha256,
      deploymentRecordSha256: deployment.deploymentRecordSha256, installedIdentity: deployment.installedIdentity, buildSpec: SPEC,
    }) };
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledNativeUpstreamReleaseError) throw error;
    fail('unavailable', 'fixed native upstream deployment files are unavailable');
  }
}

function guardianSourceIdentity() {
  const identity = exact(readBrowserKernelPrivateInstalledProductSourceRelease(), SOURCE_IDENTITY_KEYS);
  for (const key of SOURCE_IDENTITY_KEYS) digest(identity[key]);
  if (Object.entries(readBrowserKernelPrivateGuardianProductReleaseExpectations())
    .some(([key, value]) => identity[key] !== value)) fail('detached', 'native package requires the exact Guardian source identity');
  return Object.freeze({ ...identity });
}

/** Build-stage fixed-file inventory only. No deployment record, installed
 * identity, retained capability or runtime authority is produced. The same
 * manifest/dependency/ELF checks are reused, but no RELEASES brand is minted. */
export function readBrowserKernelFixedNativeUpstreamPackageInventory(...arguments_) {
  if (arguments_.length !== 0) fail('invalid', 'fixed native package inventory accepts no caller input');
  requireArmLinux();
  try {
    const sourceIdentity = guardianSourceIdentity();
    const captured = capturePackage(sourceIdentity.apcSourceReleaseSha256);
    if (!equal(sourceIdentity, guardianSourceIdentity())) fail('drift', 'fixed source release changed during package inventory');
    assertPathsCurrent(captured.paths);
    return Object.freeze({ schema: 'apc-browser-kernel-native-upstream-package-inventory.v1',
      qualificationScope: 'build-stage-fixed-package-files', sourceIdentity, ...captured.package,
      admissionAuthority: false, installedAuthority: false });
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledNativeUpstreamReleaseError) throw error;
    fail('unavailable', 'fixed native upstream package files are unavailable');
  }
}

export function readBrowserKernelPrivateInstalledNativeUpstreamRelease(...arguments_) {
  if (arguments_.length !== 0) fail('invalid', 'installed native upstream release accepts no caller input');
  const state = capture();
  RELEASES.set(state.release, state);
  return state.release;
}
export function isBrowserKernelPrivateInstalledNativeUpstreamRelease(value) {
  return RELEASES.has(value);
}
export function assertBrowserKernelPrivateInstalledNativeUpstreamReleaseCurrent(...arguments_) {
  if (arguments_.length !== 1 || !RELEASES.has(arguments_[0])) fail('invalid', 'a genuine retained installed upstream release is required');
  const release = arguments_[0], prior = RELEASES.get(release);
  try {
    const current = capture();
    if (!equal(prior.release, current.release) || prior.paths.size !== current.paths.size) fail('drift', 'installed native upstream release changed');
    for (const [path, item] of prior.paths) {
      if (!equal(item, current.paths.get(path))) fail('drift', 'installed native upstream path identity changed');
    }
    return true;
  } catch (error) {
    RELEASES.delete(release);
    throw error;
  }
}
