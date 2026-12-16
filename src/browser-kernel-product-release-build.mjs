// Build-time inventory, not installation, admission, or execution authority.
import { createHash } from 'node:crypto';
import { constants, closeSync, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from './canonical-json.mjs';
import {
  readBrowserKernelPrivateGuardianProductReleaseExpectations,
  readBrowserKernelPrivateProductReleaseExpectations,
} from './browser-kernel-private-product-release-expectations.mjs';
import {
  browserKernelPrivateGuardianNativeBuildSpec,
  browserKernelPrivateNativeBuildSpec,
  browserKernelPrivateBrokerBridgeNativeBuildSpec,
} from './browser-kernel-private-native-build-spec.mjs';
import { browserKernelPrivateNativeUpstreamBuildSpec } from './browser-kernel-private-native-upstream-build-spec.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
// Inert, fixed build recipes are the shared native source-membership contract.
// This includes declared C dependencies, never generated binaries or fixtures.
const LEGACY_NATIVE_FILES = Object.freeze(browserKernelPrivateNativeBuildSpec().artifacts
  .flatMap(artifact => [artifact.sourcePath, ...(artifact.sourceDependencies ?? [])]));
const EXTRA_FILES = Object.freeze([
  'package.json', 'package-lock.json',
  ...LEGACY_NATIVE_FILES,
  'research/experiments/exp11-reactive-safe-probing/controllers/common/core.mjs',
  'research/experiments/exp11-reactive-safe-probing/posthoc/controllers/proof-voi-equivalence/proof-voi-equivalence.mjs',
]);
// This is deliberately a Guardian-only source-release input. The legacy
// native artifact closure remains the two pre-existing peer addons.
const GUARDIAN_NATIVE_FILES = Object.freeze([...browserKernelPrivateGuardianNativeBuildSpec().artifacts
  .flatMap(artifact => [artifact.sourcePath, ...(artifact.sourceDependencies ?? [])])
  .filter(path => !LEGACY_NATIVE_FILES.includes(path)),
  ...browserKernelPrivateNativeUpstreamBuildSpec().sourcePaths,
  ...browserKernelPrivateBrokerBridgeNativeBuildSpec().artifacts.map(artifact => artifact.sourcePath)]);
const MAX_FILE_BYTES = 4 * 1_024 * 1_024;
const MAX_TOTAL_BYTES = 64 * 1_024 * 1_024;
const MAX_GUARDIAN_DIRECTORY_ENTRIES = 128;
const fingerprint = stat => [stat.dev, stat.ino, stat.size, stat.mode, stat.nlink, stat.uid, stat.mtimeNs, stat.ctimeNs].join(':');
const fail = () => { const error = new Error('product release build source is invalid or changed'); error.code = 'browser_kernel_product_release_build_invalid'; throw error; };

function guardianSourceInventory() {
  const directory = join(ROOT, 'src/native/browser-kernel-guardian');
  const before = lstatSync(directory, { bigint: true });
  if (!before.isDirectory() || before.isSymbolicLink()) fail();
  const entries = readdirSync(directory, { withFileTypes: true });
  if (entries.length < 1 || entries.length > MAX_GUARDIAN_DIRECTORY_ENTRIES) fail();
  const names = [];
  for (const entry of entries) {
    // This package has a flat, source-only native directory. Rejecting every
    // non-file entry prevents a nested or symlinked source from escaping the
    // source manifest's direct-open/recheck discipline.
    if (!entry.isFile() || entry.isSymbolicLink() || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*\.go$/u.test(entry.name)) fail();
    const stat = lstatSync(join(directory, entry.name), { bigint: true });
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n) fail();
    names.push(entry.name);
  }
  names.sort();
  return Object.freeze({ directory, fingerprint: fingerprint(before), names: Object.freeze(names),
    sources: Object.freeze(names.filter(name => !name.endsWith('_test.go')).map(name => `src/native/browser-kernel-guardian/${name}`)) });
}

function sourceFiles(guardian = guardianSourceInventory(), nativeFiles = []) {
  const entries = readdirSync(join(ROOT, 'src'), { withFileTypes: true });
  const sources = [];
  for (const entry of entries) {
    if (!entry.name.endsWith('.mjs')) continue;
    if (!entry.isFile() || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*\.mjs$/u.test(entry.name)) fail();
    sources.push(`src/${entry.name}`);
  }
  return [...sources, ...EXTRA_FILES, ...nativeFiles, ...guardian.sources].sort();
}

function upstreamSourceDirectory() {
  const stat = lstatSync(join(ROOT, 'src/native/browser-kernel-upstream'), { bigint: true });
  if (!stat.isDirectory() || stat.isSymbolicLink()) fail();
  return fingerprint(stat);
}

function createProductReleaseManifest(expectations, nativeFiles, includesUpstream = false) {
  const upstreamBefore = includesUpstream ? upstreamSourceDirectory() : null;
  const guardianBefore = guardianSourceInventory();
  const paths = sourceFiles(guardianBefore, nativeFiles);
  if (paths.length > 2_048 || paths.length < 5) fail();
  let totalBytes = 0;
  const files = [];
  const fingerprints = new Map();
  for (const path of paths) {
    const absolute = join(ROOT, path);
    const before = lstatSync(absolute, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > BigInt(MAX_FILE_BYTES)) fail();
    const fd = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const opened = fstatSync(fd, { bigint: true });
      if (fingerprint(before) !== fingerprint(opened)) fail();
      const length = Number(opened.size);
      totalBytes += length;
      if (totalBytes > MAX_TOTAL_BYTES) fail();
      const bytes = Buffer.alloc(length + 1);
      let received = 0;
      while (received < bytes.length) {
        const count = readSync(fd, bytes, received, bytes.length - received, received);
        if (count === 0) break;
        received += count;
      }
      if (received !== length || fingerprint(fstatSync(fd, { bigint: true })) !== fingerprint(opened)
        || fingerprint(lstatSync(absolute, { bigint: true })) !== fingerprint(opened)) fail();
      fingerprints.set(absolute, fingerprint(opened));
      files.push(Object.freeze({ path, bytes: length,
        sha256: createHash('sha256').update(bytes.subarray(0, length)).digest('hex') }));
    } finally { closeSync(fd); }
  }
  const guardianAfter = guardianSourceInventory();
  if (guardianBefore.fingerprint !== guardianAfter.fingerprint || canonicalJson(guardianBefore.names) !== canonicalJson(guardianAfter.names)
    || canonicalJson(paths) !== canonicalJson(sourceFiles(guardianAfter, nativeFiles))) fail();
  for (const [absolute, expected] of fingerprints) {
    if (fingerprint(lstatSync(absolute, { bigint: true })) !== expected) fail();
  }
  if (includesUpstream && upstreamSourceDirectory() !== upstreamBefore) fail();
  const sourceIdentity = Object.freeze({
    ...expectations,
    // This commits the package-source inventory only. It is not binary,
    // toolchain, image, installation, or loaded-byte attestation.
    apcSourceReleaseSha256: createHash('sha256').update('APC-BROWSER-KERNEL-PRODUCT-RELEASE-V1\0').update(canonicalJson(files)).digest('hex'),
  });
  return Object.freeze({ schema: 'apc-browser-kernel-product-source-release.v1', files: Object.freeze(files), sourceIdentity });
}

/** Deterministically inventory fixed legacy release inputs; never writes or installs. */
export function createBrowserKernelProductReleaseManifest() {
  if (arguments.length !== 0) fail();
  return createProductReleaseManifest(readBrowserKernelPrivateProductReleaseExpectations(), []);
}

/** Deterministically inventory fixed Guardian release inputs; never writes or installs. */
export function createBrowserKernelGuardianProductReleaseManifest() {
  if (arguments.length !== 0) fail();
  return createProductReleaseManifest(readBrowserKernelPrivateGuardianProductReleaseExpectations(), GUARDIAN_NATIVE_FILES, true);
}
