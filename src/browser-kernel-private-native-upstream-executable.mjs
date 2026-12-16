// Source-build and fixed installed-file qualification. Neither branch attests
// a loaded OS image or grants request/effect authority.
import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, realpath, rmdir, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicalJson } from './canonical-json.mjs';
import { BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE } from './browser-kernel-native-request-profile.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import {
  assertBrowserKernelPrivateInstalledNativeUpstreamReleaseCurrent,
  isBrowserKernelPrivateInstalledNativeUpstreamRelease,
  readBrowserKernelPrivateInstalledNativeUpstreamRelease,
} from './browser-kernel-private-installed-native-upstream-release.mjs';

const OWNERS = new WeakMap();
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = resolve(ROOT, 'src/native/browser-kernel-upstream');
const WORK = resolve(ROOT, 'work');
const MAX_EXECUTABLE_BYTES = 64 * 1024 * 1024;
const SHA = /^[a-f0-9]{64}$/u;
const CODE = 'browser_kernel_native_upstream_executable_invalid';
const fail = () => { throw Object.assign(new Error('native upstream executable is not qualified and current'), { code: CODE }); };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const contained = (base, path) => { const part = relative(base, path); return part !== '' && !part.startsWith('..') && !isAbsolute(part); };
const sourceInputs = Object.freeze({
  helperSourceSha256: 'main.go', helperTestSha256: 'main_test.go',
  builderSha256: 'build.mjs', goModSha256: 'go.mod', goSumSha256: 'go.sum',
});

async function assertSourceCurrent(receipt) {
  for (const [key, file] of Object.entries(sourceInputs)) {
    if (receipt[key] !== sha(await regularBytes(resolve(SOURCE, file), 1024 * 1024))) fail();
  }
}

async function removeOwnedEntry(path, identity, directory = false) {
  if (!identity) return;
  let current;
  try { current = await lstat(path, { bigint: true }); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  // A replaced entry belongs to someone else, even inside our private parent.
  if (current.dev !== identity.dev || current.ino !== identity.ino || current.isSymbolicLink()) return;
  if (directory) await rmdir(path); else await unlink(path);
}

async function regularBytes(path, maxBytes) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile() || before.size < 1n || before.size > BigInt(maxBytes)) fail();
    const bytes = await file.readFile();
    const after = await file.stat({ bigint: true });
    if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size
      || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs
      || BigInt(bytes.length) !== before.size) fail();
    return bytes;
  } finally { await file.close(); }
}

async function privateDirectory(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) fail();
  const stat = await lstat(path);
  const real = await realpath(path);
  const work = await realpath(WORK);
  if (!stat.isDirectory() || stat.isSymbolicLink() || real !== resolve(path)
    || !contained(work, real) || (stat.mode & 0o077) !== 0) fail();
  return real;
}

/** Only the source owner calls this with its completed build artifact. No
 * application/site input selects these paths. It validates a recorded local
 * build against current source and creates a private immutable-by-contract
 * copy; this is not a cryptographic remote build attestation or protection
 * against a hostile host owner. Installed release qualification is separate. */
export async function createBrowserKernelSourceBuiltNativeUpstreamExecutable(input) {
  if (arguments.length !== 1) fail();
  const { binaryPath, buildReceiptPath, custodyDirectory } = snapshotBrowserKernelExactRecord(
    input, ['binaryPath', 'buildReceiptPath', 'custodyDirectory'], { fail, code: CODE, field: 'source helper build' },
  );
  for (const path of [binaryPath, buildReceiptPath]) if (typeof path !== 'string' || !isAbsolute(path)) fail();
  const custody = await privateDirectory(custodyDirectory);
  const receipt = JSON.parse((await regularBytes(buildReceiptPath, 1024 * 1024)).toString('utf8'));
  if (receipt.schema !== 'apc-browser-kernel-upstream-overlay-build.v1'
    || receipt.module !== 'golang.org/x/net@v0.59.0'
    || receipt.integrityVersion !== 2 || receipt.output !== binaryPath
    || receipt.goVersion !== `go version go1.26.5 ${process.platform}/${process.arch === 'x64' ? 'amd64' : process.arch}`
    || receipt.targetGOOS !== process.platform
    || receipt.targetGOARCH !== (process.arch === 'x64' ? 'amd64' : process.arch)
    || receipt.originalTransportSha256 !== '325985fcac0a5a08e125656424c86e84955caaf642d823e855a6e9651c6fa303'
    || receipt.patchedTransportSha256 !== '632822b353605edd853ee6680ddb9bd7fb0016fe29c8e43bd207676f064954cb'
    || receipt.goflags !== '' || receipt.gowork !== 'off' || receipt.gotoolchain !== 'local'
    || !SHA.test(receipt.outputSha256) || !SHA.test(receipt.goExecutableSha256)) fail();
  await assertSourceCurrent(receipt);
  if (!Array.isArray(receipt.commands) || !receipt.commands.some(item => item.argv?.[1] === 'build' && item.exitCode === 0)
    || !receipt.commands.some(item => item.argv?.[1] === 'vet' && item.exitCode === 0)
    || !receipt.commands.some(item => item.argv?.[1] === 'test' && item.exitCode === 0)
    || receipt.commands.some(item => item.exitCode !== 0)) fail();
  const bytes = await regularBytes(binaryPath, MAX_EXECUTABLE_BYTES);
  const directory = resolve(custody, `native-upstream-${randomUUID()}`);
  const path = resolve(directory, 'upstream');
  let directoryIdentity;
  let stat;
  try {
    if (sha(bytes) !== receipt.outputSha256) fail();
    await mkdir(directory, { mode: 0o700 });
    directoryIdentity = await lstat(directory, { bigint: true });
    const file = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o500);
    try {
      stat = await file.stat({ bigint: true });
      await file.writeFile(bytes);
      await file.chmod(0o500);
      await file.sync();
      stat = await file.stat({ bigint: true });
    } finally { await file.close(); }
    if (sha(await regularBytes(path, MAX_EXECUTABLE_BYTES)) !== receipt.outputSha256) fail();
    // Qualification must still describe the source at publication, not merely
    // the source before the asynchronous executable copy started.
    await assertSourceCurrent(receipt);
  } catch (error) {
    const cleanupErrors = [];
    try { await removeOwnedEntry(path, stat); } catch (cleanup) { cleanupErrors.push(cleanup); }
    try { await removeOwnedEntry(directory, directoryIdentity, true); } catch (cleanup) { cleanupErrors.push(cleanup); }
    if (cleanupErrors.length) {
      throw Object.assign(new AggregateError([error, ...cleanupErrors], 'native executable qualification failed with pending owned cleanup'),
        { code: CODE, cleanupPending: true });
    }
    throw error;
  } finally { bytes.fill(0); }
  const profile = Object.freeze({
    schema: 'apc-browser-kernel-source-built-native-upstream-profile.v1',
    transportProfile: BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE,
    executableSha256: receipt.outputSha256, goVersion: receipt.goVersion,
    goExecutableSha256: receipt.goExecutableSha256,
    source: Object.freeze(Object.fromEntries(Object.keys(sourceInputs).map(key => [key, receipt[key]]))),
    originalTransportSha256: receipt.originalTransportSha256,
    patchedTransportSha256: receipt.patchedTransportSha256,
    qualificationScope: 'source-built',
  });
  const owner = Object.freeze({ schema: 'apc-browser-kernel-private-native-upstream-executable.v1', browserAuthority: false });
  OWNERS.set(owner, { path, stat, sha256: receipt.outputSha256,
    profileSha256: sha(canonicalJson(profile)), profile, closed: false });
  return owner;
}

/** Fixed installed composition only: no caller-selected path, descriptor or
 * source-build receipt. The trusted deployment reader verifies the immutable
 * shared package. Revoking this flow owner must never unlink package bytes. */
export async function createBrowserKernelInstalledNativeUpstreamExecutable() {
  if (arguments.length !== 0) fail();
  const release = await readBrowserKernelPrivateInstalledNativeUpstreamRelease();
  if (!isBrowserKernelPrivateInstalledNativeUpstreamRelease(release)) fail();
  if (await assertBrowserKernelPrivateInstalledNativeUpstreamReleaseCurrent(release) !== true) fail();
  const profile = Object.freeze({
    schema: 'apc-browser-kernel-installed-native-upstream-profile.v1',
    transportProfile: BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE,
    executableSha256: release.binarySha256,
    binaryBytes: release.binaryBytes,
    releaseManifestSha256: release.manifestSha256,
    sourceReleaseSha256: release.sourceReleaseSha256,
    deploymentRecordSha256: release.deploymentRecordSha256,
    installedIdentity: release.installedIdentity,
    buildSpec: release.buildSpec,
    qualificationScope: 'installed-deployment-files',
  });
  const owner = Object.freeze({ schema: 'apc-browser-kernel-private-native-upstream-executable.v1', browserAuthority: false });
  OWNERS.set(owner, {
    path: release.binaryPath, sha256: release.binarySha256, installedRelease: release,
    profileSha256: sha(canonicalJson(profile)), profile, closed: false,
  });
  return owner;
}

export function isBrowserKernelPrivateNativeUpstreamExecutable(owner) {
  const state = OWNERS.get(owner);
  return state !== undefined && state.closed === false;
}

export async function readBrowserKernelPrivateNativeUpstreamExecutable(owner) {
  if (arguments.length !== 1) fail();
  const state = OWNERS.get(owner);
  if (!state || state.closed) fail();
  if (state.installedRelease) {
    if (await assertBrowserKernelPrivateInstalledNativeUpstreamReleaseCurrent(state.installedRelease) !== true
      || state.closed) fail();
    return Object.freeze({ path: state.path, sha256: state.sha256, profileSha256: state.profileSha256,
      qualificationScope: 'installed-deployment-files', profile: state.profile });
  }
  const stat = await lstat(state.path, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink() || stat.dev !== state.stat.dev || stat.ino !== state.stat.ino
    || stat.size !== state.stat.size || stat.mtimeNs !== state.stat.mtimeNs || stat.ctimeNs !== state.stat.ctimeNs
    || stat.mode !== state.stat.mode || sha(await regularBytes(state.path, MAX_EXECUTABLE_BYTES)) !== state.sha256) fail();
  if (state.closed) fail();
  return Object.freeze({ path: state.path, sha256: state.sha256, profileSha256: state.profileSha256,
    qualificationScope: 'source-built', profile: state.profile });
}

export async function destroyBrowserKernelPrivateNativeUpstreamExecutable(owner) {
  if (arguments.length !== 1) fail();
  const state = OWNERS.get(owner);
  if (!state) fail();
  if (state.retired) return;
  state.closed = true;
  if (state.installedRelease) {
    state.retired = true;
    return;
  }
  // Remove only this factory's private copy, never the retained original build
  // or its receipt. The caller must first settle every process using the owner.
  // Refusal is synchronous, but failed removal remains retryable by this exact
  // owner; a closed flag is not evidence that filesystem cleanup succeeded.
  if (!state.closing) {
    state.closing = (async () => {
      let stat;
      try { stat = await lstat(state.path, { bigint: true }); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      if (stat && stat.dev === state.stat.dev && stat.ino === state.stat.ino && !stat.isSymbolicLink()) await unlink(state.path);
      state.retired = true;
    })().finally(() => { state.closing = null; });
  }
  await state.closing;
}
