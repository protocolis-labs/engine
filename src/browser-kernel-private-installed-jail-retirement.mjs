// Fixed Guardian-only filesystem-retirement wrapper. It neither accepts a
// native module/path from a caller nor claims process, browser, or authority
// quiescence; its receipt is limited to the native filesystem operation.
import { createRequire } from 'node:module';
import process from 'node:process';

import {
  browserKernelPrivateGuardianNativeBuildSpec,
} from './browser-kernel-private-native-build-spec.mjs';
import {
  readBrowserKernelPrivateInstalledNativeRelease,
} from './browser-kernel-private-installed-native-release.mjs';

const require = createRequire(import.meta.url);
const ADDON_PATH = '/opt/apc/runtime/native/jail-retirement.node';
// Match the native addon's bounded UUID-component validator exactly, including
// accepted UUID versions 1 through 8.
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const SPEC = browserKernelPrivateGuardianNativeBuildSpec();
const EXPECTED_ARTIFACT = SPEC.artifacts.find(item => item.name === 'jail-retirement');
// An opaque handle whose rollback close reported an error cannot be safely
// replayed. Retaining it here blocks further anchors in this process instead
// of dropping the only descriptor capable of its eventual process teardown.
let unresolvedRollbackQuarantine = null;
const RECEIPT_KEYS = Object.freeze([
  'schema', 'entriesValidated', 'directoriesRemoved', 'regularFilesRemoved',
  'charDevicesRemoved', 'socketsRemoved', 'totalRegularBytes', 'rootRemoved',
  'fileSystemRetiredOnly', 'productQuiescenceProved',
]);

function fail(suffix, message) {
  const error = new Error(message);
  error.code = `browser_kernel_private_installed_jail_retirement_${suffix}`;
  throw error;
}

function ownData(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('invalid', `${field} is malformed`);
  }
  const actual = Reflect.ownKeys(value);
  if (actual.some(key => typeof key !== 'string')) {
    fail('invalid', `${field} has an invalid key`);
  }
  actual.sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail('invalid', `${field} has an invalid shape`);
  }
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || !descriptor.enumerable) {
      fail('invalid', `${field} has an accessor`);
    }
  }
  return value;
}

function platform() {
  if (process.platform !== 'linux' || process.arch !== 'arm64'
    || process.getuid?.() !== 0 || process.getgid?.() !== 0) {
    fail('platform', 'Guardian jail retirement requires Linux ARM64 root');
  }
}

function expectedArtifact() {
  if (!EXPECTED_ARTIFACT || EXPECTED_ARTIFACT.sourcePath !== 'src/native/browser-kernel-jail-retirement.c'
    || EXPECTED_ARTIFACT.outputPath !== 'native/jail-retirement.node'
    || EXPECTED_ARTIFACT.moduleName !== 'apc_jail_retirement') {
    fail('detached', 'Guardian jail-retirement artifact specification is detached');
  }
  return EXPECTED_ARTIFACT;
}

function release(reference = null) {
  const value = readBrowserKernelPrivateInstalledNativeRelease();
  ownData(value, ['schema', 'sourceReleaseSha256', 'buildSpec', 'artifacts'], 'native release');
  if (value.schema !== 'apc-private-native-release.v1' || typeof value.sourceReleaseSha256 !== 'string'
    || !SHA256.test(value.sourceReleaseSha256) || value.buildSpec !== SPEC
    || !Array.isArray(value.artifacts) || value.artifacts.length !== SPEC.artifacts.length) {
    fail('detached', 'Guardian native release is detached');
  }
  expectedArtifact();
  for (let index = 0; index < SPEC.artifacts.length; index += 1) {
    const spec = SPEC.artifacts[index], dependencyPaths = spec.sourceDependencies ?? [];
    const artifact = ownData(value.artifacts[index], dependencyPaths.length === 0
      ? ['name', 'sourceSha256', 'bytes', 'sha256', 'libraries']
      : ['name', 'sourceSha256', 'sourceDependencies', 'bytes', 'sha256', 'libraries'], 'native release artifact');
    if (artifact.name !== SPEC.artifacts[index].name || typeof artifact.sourceSha256 !== 'string'
      || !SHA256.test(artifact.sourceSha256) || typeof artifact.sha256 !== 'string'
      || !SHA256.test(artifact.sha256) || !Number.isSafeInteger(artifact.bytes)
      || artifact.bytes < 1 || !Array.isArray(artifact.libraries)) {
      fail('detached', 'Guardian native artifact list is detached');
    }
    if (dependencyPaths.length !== 0) {
      if (!Array.isArray(artifact.sourceDependencies) || artifact.sourceDependencies.length !== dependencyPaths.length) {
        fail('detached', 'Guardian native source dependency closure is detached');
      }
      for (const [dependencyIndex, dependency] of artifact.sourceDependencies.entries()) {
        ownData(dependency, ['path', 'bytes', 'sha256'], 'native source dependency');
        if (dependency.path !== dependencyPaths[dependencyIndex] || !Number.isSafeInteger(dependency.bytes)
          || dependency.bytes < 1 || typeof dependency.sha256 !== 'string' || !SHA256.test(dependency.sha256)) {
          fail('detached', 'Guardian native source dependency closure is detached');
        }
      }
    }
  }
  if (reference !== null && value.sourceReleaseSha256 !== reference) {
    fail('drift', 'Guardian native source release changed during jail retirement');
  }
  return value.sourceReleaseSha256;
}

function addon() {
  let value;
  try { value = require(ADDON_PATH); } catch { fail('unavailable', 'fixed Guardian jail-retirement addon is unavailable'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('invalid', 'jail retirement addon is malformed');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.some(key => typeof key !== 'string')) {
    fail('invalid', 'jail retirement addon has an invalid key');
  }
  keys.sort();
  if (keys.length !== 3 || keys.some((key, index) => key !== ['close', 'retain', 'retire'][index])) {
    fail('invalid', 'jail retirement addon has an invalid shape');
  }
  for (const method of ['retain', 'retire', 'close']) {
    const descriptor = Object.getOwnPropertyDescriptor(value, method);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || typeof descriptor.value !== 'function') {
      fail('invalid', 'jail retirement addon method is invalid');
    }
  }
  return value;
}

function receipt(value) {
  ownData(value, RECEIPT_KEYS, 'jail retirement receipt');
  for (const key of RECEIPT_KEYS.slice(1, 7)) {
    if (!Number.isSafeInteger(value[key]) || value[key] < 0) {
      fail('invalid', 'jail retirement receipt count is invalid');
    }
  }
  if (value.schema !== 'apc-guardian-jail-retirement.v1' || value.rootRemoved !== true
    || value.fileSystemRetiredOnly !== true || value.productQuiescenceProved !== false) {
    fail('invalid', 'jail retirement receipt makes an invalid claim');
  }
  return Object.freeze({ ...value });
}

function assertNoUnresolvedRollback() {
  if (unresolvedRollbackQuarantine !== null) {
    fail('quarantined', 'a prior jail-retirement rollback has an unresolved native close');
  }
}

function wrapper(nativeAddon, handle, sourceReleaseSha256) {
  const state = { addon: nativeAddon, handle, sourceReleaseSha256, phase: 'active' };
  const current = () => release(state.sourceReleaseSha256);
  const assertRetireActive = () => {
    if (state.phase !== 'active' || state.handle === null) {
      fail('terminal', 'jail-retirement anchor is terminal');
    }
  };
  const retire = (...arguments_) => {
    if (arguments_.length !== 0) fail('invalid', 'retire accepts no arguments');
    assertRetireActive();
    state.phase = 'retiring';
    try {
      current();
      const value = state.addon.retire(state.handle);
      // The native mutation has committed its descriptor closure. Do not call
      // native close again if the post-mutation provenance reread fails.
      state.handle = null;
      state.phase = 'retired';
      current();
      return receipt(value);
    } catch (error) {
      if (state.phase !== 'retired') state.phase = 'retire_failed';
      throw error;
    }
  };
  const close = (...arguments_) => {
    if (arguments_.length !== 0) fail('invalid', 'close accepts no arguments');
    // A recovered staging owner may close repeatedly after the first native
    // close, including when that call's post-close release reread reported
    // drift. Never issue a second native close for the same opaque handle.
    // Successful retirement closes the native descriptor itself. Its wrapper
    // is also a recovery-safe no-op, including if the post-retirement
    // provenance reread was what surfaced the original error.
    if (state.phase === 'closed' || state.phase === 'retired') return true;
    if (!['active', 'retire_failed', 'close_retry'].includes(state.phase) || state.handle === null) {
      fail('terminal', 'jail-retirement anchor is terminal');
    }
    state.phase = 'closing';
    let closeInvoked = false;
    try {
      current();
      closeInvoked = true;
      state.addon.close(state.handle);
      // Publish the terminal state before rechecking provenance: the fixed
      // native close is irreversible and later recovery must be idempotent.
      state.handle = null;
      state.phase = 'closed';
      current();
      return true;
    } catch (error) {
      // A native close exception is ambiguous: never repeat an operation that
      // might already have released the opaque descriptor. A provenance read
      // failure before native invocation is safe to retry; one after a
      // successful native close remains idempotently closed above.
      if (state.phase === 'closing') state.phase = closeInvoked ? 'close_failed' : 'close_retry';
      throw error;
    }
  };
  return Object.freeze({ retire, close });
}

/** Create a fixed installed Guardian filesystem-retirement anchor. */
export function createBrowserKernelPrivateInstalledJailRetirementAnchor(...arguments_) {
  assertNoUnresolvedRollback();
  if (arguments_.length !== 2 || !Number.isSafeInteger(arguments_[0]) || arguments_[0] < 0
    || typeof arguments_[1] !== 'string' || !UUID.test(arguments_[1])) {
    fail('invalid', 'jail-retirement anchor requires one primitive directory FD and UUID');
  }
  platform();
  const sourceReleaseSha256 = release();
  const nativeAddon = addon();
  release(sourceReleaseSha256);
  let handle = null;
  try {
    release(sourceReleaseSha256);
    handle = nativeAddon.retain(arguments_[0], arguments_[1]);
    release(sourceReleaseSha256);
    return wrapper(nativeAddon, handle, sourceReleaseSha256);
  } catch (error) {
    if (handle !== null) {
      try {
        nativeAddon.close(handle);
      } catch {
        // `close` may have performed an irreversible mutation before it
        // reported failure. Keep this exact opaque handle private and refuse
        // all subsequent creation rather than losing it or issuing a second
        // native close. There is intentionally no public recovery/mint API.
        unresolvedRollbackQuarantine = Object.freeze({ nativeAddon, handle, sourceReleaseSha256 });
      }
    }
    throw error;
  }
}
