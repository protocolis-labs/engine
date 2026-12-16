import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const OBSERVATION_SCHEMA = 'apc-browser-kernel-guardian-root-profile.v1';
const TEARDOWN_SCHEMA = 'apc-browser-kernel-guardian-root-profile-teardown.v1';
const SHA256 = /^[a-f0-9]{64}$/u;
const UINT64 = /^[1-9][0-9]*$/u;
const UINT64_MAX = 18_446_744_073_709_551_615n;
const PROFILE_BYTES_MAX = 536_870_912;
const ENTRY_COUNT_MAX = 4096;
const IDENTITY_KEYS = Object.freeze(['device', 'inode']);
const OBSERVATION_KEYS = Object.freeze([
  'schema', 'profileIdentitySha256', 'rootDirectory', 'parentDirectory', 'profileDirectory',
  'rootMountReadOnly', 'profileMode', 'profileBytes', 'entryCount', 'regularFileCount',
  'directoryCount', 'symlinkCount', 'pointInTime',
]);
const TEARDOWN_KEYS = Object.freeze([
  'schema', 'profileIdentitySha256', 'rootDirectory', 'parentDirectory', 'profileDirectory',
  'originalPathAbsent', 'pointInTime',
]);

export class BrowserKernelGuardianRootProfileError extends Error {
  constructor() {
    super('browser kernel guardian root profile data is invalid');
    this.name = 'BrowserKernelGuardianRootProfileError';
    this.code = 'browser_kernel_guardian_root_profile_invalid';
  }
}

function fail() {
  throw new BrowserKernelGuardianRootProfileError();
}

function snapshotExact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(),
    code: 'browser_kernel_guardian_root_profile_invalid',
    field,
  });
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function nonzeroUint64(value) {
  if (typeof value !== 'string' || value.length > 20 || !UINT64.test(value)) fail();
  if (BigInt(value) > UINT64_MAX) fail();
  return value;
}

function count(value, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < 0 || value > maximum) fail();
  return value;
}

function identity(value, field) {
  const snapshot = snapshotExact(value, IDENTITY_KEYS, field);
  return Object.freeze({
    device: nonzeroUint64(snapshot.device),
    inode: nonzeroUint64(snapshot.inode),
  });
}

function sameIdentity(left, right) {
  return left.device === right.device && left.inode === right.inode;
}

/**
 * Validates a point-in-time, no-follow root-profile observation as inert data.
 * This establishes neither guest destruction nor browser/VM containment.
 */
export function validateBrowserKernelGuardianRootProfileObservation(value) {
  if (arguments.length !== 1) fail();
  const snapshot = snapshotExact(value, OBSERVATION_KEYS, 'guardian root profile observation');
  if (snapshot.schema !== OBSERVATION_SCHEMA
    || snapshot.rootMountReadOnly !== true
    || snapshot.profileMode !== 'tmpfs'
    || snapshot.pointInTime !== true) {
    fail();
  }
  const entryCount = count(snapshot.entryCount, ENTRY_COUNT_MAX);
  const regularFileCount = count(snapshot.regularFileCount, ENTRY_COUNT_MAX);
  const directoryCount = count(snapshot.directoryCount, ENTRY_COUNT_MAX);
  const symlinkCount = count(snapshot.symlinkCount, ENTRY_COUNT_MAX);
  if (regularFileCount + directoryCount + symlinkCount !== entryCount) fail();
  return Object.freeze({
    schema: OBSERVATION_SCHEMA,
    profileIdentitySha256: digest(snapshot.profileIdentitySha256),
    rootDirectory: identity(snapshot.rootDirectory, 'guardian root profile root directory'),
    parentDirectory: identity(snapshot.parentDirectory, 'guardian root profile parent directory'),
    profileDirectory: identity(snapshot.profileDirectory, 'guardian root profile directory'),
    rootMountReadOnly: true,
    profileMode: 'tmpfs',
    profileBytes: count(snapshot.profileBytes, PROFILE_BYTES_MAX),
    entryCount,
    regularFileCount,
    directoryCount,
    symlinkCount,
    pointInTime: true,
  });
}

/**
 * Validates a teardown point-in-time observation and binds it to its prior
 * root-profile observation. It proves only the original pathname is absent.
 */
export function validateBrowserKernelGuardianRootProfileTeardown(value, observation) {
  if (arguments.length !== 2) fail();
  const previous = validateBrowserKernelGuardianRootProfileObservation(observation);
  const snapshot = snapshotExact(value, TEARDOWN_KEYS, 'guardian root profile teardown');
  if (snapshot.schema !== TEARDOWN_SCHEMA
    || snapshot.originalPathAbsent !== true
    || snapshot.pointInTime !== true) {
    fail();
  }
  const teardown = Object.freeze({
    schema: TEARDOWN_SCHEMA,
    profileIdentitySha256: digest(snapshot.profileIdentitySha256),
    rootDirectory: identity(snapshot.rootDirectory, 'guardian root profile teardown root directory'),
    parentDirectory: identity(snapshot.parentDirectory, 'guardian root profile teardown parent directory'),
    profileDirectory: identity(snapshot.profileDirectory, 'guardian root profile teardown directory'),
    originalPathAbsent: true,
    pointInTime: true,
  });
  if (teardown.profileIdentitySha256 !== previous.profileIdentitySha256
    || !sameIdentity(teardown.rootDirectory, previous.rootDirectory)
    || !sameIdentity(teardown.parentDirectory, previous.parentDirectory)
    || !sameIdentity(teardown.profileDirectory, previous.profileDirectory)) {
    fail();
  }
  return teardown;
}
