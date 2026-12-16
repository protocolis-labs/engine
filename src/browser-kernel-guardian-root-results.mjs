import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import {
  browserKernelGuardianRootIdentityDigest,
  validateBrowserKernelGuardianRootIdentity,
} from './browser-kernel-guardian-root-identity.mjs';
import { validateBrowserKernelGuardianRootCensus } from './browser-kernel-guardian-root-census.mjs';
import {
  validateBrowserKernelGuardianRootProfileObservation,
  validateBrowserKernelGuardianRootProfileTeardown,
} from './browser-kernel-guardian-root-profile.mjs';
import {
  validateBrowserKernelGuardianRootObservation,
  validateBrowserKernelGuardianRootScratchLeaseTeardown,
} from './browser-kernel-guardian-root-observation.mjs';
import { validateBrowserKernelGuardianResourcePolicy } from './browser-kernel-guardian-resource-policy.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UINT64 = /^(?:0|[1-9][0-9]*)$/u;
const UINT64_MAX = 18_446_744_073_709_551_615n;
const PID_MAX = 2_147_483_647;

const INITIALIZED_KEYS = Object.freeze([
  'kind', 'schema', 'worker', 'browserLaunchNotAwaited', 'outerBindingRequired',
  'rootIdentity', 'rootIdentitySha256',
]);
const POSTLAUNCH_KEYS = Object.freeze([
  'kind', 'schema', 'census', 'rootProfileFacts', 'outerBindingRequired',
  'rootIdentitySha256',
]);
const TEARDOWN_KEYS = Object.freeze([
  'kind', 'schema', 'rootProfileFacts', 'priorCensusSha256', 'browserWaited',
  'browserLeafEmpty', 'shimWriteClosed', 'browserExitCode', 'browserSignal',
  'workerWaited', 'adoptedChildrenReaped', 'outerTeardownComplete',
  'outerBindingRequired', 'rootIdentitySha256',
]);
const WORKER_KEYS = Object.freeze(['pid', 'startTicks', 'parent']);

export class BrowserKernelGuardianRootResultSequenceError extends Error {
  constructor() {
    super('browser kernel guardian root result sequence is invalid');
    this.name = 'BrowserKernelGuardianRootResultSequenceError';
    this.code = 'browser_kernel_guardian_root_result_sequence_invalid';
  }
}

function fail() {
  throw new BrowserKernelGuardianRootResultSequenceError();
}

function snapshotExact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(),
    code: 'browser_kernel_guardian_root_result_sequence_invalid',
    field,
  });
}

function versionedResult(value, schemaPrefix, keys, additions = Object.freeze({})) {
  const snapshot = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_guardian_root_result_sequence_invalid', field: 'guardian versioned result',
  });
  const schema = snapshot?.schema;
  if (typeof schema !== 'string') fail();
  const version = Number(/^.+\.v([0-9]+)$/u.exec(schema)?.[1]);
  if (!Number.isSafeInteger(version) || schema !== `${schemaPrefix}.v${version}`
    || !Object.hasOwn(additions, version) && version !== 2) fail();
  return snapshotExact(snapshot, additions[version] === undefined ? keys : [...keys, ...additions[version]],
    'guardian versioned result');
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function uint64(value, { nonzero = false } = {}) {
  if (typeof value !== 'string' || value.length > 20 || !UINT64.test(value)) fail();
  let parsed;
  try { parsed = BigInt(value); } catch { fail(); }
  if (parsed > UINT64_MAX || nonzero && parsed === 0n) fail();
  return value;
}

function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0)
    || value < minimum || value > maximum) fail();
  return value;
}

function workerIdentity(value) {
  const worker = snapshotExact(value, WORKER_KEYS, 'guardian initialized worker');
  return Object.freeze({
    pid: integer(worker.pid, 2, PID_MAX),
    startTicks: uint64(worker.startTicks, { nonzero: true }),
    // This is only the root-owned worker's parent at birth. It is deliberately
    // not treated as Chromium/browser-parent evidence.
    parent: integer(worker.parent, 1, PID_MAX),
  });
}

function validChildExit(exitCode, signal) {
  integer(exitCode, 0, 255);
  integer(signal, 0, 64);
  if (exitCode !== 0 && signal !== 0) fail();
  return Object.freeze({ exitCode, signal });
}

function initializedResult(value) {
  const snapshot = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_guardian_root_result_sequence_invalid', field: 'guardian initialized result',
  });
  const version = snapshot?.schema === 'apc-browser-kernel-guardian-initialized.v3' ? 3
    : snapshot?.schema === 'apc-browser-kernel-guardian-initialized.v2' ? 2 : 0;
  if (version === 0) fail();
  const result = snapshotExact(snapshot, version === 3
    ? [...INITIALIZED_KEYS, 'guestResourcePolicy'] : INITIALIZED_KEYS, 'guardian initialized result');
  if (result.kind !== 'initialized'
    || result.schema !== `apc-browser-kernel-guardian-initialized.v${version}`
    || result.browserLaunchNotAwaited !== true
    || result.outerBindingRequired !== true) {
    fail();
  }
  const rootIdentity = validateBrowserKernelGuardianRootIdentity(result.rootIdentity);
  const rootIdentitySha256 = digest(result.rootIdentitySha256);
  if (browserKernelGuardianRootIdentityDigest(rootIdentity) !== rootIdentitySha256) fail();
  return Object.freeze({
    kind: 'initialized',
    schema: result.schema,
    worker: workerIdentity(result.worker),
    browserLaunchNotAwaited: true,
    outerBindingRequired: true,
    rootIdentity,
    rootIdentitySha256,
    ...(version === 3 ? { guestResourcePolicy: validateBrowserKernelGuardianResourcePolicy(result.guestResourcePolicy) } : {}),
    candidateOnly: true,
    grantsAuthority: false,
  });
}

function postlaunchResult(value, initialized) {
  const { rootIdentitySha256 } = initialized;
  const result = versionedResult(value, 'apc-browser-kernel-guardian-postlaunch', POSTLAUNCH_KEYS, Object.freeze({
    3: Object.freeze(['rootObservation']), 4: Object.freeze(['rootObservation']),
    5: Object.freeze(['rootObservation']), 6: Object.freeze(['rootObservation']),
  }));
  const version = Number(/\.v([0-9]+)$/u.exec(result.schema)?.[1]);
  if (result.kind !== 'postlaunch'
    || result.outerBindingRequired !== true
    || digest(result.rootIdentitySha256) !== rootIdentitySha256
    || initialized.schema === 'apc-browser-kernel-guardian-initialized.v3' && ![4, 5, 6].includes(version)
    || [4, 5, 6].includes(version) && initialized.schema !== 'apc-browser-kernel-guardian-initialized.v3') {
    fail();
  }
  if (version >= 3 && result.rootObservation?.schema
    !== `apc-browser-kernel-guardian-root-observation.v${version - 2}`) fail();
  return Object.freeze({
    kind: 'postlaunch',
    schema: result.schema,
    census: validateBrowserKernelGuardianRootCensus(result.census),
    rootProfileFacts: validateBrowserKernelGuardianRootProfileObservation(result.rootProfileFacts),
    ...(version >= 3 ? { rootObservation: validateBrowserKernelGuardianRootObservation(
      result.rootObservation, version === 6
        ? { census: result.census, rootProfileFacts: result.rootProfileFacts, worker: initialized.worker,
          guestResourcePolicy: initialized.guestResourcePolicy,
          proxyPort: initialized.rootIdentity.transport.proxyPort }
        : version === 5
        ? { census: result.census, rootProfileFacts: result.rootProfileFacts, worker: initialized.worker,
          guestResourcePolicy: initialized.guestResourcePolicy,
          proxyPort: initialized.rootIdentity.transport.proxyPort }
        : version === 4
          ? { census: result.census, rootProfileFacts: result.rootProfileFacts, worker: initialized.worker,
            guestResourcePolicy: initialized.guestResourcePolicy }
        : { census: result.census, rootProfileFacts: result.rootProfileFacts, worker: initialized.worker },
    ) } : {}),
    outerBindingRequired: true,
    rootIdentitySha256,
    candidateOnly: true,
    grantsAuthority: false,
  });
}

function teardownResult(value, priorPostlaunch, rootIdentitySha256) {
  const result = versionedResult(value, 'apc-browser-kernel-guardian-browser-settlement', TEARDOWN_KEYS, Object.freeze({
    3: Object.freeze(['rootScratchLease']), 4: Object.freeze(['rootScratchLease']),
    5: Object.freeze(['rootScratchLease']), 6: Object.freeze(['rootScratchLease']),
  }));
  const version = priorPostlaunch.schema.endsWith('.v6') ? 'v6'
    : priorPostlaunch.schema.endsWith('.v5') ? 'v5'
    : priorPostlaunch.schema.endsWith('.v4') ? 'v4'
    : priorPostlaunch.schema.endsWith('.v3') ? 'v3' : 'v2';
  if (result.kind !== 'guest_teardown'
    || result.schema !== `apc-browser-kernel-guardian-browser-settlement.${version}`
    || result.outerBindingRequired !== true
    || result.browserWaited !== true
    || result.browserLeafEmpty !== true
    || result.shimWriteClosed !== true
    || result.workerWaited !== false
    || result.adoptedChildrenReaped !== false
    || result.outerTeardownComplete !== false
    || digest(result.rootIdentitySha256) !== rootIdentitySha256
    || digest(result.priorCensusSha256) !== priorPostlaunch.census.snapshotSha256) {
    fail();
  }
  const exit = validChildExit(result.browserExitCode, result.browserSignal);
  return Object.freeze({
    kind: 'guest_teardown',
    schema: result.schema,
    rootProfileFacts: validateBrowserKernelGuardianRootProfileTeardown(
      result.rootProfileFacts,
      priorPostlaunch.rootProfileFacts,
    ),
    ...(version === 'v3' || version === 'v4' || version === 'v5' || version === 'v6' ? { rootScratchLease: validateBrowserKernelGuardianRootScratchLeaseTeardown(
      result.rootScratchLease, priorPostlaunch.rootObservation.postlaunch.scratchLease,
    ) } : {}),
    priorCensusSha256: priorPostlaunch.census.snapshotSha256,
    browserWaited: true,
    browserLeafEmpty: true,
    shimWriteClosed: true,
    browserExitCode: exit.exitCode,
    browserSignal: exit.signal,
    workerWaited: false,
    adoptedChildrenReaped: false,
    outerTeardownComplete: false,
    outerBindingRequired: true,
    rootIdentitySha256,
    candidateOnly: true,
    grantsAuthority: false,
  });
}

/**
 * Normalizes Guardian results in their only valid order. Historical v2 remains
 * decodable; v3 adds root-collected browser/lease facts, v4 joins the
 * initialized resource policy to guest-resource observations, v5 joins
 * endpoint candidates, and current v6 also joins sandbox candidates. Neither
 * version is independent containment or outer-VM proof.
 */
export function createBrowserKernelGuardianRootResultSequence() {
  if (arguments.length !== 0) fail();
  let state = 'new';
  let initialized = null;
  let postlaunch = null;

  const retire = () => {
    initialized = null;
    postlaunch = null;
    state = 'retired';
  };
  const transition = (expected, next, action) => {
    if (state !== expected) {
      retire();
      fail();
    }
    try {
      const result = action();
      state = next;
      return result;
    } catch (error) {
      retire();
      if (error instanceof BrowserKernelGuardianRootResultSequenceError) throw error;
      fail();
    }
  };

  function initialize(result) {
    if (arguments.length !== 1) {
      retire();
      fail();
    }
    return transition('new', 'initialized', () => {
      initialized = initializedResult(result);
      return initialized;
    });
  }

  function observePostlaunch(result) {
    if (arguments.length !== 1) {
      retire();
      fail();
    }
    return transition('initialized', 'postlaunch', () => {
      postlaunch = postlaunchResult(result, initialized);
      return postlaunch;
    });
  }

  function observeTeardown(result) {
    if (arguments.length !== 1) {
      retire();
      fail();
    }
    return transition('postlaunch', 'teardown', () => teardownResult(
      result,
      postlaunch,
      initialized.rootIdentitySha256,
    ));
  }

  function close() {
    if (arguments.length !== 0) {
      retire();
      fail();
    }
    if (state === 'retired' || state === 'closed') return true;
    initialized = null;
    postlaunch = null;
    state = 'closed';
    return true;
  }

  return Object.freeze({
    initialize: Object.freeze(initialize),
    observePostlaunch: Object.freeze(observePostlaunch),
    observeTeardown: Object.freeze(observeTeardown),
    close: Object.freeze(close),
  });
}
