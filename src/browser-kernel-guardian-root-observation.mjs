import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelGuardianRootCensus } from './browser-kernel-guardian-root-census.mjs';
import { validateBrowserKernelGuardianRootProfileObservation } from './browser-kernel-guardian-root-profile.mjs';
import { validateBrowserKernelGuardianResourcePolicy } from './browser-kernel-guardian-resource-policy.mjs';
import { validateBrowserKernelGuardianGuestEndpoints } from './browser-kernel-guardian-guest-endpoints.mjs';
import { validateBrowserKernelGuardianGuestSandbox } from './browser-kernel-guardian-guest-sandbox.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UINT64 = /^(?:0|[1-9][0-9]*)$/u;
const UINT64_MAX = 18_446_744_073_709_551_615n;
const PID_MAX = 2_147_483_647;
const SCRATCH_KEYS = Object.freeze([
  'schema', 'pathSha256', 'directory', 'uid', 'gid', 'mode', 'state', 'pointInTime',
]);
const GUEST_RESOURCE_KEYS = Object.freeze([
  'schema', 'policy', 'cgroup', 'pageBytes', 'memoryMaxBytes', 'memorySwapMaxBytes',
  'tasksMax', 'memoryCurrentBytes', 'tasksCurrent', 'pointInTime',
]);

export class BrowserKernelGuardianRootObservationError extends Error {
  constructor() {
    super('browser kernel guardian root observation is invalid');
    this.name = 'BrowserKernelGuardianRootObservationError';
    this.code = 'browser_kernel_guardian_root_observation_invalid';
  }
}

function fail() { throw new BrowserKernelGuardianRootObservationError(); }

function exact(value, keys) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_root_observation_invalid',
    field: 'guardian root observation',
  });
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function uint64(value, nonzero = false) {
  if (typeof value !== 'string' || value.length > 20 || !UINT64.test(value)
    || BigInt(value) > UINT64_MAX || nonzero && value === '0') fail();
  return value;
}

function pid(value, minimum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0)
    || value < minimum || value > PID_MAX) fail();
  return value;
}

function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0)
    || value < minimum || value > maximum) fail();
  return value;
}

function processIdentity(value) {
  const item = exact(value, ['pid', 'startTicks', 'parent']);
  return Object.freeze({
    pid: pid(item.pid, 2), startTicks: uint64(item.startTicks, true), parent: pid(item.parent, 1),
  });
}

function objectIdentity(value) {
  const item = exact(value, ['device', 'inode']);
  return Object.freeze({ device: uint64(item.device, true), inode: uint64(item.inode, true) });
}

function sameProcess(left, right) {
  return left.pid === right.pid && left.startTicks === right.startTicks && left.parent === right.parent;
}

function sameObject(left, right) { return left.device === right.device && left.inode === right.inode; }

function scratchLease(value, state) {
  const item = exact(value, SCRATCH_KEYS);
  const mode = state === 'active' ? 0o1733 : 0o711;
  if (item.schema !== 'apc-browser-kernel-guardian-scratch-lease.v1'
    || item.uid !== 0 || item.gid !== 0 || item.mode !== mode
    || item.state !== state || item.pointInTime !== true) fail();
  return Object.freeze({
    schema: item.schema, pathSha256: digest(item.pathSha256), directory: objectIdentity(item.directory),
    uid: 0, gid: 0, mode, state, pointInTime: true,
  });
}

function pageBytes(value) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < 4_096 || value > 65_536
    || (value & (value - 1)) !== 0) fail();
  return value;
}

function guestResources(value, expectedPolicy) {
  // cgroup memory.current is retained as a distinct point-in-time charged
  // value. It is neither an RSS measurement nor proof it is bounded by the
  // original grant's sampled rssBytes counter.
  const item = exact(value, GUEST_RESOURCE_KEYS);
  const policy = validateBrowserKernelGuardianResourcePolicy(item.policy);
  const bytes = pageBytes(item.pageBytes);
  const expectedMemoryMax = Math.floor(policy.memoryMaxBytes / bytes) * bytes;
  if (item.schema !== 'apc-browser-kernel-guardian-guest-resources.v1'
    || JSON.stringify(policy) !== JSON.stringify(expectedPolicy)
    || expectedMemoryMax < 1 || uint64(item.memoryMaxBytes, true) !== String(expectedMemoryMax)
    || item.memorySwapMaxBytes !== '0' || uint64(item.tasksMax, true) !== String(policy.tasksMax)
    || item.pointInTime !== true) fail();
  return Object.freeze({
    schema: item.schema, policy, cgroup: objectIdentity(item.cgroup), pageBytes: bytes,
    memoryMaxBytes: String(expectedMemoryMax), memorySwapMaxBytes: '0', tasksMax: String(policy.tasksMax),
    memoryCurrentBytes: uint64(item.memoryCurrentBytes), tasksCurrent: uint64(item.tasksCurrent), pointInTime: true,
  });
}

/**
 * Cross-checks root-collected facts against the exact frozen census, initialized
 * worker parent, and profile lease. Inputs and outputs remain inert candidates:
 * no current authority, configured RSS limit, listener absence, exclusive guest
 * storage, Chromium-wide sandbox verdict, or final destruction is asserted here.
 */
export function validateBrowserKernelGuardianRootObservation(value, context) {
  if (arguments.length !== 2) fail();
  try {
    const rawObservation = snapshotBrowserKernelPlainData(value, {
      fail, code: 'browser_kernel_guardian_root_observation_invalid', field: 'guardian root observation',
    });
    const observation = exact(rawObservation, ['schema', 'postlaunch', 'candidateOnly', 'grantsAuthority']);
    const rawContext = snapshotBrowserKernelPlainData(context, {
      fail, code: 'browser_kernel_guardian_root_observation_invalid', field: 'guardian root observation context',
    });
    const version = observation.schema === 'apc-browser-kernel-guardian-root-observation.v4' ? 4
      : observation.schema === 'apc-browser-kernel-guardian-root-observation.v3' ? 3
      : observation.schema === 'apc-browser-kernel-guardian-root-observation.v2' ? 2
        : observation.schema === 'apc-browser-kernel-guardian-root-observation.v1' ? 1 : 0;
    const input = exact(rawContext, version >= 3
      ? ['census', 'rootProfileFacts', 'worker', 'guestResourcePolicy', 'proxyPort']
      : version === 2 ? ['census', 'rootProfileFacts', 'worker', 'guestResourcePolicy']
        : ['census', 'rootProfileFacts', 'worker']);
    const census = validateBrowserKernelGuardianRootCensus(input.census);
    const profile = validateBrowserKernelGuardianRootProfileObservation(input.rootProfileFacts);
    const worker = processIdentity(input.worker);
    const policy = version >= 2 ? validateBrowserKernelGuardianResourcePolicy(input.guestResourcePolicy) : null;
    const proxyPort = version >= 3 ? input.proxyPort : null;
    if (version === 0
      || observation.candidateOnly !== true || observation.grantsAuthority !== false) fail();
    const post = exact(observation.postlaunch, [
      'schema', 'browserBirth', 'browserExecution', 'scratchLease', 'aggregateRSSBytes', 'pointInTime',
      ...(version >= 2 ? ['guestResources'] : []),
      ...(version >= 3 ? ['guestEndpoints'] : []),
      ...(version === 4 ? ['guestSandbox'] : []),
    ]);
    if (post.schema !== `apc-browser-kernel-guardian-root-postlaunch.v${version}` || post.pointInTime !== true) fail();
    const birth = exact(post.browserBirth, ['identity', 'executable', 'censusSha256']);
    const identity = processIdentity(birth.identity);
    const executable = objectIdentity(birth.executable);
    const censusSha256 = digest(birth.censusSha256);
    if (censusSha256 !== census.snapshotSha256 || identity.parent !== worker.parent
      || identity.pid === worker.pid || !census.members.some(member =>
        sameProcess(member.identity, identity) && member.executable.chromium === true
        && sameObject(member.executable.object, executable))) fail();
    const execution = exact(post.browserExecution, version === 4 ? [
      'schema', 'identity', 'launchArgvSha256', 'launchRemoteDebuggingPipe',
      'launchRemoteDebuggingTCPArgumentsAbsent', 'procCommandLineSha256', 'procCommandLineBytes',
      'procCommandLineSemantics', 'fd3', 'fd4', 'pointInTime',
    ] : [
      'schema', 'identity', 'argvSha256', 'remoteDebuggingPipe',
      'remoteDebuggingTCPArgumentsAbsent', 'fd3', 'fd4', 'pointInTime',
    ]);
    if (execution.schema !== `apc-browser-kernel-guardian-browser-execution.v${version === 4 ? 2 : 1}`
      || (version === 4 ? execution.launchRemoteDebuggingPipe : execution.remoteDebuggingPipe) !== true
      || (version === 4 ? execution.launchRemoteDebuggingTCPArgumentsAbsent : execution.remoteDebuggingTCPArgumentsAbsent) !== true
      || execution.pointInTime !== true || !sameProcess(processIdentity(execution.identity), identity)) fail();
    if (version === 4 && (execution.procCommandLineSemantics !== 'mutable_process_title'
      || integer(execution.procCommandLineBytes, 1, 65_536) !== execution.procCommandLineBytes)) fail();
    const fd3 = objectIdentity(execution.fd3), fd4 = objectIdentity(execution.fd4);
    if (sameObject(fd3, fd4)) fail();
    const scratch = scratchLease(post.scratchLease, 'active');
    if (!sameObject(scratch.directory, profile.parentDirectory)) fail();
    return Object.freeze({
      schema: observation.schema,
      postlaunch: Object.freeze({
        schema: post.schema,
        browserBirth: Object.freeze({ identity, executable, censusSha256 }),
        browserExecution: Object.freeze(version === 4 ? {
          schema: execution.schema, identity, launchArgvSha256: digest(execution.launchArgvSha256),
          launchRemoteDebuggingPipe: true, launchRemoteDebuggingTCPArgumentsAbsent: true,
          procCommandLineSha256: digest(execution.procCommandLineSha256),
          procCommandLineBytes: execution.procCommandLineBytes, procCommandLineSemantics: 'mutable_process_title',
          fd3, fd4, pointInTime: true,
        } : {
          schema: execution.schema, identity, argvSha256: digest(execution.argvSha256),
          remoteDebuggingPipe: true, remoteDebuggingTCPArgumentsAbsent: true, fd3, fd4, pointInTime: true,
        }),
        scratchLease: scratch, aggregateRSSBytes: uint64(post.aggregateRSSBytes), pointInTime: true,
        ...(version >= 2 ? { guestResources: guestResources(post.guestResources, policy) } : {}),
        ...(version >= 3 ? {
          guestEndpoints: validateBrowserKernelGuardianGuestEndpoints(post.guestEndpoints, {
            census: input.census, worker: input.worker, proxyPort,
          }),
        } : {}),
        ...(version === 4 ? (() => {
          const sandbox = validateBrowserKernelGuardianGuestSandbox(post.guestSandbox, {
            census: input.census, browserBirth: identity, guestEndpoints: post.guestEndpoints,
            worker: input.worker, proxyPort,
          });
          const rootBrowser = sandbox.processes.find(process => process.role === 'root-browser');
          if (rootBrowser === undefined || execution.procCommandLineSha256 !== rootBrowser.commandLineSha256
            || execution.procCommandLineBytes !== rootBrowser.commandLineBytes) fail();
          return { guestSandbox: sandbox };
        })() : {}),
      }),
      candidateOnly: true, grantsAuthority: false,
    });
  } catch { fail(); }
}

/** Binds sealing to the same root-owned lease. This is not a data-erasure claim. */
export function validateBrowserKernelGuardianRootScratchLeaseTeardown(value, priorActiveScratchLease) {
  if (arguments.length !== 2) fail();
  const prior = scratchLease(priorActiveScratchLease, 'active');
  const settled = scratchLease(value, 'sealed');
  if (settled.pathSha256 !== prior.pathSha256 || !sameObject(settled.directory, prior.directory)) fail();
  return settled;
}
