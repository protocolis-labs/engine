import { spawn as nodeSpawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { basename } from 'node:path/posix';
import process from 'node:process';
import { types } from 'node:util';
import { recordBrowserKernelPrivateOwnerDiagnostic as diagnostic,
  PRIVATE_OWNER_DIAGNOSTIC_EVENT as diagnosticEvent,
} from './browser-kernel-private-owner-diagnostics.mjs';

import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
} from './browser-kernel-plain-snapshot.mjs';
import {
  consumeInstalledBrowserKernelFirecrackerInheritedExecutableSpec,
  consumeInstalledBrowserKernelGuardianFirecrackerInheritedExecutableSpec,
  consumeInstalledBrowserKernelFirecrackerR3InheritedExecutableSpec,
} from './browser-kernel-firecracker-native-transport.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION,
} from './browser-kernel-guardian-pinned-plan.mjs';

const INSTALLED_SPAWN_ADAPTERS = new WeakSet();
const GUARDIAN_INSTALLED_SPAWN_ADAPTERS = new WeakSet();
const R3_INSTALLED_SPAWN_ADAPTERS = new WeakSet();
const SOURCE_ERROR_DESCRIPTIONS = new WeakMap();
const GUARDIAN_LAUNCH_ATTEMPTS = new WeakMap();
const GUARDIAN_NONDISPATCH_ERRORS = new WeakMap();
const GUARDIAN_LAUNCHER_LIFETIME_RECEIPTS = new WeakMap();
const GUARDIAN_BINDING_FIELDS = Object.freeze([
  'instanceId', 'leaseId', 'launchRequestSha256', 'planSha256',
  'jailerSha256', 'firecrackerSha256',
]);
const GUARDIAN_DESCRIPTOR_DIGEST_FIELDS = Object.freeze([
  'jailerIdentitySha256', 'firecrackerIdentitySha256', 'firecrackerStagingIdentitySha256',
]);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const JAILER_DESCRIPTOR_PATH = '/proc/self/fd/3';
const FIRECRACKER_NAME = 'firecracker-v1.16.1-x86_64';
const CHROOT_BASE = '/opt/apc/j';
const NETNS_BASE = '/run/netns';
const CGROUP_PARENT = 'apc-browser-kernel';
const GUEST_ID = '65532';
const INSTALLED_MEMORY_MAX = '3221225472';
const INSTALLED_PIDS_MAX = '128';
const INSTALLED_NOFILE_MAX = '1024';
const INSTALLED_FILE_SIZE_MAX = '536870912';
const DEFAULT_SPAWN_EVENT_TIMEOUT_MS = 5_000;
const MAX_PARENT_FD = 1_048_575;

const EXPECTATION = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-installed-jailer-spawn-expectation.v1',
  hostOs: 'linux',
  hostArchitecture: 'x64',
  effectiveUid: 0,
  executable: JAILER_DESCRIPTOR_PATH,
  inheritedJailerFd: 3,
  environmentKeys: Object.freeze([]),
  shell: false,
  detached: false,
  publicTcpListenerCount: 0,
  browserAuthority: false,
});

const GUARDIAN_EXPECTATION = Object.freeze({
  schema: 'apc-browser-kernel-guardian-installed-jailer-spawn-expectation.v1',
  hostOs: 'linux',
  hostArchitecture: 'arm64',
  effectiveUid: 0,
  executable: JAILER_DESCRIPTOR_PATH,
  inheritedJailerFd: 3,
  environmentKeys: Object.freeze([]),
  shell: false,
  detached: false,
  publicTcpListenerCount: 0,
  browserAuthority: false,
});

const LEGACY_PROFILE = Object.freeze({
  expectation: EXPECTATION,
  firecrackerName: FIRECRACKER_NAME,
  chrootBaseDir: CHROOT_BASE,
  netnsBaseDir: NETNS_BASE,
  cgroupParent: CGROUP_PARENT,
  guestId: GUEST_ID,
  hostMemoryMax: INSTALLED_MEMORY_MAX,
  hostPidsMax: INSTALLED_PIDS_MAX,
  maxOpenFiles: INSTALLED_NOFILE_MAX,
  maxFileBytes: INSTALLED_FILE_SIZE_MAX,
});
const GUARDIAN_PROFILE = Object.freeze({
  expectation: GUARDIAN_EXPECTATION,
  firecrackerName: basename(BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.artifacts.firecracker.path),
  chrootBaseDir: BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.chrootBaseDir,
  cgroupParent: BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.cgroupParent,
  guestId: String(BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.uid),
  hostMemoryMax: String(BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.hostMemoryMaxBytes),
  hostPidsMax: String(BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.hostPidsMax),
  maxOpenFiles: String(BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.maxOpenFiles),
  maxFileBytes: String(BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION.maxFileBytes),
});

export class BrowserKernelFirecrackerInstalledJailerSpawnError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerInstalledJailerSpawnError';
    this.code = code;
  }
}

function error(code, message) {
  const value = new BrowserKernelFirecrackerInstalledJailerSpawnError(code, message);
  SOURCE_ERROR_DESCRIPTIONS.set(value, Object.freeze({ code, message }));
  return value;
}

function fail(code, message) {
  throw error(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
    field,
  });
}

function exactConfiguration(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_installed_jailer_spawn_configuration_invalid',
    field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_configuration_invalid',
      `${field} is not an inert callable`,
    );
  }
  return value;
}

function checkedHost(value, profile) {
  const host = exact(value, ['platform', 'architecture', 'effectiveUid'], 'installed host');
  if (host.platform !== profile.expectation.hostOs
    || host.architecture !== profile.expectation.hostArchitecture
    || host.effectiveUid !== profile.expectation.effectiveUid) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_host_unsupported',
      `installed jailer spawn requires Linux ${profile.expectation.hostArchitecture} with effective UID 0`,
    );
  }
}

function defaultInspectHost() {
  return {
    platform: process.platform,
    architecture: process.arch,
    effectiveUid: typeof process.geteuid === 'function' ? process.geteuid() : -1,
  };
}

function checkedArgv(value, profile) {
  const guardian = profile === GUARDIAN_PROFILE;
  const argv = snapshotBrowserKernelPlainData(value, {
    fail,
    code: 'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
    field: 'jailer argv',
  });
  if (!Array.isArray(argv) || argv.length !== (guardian ? 25 : 29)
    || argv.some(item => typeof item !== 'string' || item.includes('\0')
      || Buffer.byteLength(item) > 512)) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      'jailer argv is outside the exact installed ABI',
    );
  }
  const instanceId = argv[1];
  if (typeof instanceId !== 'string' || !UUID.test(instanceId)) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      'jailer instance identity is invalid',
    );
  }
  const expectedExecutable = `${profile.chrootBaseDir}/${profile.firecrackerName}/${instanceId}`
    + `/.apc-firecracker-exec/${profile.firecrackerName}`;
  // This ARM raw adapter is private to the no-argument installed factory. Only
  // consumption of the original opaque executable capability reaches it.
  const expectedNetns = guardian ? argv[11] : `${profile.netnsBaseDir}/${instanceId}`;
  if (guardian && (!new RegExp(`^/proc/${process.pid}/fd/[1-9][0-9]{0,9}$`, 'u').test(expectedNetns)
    || Number(expectedNetns.slice(expectedNetns.lastIndexOf('/') + 1)) > 0x7fffffff)) {
    fail('browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      'Guardian namespace must come from the current original owner late binding');
  }
  const fixed = new Map([
    [0, '--id'], [2, '--exec-file'], [3, expectedExecutable],
    [4, '--uid'], [5, profile.guestId], [6, '--gid'], [7, profile.guestId],
    [8, '--chroot-base-dir'], [9, profile.chrootBaseDir], [10, '--netns'], [11, expectedNetns],
    [12, '--cgroup-version'], [13, '2'], [14, '--parent-cgroup'],
    [15, guardian ? `${profile.cgroupParent}/${instanceId}` : profile.cgroupParent],
    ...(guardian ? [] : [[16, '--cgroup'], [17, `memory.max=${profile.hostMemoryMax}`],
      [18, '--cgroup'], [19, `pids.max=${profile.hostPidsMax}`]]),
    [guardian ? 16 : 20, '--resource-limit'], [guardian ? 17 : 21, `no-file=${profile.maxOpenFiles}`],
    [guardian ? 18 : 22, '--resource-limit'], [guardian ? 19 : 23, `fsize=${profile.maxFileBytes}`],
    [guardian ? 20 : 24, '--new-pid-ns'], [guardian ? 21 : 25, '--'],
    [guardian ? 22 : 26, '--no-api'], [guardian ? 23 : 27, '--config-file'], [guardian ? 24 : 28, '/machine-config.json'],
  ]);
  if ([...fixed].some(([index, expected]) => argv[index] !== expected)) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      'jailer argv differs from the installed no-listener ABI',
    );
  }
  return argv;
}

function checkedInvocation(executable, argvValue, optionsValue, profile) {
  if (executable !== JAILER_DESCRIPTOR_PATH) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      'jailer must execute through child descriptor 3',
    );
  }
  const argv = checkedArgv(argvValue, profile);
  const options = exact(optionsValue, ['env', 'stdio', 'windowsHide'], 'spawn options');
  if (!options.env || typeof options.env !== 'object' || Array.isArray(options.env)
    || Object.keys(options.env).length !== 0 || options.windowsHide !== true
    || !Array.isArray(options.stdio) || options.stdio.length !== 4
    || Object.keys(options.stdio).length !== 4
    || options.stdio[0] !== 'ignore' || options.stdio[1] !== 'ignore'
    || options.stdio[2] !== 'ignore'
    || !Number.isSafeInteger(options.stdio[3]) || options.stdio[3] < 3
    || options.stdio[3] > MAX_PARENT_FD) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      'spawn options do not pass one trusted jailer descriptor to child fd 3',
    );
  }
  return Object.freeze({ argv, parentJailerFd: options.stdio[3] });
}

function checkedSpawnEventTimeout(value) {
  if (!Number.isSafeInteger(value) || value < 1 || value > DEFAULT_SPAWN_EVENT_TIMEOUT_MS) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_configuration_invalid',
      'spawn event timeout is outside the installed bound',
    );
  }
  return value;
}

function processShell(errorValue) {
  const events = new EventEmitter();
  const value = {};
  let pid;
  let readExit = () => Object.freeze({ exitCode: null, signalCode: null });
  Object.defineProperties(value, {
    pid: { enumerable: true, get: () => pid },
    exitCode: {
      enumerable: true,
      get() {
        try { return readExit().exitCode; } catch { return null; }
      },
    },
    signalCode: {
      enumerable: true,
      get() {
        try { return readExit().signalCode; } catch { return null; }
      },
    },
    once: {
      enumerable: true,
      value(eventName, listener) {
        events.once(eventName, listener);
        return value;
      },
    },
    off: {
      enumerable: true,
      value(eventName, listener) {
        events.off(eventName, listener);
        return value;
      },
    },
  });
  // NativePort installs its own one-use error listener immediately after this
  // function returns. Retaining one inert listener also prevents an installed
  // adapter used incorrectly in isolation from turning a bounded launch error
  // into an uncaught EventEmitter exception.
  events.on('error', () => {});
  Object.freeze(value);
  return Object.freeze({
    value,
    setPid(next) { pid = next; },
    bindExit(operation) { readExit = operation; },
    emitError(next = errorValue) { events.emit('error', next); },
    emitSpawn() { events.emit('spawn'); },
    emitClose() { events.emit('close'); },
  });
}

function failedProcess(errorValue) {
  const shell = processShell(errorValue);
  setImmediate(() => shell.emitError());
  return shell.value;
}

function childState(value) {
  const state = snapshotBrowserKernelResourceRecord(value, {
    data: ['exitCode', 'signalCode'], optionalData: ['pid'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
    field: 'spawned jailer process',
  });
  if (state.pid !== undefined
    && (!Number.isSafeInteger(state.pid) || state.pid < 2)
    || state.exitCode !== null && !Number.isSafeInteger(state.exitCode)
    || state.signalCode !== null && (typeof state.signalCode !== 'string'
      || state.signalCode.includes('\0') || Buffer.byteLength(state.signalCode) > 64)) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
      'child_process.spawn returned an invalid process state',
    );
  }
  return state;
}

function captureChild(value) {
  const methods = snapshotBrowserKernelResourceRecord(value, {
    methods: ['on', 'once', 'off'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
    field: 'spawned jailer process',
  });
  const initialState = childState(value);
  if (initialState.exitCode !== null || initialState.signalCode !== null) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
      'child_process.spawn returned an already terminated process',
    );
  }
  return Object.freeze({
    ...methods,
    readState: () => childState(value),
  });
}

function boundedProcess(value, timeoutMs, allowPidFallback = true, guardianAttempt = null) {
  let child;
  try {
    child = captureChild(value);
  } catch {
    return failedProcess(error(
      'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
      'child_process.spawn returned an invalid process handle',
    ));
  }
  const shell = processShell(null);
  if (guardianAttempt !== null) guardianAttempt.process = shell.value;
  let lastExit = Object.freeze({ exitCode: null, signalCode: null });
  let closeObserved = false;
  shell.bindExit(() => {
    if (!closeObserved) try {
      const state = child.readState();
      lastExit = Object.freeze({ exitCode: state.exitCode, signalCode: state.signalCode });
    } catch {}
    return lastExit;
  });
  let state = 'pending';
  let immediate;
  let timer;
  // NativePort sees only the wrapper and removes its one-use spawn-error
  // listener after success. Keep the hidden ChildProcess from raising an
  // uncaught EventEmitter exception if a later signal operation itself fails.
  const swallowLateError = () => {};
  const cleanup = () => {
    clearImmediate(immediate);
    clearTimeout(timer);
    for (const [eventName, listener] of [
      ['spawn', onSpawn], ['error', onError],
    ]) {
      try { child.off(eventName, listener); } catch {}
    }
  };
  const reject = errorValue => {
    if (state !== 'pending') return;
    state = 'failed';
    cleanup();
    setImmediate(() => shell.emitError(errorValue));
  };
  const onSpawn = () => {
    if (state !== 'pending') return;
    let observed;
    try { observed = child.readState(); } catch {}
    if (!observed || !Number.isSafeInteger(observed.pid) || observed.pid < 2) {
      reject(error(
        'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
        'spawned jailer process has an invalid PID',
      ));
      return;
    }
    state = 'spawned';
    if (guardianAttempt !== null) {
      guardianAttempt.originalSpawnObserved = true;
      guardianAttempt.originalPid = observed.pid;
    }
    diagnostic(diagnosticEvent.spawnObserved);
    shell.setPid(observed.pid);
    cleanup();
    setImmediate(() => shell.emitSpawn());
  };
  const onError = failure => {
    diagnostic(diagnosticEvent.spawnAsyncFailed, failure);
    return reject(error(
      'browser_kernel_firecracker_installed_jailer_spawn_failed',
      'trusted jailer descriptor could not be spawned',
    ));
  };
  const onClose = () => {
    if (closeObserved) return;
    closeObserved = true;
    if (guardianAttempt !== null) guardianAttempt.originalCloseObserved = true;
    diagnostic(diagnosticEvent.spawnClosed);
    // Preserve the original terminal pair before any cleanup callback can
    // replace the raw fields. Getters never revisit the child after close.
    try {
      const observed = child.readState();
      lastExit = Object.freeze({ exitCode: observed.exitCode, signalCode: observed.signalCode });
      if (guardianAttempt !== null && observed.pid === guardianAttempt.originalPid) {
        // Only this exact original close can populate the terminal proof. A
        // cached getter pair, exit event or caller-visible shell is insufficient.
        guardianAttempt.originalTerminalPair = lastExit;
      }
    } catch {} // Retain the last inert pair, never invent successful exit.
    reject(error(
      'browser_kernel_firecracker_installed_jailer_spawn_failed',
      'jailer process closed before its spawn was observed',
    ));
    // The handshake may already have succeeded, failed or timed out. Its
    // cleanup must never remove this original lifetime observer. NativePort
    // waits on the wrapper's close event before retiring launcher writers.
    // Defer delivery so the caller can bind that owner synchronously, and so
    // the already-queued spawn/error notification remains ordered first.
    // Neither exit, a timeout nor a failure without an original close reaches
    // this path. No raw child handle or event arguments are exposed.
    setImmediate(() => shell.emitClose());
  };
  try {
    child.on('error', swallowLateError);
    child.once('spawn', onSpawn);
    child.once('error', onError);
    child.once('close', onClose);
    if (guardianAttempt !== null) guardianAttempt.originalObserversInstalled = true;
  } catch {
    if (state === 'pending') {
      state = 'failed';
      cleanup();
      setImmediate(() => shell.emitError(error(
        'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
        'child_process.spawn returned an invalid process handle',
      )));
    }
    return shell.value;
  }
  // Compatibility ports may assign a PID before this wrapper is installed.
  // Fixed Guardian dispatch must instead observe the real Node spawn event:
  // PID presence alone is not acknowledgement of descriptor-backed execution.
  if (state === 'pending') {
    if (allowPidFallback) {
      immediate = setImmediate(() => {
        let observed;
        try { observed = child.readState(); } catch {}
        if (observed && Number.isSafeInteger(observed.pid) && observed.pid >= 2) onSpawn();
      });
    }
    timer = setTimeout(() => {
      if (state !== 'pending') return;
      state = 'timed_out';
      cleanup();
      shell.emitError(error(
        'browser_kernel_firecracker_installed_jailer_spawn_timeout',
        'jailer emitted neither spawn nor error within the installed bound',
      ));
    }, timeoutMs);
    timer.unref?.();
  } else {
    cleanup();
  }
  return shell.value;
}

/**
 * Installed source-owned adapter for NativePort's `spawn` seam.
 *
 * The upstream trusted-plan lease has already opened and verified the jailer.
 * This adapter never resolves that pathname again: it duplicates the supplied
 * parent descriptor to child fd 3 and executes `/proc/self/fd/3` with no shell,
 * environment, inherited ordinary stdio, IPC channel, or public TCP endpoint.
 */
function createJailerSpawnAdapter({
  spawn, inspectHost, spawnEventTimeoutMs, profile = LEGACY_PROFILE, guardianAttempt = null,
}) {
  const timeoutMs = checkedSpawnEventTimeout(spawnEventTimeoutMs);
  const adapter = (executable, argvValue, optionsValue) => {
    const invocation = checkedInvocation(executable, argvValue, optionsValue, profile);
    let host;
    try { host = inspectHost(); } catch {
      fail(
        'browser_kernel_firecracker_installed_jailer_spawn_host_unsupported',
        'installed jailer spawn could not verify the exact host identity',
      );
    }
    checkedHost(host, profile);
    const spawnOptions = Object.freeze({
      argv0: JAILER_DESCRIPTOR_PATH,
      cwd: '/',
      detached: false,
      env: Object.freeze({}),
      shell: false,
      stdio: Object.freeze(['ignore', 'ignore', 'ignore', invocation.parentJailerFd]),
      windowsHide: true,
    });
    let child;
    try {
      child = spawn(JAILER_DESCRIPTOR_PATH, [...invocation.argv], spawnOptions);
    } catch (failure) {
      diagnostic(diagnosticEvent.spawnSyncFailed, failure);
      return failedProcess(error(
        'browser_kernel_firecracker_installed_jailer_spawn_failed',
        'trusted jailer descriptor could not be spawned',
      ));
    }
    return boundedProcess(child, timeoutMs, profile !== GUARDIAN_PROFILE, guardianAttempt);
  };
  Object.defineProperty(adapter, 'expectation', {
    enumerable: true,
    configurable: false,
    writable: false,
    value: EXPECTATION,
  });
  Object.freeze(adapter);
  return adapter;
}

function exposeAdapter(operation, expectation = EXPECTATION) {
  Object.defineProperty(operation, 'expectation', {
    enumerable: true,
    configurable: false,
    writable: false,
    value: expectation,
  });
  return Object.freeze(operation);
}

/** Injectable, unbranded construction for deterministic tests and candidate experiments. */
export function createBrowserKernelFirecrackerCandidateJailerSpawn(configurationValue) {
  const configuration = exactConfiguration(configurationValue, [
    'spawn', 'inspectHost', 'spawnEventTimeoutMs',
  ], 'candidate jailer spawn configuration');
  return createJailerSpawnAdapter({
    spawn: callable(configuration.spawn, 'candidate spawn'),
    inspectHost: callable(configuration.inspectHost, 'candidate host inspector'),
    spawnEventTimeoutMs: configuration.spawnEventTimeoutMs,
  });
}

/** Source-owned installed construction. No caller-supplied ports can receive its brand. */
export function createInstalledBrowserKernelFirecrackerJailerSpawn(...arguments_) {
  if (arguments_.length !== 0) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_configuration_invalid',
      'installed jailer spawn accepts no caller-supplied configuration',
    );
  }
  const rawAdapter = createJailerSpawnAdapter({
    spawn: nodeSpawn,
    inspectHost: defaultInspectHost,
    spawnEventTimeoutMs: DEFAULT_SPAWN_EVENT_TIMEOUT_MS,
  });
  const adapter = exposeAdapter((...invocationArguments) => {
    if (invocationArguments.length !== 1) {
      fail(
        'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        'installed jailer spawn requires one opaque executable capability',
      );
    }
    let invocation;
    try {
      invocation = consumeInstalledBrowserKernelFirecrackerInheritedExecutableSpec(
        invocationArguments[0],
      );
    } catch {
      fail(
        'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        'installed jailer executable capability is forged, detached, or already consumed',
      );
    }
    return rawAdapter(invocation.executable, invocation.argv, {
      env: {}, stdio: [...invocation.stdio], windowsHide: true,
    });
  });
  INSTALLED_SPAWN_ADAPTERS.add(adapter);
  return adapter;
}

/**
 * Fixed-R3 installed launcher.  Its raw jailer invocation is deliberately
 * identical to the generic installed form, but it consumes only the distinct
 * R3 descriptor capability and therefore cannot borrow generic authority.
 */
export function createInstalledBrowserKernelFirecrackerR3JailerSpawn(...arguments_) {
  if (arguments_.length !== 0) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_configuration_invalid',
      'installed R3 jailer spawn accepts no caller-supplied configuration',
    );
  }
  const rawAdapter = createJailerSpawnAdapter({
    spawn: nodeSpawn,
    inspectHost: defaultInspectHost,
    spawnEventTimeoutMs: DEFAULT_SPAWN_EVENT_TIMEOUT_MS,
  });
  const adapter = exposeAdapter((...invocationArguments) => {
    if (invocationArguments.length !== 1) {
      fail(
        'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        'installed R3 jailer spawn requires one opaque executable capability',
      );
    }
    let invocation;
    try {
      invocation = consumeInstalledBrowserKernelFirecrackerR3InheritedExecutableSpec(
        invocationArguments[0],
      );
    } catch {
      fail(
        'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        'installed R3 jailer executable capability is forged, detached, or already consumed',
      );
    }
    return rawAdapter(invocation.executable, invocation.argv, {
      env: {}, stdio: [...invocation.stdio], windowsHide: true,
    });
  });
  R3_INSTALLED_SPAWN_ADAPTERS.add(adapter);
  return adapter;
}

/**
 * Fixed ARM guardian launcher. It consumes only the one-use guardian
 * executable capability after the pinned package plan has staged and rehashed
 * its Firecracker binary; no caller path, argv, host profile, or plan enters
 * this installed factory.
 */
export function createInstalledBrowserKernelGuardianFirecrackerJailerSpawn(...arguments_) {
  if (arguments_.length !== 0) {
    fail(
      'browser_kernel_firecracker_installed_jailer_spawn_configuration_invalid',
      'installed guardian jailer spawn accepts no caller-supplied configuration',
    );
  }
  const adapter = exposeAdapter((...invocationArguments) => {
    if (invocationArguments.length !== 1) {
      fail(
        'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        'installed guardian jailer spawn requires one opaque executable capability',
      );
    }
    const executableCapability = invocationArguments[0];
    if (!executableCapability || typeof executableCapability !== 'object'
      || types.isProxy(executableCapability) || GUARDIAN_LAUNCH_ATTEMPTS.has(executableCapability)) {
      // Reserve a capability across every Guardian adapter before any source
      // validation can call out. A replay/reentrant call gets no new proof and
      // cannot hide another call's already-entered dispatch behind its error.
      fail('browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        'installed guardian launcher requires one unused opaque executable capability');
    }
    const attempt = { adapter, executableCapability, phase: 'validating',
      executableConsumed: false, dispatchEntered: false, binding: null, process: null,
      originalObserversInstalled: false, originalSpawnObserved: false,
      originalCloseObserved: false, originalPid: null, originalTerminalPair: null };
    GUARDIAN_LAUNCH_ATTEMPTS.set(executableCapability, attempt);
    try {
      let invocation;
      try {
        // Consumption and dispatch remain synchronous and one-use. A failed
        // late namespace splice may own resources; non-dispatch does not close
        // those resources or reset the transport's jailerMayHaveRun marker.
        diagnostic(diagnosticEvent.capabilityConsuming);
        invocation = consumeInstalledBrowserKernelGuardianFirecrackerInheritedExecutableSpec(executableCapability);
        attempt.executableConsumed = true;
        diagnostic(diagnosticEvent.capabilityConsumed);
      } catch (failure) {
        diagnostic(diagnosticEvent.capabilityFailed, failure);
        fail('browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
          'installed guardian jailer executable capability is forged, detached, or already consumed');
      }
      attempt.binding = snapshotBrowserKernelExactRecord(invocation.guardianDispatchBinding, [
        'schema', ...GUARDIAN_BINDING_FIELDS, ...GUARDIAN_DESCRIPTOR_DIGEST_FIELDS,
        'browserAuthority',
      ], {
        fail, code: 'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
        field: 'Guardian descriptor dispatch binding',
      });
      if (attempt.binding.schema !== 'apc-browser-kernel-guardian-descriptor-dispatch-binding.v1'
        || attempt.binding.browserAuthority !== false
        || ![attempt.binding.instanceId, attempt.binding.leaseId].every(value => typeof value === 'string' && UUID.test(value))
        || [...GUARDIAN_BINDING_FIELDS.slice(2), ...GUARDIAN_DESCRIPTOR_DIGEST_FIELDS]
          .some(field => typeof attempt.binding[field] !== 'string' || !/^[a-f0-9]{64}$/u.test(attempt.binding[field]))) {
        fail('browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
          'Guardian dispatch provenance is malformed');
      }
      const rawAdapter = createJailerSpawnAdapter({
        spawn: (...args) => {
          // This original source marker precedes the actual Node invocation.
          // Even a synchronous throw after entry remains an uncertain dispatch;
          // neither its failed shell nor a missing handle can mint this proof.
          attempt.dispatchEntered = true;
          attempt.phase = 'dispatch_entered';
          diagnostic(diagnosticEvent.spawnEntered);
          return nodeSpawn(...args);
        },
        inspectHost: defaultInspectHost,
        spawnEventTimeoutMs: DEFAULT_SPAWN_EVENT_TIMEOUT_MS,
        profile: GUARDIAN_PROFILE,
        guardianAttempt: attempt,
      });
      return rawAdapter(invocation.executable, invocation.argv, {
        env: {}, stdio: [...invocation.stdio], windowsHide: true,
      });
    } catch (failure) {
      if (attempt.dispatchEntered || !attempt.executableConsumed) {
        // A failed consumption can mean an earlier handoff is outstanding.
        // This adapter's local non-entry marker cannot exclude that writer.
        if (!attempt.dispatchEntered) attempt.phase = 'consumption_unproved';
        throw failure;
      }
      // Preserve only our privately recorded inert error description; never
      // inspect an exception's public getters or attach proof to a reused error.
      const description = SOURCE_ERROR_DESCRIPTIONS.get(failure);
      const rejection = error(description?.code
        ?? 'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
      description?.message ?? 'installed guardian launcher validation did not complete');
      attempt.phase = 'not_dispatched';
      GUARDIAN_NONDISPATCH_ERRORS.set(rejection, attempt);
      queueMicrotask(() => {
        if (attempt.phase !== 'not_dispatched') return;
        attempt.phase = 'proof_expired';
        GUARDIAN_NONDISPATCH_ERRORS.delete(rejection);
      });
      throw rejection;
    }
  }, GUARDIAN_EXPECTATION);
  GUARDIAN_INSTALLED_SPAWN_ADAPTERS.add(adapter);
  return adapter;
}

/**
 * Immediate one-use proof that a successfully consumed original capability's
 * launcher dispatch was never entered. It proves neither request authority, process absence,
 * resource closure nor global quiescence. NativePort must still join all its
 * other original owners and independent settlement. An error code is not proof.
 * Unclaimed proof expires at the first microtask; the source catch must consume
 * it synchronously, before exposing the error or yielding to another actor.
 */
export function consumeBrowserKernelGuardianJailerNonDispatchEvidence(...arguments_) {
  const [failure, adapter, executableCapability] = arguments_;
  const attempt = GUARDIAN_NONDISPATCH_ERRORS.get(failure);
  if (arguments_.length !== 3 || !attempt || attempt.phase !== 'not_dispatched'
    || attempt.dispatchEntered || !attempt.executableConsumed || attempt.adapter !== adapter
    || attempt.executableCapability !== executableCapability
    || !GUARDIAN_INSTALLED_SPAWN_ADAPTERS.has(adapter)
    || GUARDIAN_LAUNCH_ATTEMPTS.get(executableCapability) !== attempt) {
    fail('browser_kernel_firecracker_installed_jailer_spawn_nondispatch_unproved',
      'original launcher non-dispatch is forged, detached, or already consumed');
  }
  attempt.phase = 'proof_consumed';
  GUARDIAN_NONDISPATCH_ERRORS.delete(failure);
  return true;
}

/**
 * Claim one opaque source-owned launcher lifetime, after original successful
 * close. This proves exact descriptor dispatch provenance and original Node
 * spawn/close, not a live Jailer executable, descendants, VMM containment or
 * resource settlement. No injected/candidate/legacy adapter can issue it.
 */
export function claimBrowserKernelGuardianJailerLifetimeEvidence(...arguments_) {
  const [processValue, adapter, executableCapability] = arguments_;
  const attempt = GUARDIAN_LAUNCH_ATTEMPTS.get(executableCapability);
  if (arguments_.length !== 3 || !attempt || attempt.phase !== 'dispatch_entered'
    || attempt.adapter !== adapter || attempt.process !== processValue
    || !GUARDIAN_INSTALLED_SPAWN_ADAPTERS.has(adapter)
    || !attempt.executableConsumed || !attempt.dispatchEntered || attempt.binding === null
    || !attempt.originalObserversInstalled || !attempt.originalSpawnObserved
    || !attempt.originalCloseObserved || !Number.isSafeInteger(attempt.originalPid)
    || attempt.originalTerminalPair?.exitCode !== 0
    || attempt.originalTerminalPair?.signalCode !== null) {
    fail('browser_kernel_firecracker_installed_jailer_lifetime_unproved',
      'original Guardian launcher lifetime is unavailable, detached, or already claimed');
  }
  const receipt = Object.freeze({
    schema: 'apc-browser-kernel-guardian-jailer-lifetime-receipt.v1', browserAuthority: false,
  });
  attempt.phase = 'lifetime_claimed';
  GUARDIAN_LAUNCHER_LIFETIME_RECEIPTS.set(receipt, Object.freeze({
    ...attempt.binding,
    schema: 'apc-browser-kernel-guardian-jailer-lifetime-evidence.v1',
    proofGrade: 'descriptor-dispatch-and-original-child-lifetime',
    originalPid: attempt.originalPid,
    originalSpawnObserved: true, originalCloseObserved: true,
    exitCode: 0, signalCode: null, liveJailerIdentityObserved: false,
  }));
  return receipt;
}

/** Consume only for the exact independently admitted plan/request binding. */
export function consumeBrowserKernelGuardianJailerLifetimeEvidence(...arguments_) {
  const [receipt, bindingValue] = arguments_;
  const evidence = GUARDIAN_LAUNCHER_LIFETIME_RECEIPTS.get(receipt);
  if (arguments_.length !== 2 || !evidence) {
    fail('browser_kernel_firecracker_installed_jailer_lifetime_unproved',
      'Guardian launcher lifetime receipt is forged or already consumed');
  }
  const binding = snapshotBrowserKernelExactRecord(bindingValue, GUARDIAN_BINDING_FIELDS, {
    fail, code: 'browser_kernel_firecracker_installed_jailer_lifetime_unproved',
    field: 'admitted Guardian launcher binding',
  });
  if (GUARDIAN_BINDING_FIELDS.some(field => binding[field] !== evidence[field])) {
    fail('browser_kernel_firecracker_installed_jailer_lifetime_unproved',
      'Guardian launcher lifetime is detached from the admitted plan/request');
  }
  GUARDIAN_LAUNCHER_LIFETIME_RECEIPTS.delete(receipt);
  return evidence;
}

export function isInstalledBrowserKernelFirecrackerJailerSpawn(value) {
  return Boolean(typeof value === 'function' && INSTALLED_SPAWN_ADAPTERS.has(value));
}

/** Exact R3 installed launcher brand; generic installed spawn remains false. */
export function isInstalledBrowserKernelFirecrackerR3JailerSpawn(value) {
  return Boolean(typeof value === 'function' && R3_INSTALLED_SPAWN_ADAPTERS.has(value));
}

/** Exact guardian ARM launcher brand; it never implies generic or R3 authority. */
export function isInstalledBrowserKernelGuardianFirecrackerJailerSpawn(value) {
  return Boolean(typeof value === 'function' && GUARDIAN_INSTALLED_SPAWN_ADAPTERS.has(value));
}

export function browserKernelFirecrackerInstalledJailerSpawnVersion() {
  return 'b4-browser-kernel-firecracker-installed-jailer-spawn-v1';
}
