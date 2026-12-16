import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, lstat } from 'node:fs/promises';

import {
  BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256,
  createInstalledBrowserKernelFirecrackerCgroupV2PreflightSource,
  isBrowserKernelFirecrackerCgroupV2PreflightSource,
  projectBrowserKernelFirecrackerCgroupV2HostEvidence,
} from './browser-kernel-firecracker-cgroup-v2-preflight.mjs';
import {
  createInstalledBrowserKernelFirecrackerKvmHelperPort,
} from './browser-kernel-firecracker-installed-kvm-helper.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  settleBrowserKernelPortValue,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';

const SOURCES = new WeakSet();
const INSTALLED_SOURCES = new WeakSet();
const KVM_HELPER_PORTS = new WeakSet();
const HOST_ADMISSIONS = new WeakMap();
const LAUNCH_ADMISSIONS = new WeakMap();
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const MAX_PROBE_MS = 5_000;
const EVIDENCE_CURRENT_MS = 1_000;
// Retain the platform clock before any caller can replace Date.now. This
// identity is also the sole clock eligible for an installed-authority brand.
const PLATFORM_DATE_NOW = Date.now;
const PLATFORM_REAL_CLOCK = Date.now.bind(Date);

export const BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256 =
  '28d1201b8a765986762704c51ff2e720ca5d8bfe154f1696b9c2c0290e66c182';

const HOST_BINDING = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-host-binding.v1',
  hostOs: 'linux',
  hostArchitecture: 'x64',
  kvmPath: '/dev/kvm',
  cgroupParentPath: '/sys/fs/cgroup/apc-browser-kernel',
  netnsBaseDir: '/run/netns',
  ipPath: '/usr/sbin/ip',
  kvmHelperSourceSha256: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256,
  cgroupStatfsAbiSha256: BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256,
});

const HOST_BINDING_SHA256 = createHash('sha256')
  .update(canonicalJson(HOST_BINDING)).digest('hex');

export class BrowserKernelFirecrackerHostPreflightError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerHostPreflightError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerHostPreflightError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_host_preflight_invalid',
    field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_firecracker_host_preflight_configuration_invalid', `${field} is unavailable`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_host_preflight_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function now(clock) {
  const value = clock();
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_firecracker_host_preflight_unproved', 'host preflight clock is invalid');
  }
  return value;
}

function tokens(value, field) {
  if (typeof value !== 'string') {
    fail('browser_kernel_firecracker_host_preflight_invalid', `${field} must be text`);
  }
  return new Set(value.trim().split(/\s+/u).filter(Boolean));
}

function checkedProbeEvidence(value) {
  value = exact(value, [
    'hostOs', 'hostArchitecture', 'effectiveUid', 'kvmCharacterDevice',
    'kvmDeviceEvidenceSha256', 'ipToolAvailable', 'netnsDirectorySafe',
  ], 'host probe evidence');
  digest(value.kvmDeviceEvidenceSha256, 'kvmDeviceEvidenceSha256');
  if (value.hostOs !== HOST_BINDING.hostOs
    || value.hostArchitecture !== HOST_BINDING.hostArchitecture
    || value.effectiveUid !== 0 || value.kvmCharacterDevice !== true
    || value.ipToolAvailable !== true || value.netnsDirectorySafe !== true) {
    fail('browser_kernel_firecracker_host_preflight_unproved', 'static host prerequisites are unproved');
  }
  return Object.freeze({ ...value });
}

function checkedEvidence(value) {
  value = exact(value, [
    'hostOs', 'hostArchitecture', 'effectiveUid', 'kvmCharacterDevice',
    'kvmDeviceEvidenceSha256', 'kvmApiVersion', 'kvmHelperSourceSha256',
    'cgroupProbeEvidenceSha256', 'cgroupFsMagic', 'unifiedCgroup',
    'parentOwnedByRoot', 'parentSafeMode', 'parentEmpty', 'controllers',
    'subtreeControllers', 'cgroupKillAvailable', 'cgroupEventsAvailable',
    'memoryEventsAvailable', 'pidsEventsAvailable', 'ipToolAvailable',
    'netnsDirectorySafe',
  ], 'host preflight evidence');
  digest(value.kvmDeviceEvidenceSha256, 'kvmDeviceEvidenceSha256');
  digest(value.cgroupProbeEvidenceSha256, 'cgroupProbeEvidenceSha256');
  if (value.hostOs !== HOST_BINDING.hostOs
    || value.hostArchitecture !== HOST_BINDING.hostArchitecture
    || value.effectiveUid !== 0 || value.kvmCharacterDevice !== true
    || value.kvmApiVersion !== 12
    || value.kvmHelperSourceSha256 !== BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256
    || value.cgroupFsMagic !== 0x63677270
    || value.unifiedCgroup !== true || value.parentOwnedByRoot !== true
    || value.parentSafeMode !== true || value.parentEmpty !== true
    || !tokens(value.controllers, 'controllers').has('memory')
    || !tokens(value.controllers, 'controllers').has('pids')
    || !tokens(value.subtreeControllers, 'subtreeControllers').has('memory')
    || !tokens(value.subtreeControllers, 'subtreeControllers').has('pids')
    || value.cgroupKillAvailable !== true || value.cgroupEventsAvailable !== true
    || value.memoryEventsAvailable !== true || value.pidsEventsAvailable !== true
    || value.ipToolAvailable !== true || value.netnsDirectorySafe !== true) {
    fail('browser_kernel_firecracker_host_preflight_unproved', 'native host prerequisites are unproved');
  }
  return Object.freeze({ ...value });
}

function checkedHelperRequest(value) {
  value = exact(value, [
    'schema', 'hostBindingSha256', 'kvmDeviceEvidenceSha256', 'browserAuthority',
  ], 'KVM helper request');
  if (value.schema !== 'apc-browser-kernel-firecracker-kvm-helper-request.v1'
    || value.hostBindingSha256 !== HOST_BINDING_SHA256
    || value.browserAuthority !== false) {
    fail('browser_kernel_firecracker_host_preflight_invalid', 'KVM helper request is detached');
  }
  digest(value.kvmDeviceEvidenceSha256, 'kvmDeviceEvidenceSha256');
  return Object.freeze({ ...value });
}

function checkedHelperResult(value, request) {
  value = exact(value, [
    'schema', 'hostBindingSha256', 'kvmDeviceEvidenceSha256', 'apiVersion',
    'helperSourceSha256', 'browserAuthority',
  ], 'KVM helper result');
  if (value.schema !== 'apc-browser-kernel-firecracker-kvm-helper-result.v1'
    || value.hostBindingSha256 !== request.hostBindingSha256
    || value.kvmDeviceEvidenceSha256 !== request.kvmDeviceEvidenceSha256
    || value.helperSourceSha256 !== BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256
    || value.browserAuthority !== false || !Number.isSafeInteger(value.apiVersion)) {
    fail('browser_kernel_firecracker_host_preflight_unproved', 'KVM helper evidence is detached');
  }
  return Object.freeze({ ...value });
}

/**
 * Branded, source-pinned helper port. The caller supplies only the mechanism
 * used by a retained test or an eventual installed helper binary. The wrapper
 * fixes the helper source identity and refuses a detached result.
 */
export function createPinnedBrowserKernelFirecrackerKvmHelperPort({ query } = {}) {
  const invoke = callable(query, 'KVM helper query');
  const port = Object.freeze({
    async query(value) {
      const request = checkedHelperRequest(value);
      const result = await settleBrowserKernelPortValue(invoke(request));
      return checkedHelperResult(result.value, request);
    },
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-kvm-helper-expectation.v1',
      helperSourceSha256: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256,
      inheritedKvmFd: 3,
      output: 'decimal_api_version_newline',
      browserAuthority: false,
    }),
  });
  KVM_HELPER_PORTS.add(port);
  return port;
}

function isPinnedKvmHelperPort(value) {
  return Boolean(value && typeof value === 'object' && KVM_HELPER_PORTS.has(value));
}

async function defaultProbe() {
  if (process.platform !== HOST_BINDING.hostOs || process.arch !== HOST_BINDING.hostArchitecture) {
    fail('browser_kernel_firecracker_host_preflight_unproved', 'native host platform is unsupported');
  }
  const [kvm, netns] = await Promise.all([
    lstat(HOST_BINDING.kvmPath), lstat(HOST_BINDING.netnsBaseDir),
    access(HOST_BINDING.ipPath, fsConstants.X_OK),
  ]);
  const kvmIdentity = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-kvm-device-evidence.v1',
    device: String(kvm.dev), inode: String(kvm.ino), rawDevice: String(kvm.rdev),
    ownerUid: kvm.uid, ownerGid: kvm.gid, mode: kvm.mode, links: kvm.nlink,
  });
  return {
    hostOs: process.platform, hostArchitecture: process.arch,
    effectiveUid: typeof process.geteuid === 'function' ? process.geteuid() : -1,
    kvmCharacterDevice: kvm.isCharacterDevice() && !kvm.isSymbolicLink(),
    kvmDeviceEvidenceSha256: createHash('sha256')
      .update(canonicalJson(kvmIdentity)).digest('hex'),
    ipToolAvailable: true,
    netnsDirectorySafe: netns.isDirectory() && !netns.isSymbolicLink()
      && netns.uid === 0 && (netns.mode & 0o022) === 0,
  };
}

function checkedHostRequest(value) {
  value = exact(value, ['schema', 'planExpectationSha256', 'browserAuthority'], 'host admission request');
  if (value.schema !== 'apc-browser-kernel-firecracker-host-admission-request.v1'
    || value.browserAuthority !== false) {
    fail('browser_kernel_firecracker_host_preflight_invalid', 'host admission request is invalid');
  }
  digest(value.planExpectationSha256, 'planExpectationSha256');
  return Object.freeze({ ...value });
}

function checkedLaunchRequest(value, clock) {
  value = exact(value, [
    'schema', 'hostAdmission', 'launchRequestSha256', 'planSha256', 'instanceId',
    'deadlineAtMs', 'cgroupParent', 'netnsPath', 'browserAuthority',
  ], 'launch admission request');
  const checkedAtMs = now(clock);
  if (value.schema !== 'apc-browser-kernel-firecracker-launch-admission-request.v1'
    || value.browserAuthority !== false
    || typeof value.instanceId !== 'string'
    || !UUID.test(value.instanceId)
    || value.cgroupParent !== 'apc-browser-kernel'
    || value.netnsPath !== `${HOST_BINDING.netnsBaseDir}/${value.instanceId}`
    || !Number.isSafeInteger(value.deadlineAtMs)
    || value.deadlineAtMs <= checkedAtMs
    || value.deadlineAtMs > checkedAtMs + 90_000) {
    fail('browser_kernel_firecracker_host_preflight_invalid', 'launch admission request is invalid');
  }
  digest(value.launchRequestSha256, 'launchRequestSha256');
  digest(value.planSha256, 'planSha256');
  return Object.freeze({ ...value });
}

function hostAdmissionReceipt({
  planExpectationSha256, evidenceSha256, observedAtMs, sourceIdentity,
}) {
  const receipt = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-host-admission.v1',
    hostBindingSha256: HOST_BINDING_SHA256,
    planExpectationSha256,
    evidenceSha256,
    observedAtMs,
    currentUntilMs: observedAtMs + EVIDENCE_CURRENT_MS,
    browserAuthority: false,
  });
  HOST_ADMISSIONS.set(receipt, Object.freeze({
    sourceIdentity,
    hostBindingSha256: HOST_BINDING_SHA256,
    planExpectationSha256,
  }));
  return receipt;
}

function checkedHostAdmission(value, planExpectationSha256, sourceIdentity, clock = null) {
  const admission = exact(value, [
    'schema', 'hostBindingSha256', 'planExpectationSha256', 'evidenceSha256',
    'observedAtMs', 'currentUntilMs', 'browserAuthority',
  ], 'host admission');
  const bound = HOST_ADMISSIONS.get(value);
  const validatedAtMs = clock === null ? null : now(clock);
  if (!bound || bound.sourceIdentity !== sourceIdentity
    || admission.schema !== 'apc-browser-kernel-firecracker-host-admission.v1'
    || admission.hostBindingSha256 !== HOST_BINDING_SHA256
    || (planExpectationSha256 !== null && admission.planExpectationSha256 !== planExpectationSha256)
    || bound.hostBindingSha256 !== admission.hostBindingSha256
    || bound.planExpectationSha256 !== admission.planExpectationSha256
    || admission.browserAuthority !== false
    || !Number.isSafeInteger(admission.observedAtMs)
    || admission.currentUntilMs !== admission.observedAtMs + EVIDENCE_CURRENT_MS
    || (validatedAtMs !== null && (admission.observedAtMs > validatedAtMs
      || admission.currentUntilMs <= validatedAtMs))) {
    fail('browser_kernel_firecracker_host_preflight_unproved', 'host admission is detached');
  }
  digest(admission.evidenceSha256, 'evidenceSha256');
  return value;
}

function launchAdmissionReceipt({
  hostAdmission, launchRequestSha256, planSha256, instanceId, deadlineAtMs,
  evidenceSha256, observedAtMs, sourceIdentity,
}) {
  const receipt = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-launch-admission.v1',
    hostBindingSha256: HOST_BINDING_SHA256,
    planExpectationSha256: hostAdmission.planExpectationSha256,
    launchRequestSha256,
    planSha256,
    evidenceSha256,
    observedAtMs,
    currentUntilMs: Math.min(deadlineAtMs, observedAtMs + EVIDENCE_CURRENT_MS),
    browserAuthority: false,
  });
  LAUNCH_ADMISSIONS.set(receipt, {
    sourceIdentity,
    hostAdmission,
    launchRequestSha256,
    planSha256,
    planExpectationSha256: hostAdmission.planExpectationSha256,
    instanceId,
    deadlineAtMs,
    consumed: false,
  });
  return receipt;
}

function checkedLaunchAdmissionContext(value) {
  value = exact(value, [
    'hostAdmission', 'launchRequestSha256', 'planSha256',
    'planExpectationSha256', 'instanceId', 'deadlineAtMs',
  ], 'launch admission validation context');
  digest(value.launchRequestSha256, 'launchRequestSha256');
  digest(value.planSha256, 'planSha256');
  digest(value.planExpectationSha256, 'planExpectationSha256');
  if (typeof value.instanceId !== 'string' || !UUID.test(value.instanceId)
    || !Number.isSafeInteger(value.deadlineAtMs)) {
    fail(
      'browser_kernel_firecracker_host_preflight_invalid',
      'launch admission validation context is invalid',
    );
  }
  return Object.freeze({ ...value });
}

function consumeLaunchAdmission(value, contextValue, sourceIdentity, clock) {
  const context = checkedLaunchAdmissionContext(contextValue);
  const hostAdmission = checkedHostAdmission(
    context.hostAdmission,
    context.planExpectationSha256,
    sourceIdentity,
    clock,
  );
  const admission = exact(value, [
    'schema', 'hostBindingSha256', 'planExpectationSha256', 'launchRequestSha256',
    'planSha256', 'evidenceSha256', 'observedAtMs', 'currentUntilMs',
    'browserAuthority',
  ], 'launch admission');
  const bound = LAUNCH_ADMISSIONS.get(value);
  const validatedAtMs = now(clock);
  if (!bound || bound.sourceIdentity !== sourceIdentity || bound.consumed === true
    || bound.hostAdmission !== hostAdmission
    || bound.launchRequestSha256 !== context.launchRequestSha256
    || bound.planSha256 !== context.planSha256
    || bound.planExpectationSha256 !== context.planExpectationSha256
    || bound.instanceId !== context.instanceId
    || bound.deadlineAtMs !== context.deadlineAtMs
    || admission.schema !== 'apc-browser-kernel-firecracker-launch-admission.v1'
    || admission.hostBindingSha256 !== HOST_BINDING_SHA256
    || admission.planExpectationSha256 !== context.planExpectationSha256
    || admission.launchRequestSha256 !== context.launchRequestSha256
    || admission.planSha256 !== context.planSha256
    || admission.browserAuthority !== false
    || !Number.isSafeInteger(admission.observedAtMs)
    || !Number.isSafeInteger(admission.currentUntilMs)
    || admission.currentUntilMs !== Math.min(
      context.deadlineAtMs,
      admission.observedAtMs + EVIDENCE_CURRENT_MS,
    )
    || admission.observedAtMs > validatedAtMs
    || admission.currentUntilMs <= validatedAtMs
    || admission.currentUntilMs > context.deadlineAtMs) {
    fail(
      'browser_kernel_firecracker_host_preflight_unproved',
      'launch admission is detached, stale, or already consumed',
    );
  }
  digest(admission.hostBindingSha256, 'hostBindingSha256');
  digest(admission.evidenceSha256, 'evidenceSha256');
  bound.consumed = true;
  return value;
}

/**
 * Source-owned native host admission. The default remains fail-closed because
 * it has no installed binary-pinned ioctl helper. Once that helper is supplied,
 * every collection also performs the branded active cgroup-v2 transaction;
 * the ordinary host probe cannot supply cgroup claims.
 */
export function createBrowserKernelFirecrackerHostPreflightSource({
  probe = defaultProbe,
  kvmHelperPort = null,
  cgroupV2PreflightSource = createInstalledBrowserKernelFirecrackerCgroupV2PreflightSource(),
  clock = PLATFORM_DATE_NOW,
} = {}) {
  const inspect = callable(probe, 'probe');
  const time = callable(clock, 'clock');
  // The default path always checks receipt freshness against the captured
  // platform clock. An injected factory clock remains the explicit test seam.
  const validationTime = clock === PLATFORM_DATE_NOW ? PLATFORM_REAL_CLOCK : time;
  if (kvmHelperPort !== null && !isPinnedKvmHelperPort(kvmHelperPort)) {
    fail(
      'browser_kernel_firecracker_host_preflight_configuration_invalid',
      'kvmHelperPort is not the pinned APC helper port',
    );
  }
  if (!isBrowserKernelFirecrackerCgroupV2PreflightSource(cgroupV2PreflightSource)) {
    fail(
      'browser_kernel_firecracker_host_preflight_configuration_invalid',
      'cgroupV2PreflightSource is not the branded APC active probe',
    );
  }
  const sourceIdentity = Object.freeze({});

  async function collect() {
    const startedAtMs = now(time);
    const probeResult = await settleBrowserKernelPortValue(inspect());
    const probeEvidence = checkedProbeEvidence(probeResult.value);
    if (kvmHelperPort === null) {
      fail(
        'browser_kernel_firecracker_host_preflight_helper_unavailable',
        'the pinned KVM ioctl helper is unavailable',
      );
    }
    const helperRequest = Object.freeze({
      schema: 'apc-browser-kernel-firecracker-kvm-helper-request.v1',
      hostBindingSha256: HOST_BINDING_SHA256,
      kvmDeviceEvidenceSha256: probeEvidence.kvmDeviceEvidenceSha256,
      browserAuthority: false,
    });
    const helperResult = await settleBrowserKernelPortValue(kvmHelperPort.query(helperRequest));
    const helper = helperResult.value;
    const helperCompletedAtMs = now(time);
    if (helperCompletedAtMs < startedAtMs || helperCompletedAtMs > startedAtMs + MAX_PROBE_MS) {
      fail('browser_kernel_firecracker_host_preflight_unproved', 'KVM evidence is not current');
    }
    const cgroupResult = await settleBrowserKernelPortValue(cgroupV2PreflightSource.probe());
    const cgroupEvidence = cgroupResult.value;
    const cgroupProjection = projectBrowserKernelFirecrackerCgroupV2HostEvidence(cgroupEvidence);
    const completedAtMs = now(time);
    if (completedAtMs < startedAtMs || completedAtMs > startedAtMs + MAX_PROBE_MS) {
      fail('browser_kernel_firecracker_host_preflight_unproved', 'host evidence is not current');
    }
    const evidence = checkedEvidence({
      ...probeEvidence,
      ...cgroupProjection,
      kvmApiVersion: helper.apiVersion,
      kvmHelperSourceSha256: helper.helperSourceSha256,
    });
    return Object.freeze({
      evidence,
      evidenceSha256: createHash('sha256').update(canonicalJson(evidence)).digest('hex'),
      observedAtMs: completedAtMs,
    });
  }

  const source = Object.freeze({
    expectation: Object.freeze({ ...HOST_BINDING, hostBindingSha256: HOST_BINDING_SHA256 }),
    async admitHost(value) {
      const request = checkedHostRequest(value);
      const collected = await collect();
      return hostAdmissionReceipt({
        planExpectationSha256: request.planExpectationSha256,
        evidenceSha256: collected.evidenceSha256,
        observedAtMs: collected.observedAtMs,
        sourceIdentity,
      });
    },
    validateHostAdmission(value, planExpectationSha256) {
      digest(planExpectationSha256, 'planExpectationSha256');
      checkedHostAdmission(value, planExpectationSha256, sourceIdentity, validationTime);
      return true;
    },
    validateLaunchAdmission(value, context) {
      consumeLaunchAdmission(value, context, sourceIdentity, validationTime);
      return true;
    },
    async admitLaunch(value) {
      const request = checkedLaunchRequest(value, time);
      const hostAdmission = checkedHostAdmission(
        request.hostAdmission,
        null,
        sourceIdentity,
        validationTime,
      );
      const collected = await collect();
      const observedAtMs = collected.observedAtMs;
      if (observedAtMs >= request.deadlineAtMs) {
        fail('browser_kernel_firecracker_host_preflight_unproved', 'launch evidence expired');
      }
      return launchAdmissionReceipt({
        hostAdmission,
        launchRequestSha256: request.launchRequestSha256,
        planSha256: request.planSha256,
        instanceId: request.instanceId,
        deadlineAtMs: request.deadlineAtMs,
        evidenceSha256: collected.evidenceSha256,
        observedAtMs,
        sourceIdentity,
      });
    },
  });
  SOURCES.add(source);
  return source;
}

/**
 * Production-only host composition. The generic factory remains useful for
 * candidate simulation, but it can never mint installed host authority even
 * when handed separately installed lower components.
 */
export function createInstalledBrowserKernelFirecrackerHostPreflightSource(...args) {
  if (args.length !== 0) {
    fail(
      'browser_kernel_firecracker_host_preflight_configuration_invalid',
      'installed host preflight accepts no caller configuration',
    );
  }
  const source = createBrowserKernelFirecrackerHostPreflightSource({
    probe: defaultProbe,
    kvmHelperPort: createInstalledBrowserKernelFirecrackerKvmHelperPort(),
    cgroupV2PreflightSource: createInstalledBrowserKernelFirecrackerCgroupV2PreflightSource(),
    clock: PLATFORM_DATE_NOW,
  });
  INSTALLED_SOURCES.add(source);
  return source;
}

export function isBrowserKernelFirecrackerHostPreflightSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

/**
 * Identifies only the zero-argument installed host root. Independently branded
 * lower components cannot be recomposed by a caller into installed authority.
 */
export function isInstalledBrowserKernelFirecrackerHostPreflightSource(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_SOURCES.has(value));
}

export function validateBrowserKernelFirecrackerHostPreflightEvidence(value) {
  return checkedEvidence(value);
}

export function browserKernelFirecrackerHostPreflightVersion() {
  return 'b4-browser-kernel-firecracker-host-preflight-v4';
}
