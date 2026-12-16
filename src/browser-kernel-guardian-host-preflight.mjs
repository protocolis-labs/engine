import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, lstat, realpath } from 'node:fs/promises';
import { dirname } from 'node:path/posix';

import { isBrowserKernelPrivateInstalledCgroupParentCustody,
  readBrowserKernelPrivateInstalledActiveCgroupParentCustody } from './browser-kernel-private-installed-cgroup-parent.mjs';
import { BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT } from './browser-kernel-guardian-cgroup-leaf.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_KVM_HELPER_BINARY_SHA256,
  BROWSER_KERNEL_GUARDIAN_KVM_HELPER_BINARY_SIZE,
  BROWSER_KERNEL_GUARDIAN_KVM_HELPER_PATH,
  BROWSER_KERNEL_GUARDIAN_KVM_HELPER_SOURCE_SHA256,
  browserKernelGuardianFirecrackerKvmHelperRecoveryOwner,
  createInstalledBrowserKernelGuardianFirecrackerKvmHelperPort,
  isBrowserKernelGuardianFirecrackerKvmHelperCandidatePort,
  isInstalledBrowserKernelGuardianFirecrackerKvmHelperPort,
} from './browser-kernel-guardian-installed-kvm-helper.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
  settleBrowserKernelPortValue,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING } from './browser-kernel-guardian-namespace-binding.mjs';

const SOURCES = new WeakSet();
const INSTALLED_SOURCES = new WeakSet();
const HOST_ADMISSIONS = new WeakMap();
const LAUNCH_ADMISSIONS = new WeakMap();
const RECOVERY_OWNERS = new WeakMap();
const FAILURE_CAUSES = new WeakMap();
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const MAX_PROBE_MS = 5_000;
const EVIDENCE_CURRENT_MS = 1_000;
const PLATFORM_DATE_NOW = Date.now;
const PLATFORM_REAL_CLOCK = Date.now.bind(Date);
const PLATFORM_SET_TIMEOUT = setTimeout;
const PLATFORM_CLEAR_TIMEOUT = clearTimeout;
const PLATFORM_ABORT_CONTROLLER = AbortController;

const HOST_BINDING = Object.freeze({
  schema: 'apc-browser-kernel-guardian-host-binding.v3',
  hostOs: 'linux', hostArchitecture: 'arm64', kvmPath: '/dev/kvm',
  cgroupAdmissionStage: 'original_leaf_before_outer_effects',
  parentCustodyEvidenceSchema: 'apc-private-active-cgroup-parent-custody.v1',
  ipPath: '/usr/sbin/ip',
  kvmHelperSourceSha256: BROWSER_KERNEL_GUARDIAN_KVM_HELPER_SOURCE_SHA256,
  kvmHelperBinarySha256: BROWSER_KERNEL_GUARDIAN_KVM_HELPER_BINARY_SHA256,
  kvmHelperBinarySize: BROWSER_KERNEL_GUARDIAN_KVM_HELPER_BINARY_SIZE,
  kvmHelperPath: BROWSER_KERNEL_GUARDIAN_KVM_HELPER_PATH,
});
const HOST_BINDING_SHA256 = createHash('sha256').update(canonicalJson(HOST_BINDING)).digest('hex');

export class BrowserKernelGuardianHostPreflightError extends Error {
  constructor(code, message) { super(message); this.name = 'BrowserKernelGuardianHostPreflightError'; this.code = code; }
}
function fail(code, message) { throw new BrowserKernelGuardianHostPreflightError(code, message); }
function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_host_preflight_invalid', field,
  });
}
function plain(value, keys, field) {
  const snapshot = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_guardian_host_preflight_invalid', field,
  });
  return snapshotBrowserKernelExactRecord(snapshot, keys, {
    fail, code: 'browser_kernel_guardian_host_preflight_invalid', field,
  });
}
function callable(value, field) {
  if (typeof value !== 'function') fail('browser_kernel_guardian_host_preflight_configuration_invalid', `${field} is unavailable`);
  return value;
}
function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail('browser_kernel_guardian_host_preflight_invalid', `${field} must be SHA-256`);
  return value;
}
function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) fail('browser_kernel_guardian_host_preflight_invalid', `${field} must be a UUID`);
  return value;
}
function now(clock) {
  const value = clock();
  if (!Number.isSafeInteger(value) || value < 0) fail('browser_kernel_guardian_host_preflight_unproved', 'host preflight clock is invalid');
  return value;
}
// This bounds only a caller's wait. The operation and its eventual result stay
// retained by the source-private ledger; no losing promise is discarded.
function boundedJoin(pending, milliseconds, timeout) {
  return new Promise((resolve, reject) => {
    const timer = PLATFORM_SET_TIMEOUT(() => reject(timeout()), milliseconds);
    pending.then(value => { PLATFORM_CLEAR_TIMEOUT(timer); resolve(value); },
      error => { PLATFORM_CLEAR_TIMEOUT(timer); reject(error); });
  });
}
export function browserKernelGuardianHostPreflightRecoveryOwner(error) {
  return error && (typeof error === 'object' || typeof error === 'function')
    ? RECOVERY_OWNERS.get(error) ?? null : null;
}
function checkedParentCustody(value) {
  const result = plain(value, ['schema', 'phase', 'provenanceSha256', 'hierarchyCurrentnessProved', 'browserAuthority'], 'active parent custody');
  if (result.schema !== HOST_BINDING.parentCustodyEvidenceSchema || result.phase !== 'active'
    || result.hierarchyCurrentnessProved !== false || result.browserAuthority !== false) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'original active parent custody is unproved');
  }
  digest(result.provenanceSha256, 'parent provenance'); return Object.freeze(result);
}

function checkedHelperPort(value, { installed }) {
  if (!(installed
    ? isInstalledBrowserKernelGuardianFirecrackerKvmHelperPort(value)
    : isBrowserKernelGuardianFirecrackerKvmHelperCandidatePort(value))) {
    fail(
      'browser_kernel_guardian_host_preflight_configuration_invalid',
      'guardian KVM helper port has the wrong source brand',
    );
  }
  const port = snapshotBrowserKernelResourceRecord(value, {
    data: ['expectation'], methods: ['query'],
  }, {
    fail,
    code: 'browser_kernel_guardian_host_preflight_configuration_invalid',
    field: 'guardian KVM helper port',
  });
  const expectation = snapshotBrowserKernelExactRecord(
    snapshotBrowserKernelPlainData(port.expectation, {
      fail,
      code: 'browser_kernel_guardian_host_preflight_configuration_invalid',
      field: 'guardian KVM helper expectation',
    }), [
      'schema', 'helperSourceSha256', 'helperBinarySha256', 'helperPath',
      'inheritedKvmFd', 'browserAuthority',
    ], {
      fail,
      code: 'browser_kernel_guardian_host_preflight_configuration_invalid',
      field: 'guardian KVM helper expectation',
    },
  );
  if (expectation.schema !== 'apc-browser-kernel-guardian-kvm-helper-expectation.v1'
    || expectation.helperSourceSha256 !== HOST_BINDING.kvmHelperSourceSha256
    || expectation.helperBinarySha256 !== HOST_BINDING.kvmHelperBinarySha256
    || expectation.helperPath !== HOST_BINDING.kvmHelperPath
    || expectation.inheritedKvmFd !== 3
    || expectation.browserAuthority !== false) {
    fail(
      'browser_kernel_guardian_host_preflight_configuration_invalid',
      'guardian KVM helper expectation is detached',
    );
  }
  return Object.freeze({ query: port.query });
}

function checkedProbe(value) {
  value = exact(value, ['hostOs', 'hostArchitecture', 'effectiveUid', 'kvmCharacterDevice', 'kvmDeviceEvidenceSha256', 'ipToolAvailable'], 'host probe evidence');
  digest(value.kvmDeviceEvidenceSha256, 'kvmDeviceEvidenceSha256');
  if (value.hostOs !== 'linux' || value.hostArchitecture !== 'arm64' || value.effectiveUid !== 0
    || value.kvmCharacterDevice !== true || value.ipToolAvailable !== true) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'ARM host prerequisites are unproved');
  }
  return Object.freeze({ ...value });
}
async function defaultProbe() {
  if (process.platform !== HOST_BINDING.hostOs || process.arch !== HOST_BINDING.hostArchitecture) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'installed ARM host platform is unsupported');
  }
  const [kvm, resolvedIp] = await Promise.all([
    lstat(HOST_BINDING.kvmPath, { bigint: true }), realpath(HOST_BINDING.ipPath),
  ]);
  const ipAncestors = [];
  for (let current = dirname(resolvedIp); ; current = dirname(current)) {
    ipAncestors.push(current);
    if (current === '/') break;
  }
  const ipResults = await Promise.all([
    lstat(resolvedIp),
    ...ipAncestors.map(path => lstat(path)),
    access(resolvedIp, fsConstants.X_OK),
  ]);
  const ip = ipResults[0];
  const ipDirectories = ipResults.slice(1, -1);
  const ipSafe = ip.isFile() && !ip.isSymbolicLink() && ip.uid === 0
    && (ip.mode & 0o022) === 0
    && ipDirectories.every(directory => directory.isDirectory()
      && !directory.isSymbolicLink() && directory.uid === 0
      && (directory.mode & 0o022) === 0);
  if (!ipSafe) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'resolved ip utility is not root controlled');
  }
  if (!kvm.isCharacterDevice() || kvm.isSymbolicLink() || kvm.uid !== 0n
    || (kvm.mode & 0o002n) !== 0n) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'KVM device is not safely owned');
  }
  const kvmIdentity = Object.freeze({
    schema: 'apc-browser-kernel-guardian-kvm-device-evidence.v1',
    device: String(kvm.dev), inode: String(kvm.ino), rawDevice: String(kvm.rdev),
    ownerUid: Number(kvm.uid), ownerGid: Number(kvm.gid),
    mode: Number(kvm.mode), links: Number(kvm.nlink),
  });
  if (![kvmIdentity.ownerUid, kvmIdentity.ownerGid, kvmIdentity.mode, kvmIdentity.links]
    .every(Number.isSafeInteger)) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'KVM metadata is not exactly representable');
  }
  return Object.freeze({
    hostOs: process.platform, hostArchitecture: process.arch,
    effectiveUid: typeof process.geteuid === 'function' ? process.geteuid() : -1,
    kvmCharacterDevice: true,
    kvmDeviceEvidenceSha256: createHash('sha256').update(canonicalJson(kvmIdentity)).digest('hex'),
    ipToolAvailable: true,
  });
}
function checkedEvidence(value, helperSourceSha256) {
  value = exact(value, ['hostOs', 'hostArchitecture', 'effectiveUid', 'kvmCharacterDevice', 'kvmDeviceEvidenceSha256',
    'kvmApiVersion', 'kvmHelperSourceSha256', 'parentCustody', 'ipToolAvailable'], 'host preflight evidence');
  digest(value.kvmDeviceEvidenceSha256, 'kvmDeviceEvidenceSha256');
  const parentCustody = checkedParentCustody(value.parentCustody);
  if (value.hostOs !== 'linux' || value.hostArchitecture !== 'arm64' || value.effectiveUid !== 0
    || value.kvmCharacterDevice !== true || value.kvmApiVersion !== 12
    || value.kvmHelperSourceSha256 !== helperSourceSha256
    || value.ipToolAvailable !== true) {
    fail('browser_kernel_guardian_host_preflight_unproved', 'ARM host evidence is unproved');
  }
  return Object.freeze({ ...value, parentCustody });
}

const GRANT_KEYS = Object.freeze(['schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256', 'imageSha256', 'capabilityProfileSha256', 'expiresAtMs', 'browserAuthority', 'publicBrowserApi']);
function checkedGrant(value, clock) {
  const grant = plain(value, GRANT_KEYS, 'target launch grant');
  const checkedAtMs = now(clock);
  uuid(grant.slotId, 'grant.slotId');
  uuid(grant.leaseId, 'grant.leaseId');
  for (const field of [
    'flowGrantSha256', 'componentSetSha256', 'imageSha256', 'capabilityProfileSha256',
  ]) {
    digest(grant[field], `grant.${field}`);
  }
  if (grant.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || grant.browserAuthority !== false || grant.publicBrowserApi !== false
    || !Number.isSafeInteger(grant.expiresAtMs)
    || grant.expiresAtMs <= checkedAtMs
    || grant.expiresAtMs > checkedAtMs + 5 * 60_000) {
    fail('browser_kernel_guardian_host_preflight_invalid', 'target launch grant is invalid');
  }
  return Object.freeze(grant);
}
function launchHash(grant) {
  return createHash('sha256').update(`APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`).digest('hex');
}
function checkedHostRequest(value) {
  value = exact(value, ['schema', 'planExpectationSha256', 'browserAuthority'], 'host admission request');
  if (value.schema !== 'apc-browser-kernel-guardian-host-admission-request.v1' || value.browserAuthority !== false) fail('browser_kernel_guardian_host_preflight_invalid', 'host admission request is invalid');
  digest(value.planExpectationSha256, 'planExpectationSha256'); return Object.freeze({ ...value });
}
function checkedLaunchRequest(value, clock) {
  value = exact(value, ['schema', 'hostAdmission', 'grant', 'launchRequestSha256', 'planSha256', 'instanceId', 'deadlineAtMs', 'cgroupParent', 'networkNamespaceBinding', 'browserAuthority'], 'launch admission request');
  const grant = checkedGrant(value.grant, clock); const current = now(clock);
  if (value.schema !== 'apc-browser-kernel-guardian-launch-admission-request.v2' || value.browserAuthority !== false
    || value.launchRequestSha256 !== launchHash(grant) || !Number.isSafeInteger(value.deadlineAtMs) || value.deadlineAtMs <= current || value.deadlineAtMs > current + 90_000 || value.deadlineAtMs > grant.expiresAtMs
    || value.cgroupParent !== BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT || !UUID.test(value.instanceId ?? '')
    || value.networkNamespaceBinding !== BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING) {
    fail('browser_kernel_guardian_host_preflight_invalid', 'guardian launch admission request is detached');
  }
  digest(value.launchRequestSha256, 'launchRequestSha256'); digest(value.planSha256, 'planSha256');
  return Object.freeze({ ...value, grant });
}
function hostReceipt({ planExpectationSha256, evidenceSha256, observedAtMs, sourceIdentity }) {
  const receipt = Object.freeze({ schema: 'apc-browser-kernel-guardian-host-admission.v2', hostBindingSha256: HOST_BINDING_SHA256, planExpectationSha256, evidenceSha256, observedAtMs, currentUntilMs: observedAtMs + EVIDENCE_CURRENT_MS, browserAuthority: false });
  HOST_ADMISSIONS.set(receipt, Object.freeze({ sourceIdentity, planExpectationSha256 })); return receipt;
}
function checkedHostAdmission(value, planExpectationSha256, sourceIdentity, clock) {
  const receipt = exact(value, ['schema', 'hostBindingSha256', 'planExpectationSha256', 'evidenceSha256', 'observedAtMs', 'currentUntilMs', 'browserAuthority'], 'host admission');
  const bound = HOST_ADMISSIONS.get(value); const current = now(clock);
  if (!bound || bound.sourceIdentity !== sourceIdentity || receipt.schema !== 'apc-browser-kernel-guardian-host-admission.v2' || receipt.hostBindingSha256 !== HOST_BINDING_SHA256 || receipt.planExpectationSha256 !== planExpectationSha256 || bound.planExpectationSha256 !== planExpectationSha256 || receipt.browserAuthority !== false || !Number.isSafeInteger(receipt.observedAtMs) || receipt.currentUntilMs !== receipt.observedAtMs + EVIDENCE_CURRENT_MS || receipt.observedAtMs > current || receipt.currentUntilMs <= current) fail('browser_kernel_guardian_host_preflight_unproved', 'guardian host admission is detached');
  digest(receipt.evidenceSha256, 'evidenceSha256'); return value;
}
function checkedLaunchContext(value, clock) {
  value = exact(value, ['hostAdmission', 'grant', 'launchRequestSha256', 'planSha256', 'planExpectationSha256', 'instanceId', 'deadlineAtMs'], 'launch admission validation context');
  const grant = checkedGrant(value.grant, clock);
  if (value.launchRequestSha256 !== launchHash(grant) || !UUID.test(value.instanceId ?? '') || !Number.isSafeInteger(value.deadlineAtMs) || value.deadlineAtMs > grant.expiresAtMs) fail('browser_kernel_guardian_host_preflight_invalid', 'guardian launch validation context is detached');
  digest(value.launchRequestSha256, 'launchRequestSha256'); digest(value.planSha256, 'planSha256'); digest(value.planExpectationSha256, 'planExpectationSha256');
  return Object.freeze({ ...value, grant });
}
function launchReceipt({ hostAdmission, request, evidenceSha256, observedAtMs, sourceIdentity }) {
  const receipt = Object.freeze({ schema: 'apc-browser-kernel-guardian-launch-admission.v2', hostBindingSha256: HOST_BINDING_SHA256, planExpectationSha256: hostAdmission.planExpectationSha256, launchRequestSha256: request.launchRequestSha256, planSha256: request.planSha256, evidenceSha256, observedAtMs, currentUntilMs: Math.min(request.deadlineAtMs, observedAtMs + EVIDENCE_CURRENT_MS), browserAuthority: false });
  LAUNCH_ADMISSIONS.set(receipt, { sourceIdentity, hostAdmission, grant: request.grant, launchRequestSha256: request.launchRequestSha256, planSha256: request.planSha256, planExpectationSha256: hostAdmission.planExpectationSha256, instanceId: request.instanceId, deadlineAtMs: request.deadlineAtMs, consumed: false });
  return receipt;
}

/**
 * Candidate ARM guardian host preflight. Its receipts prove only a fresh join
 * of host observations and immutable grant data; they never authorize a
 * website action or establish allocator issuance. The installed coordinator
 * must retain the source-private allocator/target-host grant binding before it
 * can consume a receipt as launch admission. A plan-local lease or a caller
 * hash alone never establishes admission. A failed collection permanently
 * quarantines this source. Its private recovery owner retains the original
 * operation and joins lower-layer cleanup; recovery never grants admission.
 */
function createGuardianHostPreflightSource({
  probe,
  createKvmHelperPort,
  readParentCustody,
  clock = PLATFORM_DATE_NOW,
  collectionTimeoutMs = MAX_PROBE_MS,
} = {}, { installed = false } = {}) {
  const inspect = callable(probe, 'probe');
  const time = callable(clock, 'clock');
  const validationTime = clock === PLATFORM_DATE_NOW ? PLATFORM_REAL_CLOCK : time;
  const createHelper = callable(createKvmHelperPort, 'guardian KVM helper factory');
  const readParent = callable(readParentCustody, 'original parent custody reader');
  if (!Number.isSafeInteger(collectionTimeoutMs) || collectionTimeoutMs < 1
    || collectionTimeoutMs > MAX_PROBE_MS) {
    fail('browser_kernel_guardian_host_preflight_configuration_invalid', 'collection timeout is invalid');
  }
  const helperSourceSha256 = HOST_BINDING.kvmHelperSourceSha256;
  const sourceIdentity = Object.freeze({});
  const launchClaims = new Set();
  let collecting = false;
  let quarantined = false;

  function assertHealthy() {
    if (quarantined) {
      fail(
        'browser_kernel_guardian_host_preflight_quarantined',
        'guardian host preflight is quarantined after an unproved collection',
      );
    }
  }

  function reserveLaunchClaims(request) {
    const claims = [
      `slot:${request.grant.slotId}`,
      `lease:${request.grant.leaseId}`,
      `instance:${request.instanceId}`,
      `request:${request.launchRequestSha256}`,
    ];
    if (claims.some(claim => launchClaims.has(claim))) {
      fail(
        'browser_kernel_guardian_host_preflight_replayed',
        'guardian launch identity is already reserved',
      );
    }
    // Never release a reservation after an error. This source proves only
    // same-process host/grant data, but must still never mint duplicate host
    // admission for the same allocator-bound launch identity.
    for (const claim of claims) launchClaims.add(claim);
  }

  function retainFailure(operation, cause, timeout = false) {
    // Always mint our own exact error identity. A caller may reuse the same
    // thrown object in two stages/sources; it cannot replace another owner.
    const error = new BrowserKernelGuardianHostPreflightError(
      timeout ? 'browser_kernel_guardian_host_preflight_timeout'
        : 'browser_kernel_guardian_host_preflight_unproved',
      timeout ? 'guardian host preflight timed out; recovery retains the original operation'
        : 'guardian host preflight is unproved; recovery retains original cleanup',
    );
    FAILURE_CAUSES.set(error, cause);
    RECOVERY_OWNERS.set(error, operation.owner);
    return error;
  }

  function cancel(operation) {
    quarantined = true;
    operation.cancelled = true;
    operation.controller.abort();
  }

  function assertActive(operation) {
    if (operation.cancelled || now(time) >= operation.deadlineAtMs) {
      cancel(operation);
      throw retainFailure(operation, undefined, true);
    }
    assertHealthy();
  }

  function createOperation(deadlineAtMs) {
    const operation = { deadlineAtMs, controller: new PLATFORM_ABORT_CONTROLLER(),
      cancelled: false, stage: 'probe', settled: false, completion: null,
      nestedOwner: null, closureUnproved: false, reconciliation: null, owner: null };
    const snapshot = () => Object.freeze({
      schema: 'apc-browser-kernel-guardian-host-preflight-recovery.v1',
      stage: operation.stage, operationPending: !operation.settled,
      reconciliationPending: operation.reconciliation !== null,
      closureProved: operation.settled && !operation.closureUnproved
        && operation.nestedOwner === null,
      sourceQuarantined: quarantined, browserAuthority: false,
    });
    operation.owner = Object.freeze({
      snapshot,
      async recover(value) {
        value = exact(value, ['deadlineAtMs'], 'preflight recovery request');
        const remaining = value.deadlineAtMs - now(validationTime);
        if (!Number.isSafeInteger(value.deadlineAtMs) || remaining <= 0 || remaining > MAX_PROBE_MS) {
          fail('browser_kernel_guardian_host_preflight_invalid', 'recovery deadline is invalid');
        }
        if (operation.reconciliation === null) {
          // Reserve before any lower-level callback can re-enter. The one
          // reconciliation remains retained after a caller's wait expires.
          const reconciliation = Promise.resolve().then(async () => {
            await operation.completion;
            if (operation.nestedOwner !== null) {
              const owner = operation.nestedOwner;
              await settleBrowserKernelPortValue(owner.reconcile());
              const closed = (await settleBrowserKernelPortValue(owner.attestClosed())).value;
              if (closed === true) operation.nestedOwner = null;
            }
            return !operation.closureUnproved && operation.nestedOwner === null;
          });
          operation.reconciliation = reconciliation;
          reconciliation.then(() => {
            if (operation.reconciliation === reconciliation) operation.reconciliation = null;
          }, () => {
            if (operation.reconciliation === reconciliation) operation.reconciliation = null;
          });
        }
        try {
          return await boundedJoin(operation.reconciliation, remaining,
            () => retainFailure(operation, undefined, true));
        } catch (error) {
          if (browserKernelGuardianHostPreflightRecoveryOwner(error) === operation.owner) throw error;
          throw retainFailure(operation, error, now(validationTime) >= value.deadlineAtMs);
        }
      },
    });
    return operation;
  }

  async function stage(operation, name, invoke, resourceBearing = false) {
    assertActive(operation);
    operation.stage = name;
    let result;
    try {
      result = await settleBrowserKernelPortValue(invoke());
    } catch (error) {
      if (resourceBearing) {
        operation.nestedOwner = browserKernelGuardianFirecrackerKvmHelperRecoveryOwner(error);
        if (operation.nestedOwner === null) operation.closureUnproved = true;
      }
      throw error;
    }
    assertActive(operation);
    return result.value;
  }

  async function collectUnsafe(operation) {
    const started = now(time);
    // No temporary cgroup probe. This is active original custody/provenance,
    // not hierarchy freshness. Actual leaf admission is mandatory downstream.
    const parentBefore = checkedParentCustody(await stage(operation, 'parentCustody', () => readParent()));
    const probe = checkedProbe(await stage(operation, 'probe', () => inspect()));
    assertActive(operation);
    const helperPort = checkedHelperPort(createHelper(), { installed });
    const helperRequest = Object.freeze({ schema: 'apc-browser-kernel-guardian-kvm-helper-request.v1', hostBindingSha256: HOST_BINDING_SHA256, kvmDeviceEvidenceSha256: probe.kvmDeviceEvidenceSha256, browserAuthority: false });
    const helper = snapshotBrowserKernelExactRecord(
      snapshotBrowserKernelPlainData(
        await stage(operation, 'helper', () => helperPort.query(helperRequest, operation.controller.signal), true),
        {
          fail,
          code: 'browser_kernel_guardian_host_preflight_unproved',
          field: 'guardian KVM helper result',
        },
      ), [
        'schema', 'hostBindingSha256', 'kvmDeviceEvidenceSha256', 'apiVersion',
        'helperSourceSha256', 'browserAuthority',
      ], {
        fail,
        code: 'browser_kernel_guardian_host_preflight_unproved',
        field: 'guardian KVM helper result',
      },
    );
    if (helper.schema !== 'apc-browser-kernel-guardian-kvm-helper-result.v1'
      || helper.hostBindingSha256 !== HOST_BINDING_SHA256
      || helper.kvmDeviceEvidenceSha256 !== probe.kvmDeviceEvidenceSha256
      || helper.helperSourceSha256 !== helperSourceSha256
      || helper.browserAuthority !== false || helper.apiVersion !== 12) {
      fail('browser_kernel_guardian_host_preflight_unproved', 'guardian KVM helper evidence is detached');
    }
    const parentCustody = checkedParentCustody(await stage(operation, 'parentCustody', () => readParent()));
    if (canonicalJson(parentBefore) !== canonicalJson(parentCustody)) {
      fail('browser_kernel_guardian_host_preflight_unproved', 'original parent custody changed during collection');
    }
    const observedAtMs = now(time);
    if (observedAtMs < started || observedAtMs > started + MAX_PROBE_MS) fail('browser_kernel_guardian_host_preflight_unproved', 'guardian host evidence is not current');
    const evidence = checkedEvidence({
      ...probe,
      parentCustody,
      kvmApiVersion: helper.apiVersion,
      kvmHelperSourceSha256: helper.helperSourceSha256,
    }, helperSourceSha256);
    return Object.freeze({
      evidenceSha256: createHash('sha256').update(canonicalJson(evidence)).digest('hex'),
      observedAtMs,
    });
  }

  async function collect(launchDeadlineAtMs = Infinity) {
    assertHealthy();
    if (collecting) {
      fail(
        'browser_kernel_guardian_host_preflight_busy',
        'guardian host preflight collection is already in progress',
      );
    }
    // Reserve synchronously before any caller-controlled parent reader, probe,
    // or helper can yield/re-enter. A second collection cannot publish
    // a receipt after the first has failed and quarantined this source.
    collecting = true;
    const operation = createOperation(Math.min(now(time) + collectionTimeoutMs, launchDeadlineAtMs));
    operation.completion = Promise.resolve().then(() => collectUnsafe(operation)).then(
      evidence => { operation.settled = true; return { ok: true, evidence }; },
      error => { operation.settled = true; return { ok: false, error }; },
    );
    try {
      const result = await boundedJoin(operation.completion,
        Math.max(1, operation.deadlineAtMs - now(time)), () => {
          cancel(operation);
          return retainFailure(operation, undefined, true);
        });
      if (!result.ok) throw result.error;
      assertActive(operation);
      return { evidence: result.evidence, operation };
    } catch (error) {
      // The helper owns descriptors. A later fresh helper must not conceal an
      // unknown close or cleanup outcome from an earlier collection.
      cancel(operation);
      if (browserKernelGuardianHostPreflightRecoveryOwner(error) === operation.owner) throw error;
      throw retainFailure(operation, error);
    } finally {
      collecting = false;
    }
  }
  function publish(operation, makeReceipt) {
    try {
      assertActive(operation);
      return makeReceipt();
    } catch (error) {
      cancel(operation);
      if (browserKernelGuardianHostPreflightRecoveryOwner(error) === operation.owner) throw error;
      throw retainFailure(operation, error);
    }
  }
  const source = Object.freeze({
    expectation: Object.freeze({
      ...HOST_BINDING,
      hostBindingSha256: HOST_BINDING_SHA256,
      helperSourceSha256,
    }),
    async admitHost(value) {
      assertHealthy();
      const request = checkedHostRequest(value);
      const { evidence, operation } = await collect();
      return publish(operation, () => hostReceipt({
        ...evidence,
        planExpectationSha256: request.planExpectationSha256,
        sourceIdentity,
      }));
    },
    validateHostAdmission(value, planExpectationSha256) {
      assertHealthy();
      digest(planExpectationSha256, 'planExpectationSha256');
      checkedHostAdmission(value, planExpectationSha256, sourceIdentity, validationTime);
      return true;
    },
    async admitLaunch(value) {
      assertHealthy();
      const request = checkedLaunchRequest(value, time);
      // Retrieve the expectation only from the private receipt ledger. Do not
      // read a field from a caller-supplied host-admission object before its
      // exact identity is proved.
      const hostBound = HOST_ADMISSIONS.get(request.hostAdmission);
      const planExpectationSha256 = hostBound?.sourceIdentity === sourceIdentity
        ? hostBound.planExpectationSha256 : null;
      if (planExpectationSha256 === null) {
        fail('browser_kernel_guardian_host_preflight_unproved', 'guardian host admission is detached');
      }
      const hostAdmission = checkedHostAdmission(
        request.hostAdmission,
        planExpectationSha256,
        sourceIdentity,
        validationTime,
      );
      reserveLaunchClaims(request);
      const { evidence, operation } = await collect(request.deadlineAtMs);
      return publish(operation, () => launchReceipt({ hostAdmission, request, ...evidence, sourceIdentity }));
    },
    validateLaunchAdmission(value, contextValue) {
      assertHealthy();
      const context = checkedLaunchContext(contextValue, validationTime);
      const hostAdmission = checkedHostAdmission(
        context.hostAdmission,
        context.planExpectationSha256,
        sourceIdentity,
        validationTime,
      );
      const receipt = exact(value, [
        'schema', 'hostBindingSha256', 'planExpectationSha256',
        'launchRequestSha256', 'planSha256', 'evidenceSha256', 'observedAtMs',
        'currentUntilMs', 'browserAuthority',
      ], 'launch admission');
      const bound = LAUNCH_ADMISSIONS.get(value);
      const current = now(validationTime);
      if (!bound || bound.sourceIdentity !== sourceIdentity || bound.consumed
        || bound.hostAdmission !== hostAdmission
        || canonicalJson(bound.grant) !== canonicalJson(context.grant)
        || bound.launchRequestSha256 !== context.launchRequestSha256
        || bound.planSha256 !== context.planSha256
        || bound.planExpectationSha256 !== context.planExpectationSha256
        || bound.instanceId !== context.instanceId
        || bound.deadlineAtMs !== context.deadlineAtMs
        || receipt.schema !== 'apc-browser-kernel-guardian-launch-admission.v2'
        || receipt.hostBindingSha256 !== HOST_BINDING_SHA256
        || receipt.planExpectationSha256 !== context.planExpectationSha256
        || receipt.launchRequestSha256 !== context.launchRequestSha256
        || receipt.planSha256 !== context.planSha256
        || receipt.browserAuthority !== false
        || !Number.isSafeInteger(receipt.observedAtMs)
        || receipt.currentUntilMs !== Math.min(
          context.deadlineAtMs,
          receipt.observedAtMs + EVIDENCE_CURRENT_MS,
        )
        || receipt.observedAtMs > current || receipt.currentUntilMs <= current
        || receipt.currentUntilMs > context.deadlineAtMs) {
        fail(
          'browser_kernel_guardian_host_preflight_unproved',
          'guardian launch admission is detached, stale, or consumed',
        );
      }
      digest(receipt.evidenceSha256, 'evidenceSha256');
      bound.consumed = true;
      return true;
    },
  });
  SOURCES.add(source); return source;
}

/** Candidate-only ARM guardian host preflight. */
export function createBrowserKernelGuardianHostPreflightSource(options = {}) {
  const checked = snapshotBrowserKernelShallowRecord(options, { fail,
    code: 'browser_kernel_guardian_host_preflight_configuration_invalid', field: 'candidate preflight options' });
  if (Object.keys(checked).some(key => !['probe', 'createKvmHelperPort', 'readParentCustody', 'clock', 'collectionTimeoutMs'].includes(key))) {
    fail('browser_kernel_guardian_host_preflight_configuration_invalid', 'candidate preflight has obsolete or unknown dependencies');
  }
  return createGuardianHostPreflightSource(checked, { installed: false });
}

/** Installed ARM root: fixed real hardware/helper and original private parent.
 * No-argument construction is a no-effect source identity only; collection
 * refuses before hardware effects until the foundation supplies its parent.
 */
export function createInstalledBrowserKernelGuardianHostPreflightSource(...args) {
  if (args.length > 1 || args.length === 1 && !isBrowserKernelPrivateInstalledCgroupParentCustody(args[0])) {
    fail('browser_kernel_guardian_host_preflight_configuration_invalid', 'installed guardian host preflight accepts only its original private parent');
  }
  const parent = args[0] ?? null;
  const source = createGuardianHostPreflightSource({
    probe: defaultProbe,
    createKvmHelperPort: () => createInstalledBrowserKernelGuardianFirecrackerKvmHelperPort(),
    readParentCustody: () => readBrowserKernelPrivateInstalledActiveCgroupParentCustody(parent),
    clock: PLATFORM_DATE_NOW,
  }, { installed: true });
  INSTALLED_SOURCES.add(source); return source;
}
export function isBrowserKernelGuardianHostPreflightSource(value) { return Boolean(value && typeof value === 'object' && SOURCES.has(value)); }
export function isInstalledBrowserKernelGuardianHostPreflightSource(value) { return Boolean(value && typeof value === 'object' && INSTALLED_SOURCES.has(value)); }
export function browserKernelGuardianHostPreflightVersion() { return 'b1-browser-kernel-guardian-host-preflight-v2'; }
