import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  isR3SourceOwnedJournalApi,
  readR3SourceOwnedPinnedGoal,
  readR3SourceOwnedNativeClaimBinding,
  readR3SourceOwnedNativeSnapshot,
} from './attempt-journal.mjs';
import { goalContractDigest } from './goal-contract.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
  BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
} from './browser-kernel-firecracker-r3-loopback-bootstrap.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256,
  createPinnedBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

// Captured before callers can monkey-patch Date.now. Port callers never supply
// clocks; durable owners supply observed timestamps that are checked here.
const MODULE_NOW = Date.now.bind(Date);
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const MAX_LEASE_MS = 5 * 60_000;
const COLD_BOOTSTRAP_LEASE_MS = 60_000;

const JOURNAL_PORTS = new WeakSet();
const LIFECYCLE_PORTS = new WeakSet();
const ADMISSION_SOURCES = new WeakSet();
const COLD_BOOTSTRAP_JOURNALS = new WeakSet();
const JOURNAL_RESERVATIONS = new WeakMap();
const RESERVATIONS = new WeakMap();
const GRANTS = new WeakMap();
const LIFECYCLE_LAUNCHES = new WeakMap();
const LAUNCHES = new WeakMap();
const LIFECYCLE_TEARDOWNS = new WeakMap();
const TEARDOWNS = new WeakMap();
const SETTLEMENTS = new WeakMap();
const FINAL_RECEIPTS = new WeakMap();

export const BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_ADMISSION_SCHEMA =
  'apc-browser-kernel-firecracker-r3-native-admission.v2';
export const BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_PERSISTED_SCHEMA =
  'apc-browser-kernel-firecracker-r3-native-admission-persisted.v2';
export const BROWSER_KERNEL_FIRECRACKER_R3_COLD_NATIVE_PERSISTED_SCHEMA =
  'apc-browser-kernel-firecracker-r3-native-admission-persisted.v3';
export const BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_TEARDOWN_FACTS = Object.freeze([
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed', 'networkNamespaceGone',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
]);

const DURABLE_KEYS = Object.freeze([
  'schema', 'attemptId', 'claimRootSha256', 'runtimeBindingSha256',
  'runtimeSourceSha256', 'ownerNonceSha256', 'ownerGeneration', 'expiresAtMs',
  'createdMs', 'updatedMs', 'phase', 'dispatchCount', 'lastCaptureSha256',
  'dispatchSha256', 'responseWitnessSha256', 'closureStatus',
  'automaticRedispatch', 'candidateOnly', 'grantsAuthority', 'browserAuthority',
]);
const GRANT_KEYS = Object.freeze([
  'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
  'imageSha256', 'capabilityProfileSha256', 'expiresAtMs',
  'browserAuthority', 'publicBrowserApi',
]);
const REQUEST_KEYS = Object.freeze([
  'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
  'privateTransport', 'externalListenerCount', 'candidateOnly',
]);
const LAUNCH_EVIDENCE_KEYS = Object.freeze([
  'schema', 'launchRequestSha256', 'targetId', 'processIdentitySha256',
  'netnsIdentitySha256', 'proxyBindingSha256', 'rootfsSha256', 'planSha256',
  'componentSetSha256', 'imageSha256', 'capabilityProfileSha256',
  'guestNetworkInterfaceCount', 'routeCount', 'nonLoopbackInterfaceCount',
  'externalListenerCount', 'proxyOnlyEgress', 'credentialCapability',
  'sessionCapability', 'targetOrigin', 'descriptorPinned', 'noFollow',
  'rootfsReadOnly', 'candidateOnly', 'browserAuthority',
]);
const TEARDOWN_EVIDENCE_KEYS = Object.freeze([
  'schema', 'targetId', 'launchRequestSha256', 'dispatchSha256',
  'responseSha256', 'preCaptureSha256', 'postCaptureSha256', 'actionCount',
  'targetLifecycle', 'openConnectionCount', ...BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_TEARDOWN_FACTS,
  'candidateOnly', 'browserAuthority',
]);
const PERSISTED_KEYS = Object.freeze([
  'schema', 'attemptId', 'claimRootSha256', 'runtimeBindingSha256',
  'runtimeSourceSha256', 'ownerNonceSha256', 'ownerGeneration', 'responseWitnessSha256',
  'preCaptureSha256', 'postCaptureSha256', 'dispatchSha256', 'reservationSha256',
  'launchSha256', 'teardownSha256', 'componentSetSha256', 'imageSha256',
  'capabilityProfileSha256', 'rootfsSha256', 'targetOrigin',
  'nativeContainmentAdmission', 'candidateOnly', 'browserAuthority', 'selfDigestSha256',
]);

export class BrowserKernelFirecrackerR3NativeAdmissionError extends Error {
  constructor(code, message = 'R3 native admission was refused') {
    super(message);
    this.name = 'BrowserKernelFirecrackerR3NativeAdmissionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerR3NativeAdmissionError(code, message);
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exact(value, keys, field) {
  if (!isObject(value) || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_firecracker_r3_native_admission_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_r3_native_admission_digest_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_firecracker_r3_native_admission_identity_invalid', `${field} must be a UUID`);
  }
  return value;
}

function safeTime(value, field) {
  if (!Number.isSafeInteger(value) || value < 1) {
    fail('browser_kernel_firecracker_r3_native_admission_time_invalid', `${field} is invalid`);
  }
  return value;
}

function clone(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_firecracker_r3_native_admission_snapshot_invalid', field,
  });
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

function opaque() { return Object.freeze(Object.create(null)); }
function sha(domain, value) {
  return createHash('sha256').update(`${domain}\0${canonicalJson(value)}`).digest('hex');
}
function current() {
  const now = MODULE_NOW();
  if (!Number.isSafeInteger(now) || now < 1) fail('browser_kernel_firecracker_r3_native_admission_time_invalid');
  return now;
}
function requireOpaque(map, value, channel, code) {
  const meta = map.get(value);
  if (!meta || meta.channel !== channel) fail(code, 'opaque token is detached, cloned, proxied, or cross-channel');
  return meta;
}
function arity(args, count) {
  if (args.length !== count) fail('browser_kernel_firecracker_r3_native_admission_shape_invalid', 'unexpected caller input');
}

function pinnedSourceGoal(api) {
  let input;
  try {
    input = readR3SourceOwnedPinnedGoal(api);
  } catch {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'fixed source goal is unavailable');
  }
  if (input === null) {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'cold native admission requires one fixed source goal');
  }
  const value = clone(input, 'fixed source goal');
  exact(value, [
    'schema', 'goalContract', 'createdAtMs', 'expiresAtMs', 'goalBindingSha256',
  ], 'fixed source goal');
  if (value.schema !== 'apc-no-auth-read-r3-pinned-source-goal.v1') {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'fixed source goal schema is invalid');
  }
  digest(value.goalBindingSha256, 'goalBindingSha256');
  safeTime(value.createdAtMs, 'source goal createdAtMs');
  safeTime(value.expiresAtMs, 'source goal expiresAtMs');
  const nowMs = current();
  if (value.createdAtMs > nowMs || nowMs >= value.expiresAtMs) {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'fixed source goal is not current');
  }
  let goalContractDigestValue;
  try {
    goalContractDigestValue = goalContractDigest(value.goalContract);
  } catch {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'fixed source goal contract is invalid');
  }
  const bindingCore = {
    schema: value.schema,
    goalContract: value.goalContract,
    createdAtMs: value.createdAtMs,
    expiresAtMs: value.expiresAtMs,
  };
  if (value.goalBindingSha256 !== sha(
    'APC-NO-AUTH-READ-R3-PINNED-SOURCE-GOAL-V1', bindingCore,
  )) {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'fixed source goal binding digest is detached');
  }
  return deepFreeze({ ...value, goalContractDigest: goalContractDigestValue });
}

function currentPinnedSourceGoal(meta) {
  const sourceGoal = pinnedSourceGoal(meta.journalApi);
  if (sourceGoal.goalBindingSha256 !== meta.goalBindingSha256
    || sourceGoal.goalContractDigest !== meta.goalContractDigest) {
    fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
      'fixed source goal drifted after bootstrap reservation');
  }
  return sourceGoal;
}

function durableSnapshot(input, phase, dispatchCount, { requireCurrent = true } = {}) {
  const value = clone(input, 'durable snapshot');
  exact(value, DURABLE_KEYS, 'durable snapshot');
  if (value.schema !== 'apc-no-auth-read-r3-source-owned-run.v2'
    || value.phase !== phase || value.dispatchCount !== dispatchCount
    || value.closureStatus !== 'required' || value.automaticRedispatch !== false
    || value.candidateOnly !== true || value.grantsAuthority !== false || value.browserAuthority !== false
    || requireCurrent && (value.expiresAtMs <= current() || value.expiresAtMs - current() > MAX_LEASE_MS)
    || value.updatedMs < value.createdMs || !Number.isSafeInteger(value.ownerGeneration)
    || value.ownerGeneration < 1) {
    fail('browser_kernel_firecracker_r3_native_admission_durable_invalid', 'durable owner facts are not current');
  }
  for (const field of ['claimRootSha256', 'runtimeBindingSha256', 'runtimeSourceSha256', 'ownerNonceSha256', 'lastCaptureSha256']) digest(value[field], field);
  uuid(value.attemptId, 'attemptId');
  for (const field of ['expiresAtMs', 'createdMs', 'updatedMs']) safeTime(value[field], field);
  if (phase === 'permit_durable') {
    if (value.dispatchSha256 !== null || value.responseWitnessSha256 !== null) {
      fail('browser_kernel_firecracker_r3_native_admission_durable_invalid', 'pre-dispatch owner facts are widened');
    }
  } else if (phase === 'dispatching') {
    digest(value.dispatchSha256, 'dispatchSha256');
    if (value.responseWitnessSha256 !== null) fail('browser_kernel_firecracker_r3_native_admission_durable_invalid');
  } else {
    digest(value.dispatchSha256, 'dispatchSha256');
    digest(value.responseWitnessSha256, 'responseWitnessSha256');
  }
  return deepFreeze(value);
}

function sameDurableOwner(pre, post) {
  return ['attemptId', 'claimRootSha256', 'runtimeBindingSha256', 'runtimeSourceSha256',
    'ownerNonceSha256', 'ownerGeneration', 'expiresAtMs'].every(field => pre[field] === post[field]);
}

function checkedGrant(value, reservation) {
  const grant = clone(value, 'allocator grant');
  exact(grant, GRANT_KEYS, 'allocator grant');
  if (grant.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || grant.slotId !== reservation.slotId || grant.leaseId !== reservation.leaseId
    || grant.flowGrantSha256 !== reservation.reservationSha256
    || grant.componentSetSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256
    || grant.imageSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256
    || grant.capabilityProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256
    || grant.expiresAtMs !== reservation.expiresAtMs || grant.expiresAtMs <= current()
    || grant.browserAuthority !== false || grant.publicBrowserApi !== false) {
    fail('browser_kernel_firecracker_r3_native_admission_grant_invalid', 'allocator grant is detached');
  }
  return deepFreeze(grant);
}

function checkedRequest(input, grant) {
  const request = clone(input, 'launch request');
  exact(request, REQUEST_KEYS, 'launch request');
  if (request.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || canonicalJson(request.grant) !== canonicalJson(grant)
    || request.launchRequestSha256 !== sha('APC-BROWSER-KERNEL-TARGET-LAUNCH-V1', grant)
    || request.privateTransport !== 'single_duplex_stream' || request.externalListenerCount !== 0
    || request.candidateOnly !== true || request.deadlineAtMs <= current()
    || request.deadlineAtMs > grant.expiresAtMs) {
    fail('browser_kernel_firecracker_r3_native_admission_request_invalid', 'launch request is detached');
  }
  digest(request.launchRequestSha256, 'launchRequestSha256');
  safeTime(request.deadlineAtMs, 'deadlineAtMs');
  return deepFreeze(request);
}

function checkedLaunchEvidence(input, reservation, request, plan) {
  const evidence = clone(input, 'native launch evidence');
  exact(evidence, LAUNCH_EVIDENCE_KEYS, 'native launch evidence');
  if (evidence.schema !== 'apc-browser-kernel-firecracker-r3-native-launch-evidence.v2'
    || evidence.launchRequestSha256 !== request.launchRequestSha256
    || evidence.targetId !== plan.instanceId
    || evidence.planSha256 !== plan.planSha256 || evidence.rootfsSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256
    || evidence.componentSetSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256
    || evidence.imageSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256
    || evidence.capabilityProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256
    || evidence.targetOrigin !== BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN
    || evidence.guestNetworkInterfaceCount !== 0 || evidence.routeCount !== 0
    || evidence.nonLoopbackInterfaceCount !== 0 || evidence.externalListenerCount !== 0
    || evidence.proxyOnlyEgress !== true || evidence.credentialCapability !== false
    || evidence.sessionCapability !== false || evidence.descriptorPinned !== true
    || evidence.noFollow !== true || evidence.rootfsReadOnly !== true
    || evidence.candidateOnly !== true || evidence.browserAuthority !== false
    || reservation.expiresAtMs <= current()) {
    fail('browser_kernel_firecracker_r3_native_admission_evidence_unproved', 'launch evidence does not prove containment');
  }
  uuid(evidence.targetId, 'targetId');
  for (const field of ['launchRequestSha256', 'processIdentitySha256', 'netnsIdentitySha256',
    'proxyBindingSha256', 'rootfsSha256', 'planSha256', 'componentSetSha256', 'imageSha256',
    'capabilityProfileSha256']) digest(evidence[field], field);
  return deepFreeze(evidence);
}

function checkedTeardownEvidence(input, launch, actionCount = 1) {
  const evidence = clone(input, 'native teardown evidence');
  exact(evidence, TEARDOWN_EVIDENCE_KEYS, 'native teardown evidence');
  if (evidence.schema !== 'apc-browser-kernel-firecracker-r3-native-teardown-evidence.v2'
    || evidence.targetId !== launch.targetId || evidence.launchRequestSha256 !== launch.launchRequestSha256
    || evidence.actionCount !== actionCount || evidence.targetLifecycle !== 'closed'
    || evidence.openConnectionCount !== 0 || evidence.candidateOnly !== true
    || evidence.browserAuthority !== false
    || BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_TEARDOWN_FACTS.some(fact => evidence[fact] !== true)) {
    fail('browser_kernel_firecracker_r3_native_admission_teardown_unproved', 'teardown evidence is incomplete');
  }
  digest(evidence.launchRequestSha256, 'launchRequestSha256');
  const commitments = ['dispatchSha256', 'responseSha256', 'preCaptureSha256', 'postCaptureSha256'];
  if (actionCount === 0) {
    if (commitments.some(field => evidence[field] !== null)) fail('browser_kernel_firecracker_r3_native_admission_teardown_unproved');
  } else for (const field of commitments) digest(evidence[field], field);
  if (actionCount === 1 && evidence.postCaptureSha256 === evidence.preCaptureSha256) {
    fail('browser_kernel_firecracker_r3_native_admission_teardown_unproved', 'post-capture did not advance');
  }
  uuid(evidence.targetId, 'targetId');
  return deepFreeze(evidence);
}

function pinnedPlan(input, request, reservation) {
  const plan = clone(input, 'R3 plan');
  const source = createPinnedBrowserKernelFirecrackerR3PlanSource();
  if (!source.verifyPlan(plan, request) || plan.leaseId !== reservation.leaseId
    || plan.targetBindingSha256 !== request.launchRequestSha256) {
    fail('browser_kernel_firecracker_r3_native_admission_plan_unproved', 'R3 plan is not the committed plan');
  }
  const expected = source.createPlan({ instanceId: plan.instanceId, leaseId: reservation.leaseId,
    targetBindingSha256: request.launchRequestSha256 });
  if (canonicalJson(plan) !== canonicalJson(expected)) {
    fail('browser_kernel_firecracker_r3_native_admission_plan_unproved', 'R3 plan recomputation failed');
  }
  return deepFreeze(plan);
}

function port(methods) { return Object.freeze(Object.assign(Object.create(null), methods)); }

/**
 * Future composition root: journal and NativePort remain private owner ports.
 * The ordinary admission source has no raw durable, evidence, plan, or clock API.
 */
function createAdmissionChannel(coldStart) {
  const channel = Object.create(null);
  const state = { usedAttempts: new Set(), usedRoots: new Set(), grantsByCanonical: new Map() };

  const journalMethods = {
    reserve(durable) {
      const pre = durableSnapshot(durable, 'permit_durable', 0);
      if (state.usedAttempts.has(pre.attemptId) || state.usedRoots.has(pre.claimRootSha256)) {
        fail('browser_kernel_firecracker_r3_native_admission_reservation_replayed');
      }
      state.usedAttempts.add(pre.attemptId); state.usedRoots.add(pre.claimRootSha256);
      const token = opaque();
      JOURNAL_RESERVATIONS.set(token, { channel, journalPort, pre, consumed: false });
      return token;
    },
    issueSettlement(reservation, durable) {
      if (coldStart) arity(arguments, 1);
      const reservationMeta = requireOpaque(RESERVATIONS, reservation, channel,
        'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
      if (reservationMeta.settlementIssued || reservationMeta.sealed || !reservationMeta.teardownAdmitted) {
        fail('browser_kernel_firecracker_r3_native_admission_settlement_replayed');
      }
      if (coldStart && (!reservationMeta.journal || !reservationMeta.actionConsumed)) {
        fail('browser_kernel_firecracker_r3_native_admission_action_not_bound');
      }
      const post = durableSnapshot(coldStart
        ? readR3SourceOwnedNativeSnapshot(reservationMeta.journalApi, reservationMeta.journal.pre.attemptId)
        : durable, 'response_recorded', 1, { requireCurrent: !coldStart });
      if (!sameDurableOwner(reservationMeta.journal.pre, post)
        || post.lastCaptureSha256 === reservationMeta.journal.pre.lastCaptureSha256
        || coldStart && (post.updatedMs > current()
          || post.updatedMs < reservationMeta.journal.pre.updatedMs)) {
        fail('browser_kernel_firecracker_r3_native_admission_owner_drift');
      }
      reservationMeta.settlementIssued = true;
      const token = opaque();
      SETTLEMENTS.set(token, { channel, reservation, post, consumed: false });
      return token;
    },
    consumeFinalReceipt(receipt) {
      const receiptMeta = requireOpaque(FINAL_RECEIPTS, receipt, channel,
        'browser_kernel_firecracker_r3_native_admission_receipt_invalid');
      if (receiptMeta.journalPort !== journalPort || receiptMeta.consumed) fail('browser_kernel_firecracker_r3_native_admission_receipt_replayed');
      receiptMeta.consumed = true; // consume before persistence projection construction
      const { reservation, launch, teardown, settlement } = receiptMeta;
      const core = {
        schema: coldStart ? BROWSER_KERNEL_FIRECRACKER_R3_COLD_NATIVE_PERSISTED_SCHEMA
          : BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_PERSISTED_SCHEMA,
        attemptId: reservation.journal.pre.attemptId, claimRootSha256: reservation.journal.pre.claimRootSha256,
        runtimeBindingSha256: reservation.journal.pre.runtimeBindingSha256, runtimeSourceSha256: reservation.journal.pre.runtimeSourceSha256,
        ownerNonceSha256: reservation.journal.pre.ownerNonceSha256, ownerGeneration: reservation.journal.pre.ownerGeneration,
        responseWitnessSha256: settlement.post.responseWitnessSha256, preCaptureSha256: reservation.journal.pre.lastCaptureSha256,
        postCaptureSha256: settlement.post.lastCaptureSha256, dispatchSha256: settlement.post.dispatchSha256,
        reservationSha256: reservation.reservationSha256, launchSha256: launch.launchSha256, teardownSha256: teardown.teardownSha256,
        componentSetSha256: BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
        imageSha256: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256,
        capabilityProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
        rootfsSha256: BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256, targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
        nativeContainmentAdmission: true, candidateOnly: true, browserAuthority: false,
      };
      return deepFreeze({ ...core, selfDigestSha256: sha(coldStart
        ? 'APC-BROWSER-KERNEL-FIRECRACKER-R3-PERSISTED-V3'
        : 'APC-BROWSER-KERNEL-FIRECRACKER-R3-PERSISTED-V2', core) });
    },
  };
  // The cold path cannot import a raw durable snapshot through the legacy port.
  if (coldStart) delete journalMethods.reserve;
  const journalPort = port(journalMethods);

  function requireLiveJournal(api) {
    if (!isR3SourceOwnedJournalApi(api)) fail('browser_kernel_firecracker_r3_native_admission_journal_invalid');
  }
  function reserveBootstrap(journalApi) {
    arity(arguments, 1);
    requireLiveJournal(journalApi);
    if (COLD_BOOTSTRAP_JOURNALS.has(journalApi)) {
      fail('browser_kernel_firecracker_r3_native_admission_reservation_replayed',
        'one live journal may reserve one cold bootstrap exactly once');
    }
    const sourceGoal = pinnedSourceGoal(journalApi);
    const createdAtMs = current();
    const expiresAtMs = Math.min(createdAtMs + COLD_BOOTSTRAP_LEASE_MS, sourceGoal.expiresAtMs);
    if (expiresAtMs <= createdAtMs) {
      fail('browser_kernel_firecracker_r3_native_admission_source_goal_invalid',
        'fixed source goal cannot fund a current cold bootstrap');
    }
    // Burn the exact journal identity before exposing an opaque reservation.
    // A caller cannot retry or move it to another cold channel after this point.
    COLD_BOOTSTRAP_JOURNALS.add(journalApi);
    const core = {
      schema: 'apc-browser-kernel-firecracker-r3-cold-bootstrap.v2',
      createdAtMs, expiresAtMs,
      leaseId: randomUUID(), slotId: randomUUID(),
      componentSetSha256: BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
      imageSha256: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256,
      capabilityProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
      rootfsSha256: BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256,
      targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
      goalBindingSha256: sourceGoal.goalBindingSha256,
      goalContractDigest: sourceGoal.goalContractDigest,
      credentialCapability: false, sessionCapability: false,
    };
    const token = opaque();
    RESERVATIONS.set(token, {
      channel, token, ...core, journalApi, sourceGoal, journal: null,
      reservationSha256: sha('APC-BROWSER-KERNEL-FIRECRACKER-R3-COLD-BOOTSTRAP-V2', core),
      grantIssued: false, grantAuthorized: false, launchAdmitted: false,
      teardownAdmitted: false, settlementIssued: false, sealed: false,
      actionConsumed: false, dispatchSha256: null,
    });
    return token;
  }
  function bootstrapContext(reservation) {
    arity(arguments, 1);
    const meta = requireOpaque(RESERVATIONS, reservation, channel,
      'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    requireLiveJournal(meta.journalApi);
    currentPinnedSourceGoal(meta);
    if (meta.expiresAtMs <= current() || meta.teardownAdmitted) fail('browser_kernel_firecracker_r3_native_admission_reservation_replayed');
    // The source owner must use this fresh birth commitment as the runtime's
    // session nonce before capturing. This projection is not an action permit.
    return Object.freeze({ nativeReservationSha256: meta.reservationSha256,
      sessionNonceSha256: meta.reservationSha256, expiresAtMs: meta.expiresAtMs,
      goalBindingSha256: meta.goalBindingSha256, goalContractDigest: meta.goalContractDigest });
  }
  function bindAction(reservation, launch, attemptId) {
    arity(arguments, 3);
    const meta = requireOpaque(RESERVATIONS, reservation, channel,
      'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    const launched = requireOpaque(LAUNCHES, launch, channel,
      'browser_kernel_firecracker_r3_native_admission_launch_invalid');
    if (launched.reservationToken !== reservation || launched.teardownMinted
      || meta.journal || meta.actionConsumed || meta.teardownAdmitted) {
      fail('browser_kernel_firecracker_r3_native_admission_action_not_bound');
    }
    currentPinnedSourceGoal(meta);
    const pre = durableSnapshot(readR3SourceOwnedNativeSnapshot(meta.journalApi, attemptId), 'permit_durable', 0);
    const binding = readR3SourceOwnedNativeClaimBinding(meta.journalApi, attemptId);
    if (binding.sessionNonceSha256 !== meta.reservationSha256
      || binding.runtimeBindingSha256 !== pre.runtimeBindingSha256
      || binding.goalContractDigest !== meta.goalContractDigest
      || binding.expiresAtMs !== pre.expiresAtMs || pre.expiresAtMs > meta.expiresAtMs
      || pre.createdMs < launched.admittedAtMs || pre.updatedMs > current()
      || state.usedAttempts.has(pre.attemptId) || state.usedRoots.has(pre.claimRootSha256)) {
      fail('browser_kernel_firecracker_r3_native_admission_owner_drift');
    }
    state.usedAttempts.add(pre.attemptId); state.usedRoots.add(pre.claimRootSha256);
    meta.journal = { pre };
    return Object.freeze({ attemptId: pre.attemptId, claimRootSha256: pre.claimRootSha256,
      nativeReservationSha256: meta.reservationSha256, candidateOnly: true, grantsAuthority: false });
  }
  function consumeDispatchPermit(reservation, launch) {
    arity(arguments, 2);
    const meta = requireOpaque(RESERVATIONS, reservation, channel,
      'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    const launched = requireOpaque(LAUNCHES, launch, channel,
      'browser_kernel_firecracker_r3_native_admission_launch_invalid');
    requireLiveJournal(meta.journalApi);
    currentPinnedSourceGoal(meta);
    if (launched.reservationToken !== reservation || launched.teardownMinted
      || !meta.journal || meta.actionConsumed || meta.teardownAdmitted || meta.expiresAtMs <= current()) {
      fail('browser_kernel_firecracker_r3_native_admission_action_not_bound');
    }
    const dispatched = durableSnapshot(readR3SourceOwnedNativeSnapshot(meta.journalApi,
      meta.journal.pre.attemptId), 'dispatching', 1);
    if (!sameDurableOwner(meta.journal.pre, dispatched)
      || dispatched.lastCaptureSha256 !== meta.journal.pre.lastCaptureSha256
      || dispatched.updatedMs < meta.journal.pre.updatedMs || dispatched.updatedMs > current()) {
      fail('browser_kernel_firecracker_r3_native_admission_owner_drift');
    }
    // Burn synchronously before the private lifecycle owner can perform I/O.
    // A failed/ambiguous operation never makes this permit available again.
    meta.actionConsumed = true; meta.dispatchSha256 = dispatched.dispatchSha256;
    return Object.freeze({ attemptId: dispatched.attemptId, dispatchSha256: dispatched.dispatchSha256,
      nativeReservationSha256: meta.reservationSha256, targetId: launched.targetId });
  }
  function consumeBootstrapClosure(reservation, launch, teardown) {
    arity(arguments, 3);
    const meta = requireOpaque(RESERVATIONS, reservation, channel,
      'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    const launched = requireOpaque(LAUNCHES, launch, channel,
      'browser_kernel_firecracker_r3_native_admission_launch_invalid');
    const closed = requireOpaque(TEARDOWNS, teardown, channel,
      'browser_kernel_firecracker_r3_native_admission_teardown_invalid');
    if (launched.reservationToken !== reservation || closed.launchToken !== launch
      || meta.actionConsumed || closed.evidence.actionCount !== 0 || meta.sealed) {
      fail('browser_kernel_firecracker_r3_native_admission_settlement_invalid');
    }
    let journalOutcome = 'no_bound_claim';
    if (meta.journal) {
      journalOutcome = 'unknown';
      try {
        const latest = durableSnapshot(readR3SourceOwnedNativeSnapshot(meta.journalApi,
          meta.journal.pre.attemptId), 'permit_durable', 0, { requireCurrent: false });
        if (sameDurableOwner(meta.journal.pre, latest)
          && latest.lastCaptureSha256 === meta.journal.pre.lastCaptureSha256
          && latest.updatedMs <= current()) journalOutcome = 'permit_durable';
      } catch { /* Cleanup remains possible; an unreadable journal proves no outcome. */ }
    }
    meta.sealed = true;
    return Object.freeze({ schema: journalOutcome === 'unknown'
      ? 'apc-browser-kernel-firecracker-r3-bootstrap-cleanup-ambiguous.v1'
      : 'apc-browser-kernel-firecracker-r3-bootstrap-closure.v1',
      nativeReservationSha256: meta.reservationSha256, launchSha256: launched.launchSha256,
      teardownSha256: closed.teardownSha256, actionCount: journalOutcome === 'unknown' ? null : 0,
      journalOutcome, journalSettlementRecorded: false, taskVerified: false,
      candidateOnly: true, grantsAuthority: false, browserAuthority: false });
  }

  function reserve(journalReservation) {
    arity(arguments, 1);
    const journal = requireOpaque(JOURNAL_RESERVATIONS, journalReservation, channel,
      'browser_kernel_firecracker_r3_native_admission_journal_reservation_invalid');
    if (journal.consumed || journal.pre.expiresAtMs <= current()) {
      fail('browser_kernel_firecracker_r3_native_admission_reservation_replayed');
    }
    journal.consumed = true;
    const token = opaque();
    const core = {
      attemptId: journal.pre.attemptId, claimRootSha256: journal.pre.claimRootSha256,
      runtimeBindingSha256: journal.pre.runtimeBindingSha256, runtimeSourceSha256: journal.pre.runtimeSourceSha256,
      ownerNonceSha256: journal.pre.ownerNonceSha256, ownerGeneration: journal.pre.ownerGeneration,
      lastCaptureSha256: journal.pre.lastCaptureSha256, expiresAtMs: journal.pre.expiresAtMs,
      leaseId: randomUUID(), slotId: randomUUID(), componentSetSha256: BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
      imageSha256: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256,
      capabilityProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256, rootfsSha256: BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256,
      targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
    };
    const meta = { channel, journal, token, ...core, reservationSha256: sha('APC-BROWSER-KERNEL-FIRECRACKER-R3-RESERVATION-V2', core), grantIssued: false, grantAuthorized: false, launchAdmitted: false, teardownAdmitted: false, settlementIssued: false, sealed: false };
    RESERVATIONS.set(token, meta);
    return token;
  }
  function issueLaunchGrant(reservation) {
    arity(arguments, 1);
    const meta = requireOpaque(RESERVATIONS, reservation, channel,
      'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    if (coldStart) {
      requireLiveJournal(meta.journalApi);
      currentPinnedSourceGoal(meta);
    }
    if (meta.grantIssued || meta.grantAuthorized || meta.expiresAtMs <= current()) fail('browser_kernel_firecracker_r3_native_admission_grant_replayed');
    const grant = deepFreeze({ schema: 'apc-browser-kernel-target-launch-grant.v1', slotId: meta.slotId, leaseId: meta.leaseId,
      flowGrantSha256: meta.reservationSha256, componentSetSha256: meta.componentSetSha256, imageSha256: meta.imageSha256,
      capabilityProfileSha256: meta.capabilityProfileSha256, expiresAtMs: meta.expiresAtMs, browserAuthority: false, publicBrowserApi: false });
    meta.grantIssued = true; meta.allocatorGrant = grant; state.grantsByCanonical.set(canonicalJson(grant), meta);
    return grant;
  }
  function authorizeAllocatorGrant(grantInput) {
    arity(arguments, 1);
    const candidate = clone(grantInput, 'normalized allocator grant');
    const meta = state.grantsByCanonical.get(canonicalJson(candidate));
    if (!meta || meta.grantAuthorized || grantInput === meta.allocatorGrant
      || canonicalJson(candidate) !== canonicalJson(meta.allocatorGrant)) fail('browser_kernel_firecracker_r3_native_admission_grant_invalid');
    if (coldStart) {
      requireLiveJournal(meta.journalApi);
      currentPinnedSourceGoal(meta);
    }
    checkedGrant(candidate, meta);
    meta.grantAuthorized = true;
    const token = opaque();
    GRANTS.set(token, { channel, reservation: meta, consumed: false });
    return token;
  }
  function admitNativeLaunch(reservation, lifecycleReceipt) {
    arity(arguments, 2);
    const meta = requireOpaque(RESERVATIONS, reservation, channel,
      'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    const receipt = requireOpaque(LIFECYCLE_LAUNCHES, lifecycleReceipt, channel,
      'browser_kernel_firecracker_r3_native_admission_launch_invalid');
    if (meta.launchAdmitted || receipt.reservation !== reservation || receipt.consumed || meta.expiresAtMs <= current()) fail('browser_kernel_firecracker_r3_native_admission_launch_invalid');
    if (coldStart) {
      requireLiveJournal(meta.journalApi);
      currentPinnedSourceGoal(meta);
    }
    receipt.consumed = true; meta.launchAdmitted = true;
    const token = opaque();
    LAUNCHES.set(token, { channel, reservation: meta, reservationToken: reservation, targetId: receipt.evidence.targetId,
      launchRequestSha256: receipt.request.launchRequestSha256, planSha256: receipt.plan.planSha256,
      admittedAtMs: current(),
      launchSha256: sha('APC-BROWSER-KERNEL-FIRECRACKER-R3-LAUNCH-V2', { reservationSha256: meta.reservationSha256,
        launchRequestSha256: receipt.request.launchRequestSha256, planSha256: receipt.plan.planSha256, targetId: receipt.evidence.targetId }), teardownMinted: false, teardownAdmitted: false });
    return token;
  }
  function admitNativeTeardown(launch, lifecycleReceipt) {
    arity(arguments, 2);
    const launchMeta = requireOpaque(LAUNCHES, launch, channel, 'browser_kernel_firecracker_r3_native_admission_launch_invalid');
    const receipt = requireOpaque(LIFECYCLE_TEARDOWNS, lifecycleReceipt, channel, 'browser_kernel_firecracker_r3_native_admission_teardown_invalid');
    if (launchMeta.teardownAdmitted || receipt.launch !== launch || receipt.consumed) fail('browser_kernel_firecracker_r3_native_admission_teardown_invalid');
    receipt.consumed = true; launchMeta.teardownAdmitted = true; launchMeta.reservation.teardownAdmitted = true;
    const token = opaque();
    TEARDOWNS.set(token, { channel, launch: launchMeta, launchToken: launch, evidence: receipt.evidence,
      teardownSha256: sha('APC-BROWSER-KERNEL-FIRECRACKER-R3-TEARDOWN-V2', receipt.evidence) });
    return token;
  }
  function seal(reservation, launch, teardown, settlement) {
    arity(arguments, 4);
    const reservationMeta = requireOpaque(RESERVATIONS, reservation, channel, 'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
    const launchMeta = requireOpaque(LAUNCHES, launch, channel, 'browser_kernel_firecracker_r3_native_admission_launch_invalid');
    const teardownMeta = requireOpaque(TEARDOWNS, teardown, channel, 'browser_kernel_firecracker_r3_native_admission_teardown_invalid');
    const settlementMeta = requireOpaque(SETTLEMENTS, settlement, channel, 'browser_kernel_firecracker_r3_native_admission_settlement_invalid');
    if (coldStart && (!reservationMeta.actionConsumed
      || reservationMeta.dispatchSha256 !== settlementMeta.post.dispatchSha256)) {
      fail('browser_kernel_firecracker_r3_native_admission_settlement_invalid');
    }
    if (reservationMeta.sealed || settlementMeta.consumed || launchMeta.reservationToken !== reservation
      || teardownMeta.launchToken !== launch || settlementMeta.reservation !== reservation
      || teardownMeta.evidence.preCaptureSha256 !== reservationMeta.journal.pre.lastCaptureSha256
      || teardownMeta.evidence.postCaptureSha256 !== settlementMeta.post.lastCaptureSha256
      || teardownMeta.evidence.dispatchSha256 !== settlementMeta.post.dispatchSha256
      || teardownMeta.evidence.responseSha256 !== settlementMeta.post.responseWitnessSha256) fail('browser_kernel_firecracker_r3_native_admission_settlement_invalid');
    settlementMeta.consumed = true; reservationMeta.sealed = true;
    const token = opaque();
    FINAL_RECEIPTS.set(token, { channel, journalPort, reservation: reservationMeta, launch: launchMeta, teardown: teardownMeta, settlement: settlementMeta, consumed: false });
    return token;
  }

  const admissionSource = port({ ...(coldStart ? { reserveBootstrap, bootstrapContext, bindAction,
    consumeBootstrapClosure } : { reserve }),
  issueLaunchGrant, authorizeAllocatorGrant, admitNativeLaunch, admitNativeTeardown, seal });
  const nativeLifecyclePort = port({
    ...(coldStart ? { consumeDispatchPermit } : {}),
    mintLaunchReceipt(reservation, grant, requestInput, planInput, evidenceInput) {
      const reservationMeta = requireOpaque(RESERVATIONS, reservation, channel, 'browser_kernel_firecracker_r3_native_admission_reservation_invalid');
      if (coldStart) {
        requireLiveJournal(reservationMeta.journalApi);
        currentPinnedSourceGoal(reservationMeta);
      }
      const grantMeta = requireOpaque(GRANTS, grant, channel, 'browser_kernel_firecracker_r3_native_admission_grant_invalid');
      if (grantMeta.reservation !== reservationMeta || grantMeta.consumed || reservationMeta.launchAdmitted) fail('browser_kernel_firecracker_r3_native_admission_grant_invalid');
      grantMeta.consumed = true;
      const request = checkedRequest(requestInput, reservationMeta.allocatorGrant);
      const plan = pinnedPlan(planInput, request, reservationMeta);
      const evidence = checkedLaunchEvidence(evidenceInput, reservationMeta, request, plan);
      const token = opaque();
      LIFECYCLE_LAUNCHES.set(token, { channel, reservation, grant, request, plan, evidence, consumed: false });
      return token;
    },
    mintTeardownReceipt(launch, evidenceInput) {
      const launchMeta = requireOpaque(LAUNCHES, launch, channel, 'browser_kernel_firecracker_r3_native_admission_launch_invalid');
      if (launchMeta.teardownMinted || launchMeta.teardownAdmitted) fail('browser_kernel_firecracker_r3_native_admission_teardown_invalid');
      launchMeta.teardownMinted = true;
      const inertInput = coldStart ? snapshotBrowserKernelPlainData(evidenceInput, {
        fail, code: 'browser_kernel_firecracker_r3_native_admission_teardown_unproved', field: 'teardown evidence',
      }) : evidenceInput;
      const evidence = checkedTeardownEvidence(inertInput, launchMeta,
        coldStart && !launchMeta.reservation.actionConsumed ? 0 : 1);
      const token = opaque();
      LIFECYCLE_TEARDOWNS.set(token, { channel, launch, evidence, consumed: false });
      return token;
    },
  });

  JOURNAL_PORTS.add(journalPort); LIFECYCLE_PORTS.add(nativeLifecyclePort); ADMISSION_SOURCES.add(admissionSource);
  return Object.freeze(Object.assign(Object.create(null), { journalPort, nativeLifecyclePort, admissionSource }));
}

/** Legacy post-capture channel. Not a cold-worker bootstrap issuer. */
export function createBrowserKernelFirecrackerR3NativeAdmissionChannel(...args) {
  if (args.length !== 0) fail('browser_kernel_firecracker_r3_native_admission_configuration_forbidden');
  return createAdmissionChannel(false);
}

/**
 * Bootstrap-first source contract. The future private native composition must
 * retain all three ports and call consumeDispatchPermit immediately before I/O.
 * This channel alone neither launches a worker nor enforces its wire protocol;
 * launch/teardown receipts remain assertions until a native producer is joined.
 */
export function createBrowserKernelFirecrackerR3ColdStartAdmissionChannel(...args) {
  if (args.length !== 0) fail('browser_kernel_firecracker_r3_native_admission_configuration_forbidden');
  return createAdmissionChannel(true);
}

export function createBrowserKernelFirecrackerR3NativeAdmissionSource(...args) {
  if (args.length !== 0) fail('browser_kernel_firecracker_r3_native_admission_configuration_forbidden');
  return createBrowserKernelFirecrackerR3NativeAdmissionChannel().admissionSource;
}
export function isBrowserKernelFirecrackerR3NativeAdmissionSource(value) { return ADMISSION_SOURCES.has(value); }
export function isBrowserKernelFirecrackerR3NativeJournalPort(value) { return JOURNAL_PORTS.has(value); }
export function isBrowserKernelFirecrackerR3NativeLifecyclePort(value) { return LIFECYCLE_PORTS.has(value); }

export function digestBrowserKernelFirecrackerR3NativeAdmissionPersistedForm(value) {
  const cloneValue = clone(value, 'persisted form');
  exact(cloneValue, PERSISTED_KEYS, 'persisted form');
  const { selfDigestSha256, ...core } = cloneValue;
  for (const field of ['claimRootSha256', 'runtimeBindingSha256', 'runtimeSourceSha256', 'ownerNonceSha256', 'responseWitnessSha256', 'preCaptureSha256', 'postCaptureSha256', 'dispatchSha256', 'reservationSha256', 'launchSha256', 'teardownSha256', 'componentSetSha256', 'imageSha256', 'capabilityProfileSha256', 'rootfsSha256']) digest(core[field], field);
  uuid(core.attemptId, 'attemptId');
  if (![BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_PERSISTED_SCHEMA,
    BROWSER_KERNEL_FIRECRACKER_R3_COLD_NATIVE_PERSISTED_SCHEMA].includes(core.schema)
    || !Number.isSafeInteger(core.ownerGeneration) || core.ownerGeneration < 1
    || core.componentSetSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256 || core.imageSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256
    || core.capabilityProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256 || core.rootfsSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256
    || core.targetOrigin !== BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN || core.nativeContainmentAdmission !== true || core.candidateOnly !== true || core.browserAuthority !== false) fail('browser_kernel_firecracker_r3_native_admission_persisted_invalid');
  return sha(core.schema === BROWSER_KERNEL_FIRECRACKER_R3_COLD_NATIVE_PERSISTED_SCHEMA
    ? 'APC-BROWSER-KERNEL-FIRECRACKER-R3-PERSISTED-V3'
    : 'APC-BROWSER-KERNEL-FIRECRACKER-R3-PERSISTED-V2', core);
}

// Readback integrity only: a valid clone never proves live issuance or channel ownership.
export function validateBrowserKernelFirecrackerR3NativeAdmissionPersistedForm(value) {
  const candidate = clone(value, 'persisted form');
  return candidate.selfDigestSha256 === digestBrowserKernelFirecrackerR3NativeAdmissionPersistedForm(candidate);
}
export function browserKernelFirecrackerR3NativeAdmissionVersion() { return 'r3-browser-kernel-firecracker-native-admission-v2'; }
