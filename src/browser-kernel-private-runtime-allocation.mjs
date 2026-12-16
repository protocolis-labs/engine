// APC-owned active composition; supplying its capabilities is the authority boundary.
import { createHash, randomUUID } from 'node:crypto';
import { types as nativeTypes } from 'node:util';

import { isAttemptJournal } from './attempt-journal.mjs';
import { BrowserKernelAuthenticationCoordinator } from './browser-kernel-authentication-coordinator.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { browserKernelSessionEffectivenessProofVersion } from './browser-kernel-session-effectiveness-version.mjs';
import {
  compileBrowserKernelPrivateApplication,
  executeBrowserKernelPrivateApplicationRead,
  takeBrowserKernelPrivateCompilerChallenge,
} from './browser-kernel-private-compiler-provider.mjs';
import { isBrowserKernelPrivateApplicationReadAuthority } from './browser-kernel-private-application-read-authority.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { browserKernelProductAllowedOriginGraphSha256 } from './browser-kernel-private-runtime-bundle-source.mjs';
import { BrowserKernelContainmentChannelServer } from './browser-kernel-containment-channel.mjs';
import { validateBrowserKernelGuardianWorkerResult } from './browser-kernel-guardian-worker-result.mjs';
import {
  BROWSER_KERNEL_POC_BUDGETS,
  browserKernelFlowGrantDigest,
  validateBrowserKernelFlowGrant,
} from './browser-kernel-contract.mjs';
import {
  BrowserKernelCustodyChannelServer,
  createBrowserKernelCustodyAuthorizer,
} from './browser-kernel-custody-channel.mjs';
import { BrowserKernelFlowCustodyRouter } from './browser-kernel-custody.mjs';
import { BrowserKernelPolicyChannelServer } from './browser-kernel-policy-channel.mjs';
import * as browserKernelPrivateFlow from './browser-kernel-private-flow.mjs';
import {
  createBrowserKernelSessionEffectivenessVerifier,
} from './browser-kernel-session-effectiveness-verifier.mjs';
import {
  validateBrowserKernelProductFollow,
  validateBrowserKernelProductApplicationRead,
  validateBrowserKernelProductRead,
  validateBrowserKernelProductStart,
} from './browser-kernel-product-manager.mjs';
import { isVerifiedReadApplicationExecutionPort } from './verified-read-engine.mjs';
import { browserKernelUpstreamTlsTrustDigest } from './browser-kernel-upstream-tls-trust.mjs';
import { BrowserKernelProxyChannelServer } from './browser-kernel-proxy-channel.mjs';
import { BrowserKernelSupervisor } from './browser-kernel-supervisor.mjs';
import { readBrowserKernelGuardianAllocationTeardownObservation } from './browser-kernel-private-target-allocator.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const TARGET_LAUNCH_AUTHORIZATIONS = new WeakMap();
const CONTEXT_AUTHORIZATIONS = new WeakMap();
const NATIVE_PROMISE_THEN = Promise.prototype.then;

/** Consume only during this allocator's synchronous handoff to its exact
 * configured target allocator. No exported function can mint this capability.
 * The returned original flow grant is private composition data, not browser
 * authority or an independently installed/native attestation. */
export function consumeBrowserKernelProductTargetLaunchAuthorization(token, recipient, grantValue) {
  const record = TARGET_LAUNCH_AUTHORIZATIONS.get(token);
  if (!record || !record.active || record.consuming || record.consumed || record.recipient !== recipient) {
    fail('browser_kernel_product_target_launch_authorization_invalid', 'target launch authorization is detached or consumed');
  }
  // Reserve before calling the clock: even an injected clock cannot reenter
  // consumption and obtain this original authority a second time.
  record.consuming = true;
  const grant = inert(grantValue, 'target launch grant');
  const currentTime = record.clock();
  if (canonicalJson(grant) !== canonicalJson(record.grant)
    || !Number.isSafeInteger(currentTime) || currentTime < record.flowGrant.issuedAtMs
    || record.flowGrant.expiresAtMs <= currentTime) {
    fail('browser_kernel_product_target_launch_authorization_invalid', 'target launch grant differs from allocator authority');
  }
  record.consumed = true;
  return Object.freeze({
    grant: record.grant, flowGrant: record.flowGrant,
    // Read-only lease liveness, independent of the short token handoff window.
    // Only the allocating runtime can revoke it; teardown never needs it live.
    isCurrent: () => record.consumed && record.isCurrent(),
  });
}

/**
 * Consume only at the exact configured Guardian target facade. This is a
 * synchronous source handoff of original composition state, not a public
 * context permit: the installed outer and supervisor still make separate
 * current/durable joins before a worker can be armed.
 */
export function consumeBrowserKernelProductGuardianContextAuthorization(token, recipient, requestValue) {
  if (arguments.length !== 3) {
    fail('browser_kernel_product_guardian_context_authorization_invalid',
      'guardian context authorization requires an exact token, recipient, and request');
  }
  const record = CONTEXT_AUTHORIZATIONS.get(token);
  if (!record || !record.active || record.consuming || record.consumed
    || record.recipient !== recipient) {
    fail('browser_kernel_product_guardian_context_authorization_invalid',
      'guardian context authorization is detached or consumed');
  }
  // Reserve before inert validation/currentness so neither a hostile getter nor
  // a reentrant clock can obtain the original authority twice.
  record.consuming = true;
  const request = exact(inert(requestValue, 'guardian context request'), [
    'targetId', 'guardianObservation',
  ], 'guardian context request');
  const currentTime = record.clock();
  if (request.targetId !== record.targetId
    || canonicalJson(request.guardianObservation) !== canonicalJson(record.guardianObservation)
    || !Number.isSafeInteger(currentTime)
    || currentTime < record.flowGrant.issuedAtMs
    || currentTime >= record.flowGrant.expiresAtMs
    || record.isCurrent() !== true) {
    fail('browser_kernel_product_guardian_context_authorization_invalid',
      'guardian context request differs from the original live allocation authority');
  }
  record.consumed = true;
  return Object.freeze({
    flowGrant: record.flowGrant,
    supervisor: record.supervisor,
    privateFlow: record.privateFlow,
    targetId: record.targetId,
    workerAuthority: record.workerAuthority,
    bindings: record.bindings,
    context: record.context,
    command: record.command,
    guardianObservation: record.guardianObservation,
    isCurrent: () => record.consumed && record.isCurrent(),
  });
}

export class BrowserKernelProductRuntimeAllocationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProductRuntimeAllocationError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelProductRuntimeAllocationError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_product_runtime_allocation_invalid', field,
  });
}

function inert(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_product_runtime_allocation_invalid', field,
  });
}

function methods(value, names, field) {
  return snapshotBrowserKernelResourceRecord(value, { methods: names }, {
    fail, code: 'browser_kernel_product_runtime_allocation_invalid', field,
  });
}

function onceCleanup(destroy) {
  let pending = null;
  let complete = false;
  return () => {
    if (complete) return Promise.resolve();
    if (pending === null) pending = Promise.resolve().then(destroy).then(() => {
      complete = true;
    }).finally(() => { pending = null; });
    return pending;
  };
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_product_runtime_allocation_invalid', `${field} must be a function`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_product_runtime_allocation_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

async function cleanupWithin(promise, timeoutMs = 5_000) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new BrowserKernelProductRuntimeAllocationError(
        'browser_kernel_product_runtime_cleanup_timeout', 'cleanup remains incomplete',
      )), timeoutMs);
    })]);
  } finally { clearTimeout(timer); }
}

// Pure private validation, also used by the installed composition root before
// constructing a native foundation. This does not allocate or grant authority.
export function validateBrowserKernelPrivateProductAllocationInput(value) {
  value = exact(value, [
    'schema', 'request', 'custodyRouter', 'credentialSlots',
    'credentialCustodyBindingSha256',
  ], 'product allocation');
  value = Object.freeze({ ...value,
    request: inert(value.request, 'request'),
    credentialSlots: inert(value.credentialSlots, 'credentialSlots'),
  });
  if (value.schema !== 'apc-browser-kernel-product-allocation.v1'
    || !(value.custodyRouter instanceof BrowserKernelFlowCustodyRouter)
    || !Array.isArray(value.credentialSlots) || value.credentialSlots.length !== 2) {
    fail('browser_kernel_product_runtime_allocation_invalid', 'product allocation is invalid');
  }
  const allowLoopbackHttp = (() => {
    try {
      const target = new URL(value.request?.targetUrl);
      return target.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(target.hostname);
    } catch {
      return false;
    }
  })();
  const request = validateBrowserKernelProductStart(value.request, { allowLoopbackHttp });
  const classes = [];
  const ids = new Set();
  for (const [index, slot] of value.credentialSlots.entries()) {
    exact(slot, ['grantSlotId', 'grantClass'], `credentialSlots[${index}]`);
    if (typeof slot.grantSlotId !== 'string'
      || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u
      .test(slot.grantSlotId) || !['username', 'password'].includes(slot.grantClass)
      || ids.has(slot.grantSlotId)) {
      fail('browser_kernel_product_runtime_allocation_invalid', 'credential slots are invalid');
    }
    ids.add(slot.grantSlotId);
    classes.push(slot.grantClass);
  }
  if (classes.sort().join(',') !== 'password,username') {
    fail('browser_kernel_product_runtime_allocation_invalid', 'credential slots are incomplete');
  }
  digest(value.credentialCustodyBindingSha256, 'credentialCustodyBindingSha256');
  return Object.freeze({ ...value, request });
}

function expectedComponents(value) {
  value = exact(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'expectedComponents');
  for (const [key, item] of Object.entries(value)) digest(item, `expectedComponents.${key}`);
  return Object.freeze({ ...value });
}

function supervisorPorts(value) {
  const keys = [
    'verifyFlowGrant', 'verifyActionGrant', 'verifyAuthentication',
    'verifyAttemptSettlement', 'verifySterileAttestation', 'verifyObservation',
    'verifyDispatchWitness', 'verifyZeroEgressWitness', 'verifyTeardownAttestation',
    'issueTeardownAttestation',
    'eventSink', 'performanceSink', 'revoke', 'emergencyStop',
  ];
  exact(value, keys, 'supervisorPorts');
  for (const key of keys) callable(value[key], `supervisorPorts.${key}`);
  return methods(value, keys, 'supervisorPorts');
}

function coordinatorPorts(value) {
  exact(value, [
    'issueActionGrant', 'attestAttempt', 'attestAuthentication',
    'attestAuthenticatedRead',
  ], 'coordinatorPorts');
  for (const key of Object.keys(value)) callable(value[key], `coordinatorPorts.${key}`);
  return methods(value, Object.keys(value), 'coordinatorPorts');
}

function plan(value, nowMs) {
  value = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_product_runtime_allocation_invalid', field: 'runtime plan',
  });
  const planKeys = [
    'flowGrant', 'journal', 'expectedComponents', 'adapter', 'witnessLedger',
    'authorityRegistry',
    'workerAuthority', 'bindings', 'environmentProfileSha256', 'navigation',
    'verification', 'policyDecider', 'containmentPort', 'supervisorPorts',
    'coordinatorPorts', 'observerController', 'createSterileAttestation',
    'authenticatedReadAuthority',
  ];
  if (Object.hasOwn(value ?? {}, 'sessionCustody')) planKeys.push('sessionCustody');
  if (Object.hasOwn(value ?? {}, 'artifactAcquisitionAuthority')) planKeys.push('artifactAcquisitionAuthority');
  if (Object.hasOwn(value ?? {}, 'applicationReadAuthority')) planKeys.push('applicationReadAuthority');
  if (Object.hasOwn(value ?? {}, 'applicationReadExecutionPort')) planKeys.push('applicationReadExecutionPort');
  value = exact(value, planKeys, 'runtime plan');
  value = Object.freeze({ ...value,
    ...Object.fromEntries([
      'flowGrant', 'workerAuthority', 'bindings', 'navigation', 'verification',
      'expectedComponents',
    ].map(key => [key, inert(value[key], key)])),
  });
  const flowGrant = validateBrowserKernelFlowGrant(value.flowGrant, { nowMs });
  if (!isAttemptJournal(value.journal) || typeof value.journal.start !== 'function'
    || !value.adapter || typeof value.adapter.createAttemptPreparation !== 'function'
    || !value.witnessLedger || typeof value.witnessLedger.runtimePort !== 'function'
    || typeof value.witnessLedger.bindObservationDocument !== 'function'
    || typeof value.witnessLedger.beginSessionEvidenceChallenge !== 'function'
    || typeof value.witnessLedger.completeSessionEvidenceChallenge !== 'function'
    || typeof value.witnessLedger.verifySessionEvidenceReceipt !== 'function'
    || typeof value.witnessLedger.carrierEffectPort !== 'function'
    || typeof value.witnessLedger.destroy !== 'function'
    || !value.authorityRegistry || typeof value.authorityRegistry.destroy !== 'function') {
    fail('browser_kernel_product_runtime_allocation_invalid', 'runtime plan objects are invalid');
  }
  const workerAuthorityKeys = [
    'policySha256', 'allowedOriginGraphSha256', 'intentSha256',
    'authorityLeaseSha256', 'journalAttemptSha256',
    ...(Object.hasOwn(value.workerAuthority, 'upstreamTlsTrustSha256')
      ? ['upstreamTlsTrustSha256'] : []),
  ];
  exact(value.workerAuthority, workerAuthorityKeys, 'workerAuthority');
  Object.entries(value.workerAuthority).forEach(([key, item]) => digest(item, `workerAuthority.${key}`));
  exact(value.bindings, [
    'principalBindingSha256', 'custodyGenerationSha256', 'authorizationLeaseSha256',
  ], 'bindings');
  Object.entries(value.bindings).forEach(([key, item]) => digest(item, `bindings.${key}`));
  digest(value.environmentProfileSha256, 'environmentProfileSha256');
  exact(value.navigation, ['targetUrl', 'navigationPermitSha256'], 'navigation');
  let canonicalNavigationUrl;
  try {
    canonicalNavigationUrl = new URL(value.navigation.targetUrl).href;
  } catch {
    fail('browser_kernel_product_runtime_allocation_invalid', 'navigation target is invalid');
  }
  if (value.navigation.targetUrl !== canonicalNavigationUrl) {
    fail('browser_kernel_product_runtime_allocation_invalid', 'navigation target is not canonical');
  }
  digest(value.navigation.navigationPermitSha256, 'navigationPermitSha256');
  exact(value.verification, [
    'verificationPermitSha256', 'freshnessNonceSha256', 'expectedAccountBindingSha256',
    'expectedApplicationOriginSha256',
  ], 'verification');
  Object.entries(value.verification).forEach(([key, item]) => digest(item, `verification.${key}`));
  callable(value.policyDecider, 'policyDecider');
  exact(value.containmentPort, [
    'verifyPrelaunch', 'verifyPostlaunch', 'verifyGuestTeardown',
  ], 'containmentPort');
  Object.entries(value.containmentPort).forEach(([key, item]) => callable(item, `containmentPort.${key}`));
  exact(value.observerController, ['attach', 'detach'], 'observerController');
  callable(value.observerController.attach, 'observerController.attach');
  callable(value.observerController.detach, 'observerController.detach');
  callable(value.createSterileAttestation, 'createSterileAttestation');
  exact(value.authenticatedReadAuthority, ['authorize'], 'authenticatedReadAuthority');
  callable(value.authenticatedReadAuthority.authorize, 'authenticatedReadAuthority.authorize');
  let sessionCustody = null;
  if (Object.hasOwn(value, 'sessionCustody')) {
    exact(value.sessionCustody, [
      'handleFrame', 'checkpointPermitSha256', 'restoreCapsuleRefSha256',
      'restorePermitSha256',
    ], 'sessionCustody');
    callable(value.sessionCustody.handleFrame, 'sessionCustody.handleFrame');
    digest(value.sessionCustody.checkpointPermitSha256, 'sessionCustody.checkpointPermitSha256');
    if (value.sessionCustody.restoreCapsuleRefSha256 !== null) {
      digest(value.sessionCustody.restoreCapsuleRefSha256, 'sessionCustody.restoreCapsuleRefSha256');
      digest(value.sessionCustody.restorePermitSha256, 'sessionCustody.restorePermitSha256');
    } else if (value.sessionCustody.restorePermitSha256 !== null) {
      fail('browser_kernel_product_runtime_plan_invalid', 'session restore permit is detached');
    }
    sessionCustody = Object.freeze({ ...value.sessionCustody,
      ...methods(value.sessionCustody, ['handleFrame'], 'sessionCustody'),
    });
  }
  const witness = methods(value.witnessLedger, [
    'runtimePort', 'documentWitnessFor', 'bindObservationDocument', 'resolveProxyOutcome',
    'observerPort', 'beginSessionEvidenceChallenge', 'completeSessionEvidenceChallenge',
    'verifySessionEvidenceReceipt', 'carrierEffectPort', 'destroy',
  ], 'witnessLedger');
  const optionalWitness = snapshotBrowserKernelResourceRecord(value.witnessLedger, {
    optionalData: ['prepareDocumentWitness'],
  }, { fail, code: 'browser_kernel_product_runtime_allocation_invalid', field: 'witnessLedger' });
  const authorityOwner = methods(value.authorityRegistry, ['destroy'], 'authorityRegistry');
  const applicationReadAuthority = Object.hasOwn(value, 'applicationReadAuthority')
    ? value.applicationReadAuthority : null;
  const applicationReadExecutionPort = Object.hasOwn(value, 'applicationReadExecutionPort')
    ? value.applicationReadExecutionPort : null;
  if ((applicationReadAuthority === null) !== (applicationReadExecutionPort === null)
    || (applicationReadAuthority !== null
      && (!isBrowserKernelPrivateApplicationReadAuthority(applicationReadAuthority)
        || !isVerifiedReadApplicationExecutionPort(applicationReadExecutionPort)))) {
    fail('browser_kernel_product_runtime_allocation_invalid',
      'application-read authority and execution port must be an exact branded pair');
  }
  return Object.freeze({
    ...value,
    witnessLedger: Object.freeze({ ...witness,
      ...(Object.hasOwn(optionalWitness, 'prepareDocumentWitness')
        ? methods(value.witnessLedger, ['prepareDocumentWitness'], 'witnessLedger') : {}),
      destroy: onceCleanup(witness.destroy),
    }),
    authorityRegistry: Object.freeze({ destroy: onceCleanup(authorityOwner.destroy) }),
    flowGrant,
    expectedComponents: expectedComponents(value.expectedComponents),
    supervisorPorts: supervisorPorts(value.supervisorPorts),
    coordinatorPorts: coordinatorPorts(value.coordinatorPorts),
    containmentPort: methods(value.containmentPort, [
      'verifyPrelaunch', 'verifyPostlaunch', 'verifyGuestTeardown',
    ], 'containmentPort'),
    observerController: methods(value.observerController, ['attach', 'detach'], 'observerController'),
    authenticatedReadAuthority: methods(value.authenticatedReadAuthority, ['authorize'], 'authenticatedReadAuthority'),
    ...(Object.hasOwn(value, 'artifactAcquisitionAuthority') ? {
      artifactAcquisitionAuthority: methods(value.artifactAcquisitionAuthority,
        ['prepare', 'dispatch', 'consume', 'abandon', 'destroy', 'decide', 'takeChallengeOutcome'], 'artifact acquisition authority'),
    } : {}),
    ...(applicationReadAuthority ? { applicationReadAuthority, applicationReadExecutionPort } : {}),
    ...(sessionCustody ? { sessionCustody } : {}),
  });
}

function bindPlanToAllocation(prepared, allocation) {
  const targetOrigin = new URL(allocation.request.targetUrl).origin;
  const targetOriginSha256 = sha256(targetOrigin);
  const trustSha256 = allocation.request.schema === 'apc-browser-kernel-product-start.v2'
    ? browserKernelUpstreamTlsTrustDigest(allocation.request.upstreamTlsTrust, Object.freeze([...new Set([
      targetOrigin,
      allocation.request.credentialOrigin,
      ...allocation.request.allowedOrigins,
    ])].sort()))
    : null;
  if (prepared.flowGrant.flowId !== allocation.request.flowId
    || prepared.flowGrant.intentSha256 !== allocation.request.intentSha256
    || prepared.flowGrant.targetOriginSha256 !== targetOriginSha256
    || prepared.workerAuthority.intentSha256 !== prepared.flowGrant.intentSha256
    || prepared.workerAuthority.policySha256 !== prepared.flowGrant.policySha256
    || prepared.workerAuthority.allowedOriginGraphSha256
      !== browserKernelProductAllowedOriginGraphSha256(allocation.request)
    || prepared.bindings.custodyGenerationSha256
      !== allocation.credentialCustodyBindingSha256
    || prepared.navigation.targetUrl !== allocation.request.targetUrl
    || prepared.verification.expectedAccountBindingSha256
      !== allocation.request.accountBindingSha256
    || prepared.verification.expectedApplicationOriginSha256 !== targetOriginSha256
    || (trustSha256 !== null && prepared.workerAuthority.upstreamTlsTrustSha256 !== trustSha256)
    || (trustSha256 === null && Object.hasOwn(prepared.workerAuthority, 'upstreamTlsTrustSha256'))) {
    fail(
      'browser_kernel_product_runtime_allocation_binding_invalid',
      'prepared runtime differs from the exact product allocation',
    );
  }
  return prepared;
}

// The private plan may retain the v2 trust commitment for its policy joins,
// but the worker protocol has a fixed five-digest authority ABI.  Never leak
// a new plan-only field into any worker/Guardian dispatch frame.
function workerAuthorityWire(workerAuthority) {
  if (!Object.hasOwn(workerAuthority, 'upstreamTlsTrustSha256')) return workerAuthority;
  return Object.freeze({
    policySha256: workerAuthority.policySha256,
    allowedOriginGraphSha256: workerAuthority.allowedOriginGraphSha256,
    intentSha256: workerAuthority.intentSha256,
    authorityLeaseSha256: workerAuthority.authorityLeaseSha256,
    journalAttemptSha256: workerAuthority.journalAttemptSha256,
  });
}

function acceptedTrue(value, field) {
  if (value !== true) fail('browser_kernel_product_runtime_allocation_refused', `${field} was refused`);
}

function checkedAuthenticatedReadAuthority(value, {
  request,
  productRequest,
  flowGrant,
  nowMs,
} = {}) {
  value = exact(inert(value, 'authenticated read authority'), [
    'schema', 'flowId', 'targetUrl', 'intentSha256', 'navigationPermitSha256',
    'verificationPermitSha256', 'freshnessNonceSha256',
    'expectedAccountBindingSha256', 'issuedAtMs', 'expiresAtMs', 'oneUse',
    'browserAuthority',
  ], 'authenticated read authority');
  if (value.schema !== 'apc-browser-kernel-authenticated-read-authority.v1'
    || value.flowId !== request.flowId || value.flowId !== flowGrant.flowId
    || value.targetUrl !== request.targetUrl
    || value.intentSha256 !== request.intentSha256
    || value.expectedAccountBindingSha256 !== productRequest.accountBindingSha256
    || value.oneUse !== true || value.browserAuthority !== false
    || !Number.isSafeInteger(value.issuedAtMs) || !Number.isSafeInteger(value.expiresAtMs)
    || !Number.isSafeInteger(nowMs) || value.issuedAtMs < 0
    || value.issuedAtMs > nowMs || value.expiresAtMs <= nowMs
    || value.expiresAtMs > flowGrant.expiresAtMs) {
    fail(
      'browser_kernel_product_read_authority_invalid',
      'authenticated read authority is detached, stale, or malformed',
    );
  }
  for (const field of [
    'navigationPermitSha256', 'verificationPermitSha256',
    'freshnessNonceSha256', 'expectedAccountBindingSha256',
  ]) digest(value[field], `authenticated read authority.${field}`);
  return Object.freeze({ ...value });
}

function authenticatedReadAttemptInput(request) {
  const url = new URL(request.targetUrl);
  return Object.freeze({
    schema: 'apc-browser-kernel-authenticated-read-attempt.v1',
    flowId: request.flowId,
    targetUrlSha256: sha256(request.targetUrl),
    originSha256: sha256(url.origin),
    pathSha256: sha256(`${url.pathname}${url.search}`),
    intentSha256: request.intentSha256,
    method: 'GET',
    bodyPresent: false,
    browserAuthority: false,
  });
}

function workerDestroyReason(reasonCode) {
  if (reasonCode === 'completed' || reasonCode === 'product_flow_closed') return 'completed';
  if (reasonCode === 'cancelled' || reasonCode === 'manager_closed') return 'cancelled';
  if (reasonCode === 'quarantined') return 'quarantined';
  return 'failed';
}

/**
 * APC-owned composition point used directly as ProductBootstrap.allocateFlow.
 * No worker, browser, Page, proxy or target-host object crosses its returned
 * product allocation surface.
 */
export class BrowserKernelProductRuntimeAllocator {
  #clock;
  #newIdentity;
  #prepare;
  #runtimePlanFactoryBound;
  #planRecovery = null;
  #targetAllocator;
  #targetAllocatorIdentity;
  #authorizeTargetLaunch;
  #authorizeGuardianContext;
  #targetRecovery;
  #flowIds = new Set();
  #leaseIds = new Set();
  #cleanupTasks = new Set();
  #draining = null;

  constructor({
    targetAllocator,
    runtimePlanFactory = null,
    prepareRuntime = null,
    clock = Date.now,
    newIdentity = randomUUID,
  } = {}) {
    if ((runtimePlanFactory === null) === (prepareRuntime === null)) {
      fail(
        'browser_kernel_product_runtime_allocation_invalid',
        'exactly one APC runtime plan source is required',
      );
    }
    this.#targetAllocator = methods(targetAllocator, ['allocate'], 'targetAllocator');
    this.#targetAllocatorIdentity = targetAllocator;
    const launchAuthority = snapshotBrowserKernelResourceRecord(targetAllocator, {
      optionalData: ['authorizeTargetLaunch', 'authorizeGuardianContext'],
    }, { fail, code: 'browser_kernel_product_runtime_allocation_invalid', field: 'target launch authority' });
    this.#authorizeTargetLaunch = Object.hasOwn(launchAuthority, 'authorizeTargetLaunch')
      ? methods(targetAllocator, ['authorizeTargetLaunch'], 'target launch authority').authorizeTargetLaunch : null;
    this.#authorizeGuardianContext = Object.hasOwn(launchAuthority, 'authorizeGuardianContext')
      ? methods(targetAllocator, ['authorizeGuardianContext'], 'guardian context authority').authorizeGuardianContext : null;
    const recovery = snapshotBrowserKernelResourceRecord(targetAllocator, {
      optionalData: ['drainFailedLaunches'],
    }, { fail, code: 'browser_kernel_product_runtime_allocation_invalid', field: 'target recovery' });
    this.#targetRecovery = Object.hasOwn(recovery, 'drainFailedLaunches')
      ? methods(targetAllocator, ['drainFailedLaunches'], 'target recovery').drainFailedLaunches : null;
    this.#prepare = runtimePlanFactory === null
      ? callable(prepareRuntime, 'prepareRuntime')
      : methods(runtimePlanFactory, ['prepare'], 'runtimePlanFactory').prepare;
    this.#runtimePlanFactoryBound = runtimePlanFactory !== null;
    if (runtimePlanFactory !== null) {
      const recovery = snapshotBrowserKernelResourceRecord(runtimePlanFactory, {
        optionalData: ['drainFailedCleanup'],
      }, { fail, code: 'browser_kernel_product_runtime_allocation_invalid', field: 'runtime plan recovery' });
      if (Object.hasOwn(recovery, 'drainFailedCleanup')) {
        this.#planRecovery = methods(runtimePlanFactory, ['drainFailedCleanup'], 'runtime plan recovery').drainFailedCleanup;
      }
    }
    this.#clock = callable(clock, 'clock');
    this.#newIdentity = callable(newIdentity, 'newIdentity');
  }

  get failedCleanupCount() { return this.#cleanupTasks.size; }

  #newCleanup(actions) {
    const completed = new Set();
    const flights = new Map();
    let pending = null;
    const task = () => {
      this.#cleanupTasks.add(task);
      if (pending === null) pending = (async () => {
        for (const [index, action] of actions.entries()) {
          if (completed.has(index)) continue;
          if (!flights.has(index)) {
            const flight = Promise.resolve().then(action).then(() => {
              completed.add(index);
            }).finally(() => { flights.delete(index); });
            flights.set(index, flight);
          }
          // Keep the exact pending action if it outlives the wait budget;
          // draining must not issue concurrent destruction of that resource.
          await cleanupWithin(flights.get(index));
        }
        this.#cleanupTasks.delete(task);
      })().finally(() => { pending = null; });
      return pending;
    };
    return task;
  }

  #cleanup(actions) { return this.#newCleanup(actions)(); }

  async #destroyPlan(value) {
    const actions = [];
    try {
      const record = snapshotBrowserKernelShallowRecord(value, {
        fail, code: 'browser_kernel_product_runtime_allocation_invalid', field: 'failed plan',
      });
      for (const key of ['witnessLedger', 'authorityRegistry']) {
        if (!Object.hasOwn(record, key)) continue;
        try {
          const owner = methods(record[key], ['destroy'], key);
          actions.push(() => owner.destroy());
        } catch (error) { actions.push(() => { throw error; }); }
      }
    } catch (error) { actions.push(() => { throw error; }); }
    await this.#cleanup(actions);
  }

  drainFailedCleanup() {
    if (this.#draining === null) this.#draining = (async () => {
      let firstError = null;
      for (const task of [...this.#cleanupTasks]) {
        try { await task(); } catch (error) { firstError ??= error; }
      }
      if (firstError) throw firstError;
      return Object.freeze({ remaining: this.#cleanupTasks.size });
    })().finally(() => { this.#draining = null; });
    return this.#draining;
  }

  async allocateFlow(allocationInput) {
    const requestedAtMs = this.#clock();
    if (!Number.isSafeInteger(requestedAtMs) || requestedAtMs < 0) {
      fail('browser_kernel_product_runtime_allocation_invalid', 'trusted time is invalid');
    }
    const allocation = validateBrowserKernelPrivateProductAllocationInput(allocationInput);
    if (allocation.request.schema === 'apc-browser-kernel-product-start.v2'
      && !this.#runtimePlanFactoryBound) {
      fail(
        'browser_kernel_product_runtime_allocation_policy_provenance_required',
        'upstream TLS trust requires an APC runtime-plan policy source',
      );
    }
    if (this.#flowIds.size >= 10_000) {
      fail('browser_kernel_product_runtime_capacity_exhausted', 'runtime owner identity capacity is exhausted');
    }
    if (this.#flowIds.has(allocation.request.flowId)) {
      fail('browser_kernel_product_runtime_allocation_replayed', 'flow identity is already claimed');
    }
    this.#flowIds.add(allocation.request.flowId);
    let candidatePlan;
    try { candidatePlan = await this.#prepare(allocation); }
    catch (error) {
      if (this.#planRecovery !== null) await this.#cleanup([this.#planRecovery]).catch(() => {});
      throw error;
    }
    const preparedAtMs = this.#clock();
    if (!Number.isSafeInteger(preparedAtMs) || preparedAtMs < requestedAtMs) {
      await this.#destroyPlan(candidatePlan).catch(() => {});
      fail('browser_kernel_product_runtime_allocation_invalid', 'trusted time did not advance monotonically');
    }
    let prepared;
    try {
      prepared = bindPlanToAllocation(plan(candidatePlan, preparedAtMs), allocation);
    } catch (error) {
      await this.#destroyPlan(candidatePlan).catch(() => {});
      throw error;
    }
    const workerAuthority = workerAuthorityWire(prepared.workerAuthority);
    if (this.#leaseIds.has(prepared.flowGrant.leaseId)) {
      // The returned handles may alias the live lease owner. Do not destroy
      // them as a side effect of rejecting the second allocation.
      await this.#cleanup([() => {
        void prepared;
        fail('browser_kernel_product_runtime_owner_conflict', 'duplicate lease resources require owner reconciliation');
      }]).catch(() => {});
      fail('browser_kernel_product_runtime_allocation_replayed', 'lease identity is already claimed');
    }
    this.#leaseIds.add(prepared.flowGrant.leaseId);
    const flowGrant = prepared.flowGrant;
    const flowGrantSha256 = browserKernelFlowGrantDigest(flowGrant);
    let privateFlow = null;
    let effectivenessVerifier = null;
    let target = null;
    let observerAttached = false;
    let targetTeardown = null;
    let targetTeardownObservation;
    let completedTeardownObservation;
    let egressRevoked = false;
    let closed = false;
    let closing = false;
    let teardownPending = null;
    let recoveryOnly = false;
    let readActive = false;
    let artifactChallengeRecoveryConsumed = false;
    let launchAuthorityLive = true;
    const readPermits = new Set();
    let targetDestroyPending = null;

    const destroyTarget = () => {
      launchAuthorityLive = false;
      if (targetDestroyPending !== null) return targetDestroyPending;
      targetDestroyPending = (async () => {
        if (!target) {
          if (this.#targetRecovery !== null) {
            acceptedTrue(await this.#targetRecovery({ deadlineAtMs: this.#clock() + 5_000 }), 'failed launch cleanup');
          }
          return;
        }
        if (target.state === 'quarantined') {
          if (this.#targetRecovery === null) {
            fail('browser_kernel_product_runtime_teardown_unproved', 'quarantined target requires its cleanup owner');
          }
          acceptedTrue(await this.#targetRecovery({ deadlineAtMs: this.#clock() + 5_000 }), 'quarantined target cleanup');
          return;
        }
        if (!targetTeardown) {
          targetTeardown = await target.teardown({
            reasonCode: 'allocation_cleanup', deadlineAtMs: this.#clock() + 5_000,
          });
          try {
            targetTeardownObservation = readBrowserKernelGuardianAllocationTeardownObservation(targetTeardown);
          } catch {
            targetTeardownObservation = undefined;
          }
        }
        if (targetTeardown.processTreeGone !== true || targetTeardown.networkClosed !== true
          || targetTeardown.sandboxGone !== true || targetTeardown.profileDestroyed !== true
          || targetTeardown.openSockets !== 0) {
          fail('browser_kernel_product_runtime_teardown_unproved', 'target closure remains incomplete');
        }
        return targetTeardown;
      })().finally(() => { targetDestroyPending = null; });
      return targetDestroyPending;
    };

    const rollback = this.#newCleanup([
      async () => {
        launchAuthorityLive = false;
        if (!egressRevoked) {
          const stopped = prepared.supervisorPorts.emergencyStop(Object.freeze({
            schema: 'apc-browser-kernel-emergency-stop.v1',
            slotId: supervisor?.snapshot().slotId ?? null,
            leaseId: flowGrant.leaseId, reasonCode: 'allocation_cleanup',
            egressRevocationRequired: true, terminationRequired: true,
          }));
          if (stopped?.egressRevoked === true && stopped?.terminationInitiated === true) egressRevoked = true;
        }
        // Destructive containment is independent of the expired use lease.
        // Termination still starts if guest shutdown or revocation fails.
        const revocation = egressRevoked ? Promise.resolve() : Promise.resolve().then(async () => {
          acceptedTrue(await prepared.supervisorPorts.revoke({
            schema: 'apc-browser-kernel-revoke.v1', slotId: supervisor?.snapshot().slotId ?? null,
            leaseId: flowGrant.leaseId, reasonCode: 'allocation_cleanup', deadlineMs: this.#clock() + 5_000,
          }), 'cleanup revocation');
          egressRevoked = true;
        });
        const termination = Promise.resolve().then(async () => {
          try { await privateFlow?.destroy({ reason: 'failed', timeoutMs: 1_000 }); }
          catch { /* independent target closure below remains mandatory */ }
          await destroyTarget();
        });
        await Promise.all([revocation, termination]);
      },
      () => effectivenessVerifier?.close(),
      async () => {
        if (!observerAttached) return;
        await prepared.observerController.detach({ targetId: target.targetId, leaseId: flowGrant.leaseId });
        observerAttached = false;
      },
      () => prepared.witnessLedger.destroy(),
      () => prepared.authorityRegistry.destroy(),
    ]);

    let supervisor;
    try {
      supervisor = new BrowserKernelSupervisor({
        slotId: this.#newIdentity(),
        journal: prepared.journal,
        ...prepared.supervisorPorts,
        revoke: async request => {
          acceptedTrue(await prepared.supervisorPorts.revoke(request), 'egress revocation');
          egressRevoked = true;
        },
        terminate: async request => {
          const remainingMs = request.deadlineMs - this.#clock();
          const outerReserveMs = Math.max(1, Math.floor(remainingMs / 2));
          const guestShutdownMs = Math.max(1, remainingMs - outerReserveMs);
          try {
            await privateFlow?.destroy({
              reason: workerDestroyReason(request.reasonCode),
              timeoutMs: guestShutdownMs,
            });
          } finally {
            if (target) {
              targetTeardown = await destroyTarget();
            }
          }
        },
        clock: this.#clock,
      });
    } catch (error) {
      await this.#destroyPlan(prepared).catch(() => {});
      throw error;
    }

    const command = (operation, { bound = true, deadlineMs = null } = {}) => {
      const snapshot = supervisor.snapshot();
      const maximum = operation.startsWith('attempt.')
        ? flowGrant.budgets.actionDeadlineMs
        : operation.startsWith('teardown.')
          ? flowGrant.budgets.teardownDeadlineMs : flowGrant.budgets.commandDeadlineMs;
      return Object.freeze({
        schema: 'apc-browser-kernel-command.v1',
        slotId: snapshot.slotId,
        leaseId: bound ? flowGrant.leaseId : null,
        flowGrantSha256: bound ? flowGrantSha256 : null,
        authoritySha256: bound ? flowGrant.authoritySha256 : null,
        sequence: supervisor.nextSequence,
        deadlineMs: deadlineMs ?? Math.min(this.#clock() + maximum, flowGrant.expiresAtMs),
        operation,
      });
    };

    try {
      supervisor.transitionLifecycle(command('lifecycle.transition', { bound: false }), 'attesting');
      const custody = new BrowserKernelCustodyChannelServer({
        leaseId: flowGrant.leaseId,
        custodyRouter: allocation.custodyRouter,
        authorize: createBrowserKernelCustodyAuthorizer({ supervisor }),
        clock: this.#clock,
      });
      const policy = new BrowserKernelPolicyChannelServer({
        leaseId: flowGrant.leaseId,
        decide: prepared.policyDecider,
        allowLoopbackHttp: new URL(prepared.navigation.targetUrl).protocol === 'http:',
        clock: this.#clock,
      });
      const proxy = new BrowserKernelProxyChannelServer({
        leaseId: flowGrant.leaseId,
        runtimePort: prepared.witnessLedger.runtimePort(),
        clock: this.#clock,
      });
      const containment = new BrowserKernelContainmentChannelServer({
        leaseId: flowGrant.leaseId,
        port: prepared.containmentPort,
        clock: this.#clock,
      });
      const targetLaunchGrant = Object.freeze({
        schema: 'apc-browser-kernel-target-launch-grant.v1',
        slotId: supervisor.snapshot().slotId,
        leaseId: flowGrant.leaseId,
        flowGrantSha256,
        componentSetSha256: flowGrant.componentSetSha256,
        imageSha256: flowGrant.imageSha256,
        capabilityProfileSha256: flowGrant.capabilityProfileSha256,
        expiresAtMs: flowGrant.expiresAtMs,
        browserAuthority: false,
        publicBrowserApi: false,
      });
      if (this.#authorizeTargetLaunch !== null) {
        const token = Object.freeze({
          schema: 'apc-browser-kernel-product-target-launch-authorization.v1',
          browserAuthority: false,
        });
        const record = { recipient: this.#targetAllocatorIdentity,
          grant: targetLaunchGrant, flowGrant, clock: this.#clock,
          isCurrent: () => launchAuthorityLive,
          active: true, consuming: false, consumed: false };
        TARGET_LAUNCH_AUTHORIZATIONS.set(token, record);
        try {
          const accepted = this.#authorizeTargetLaunch(token, targetLaunchGrant);
          // Reject asynchronous authorization without reading a caller-owned
          // then property or leaving a genuine rejected Promise unobserved.
          if (nativeTypes.isPromise(accepted)) {
            NATIVE_PROMISE_THEN.call(accepted, () => {}, () => {});
          }
          if (accepted !== true || !record.consumed) {
            fail('browser_kernel_product_target_launch_authorization_invalid',
              'target allocator did not synchronously consume the original launch authority');
          }
        } finally {
          record.active = false;
          TARGET_LAUNCH_AUTHORIZATIONS.delete(token);
        }
      }
      target = await this.#targetAllocator.allocate({
        launchGrant: targetLaunchGrant,
        handlers: {
          custody: frame => custody.handleFrame(frame),
          policy: frame => policy.handleFrame(frame),
          proxy: frame => proxy.handleFrame(frame),
          containment: frame => containment.handleFrame(frame),
          ...(prepared.sessionCustody
            ? { session: frame => prepared.sessionCustody.handleFrame(frame) }
            : {}),
        },
      });
      privateFlow = new browserKernelPrivateFlow.BrowserKernelPrivateFlow({
        expectedComponents: prepared.expectedComponents,
        exchange: frame => target.exchangeWorker(frame),
        adapter: prepared.adapter,
        supervisor,
        witnessLedger: prepared.witnessLedger,
        flowExpiresAtMs: flowGrant.expiresAtMs,
        clock: this.#clock,
      });
      // A cold installed attestation includes the real browser launch and both
      // containment observations. Keep it bounded by the product command
      // budget instead of the private client's short ordinary-RPC default.
      const workerAttestation = await privateFlow.attest({
        timeoutMs: BROWSER_KERNEL_POC_BUDGETS.commandDeadlineMs,
      });
      // The Guardian bootstrap source imports this allocation graph, so this
      // fixed source identity must be read only after ordinary module
      // initialization has completed.  The trusted prepared tuple, never the
      // worker-selected result schema, selects the Guardian branch.
      const { BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS } = await import(
        './browser-kernel-guardian-worker-bootstrap-source.mjs'
      );
      const guardianExpected = flowGrant.imageSha256
        === BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS.workerImageSha256
        && canonicalJson(prepared.expectedComponents)
          === canonicalJson(BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS);
      if (guardianExpected
        && workerAttestation?.schema !== 'apc-browser-kernel-guardian-worker-result.v1') {
        launchAuthorityLive = false;
        fail(
          'browser_kernel_product_runtime_guardian_attestation_required',
          'Guardian component identity requires an unbound Guardian observation',
        );
      }
      if (workerAttestation?.schema === 'apc-browser-kernel-guardian-worker-result.v1') {
        const guardianObservation = validateBrowserKernelGuardianWorkerResult(workerAttestation);
        if (guardianObservation.lifecycle !== 'guardian_observed_unbound') {
          fail('browser_kernel_product_runtime_allocation_invalid', 'Guardian allocation returned an unexpected lifecycle');
        }
        if (!guardianExpected || this.#authorizeGuardianContext === null
          || typeof browserKernelPrivateFlow.bindBrowserKernelGuardianPrivateFlow !== 'function') {
          fail(
            'browser_kernel_product_runtime_guardian_context_admission_unavailable',
            'Guardian root observation has no private context-admission permit',
          );
        }
        const bindCommand = command('flow.bind');
        const token = Object.freeze({
          schema: 'apc-browser-kernel-product-guardian-context-authorization.v1',
          browserAuthority: false,
        });
        const record = Object.freeze({
          recipient: this.#targetAllocatorIdentity,
          flowGrant,
          supervisor,
          privateFlow,
          targetId: target.targetId,
          workerAuthority,
          bindings: prepared.bindings,
          context: Object.freeze({
            environmentProfileSha256: prepared.environmentProfileSha256,
            sessionCapsuleRefSha256: prepared.sessionCustody?.restoreCapsuleRefSha256 ?? null,
            sessionRestorePermitSha256: prepared.sessionCustody?.restorePermitSha256 ?? null,
          }),
          command: bindCommand,
          guardianObservation,
          clock: this.#clock,
          isCurrent: () => {
            const current = this.#clock();
            return launchAuthorityLive && !closing && !closed
              && Number.isSafeInteger(current)
              && current >= flowGrant.issuedAtMs && current < flowGrant.expiresAtMs;
          },
          active: true,
          consuming: false,
          consumed: false,
        });
        // WeakMap record flags are intentionally mutable solely inside the
        // fixed consumer; the original composition data itself is frozen.
        const mutableRecord = { ...record };
        CONTEXT_AUTHORIZATIONS.set(token, mutableRecord);
        let admission;
        try {
          admission = this.#authorizeGuardianContext(token, Object.freeze({
            targetId: target.targetId,
            guardianObservation,
          }));
          if (nativeTypes.isPromise(admission)) {
            NATIVE_PROMISE_THEN.call(admission, () => {}, () => {});
            fail('browser_kernel_product_guardian_context_authorization_invalid',
              'Guardian context authority must consume the original handoff synchronously');
          }
          if (!mutableRecord.consumed || !admission || typeof admission !== 'object'
            || admission === true || Array.isArray(admission)) {
            fail('browser_kernel_product_guardian_context_authorization_invalid',
              'Guardian target facade did not synchronously consume the original context authority');
          }
        } finally {
          mutableRecord.active = false;
          CONTEXT_AUTHORIZATIONS.delete(token);
        }
        supervisor.bindGuardian(bindCommand, flowGrant, admission);
        await browserKernelPrivateFlow.bindBrowserKernelGuardianPrivateFlow(
          privateFlow,
          admission,
          Object.freeze({
            leaseId: flowGrant.leaseId,
            authority: workerAuthority,
            ...prepared.bindings,
          }),
        );
      } else {
        const sterileAttestation = await prepared.createSterileAttestation(Object.freeze({
          workerAttestation, targetId: target.targetId, slotId: supervisor.snapshot().slotId,
          flowGrant, candidateOnly: true, browserAuthority: false,
        }));
        supervisor.attestSterile(
          command('sterile.attest', { bound: false }), sterileAttestation,
        );
        supervisor.bind(command('flow.bind'), flowGrant);
        await privateFlow.bind({
          leaseId: flowGrant.leaseId,
          authority: workerAuthority,
          ...prepared.bindings,
        });
      }
      const attached = await prepared.observerController.attach(Object.freeze({
        targetId: target.targetId,
        leaseId: flowGrant.leaseId,
        observerPort: privateFlow.proxyObserverPort(),
      }));
      acceptedTrue(attached, 'outer observer attachment');
      observerAttached = true;
      await privateFlow.openContext({
        environmentProfileSha256: prepared.environmentProfileSha256,
        sessionCapsuleRefSha256: prepared.sessionCustody?.restoreCapsuleRefSha256 ?? null,
        sessionRestorePermitSha256: prepared.sessionCustody?.restorePermitSha256 ?? null,
      });
      supervisor.transitionLifecycle(command('lifecycle.transition'), 'context_ready');
      await privateFlow.navigate({
        url: prepared.navigation.targetUrl,
        navigationPermitSha256: prepared.navigation.navigationPermitSha256,
      });
      supervisor.transitionLifecycle(command('lifecycle.transition'), 'active');

      effectivenessVerifier = createBrowserKernelSessionEffectivenessVerifier({
        flowGrant,
        credentialOriginSha256: sha256(allocation.request.credentialOrigin),
        journal: prepared.journal,
        flow: privateFlow,
        supervisor,
        witnessLedger: prepared.witnessLedger,
        clock: this.#clock,
      });

      const coordinator = new BrowserKernelAuthenticationCoordinator({
        flow: privateFlow,
        supervisor,
        adapter: prepared.adapter,
        flowGrant,
        ...prepared.coordinatorPorts,
        verifySessionEffectiveness: input => effectivenessVerifier
          .verifyCandidate(input),
        clock: this.#clock,
      });

      const authenticatedRead = async (input, recoveringArtifactChallenge = false) => {
        if (closing) fail('browser_kernel_product_runtime_closed', 'runtime is closing');
        const allowLoopbackHttp = (() => {
          try {
            const targetUrl = new URL(input?.targetUrl);
            return targetUrl.protocol === 'http:'
              && ['127.0.0.1', '[::1]'].includes(targetUrl.hostname);
          } catch {
            return false;
          }
        })();
        const request = validateBrowserKernelProductRead(input, { allowLoopbackHttp });
        const target = new URL(request.targetUrl);
        if (request.flowId !== allocation.request.flowId
          || !new Set([
            new URL(allocation.request.targetUrl).origin,
            allocation.request.credentialOrigin,
            ...allocation.request.allowedOrigins,
          ]).has(target.origin)) {
          fail(
            'browser_kernel_product_read_authority_refused',
            'authenticated read target is outside the original APC authority graph',
          );
        }
        const authority = checkedAuthenticatedReadAuthority(
          await prepared.authenticatedReadAuthority.authorize(request),
          {
            request,
            productRequest: allocation.request,
            flowGrant,
            nowMs: this.#clock(),
          },
        );
        const assertFreshRead = () => {
          const now = this.#clock();
          if (closing || !Number.isSafeInteger(now) || now < authority.issuedAtMs
            || now >= authority.expiresAtMs || now >= flowGrant.expiresAtMs) {
            fail('browser_kernel_product_read_authority_invalid', 'read authority is no longer live');
          }
        };
        assertFreshRead();
        if (readPermits.has(authority.navigationPermitSha256)) {
          fail('browser_kernel_product_read_authority_invalid', 'read permit has already been consumed');
        }
        readPermits.add(authority.navigationPermitSha256);
        const attemptInput = authenticatedReadAttemptInput(request);
        const inputSha256 = sha256(canonicalJson(attemptInput));
        const resolvedRequestSha256 = sha256(canonicalJson({
          schema: 'apc-browser-kernel-resolved-authenticated-read.v1',
          method: 'GET',
          targetUrl: request.targetUrl,
          body: null,
        }));
        const capabilityId = `cap_sha256:${sha256(canonicalJson(authority))}`;
        const attemptId = prepared.journal.start('read', 'planned', inputSha256, attemptInput);
        try {
          prepared.journal.bindRead(attemptId, {
            capabilityId,
            operationId: 'browser_kernel_authenticated_navigation',
            effectKey: 'read_only_navigation',
            resolvedRequestSha256,
            permitSha256: authority.navigationPermitSha256,
            sessionScopeId: flowGrant.leaseId,
          });
          prepared.journal.reserveOneShotReadAuthorization(attemptId);
          prepared.journal.transition(attemptId, 'permit_durable', {
            capabilityId,
            navigationPermitSha256: authority.navigationPermitSha256,
            expiresAtMs: authority.expiresAtMs,
            browserAuthority: false,
          });
          assertFreshRead();
          prepared.journal.transition(attemptId, 'dispatching', {
            targetUrlSha256: attemptInput.targetUrlSha256,
            originSha256: attemptInput.originSha256,
            method: 'GET',
          });
          const timeoutMs = Math.max(1, Math.min(
            45_000,
            authority.expiresAtMs - this.#clock(),
          ));
          assertFreshRead();
          const navigation = await privateFlow.navigate({
            url: request.targetUrl,
            navigationPermitSha256: authority.navigationPermitSha256,
            waitUntil: 'load',
            timeoutMs,
          });
          assertFreshRead();
          if (!navigation || navigation.lifecycle !== 'context_active'
            || navigation.committedOriginSha256 !== attemptInput.originSha256
            || navigation.candidateOnly !== true) {
            fail(
              'browser_kernel_product_read_navigation_unproved',
              'authenticated read did not commit the exact authorized origin',
            );
          }
          const observationInput = {
            command: command('observation.record'),
            sourceSequence: supervisor.snapshot().nextSourceSequence,
            purpose: 'authentication_verification',
            maximumControls: 0,
            timeoutMs: Math.max(1, Math.min(15_000, authority.expiresAtMs - this.#clock())),
          };
          const entryObservation = recoveringArtifactChallenge
            ? await privateFlow.awaitState({ ...observationInput,
              expectedStates: ['authenticated_application'], timeoutDisposition: 'observe_current_challenge' })
            : await privateFlow.observe(observationInput);
          assertFreshRead();
          if (entryObservation?.semanticState !== 'authenticated_application'
            || !SHA256.test(entryObservation.observationSha256 ?? '')) {
            fail(
              'browser_kernel_product_read_verification_unproved',
              'authenticated read entry is not a current application-page candidate',
            );
          }
          const verifiedCredentialAttempts = prepared.journal
            .listBrowserKernelAuthorizedInteractionAttempts(flowGrant.leaseId)
            .filter(attempt => attempt.phase === 'verified'
              && attempt.events.find(event => event.phase === 'planned')
                ?.detail?.actionClass === 'credential');
          const verifiedCredentialDispatches = verifiedCredentialAttempts.length === 1
            ? verifiedCredentialAttempts[0].events.filter(
              event => event.phase === 'dispatching',
            ) : [];
          if (verifiedCredentialAttempts.length !== 1
            || verifiedCredentialDispatches.length !== 1
            || !Number.isSafeInteger(
              verifiedCredentialDispatches[0]?.detail?.proxySequence,
            )) {
            fail(
              'browser_kernel_product_read_verification_unproved',
              'authenticated read has no unique verified credential dispatch',
            );
          }
          const proof = await effectivenessVerifier.verifyCandidate(Object.freeze({
            schema: 'apc-browser-kernel-session-effectiveness-candidate.v1',
            entryObservation,
            targetOriginSha256: attemptInput.originSha256,
            credentialDispatchAttemptId: verifiedCredentialAttempts[0].attemptId,
            credentialDispatchProxySequence:
              verifiedCredentialDispatches[0].detail.proxySequence,
            verificationPermitSha256: authority.verificationPermitSha256,
            freshnessNonceSha256: authority.freshnessNonceSha256,
            expiresAtMs: authority.expiresAtMs,
            browserAuthority: false,
          }));
          assertFreshRead();
          const proofVersion = browserKernelSessionEffectivenessProofVersion(proof);
          const probe = proofVersion === null ? null : proof.probe;
          const observationSha256 = proofVersion === null ? null : proof.freshObservationSha256;
          const applicationMutations = supervisor.snapshot().usage?.applicationMutations ?? 0;
          if (probe?.sameContext !== true || probe.freshRead !== true
            || probe.candidateOnly !== true || !SHA256.test(observationSha256 ?? '')
            || proofVersion === null
            || proof.evidenceClass !== 'credential_causal_effective_fresh_session'
            || proof.targetOriginSha256 !== attemptInput.originSha256
            || proof.entryObservationSha256 !== entryObservation.observationSha256
            || proof.credentialDispatchAttemptId
              !== verifiedCredentialAttempts[0].attemptId
            || proof.credentialDispatchProxySequence
              !== verifiedCredentialDispatches[0].detail.proxySequence
            || !SHA256.test(proof.sessionEvidenceSha256 ?? '')
            || !SHA256.test(proof.carrierEffectEvidenceSha256 ?? '')
            || !SHA256.test(proof.effectivenessEvidenceSha256 ?? '')
            || !SHA256.test(proof.protectedResourceHmacSha256 ?? '')
            || applicationMutations !== 0) {
            fail(
              'browser_kernel_product_read_verification_unproved',
              'authenticated read did not independently verify the live session',
            );
          }
          const readAttestation = await prepared.coordinatorPorts
            .attestAuthenticatedRead(Object.freeze({
              schema: 'apc-browser-kernel-authentication-verification-candidate.v1',
              leaseId: flowGrant.leaseId,
              flowId: flowGrant.flowId,
              transactionId: proof.transactionId,
              observationSha256,
              accountBindingSha256: authority.expectedAccountBindingSha256,
              targetOriginSha256: proof.targetOriginSha256,
              credentialDispatchAttemptId: proof.credentialDispatchAttemptId,
              credentialDispatchProxySequence: proof.credentialDispatchProxySequence,
              evidenceClass: proof.evidenceClass,
              sessionEvidenceSha256: proof.sessionEvidenceSha256,
              carrierEffectEvidenceSha256: proof.carrierEffectEvidenceSha256,
              effectivenessEvidenceSha256: proof.effectivenessEvidenceSha256,
              protectedResourceHmacSha256: proof.protectedResourceHmacSha256,
              journalAttemptIds: proof.journalAttemptIds,
              sourceDocumentGeneration: proof.sourceDocumentGeneration,
              finalDocumentGeneration: proof.finalDocumentGeneration,
              sessionEffectivenessProof: proof,
              sameContext: true,
              freshRead: true,
              candidateOnly: true,
              browserAuthority: false,
            }));
          assertFreshRead();
          digest(readAttestation, 'authenticated read attestation');
          prepared.journal.transition(attemptId, 'response_recorded', {
            observationSha256,
            accountBindingSha256: authority.expectedAccountBindingSha256,
            sessionEvidenceSha256: proof.sessionEvidenceSha256,
            carrierEffectEvidenceSha256: proof.carrierEffectEvidenceSha256,
            effectivenessEvidenceSha256: proof.effectivenessEvidenceSha256,
            sourceDocumentGeneration: probe.sourceDocumentGeneration,
            finalDocumentGeneration: probe.finalDocumentGeneration,
            sameContext: true,
            freshRead: true,
            applicationMutations: 0,
          });
          prepared.journal.transition(attemptId, 'verified', {
            verificationPermitSha256: authority.verificationPermitSha256,
            freshnessNonceSha256: authority.freshnessNonceSha256,
            browserAuthority: false,
          });
          return Object.freeze({
            schema: 'apc-browser-kernel-product-read-result.v1',
            flowId: request.flowId,
            status: 'verified_read',
            targetUrlSha256: attemptInput.targetUrlSha256,
            originSha256: attemptInput.originSha256,
            observationSha256,
            accountBindingSha256: authority.expectedAccountBindingSha256,
            effectivenessEvidenceSha256: proof.effectivenessEvidenceSha256,
            sameContext: true,
            freshRead: true,
            applicationMutations: 0,
            browserAuthority: false,
          });
        } catch (error) {
          const current = prepared.journal.read(attemptId);
          try {
            if (current?.phase === 'dispatching') {
              prepared.journal.transition(attemptId, 'unknown_outcome', {
                reasonCode: 'authenticated_read_unsettled',
                automaticRedispatch: false,
              });
            } else if (current?.phase === 'response_recorded'
              || current?.phase === 'planned' || current?.phase === 'permit_durable') {
              prepared.journal.transition(attemptId, 'failed', {
                reasonCode: 'authenticated_read_refused',
                automaticRedispatch: false,
              });
            }
          } catch {}
          throw error;
        }
      };

      const compileWithEntryRecovery = async (request, compile) => {
        try { return await compile(); } catch (error) {
          if (artifactChallengeRecoveryConsumed) throw error;
          const outcome = takeBrowserKernelPrivateCompilerChallenge(error, prepared.artifactAcquisitionAuthority);
          if (outcome === null) throw error;
          artifactChallengeRecoveryConsumed = true; // lifetime-wide, before any awaited recovery
          const before = supervisor.snapshot();
          const assertCurrent = () => {
            const current = supervisor.snapshot();
            const currentTime = this.#clock();
            // This is post-authentication acquisition recovery. The genuine
            // coordinator has already left active via verifyAuthentication;
            // an active/waiting-factor candidate is not a settled login.
            if (closing || !Number.isSafeInteger(currentTime) || currentTime < flowGrant.issuedAtMs
              || currentTime >= flowGrant.expiresAtMs || supervisor.state !== 'authenticated_verified'
              || current.state !== 'authenticated_verified' || current.activeAttempt !== null
              || current.flowId !== flowGrant.flowId || current.leaseId !== flowGrant.leaseId
              || current.slotId !== before.slotId || current.flowGrantSha256 !== flowGrantSha256
              || ['credentialDispatches', 'factorDispatches', 'applicationMutations'].some(key => (
                !Number.isSafeInteger(before.usage?.[key]) || before.usage[key] < 0
                || current.usage?.[key] !== before.usage[key]
              )) || before.usage?.credentialDispatches !== 1 || before.usage?.applicationMutations !== 0) {
              fail('browser_kernel_product_challenge_recovery_state_changed', 'entry recovery lost its original settled owner');
            }
          };
          if (outcome.binding.flowId !== flowGrant.flowId || outcome.binding.leaseId !== flowGrant.leaseId
            || outcome.binding.intentSha256 !== request.intentSha256 || outcome.binding.url !== request.targetUrl
            || request.targetUrl !== allocation.request.targetUrl
            || !Number.isSafeInteger(outcome.authentication.expiresAtMs)
            || outcome.authentication.expiresAtMs <= this.#clock()
            || outcome.authentication.accountBindingSha256 !== prepared.verification.expectedAccountBindingSha256) {
            fail('browser_kernel_product_challenge_recovery_detached', 'entry challenge is detached from the original request');
          }
          assertCurrent();
          // Reuse the existing source-owned fresh GET navigation and causal
          // session verification. No page reload/POST replay, new login,
          // imported cookie jar or public compiler callback is involved.
          await authenticatedRead({ schema: 'apc-browser-kernel-product-read.v1',
            flowId: request.flowId, targetUrl: request.targetUrl, intentSha256: request.intentSha256 }, true);
          assertCurrent();
          // The first failure preceded all application execution; this is a
          // new acquisition under fresh authority with the same explicit selection.
          return await compile();
        }
      };

      const authenticatedFollow = async input => {
        if (closing) fail('browser_kernel_product_runtime_closed', 'runtime is closing');
        const request = validateBrowserKernelProductFollow(input);
        if (request.flowId !== allocation.request.flowId) {
          fail(
            'browser_kernel_product_follow_authority_refused',
            'authenticated navigation differs from the active product flow',
          );
        }
        const resolved = await privateFlow.resolveAffordance({
          command: command('observation.record'),
          sourceSequence: supervisor.snapshot().nextSourceSequence,
          intentTerms: request.intentTerms,
          timeoutMs: 10_000,
        });
        const candidate = resolved?.candidate;
        const expectedTermsSha256 = sha256(
          `APC-BROWSER-KERNEL-INTENT-TERMS-V1\0${request.intentTerms.join('\0')}`,
        );
        if (!candidate || candidate.schema !== 'apc-browser-kernel-read-affordance-candidate.v1'
          || candidate.intentTermsSha256 !== expectedTermsSha256
          || candidate.method !== 'GET' || candidate.candidateOnly !== true
          || candidate.browserAuthority !== false) {
          fail(
            'browser_kernel_product_follow_resolution_unproved',
            'authenticated navigation did not resolve one bound read candidate',
          );
        }
        const readResult = await authenticatedRead(Object.freeze({
          schema: 'apc-browser-kernel-product-read.v1',
          flowId: request.flowId,
          targetUrl: candidate.targetUrl,
          intentSha256: request.intentSha256,
        }));
        if (readResult.targetUrlSha256 !== candidate.targetUrlSha256
          || readResult.originSha256 !== candidate.originSha256) {
          fail(
            'browser_kernel_product_follow_verification_unproved',
            'authenticated navigation result differs from the resolved candidate',
          );
        }
        return Object.freeze({
          schema: 'apc-browser-kernel-product-follow-result.v1',
          flowId: request.flowId,
          status: 'verified_navigation',
          intentSha256: request.intentSha256,
          targetUrlSha256: readResult.targetUrlSha256,
          originSha256: readResult.originSha256,
          observationSha256: readResult.observationSha256,
          accountBindingSha256: readResult.accountBindingSha256,
          effectivenessEvidenceSha256: readResult.effectivenessEvidenceSha256,
          sameContext: true,
          freshRead: true,
          applicationMutations: 0,
          browserAuthority: false,
        });
      };

      const teardown = ({ reasonCode = 'product_flow_closed' } = {}) => {
        launchAuthorityLive = false;
        if (closed) return Promise.resolve(completedTeardownObservation);
        if (teardownPending !== null) return teardownPending;
        closing = true;
        teardownPending = (async () => {
        if (recoveryOnly) {
          await rollback();
          closed = true;
          // Recovery closure is not completion of the normal supervisor
          // attestation chain. Do not publish its partial historical result.
          completedTeardownObservation = undefined;
          return completedTeardownObservation;
        }
        const deadlineMs = Math.min(
          this.#clock() + flowGrant.budgets.teardownDeadlineMs,
          flowGrant.expiresAtMs,
        );
        try {
          await supervisor.beginTeardown(
            command('teardown.begin', { deadlineMs }), { reasonCode },
          );
          // Do not detach the outer observation owner while target closure
          // is incomplete, even if a candidate target port returned normally.
          await destroyTarget();
          const effectivenessPhase = effectivenessVerifier?.snapshot().phase ?? 'ready';
          let effectivenessNeedsOuterTeardown = effectivenessPhase === 'teardown_required';
          if (!effectivenessNeedsOuterTeardown) {
            try {
              await effectivenessVerifier?.close();
            } catch {
              effectivenessNeedsOuterTeardown = true;
            }
          }
          const detached = observerAttached
            ? await prepared.observerController.detach(Object.freeze({
              targetId: target.targetId, leaseId: flowGrant.leaseId,
            })) : { postCloseActivityCount: 0 };
          observerAttached = false;
          if (effectivenessNeedsOuterTeardown) {
            await effectivenessVerifier?.close();
          }
          exact(detached, ['postCloseActivityCount'], 'observer detach result');
          if (!Number.isSafeInteger(detached.postCloseActivityCount)
            || detached.postCloseActivityCount < 0 || !targetTeardown) {
            fail('browser_kernel_product_runtime_teardown_unproved', 'target closure is incomplete');
          }
          const snapshot = supervisor.snapshot();
          const teardownAttestation = prepared.supervisorPorts.issueTeardownAttestation(Object.freeze({
            schema: 'apc-browser-kernel-teardown-attestation.v1',
            slotId: snapshot.slotId,
            leaseId: flowGrant.leaseId,
            teardownOperationSha256: snapshot.teardownOperationSha256,
            egressRevoked,
            ipcClosed: true,
            processTreeGone: targetTeardown.processTreeGone,
            sandboxGone: targetTeardown.sandboxGone,
            profileGone: targetTeardown.profileDestroyed,
            postCloseActivityCount: detached.postCloseActivityCount,
            observedAtMs: this.#clock(),
          }));
          supervisor.attestTeardown(
            command('teardown.attest', { deadlineMs }), teardownAttestation,
          );
          await rollback();
          closed = true;
          completedTeardownObservation = targetTeardownObservation;
          return completedTeardownObservation;
        } catch (error) {
          recoveryOnly = true;
          await rollback().catch(() => {});
          throw error;
        }
        })().finally(() => { teardownPending = null; });
        return teardownPending;
      };

      const serialRead = operation => async input => {
        if (closing) fail('browser_kernel_product_runtime_closed', 'runtime is closing');
        if (readActive) fail('browser_kernel_product_runtime_busy', 'one read operation is already active');
        readActive = true;
        try { return await operation(input); } finally { readActive = false; }
      };
      return Object.freeze({
        authenticatedFollow: serialRead(authenticatedFollow),
        authenticatedRead: serialRead(authenticatedRead),
        ...(prepared.artifactAcquisitionAuthority ? {
          discoverApplication: serialRead(async input => {
            const request = validateBrowserKernelProductRead(input, { allowLoopbackHttp: true });
            if (request.flowId !== allocation.request.flowId
              || request.intentSha256 !== allocation.request.intentSha256
              || request.targetUrl !== allocation.request.targetUrl) {
              fail('browser_kernel_product_discovery_authority_refused',
                'discovery differs from the original current application request');
            }
            return compileWithEntryRecovery(request, () => compileBrowserKernelPrivateApplication({
              flowId: request.flowId, intentSha256: request.intentSha256, targetUrl: request.targetUrl,
              sessionScopeId: flowGrant.leaseId, authority: prepared.artifactAcquisitionAuthority,
              dispatch: payload => privateFlow.acquireArtifact(payload),
              assertLive: () => {
                if (closing || this.#clock() >= flowGrant.expiresAtMs) {
                  fail('browser_kernel_product_runtime_closed', 'discovery runtime is no longer live');
                }
              },
            }));
          }),
        } : {}),
        ...(prepared.artifactAcquisitionAuthority && prepared.applicationReadAuthority
          && prepared.applicationReadExecutionPort ? {
          executeApplicationRead: serialRead(async input => {
            const request = validateBrowserKernelProductApplicationRead(input, { allowLoopbackHttp: true });
            if (request.flowId !== allocation.request.flowId
              || request.intentSha256 !== allocation.request.intentSha256
              || request.targetUrl !== allocation.request.targetUrl) {
              fail('browser_kernel_product_application_read_authority_refused',
                'selected read differs from the original current application request');
            }
            return compileWithEntryRecovery(request, () => executeBrowserKernelPrivateApplicationRead({
              flowId: request.flowId, intentSha256: request.intentSha256, targetUrl: request.targetUrl,
              sessionScopeId: flowGrant.leaseId, authority: prepared.artifactAcquisitionAuthority,
              dispatch: payload => privateFlow.acquireArtifact(payload),
              readAuthority: prepared.applicationReadAuthority,
              dispatchRead: payload => privateFlow.executeApplicationRead(payload),
              executionPort: prepared.applicationReadExecutionPort,
              operationId: request.operationId, arguments: request.arguments,
              assertLive: () => {
                if (closing || this.#clock() >= flowGrant.expiresAtMs) {
                  fail('browser_kernel_product_runtime_closed',
                    'selected-read runtime is no longer live');
                }
              },
            }));
          }),
        } : {}),
        coordinator,
        privateFlow,
        supervisor,
        verification: Object.freeze({ ...prepared.verification }),
        teardown,
        ...(prepared.sessionCustody ? {
          sessionCheckpoint: () => {
            if (closing) fail('browser_kernel_product_runtime_closed', 'runtime is closing');
            return privateFlow.checkpointSession({
              checkpointPermitSha256: prepared.sessionCustody.checkpointPermitSha256,
            });
          },
        } : {}),
      });
    } catch (error) {
      launchAuthorityLive = false;
      closing = true;
      recoveryOnly = true;
      await rollback().catch(() => {});
      throw error;
    }
  }
}

export function browserKernelProductRuntimeAllocationVersion() {
  return 'b3-browser-kernel-product-runtime-allocation-v2';
}
