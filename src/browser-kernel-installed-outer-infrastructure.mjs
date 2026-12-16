import {
  createHash, createHmac, randomBytes, randomUUID,
} from 'node:crypto';

import { generateCACertificate, generateSPKIFingerprint } from 'mockttp';
import { join as joinPath } from 'node:path';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import {
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';
import {
  browserKernelFirecrackerProxyBridgeRecoveryOwner,
  createBrowserKernelFirecrackerProxyBridge,
} from './browser-kernel-firecracker-proxy-bridge.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_COMPONENT_SET_SHA256,
  BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS,
  createPinnedBrowserKernelFirecrackerWorkerBootstrapSource,
} from './browser-kernel-firecracker-worker-bootstrap.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
  BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
  createPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource,
} from './browser-kernel-firecracker-r3-loopback-bootstrap.mjs';
import {
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
} from './browser-kernel-worker-bootstrap-envelope.mjs';
import { BROWSER_KERNEL_HARD_BUDGETS, browserKernelFlowGrantDigest } from './browser-kernel-contract.mjs';
import {
  createInstalledBrowserKernelPublicDnsResolver,
} from './browser-kernel-installed-public-dns-resolver.mjs';
import {
  createBrowserKernelInstalledOuterInfrastructureSource,
} from './browser-kernel-private-installed-runtime-bundle.mjs';
import {
  isBrowserKernelPrivateRuntimePolicyEnforcer,
  readBrowserKernelPrivateRuntimePolicy,
  readBrowserKernelPrivateRuntimePolicyEnforcer,
} from './browser-kernel-private-runtime-policy.mjs';
import {
  createBrowserKernelInstalledNativeUpstreamExecutable,
  destroyBrowserKernelPrivateNativeUpstreamExecutable,
  readBrowserKernelPrivateNativeUpstreamExecutable,
} from './browser-kernel-private-native-upstream-executable.mjs';
import {
  BrowserKernelNativeContainmentVerifier,
} from './browser-kernel-native-containment.mjs';
import {
  isSourceOwnedBrowserKernelFirecrackerInstalledContainmentBindingSource,
  isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentBindingSource,
} from './browser-kernel-firecracker-installed-containment-observer.mjs';
import { BrowserKernelOuterHostWitnessJoin } from './browser-kernel-outer-host-witness-join.mjs';
import { validateBrowserKernelTargetLaunchGrant } from './browser-kernel-private-target-allocator.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS,
  BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENT_SET_SHA256,
  createInstalledBrowserKernelGuardianFlowWorkerBootstrapSource,
} from './browser-kernel-guardian-worker-bootstrap-source.mjs';
import {
  isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator,
  readInstalledBrowserKernelGuardianLaunchAdmission,
  consumeInstalledBrowserKernelGuardianContextAuthorization,
} from './browser-kernel-guardian-launch-admission-coordinator.mjs';
import {
  createBrowserKernelGuardianInstalledLifecycleCoordinator,
  readSourceOwnedBrowserKernelGuardianInstalledLifecycleBinding,
} from './browser-kernel-guardian-installed-lifecycle.mjs';
import {
  readSourceOwnedBrowserKernelGuardianWorkerSessionInitialization,
  assertSourceOwnedBrowserKernelGuardianWorkerSessionCurrent,
} from './browser-kernel-firecracker-native-port.mjs';
import {
  validateBrowserKernelGuardianContainmentCandidate,
  validateBrowserKernelGuardianContainmentPhase,
} from './browser-kernel-guardian-containment-phase.mjs';
import { createBrowserKernelGuardianLaunchIdentity } from './browser-kernel-guardian-launch-identity.mjs';
import {
  observeBrowserKernelLinuxPostlaunchSnapshot,
  evaluateBrowserKernelLinuxPostlaunchSnapshot,
} from './browser-kernel-linux-containment-observation.mjs';
import { createBrowserKernelGuardianInstalledOuterTeardownAttester } from './browser-kernel-firecracker-installed-outer-teardown.mjs';
import { createInstalledBrowserKernelGuardianFirecrackerPlanSource } from './browser-kernel-guardian-pinned-plan.mjs';
import { readBrowserKernelGuardianSupervisorBinding } from './browser-kernel-supervisor.mjs';
import {
  validateBrowserKernelGuardianContextAdmissionCandidate,
  validateBrowserKernelGuardianContextBinding,
  validateBrowserKernelGuardianContextOptions,
} from './browser-kernel-guardian-context-admission-contract.mjs';
import {
  startNoAuthReadR3LocalTarget, readNoAuthReadR3LocalTargetDomain,
} from './no-auth-read-r3-local-target.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SPKI = /^[A-Za-z0-9+/]{43}=$/u;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
const MAX_FLOW_MS = 5 * 60_000;
const MAX_NATIVE_BIND_MS = 90_000;
const MAX_OWNER_WAIT_MS = 5_000;
const ABORT_SIGNAL_ABORTED = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
const CONTAINMENT_BINDING_SOURCES = new WeakSet();
const SOURCE_OWNED_VERIFY_PRELAUNCH = new WeakSet();
const COORDINATORS = new WeakSet();
const GUARDIAN_COORDINATORS = new WeakMap();
const GUARDIAN_NATIVE_PAIRS = new WeakMap();
const GUARDIAN_FLOW_BOOTSTRAPS = new WeakMap();
const GUARDIAN_CONTEXT_SOURCES = new WeakMap();
const GUARDIAN_CONTEXT_ADMISSIONS = new WeakMap();
const MAX_CONTEXT_OBSERVATION_AGE_MS = 30_000;
// This is intentionally captured before composition. A source-prelaunch proof
// cannot be made current by replacing Date.now after module evaluation.
const PLATFORM_DATE_NOW = Date.now.bind(Date);
const GENERIC_INSTALLED_FLAVOR = Object.freeze({
  componentSetSha256: BROWSER_KERNEL_FIRECRACKER_COMPONENT_SET_SHA256,
  components: BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS,
  binding: isSourceOwnedBrowserKernelFirecrackerInstalledContainmentBindingSource,
  r3: false,
});
const R3_INSTALLED_FLAVOR = Object.freeze({
  componentSetSha256: BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
  components: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
  capabilityProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
  environmentProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
  binding: isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentBindingSource,
  r3: true,
});
const GUARDIAN_INSTALLED_FLAVOR = Object.freeze({
  // Resolve at composition time: bootstrap validation also imports the target
  // allocator, whose installed runtime graph returns to this module.
  get componentSetSha256() { return BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENT_SET_SHA256; },
  get components() { return BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS; },
  binding: () => false,
  r3: false,
  guardian: true,
});

export class BrowserKernelInstalledOuterInfrastructureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelInstalledOuterInfrastructureError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelInstalledOuterInfrastructureError(code, message);
}

function contextAdmissionFailure(message) {
  fail('browser_kernel_guardian_context_admission_invalid', message);
}

function checkedGuardianContextAdmission(admission) {
  const record = GUARDIAN_CONTEXT_ADMISSIONS.get(admission);
  if (!record || record.failed) contextAdmissionFailure('Guardian context admission is detached or retired');
  return record;
}

function assertGuardianSupervisorCommitted(record, admission) {
  const committed = readBrowserKernelGuardianSupervisorBinding(record.original.supervisor, admission);
  if (Object.entries(record.receipt).some(([key, value]) => committed[key] !== value)) {
    contextAdmissionFailure('Guardian context binding lacks its exact durable supervisor commitment');
  }
  return committed;
}

/** Only a runtime-minted original handoff and exact installed outer can issue
 * this opaque source capability. No caller-selected verifier can mint it. */
export function issueBrowserKernelGuardianContextAdmission(coordinator, token, request) {
  const issue = GUARDIAN_CONTEXT_SOURCES.get(coordinator);
  if (arguments.length !== 3 || !issue) contextAdmissionFailure('Guardian context issuer is detached');
  return issue(token, request);
}

/** Called by the supervisor's dedicated synchronous Guardian transition.
 * Consumption alone does not arm the reverse channel: that also requires the
 * supervisor's private post-journal-commit binding, read independently below. */
export function consumeBrowserKernelGuardianSupervisorAdmission(admission, supervisor, command, flowGrant) {
  const record = checkedGuardianContextAdmission(admission);
  if (record.supervisorConsumed) { record.failed = true; contextAdmissionFailure('Guardian supervisor admission was consumed'); }
  record.supervisorConsumed = true;
  try {
    if (arguments.length !== 4 || supervisor !== record.original.supervisor
      || canonicalJson(snapshotBrowserKernelPlainData(command, snapshotOptions('Guardian bind command')))
        !== canonicalJson(record.original.command)
      || canonicalJson(snapshotBrowserKernelPlainData(flowGrant, snapshotOptions('Guardian flow grant')))
        !== canonicalJson(record.original.flowGrant)) {
      contextAdmissionFailure('Guardian supervisor admission differs from its original runtime');
    }
    record.assertCurrent();
    return record.receipt;
  } catch (error) { record.failed = true; throw error; }
}

/** Source-private flow/client entry. The public client bind API remains
 * unarmed; a copied phase or receipt cannot reach this one-use reservation. */
export function consumeBrowserKernelGuardianPrivateFlowAdmission(admission, privateFlow, binding) {
  const record = checkedGuardianContextAdmission(admission);
  if (record.clientConsumed) { record.failed = true; contextAdmissionFailure('Guardian private-flow admission was consumed'); }
  record.clientConsumed = true;
  try {
    if (arguments.length !== 3 || !record.supervisorConsumed || privateFlow !== record.original.privateFlow
      || canonicalJson(validateBrowserKernelGuardianContextBinding(binding)) !== canonicalJson(record.binding)) {
      contextAdmissionFailure('Guardian private-flow admission differs from its original runtime');
    }
    record.assertCurrent();
    assertGuardianSupervisorCommitted(record, admission);
    return Object.freeze({ isCurrent: () => {
      if (record.failed) return false;
      record.assertCurrent();
      assertGuardianSupervisorCommitted(record, admission);
      return true;
    } });
  } catch (error) { record.failed = true; throw error; }
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, snapshotOptions(field));
}

function snapshotOptions(field) {
  return { fail, code: 'browser_kernel_installed_outer_shape_invalid', field };
}

function exactData(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, snapshotOptions(field));
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_installed_outer_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_installed_outer_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function canonicalOrigin(value, field) {
  if (typeof value !== 'string') {
    fail('browser_kernel_installed_outer_shape_invalid', `${field} must be an origin string`);
  }
  let parsed;
  try { parsed = new URL(value); } catch {
    fail('browser_kernel_installed_outer_shape_invalid', `${field} is invalid`);
  }
  const loopbackTest = parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname);
  if ((!loopbackTest && parsed.protocol !== 'https:') || parsed.origin !== value
    || parsed.username || parsed.password || parsed.hash) {
    fail(
      'browser_kernel_installed_outer_shape_invalid',
      `${field} is not an admitted canonical origin`,
    );
  }
  return parsed.origin;
}

function checkedOuterRequest(value, nowMs, flavor) {
  const request = snapshotBrowserKernelShallowRecord(value, snapshotOptions('installed outer request'));
  const hasRuntimePolicyEnforcer = Object.hasOwn(request, 'runtimePolicyEnforcer');
  const keys = [
    'schema', 'bindingSha256', 'leaseId', 'flowId', 'targetOrigin',
    'initialNavigationTargetUrlSha256',
    'allowedOrigins', 'allowedOriginGraphSha256', 'policySha256',
    'componentSetSha256', 'imageSha256', 'capabilityProfileSha256',
    'environmentProfileSha256', 'transitionAuthority', 'issuedAtMs',
    'expiresAtMs', 'privateValuesIncluded', 'browserAuthority',
  ];
  if (hasRuntimePolicyEnforcer) keys.push('runtimePolicyEnforcer');
  value = exact(request, keys, 'installed outer request');
  const {
    transitionAuthority: rawTransitionAuthority,
    runtimePolicyEnforcer: rawRuntimePolicyEnforcer,
    ...data
  } = value;
  exact(rawTransitionAuthority, ['authorizeTransition'], 'transitionAuthority');
  const transitionAuthority = snapshotBrowserKernelResourceRecord(
    rawTransitionAuthority, { methods: ['authorizeTransition'] },
    snapshotOptions('transitionAuthority'),
  );
  value = {
    ...snapshotBrowserKernelPlainData(data, snapshotOptions('installed outer request data')),
    transitionAuthority,
  };
  if (value.schema !== 'apc-browser-kernel-installed-outer-request.v1'
    || value.privateValuesIncluded !== false || value.browserAuthority !== false
    || !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(value.issuedAtMs)
    || !Number.isSafeInteger(value.expiresAtMs) || value.issuedAtMs < 0
    || value.issuedAtMs > nowMs
    || value.expiresAtMs <= nowMs
    || value.expiresAtMs > nowMs + (
      hasRuntimePolicyEnforcer ? BROWSER_KERNEL_HARD_BUDGETS.wallTimeMs : MAX_FLOW_MS
    )
    || !Array.isArray(value.allowedOrigins) || value.allowedOrigins.length < 1
    || value.allowedOrigins.length > 18) {
    fail('browser_kernel_installed_outer_request_invalid', 'installed outer request is invalid');
  }
  identity(value.leaseId, 'leaseId');
  identity(value.flowId, 'flowId');
  for (const field of [
    'bindingSha256', 'allowedOriginGraphSha256', 'policySha256',
    'componentSetSha256', 'imageSha256', 'capabilityProfileSha256',
    'environmentProfileSha256', 'initialNavigationTargetUrlSha256',
  ]) digest(value[field], field);
  const allowedOrigins = value.allowedOrigins.map((origin, index) => (
    canonicalOrigin(origin, `allowedOrigins[${index}]`)
  ));
  if (new Set(allowedOrigins).size !== allowedOrigins.length
    || allowedOrigins.join(',') !== [...allowedOrigins].sort().join(',')) {
    fail('browser_kernel_installed_outer_request_invalid', 'allowed origins are not canonical');
  }
  const targetOrigin = canonicalOrigin(value.targetOrigin, 'targetOrigin');
  if (!allowedOrigins.includes(targetOrigin)
    || value.componentSetSha256 !== flavor.componentSetSha256
    || value.imageSha256 !== flavor.components.workerImageSha256
    || flavor.r3 && (targetOrigin !== flavor.targetOrigin
      || allowedOrigins.length !== 1
      || allowedOrigins[0] !== flavor.targetOrigin
      || value.capabilityProfileSha256 !== flavor.capabilityProfileSha256
      || value.environmentProfileSha256 !== flavor.environmentProfileSha256)) {
    fail(
      'browser_kernel_installed_outer_request_detached',
      'outer request differs from the installed worker and origin binding',
    );
  }
  const runtimePolicyEnforcer = hasRuntimePolicyEnforcer
    ? checkedRuntimePolicyEnforcer(rawRuntimePolicyEnforcer, value, allowedOrigins)
    : null;
  return Object.freeze({
    ...value,
    targetOrigin,
    allowedOrigins: Object.freeze(allowedOrigins),
    runtimePolicyEnforcer,
  });
}

function checkedRuntimePolicyEnforcer(value, request, allowedOrigins) {
  if (value === null) {
    fail(
      'browser_kernel_installed_outer_request_detached',
      'outer runtime policy owner is required when the field is present',
    );
  }
  if (!isBrowserKernelPrivateRuntimePolicyEnforcer(value)) {
    fail(
      'browser_kernel_installed_outer_request_detached',
      'outer runtime policy owner is not privately branded',
    );
  }
  let binding;
  let policy;
  let owner;
  let snapshot;
  try {
    binding = readBrowserKernelPrivateRuntimePolicyEnforcer(value);
    policy = readBrowserKernelPrivateRuntimePolicy(binding.policy);
    owner = snapshotBrowserKernelResourceRecord(value, {
      data: ['signal'], methods: ['assertCurrent', 'snapshot'],
    }, snapshotOptions('outer runtime policy owner'));
    if (owner.assertCurrent() !== true) {
      fail('browser_kernel_installed_outer_request_detached', 'outer runtime policy is not current');
    }
    snapshot = snapshotBrowserKernelShallowRecord(
      owner.snapshot(),
      snapshotOptions('outer runtime policy snapshot'),
    );
  } catch (error) {
    if (error instanceof BrowserKernelInstalledOuterInfrastructureError) throw error;
    fail('browser_kernel_installed_outer_request_detached', 'outer runtime policy owner is unusable');
  }
  const originSha256s = allowedOrigins.map(sha256).sort();
  if (binding.leaseId !== request.leaseId || binding.flowId !== request.flowId
    || policy.policySha256 !== request.policySha256
    || !Array.isArray(policy.allowedOriginSha256s)
    || policy.allowedOriginSha256s.length !== originSha256s.length
    || policy.allowedOriginSha256s.some((item, index) => item !== originSha256s[index])
    || !Number.isSafeInteger(snapshot.deadlineAtMs)
    || snapshot.deadlineAtMs < request.expiresAtMs
    || !owner.signal || typeof owner.signal.addEventListener !== 'function'
    || typeof owner.signal.removeEventListener !== 'function') {
    fail('browser_kernel_installed_outer_request_detached', 'outer runtime policy differs from the flow binding');
  }
  try {
    if (Reflect.apply(ABORT_SIGNAL_ABORTED, owner.signal, [])) {
      fail('browser_kernel_installed_outer_request_detached', 'outer runtime policy is already revoked');
    }
  } catch (error) {
    if (error instanceof BrowserKernelInstalledOuterInfrastructureError) throw error;
    fail('browser_kernel_installed_outer_request_detached', 'outer runtime policy signal is invalid');
  }
  return Object.freeze({ owner: value, signal: owner.signal });
}

function checkedContainmentBindingContext(value, flavor) {
  value = exactData(value, [
    'schema', 'leaseId', 'flowId', 'bindingSha256', 'launchRequestSha256',
    'planSha256', 'coordinationBindingSha256', 'expectedComponents',
    'componentSetSha256', 'imageSha256', 'capabilityProfileSha256',
    'environmentProfileSha256', 'issuedAtMs', 'expiresAtMs',
    'privateValuesIncluded', 'browserAuthority',
  ], 'native containment binding');
  if (value.schema !== 'apc-browser-kernel-installed-outer-containment-binding.v1'
    || value.privateValuesIncluded !== false || value.browserAuthority !== false) {
    fail('browser_kernel_installed_outer_containment_invalid', 'containment binding is invalid');
  }
  identity(value.leaseId, 'containment leaseId');
  identity(value.flowId, 'containment flowId');
  for (const field of [
    'bindingSha256', 'launchRequestSha256', 'planSha256',
    'coordinationBindingSha256', 'componentSetSha256', 'imageSha256',
    'capabilityProfileSha256', 'environmentProfileSha256',
  ]) digest(value[field], `containment ${field}`);
  exact(value.expectedComponents, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'containment expectedComponents');
  for (const [field, item] of Object.entries(value.expectedComponents)) {
    digest(item, `containment expectedComponents.${field}`);
  }
  if (canonicalJson(value.expectedComponents)
      !== canonicalJson(flavor.components)
    || value.componentSetSha256 !== flavor.componentSetSha256
    || value.imageSha256 !== flavor.components.workerImageSha256
    || flavor.r3 && (value.capabilityProfileSha256 !== flavor.capabilityProfileSha256
      || value.environmentProfileSha256 !== flavor.environmentProfileSha256)
    || !Number.isSafeInteger(value.issuedAtMs)
    || !Number.isSafeInteger(value.expiresAtMs)
    || value.expiresAtMs <= value.issuedAtMs) {
    fail('browser_kernel_installed_outer_containment_invalid', 'containment binding is detached');
  }
  return value;
}

/**
 * Explicit bridge to a future installed host-observer implementation. The
 * callback may construct only the existing native containment verifier. It
 * receives exact redacted flow/launch/component commitments, never the CA,
 * proxy URL, browser, credential, session, page, or transition authority.
 */
function createBrowserKernelInstalledOuterContainmentBindingSourceCore(value, flavor) {
  exact(value, ['bind'], 'native containment binding source');
  const { bind } = snapshotBrowserKernelResourceRecord(
    value, { methods: ['bind'] }, snapshotOptions('native containment binding source'),
  );
  const source = Object.freeze({
    bind(contextValue) {
      const context = checkedContainmentBindingContext(contextValue, flavor);
      const verifier = bind(context);
      if (!(verifier instanceof BrowserKernelNativeContainmentVerifier)) {
        fail(
          'browser_kernel_installed_outer_containment_invalid',
          'containment binding did not return the APC native verifier',
        );
      }
      return verifier;
    },
  });
  CONTAINMENT_BINDING_SOURCES.add(source);
  return source;
}

export function createBrowserKernelInstalledOuterContainmentBindingSource(value) {
  return createBrowserKernelInstalledOuterContainmentBindingSourceCore(
    value, GENERIC_INSTALLED_FLAVOR,
  );
}

// This wrapper carries fixed R3 validation only. It is not a source-evidence
// mint: containment independently adds its exact returned value to a WeakSet.
export function createBrowserKernelFirecrackerR3InstalledOuterContainmentBindingSource(value) {
  return createBrowserKernelInstalledOuterContainmentBindingSourceCore(value, R3_INSTALLED_FLAVOR);
}

export function isBrowserKernelInstalledOuterContainmentBindingSource(value) {
  return Boolean(value && typeof value === 'object'
    && CONTAINMENT_BINDING_SOURCES.has(value));
}

function checkedCoordinatorOptions(value, flavor) {
  if (flavor.guardian) {
    const options = exact(value, ['admissionCoordinator'], 'guardian outer coordinator options');
    if (!isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator(options.admissionCoordinator)) {
      fail('browser_kernel_installed_outer_configuration_invalid',
        'guardian outer owner requires the exact installed admission coordinator');
    }
    return Object.freeze({ containmentBindingSource: null, admissionCoordinator: options.admissionCoordinator });
  }
  value = snapshotBrowserKernelShallowRecord(value ?? {}, snapshotOptions('coordinator options'));
  const keys = [];
  if (Object.hasOwn(value ?? {}, 'containmentBindingSource')) {
    keys.push('containmentBindingSource');
  }
  exact(value ?? {}, keys, 'installed outer coordinator options');
  const containmentBindingSource = Object.hasOwn(value ?? {}, 'containmentBindingSource')
    ? value.containmentBindingSource : null;
  if (flavor.r3 && containmentBindingSource === null
    || containmentBindingSource !== null
      && (!isBrowserKernelInstalledOuterContainmentBindingSource(containmentBindingSource)
        || flavor.r3 && !flavor.binding(containmentBindingSource))) {
    fail(
      'browser_kernel_installed_outer_configuration_invalid',
      'native containment binding source is not module-branded',
    );
  }
  return Object.freeze({ containmentBindingSource });
}

function checkedNativePrelaunch(value, state) {
  value = exactData(value, [
    'schema', 'launchRequestSha256', 'planSha256', 'deadlineAtMs', 'browserAuthority',
  ], 'native prelaunch binding');
  const nowMs = PLATFORM_DATE_NOW();
  if (value.schema !== 'apc-browser-kernel-firecracker-native-prelaunch.v1'
    || value.browserAuthority !== false || !Number.isSafeInteger(value.deadlineAtMs)
    || value.deadlineAtMs <= nowMs || value.deadlineAtMs > nowMs + MAX_NATIVE_BIND_MS
    || value.deadlineAtMs > state.request.expiresAtMs) {
    fail('browser_kernel_installed_outer_native_binding_invalid', 'native prelaunch is invalid');
  }
  digest(value.launchRequestSha256, 'native launchRequestSha256');
  digest(value.planSha256, 'native planSha256');
  return value;
}

function checkedProxyBridgeOptions(value) {
  value = snapshotBrowserKernelShallowRecord(value ?? {}, snapshotOptions('proxy bridge options'));
  const keys = Object.hasOwn(value ?? {}, 'signal') ? ['signal'] : [];
  exact(value ?? {}, keys, 'native proxy bridge options');
  const signal = Object.hasOwn(value ?? {}, 'signal') ? value.signal : null;
  if (signal !== null) signalAborted(signal);
  return Object.freeze({ signal });
}

function signalAborted(signal) {
  if (signal === null) return false;
  try { return Reflect.apply(ABORT_SIGNAL_ABORTED, signal, []); } catch {
    fail('browser_kernel_installed_outer_proxy_binding_invalid', 'proxy cancellation is invalid');
  }
}

async function settleBridgeBeforeOwnerClose(pending) {
  let timer;
  try {
    return await Promise.race([
      pending.then(() => true, () => true),
      new Promise(resolve => { timer = setTimeout(() => resolve(false), MAX_OWNER_WAIT_MS); }),
    ]);
  } finally { clearTimeout(timer); }
}

function checkedProxyBridgeRequest(value, state) {
  value = exactData(value, [
    'schema', 'socketPath', 'launchRequestSha256', 'planSha256',
    'ownerUid', 'ownerGid', 'deadlineAtMs', 'browserAuthority',
  ], 'native proxy bridge request');
  if (value.schema !== 'apc-browser-kernel-firecracker-proxy-bridge-request.v1'
    || value.launchRequestSha256 !== state.launchRequestSha256
    || value.planSha256 !== state.planSha256
    || value.ownerUid !== 65_532 || value.ownerGid !== 65_532
    || value.browserAuthority !== false || !Number.isSafeInteger(value.deadlineAtMs)
    || value.deadlineAtMs <= Date.now() || value.deadlineAtMs > state.request.expiresAtMs) {
    fail('browser_kernel_installed_outer_proxy_binding_invalid', 'proxy bridge is detached');
  }
  if (typeof value.socketPath !== 'string' || value.socketPath.length < 2
    || value.socketPath.length > 100 || !value.socketPath.startsWith('/')
    || value.socketPath.includes('\0') || value.socketPath.endsWith('/')) {
    fail('browser_kernel_installed_outer_proxy_binding_invalid', 'proxy bridge path is invalid');
  }
  return value;
}

function checkedListener(value, proxyTrustSpkiSha256Base64) {
  value = exactData(value, [
    'schema', 'proxyUrl', 'httpsInterceptionConfigured',
    'proxyTrustSpkiSha256Base64', 'browserAuthority',
  ], 'outer proxy listener');
  let proxy;
  try { proxy = new URL(value.proxyUrl); } catch {
    fail('browser_kernel_installed_outer_listener_invalid', 'outer proxy listener is invalid');
  }
  if (value.schema !== 'apc-browser-kernel-mockttp-outer-host-listener.v1'
    || proxy.protocol !== 'http:' || proxy.hostname !== '127.0.0.1' || !proxy.port
    || proxy.username || proxy.password || proxy.pathname !== '/' || proxy.search || proxy.hash
    || value.httpsInterceptionConfigured !== true
    || value.proxyTrustSpkiSha256Base64 !== proxyTrustSpkiSha256Base64
    || value.browserAuthority !== false) {
    fail(
      'browser_kernel_installed_outer_listener_invalid',
      'outer proxy listener differs from the flow CA and numeric-loopback boundary',
    );
  }
  return Object.freeze({ proxyUrl: proxy.origin });
}

function attachmentMatches(value, hostIdentity) {
  return value?.outerAttestationSha256 === hostIdentity.outerAttestationSha256
    && value?.hostProcessSha256 === hostIdentity.hostProcessSha256
    && value?.profileSha256 === hostIdentity.profileSha256
    && value?.networkNamespaceSha256 === hostIdentity.networkNamespaceSha256
    && value?.browserAuthority === false;
}

function teardownMatches(value, hostIdentity) {
  return attachmentMatches(value, hostIdentity)
    && value?.openSocketCount === 0 && value?.postCloseActivityCount === 0
    && value?.processTreeGone === true && value?.profileDestroyed === true
    && value?.networkNamespaceDestroyed === true;
}

function dynamicContainmentPort(state, invokeGuardian = null, invokeGuardianContext = null) {
  const operations = Object.freeze([
    ['verifyPrelaunch', 'verifyPrelaunch'],
    ['verifyPostlaunch', 'verifyPostlaunch'],
    ['verifyGuestTeardown', 'verifyGuestTeardown'],
  ]);
  const assertLivePolicy = index => {
    // Teardown is deliberately exempt: after a signed policy closes, the
    // already-verified containment lifecycle still needs its final guest
    // teardown proof. Pre/post-launch can neither begin nor publish then.
    if (index === 2) return;
    if (state.revoked) {
      fail('browser_kernel_installed_outer_egress_revoked', 'signed policy has revoked containment admission');
    }
    if (state.runtimePolicyEnforcer !== null) {
      try {
        if (state.runtimePolicyEnforcer.assertCurrent() !== true) {
          fail('browser_kernel_installed_outer_egress_revoked', 'signed policy is not current');
        }
      } catch (error) {
        if (error instanceof BrowserKernelInstalledOuterInfrastructureError) throw error;
        state.revoked = true;
        fail('browser_kernel_installed_outer_egress_revoked', 'signed policy has revoked containment admission');
      }
    }
    if (state.revoked) {
      fail('browser_kernel_installed_outer_egress_revoked', 'signed policy has revoked containment admission');
    }
  };
  const invoke = async (index, method, candidate) => {
    if (state.closed) {
      fail('browser_kernel_installed_outer_closed', 'installed outer coordinator is closed');
    }
    assertLivePolicy(index);
    if (invokeGuardian !== null) {
      let inert;
      try {
        inert = snapshotBrowserKernelPlainData(candidate, snapshotOptions('guardian phase ingress'));
      } catch (error) {
        state.guardianObservationFailed = true;
        throw error;
      }
      if (inert?.schema === 'apc-browser-kernel-guardian-context-admission-candidate.v1') {
        if (index !== 1 || invokeGuardianContext === null) contextAdmissionFailure('Guardian context admission used the wrong private port');
        return invokeGuardianContext(inert);
      }
      if (inert?.schema === 'apc-browser-kernel-guardian-containment-candidate.v1') {
        return invokeGuardian(index, inert);
      }
      if (state.guardianObservationStage !== 0) state.guardianObservationFailed = true;
    }
    if (state.nativeVerifier === null) {
      fail(
        'browser_kernel_installed_outer_containment_unbound',
        'native containment is not bound to the prepared flow launch',
      );
    }
    if (state.containmentFailed || state.containmentStage !== index) {
      fail(
        'browser_kernel_installed_outer_containment_replayed',
        'native containment stage is out of order or replayed',
      );
    }
    state.containmentStage = -1;
    const verifier = state.nativeVerifier;
    try {
      const result = await verifier[method](candidate);
      if (state.closed || state.nativeVerifier !== verifier) {
        fail('browser_kernel_installed_outer_closed', 'containment result arrived after closure');
      }
      assertLivePolicy(index);
      state.containmentStage = index + 1;
      return result;
    } catch (error) {
      state.containmentFailed = true;
      throw error;
    }
  };
  return Object.freeze(Object.fromEntries(operations.map(([name, method], index) => [
    name, candidate => invoke(index, method, candidate),
  ])));
}

/**
 * Creates exactly one installed outer infrastructure and its private native
 * coordination ports. A fresh CA is generated before runtime preparation.
 * The CA key/certificate and listener URL never cross the returned surface:
 * the pinned worker source receives only the CA SPKI, while the proxy-bridge
 * port receives only the internally registered numeric-loopback listener.
 */
async function createBrowserKernelInstalledOuterInfrastructureCoordinatorCore(
  optionsValue, flavor,
) {
  const { containmentBindingSource, admissionCoordinator = null } = checkedCoordinatorOptions(optionsValue, flavor);
  const guardianLifecycle = flavor.guardian
    ? createBrowserKernelGuardianInstalledLifecycleCoordinator({ admissionCoordinator }) : null;
  const guardianOuter = guardianLifecycle === null ? null
    : createBrowserKernelGuardianInstalledOuterTeardownAttester({
      planSource: createInstalledBrowserKernelGuardianFirecrackerPlanSource(),
      lifecycleObserver: guardianLifecycle.lifecycleObserver,
    });
  let generatedCa = await generateCACertificate({
    subject: {
      commonName: `APC Browser Kernel ephemeral flow ${randomUUID()}`,
      organizationName: 'Agent Protocol Compiler',
    },
  });
  const proxyTrustSpkiSha256Base64 = await generateSPKIFingerprint(generatedCa?.cert);
  if (!generatedCa || typeof generatedCa.key !== 'string'
    || typeof generatedCa.cert !== 'string'
    || !SPKI.test(proxyTrustSpkiSha256Base64 ?? '')) {
    generatedCa = null;
    fail('browser_kernel_installed_outer_ca_invalid', 'flow TLS CA generation failed');
  }
  // Mockttp and Node TLS accept PEM buffers. Keeping the only retained CA
  // material in mutable buffers lets the composite owner wipe the exact bytes
  // even when already-returned port closures keep the stopped join reachable.
  let caKeyBytes = Buffer.from(generatedCa.key, 'utf8');
  let caCertBytes = Buffer.from(generatedCa.cert, 'utf8');
  generatedCa = null;
  const wipeCa = () => {
    caKeyBytes?.fill(0);
    caCertBytes?.fill(0);
    caKeyBytes = null;
    caCertBytes = null;
  };
  let workerBootstrapSource = flavor.guardian ? null : flavor.r3
    ? createPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource()
    : createPinnedBrowserKernelFirecrackerWorkerBootstrapSource({
      proxyTrustSpkiSha256Base64,
    });
  const state = {
    phase: 'fresh', request: null, join: null, proxyUrl: null,
    coordinationBindingSha256: null, revoked: false, terminationRequested: false,
    launchAuthorized: false, launchRequestSha256: null, nativeBindAttempted: false,
    nativeVerifier: null, planSha256: null, containmentStage: 0,
    guardianAdmission: null, guardianWorkerSession: null,
    guardianWorkerSessionRegistrationAttempted: false,
    guardianObservationStage: 0, guardianObservationFailed: false,
    guardianPostlaunchPhase: null,
    guardianContextObservation: null, guardianContextAttempted: false,
    guardianContextReservation: null,
    containmentFailed: false, bridgeIssued: false, closed: false,
    bridgeOwner: null, bridgePending: null,
    applicationTarget: null, applicationTargetPending: null, applicationTargetClosure: null,
    runtimePolicyEnforcer: null, runtimePolicySignal: null, policyAbortListener: null,
    nativeUpstreamExecutable: null, nativeUpstreamPending: null,
    evidenceDigest: sha256('APC-BROWSER-KERNEL-INSTALLED-OUTER-EVIDENCE-V1'),
  };
  const requireGuardianCurrent = () => {
    if (!flavor.guardian || state.closed || state.revoked || state.phase !== 'prepared'
      || state.request === null || state.request.expiresAtMs <= PLATFORM_DATE_NOW()
      || state.guardianAdmission === null || state.guardianAdmission.isCurrent() !== true) {
      fail('browser_kernel_installed_outer_not_current', 'guardian flow owner is not current');
    }
    if (state.runtimePolicyEnforcer !== null && state.runtimePolicyEnforcer.assertCurrent() !== true) {
      fail('browser_kernel_installed_outer_not_current', 'guardian runtime policy is not current');
    }
  };
  const requireGuardianNativeCurrent = () => {
    requireGuardianCurrent();
    if (state.guardianAdmission.deadlineAtMs <= PLATFORM_DATE_NOW()) {
      fail('browser_kernel_installed_outer_not_current', 'guardian native launch deadline expired');
    }
  };
  const registerGuardianWorkerSession = (session, bootstrapSource) => {
    requireGuardianNativeCurrent();
    if (bootstrapSource !== workerBootstrapSource || workerBootstrapSource === null
      || state.guardianWorkerSessionRegistrationAttempted) {
      fail('browser_kernel_installed_outer_native_binding_invalid',
        'guardian worker session is detached or already registered');
    }
    const flow = readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding(bootstrapSource);
    const lifecycle = readSourceOwnedBrowserKernelGuardianInstalledLifecycleBinding(
      guardianLifecycle, admissionCoordinator,
    );
    // This one-use reader accepts only the exact source-issued NativePort
    // session, during initialization and before its first worker write. Public
    // snapshots, echoed root facts and caller-created session methods cannot
    // populate the private source map.
    const proof = exactData(readSourceOwnedBrowserKernelGuardianWorkerSessionInitialization(
      session, admissionCoordinator, bootstrapSource,
    ), [
      'schema', 'targetId', 'leaseId', 'targetBindingSha256', 'planSha256',
      'processTreeSha256', 'proxyTrustSpkiSha256Base64', 'initialized',
      'candidateOnly', 'browserAuthority',
    ], 'source-owned guardian worker initialization');
    state.guardianWorkerSessionRegistrationAttempted = true;
    const admission = state.guardianAdmission;
    const initialized = exactData(proof.initialized, [
      'kind', 'schema', 'worker', 'browserLaunchNotAwaited', 'outerBindingRequired',
      'rootIdentity', 'rootIdentitySha256', 'guestResourcePolicy', 'candidateOnly', 'grantsAuthority',
    ], 'normalized guardian initialization');
    if (proof.schema !== 'apc-browser-kernel-guardian-worker-session-initialization.v1'
      || proof.targetId !== admission.plan.instanceId
      || proof.leaseId !== state.request.leaseId
      || proof.targetBindingSha256 !== state.launchRequestSha256
      || proof.planSha256 !== state.planSha256
      || proof.proxyTrustSpkiSha256Base64 !== proxyTrustSpkiSha256Base64
      || proof.proxyTrustSpkiSha256Base64 !== flow.proxyTrustSpkiSha256Base64
      || proof.candidateOnly !== true || proof.browserAuthority !== false
      || lifecycle.targetId !== proof.targetId || lifecycle.leaseId !== proof.leaseId
      || lifecycle.launchRequestSha256 !== proof.targetBindingSha256
      || lifecycle.planSha256 !== proof.planSha256
      || lifecycle.processTreeSha256 !== proof.processTreeSha256
      || lifecycle.schema !== 'apc-browser-kernel-guardian-installed-lifecycle-binding.v2'
      || lifecycle.candidateOnly !== true || lifecycle.browserAuthority !== false
      || initialized.kind !== 'initialized'
      || initialized.schema !== 'apc-browser-kernel-guardian-initialized.v3'
      || initialized.browserLaunchNotAwaited !== true
      || initialized.outerBindingRequired !== true
      || initialized.candidateOnly !== true || initialized.grantsAuthority !== false
      || canonicalJson(initialized.guestResourcePolicy) !== canonicalJson(admission.guestResourcePolicy)
      || initialized.rootIdentity.release.chromiumSha256 !== flavor.components.browserBinarySha256
      || initialized.rootIdentity.release.controllerSha256 !== flavor.components.controllerSha256
      || initialized.rootIdentity.release.contractSha256 !== flavor.components.contractSha256) {
      fail('browser_kernel_installed_outer_native_binding_invalid',
        'guardian initialized session differs from its native lifecycle and flow owner');
    }
    digest(proof.processTreeSha256, 'guardian process tree');
    digest(initialized.rootIdentitySha256, 'guardian root identity');
    requireGuardianNativeCurrent();
    state.guardianWorkerSession = Object.freeze({ session, proof, lifecycle });
    // Registration is only a provenance join. In particular it does not set
    // nativeVerifier, advance containmentStage, or admit browser operations.
    return true;
  };
  const checkGuardianObservationOwner = (registered, teardown = false) => {
    if (state.closed || state.guardianObservationFailed || state.guardianWorkerSession !== registered
      || registered === null || guardianLifecycle.snapshot().state !== 'microvm') {
      fail('browser_kernel_installed_outer_not_current', 'guardian observation owner is retired');
    }
    if (!teardown) {
      requireGuardianCurrent();
      const current = readSourceOwnedBrowserKernelGuardianInstalledLifecycleBinding(
        guardianLifecycle, admissionCoordinator,
      );
      // namespaceCustody is an opaque retained native capability.  Its exact
      // object identity is the join; never feed it through canonical JSON or
      // reconstruct it from a caller path, FD, or manager record.
      const { namespaceCustody: currentNamespaceCustody, ...currentLifecycle } = current;
      const { namespaceCustody: registeredNamespaceCustody, ...registeredLifecycle } = registered.lifecycle;
      if (currentNamespaceCustody !== registeredNamespaceCustody
        || canonicalJson(currentLifecycle) !== canonicalJson(registeredLifecycle)) {
        fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian lifecycle changed during observation');
      }
      readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding(workerBootstrapSource);
    }
    // Cleanup has no fresh execution-authority requirement. The unchanged
    // source lifecycle plus NativePort's live connection/sequence fence retain
    // the original VM; expiry never authorizes a new launch or observation.
  };
  const invokeGuardianObservation = async (index, candidateValue) => {
    try {
      const candidate = validateBrowserKernelGuardianContainmentCandidate(candidateValue);
      const stage = ['prelaunch', 'postlaunch', 'guest_teardown'][index];
      const registered = state.guardianWorkerSession;
      if (registered === null || candidate.stage !== stage
        || candidate.leaseId !== registered.proof.leaseId
        || candidate.targetBindingSha256 !== registered.proof.targetBindingSha256
        || candidate.planSha256 !== registered.proof.planSha256) {
        fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian observation is detached');
      }
      if (state.guardianObservationFailed || state.guardianObservationStage !== index) {
        fail('browser_kernel_installed_outer_containment_replayed', 'guardian observation stage is out of order');
      }
      state.guardianObservationStage = -1; // Reserve before every callback/await.
      checkGuardianObservationOwner(registered, index === 2);
      const now = PLATFORM_DATE_NOW();
      if (candidate.deadlineAtMs <= now
        || candidate.deadlineAtMs - now > (index === 2
          ? BROWSER_KERNEL_HARD_BUDGETS.teardownDeadlineMs : MAX_NATIVE_BIND_MS)
        || index !== 2 && candidate.deadlineAtMs > state.request.expiresAtMs) {
        fail('browser_kernel_installed_outer_not_current', 'guardian observation deadline is outside its owner');
      }
      const plan = state.guardianAdmission.plan;
      if (index === 0) {
        const initialized = registered.proof.initialized;
        // Candidate validation already enforces the complete launch argument
        // order and forbids duplicates. Bind the one SPKI argument by value:
        // its position changes when the frozen launch policy adds a flag.
        if (canonicalJson(candidate.components) !== canonicalJson(flavor.components)
          || canonicalJson(candidate.guardianLaunchIdentity) !== canonicalJson(
            createBrowserKernelGuardianLaunchIdentity(initialized.rootIdentity.release),
          ) || candidate.launchOptions.proxy.server !== `http://127.0.0.1:${plan.channels.proxy.port}`
          || !candidate.launchOptions.args.includes(`--ignore-certificate-errors-spki-list=${proxyTrustSpkiSha256Base64}`)) {
          fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian launch differs from its initialized release/proxy');
        }
        checkGuardianObservationOwner(registered);
        state.guardianObservationStage = 1;
        return true; // Only this no-context browser launch is admitted.
      }
      const response = await registered.session[index === 1 ? 'observePostlaunch' : 'observeTeardown'](
        Object.freeze({ deadlineAtMs: candidate.deadlineAtMs }),
      );
      checkGuardianObservationOwner(registered, index === 2);
      const root = response.rootFacts;
      if (root?.rootIdentitySha256 !== registered.proof.initialized.rootIdentitySha256
        || root.candidateOnly !== true || root.grantsAuthority !== false || root.outerBindingRequired !== true
        || root.schema !== (index === 1 ? 'apc-browser-kernel-guardian-postlaunch.v6'
          : 'apc-browser-kernel-guardian-browser-settlement.v6')) {
        fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian root observation is detached');
      }
      let result;
      if (index === 1) {
        // The plan and VMM identity come only from this source's original
        // admission and opaque checked lifecycle, never from worker facts.
        const host = await observeBrowserKernelLinuxPostlaunchSnapshot(Object.freeze({
          plan, microvmIdentity: registered.lifecycle.microvm, deadlineAtMs: candidate.deadlineAtMs,
          // The collector re-reads this exact original capability through the
          // native transport; this source never serializes or re-renders it.
          namespaceCustody: registered.lifecycle.namespaceCustody,
        }));
        checkGuardianObservationOwner(registered);
        const measured = exactData(evaluateBrowserKernelLinuxPostlaunchSnapshot(Object.freeze({
          snapshot: host, plan, microvmIdentity: registered.lifecycle.microvm,
          launcherLifetime: registered.lifecycle.launcherLifetime,
          namespaceCustody: registered.lifecycle.namespaceCustody,
        })), [
          'microvmCurrent', 'jailerBoundaryMatched', 'cgroupMatched', 'cgroupLimitsMatched',
          'networkNamespaceMatched', 'namespacePidMatched', 'capabilitiesDropped',
          'firecrackerSeccompLevel', 'nonLoopbackInterfaceCount', 'routeCount',
          'externalListenerCount', 'controlVsockPresent', 'proxyVsockPresent',
        ], 'guardian measured host facts');
        if (Object.entries(measured).some(([key, value]) => value !== (
          key === 'firecrackerSeccompLevel' ? 2
            : ['nonLoopbackInterfaceCount', 'routeCount', 'externalListenerCount'].includes(key) ? 0 : true
        ))) fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian host observations do not match its admitted plan');
        result = validateBrowserKernelGuardianContainmentPhase({
          schema: 'apc-browser-kernel-guardian-containment-phase.v1', phase: 'root_observed_unbound',
          targetId: registered.proof.targetId, leaseId: registered.proof.leaseId,
          targetBindingSha256: registered.proof.targetBindingSha256, planSha256: registered.proof.planSha256,
          processTreeSha256: registered.proof.processTreeSha256, rootIdentitySha256: root.rootIdentitySha256,
          rootCensusSha256: root.census.snapshotSha256,
          rootObservationSha256: sha256(`APC-GUARDIAN-ROOT-OBSERVATION-V1\0${canonicalJson(root)}`),
          hostObservationSha256: sha256(`APC-GUARDIAN-HOST-OBSERVATION-V1\0${canonicalJson(host)}`),
          candidateOnly: true, grantsAuthority: false, outerBindingRequired: true,
        });
      } else {
        const prior = state.guardianPostlaunchPhase;
        if (prior === null || root.priorCensusSha256 !== prior.rootCensusSha256) {
          fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian settlement differs from its prior census');
        }
        result = validateBrowserKernelGuardianContainmentPhase({
          ...prior, phase: 'root_settled_unbound',
          rootSettlementSha256: sha256(`APC-GUARDIAN-ROOT-SETTLEMENT-V1\0${canonicalJson(root)}`),
        });
      }
      checkGuardianObservationOwner(registered, index === 2);
      if (candidate.deadlineAtMs <= PLATFORM_DATE_NOW()) {
        fail('browser_kernel_installed_outer_not_current', 'guardian observation arrived after its deadline');
      }
      if (index === 1) {
        state.guardianPostlaunchPhase = result;
        // Root facts stay private to this source owner. The public phase only
        // commits their bytes; it is not sufficient to reconstruct admission.
        state.guardianContextObservation = Object.freeze({ root, observedAtMs: PLATFORM_DATE_NOW() });
      }
      state.guardianObservationStage = index + 1;
      // This never creates nativeVerifier or a generic sterile attestation.
      // The root/host commitments describe observations, not context authority.
      return result;
    } catch (error) {
      state.guardianObservationFailed = true;
      throw error; // The original native owner retains emergency cleanup.
    }
  };
  const issueGuardianContextAdmission = (token, request) => {
    if (state.guardianContextAttempted) contextAdmissionFailure('Guardian context issuance was already attempted');
    state.guardianContextAttempted = true;
    const original = consumeInstalledBrowserKernelGuardianContextAuthorization(admissionCoordinator, token, request);
    const registered = state.guardianWorkerSession;
    const observation = state.guardianContextObservation;
    checkGuardianObservationOwner(registered);
    if (state.guardianObservationStage !== 2 || observation === null || state.guardianPostlaunchPhase === null) {
      contextAdmissionFailure('Guardian context has no completed source-owned postlaunch observation');
    }
    const phase = state.guardianPostlaunchPhase;
    const flow = original.flowGrant;
    const grantSha256 = browserKernelFlowGrantDigest(flow);
    const binding = validateBrowserKernelGuardianContextBinding({
      leaseId: flow.leaseId, authority: original.workerAuthority, ...original.bindings,
    });
    const context = validateBrowserKernelGuardianContextOptions(original.context);
    const root = observation.root;
    const sandbox = root?.rootObservation?.postlaunch?.guestSandbox;
    if (root?.schema !== 'apc-browser-kernel-guardian-postlaunch.v6'
      || sandbox?.schema !== 'apc-browser-kernel-guardian-guest-sandbox.v1'
      || !Array.isArray(sandbox.tasks) || sandbox.tasks.length === 0
      || sandbox.tasks.some(task => task.tracerPid !== 0)
      || original.targetId !== registered.proof.targetId || original.targetId !== phase.targetId
      || canonicalJson(original.guardianObservation.guardianPhase) !== canonicalJson(phase)
      || canonicalJson(original.guardianObservation.components) !== canonicalJson(flavor.components)
      || flow.leaseId !== state.request.leaseId || flow.flowId !== state.request.flowId
      || flow.policySha256 !== state.request.policySha256
      || flow.componentSetSha256 !== state.request.componentSetSha256
      || flow.imageSha256 !== state.request.imageSha256
      || flow.capabilityProfileSha256 !== state.request.capabilityProfileSha256
      || flow.expiresAtMs !== state.request.expiresAtMs
      || binding.authority.policySha256 !== flow.policySha256
      || binding.authority.intentSha256 !== flow.intentSha256
      || binding.authority.allowedOriginGraphSha256 !== state.request.allowedOriginGraphSha256
      || context.environmentProfileSha256 !== state.request.environmentProfileSha256
      || original.command.operation !== 'flow.bind'
      || original.command.slotId !== state.guardianAdmission.grant.slotId
      || original.command.leaseId !== flow.leaseId
      || original.command.flowGrantSha256 !== grantSha256
      || original.command.authoritySha256 !== flow.authoritySha256) {
      contextAdmissionFailure('Guardian context differs from its original flow, root, host, or principal binding');
    }
    const admission = Object.freeze({ schema: 'apc-browser-kernel-guardian-private-context-admission.v1' });
    const now = PLATFORM_DATE_NOW();
    const record = {
      original, binding, context, supervisorConsumed: false, clientConsumed: false,
      failed: false, contextStage: 0, contextPending: false, lastNow: now,
      receipt: Object.freeze({
        schema: 'apc-browser-kernel-guardian-context-binding.v1',
        slotId: original.command.slotId, leaseId: flow.leaseId, flowId: flow.flowId,
        targetId: original.targetId, flowGrantSha256: grantSha256, authoritySha256: flow.authoritySha256,
        contextBindingSha256: sha256(`APC-GUARDIAN-CONTEXT-REQUEST-V1\0${canonicalJson({ binding, context })}`),
        guardianPhaseSha256: sha256(`APC-GUARDIAN-CONTEXT-PHASE-V1\0${canonicalJson(phase)}`),
        commandSequence: original.command.sequence, issuedAtMs: now, expiresAtMs: flow.expiresAtMs,
      }),
      assertCurrent() {
        const current = PLATFORM_DATE_NOW();
        if (record.failed || state.guardianContextReservation?.record !== record
          || original.isCurrent() !== true || !Number.isSafeInteger(current)
          || current < record.lastNow || current < flow.issuedAtMs || current >= flow.expiresAtMs
          || state.guardianContextObservation !== observation || state.guardianPostlaunchPhase !== phase
          || record.contextStage < 3 && (current < observation.observedAtMs
            || current - observation.observedAtMs > MAX_CONTEXT_OBSERVATION_AGE_MS)) {
          contextAdmissionFailure('Guardian context reservation is stale or retired');
        }
        record.lastNow = current;
        checkGuardianObservationOwner(registered);
        assertSourceOwnedBrowserKernelGuardianWorkerSessionCurrent(registered.session, admissionCoordinator, workerBootstrapSource);
        return true;
      },
    };
    state.guardianContextReservation = Object.freeze({ admission, record });
    try {
      record.assertCurrent();
      GUARDIAN_CONTEXT_ADMISSIONS.set(admission, record);
      return admission;
    } catch (error) { record.failed = true; throw error; }
  };
  const invokeGuardianContextAdmission = candidateValue => {
    const reservation = state.guardianContextReservation;
    if (reservation === null) contextAdmissionFailure('Guardian context has no original source reservation');
    const { admission, record } = reservation;
    try {
      const candidate = validateBrowserKernelGuardianContextAdmissionCandidate(candidateValue);
      const expectedStage = ['bind', 'context_open', 'context_publish'][record.contextStage];
      // One attempt per step, before any currentness/journal callback. Refusal
      // retires only context admission; matching root teardown stays usable.
      if (record.failed || record.contextPending || expectedStage !== candidate.stage) contextAdmissionFailure('Guardian context stage is replayed or out of order');
      record.contextPending = true;
      record.assertCurrent();
      if (!record.supervisorConsumed || !record.clientConsumed
        || canonicalJson(candidate.guardianPhase) !== canonicalJson(state.guardianPostlaunchPhase)
        || canonicalJson(candidate.binding) !== canonicalJson(record.binding)
        || candidate.context !== null && canonicalJson(candidate.context) !== canonicalJson(record.context)
        || candidate.deadlineAtMs <= PLATFORM_DATE_NOW()
        || candidate.deadlineAtMs > record.original.flowGrant.expiresAtMs
        || candidate.deadlineAtMs - PLATFORM_DATE_NOW() > record.original.flowGrant.budgets.commandDeadlineMs) {
        contextAdmissionFailure('Guardian context candidate differs from its reserved execution');
      }
      assertGuardianSupervisorCommitted(record, admission);
      record.assertCurrent();
      record.contextStage += 1;
      record.contextPending = false;
      return true;
    } catch (error) { record.contextPending = false; record.failed = true; throw error; }
  };
  const clearPolicyAbortListener = () => {
    if (state.runtimePolicySignal !== null && state.policyAbortListener !== null) {
      state.runtimePolicySignal.removeEventListener('abort', state.policyAbortListener);
    }
    state.runtimePolicyEnforcer = null;
    state.runtimePolicySignal = null;
    state.policyAbortListener = null;
  };
  const installPolicyAbortListener = runtimePolicy => {
    if (runtimePolicy === null) return;
    const listener = () => {
      // The policy owner remains with the runtime composite. This join only
      // synchronously closes its own admission surface when that owner aborts.
      state.revoked = true;
      state.terminationRequested = true;
    };
    state.runtimePolicyEnforcer = runtimePolicy.owner;
    state.runtimePolicySignal = runtimePolicy.signal;
    state.policyAbortListener = listener;
    runtimePolicy.signal.addEventListener('abort', listener, { once: true });
  };
  const bridgeAbort = new AbortController();
  let bridgeClosure = null;
  const closeRetainedBridge = () => {
    if (bridgeClosure !== null) return bridgeClosure;
    const retained = state.bridgeOwner;
    if (retained === null) return Promise.resolve();
    bridgeClosure = (async () => {
      await retained.destroy();
      if (await retained.attestClosed() !== true) {
        fail('browser_kernel_installed_outer_cleanup_incomplete', 'private proxy closure is unproved');
      }
      if (state.bridgeOwner === retained) state.bridgeOwner = null;
    })().finally(() => { bridgeClosure = null; });
    return bridgeClosure;
  };
  const absorb = (kind, value) => {
    state.evidenceDigest = sha256(`${state.evidenceDigest}\0${kind}\0${canonicalJson(value)}`);
    return true;
  };
  let destruction = null;
  let nativeUpstreamClosure = null;
  const closeRetainedNativeUpstream = () => {
    if (nativeUpstreamClosure !== null) return nativeUpstreamClosure;
    const retained = state.nativeUpstreamExecutable;
    if (retained === null) return Promise.resolve();
    nativeUpstreamClosure = (async () => {
      await destroyBrowserKernelPrivateNativeUpstreamExecutable(retained);
      if (state.nativeUpstreamExecutable === retained) state.nativeUpstreamExecutable = null;
    })().finally(() => { nativeUpstreamClosure = null; });
    return nativeUpstreamClosure;
  };
  const closeApplicationTarget = () => {
    if (state.applicationTargetClosure !== null) return state.applicationTargetClosure;
    const target = state.applicationTarget;
    if (target === null) return Promise.resolve();
    state.applicationTargetClosure = (async () => {
      await target.close();
      if (state.applicationTarget === target) state.applicationTarget = null;
    })().finally(() => { state.applicationTargetClosure = null; });
    return state.applicationTargetClosure;
  };
  const owner = Object.freeze({
    destroy() {
      if (destruction === null) {
        destruction = (async () => {
          state.closed = true;
          state.revoked = true;
          state.terminationRequested = true;
          clearPolicyAbortListener();
          bridgeAbort.abort();
          const join = state.join;
          state.proxyUrl = null;
          state.nativeVerifier = null;
          state.guardianAdmission = null;
          // Physical session/socket cleanup stays with the original native
          // owner, whose close listener retires the root sequence. Dropping
          // this join is not a process-exit or outer-containment claim.
          state.guardianWorkerSession = null;
          state.guardianPostlaunchPhase = null;
          state.guardianContextObservation = null;
          if (state.guardianContextReservation !== null) state.guardianContextReservation.record.failed = true;
          state.guardianContextReservation = null;
          if (workerBootstrapSource !== null && flavor.guardian) {
            GUARDIAN_FLOW_BOOTSTRAPS.delete(workerBootstrapSource);
            workerBootstrapSource = null;
          }
          state.request = null;
          state.coordinationBindingSha256 = null;
          state.launchRequestSha256 = null;
          state.planSha256 = null;
          try {
            let firstError = null;
            if (state.nativeUpstreamPending !== null
              && !await settleBridgeBeforeOwnerClose(state.nativeUpstreamPending)) {
              firstError = new BrowserKernelInstalledOuterInfrastructureError(
                'browser_kernel_installed_outer_cleanup_incomplete',
                'Guardian native upstream acquisition remains unsettled after owner deadline',
              );
            }
            // Retain a late application listener just as we retain a late
            // proxy bridge. A timed-out owner keeps the pending handle for
            // recovery; prepare cannot publish or launch after revocation.
            if (state.applicationTargetPending !== null
              && !await settleBridgeBeforeOwnerClose(state.applicationTargetPending)) {
              firstError = new BrowserKernelInstalledOuterInfrastructureError(
                'browser_kernel_installed_outer_cleanup_incomplete',
                'application target startup remains unsettled after owner deadline',
              );
            }
            // Creation retains its cleanup handle before settling, including
            // aborted startup. Never forget a late-published private socket.
            if (state.bridgePending !== null
              && !await settleBridgeBeforeOwnerClose(state.bridgePending)) {
              firstError = new BrowserKernelInstalledOuterInfrastructureError(
                'browser_kernel_installed_outer_cleanup_incomplete',
                'private proxy startup remains unsettled after owner deadline',
              );
            }
            if (state.bridgeOwner !== null) {
              try {
                const closingBridge = closeRetainedBridge();
                if (!await settleBridgeBeforeOwnerClose(closingBridge)) {
                  fail('browser_kernel_installed_outer_cleanup_incomplete', 'private proxy cleanup remains unsettled');
                }
                await closingBridge;
              } catch (error) { firstError = error; }
            }
            if (join !== null) {
              try {
                await join.abortUnattached();
                if (state.join === join) state.join = null;
              } catch (error) { firstError ??= error; }
            }
            if (state.applicationTarget !== null) {
              try {
                const closingTarget = closeApplicationTarget();
                if (!await settleBridgeBeforeOwnerClose(closingTarget)) {
                  fail('browser_kernel_installed_outer_cleanup_incomplete', 'application target cleanup remains unsettled');
                }
                await closingTarget;
              } catch (error) { firstError ??= error; }
            }
            if (guardianLifecycle !== null) {
              // NativePort retains physical cleanup. This owner must refuse
              // release while its paired lifecycle still records a live VM.
              try { guardianLifecycle.owner.destroy(); } catch (error) { firstError ??= error; }
              admissionCoordinator.cancel();
            }
            // The executable owner is released only after the join, bridge,
            // and Guardian lifecycle have each reached their own terminal
            // cleanup path. A release failure remains attached to this owner
            // for exact retry rather than dropping a live helper capability.
            if (firstError === null && state.join === null && state.nativeUpstreamPending === null
              && state.bridgePending === null && state.bridgeOwner === null
              && state.applicationTargetPending === null && state.applicationTarget === null
              && state.nativeUpstreamExecutable !== null) {
              try {
                const closingNative = closeRetainedNativeUpstream();
                if (!await settleBridgeBeforeOwnerClose(closingNative)) {
                  fail('browser_kernel_installed_outer_cleanup_incomplete',
                    'Guardian native upstream cleanup remains unsettled');
                }
                await closingNative;
              } catch (error) { firstError ??= error; }
            }
            if (firstError !== null) throw firstError;
          } finally {
            wipeCa();
          }
        })().catch(error => {
          // Retain the sole join reference and permit an owner-lifetime retry.
          // An attached or otherwise unproved host must never be forgotten.
          destruction = null;
          throw error;
        });
      }
      return destruction;
    },
  });
  const containmentPort = dynamicContainmentPort(state, flavor.guardian ? invokeGuardianObservation : null,
    flavor.guardian ? invokeGuardianContextAdmission : null);
  const acquireGuardianNativeUpstream = async request => {
    if (!flavor.guardian) return null;
    if (request.runtimePolicyEnforcer === null) {
      fail('browser_kernel_installed_outer_request_detached',
        'Guardian native upstream requires the exact runtime policy owner');
    }
    let expectedIdentity;
    try {
      const policyBinding = readBrowserKernelPrivateRuntimePolicyEnforcer(
        request.runtimePolicyEnforcer.owner,
      );
      expectedIdentity = readBrowserKernelPrivateRuntimePolicy(policyBinding.policy).installedIdentity;
      snapshotBrowserKernelPlainData(expectedIdentity, snapshotOptions('Guardian installed identity'));
    } catch (error) {
      if (error instanceof BrowserKernelInstalledOuterInfrastructureError) throw error;
      fail('browser_kernel_installed_outer_request_detached',
        'Guardian runtime policy has no readable installed deployment identity');
    }
    let executable = null;
    const pending = (async () => {
      executable = await createBrowserKernelInstalledNativeUpstreamExecutable();
      // Retain the exact owner before every later asynchronous validation so
      // close/revocation can settle it even if preparation races this point.
      state.nativeUpstreamExecutable = executable;
      if (state.closed || state.revoked || request.expiresAtMs <= PLATFORM_DATE_NOW()) {
        fail('browser_kernel_installed_outer_not_current',
          'Guardian native upstream completed after outer authority retired');
      }
      const actual = await readBrowserKernelPrivateNativeUpstreamExecutable(executable);
      const profile = snapshotBrowserKernelPlainData(actual?.profile,
        snapshotOptions('Guardian installed native upstream profile'));
      if (actual?.qualificationScope !== 'installed-deployment-files'
        || !SHA256.test(actual?.sha256 ?? '') || !SHA256.test(actual?.profileSha256 ?? '')
        || canonicalJson(profile?.installedIdentity) !== canonicalJson(expectedIdentity)) {
        fail('browser_kernel_installed_outer_native_binding_invalid',
          'Guardian installed native upstream differs from the admitted deployment identity');
      }
      let policyCurrent = false;
      try {
        policyCurrent = state.runtimePolicyEnforcer !== null
          && state.runtimePolicyEnforcer.assertCurrent() === true;
      } catch { policyCurrent = false; }
      if (state.nativeUpstreamExecutable !== executable || state.closed || state.revoked
        || request.expiresAtMs <= PLATFORM_DATE_NOW() || !policyCurrent) {
        fail('browser_kernel_installed_outer_not_current',
          'Guardian native upstream validation completed after outer authority retired');
      }
      return executable;
    })();
    state.nativeUpstreamPending = pending;
    try {
      return await pending;
    } finally {
      if (state.nativeUpstreamPending === pending) state.nativeUpstreamPending = null;
    }
  };

  const outerInfrastructureSource = createBrowserKernelInstalledOuterInfrastructureSource({
    async prepare(requestValue) {
      if (state.phase !== 'fresh' || state.closed) {
        fail(
          state.phase === 'prepared'
            ? 'browser_kernel_installed_outer_flow_replayed'
            : 'browser_kernel_installed_outer_not_current',
          'installed outer coordinator cannot prepare another flow',
        );
      }
      state.phase = 'preparing';
      try {
        const request = checkedOuterRequest(requestValue, PLATFORM_DATE_NOW(), flavor);
        installPolicyAbortListener(request.runtimePolicyEnforcer);
        const nativeUpstreamExecutable = flavor.guardian
          ? await acquireGuardianNativeUpstream(request) : null;
        // Acquisition itself validates before settling; this caller resumes in
        // a later microtask. A close in between must not create any new join.
        if (flavor.guardian) {
          let policyCurrent = false;
          try {
            policyCurrent = state.runtimePolicyEnforcer !== null
              && state.runtimePolicyEnforcer.assertCurrent() === true;
          } catch { policyCurrent = false; }
          if (state.closed || state.revoked || !policyCurrent
            || state.nativeUpstreamExecutable !== nativeUpstreamExecutable
            || request.expiresAtMs <= PLATFORM_DATE_NOW()) {
            fail('browser_kernel_installed_outer_not_current',
              'Guardian native upstream preparation resumed after authority retired');
          }
        }
        if (flavor.r3) {
          // This is controlled target infrastructure, not compiler route
          // input. Only the fixed R3 coordinator creates this listener, after
          // validating the source request and before preparing its proxy.
          if (state.closed || state.revoked || request.expiresAtMs <= PLATFORM_DATE_NOW()) {
            fail('browser_kernel_installed_outer_not_current', 'R3 target startup is no longer current');
          }
          const pending = startNoAuthReadR3LocalTarget({
            port: Number(new URL(request.targetOrigin).port),
          }).then(target => {
            state.applicationTarget = target;
            return target;
          });
          state.applicationTargetPending = pending;
          let target;
          try { target = await pending; } finally {
            if (state.applicationTargetPending === pending) state.applicationTargetPending = null;
          }
          if (state.closed || state.revoked || request.expiresAtMs <= PLATFORM_DATE_NOW()) {
            fail('browser_kernel_installed_outer_not_current', 'R3 target startup was revoked or expired');
          }
          const domain = readNoAuthReadR3LocalTargetDomain(target);
          if (domain.origin !== request.targetOrigin || target.origin !== request.targetOrigin
            || target.startUrl !== `${request.targetOrigin}/`) {
            fail('browser_kernel_installed_outer_not_current', 'R3 application target differs from the source request');
          }
        }
        const loopbackTest = request.allowedOrigins.every(origin => (
          LOOPBACK_HOSTS.has(new URL(origin).hostname)
        ));
        const hasPublicOrigin = request.allowedOrigins.some(origin => (
          !LOOPBACK_HOSTS.has(new URL(origin).hostname)
        ));
        const publicDnsResolver = hasPublicOrigin
          ? createInstalledBrowserKernelPublicDnsResolver() : null;
        const identityKey = randomBytes(32);
        const keys = {
          commitmentKey: randomBytes(32), ledgerCommitmentKey: randomBytes(32),
          permitKey: randomBytes(32), receiptKey: randomBytes(32),
        };
        const commit = (label, input) => createHmac('sha256', identityKey)
          .update(`APC-BROWSER-KERNEL-INSTALLED-OUTER-${label}-V1\0${canonicalJson(input)}`)
          .digest('hex');
        const requestIdentity = {
          bindingSha256: request.bindingSha256,
          leaseId: request.leaseId,
          flowId: request.flowId,
          allowedOriginGraphSha256: request.allowedOriginGraphSha256,
          policySha256: request.policySha256,
          componentSetSha256: request.componentSetSha256,
          imageSha256: request.imageSha256,
          capabilityProfileSha256: request.capabilityProfileSha256,
          environmentProfileSha256: request.environmentProfileSha256,
          proxyTrustSpkiSha256: sha256(proxyTrustSpkiSha256Base64),
        };
        const hostIdentity = Object.freeze({
          outerAttestationSha256: commit('BOUNDARY', requestIdentity),
          hostProcessSha256: commit('PROCESS', {
            pid: process.pid, executablePathSha256: sha256(process.execPath), requestIdentity,
          }),
          profileSha256: commit('PROFILE', {
            mode: 'flow_ephemeral_memory', requestIdentity,
          }),
          networkNamespaceSha256: commit('NETWORK', {
            mode: 'numeric_loopback_proxy_only', requestIdentity,
          }),
        });
        const attestations = Object.freeze({
          sandboxAttestationSha256: commit('EXPECTED-SANDBOX', {
            components: flavor.components,
            capabilityProfileSha256: request.capabilityProfileSha256,
          }),
          outerBoundaryAttestationSha256: hostIdentity.outerAttestationSha256,
          proxyAttestationSha256: commit('PROXY', {
            componentSetSha256: request.componentSetSha256,
            proxyTrustSpkiSha256: requestIdentity.proxyTrustSpkiSha256,
          }),
        });
        identityKey.fill(0);
        let join = null;
        try {
          join = new BrowserKernelOuterHostWitnessJoin({
            leaseId: request.leaseId,
            allowedOrigins: request.allowedOrigins,
            initialNavigationTargetUrlSha256:
              request.initialNavigationTargetUrlSha256,
            // The R3 wrapper is the sole source selecting this restrictive
            // host rule. It is deliberately absent from the outer request ABI.
            requireExactInitialNavigation: flavor.r3,
            r3ApplicationTarget: state.applicationTarget,
            hostIdentity,
            keys,
            attestations,
            resourceSnapshot: {
              rssBytes: Math.max(0, process.memoryUsage().rss),
              pids: 1,
              profileBytes: 0,
            },
            authorizeTransition(candidate) {
              if (state.revoked || state.closed) {
                fail(
                  'browser_kernel_installed_outer_egress_revoked',
                  'outer transition authority has been synchronously revoked',
                );
              }
              return request.transitionAuthority.authorizeTransition(candidate);
            },
            evidenceSink: value => absorb('outer_transition', value),
            verifyAttachment: value => attachmentMatches(value, hostIdentity),
            verifyTeardown: value => teardownMatches(value, hostIdentity),
            diagnosticSink: value => absorb('outer_diagnostic', value),
            publicDnsResolver,
            allowLoopbackTest: loopbackTest,
            https: Object.freeze({ key: caKeyBytes, cert: caCertBytes }),
            runtimePolicyEnforcer: request.runtimePolicyEnforcer?.owner ?? null,
            ...(nativeUpstreamExecutable === null ? {} : { nativeUpstreamExecutable }),
          });
        } catch (error) {
          publicDnsResolver?.destroy();
          state.phase = 'failed';
          wipeCa();
          throw error;
        } finally {
          Object.values(keys).forEach(key => key.fill(0));
        }
        state.join = join;
        let startedListener;
        try {
          startedListener = await join.start();
        } catch (error) {
          if (state.closed || state.revoked) {
            fail(
              state.closed
                ? 'browser_kernel_installed_outer_closed'
                : 'browser_kernel_installed_outer_egress_revoked',
              'outer coordinator closed or policy-revoked during prepare',
            );
          }
          throw error;
        }
        const listener = checkedListener(startedListener, proxyTrustSpkiSha256Base64);
        if (state.closed || state.revoked) {
          await join.abortUnattached();
          fail(
            state.closed
              ? 'browser_kernel_installed_outer_closed'
              : 'browser_kernel_installed_outer_egress_revoked',
            'outer coordinator closed or policy-revoked during prepare',
          );
        }
        state.request = request;
        state.proxyUrl = listener.proxyUrl;
        state.coordinationBindingSha256 = sha256(canonicalJson({
          schema: 'apc-browser-kernel-installed-outer-coordination-binding.v1',
          bindingSha256: request.bindingSha256,
          leaseId: request.leaseId,
          componentSetSha256: request.componentSetSha256,
          proxyUrlSha256: sha256(listener.proxyUrl),
          proxyTrustSpkiSha256: sha256(proxyTrustSpkiSha256Base64),
        }));
        state.phase = 'prepared';
        return Object.freeze({
          schema: 'apc-browser-kernel-installed-outer-infrastructure.v1',
          bindingSha256: request.bindingSha256,
          witnessLedger: join.witnessPort(),
          // Lazy: preparation precedes attachment; only an authenticated live
          // owner may later obtain this private response-custody capability.
          artifactAcquisitionPort: () => join.artifactAcquisitionPort(),
          applicationReadAcquisitionPort: () => join.applicationReadAcquisitionPort(),
          containmentPort,
          observerController: join.observerController(),
          eventSink: value => absorb('supervisor_event', value),
          performanceSink: value => absorb('supervisor_performance', value),
          async revoke(value) {
            absorb('egress_revoke', value);
            state.revoked = true;
            return true;
          },
          emergencyStop(value) {
            absorb('emergency_stop', value);
            state.revoked = true;
            state.terminationRequested = true;
            return Object.freeze({ egressRevoked: true, terminationInitiated: true });
          },
          owner,
          privateValuesIncluded: false,
          browserAuthority: false,
        });
      } catch (error) {
        state.phase = 'failed';
        state.revoked = true;
        try {
          await owner.destroy();
        } catch {
          // Keep recovery attached to the same failure through bundle/plan
          // allocation even when prepare never returned its owner.
          throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error, owner);
        }
        throw error;
      }
    },
  });

  const nativeHostPorts = Object.freeze({
    authorizeLaunch(grantValue) {
      if (state.closed || state.revoked || state.phase !== 'prepared'
        || state.launchAuthorized) return false;
      let grant;
      try { grant = validateBrowserKernelTargetLaunchGrant(grantValue, { nowMs: PLATFORM_DATE_NOW() }); }
      catch { return false; }
      const request = state.request;
      if (grant.leaseId !== request.leaseId
        || grant.componentSetSha256 !== request.componentSetSha256
        || grant.imageSha256 !== request.imageSha256
        || grant.capabilityProfileSha256 !== request.capabilityProfileSha256
        || grant.expiresAtMs !== request.expiresAtMs) return false;
      state.launchAuthorized = true;
      state.launchRequestSha256 = sha256(
        `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
      );
      return true;
    },
    verifyPrelaunch(value) {
      try {
        if (state.closed || state.revoked || state.phase !== 'prepared'
          || !state.launchAuthorized || state.nativeBindAttempted) {
          fail(
            'browser_kernel_installed_outer_native_binding_replayed',
            'native launch binding is unavailable or replayed',
          );
        }
        state.nativeBindAttempted = true;
        const input = checkedNativePrelaunch(value, state);
        if (input.launchRequestSha256 !== state.launchRequestSha256) {
          fail('browser_kernel_installed_outer_native_binding_invalid', 'native launch is detached');
        }
        if (flavor.guardian) {
          // This is the pre-effect native admission cut, not the later worker
          // containment stage. It joins original allocator authority and fresh
          // installed ARM host/launch receipts to this actual proxy/CA owner.
          if (admissionCoordinator.verifyPrelaunch(input) !== true) {
            fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian admission refused');
          }
          const admission = readInstalledBrowserKernelGuardianLaunchAdmission(admissionCoordinator);
          if (admission.launchRequestSha256 !== state.launchRequestSha256
            || admission.plan.planSha256 !== input.planSha256
            || admission.deadlineAtMs !== input.deadlineAtMs
            || admission.grant.leaseId !== state.request.leaseId
            || admission.grant.componentSetSha256 !== state.request.componentSetSha256
            || admission.grant.imageSha256 !== state.request.imageSha256
            || admission.grant.capabilityProfileSha256 !== state.request.capabilityProfileSha256
            || admission.grant.expiresAtMs !== state.request.expiresAtMs
            || admission.browserAuthority !== false) {
            fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian admission differs from the prepared flow');
          }
          state.guardianAdmission = admission;
          state.planSha256 = input.planSha256;
          requireGuardianCurrent();
          workerBootstrapSource = createInstalledBrowserKernelGuardianFlowWorkerBootstrapSource({
            leaseId: admission.grant.leaseId,
            targetBindingSha256: admission.launchRequestSha256,
            proxyTrustSpkiSha256Base64,
          });
          const binding = Object.freeze({
            leaseId: admission.grant.leaseId, targetBindingSha256: admission.launchRequestSha256,
            planSha256: admission.plan.planSha256, proxyTrustSpkiSha256Base64,
            candidateOnly: true, browserAuthority: false,
          });
          GUARDIAN_FLOW_BOOTSTRAPS.set(workerBootstrapSource, () => {
            requireGuardianCurrent();
            if (!state.bridgeIssued || state.bridgeOwner === null || state.bridgePending !== null) {
              fail('browser_kernel_installed_outer_not_current', 'guardian proxy bridge is not handed off');
            }
            return binding;
          });
          return true;
        }
        if (containmentBindingSource === null) {
          fail(
            'browser_kernel_installed_outer_native_observer_unconfigured',
            'installed native host containment observation is not configured',
          );
        }
        const request = state.request;
        const verifier = containmentBindingSource.bind(Object.freeze({
          schema: 'apc-browser-kernel-installed-outer-containment-binding.v1',
          leaseId: request.leaseId,
          flowId: request.flowId,
          bindingSha256: request.bindingSha256,
          launchRequestSha256: input.launchRequestSha256,
          planSha256: input.planSha256,
          coordinationBindingSha256: state.coordinationBindingSha256,
          expectedComponents: flavor.components,
          componentSetSha256: request.componentSetSha256,
          imageSha256: request.imageSha256,
          capabilityProfileSha256: request.capabilityProfileSha256,
          environmentProfileSha256: request.environmentProfileSha256,
          issuedAtMs: request.issuedAtMs,
          expiresAtMs: request.expiresAtMs,
          privateValuesIncluded: false,
          browserAuthority: false,
        }));
        if (state.closed || state.revoked) {
          fail('browser_kernel_installed_outer_closed', 'native binding arrived after closure');
        }
        state.planSha256 = input.planSha256;
        state.nativeVerifier = verifier;
        return true;
      } catch (error) {
        if (flavor.guardian) state.revoked = true;
        throw error;
      }
    },
    async createProxyBridge(requestValue, optionsValue = {}) {
      const { signal } = checkedProxyBridgeOptions(optionsValue);
      if (state.closed || state.revoked || state.phase !== 'prepared'
        || (flavor.guardian ? state.guardianAdmission === null : state.nativeVerifier === null)
        || state.bridgeIssued || signalAborted(signal)) {
        fail(
          'browser_kernel_installed_outer_proxy_binding_replayed',
          'private proxy bridge is unavailable or replayed',
        );
      }
      const request = checkedProxyBridgeRequest(requestValue, state);
      if (flavor.guardian) {
        requireGuardianNativeCurrent();
        const plan = state.guardianAdmission.plan;
        if (request.socketPath !== joinPath(plan.jailRoot, `v.sock_${plan.channels.proxy.port}`)
          || request.deadlineAtMs !== state.guardianAdmission.deadlineAtMs) {
          fail('browser_kernel_installed_outer_proxy_binding_invalid', 'guardian proxy bridge differs from the exact native plan');
        }
      }
      state.bridgeIssued = true;
      const creation = (async () => {
        try {
          const bridge = await createBrowserKernelFirecrackerProxyBridge(request, {
            upstreamProxyUrl: state.proxyUrl,
            signal: signal === null ? bridgeAbort.signal : AbortSignal.any([signal, bridgeAbort.signal]),
          });
          state.bridgeOwner = Object.freeze({
            destroy: bridge.close.bind(bridge), attestClosed: bridge.attestClosed.bind(bridge),
          });
          if (state.closed || state.revoked || signalAborted(signal)) {
            fail('browser_kernel_installed_outer_closed', 'private bridge arrived after revocation');
          }
          if (flavor.guardian) requireGuardianNativeCurrent();
          return bridge;
        } catch (error) {
          state.bridgeOwner ??= browserKernelFirecrackerProxyBridgeRecoveryOwner(error);
          if (state.bridgeOwner !== null) {
            try {
              await closeRetainedBridge();
            } catch {
              throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error, owner);
            }
          }
          throw error;
        }
      })();
      state.bridgePending = creation;
      try { return await creation; } finally { state.bridgePending = null; }
    },
    ...(flavor.guardian ? {
      readWorkerBootstrapSource(...args) {
        if (args.length !== 0 || workerBootstrapSource === null) {
          fail('browser_kernel_installed_outer_not_current', 'guardian bootstrap is not bound');
        }
        readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding(workerBootstrapSource);
        return workerBootstrapSource;
      },
      prepareOuterTeardown: guardianOuter.prepare,
      attestTeardown: guardianOuter.attestTeardown,
    } : { workerBootstrapSource }),
  });
  const coordinator = Object.freeze({
    outerInfrastructureSource,
    nativeHostPorts,
    owner,
    ...(flavor.r3 ? { armR3ExactResourceFence(...args) {
      if (args.length !== 1 || state.closed || state.revoked || state.phase !== 'prepared'
        || state.request === null || state.request.expiresAtMs <= PLATFORM_DATE_NOW()) {
        fail('browser_kernel_installed_outer_not_current', 'R3 read fence is not current');
      }
      const binding = snapshotBrowserKernelPlainData(args[0], snapshotOptions('R3 read fence'));
      if (binding.activationRequest?.leaseId !== state.request.leaseId
        || binding.expiresAtMs > state.request.expiresAtMs) {
        fail('browser_kernel_installed_outer_not_current', 'R3 read fence is detached from its outer flow');
      }
      return state.join.armR3ExactResourceFence(binding);
    }, finishR3ExactResourceFence(...args) {
      if (args.length !== 2 || state.join === null) {
        fail('browser_kernel_installed_outer_not_current', 'R3 read fence retirement is detached');
      }
      return state.join.finishR3ExactResourceFence(...args);
    }, readR3TargetEvidence(...args) {
      if (args.length !== 0 || state.closed || state.revoked || state.phase !== 'prepared'
        || state.request === null || state.request.expiresAtMs <= PLATFORM_DATE_NOW()) {
        fail('browser_kernel_installed_outer_not_current', 'R3 target evidence is not current');
      }
      return Object.freeze({
        schema: 'apc-no-auth-read-r3-owned-outer-target.v1',
        bindingSha256: state.request.bindingSha256,
        leaseId: state.request.leaseId, flowId: state.request.flowId,
        target: state.join.readR3TargetEvidence(),
        candidateOnly: true, grantsAuthority: false, browserAuthority: false,
      });
    }, readR3TargetResource(...args) {
      if (args.length !== 1 || state.closed || state.revoked || state.phase !== 'prepared'
        || state.request === null || state.request.expiresAtMs <= PLATFORM_DATE_NOW()) {
        fail('browser_kernel_installed_outer_not_current', 'R3 target resource is not current');
      }
      return state.join.readR3TargetResource(args[0]);
    } } : {}),
  });
  // A caller may construct a generic binding source through the public
  // wrapper, but only the installed containment coordinator's default-I/O,
  // captured-clock source makes this exact prelaunch method evidence-bearing.
  if (flavor.binding(containmentBindingSource)) {
    SOURCE_OWNED_VERIFY_PRELAUNCH.add(nativeHostPorts.verifyPrelaunch);
  }
  if (flavor.guardian) {
    GUARDIAN_COORDINATORS.set(coordinator, admissionCoordinator);
    GUARDIAN_CONTEXT_SOURCES.set(coordinator, issueGuardianContextAdmission);
    GUARDIAN_NATIVE_PAIRS.set(nativeHostPorts.verifyPrelaunch, Object.freeze({
      admissionCoordinator,
      createProxyBridge: nativeHostPorts.createProxyBridge,
      prepareOuterTeardown: nativeHostPorts.prepareOuterTeardown,
      attestTeardown: nativeHostPorts.attestTeardown,
      assertCurrent: requireGuardianNativeCurrent,
      registerWorkerSession: registerGuardianWorkerSession,
    }));
  }
  COORDINATORS.add(coordinator);
  return coordinator;
}

export async function createBrowserKernelInstalledOuterInfrastructureCoordinator(optionsValue = {}) {
  return createBrowserKernelInstalledOuterInfrastructureCoordinatorCore(
    optionsValue, GENERIC_INSTALLED_FLAVOR,
  );
}

/** Fixed R3 wrapper: the sole input is an exact R3 containment source; no
 * caller can select a worker, components, clock, target origin, or I/O lane. */
export async function createBrowserKernelFirecrackerR3InstalledOuterInfrastructureCoordinator(
  optionsValue = {},
) {
  exact(optionsValue, ['containmentBindingSource'], 'R3 installed outer coordinator options');
  return createBrowserKernelInstalledOuterInfrastructureCoordinatorCore(
    optionsValue, R3_INSTALLED_FLAVOR,
  );
}

export function isBrowserKernelInstalledOuterInfrastructureCoordinator(value) {
  return Boolean(value && typeof value === 'object' && COORDINATORS.has(value));
}

/**
 * Exact source predicate for the private NativePort evidence join. This is a
 * checker only: no public factory can mint the function brand.
 */
export function isSourceOwnedBrowserKernelFirecrackerVerifyPrelaunch(value) {
  return typeof value === 'function' && SOURCE_OWNED_VERIFY_PRELAUNCH.has(value);
}

/** Fixed guardian flow-custody composition. No caller supplies a CA, proxy URL,
 * I/O implementation, lifecycle observer or replacement clock. This source
 * admission brand is not a browser/VM containment result. */
export async function createBrowserKernelGuardianInstalledOuterInfrastructureCoordinator(optionsValue) {
  if (arguments.length !== 1) fail('browser_kernel_installed_outer_configuration_invalid',
    'guardian outer composition accepts exactly one installed admission');
  return createBrowserKernelInstalledOuterInfrastructureCoordinatorCore(optionsValue, GUARDIAN_INSTALLED_FLAVOR);
}

export function isBrowserKernelGuardianInstalledOuterInfrastructureCoordinatorBoundTo(value, admissionCoordinator) {
  return arguments.length === 2 && GUARDIAN_COORDINATORS.has(value)
    && GUARDIAN_COORDINATORS.get(value) === admissionCoordinator;
}

export function isSourceOwnedBrowserKernelGuardianVerifyPrelaunch(value) {
  return typeof value === 'function' && GUARDIAN_NATIVE_PAIRS.has(value);
}

export function isSourceOwnedBrowserKernelGuardianNativeHostPair(verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown) {
  const pair = arguments.length === 4 && GUARDIAN_NATIVE_PAIRS.get(verifyPrelaunch);
  return Boolean(pair && pair.createProxyBridge === createProxyBridge
    && pair.prepareOuterTeardown === prepareOuterTeardown && pair.attestTeardown === attestTeardown);
}

/** A repeatable currentness cut, never a repeat of one-use prelaunch admission.
 * The closure is owned by the exact flow/proxy/lifecycle pair, not the caller. */
export function assertSourceOwnedBrowserKernelGuardianNativeCurrent(verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown) {
  if (arguments.length !== 4 || !isSourceOwnedBrowserKernelGuardianNativeHostPair(
    verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown,
  )) fail('browser_kernel_installed_outer_not_current', 'guardian native owner is detached');
  GUARDIAN_NATIVE_PAIRS.get(verifyPrelaunch).assertCurrent();
}

/** Private composition read: exact live callback quartet, never a DTO or a
 * caller-selected coordinator. This does not repeat one-use admission. */
export function readSourceOwnedBrowserKernelGuardianNativeAdmissionCoordinator(
  verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown,
) {
  if (arguments.length !== 4) fail('browser_kernel_installed_outer_not_current', 'guardian native owner is detached');
  assertSourceOwnedBrowserKernelGuardianNativeCurrent(
    verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown,
  );
  return GUARDIAN_NATIVE_PAIRS.get(verifyPrelaunch).admissionCoordinator;
}

/** Binds initialization to the exact existing native/flow/lifecycle pair. The
 * caller cannot inject a verifier, raw transport, facts or replacement clock.
 * Successful registration remains candidate-only, not containment admission. */
export function registerSourceOwnedBrowserKernelGuardianWorkerSession(
  verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown,
  session, bootstrapSource,
) {
  if (arguments.length !== 6 || !isSourceOwnedBrowserKernelGuardianNativeHostPair(
    verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown,
  )) fail('browser_kernel_installed_outer_native_binding_invalid', 'guardian worker session owner is detached');
  return GUARDIAN_NATIVE_PAIRS.get(verifyPrelaunch).registerWorkerSession(session, bootstrapSource);
}

/** Reads only the private flow owner's issuance record. A caller-created
 * bootstrap with the same public pin/lease fields has no entry. */
export function readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding(source) {
  const read = arguments.length === 1 && GUARDIAN_FLOW_BOOTSTRAPS.get(source);
  if (!read) fail('browser_kernel_installed_outer_not_current', 'guardian bootstrap has no flow-custody owner');
  return read();
}

export function browserKernelInstalledOuterInfrastructureVersion() {
  return 'b4-browser-kernel-installed-outer-infrastructure-v1';
}
