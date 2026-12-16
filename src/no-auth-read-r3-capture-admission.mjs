import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { goalContractDigest, validateGoalContract } from './goal-contract.mjs';
import {
  buildNoAuthReadContextGraph,
  renderedOriginSha256,
  renderedStateObservationDigest,
} from './rendered-state-context-graph.mjs';
import { contextGraphDigest } from './semantic-controller-contracts.mjs';
import { validateBrowserKernelResponse } from './browser-kernel-protocol.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

export const R3_RUNTIME_BINDING_SCHEMA = 'apc-no-auth-read-r3-runtime-binding.v1';
export const R3_CAPTURE_ATTESTATION_SCHEMA = 'apc-no-auth-read-r3-capture-attestation.v1';
export const R3_CAPTURE_ADMISSION_SCHEMA = 'apc-no-auth-read-r3-capture-admission.v1';
export const R3_GRAPH_CAPTURE_ADMISSION_SCHEMA = 'apc-no-auth-read-r3-graph-capture-admission.v1';
export const R3_NATIVE_GRAPH_CAPTURE_ADMISSION_SCHEMA = 'apc-no-auth-read-r3-native-graph-capture-admission.v1';
export const R3_TEARDOWN_ATTESTATION_SCHEMA = 'apc-no-auth-read-r3-teardown-attestation.v1';
export const R3_TEARDOWN_ADMISSION_SCHEMA = 'apc-no-auth-read-r3-teardown-admission.v1';

export const R3_CAPTURE_LIMITS = Object.freeze({
  maximumCaptureSequence: 32,
  maximumCaptureTtlMs: 30_000,
  maximumRuntimeTtlMs: 120_000,
});

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?$/u;
const CAPTURE_CLASSES = new Set(['pre_dispatch_revalidation', 'state_observation']);
const NO_AUTH_READ_SUBGOALS = new Set(['fill', 'inspect', 'navigate', 'read', 'select']);

export class NoAuthReadR3CaptureAdmissionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'NoAuthReadR3CaptureAdmissionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new NoAuthReadR3CaptureAdmissionError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('r3_capture_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function digest(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('r3_capture_digest_invalid', `${field} must be a lowercase SHA-256 digest`);
  }
  return value;
}

function integer(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('r3_capture_bound_invalid', `${field} is outside its fixed bound`);
  }
  return value;
}

function version(value, field) {
  if (typeof value !== 'string' || !VERSION.test(value)) {
    fail('r3_capture_version_invalid', `${field} is not an exact numeric version`);
  }
  return value;
}

function captureClass(value, field) {
  if (typeof value !== 'string' || !CAPTURE_CLASSES.has(value)) {
    fail('r3_capture_class_invalid', `${field} is unsupported`);
  }
  return value;
}

function deepFrozen(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFrozen(child);
    Object.freeze(value);
  }
  return value;
}

function cloneCanonical(value, field) {
  try {
    return JSON.parse(canonicalJson(value));
  } catch {
    fail('r3_capture_canonical_invalid', `${field} must be strict canonical JSON`);
  }
}

function checkedNoAuthReadGoal(value) {
  const goal = validateGoalContract(value);
  if (goal.allowedEffectClasses.length !== 1 || goal.allowedEffectClasses[0] !== 'read'
    || goal.privateArgumentSlots.length !== 0
    || goal.subgoals.some(subgoal => !NO_AUTH_READ_SUBGOALS.has(subgoal.kind)
      || subgoal.allowedEffectClasses.length !== 1
      || subgoal.allowedEffectClasses[0] !== 'read')) {
    fail('r3_capture_goal_scope_invalid',
      'R3 capture admission requires a private-value-free read-only GoalContract');
  }
  return goal;
}

function checkedLoopbackOrigin(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('r3_capture_target_invalid', 'targetOrigin must be one canonical loopback origin');
  }
  if (typeof value !== 'string' || parsed.protocol !== 'http:'
    || parsed.hostname !== '127.0.0.1' || parsed.port === ''
    || parsed.username || parsed.password || parsed.origin !== value) {
    fail('r3_capture_target_invalid',
      'targetOrigin must be one credential-free numeric-loopback HTTP origin with an explicit port');
  }
  return parsed.origin;
}

function checkedNow(value) {
  return integer(value, 'nowMs', 0, Number.MAX_SAFE_INTEGER);
}

function checkedExpectedPins(value) {
  exactKeys(value, [
    'actionAdapterSha256', 'browserExecutableSha256', 'browserKernelRuntimeSha256',
    'browserVersion', 'captureAdapterSha256', 'playwrightCorePackageSha256',
    'playwrightCoreVersion', 'targetManifestSha256', 'targetServerSha256',
    'teardownAdapterSha256',
  ], 'expectedPins');
  return {
    playwrightCoreVersion: version(value.playwrightCoreVersion, 'expectedPins.playwrightCoreVersion'),
    playwrightCorePackageSha256: digest(
      value.playwrightCorePackageSha256, 'expectedPins.playwrightCorePackageSha256',
    ),
    browserVersion: version(value.browserVersion, 'expectedPins.browserVersion'),
    browserExecutableSha256: digest(
      value.browserExecutableSha256, 'expectedPins.browserExecutableSha256',
    ),
    browserKernelRuntimeSha256: digest(
      value.browserKernelRuntimeSha256, 'expectedPins.browserKernelRuntimeSha256',
    ),
    captureAdapterSha256: digest(
      value.captureAdapterSha256, 'expectedPins.captureAdapterSha256',
    ),
    actionAdapterSha256: digest(
      value.actionAdapterSha256, 'expectedPins.actionAdapterSha256',
    ),
    teardownAdapterSha256: digest(
      value.teardownAdapterSha256, 'expectedPins.teardownAdapterSha256',
    ),
    targetServerSha256: digest(value.targetServerSha256, 'expectedPins.targetServerSha256'),
    targetManifestSha256: digest(
      value.targetManifestSha256, 'expectedPins.targetManifestSha256',
    ),
  };
}

export function admitR3RuntimeBinding(value, { expectedPins, goalContract, nowMs } = {}) {
  const now = checkedNow(nowMs);
  const goal = checkedNoAuthReadGoal(goalContract);
  const pins = checkedExpectedPins(expectedPins);
  const source = cloneCanonical(value, 'runtime binding');
  exactKeys(source, [
    'actionAdapterSha256', 'browserAuthority', 'browserExecutableSha256',
    'browserKernelRuntimeSha256', 'browserVersion', 'candidateOnly',
    'captureAdapterSha256', 'credentialCapability', 'expiresAtMs',
    'goalContractDigest', 'grantsAuthority', 'importedSessionState', 'networkScope',
    'persistentProfile', 'playwrightCorePackageSha256',
    'playwrightCoreVersion', 'schema', 'sessionNonceSha256', 'targetManifestSha256',
    'targetOrigin', 'targetServerSha256', 'teardownAdapterSha256',
  ], 'runtime binding');
  if (source.schema !== R3_RUNTIME_BINDING_SCHEMA) {
    fail('r3_capture_schema_unsupported', 'runtime binding schema is unsupported');
  }
  const targetOrigin = checkedLoopbackOrigin(source.targetOrigin);
  const targetOriginSha256 = renderedOriginSha256(targetOrigin);
  const expectedGoalDigest = goalContractDigest(goal);
  if (source.goalContractDigest !== expectedGoalDigest
    || goal.exactStartApplication.originSha256 !== targetOriginSha256
    || goal.originTransitionPolicy.mode !== 'same_origin_only'
    || goal.originTransitionPolicy.startOriginSha256 !== targetOriginSha256
    || goal.originTransitionPolicy.allowedOriginSha256.length !== 1
    || goal.originTransitionPolicy.allowedOriginSha256[0] !== targetOriginSha256) {
    fail('r3_capture_goal_target_mismatch',
      'runtime target must be the exact sole origin of its read-only GoalContract');
  }
  const normalized = {
    schema: R3_RUNTIME_BINDING_SCHEMA,
    ...pins,
    targetOrigin,
    goalContractDigest: expectedGoalDigest,
    sessionNonceSha256: digest(source.sessionNonceSha256, 'sessionNonceSha256'),
    expiresAtMs: integer(source.expiresAtMs, 'expiresAtMs', 1, Number.MAX_SAFE_INTEGER),
    networkScope: source.networkScope,
    persistentProfile: source.persistentProfile,
    importedSessionState: source.importedSessionState,
    credentialCapability: source.credentialCapability,
    candidateOnly: source.candidateOnly,
    grantsAuthority: source.grantsAuthority,
    browserAuthority: source.browserAuthority,
  };
  for (const field of Object.keys(pins)) {
    if (source[field] !== pins[field]) {
      fail('r3_capture_pin_mismatch', `${field} differs from the independently supplied pin`);
    }
  }
  if (normalized.expiresAtMs <= now
    || normalized.expiresAtMs - now > R3_CAPTURE_LIMITS.maximumRuntimeTtlMs) {
    fail('r3_capture_expiry_invalid', 'runtime binding is expired or exceeds its fixed lifetime');
  }
  if (normalized.networkScope !== 'numeric_loopback_only'
    || normalized.persistentProfile !== false
    || normalized.importedSessionState !== false
    || normalized.credentialCapability !== false
    || normalized.candidateOnly !== true
    || normalized.grantsAuthority !== false
    || normalized.browserAuthority !== false) {
    fail('r3_capture_boundary_invalid',
      'runtime binding crosses the no-auth, nonpersistent, non-authoritative R3 boundary');
  }
  return deepFrozen(normalized);
}

export function r3RuntimeBindingDigest(value) {
  return domainDigest('APC-NO-AUTH-READ-R3-RUNTIME-BINDING-V1', value);
}

/** Candidate-only native provenance validation. The complete launch record and
 * plan are committed, not re-measured or certified here. A coherent synthetic
 * record can pass. Only the installed foundation's zero-input reader supplies
 * its actual live lifecycle record; no legacy adapter/package pins are inferred.
 */
export function admitR3NativeRuntimeBinding(value, optionsValue) {
  if (arguments.length !== 2) fail('r3_graph_capture_input_invalid', 'Native runtime requires two fixed inputs');
  const source = inertGraphCapture(value, 'native runtime provenance');
  const options = inertGraphCapture(optionsValue, 'native runtime options');
  exactKeys(options, ['goalContract', 'nowMs'], 'native runtime options');
  const now = checkedNow(options.nowMs);
  const goal = checkedNoAuthReadGoal(options.goalContract);
  exactKeys(source, ['schema', 'nativeReservationSha256', 'sessionNonceSha256', 'expiresAtMs',
    'goalBindingSha256', 'goalContractDigest', 'launchGrant', 'nativeLaunch', 'targetOrigin',
    'credentialCapability', 'sessionCapability', 'candidateOnly', 'grantsAuthority',
    'browserAuthority', 'runtimeProvenanceSha256'], 'native runtime provenance');
  const { runtimeProvenanceSha256, ...core } = source;
  const origin = renderedOriginSha256(checkedLoopbackOrigin(source.targetOrigin));
  if (source.schema !== 'apc-browser-kernel-r3-native-runtime-provenance.v1'
    || runtimeProvenanceSha256 !== domainDigest('APC-BROWSER-KERNEL-R3-NATIVE-RUNTIME-PROVENANCE-V1', core)
    || source.sessionNonceSha256 !== digest(source.nativeReservationSha256, 'native reservation')
    || source.credentialCapability !== false || source.sessionCapability !== false
    || source.candidateOnly !== true || source.grantsAuthority !== false || source.browserAuthority !== false) {
    fail('r3_native_capture_runtime_invalid', 'Native provenance is detached or crosses its candidate boundary');
  }
  digest(source.goalBindingSha256, 'native goal binding');
  if (source.goalContractDigest !== goalContractDigest(goal)
    || goal.exactStartApplication.originSha256 !== origin
    || goal.originTransitionPolicy.mode !== 'same_origin_only'
    || goal.originTransitionPolicy.startOriginSha256 !== origin
    || canonicalJson(goal.originTransitionPolicy.allowedOriginSha256) !== canonicalJson([origin])) {
    fail('r3_capture_goal_target_mismatch', 'Native provenance differs from its sole read-only goal origin');
  }
  integer(source.expiresAtMs, 'native runtime expiry', 1, Number.MAX_SAFE_INTEGER);
  if (source.expiresAtMs <= now || source.expiresAtMs - now > R3_CAPTURE_LIMITS.maximumRuntimeTtlMs) {
    fail('r3_capture_expiry_invalid', 'Native runtime is expired or exceeds its fixed lifetime');
  }
  const grant = source.launchGrant;
  exactKeys(grant, ['schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
    'imageSha256', 'capabilityProfileSha256', 'expiresAtMs', 'browserAuthority', 'publicBrowserApi'], 'native grant');
  const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
  if (grant.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || typeof grant.leaseId !== 'string' || !uuid.test(grant.leaseId)
    || typeof grant.slotId !== 'string' || !uuid.test(grant.slotId)
    || grant.flowGrantSha256 !== source.nativeReservationSha256
    || grant.expiresAtMs !== source.expiresAtMs
    || grant.browserAuthority !== false || grant.publicBrowserApi !== false) {
    fail('r3_native_capture_runtime_invalid', 'Native grant is detached');
  }
  for (const key of ['flowGrantSha256', 'componentSetSha256', 'imageSha256', 'capabilityProfileSha256']) {
    digest(grant[key], `native grant ${key}`);
  }
  const launch = source.nativeLaunch;
  exactKeys(launch, ['schema', 'targetId', 'launchRequestSha256', 'planSha256',
    'processIdentitySha256', 'netnsIdentitySha256', 'proxyBindingSha256', 'rootfsSha256',
    'guestNetworkInterfaceCount', 'routeCount', 'nonLoopbackInterfaceCount', 'externalListenerCount',
    'proxyOnlyEgress', 'descriptorPinned', 'noFollow', 'rootfsReadOnly', 'candidateOnly',
    'browserAuthority', 'plan'], 'native launch');
  for (const key of ['processIdentitySha256', 'netnsIdentitySha256', 'proxyBindingSha256', 'rootfsSha256']) {
    digest(launch[key], `native launch ${key}`);
  }
  const plan = launch.plan;
  if (!plan || typeof plan !== 'object' || Array.isArray(plan)) {
    fail('r3_native_capture_runtime_invalid', 'Native launch lacks its retained plan');
  }
  const { planSha256, ...planCore } = plan;
  const roots = Array.isArray(plan.staged) ? plan.staged.filter(item => item?.kind === 'rootfs') : [];
  if (launch.schema !== 'apc-browser-kernel-firecracker-native-launch-evidence-source.v1'
    || typeof launch.targetId !== 'string' || !uuid.test(launch.targetId)
    || launch.launchRequestSha256 !== domainDigest('APC-BROWSER-KERNEL-TARGET-LAUNCH-V1', grant)
    || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || planSha256 !== domainDigest('APC-BROWSER-KERNEL-FIRECRACKER-LAUNCH-PLAN-V1', planCore)
    || launch.planSha256 !== planSha256 || launch.targetId !== plan.instanceId
    || plan.leaseId !== grant.leaseId || plan.targetBindingSha256 !== launch.launchRequestSha256
    || roots.length !== 1 || roots[0].sha256 !== launch.rootfsSha256
    || plan.guestNetworkInterfaces !== 0 || plan.externalListenerCount !== 0 || plan.browserAuthority !== false
    || ['guestNetworkInterfaceCount', 'routeCount', 'nonLoopbackInterfaceCount', 'externalListenerCount']
      .some(key => launch[key] !== 0)
    || ['proxyOnlyEgress', 'descriptorPinned', 'noFollow', 'rootfsReadOnly', 'candidateOnly']
      .some(key => launch[key] !== true) || launch.browserAuthority !== false) {
    fail('r3_native_capture_runtime_invalid', 'Native launch does not retain its grant, plan, or boundary');
  }
  return source;
}

export function r3NativeRuntimeBindingDigest(value) {
  return domainDigest('APC-NO-AUTH-READ-R3-NATIVE-RUNTIME-BINDING-V1', value);
}

const graphSchema = native => native ? R3_NATIVE_GRAPH_CAPTURE_ADMISSION_SCHEMA : R3_GRAPH_CAPTURE_ADMISSION_SCHEMA;
const graphRuntimeDigest = (binding, native) => native ? r3NativeRuntimeBindingDigest(binding) : r3RuntimeBindingDigest(binding);
const graphRuntime = (options, goal, now, native) => native
  ? admitR3NativeRuntimeBinding(options.runtimeProvenance, { goalContract: goal, nowMs: now })
  : admitR3RuntimeBinding(options.runtimeBinding, { expectedPins: options.expectedPins, goalContract: goal, nowMs: now });

export function r3CaptureAdmissionDigest(value) {
  return domainDigest('APC-NO-AUTH-READ-R3-CAPTURE-ADMISSION-V1', value);
}

function inertGraphCapture(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'r3_graph_capture_input_invalid', field,
  });
}

// The private worker returns a target-free v2 graph, not the original rendered
// observation. Do not reverse hashes into text, invent targets, or label that
// graph as an old rendered observation. Retain the actual validated exchange
// in a separate candidate-evidence schema instead.
function projectGraphCapture(exchange, { binding, goal, captureKind, sequence, parentSha256, native }) {
  exactKeys(exchange, ['request', 'response'], 'readback exchange');
  const { request, response } = exchange;
  validateBrowserKernelResponse(response, { request });
  if (request.operation !== 'state.readback' || response.status !== 'ok'
    || goalContractDigest(request.payload.goalContract) !== goalContractDigest(goal)
    || request.deadlineAtMs > binding.expiresAtMs
    || native && request.leaseId !== binding.launchGrant.leaseId) {
    fail('r3_graph_capture_binding_mismatch', 'readback exchange differs from its runtime goal or lifetime');
  }
  const result = response.result;
  const graph = result.contextGraph;
  // Exact target-free topology, subject membership, graph digest and current
  // observation bindings are revalidated by the same private wire contract.
  const runtimeBindingSha256 = graphRuntimeDigest(binding, native);
  const sourceEvidenceSha256 = domainDigest('APC-NO-AUTH-READ-R3-GRAPH-SOURCE-V1', {
    runtimeBindingSha256,
    sessionNonceSha256: binding.sessionNonceSha256,
    goalContractDigest: goalContractDigest(goal),
    leaseId: request.leaseId,
    authority: request.authority,
    semanticSnapshotSha256: result.semanticSnapshotSha256,
    documentGeneration: result.documentGeneration,
    viewGeneration: result.viewGeneration,
    contextLineageSha256: result.contextLineageSha256,
    snapshotSha256: result.snapshotSha256,
    contextGraphSha256: result.contextGraphSha256,
  });
  const expiresAtMs = Math.min(binding.expiresAtMs, request.deadlineAtMs,
    result.capturedAtMs + R3_CAPTURE_LIMITS.maximumCaptureTtlMs);
  // Historical parents may have expired by the next capture, but they must
  // still describe a capture that could have been live when it was acquired.
  if (expiresAtMs <= result.capturedAtMs) {
    fail('r3_capture_expiry_invalid', 'graph capture has an impossible acquisition lifetime');
  }
  const eventCore = {
    runtimeBindingSha256, sessionNonceSha256: binding.sessionNonceSha256,
    goalContractDigest: goalContractDigest(goal),
    captureClass: captureKind, captureSequence: sequence,
    previousCaptureSha256: parentSha256,
    capturedAtMs: result.capturedAtMs, expiresAtMs,
    sourceEvidenceSha256, request, response,
  };
  return deepFrozen({
    schema: graphSchema(native),
    ...eventCore,
    captureEvidenceSha256: domainDigest('APC-NO-AUTH-READ-R3-GRAPH-CAPTURE-EVENT-V1', eventCore),
    contextGraph: graph, contextGraphSha256: result.contextGraphSha256,
    observationEpoch: graph.observationEpoch, viewGeneration: graph.viewGeneration,
    candidateOnly: true, grantsAuthority: false, browserAuthority: false,
  });
}

/** Structural candidate admission of a private state.readback exchange.
 *
 * Self-consistent synthetic roots also validate: digests are commitments, not
 * proof that the supplied exchange came from a particular client or runtime.
 * This does not issue native authority, prove control correspondence, admit an
 * action, or replace the original journal. The source coordinator must retain
 * its own actual client/lifecycle exchanges for any authoritative join.
 * Legacy rendered-observation capture consumers deliberately reject it until
 * their separate control/capture correspondence is implemented.
 */
export function admitR3ReadbackCapture(exchangeValue, optionsValue) {
  if (arguments.length !== 2) {
    fail('r3_graph_capture_input_invalid', 'graph capture requires its exact exchange and options');
  }
  return admitGraphCapture(exchangeValue, optionsValue, false);
}

export function admitR3NativeReadbackCapture(exchangeValue, optionsValue) {
  if (arguments.length !== 2) fail('r3_graph_capture_input_invalid', 'Native capture requires two fixed inputs');
  return admitGraphCapture(exchangeValue, optionsValue, true);
}

function admitGraphCapture(exchangeValue, optionsValue, native) {
  const exchange = inertGraphCapture(exchangeValue, 'readback exchange');
  const options = inertGraphCapture(optionsValue, 'readback capture options');
  const keys = [...(native ? ['runtimeProvenance'] : ['expectedPins', 'runtimeBinding']),
    'goalContract', 'nowMs', 'captureClass'];
  if (options !== null && typeof options === 'object'
    && Object.hasOwn(options, 'previousCaptureAdmission')) keys.push('previousCaptureAdmission');
  exactKeys(options, keys, 'readback capture options');
  const now = checkedNow(options.nowMs);
  const goal = checkedNoAuthReadGoal(options.goalContract);
  const binding = graphRuntime(options, goal, now, native);
  const kind = captureClass(options.captureClass, 'captureClass');
  const prior = options.previousCaptureAdmission ?? null;
  let sequence = 0;
  let parentSha256 = null;
  if (prior !== null) {
    if (prior.schema !== graphSchema(native)) {
      fail('r3_capture_schema_mismatch', 'graph captures cannot adopt a different capture profile');
    }
    integer(prior.captureSequence, 'prior capture sequence', 0,
      Math.min(R3_CAPTURE_LIMITS.maximumCaptureSequence, goal.maximumTurns * 2));
    const priorKind = captureClass(prior.captureClass, 'prior capture class');
    const priorParent = digest(prior.previousCaptureSha256, 'prior parent', { nullable: true });
    if ((prior.captureSequence === 0) !== (priorParent === null)
      || (prior.captureSequence % 2 === 0) !== (priorKind === 'state_observation')) {
      fail('r3_capture_sequence_invalid', 'prior graph capture has an invalid root or class');
    }
    const reconstructed = projectGraphCapture({ request: prior.request, response: prior.response }, {
      binding, goal, captureKind: priorKind, sequence: prior.captureSequence, parentSha256: priorParent, native,
    });
    if (canonicalJson(prior) !== canonicalJson(reconstructed)) {
      fail('r3_capture_provenance_invalid', 'prior graph capture does not reconstruct from its exchange');
    }
    sequence = prior.captureSequence + 1;
    parentSha256 = r3CaptureAdmissionDigest(prior);
  }
  if (sequence > Math.min(R3_CAPTURE_LIMITS.maximumCaptureSequence, goal.maximumTurns * 2)
    || (sequence % 2 === 0) !== (kind === 'state_observation')) {
    fail('r3_capture_sequence_invalid', 'graph capture exceeds its goal-derived state/revalidation sequence');
  }
  const capture = projectGraphCapture(exchange, {
    binding, goal, captureKind: kind, sequence, parentSha256, native,
  });
  if (capture.capturedAtMs > now || capture.expiresAtMs <= now
    || prior !== null && capture.capturedAtMs <= prior.capturedAtMs) {
    fail('r3_capture_expiry_invalid', 'graph capture is future-dated, expired or not freshly acquired');
  }
  if (prior !== null) {
    const before = prior.response.result;
    const after = capture.response.result;
    if (capture.request.leaseId !== prior.request.leaseId
      || canonicalJson(capture.request.authority) !== canonicalJson(prior.request.authority)
      || capture.request.sequence <= prior.request.sequence
      || capture.request.requestId === prior.request.requestId
      || after.contextLineageSha256 !== before.contextLineageSha256) {
      fail('r3_graph_capture_binding_mismatch', 'graph capture changed its source lease, exchange or context');
    }
    if (kind === 'pre_dispatch_revalidation') {
      if (capture.sourceEvidenceSha256 !== prior.sourceEvidenceSha256) {
        fail('r3_capture_revalidation_mismatch', 'revalidation must freshly retain the same readback state');
      }
    } else if (capture.observationEpoch <= prior.observationEpoch
      || capture.viewGeneration < prior.viewGeneration
      || after.documentGeneration < before.documentGeneration) {
      fail('r3_capture_sequence_invalid', 'post-action readback must advance without regressing its view');
    }
  }
  return capture;
}

// Reconstruct the entire candidate history before a graph-only consumer relies
// on its head. A valid adjacent pair alone does not establish the root lineage.
// This does not authenticate the source or make the chain action-capable.
export function validateR3GraphCaptureChain(value, optionsValue) {
  if (arguments.length !== 2) {
    fail('r3_graph_capture_input_invalid', 'graph chain requires its exact history and options');
  }
  return validateGraphCaptureChain(value, optionsValue, false);
}

export function validateR3NativeGraphCaptureChain(value, optionsValue) {
  if (arguments.length !== 2) fail('r3_graph_capture_input_invalid', 'Native chain requires two fixed inputs');
  return validateGraphCaptureChain(value, optionsValue, true);
}

function validateGraphCaptureChain(value, optionsValue, native) {
  const history = inertGraphCapture(value, 'graph capture chain');
  const options = inertGraphCapture(optionsValue, 'graph capture chain options');
  exactKeys(options, [...(native ? ['runtimeProvenance'] : ['expectedPins', 'runtimeBinding']), 'goalContract', 'nowMs'],
    'graph capture chain options');
  const now = checkedNow(options.nowMs);
  const goal = checkedNoAuthReadGoal(options.goalContract);
  const binding = graphRuntime(options, goal, now, native);
  if (!Array.isArray(history) || history.length < 1
    || history.length > Math.min(R3_CAPTURE_LIMITS.maximumCaptureSequence,
      goal.maximumTurns * 2) + 1) {
    fail('r3_capture_sequence_invalid', 'graph capture chain exceeds its goal-derived bound');
  }
  const captures = [];
  for (const entry of history) {
    if (!entry || entry.schema !== graphSchema(native)) {
      fail('r3_capture_schema_mismatch', 'graph history requires only graph capture candidates');
    }
    const acquiredAtMs = checkedNow(entry.capturedAtMs);
    if (acquiredAtMs > now) {
      fail('r3_capture_expiry_invalid', 'graph capture history contains a future acquisition');
    }
    // Validate historical events at acquisition time, not as fresh authority
    // at the current time. The final head freshness check remains independent.
    const reconstructed = admitGraphCapture({ request: entry.request, response: entry.response }, {
      ...(native ? { runtimeProvenance: binding } : { expectedPins: options.expectedPins, runtimeBinding: binding }),
      goalContract: goal,
      nowMs: acquiredAtMs, captureClass: entry.captureClass,
      previousCaptureAdmission: captures.at(-1) ?? null,
    }, native);
    if (canonicalJson(entry) !== canonicalJson(reconstructed)) {
      fail('r3_capture_provenance_invalid', 'graph capture history does not reconstruct from its root');
    }
    captures.push(reconstructed);
  }
  const lastCaptureAdmission = captures.at(-1);
  if (lastCaptureAdmission.expiresAtMs <= now) {
    fail('r3_capture_expiry_invalid', 'graph capture history has an expired head');
  }
  return deepFrozen({
    runtimeBinding: binding,
    runtimeBindingSha256: graphRuntimeDigest(binding, native),
    captures,
    lastCaptureAdmission,
    lastCaptureSha256: r3CaptureAdmissionDigest(lastCaptureAdmission),
  });
}

export function r3ObservationSourceDigest({
  observation,
  runtimeBindingSha256,
  sessionNonceSha256,
} = {}) {
  const bindingSha256 = digest(runtimeBindingSha256, 'runtimeBindingSha256');
  const sessionSha256 = digest(sessionNonceSha256, 'sessionNonceSha256');
  const projection = cloneCanonical(observation, 'rendered observation source projection');
  if (!Object.hasOwn(projection, 'sourceProvenanceSha256')) {
    fail('r3_capture_shape_invalid',
      'rendered observation source projection lacks sourceProvenanceSha256');
  }
  projection.sourceProvenanceSha256 = null;
  return domainDigest('APC-NO-AUTH-READ-R3-OBSERVATION-SOURCE-V1', {
    runtimeBindingSha256: bindingSha256,
    sessionNonceSha256: sessionSha256,
    observation: projection,
  });
}

export function r3CaptureEventEvidenceDigest(value) {
  exactKeys(value, [
    'captureClass', 'captureSequence', 'capturedAtMs', 'expiresAtMs',
    'previousCaptureSha256', 'renderedObservationSha256', 'runtimeBindingSha256',
    'sessionNonceSha256', 'sourceEvidenceSha256',
  ], 'capture event evidence');
  const normalized = {
    runtimeBindingSha256: digest(value.runtimeBindingSha256, 'runtimeBindingSha256'),
    sessionNonceSha256: digest(value.sessionNonceSha256, 'sessionNonceSha256'),
    captureClass: captureClass(value.captureClass, 'captureClass'),
    captureSequence: integer(
      value.captureSequence, 'captureSequence', 0, R3_CAPTURE_LIMITS.maximumCaptureSequence,
    ),
    previousCaptureSha256: digest(
      value.previousCaptureSha256, 'previousCaptureSha256', { nullable: true },
    ),
    capturedAtMs: integer(value.capturedAtMs, 'capturedAtMs', 0, Number.MAX_SAFE_INTEGER),
    expiresAtMs: integer(value.expiresAtMs, 'expiresAtMs', 1, Number.MAX_SAFE_INTEGER),
    sourceEvidenceSha256: digest(value.sourceEvidenceSha256, 'sourceEvidenceSha256'),
    renderedObservationSha256: digest(
      value.renderedObservationSha256, 'renderedObservationSha256',
    ),
  };
  return domainDigest('APC-NO-AUTH-READ-R3-CAPTURE-EVENT-EVIDENCE-V1', normalized);
}

function checkedPriorCapture(value, {
  goal = null,
  runtimeBindingSha256,
  runtimeExpiresAtMs,
  sessionNonceSha256,
} = {}) {
  const goalDigest = goal === null ? null : goalContractDigest(goal);
  exactKeys(value, [
    'browserAuthority', 'candidateOnly', 'captureClass', 'captureEvidenceSha256',
    'captureSequence', 'capturedAtMs', 'contextGraphSha256', 'expiresAtMs',
    'goalContractDigest', 'grantsAuthority', 'observation', 'observationEpoch',
    'previousCaptureSha256', 'renderedObservationSha256', 'runtimeBindingSha256',
    'schema', 'sessionNonceSha256', 'sourceEvidenceSha256', 'viewGeneration',
  ], 'previous capture admission');
  if (value.schema !== R3_CAPTURE_ADMISSION_SCHEMA
    || value.runtimeBindingSha256 !== runtimeBindingSha256
    || value.sessionNonceSha256 !== sessionNonceSha256
    || (goalDigest !== null && value.goalContractDigest !== goalDigest)
    || value.candidateOnly !== true
    || value.grantsAuthority !== false || value.browserAuthority !== false) {
    fail('r3_capture_binding_mismatch',
      'previous capture admission is detached from the active runtime or goal');
  }
  integer(
    value.captureSequence, 'previousCapture.captureSequence', 0,
    R3_CAPTURE_LIMITS.maximumCaptureSequence,
  );
  const priorClass = captureClass(value.captureClass, 'previousCapture.captureClass');
  integer(value.capturedAtMs, 'previousCapture.capturedAtMs', 0, Number.MAX_SAFE_INTEGER);
  const priorExpiresAtMs = integer(
    value.expiresAtMs, 'previousCapture.expiresAtMs', 1, Number.MAX_SAFE_INTEGER,
  );
  if (priorExpiresAtMs <= value.capturedAtMs
    || priorExpiresAtMs - value.capturedAtMs > R3_CAPTURE_LIMITS.maximumCaptureTtlMs
    || priorExpiresAtMs > runtimeExpiresAtMs) {
    fail('r3_capture_expiry_invalid', 'previous capture has an invalid lifetime');
  }
  integer(value.observationEpoch, 'previousCapture.observationEpoch', 0, Number.MAX_SAFE_INTEGER);
  integer(value.viewGeneration, 'previousCapture.viewGeneration', 0, Number.MAX_SAFE_INTEGER);
  for (const field of [
    'captureEvidenceSha256', 'contextGraphSha256', 'goalContractDigest',
    'renderedObservationSha256', 'runtimeBindingSha256', 'sessionNonceSha256',
    'sourceEvidenceSha256',
  ]) digest(value[field], `previousCapture.${field}`);
  const priorParentSha256 = digest(
    value.previousCaptureSha256, 'previousCapture.previousCaptureSha256', {
    nullable: true,
    },
  );
  if ((value.captureSequence === 0
      && (priorClass !== 'state_observation' || priorParentSha256 !== null))
    || (value.captureSequence > 0
      && (priorParentSha256 === null
        || (value.captureSequence % 2 === 0) !== (priorClass === 'state_observation')))
    || (goal !== null && value.captureSequence > goal.maximumTurns * 2)) {
    fail('r3_capture_sequence_invalid',
      'previous capture does not have a valid root, parent, class, or goal-derived bound');
  }
  const reconstructedSourceEvidenceSha256 = r3ObservationSourceDigest({
    observation: value.observation,
    runtimeBindingSha256,
    sessionNonceSha256,
  });
  if (value.observation?.sourceProvenanceSha256 !== value.sourceEvidenceSha256
    || value.sourceEvidenceSha256 !== reconstructedSourceEvidenceSha256) {
    fail('r3_capture_provenance_invalid',
      'previous rendered observation is detached from its source evidence');
  }
  const reconstructedRenderedObservationSha256 = renderedStateObservationDigest(
    value.observation,
  );
  const reconstructedCaptureEvidenceSha256 = r3CaptureEventEvidenceDigest({
    runtimeBindingSha256,
    sessionNonceSha256,
    captureClass: value.captureClass,
    captureSequence: value.captureSequence,
    previousCaptureSha256: value.previousCaptureSha256,
    capturedAtMs: value.capturedAtMs,
    expiresAtMs: value.expiresAtMs,
    sourceEvidenceSha256: value.sourceEvidenceSha256,
    renderedObservationSha256: reconstructedRenderedObservationSha256,
  });
  if (value.captureEvidenceSha256 !== reconstructedCaptureEvidenceSha256) {
    fail('r3_capture_provenance_invalid',
      'previous capture event commitment does not reconstruct from its fields');
  }
  if (goal !== null) {
    const graph = buildNoAuthReadContextGraph({ goalContract: goal, observation: value.observation });
    if (reconstructedRenderedObservationSha256 !== value.renderedObservationSha256
      || contextGraphDigest(graph, { goalContract: goal }) !== value.contextGraphSha256
      || graph.observationEpoch !== value.observationEpoch
      || graph.viewGeneration !== value.viewGeneration) {
      fail('r3_capture_provenance_invalid',
        'previous capture commitments do not reconstruct from its admitted R1 observation');
    }
  }
  return value;
}

// Reconstruct a bounded public capture lineage before another R3 component
// relies on it. This is structural/provenance validation only: it neither
// consumes a capture nor represents a durable dispatch claim.
export function validateR3CaptureChain(value, {
  expectedPins,
  goalContract,
  nowMs,
  runtimeBinding,
} = {}) {
  const now = checkedNow(nowMs);
  const goal = checkedNoAuthReadGoal(goalContract);
  const binding = admitR3RuntimeBinding(runtimeBinding, {
    expectedPins, goalContract: goal, nowMs: now,
  });
  if (!Array.isArray(value) || value.length < 1
    || value.length > R3_CAPTURE_LIMITS.maximumCaptureSequence + 1) {
    fail('r3_capture_sequence_invalid', 'capture chain is outside its fixed bounds');
  }
  const runtimeBindingSha256 = r3RuntimeBindingDigest(binding);
  const captures = [];
  for (const [index, entry] of value.entries()) {
    const capture = cloneCanonical(entry, `captureChain[${index}]`);
    checkedPriorCapture(capture, {
      goal,
      runtimeBindingSha256,
      runtimeExpiresAtMs: binding.expiresAtMs,
      sessionNonceSha256: binding.sessionNonceSha256,
    });
    if (capture.captureSequence !== index || capture.capturedAtMs > now
      || (index > 0 && (capture.previousCaptureSha256
        !== r3CaptureAdmissionDigest(captures[index - 1])
        || capture.capturedAtMs <= captures[index - 1].capturedAtMs))) {
      fail('r3_capture_sequence_invalid',
        'capture chain is not contiguous, ordered, or bounded by the current time');
    }
    if (index > 0) {
      const prior = captures[index - 1];
      if (capture.observation.schema !== prior.observation.schema) {
        fail('r3_capture_schema_mismatch', 'a capture chain cannot change its observation evidence model');
      }
      if (capture.captureClass === 'pre_dispatch_revalidation') {
        if (prior.captureClass !== 'state_observation'
          || capture.observationEpoch !== prior.observationEpoch
          || capture.viewGeneration !== prior.viewGeneration
          || capture.sourceEvidenceSha256 !== prior.sourceEvidenceSha256
          || capture.renderedObservationSha256 !== prior.renderedObservationSha256
          || capture.contextGraphSha256 !== prior.contextGraphSha256) {
          fail('r3_capture_revalidation_mismatch',
            'pre-dispatch revalidation must preserve the immediately prior state commitments');
        }
      } else if (prior.captureClass !== 'pre_dispatch_revalidation'
        || capture.observationEpoch <= prior.observationEpoch
        || capture.viewGeneration < prior.viewGeneration) {
        fail('r3_capture_sequence_invalid',
          'post-dispatch state must follow revalidation and advance without regressing view');
      }
    }
    captures.push(capture);
  }
  const lastCaptureAdmission = captures.at(-1);
  if (lastCaptureAdmission.expiresAtMs <= now) {
    fail('r3_capture_expiry_invalid', 'last capture is expired');
  }
  return deepFrozen({
    runtimeBinding: binding,
    runtimeBindingSha256,
    captures,
    lastCaptureAdmission,
    lastCaptureSha256: r3CaptureAdmissionDigest(lastCaptureAdmission),
  });
}

export function admitR3Capture(value, {
  expectedPins,
  goalContract,
  nowMs,
  previousCaptureAdmission = null,
  runtimeBinding,
} = {}) {
  const now = checkedNow(nowMs);
  const goal = checkedNoAuthReadGoal(goalContract);
  const binding = admitR3RuntimeBinding(runtimeBinding, {
    expectedPins, goalContract: goal, nowMs: now,
  });
  const bindingSha256 = r3RuntimeBindingDigest(binding);
  const goalDigest = goalContractDigest(goal);
  const prior = previousCaptureAdmission === null ? null : checkedPriorCapture(
    previousCaptureAdmission,
    {
      goal,
      runtimeBindingSha256: bindingSha256,
      runtimeExpiresAtMs: binding.expiresAtMs,
      sessionNonceSha256: binding.sessionNonceSha256,
    },
  );
  const source = cloneCanonical(value, 'capture attestation');
  exactKeys(source, [
    'browserAuthority', 'candidateOnly', 'captureClass', 'captureEvidenceSha256',
    'captureSequence', 'capturedAtMs', 'credentialValueExposed', 'expiresAtMs',
    'grantsAuthority', 'harPersisted', 'observation', 'previousCaptureSha256',
    'privateValueExposed', 'rawAccessibilityTreePersisted', 'rawDomPersisted',
    'runtimeBindingSha256', 'schema', 'screenshotPersisted', 'sessionNonceSha256',
    'sessionStateImported', 'sourceEvidenceSha256', 'storageStateRead',
    'tracePersisted',
  ], 'capture attestation');
  if (source.schema !== R3_CAPTURE_ATTESTATION_SCHEMA) {
    fail('r3_capture_schema_unsupported', 'capture attestation schema is unsupported');
  }
  const captureKind = captureClass(source.captureClass, 'captureClass');
  if (source.runtimeBindingSha256 !== bindingSha256
    || source.sessionNonceSha256 !== binding.sessionNonceSha256) {
    fail('r3_capture_binding_mismatch', 'capture is detached from the admitted runtime session');
  }
  const captureSequence = integer(
    source.captureSequence, 'captureSequence', 0, R3_CAPTURE_LIMITS.maximumCaptureSequence,
  );
  if (captureSequence > goal.maximumTurns * 2) {
    fail('r3_capture_bound_invalid',
      'capture sequence exceeds the GoalContract turn-derived event bound');
  }
  const previousSha256 = digest(
    source.previousCaptureSha256, 'previousCaptureSha256', { nullable: true },
  );
  if (prior === null) {
    if (captureSequence !== 0 || previousSha256 !== null
      || captureKind !== 'state_observation') {
      fail('r3_capture_sequence_invalid',
        'first capture must start the state-observation chain at sequence zero');
    }
  } else if (captureSequence !== prior.captureSequence + 1
    || previousSha256 !== r3CaptureAdmissionDigest(prior)) {
    fail('r3_capture_sequence_invalid', 'capture sequence or parent digest is not contiguous');
  }
  const capturedAtMs = integer(source.capturedAtMs, 'capturedAtMs', 0, Number.MAX_SAFE_INTEGER);
  const expiresAtMs = integer(source.expiresAtMs, 'expiresAtMs', 1, Number.MAX_SAFE_INTEGER);
  if (capturedAtMs > now || expiresAtMs <= now || expiresAtMs <= capturedAtMs
    || expiresAtMs - capturedAtMs > R3_CAPTURE_LIMITS.maximumCaptureTtlMs
    || expiresAtMs > binding.expiresAtMs) {
    fail('r3_capture_expiry_invalid', 'capture is future-dated, expired, or exceeds its binding');
  }
  if (prior !== null && capturedAtMs <= prior.capturedAtMs) {
    fail('r3_capture_sequence_invalid', 'capture time must advance along the digest chain');
  }
  if (prior !== null && source.observation?.schema !== prior.observation.schema) {
    fail('r3_capture_schema_mismatch', 'a capture chain cannot change its observation evidence model');
  }
  const sourceEvidenceSha256 = digest(source.sourceEvidenceSha256, 'sourceEvidenceSha256');
  const expectedSourceEvidenceSha256 = r3ObservationSourceDigest({
    observation: source.observation,
    runtimeBindingSha256: bindingSha256,
    sessionNonceSha256: binding.sessionNonceSha256,
  });
  if (source.observation?.sourceProvenanceSha256 !== sourceEvidenceSha256
    || sourceEvidenceSha256 !== expectedSourceEvidenceSha256) {
    fail('r3_capture_provenance_invalid',
      'rendered observation is detached from the capture evidence commitment');
  }
  const renderedObservationSha256 = renderedStateObservationDigest(source.observation);
  const captureEvidenceSha256 = digest(source.captureEvidenceSha256, 'captureEvidenceSha256');
  const expectedCaptureEvidenceSha256 = r3CaptureEventEvidenceDigest({
    runtimeBindingSha256: bindingSha256,
    sessionNonceSha256: binding.sessionNonceSha256,
    captureClass: captureKind,
    captureSequence,
    previousCaptureSha256: previousSha256,
    capturedAtMs,
    expiresAtMs,
    sourceEvidenceSha256,
    renderedObservationSha256,
  });
  if (captureEvidenceSha256 !== expectedCaptureEvidenceSha256
    || (prior !== null && captureEvidenceSha256 === prior.captureEvidenceSha256)) {
    fail('r3_capture_provenance_invalid',
      'capture event evidence is detached from its runtime, chain, time, or observation');
  }
  const graph = buildNoAuthReadContextGraph({ goalContract: goal, observation: source.observation });
  const targetOriginSha256 = renderedOriginSha256(binding.targetOrigin);
  if (goal.exactStartApplication.originSha256 !== targetOriginSha256
    || goal.originTransitionPolicy.mode !== 'same_origin_only'
    || goal.originTransitionPolicy.startOriginSha256 !== targetOriginSha256
    || goal.originTransitionPolicy.allowedOriginSha256.length !== 1
    || goal.originTransitionPolicy.allowedOriginSha256[0] !== targetOriginSha256) {
    fail('r3_capture_goal_target_mismatch',
      'R3 runtime target must be the exact sole origin of the GoalContract');
  }
  if (graph.contexts.some(context => context.exactOriginSha256 !== targetOriginSha256)
    || graph.contexts.some(context => context.accountScopeSha256 !== null)) {
    fail('r3_capture_target_mismatch',
      'capture contains a non-target origin or an account-scoped context');
  }
  if (prior !== null && captureKind === 'pre_dispatch_revalidation') {
    if (prior.captureClass !== 'state_observation'
      || graph.observationEpoch !== prior.observationEpoch
      || graph.viewGeneration !== prior.viewGeneration
      || sourceEvidenceSha256 !== prior.sourceEvidenceSha256
      || renderedObservationSha256 !== prior.renderedObservationSha256
      || contextGraphDigest(graph, { goalContract: goal }) !== prior.contextGraphSha256) {
      fail('r3_capture_revalidation_mismatch',
        'pre-dispatch revalidation must freshly attest the identical admitted R1 state');
    }
  } else if (prior !== null
    && (prior.captureClass !== 'pre_dispatch_revalidation'
      || graph.observationEpoch <= prior.observationEpoch
      || graph.viewGeneration < prior.viewGeneration)) {
    fail('r3_capture_sequence_invalid',
      'a post-dispatch state must follow revalidation, advance epoch, and not regress view');
  }
  const forbiddenTruths = [
    source.credentialValueExposed, source.privateValueExposed, source.harPersisted,
    source.rawAccessibilityTreePersisted, source.rawDomPersisted, source.screenshotPersisted,
    source.sessionStateImported, source.storageStateRead, source.tracePersisted,
    source.grantsAuthority, source.browserAuthority,
  ];
  if (forbiddenTruths.some(item => item !== false) || source.candidateOnly !== true) {
    fail('r3_capture_boundary_invalid',
      'capture crossed a private, persisted, imported-session, or authority boundary');
  }
  const observation = deepFrozen(cloneCanonical(source.observation, 'rendered observation'));
  return deepFrozen({
    schema: R3_CAPTURE_ADMISSION_SCHEMA,
    runtimeBindingSha256: bindingSha256,
    sessionNonceSha256: binding.sessionNonceSha256,
    goalContractDigest: goalDigest,
    captureClass: captureKind,
    captureEvidenceSha256,
    captureSequence,
    previousCaptureSha256: previousSha256,
    capturedAtMs,
    expiresAtMs,
    sourceEvidenceSha256,
    renderedObservationSha256,
    contextGraphSha256: contextGraphDigest(graph, { goalContract: goal }),
    observationEpoch: graph.observationEpoch,
    viewGeneration: graph.viewGeneration,
    observation,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function admitR3Teardown(value, {
  expectedPins,
  goalContract,
  lastCaptureAdmission,
  nowMs,
  runtimeBinding,
} = {}) {
  const now = checkedNow(nowMs);
  const goal = checkedNoAuthReadGoal(goalContract);
  const binding = admitR3RuntimeBinding(runtimeBinding, {
    expectedPins, goalContract: goal, nowMs: now,
  });
  const source = cloneCanonical(value, 'teardown attestation');
  exactKeys(source, [
    'browserAuthority', 'browserProcessTerminated', 'candidateOnly', 'closedAtMs',
    'contextTerminated', 'grantsAuthority', 'lastCaptureSha256',
    'networkConnectionsClosed', 'outstandingOperationCount', 'profileArtifactsRemoved',
    'rawArtifactsPersisted', 'runtimeBindingSha256', 'schema', 'sessionNonceSha256',
    'temporaryArtifactsRemoved',
  ], 'teardown attestation');
  if (source.schema !== R3_TEARDOWN_ATTESTATION_SCHEMA) {
    fail('r3_capture_schema_unsupported', 'teardown attestation schema is unsupported');
  }
  const runtimeBindingSha256 = r3RuntimeBindingDigest(binding);
  const lastCapture = checkedPriorCapture(lastCaptureAdmission, {
    goal,
    runtimeBindingSha256,
    runtimeExpiresAtMs: binding.expiresAtMs,
    sessionNonceSha256: binding.sessionNonceSha256,
  });
  const lastCaptureSha256 = r3CaptureAdmissionDigest(lastCapture);
  const closedAtMs = integer(source.closedAtMs, 'closedAtMs', 0, Number.MAX_SAFE_INTEGER);
  if (source.runtimeBindingSha256 !== runtimeBindingSha256
    || source.lastCaptureSha256 !== lastCaptureSha256
    || source.sessionNonceSha256 !== binding.sessionNonceSha256) {
    fail('r3_capture_binding_mismatch', 'teardown is detached from the runtime capture chain');
  }
  if (closedAtMs < lastCapture.capturedAtMs || closedAtMs > now) {
    fail('r3_capture_expiry_invalid', 'teardown time is invalid for the capture chain');
  }
  if (source.browserProcessTerminated !== true || source.contextTerminated !== true
    || source.networkConnectionsClosed !== true || source.profileArtifactsRemoved !== true
    || source.temporaryArtifactsRemoved !== true || source.rawArtifactsPersisted !== false
    || source.outstandingOperationCount !== 0 || source.grantsAuthority !== false
    || source.browserAuthority !== false || source.candidateOnly !== true) {
    fail('r3_capture_teardown_unproved', 'teardown did not close every declared R3 resource');
  }
  const admission = {
    schema: R3_TEARDOWN_ADMISSION_SCHEMA,
    runtimeBindingSha256,
    sessionNonceSha256: binding.sessionNonceSha256,
    lastCaptureSha256,
    closedAtMs,
    terminalClass: 'clean_teardown',
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  };
  return deepFrozen({
    ...admission,
    teardownSha256: domainDigest('APC-NO-AUTH-READ-R3-TEARDOWN-ADMISSION-V1', admission),
  });
}
