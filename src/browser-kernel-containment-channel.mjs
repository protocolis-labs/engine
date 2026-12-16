import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  browserKernelGuestContainmentAttestationDigest,
  createBrowserKernelGuestContainmentAttestation,
  validateBrowserKernelGuestContainmentAttestation,
} from './browser-kernel-guest-containment.mjs';
import { validateBrowserKernelPlaywrightLaunchOptions } from './browser-kernel-playwright-runtime.mjs';
import { BROWSER_KERNEL_GUARDIAN_SHIM_PATH, validateBrowserKernelGuardianLaunchCandidate } from './browser-kernel-guardian-launch-identity.mjs';
import {
  validateBrowserKernelGuardianContainmentCandidate,
  validateBrowserKernelGuardianContainmentPhase,
} from './browser-kernel-guardian-containment-phase.mjs';
import {
  validateBrowserKernelGuardianContextAdmissionCandidate,
} from './browser-kernel-guardian-context-admission-contract.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const REQUEST_SCHEMA = 'apc-browser-kernel-containment-request.v1';
const RESPONSE_SCHEMA = 'apc-browser-kernel-containment-response.v1';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_FRAME_BYTES = 16 * 1_024;
const OPERATIONS = new Set([
  'prelaunch', 'postlaunch', 'guest_teardown',
  'guardian_prelaunch', 'guardian_postlaunch', 'guardian_context_admission', 'guardian_teardown',
]);
const GUARDIAN_OPERATIONS = new Set([
  'guardian_prelaunch', 'guardian_postlaunch', 'guardian_context_admission', 'guardian_teardown',
]);
const GUARDIAN_STAGES = Object.freeze([
  'guardian_prelaunch', 'guardian_postlaunch',
  // The one operation carries three separately validated, ordered candidates.
  // Keeping it on the original reverse service avoids a caller-selectable port.
  'bind', 'context_open', 'context_publish', 'guardian_teardown',
]);
const GUARDIAN_PHASE_TUPLE_KEYS = Object.freeze([
  'schema', 'targetId', 'leaseId', 'targetBindingSha256', 'planSha256',
  'processTreeSha256', 'rootIdentitySha256', 'rootCensusSha256',
  'rootObservationSha256', 'hostObservationSha256', 'candidateOnly',
  'grantsAuthority', 'outerBindingRequired',
]);

export class BrowserKernelContainmentChannelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelContainmentChannelError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelContainmentChannelError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_containment_channel_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_containment_channel_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_containment_channel_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function sha256Canonical(value) {
  return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}

function isGuardianOperation(operation) {
  return GUARDIAN_OPERATIONS.has(operation);
}

function guardianStage(operation) {
  if (!isGuardianOperation(operation)) {
    fail('browser_kernel_containment_channel_shape_invalid', 'guardian operation is invalid');
  }
  return operation === 'guardian_teardown' ? 'guest_teardown' : operation.slice('guardian_'.length);
}

function guardianRequestStage(operation, candidate) {
  return operation === 'guardian_context_admission' ? candidate.stage : operation;
}

function guardianOperationMatchesStage(operation, candidate, stageIndex) {
  const expected = GUARDIAN_STAGES[stageIndex];
  if (expected === undefined) return false;
  if (['bind', 'context_open', 'context_publish'].includes(expected)) {
    // Cleanup can interrupt any admitted postlaunch stage, including a local
    // restore/setup failure between reverse checks. It remains bound to the
    // original root tuple and permanently ends this channel's operation lane.
    return operation === 'guardian_teardown'
      || operation === 'guardian_context_admission' && candidate.stage === expected;
  }
  return operation === expected;
}

function isGuardianContextAdmission(operation) {
  return operation === 'guardian_context_admission';
}

function guardianPhase(operation) {
  return operation === 'guardian_postlaunch' ? 'root_observed_unbound' : 'root_settled_unbound';
}

function guardianPhaseTuple(value) {
  return Object.freeze(Object.fromEntries(GUARDIAN_PHASE_TUPLE_KEYS.map(key => [key, value[key]])));
}

function guardianClientInput(operation, value) {
  const snapshot = snapshotBrowserKernelPlainData(value, {
    fail,
    code: 'browser_kernel_containment_channel_shape_invalid',
    field: `${operation} candidate`,
  });
  if (isGuardianContextAdmission(operation)) {
    return validateBrowserKernelGuardianContextAdmissionCandidate(snapshot);
  }
  return exact(snapshot, operation === 'guardian_prelaunch'
    ? ['launchOptions', 'components', 'guardianLaunchIdentity', 'deadlineAtMs']
    : ['deadlineAtMs'], `${operation} candidate`);
}

function guardianCandidateFor(operation, value, deadlineAtMs, { leaseId }) {
  if (isGuardianContextAdmission(operation)) {
    const candidate = validateBrowserKernelGuardianContextAdmissionCandidate(value);
    if (candidate.binding.leaseId !== leaseId || candidate.guardianPhase.leaseId !== leaseId
      || candidate.deadlineAtMs !== deadlineAtMs) {
      fail('browser_kernel_containment_channel_shape_invalid',
        'Guardian context admission is detached from its header');
    }
    return candidate;
  }
  const candidate = validateBrowserKernelGuardianContainmentCandidate(value);
  if (candidate.stage !== guardianStage(operation)
    || candidate.leaseId !== leaseId || candidate.deadlineAtMs !== deadlineAtMs) {
    fail('browser_kernel_containment_channel_shape_invalid', 'guardian candidate is detached from its header');
  }
  return candidate;
}

function guardianPhaseForCandidate(operation, phase, candidate) {
  if (phase.leaseId !== candidate.leaseId
    || phase.targetBindingSha256 !== candidate.targetBindingSha256
    || phase.planSha256 !== candidate.planSha256) {
    fail('browser_kernel_containment_channel_result_invalid', 'guardian phase is detached from its candidate');
  }
  if (phase.phase !== guardianPhase(operation)) {
    fail('browser_kernel_containment_channel_result_invalid', 'guardian phase does not match its operation');
  }
  return phase;
}

function components(value) {
  exact(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'components');
  for (const item of Object.values(value)) {
    if (typeof item !== 'string' || !SHA256.test(item)) {
      fail('browser_kernel_containment_channel_shape_invalid', 'component identity is invalid');
    }
  }
  return Object.freeze({ ...value });
}

function candidateFor(operation, value, deadlineAtMs, { leaseId, sequence, nowMs }) {
  if (isGuardianOperation(operation)) {
    return guardianCandidateFor(operation, value, deadlineAtMs, { leaseId });
  }
  if (operation === 'prelaunch') {
    const guardian = Object.hasOwn(value, 'guardianLaunchIdentity');
    exact(value, ['launchOptions', 'components', 'deadlineAtMs', ...(guardian ? ['guardianLaunchIdentity'] : [])], 'prelaunch candidate');
    if (value.deadlineAtMs !== deadlineAtMs) {
      fail('browser_kernel_containment_channel_shape_invalid', 'prelaunch deadline is detached');
    }
    const launchOptions = validateBrowserKernelPlaywrightLaunchOptions(value.launchOptions);
    const componentSet = components(value.components);
    if (!guardian && launchOptions.executablePath === BROWSER_KERNEL_GUARDIAN_SHIM_PATH) {
      fail('browser_kernel_containment_channel_shape_invalid', 'guardian launch identity was stripped');
    }
    return Object.freeze({
      launchOptions,
      components: componentSet,
      ...(guardian ? { guardianLaunchIdentity: validateBrowserKernelGuardianLaunchCandidate(value.guardianLaunchIdentity, launchOptions, componentSet) } : {}),
      deadlineAtMs,
    });
  }
  exact(value, ['attestation', 'deadlineAtMs'], `${operation} candidate`);
  if (value.deadlineAtMs !== deadlineAtMs) {
    fail('browser_kernel_containment_channel_shape_invalid', `${operation} deadline is detached`);
  }
  const attestation = validateBrowserKernelGuestContainmentAttestation(value.attestation, {
    stage: operation,
    leaseId,
    targetBindingSha256: value.attestation?.targetBindingSha256,
    planSha256: value.attestation?.planSha256,
    sequence,
    deadlineAtMs,
    nowMs,
  });
  return Object.freeze({ attestation, deadlineAtMs });
}

function validateRequest(value, { nowMs }) {
  exact(value, [
    'schema', 'requestId', 'leaseId', 'sequence', 'deadlineAtMs', 'operation', 'candidate',
  ], 'containment request');
  if (value.schema !== REQUEST_SCHEMA || !Number.isSafeInteger(value.sequence)
    || value.sequence < 0 || !Number.isSafeInteger(value.deadlineAtMs)
    || !OPERATIONS.has(value.operation)) {
    fail('browser_kernel_containment_channel_shape_invalid', 'containment request header is invalid');
  }
  return Object.freeze({
    schema: value.schema,
    requestId: identity(value.requestId, 'requestId'),
    leaseId: identity(value.leaseId, 'leaseId'),
    sequence: value.sequence,
    deadlineAtMs: value.deadlineAtMs,
    operation: value.operation,
    candidate: candidateFor(value.operation, value.candidate, value.deadlineAtMs, {
      leaseId: value.leaseId, sequence: value.sequence, nowMs,
    }),
  });
}

function validateResult(operation, value) {
  if (operation === 'guardian_prelaunch' || isGuardianContextAdmission(operation)) {
    if (value !== true) {
      fail('browser_kernel_containment_channel_result_invalid', 'guardian containment admission was not attested');
    }
    return true;
  }
  if (operation === 'guardian_postlaunch' || operation === 'guardian_teardown') {
    const phase = validateBrowserKernelGuardianContainmentPhase(value);
    if (phase.phase !== guardianPhase(operation)) {
      fail('browser_kernel_containment_channel_result_invalid', 'guardian phase does not match its operation');
    }
    return phase;
  }
  if (operation === 'prelaunch') {
    if (value !== true) {
      fail('browser_kernel_containment_channel_result_invalid', 'prelaunch was not attested');
    }
    return true;
  }
  const keys = operation === 'postlaunch'
    ? [
      'sandboxEnabled', 'displayServerPresent', 'debugEndpointExposed',
      'guestPostlaunchAttestationSha256',
    ]
    : [
      'browserProcessTreeGone', 'browserContextGone', 'profileDestroyed',
      'guestTeardownAttestationSha256',
    ];
  exact(value, keys, `${operation} result`);
  const digestField = operation === 'postlaunch'
    ? 'guestPostlaunchAttestationSha256' : 'guestTeardownAttestationSha256';
  digest(value[digestField], digestField);
  if (Object.entries(value).some(([key, item]) => key !== digestField && typeof item !== 'boolean')) {
    fail('browser_kernel_containment_channel_result_invalid', 'containment result is invalid');
  }
  return Object.freeze({ ...value });
}

function validatePortResult(operation, value) {
  if (operation === 'guardian_prelaunch' || isGuardianContextAdmission(operation)) return validateResult(operation, value);
  if (operation === 'guardian_postlaunch' || operation === 'guardian_teardown') {
    return validateResult(operation, value);
  }
  if (operation === 'prelaunch') return validateResult(operation, value);
  const keys = operation === 'postlaunch'
    ? ['sandboxEnabled', 'displayServerPresent', 'debugEndpointExposed']
    : ['browserProcessTreeGone', 'browserContextGone', 'profileDestroyed'];
  exact(value, keys, `${operation} verifier result`);
  if (Object.values(value).some(item => typeof item !== 'boolean')) {
    fail('browser_kernel_containment_channel_result_invalid', 'containment verifier result is invalid');
  }
  return Object.freeze({ ...value });
}

function validateResponse(value, request) {
  exact(value, ['schema', 'requestId', 'status', 'result'], 'containment response');
  if (value.schema !== RESPONSE_SCHEMA || value.requestId !== request.requestId
    || !['ok', 'refused'].includes(value.status)
    || value.status === 'refused' && value.result !== null
    || value.status === 'ok' && value.result === null) {
    fail('browser_kernel_containment_channel_frame_invalid', 'containment response is detached or invalid');
  }
  if (value.status === 'ok') validateResult(request.operation, value.result);
  return value;
}

function encode(value) {
  const body = Buffer.from(canonicalJson(value), 'utf8');
  if (body.length > MAX_FRAME_BYTES) {
    fail('browser_kernel_containment_channel_frame_invalid', 'containment frame exceeds its bound');
  }
  const frame = Buffer.allocUnsafe(body.length + 4);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  return frame;
}

function decode(frame) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame ?? []);
  if (bytes.length < 5 || bytes.length > MAX_FRAME_BYTES + 4
    || bytes.readUInt32BE(0) !== bytes.length - 4) {
    fail('browser_kernel_containment_channel_frame_invalid', 'containment frame is invalid');
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
    const parsed = JSON.parse(text);
    if (canonicalJson(parsed) !== text) throw new Error('noncanonical');
    return parsed;
  } catch {
    fail('browser_kernel_containment_channel_frame_invalid', 'containment frame is not canonical JSON');
  }
}

/** APC-side endpoint. It owns the verifier; the target receives only a verdict. */
export class BrowserKernelContainmentChannelServer {
  #clock;
  #leaseId;
  #nextSequence = 0;
  #port;
  #guardianLane = null;
  #guardianStage = 0;
  #guardianRetired = false;
  #guardianInFlight = false;
  #guardianPostlaunchTupleSha256 = null;

  constructor({ leaseId, port, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    exact(port, ['verifyPrelaunch', 'verifyPostlaunch', 'verifyGuestTeardown'], 'containment port');
    if (typeof clock !== 'function'
      || Object.values(port).some(method => typeof method !== 'function')) {
      fail('browser_kernel_containment_channel_configuration_invalid', 'server configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#port = port;
    this.#clock = clock;
  }

  async handleFrame(frame) {
    let request;
    let guardianFrame = this.#guardianLane === 'guardian';
    try {
      const decoded = decode(frame);
      guardianFrame ||= isGuardianOperation(decoded?.operation);
      request = validateRequest(decoded, { nowMs: this.#clock() });
      const guardian = isGuardianOperation(request.operation);
      const requestNow = this.#clock();
      if (request.leaseId !== this.#leaseId || request.sequence !== this.#nextSequence) {
        fail('browser_kernel_containment_channel_not_current', 'containment request is stale or detached');
      }
      // The sender reserved this position before transport. Consume an exact
      // Guardian lease/sequence even when transit has expired its deadline;
      // this grants no execution authority, but keeps matching teardown in
      // sequence after an admission refusal.
      if (guardian) this.#nextSequence += 1;
      if (request.deadlineAtMs <= requestNow
        || guardian && !Number.isSafeInteger(requestNow)) {
        fail('browser_kernel_containment_channel_not_current', 'containment request is stale or detached');
      }
      if (this.#guardianLane === null) this.#guardianLane = guardian ? 'guardian' : 'generic';
      if (this.#guardianLane !== (guardian ? 'guardian' : 'generic')) {
        if (this.#guardianLane === 'guardian' || guardian) this.#guardianRetired = true;
        fail('browser_kernel_containment_channel_not_current', 'containment lanes may not be mixed');
      }
      if (guardian && (this.#guardianRetired
        || this.#guardianInFlight
        || !guardianOperationMatchesStage(request.operation, request.candidate, this.#guardianStage))) {
        this.#guardianRetired = true;
        fail('browser_kernel_containment_channel_not_current', 'guardian containment stage is retired or replayed');
      }
      if (!guardian) this.#nextSequence += 1;
      if (guardian) this.#guardianStage = request.operation === 'guardian_teardown'
        ? GUARDIAN_STAGES.length : this.#guardianStage + 1;
      const guardianStageIndex = this.#guardianStage;
      if (guardian) this.#guardianInFlight = true;
      const method = request.operation === 'prelaunch' ? 'verifyPrelaunch'
        : request.operation === 'postlaunch' ? 'verifyPostlaunch'
          : request.operation === 'guest_teardown' ? 'verifyGuestTeardown'
            : request.operation === 'guardian_prelaunch' ? 'verifyPrelaunch'
              : request.operation === 'guardian_postlaunch' ? 'verifyPostlaunch'
                : request.operation === 'guardian_context_admission' ? 'verifyPostlaunch'
                : 'verifyGuestTeardown';
      let verified;
      try {
        verified = validatePortResult(
          request.operation, await this.#port[method](request.candidate),
        );
        const settledNow = guardian ? this.#clock() : null;
        if (guardian && (this.#guardianRetired || !this.#guardianInFlight
          || this.#guardianLane !== 'guardian' || this.#guardianStage !== guardianStageIndex
          || !Number.isSafeInteger(settledNow) || request.deadlineAtMs <= settledNow)) {
          fail('browser_kernel_containment_channel_not_current', 'guardian containment result is no longer current');
        }
        if (guardian && verified !== true) {
          guardianPhaseForCandidate(request.operation, verified, request.candidate);
          const tupleSha256 = sha256Canonical(guardianPhaseTuple(verified));
          if (request.operation === 'guardian_postlaunch') {
            this.#guardianPostlaunchTupleSha256 = tupleSha256;
          } else if (this.#guardianPostlaunchTupleSha256 !== tupleSha256) {
            fail('browser_kernel_containment_channel_result_invalid', 'guardian teardown lacks postlaunch lineage');
          }
        }
        if (guardian) return encode({
          schema: RESPONSE_SCHEMA, requestId: request.requestId, status: 'ok', result: verified,
        });
      } finally {
        if (guardian) this.#guardianInFlight = false;
      }
      const digestField = request.operation === 'postlaunch'
        ? 'guestPostlaunchAttestationSha256' : 'guestTeardownAttestationSha256';
      const result = request.operation === 'prelaunch' ? verified : validateResult(
        request.operation,
        {
          ...verified,
          [digestField]: browserKernelGuestContainmentAttestationDigest(
            request.candidate.attestation,
          ),
        },
      );
      return encode({
        schema: RESPONSE_SCHEMA, requestId: request.requestId, status: 'ok', result,
      });
    } catch {
      if (request && isGuardianContextAdmission(request.operation)
        && this.#guardianLane === 'guardian' && this.#guardianPostlaunchTupleSha256 !== null) {
        // Admission is independently retired, but cleanup remains able to
        // settle the original observed root phase on this same connection.
        this.#guardianStage = GUARDIAN_STAGES.indexOf('guardian_teardown');
        this.#guardianInFlight = false;
      } else if (guardianFrame || request && isGuardianOperation(request.operation)) this.#guardianRetired = true;
      if (request) return encode({
        schema: RESPONSE_SCHEMA, requestId: request.requestId, status: 'refused', result: null,
      });
      throw new BrowserKernelContainmentChannelError(
        'browser_kernel_containment_channel_frame_invalid',
        'containment request frame is invalid',
      );
    }
  }
}

/** Target-side port installed into BrowserKernelPlaywrightRuntime. */
export class BrowserKernelContainmentChannelClient {
  #clock;
  #components;
  #exchange;
  #leaseId;
  #nextSequence = 0;
  #planSha256;
  #targetBindingSha256;
  #guardianLane = null;
  #guardianStage = 0;
  #guardianRetired = false;
  #guardianInFlight = false;
  #guardianPostlaunchTupleSha256 = null;

  constructor({
    leaseId, targetBindingSha256, planSha256, components: componentValue,
    exchange, clock = Date.now,
  } = {}) {
    identity(leaseId, 'leaseId');
    digest(targetBindingSha256, 'targetBindingSha256');
    digest(planSha256, 'planSha256');
    if (typeof exchange !== 'function' || typeof clock !== 'function') {
      fail('browser_kernel_containment_channel_configuration_invalid', 'client configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#targetBindingSha256 = targetBindingSha256;
    this.#planSha256 = planSha256;
    this.#components = components(componentValue);
    this.#exchange = exchange;
    this.#clock = clock;
  }

  async #call(operation, candidate) {
    const guardian = isGuardianOperation(operation);
    if (this.#guardianLane === 'guardian' && !guardian) {
      this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_not_current', 'containment lanes may not be mixed');
    }
    let input = candidate;
    if (guardian) {
      try {
        input = guardianClientInput(operation, candidate);
      } catch (error) {
        this.#guardianRetired = true;
        throw error;
      }
    }
    let now;
    try {
      now = this.#clock();
    } catch (error) {
      if (guardian || this.#guardianLane === 'guardian') this.#guardianRetired = true;
      throw error;
    }
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(input?.deadlineAtMs)
      || input.deadlineAtMs <= now) {
      if (guardian) this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_not_current', 'containment deadline is invalid');
    }
    if (this.#guardianLane === null) this.#guardianLane = guardian ? 'guardian' : 'generic';
    if (this.#guardianLane !== (guardian ? 'guardian' : 'generic')) {
      if (this.#guardianLane === 'guardian' || guardian) this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_not_current', 'containment lanes may not be mixed');
    }
    if (guardian && (this.#guardianRetired
      || this.#guardianInFlight
      || !guardianOperationMatchesStage(operation, input, this.#guardianStage))) {
      this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_not_current', 'guardian containment stage is retired or replayed');
    }
    let wireCandidate;
    if (guardian) {
      try {
        if (operation === 'guardian_prelaunch') {
          if (canonicalJson(components(input.components)) !== canonicalJson(this.#components)) {
            fail('browser_kernel_containment_channel_shape_invalid', 'guardian prelaunch components are detached');
          }
          wireCandidate = Object.freeze({
            schema: 'apc-browser-kernel-guardian-containment-candidate.v1',
            stage: guardianStage(operation), leaseId: this.#leaseId,
            targetBindingSha256: this.#targetBindingSha256, planSha256: this.#planSha256,
            deadlineAtMs: input.deadlineAtMs, launchOptions: input.launchOptions,
            components: this.#components, guardianLaunchIdentity: input.guardianLaunchIdentity,
          });
        } else if (isGuardianContextAdmission(operation)) {
          wireCandidate = input;
        } else {
          wireCandidate = Object.freeze({
            schema: 'apc-browser-kernel-guardian-containment-candidate.v1',
            stage: guardianStage(operation), leaseId: this.#leaseId,
            targetBindingSha256: this.#targetBindingSha256, planSha256: this.#planSha256,
            deadlineAtMs: input.deadlineAtMs,
          });
        }
      } catch (error) {
        this.#guardianRetired = true;
        throw error;
      }
    } else if (operation === 'prelaunch') {
      exact(candidate, ['launchOptions', 'components', 'deadlineAtMs',
        ...(Object.hasOwn(candidate, 'guardianLaunchIdentity') ? ['guardianLaunchIdentity'] : [])], 'prelaunch candidate');
      if (canonicalJson(components(candidate.components)) !== canonicalJson(this.#components)) {
        fail('browser_kernel_containment_channel_shape_invalid', 'prelaunch components are detached');
      }
      wireCandidate = candidate;
    } else {
      exact(candidate, ['evidence', 'deadlineAtMs'], `${operation} guest evidence`);
      wireCandidate = Object.freeze({
        attestation: createBrowserKernelGuestContainmentAttestation({
          leaseId: this.#leaseId,
          targetBindingSha256: this.#targetBindingSha256,
          planSha256: this.#planSha256,
          sequence: this.#nextSequence,
          components: this.#components,
          facts: candidate.evidence,
        }),
        deadlineAtMs: candidate.deadlineAtMs,
      });
    }
    let request;
    try {
      request = validateRequest({
        schema: REQUEST_SCHEMA,
        requestId: randomUUID(),
        leaseId: this.#leaseId,
        sequence: this.#nextSequence,
        deadlineAtMs: input.deadlineAtMs,
        operation,
        candidate: wireCandidate,
      }, { nowMs: now });
    } catch (error) {
      if (isGuardianContextAdmission(operation) && this.#guardianPostlaunchTupleSha256 !== null) {
        this.#guardianStage = GUARDIAN_STAGES.indexOf('guardian_teardown');
      } else if (guardian) this.#guardianRetired = true;
      throw error;
    }
    this.#nextSequence += 1;
    if (guardian) this.#guardianStage = operation === 'guardian_teardown'
      ? GUARDIAN_STAGES.length : this.#guardianStage + 1;
    const guardianStageIndex = this.#guardianStage;
    if (guardian) this.#guardianInFlight = true;
    let result;
    try {
      const response = validateResponse(decode(await this.#exchange(encode(request))), request);
      const settledNow = guardian ? this.#clock() : null;
      if (guardian && (this.#guardianRetired || !this.#guardianInFlight
        || this.#guardianLane !== 'guardian' || this.#guardianStage !== guardianStageIndex
        || !Number.isSafeInteger(settledNow) || request.deadlineAtMs <= settledNow)) {
        fail('browser_kernel_containment_channel_not_current', 'guardian containment result is no longer current');
      }
      if (response.status !== 'ok') {
        fail('browser_kernel_containment_channel_refused', 'APC refused containment attestation');
      }
      result = validateResult(operation, response.result);
    } catch (error) {
      if (isGuardianContextAdmission(operation) && this.#guardianPostlaunchTupleSha256 !== null) {
        // A rejected admission consumes only the admission path.  It must not
        // suppress the original matching teardown phase.
        this.#guardianStage = GUARDIAN_STAGES.indexOf('guardian_teardown');
      } else if (guardian) this.#guardianRetired = true;
      throw error;
    } finally {
      if (guardian) this.#guardianInFlight = false;
    }
    if (guardian && result !== true) {
      if (result.leaseId !== this.#leaseId
        || result.targetBindingSha256 !== this.#targetBindingSha256
        || result.planSha256 !== this.#planSha256) {
        this.#guardianRetired = true;
        fail('browser_kernel_containment_channel_result_invalid', 'guardian phase is detached from this target');
      }
      const tupleSha256 = sha256Canonical(guardianPhaseTuple(result));
      if (operation === 'guardian_postlaunch') {
        this.#guardianPostlaunchTupleSha256 = tupleSha256;
      } else if (this.#guardianPostlaunchTupleSha256 !== tupleSha256) {
        this.#guardianRetired = true;
        fail('browser_kernel_containment_channel_result_invalid', 'guardian teardown lacks postlaunch lineage');
      }
    }
    if (!guardian && operation !== 'prelaunch') {
      const digestField = operation === 'postlaunch'
        ? 'guestPostlaunchAttestationSha256' : 'guestTeardownAttestationSha256';
      if (result[digestField]
        !== browserKernelGuestContainmentAttestationDigest(request.candidate.attestation)) {
        fail('browser_kernel_containment_channel_result_invalid', 'guest attestation digest is detached');
      }
    }
    return result;
  }

  verifyPrelaunch(candidate) { return this.#call('prelaunch', candidate); }
  verifyPostlaunch(candidate) { return this.#call('postlaunch', candidate); }
  verifyGuestTeardown(candidate) { return this.#call('guest_teardown', candidate); }
  verifyGuardianPrelaunch(candidate) {
    if (arguments.length !== 1) {
      this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_shape_invalid', 'guardian prelaunch requires exactly one candidate');
    }
    return this.#call('guardian_prelaunch', candidate);
  }

  observeGuardianPostlaunch(candidate) {
    if (arguments.length !== 1) {
      this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_shape_invalid', 'guardian postlaunch requires exactly one candidate');
    }
    return this.#call('guardian_postlaunch', candidate);
  }

  verifyGuardianContextAdmission(candidate) {
    if (arguments.length !== 1) {
      this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_shape_invalid',
        'Guardian context admission requires exactly one candidate');
    }
    return this.#call('guardian_context_admission', candidate);
  }

  observeGuardianTeardown(candidate) {
    if (arguments.length !== 1) {
      this.#guardianRetired = true;
      fail('browser_kernel_containment_channel_shape_invalid', 'guardian teardown requires exactly one candidate');
    }
    return this.#call('guardian_teardown', candidate);
  }
}

export function browserKernelContainmentChannelVersion() {
  return 'b3-browser-kernel-containment-channel-v1';
}
