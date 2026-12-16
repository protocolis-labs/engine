import {
  BROWSER_KERNEL_LIMITS,
  createBrowserKernelRequest,
  decodeBrowserKernelResponseFrame,
  encodeBrowserKernelRequestFrame,
} from './browser-kernel-protocol.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateBrowserKernelGuardianWorkerResult } from './browser-kernel-guardian-worker-result.mjs';
import {
  validateBrowserKernelGuardianContextBinding,
} from './browser-kernel-guardian-context-admission-contract.mjs';

// This is deliberately module-private.  Possession of a client object is not
// sufficient to make its observed Guardian phase bindable.
const GUARDIAN_CLIENT_BINDERS = new WeakMap();

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const REDACTED_TRANSPORT_CAUSES = new Set([
  'browser_kernel_frame_invalid',
  'browser_kernel_observation_bridge_exchange_invalid',
  'browser_kernel_observation_bridge_witness_invalid',
  'browser_kernel_private_multiplex_closed',
  'browser_kernel_private_multiplex_frame_invalid',
  'browser_kernel_private_multiplex_remote_refused',
  'browser_kernel_private_multiplex_response_detached',
  'browser_kernel_private_multiplex_timeout',
  'browser_kernel_private_multiplex_transport_failed',
  'browser_kernel_private_transport_timeout',
  'browser_kernel_response_invalid',
  'browser_kernel_witness_destroyed',
  'browser_kernel_witness_document_absent',
  'browser_kernel_witness_document_expired',
  'browser_kernel_witness_document_generation_mismatch',
  'browser_kernel_witness_document_invalid',
  'browser_kernel_witness_document_lease_invalid',
  'browser_kernel_witness_document_origin_mismatch',
  'browser_kernel_witness_observation_binding_invalid',
  'browser_kernel_witness_observation_binding_replayed',
  'browser_kernel_witness_shape_invalid',
  'browser_kernel_witness_unverified',
]);
const REDACTED_ERROR_NAME_CAUSES = new Map([
  ['Error', 'browser_kernel_private_transport_io_error'],
  ['RangeError', 'browser_kernel_private_transport_range_error'],
  ['TypeError', 'browser_kernel_private_transport_type_error'],
]);

export class BrowserKernelPrivateClientError extends Error {
  constructor(code, message, { status = null, stateClass = null } = {}) {
    super(message);
    this.name = 'BrowserKernelPrivateClientError';
    this.code = code;
    this.status = status;
    this.stateClass = stateClass;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateClientError(code, message);
}

function exactObject(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_private_client_configuration_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_private_client_configuration_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function checkedFunction(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_private_client_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function freezeData(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freezeData(child);
    Object.freeze(value);
  }
  return value;
}

function components(value) {
  exactObject(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'components');
  for (const [key, item] of Object.entries(value)) digest(item, `components.${key}`);
  return Object.freeze({ ...value });
}

function authority(value) {
  exactObject(value, [
    'policySha256', 'allowedOriginGraphSha256', 'intentSha256',
    'authorityLeaseSha256', 'journalAttemptSha256',
  ], 'authority');
  for (const [key, item] of Object.entries(value)) digest(item, `authority.${key}`);
  return Object.freeze({ ...value });
}

/**
 * APC-side typed client for one private Browser Kernel worker.
 *
 * There is intentionally no generic `evaluate`, selector, script, DOM, CDP,
 * Playwright, cookie, trace, or storage API. The client only materializes the
 * closed APC worker operations and always validates the response against the
 * exact request that produced it.
 */
export class BrowserKernelPrivateClient {
  #attested = false;
  #authority = null;
  #clock;
  #components;
  #destroyed = false;
  #executionDeadlineAtMs;
  #exchange;
  #guardianDestroying = false;
  #guardianBindingPending = false;
  #guardianAdmissionFailed = false;
  #guardianBound = false;
  #guardianObservation = null;
  #leaseId = null;
  #nextSequence = 0;
  #onValidatedExchange;

  constructor({ expectedComponents, exchange, onValidatedExchange = () => true,
    clock = Date.now, executionDeadlineAtMs = null } = {}) {
    this.#components = components(expectedComponents);
    this.#exchange = checkedFunction(exchange, 'exchange');
    this.#onValidatedExchange = checkedFunction(onValidatedExchange, 'onValidatedExchange');
    this.#clock = checkedFunction(clock, 'clock');
    if (executionDeadlineAtMs !== null && (!Number.isSafeInteger(executionDeadlineAtMs)
      || executionDeadlineAtMs < 1)) {
      fail('browser_kernel_private_client_configuration_invalid',
        'fixed execution deadline is invalid');
    }
    // This is a retained, source-owned upper bound.  Deliberately do not
    // consult the caller clock here: construction must remain inert, including
    // when a valid R3 context has already expired before its client is opened.
    this.#executionDeadlineAtMs = executionDeadlineAtMs;
    GUARDIAN_CLIENT_BINDERS.set(this, (admission, privateFlow, options) =>
      this.#bindGuardian(admission, privateFlow, options));
  }

  get nextSequence() {
    return this.#nextSequence;
  }

  async #call(operation, payload, { timeoutMs, unbound = false } = {}) {
    if (this.#destroyed) fail('browser_kernel_private_client_closed', 'worker client is closed');
    if (this.#guardianAdmissionFailed && operation !== 'worker.destroy') {
      fail('browser_kernel_private_client_phase_invalid',
        'Guardian admission failed; only matching root cleanup remains available');
    }
    const now = this.#clock();
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
      fail('browser_kernel_private_client_configuration_invalid', 'request deadline is invalid');
    }
    const cleanup = operation === 'context.close' || operation === 'worker.destroy';
    const requestedDeadlineAtMs = now + timeoutMs;
    const deadlineAtMs = cleanup || this.#executionDeadlineAtMs === null
      ? requestedDeadlineAtMs
      : Math.min(requestedDeadlineAtMs, this.#executionDeadlineAtMs);
    if (!Number.isSafeInteger(deadlineAtMs)) {
      fail('browser_kernel_private_client_configuration_invalid', 'request deadline is invalid');
    }
    if (!cleanup && deadlineAtMs <= now) {
      fail('browser_kernel_private_client_execution_expired',
        'the retained execution deadline has expired before the request could be sent');
    }
    const requestLifetimeMs = deadlineAtMs - now;
    // Retain the same owned request across send, response correlation and the
    // validated-exchange hook, even if a caller later mutates its payload.
    const ownedPayload = JSON.parse(canonicalJson(payload, {
      maxBytes: BROWSER_KERNEL_LIMITS.maxFrameBytes, maxDepth: 12, maxNodes: 4096,
    }));
    const request = freezeData(createBrowserKernelRequest({
      leaseId: unbound ? null : this.#leaseId,
      sequence: this.#nextSequence,
      operation,
      deadlineAtMs,
      authority: unbound ? null : this.#authority,
      payload: ownedPayload,
    }));
    this.#nextSequence += 1;
    let response;
    let timer;
    try {
      const responseFrame = await Promise.race([
        Promise.resolve(this.#exchange(encodeBrowserKernelRequestFrame(request))),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new BrowserKernelPrivateClientError(
            'browser_kernel_private_transport_timeout',
            'the private Browser Kernel request exceeded its deadline',
            { status: 'fatal', stateClass: 'unknown' },
          )), requestLifetimeMs);
        }),
      ]);
      response = decodeBrowserKernelResponseFrame(responseFrame, { request });
      const accepted = this.#onValidatedExchange(Object.freeze({ request, response }));
      if (accepted && typeof accepted.then === 'function' || accepted !== true) {
        throw new TypeError('validated exchange hook must accept synchronously');
      }
    } catch (error) {
      this.#destroyed = true;
      const causeCode = REDACTED_TRANSPORT_CAUSES.has(error?.code)
        ? error.code
        : REDACTED_ERROR_NAME_CAUSES.get(error?.name)
          ?? 'browser_kernel_private_transport_invalid';
      throw new BrowserKernelPrivateClientError(
        'browser_kernel_private_transport_failed',
        `the private Browser Kernel transport failed closed during ${operation} (${causeCode})`,
        { status: 'fatal', stateClass: 'unknown' },
      );
    } finally {
      clearTimeout(timer);
    }
    if (response.status !== 'ok') {
      throw new BrowserKernelPrivateClientError(
        response.error.code,
        response.error.message,
        { status: response.status, stateClass: response.error.stateClass },
      );
    }
    return response.result;
  }

  async attest({ timeoutMs = 5_000 } = {}) {
    if (this.#destroyed) fail('browser_kernel_private_client_closed', 'worker client is closed');
    if (this.#nextSequence !== 0 || this.#leaseId !== null) {
      fail('browser_kernel_private_client_phase_invalid', 'attestation must be the first request');
    }
    const result = await this.#call('worker.attest', {
      expectedWorkerImageSha256: this.#components.workerImageSha256,
      expectedBrowserBinarySha256: this.#components.browserBinarySha256,
      expectedControllerSha256: this.#components.controllerSha256,
      expectedContractSha256: this.#components.contractSha256,
    }, { timeoutMs, unbound: true });
    if (result?.schema === 'apc-browser-kernel-guardian-worker-result.v1') {
      const guardian = validateBrowserKernelGuardianWorkerResult(result);
      if (guardian.lifecycle !== 'guardian_observed_unbound'
        || canonicalJson(guardian.components) !== canonicalJson(this.#components)) {
        this.#destroyed = true;
        fail('browser_kernel_private_client_phase_invalid', 'Guardian worker observation is detached');
      }
      this.#guardianObservation = guardian;
      return guardian;
    }
    this.#attested = true;
    return result;
  }

  async bind({ leaseId, authority: authorityInput, principalBindingSha256,
    custodyGenerationSha256, authorizationLeaseSha256, timeoutMs = 5_000 } = {}) {
    if (!this.#attested || this.#nextSequence !== 1
      || typeof leaseId !== 'string' || !UUID.test(leaseId)) {
      fail('browser_kernel_private_client_phase_invalid', 'bind must follow one successful attestation');
    }
    this.#leaseId = leaseId;
    this.#authority = authority(authorityInput);
    try {
      return await this.#call('lease.bind', {
        principalBindingSha256: digest(principalBindingSha256, 'principalBindingSha256'),
        custodyGenerationSha256: digest(custodyGenerationSha256, 'custodyGenerationSha256'),
        authorizationLeaseSha256: digest(authorizationLeaseSha256, 'authorizationLeaseSha256'),
      }, { timeoutMs });
    } catch (error) {
      this.#destroyed = true;
      throw error;
    }
  }

  async #bindGuardian(admission, privateFlow, options) {
    if (this.#destroyed || this.#guardianObservation === null || this.#guardianBound
      || this.#guardianBindingPending || this.#guardianAdmissionFailed || this.#nextSequence !== 1) {
      fail('browser_kernel_private_client_phase_invalid',
        'Guardian binding requires its original current unbound observation');
    }
    // This reservation is deliberately before every later callback or await:
    // no copied admission can race a dynamic module load or the outer consume.
    this.#guardianBindingPending = true;
    try {
      if (!options || typeof options !== 'object' || Array.isArray(options)
        || ![
          'authority,authorizationLeaseSha256,custodyGenerationSha256,leaseId,principalBindingSha256',
          'authority,authorizationLeaseSha256,custodyGenerationSha256,leaseId,principalBindingSha256,timeoutMs',
        ].includes(Object.keys(options).sort().join(','))) {
        fail('browser_kernel_private_client_configuration_invalid',
          'Guardian binding options have an invalid fixed shape');
      }
      const binding = validateBrowserKernelGuardianContextBinding({
        leaseId: options.leaseId, authority: options.authority,
        principalBindingSha256: options.principalBindingSha256,
        custodyGenerationSha256: options.custodyGenerationSha256,
        authorizationLeaseSha256: options.authorizationLeaseSha256,
      });
      const timeoutMs = options.timeoutMs ?? 5_000;
      if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
        fail('browser_kernel_private_client_configuration_invalid', 'Guardian bind timeout is invalid');
      }
      // Avoid a top-level installed-outer cycle: the source-owned consumer is
      // only resolved after a live Guardian observation exists.
      const outer = await import('./browser-kernel-installed-outer-infrastructure.mjs');
      if (typeof outer.consumeBrowserKernelGuardianPrivateFlowAdmission !== 'function') {
        fail('browser_kernel_private_client_phase_invalid', 'Guardian admission consumer is unavailable');
      }
      const admissionState = await outer.consumeBrowserKernelGuardianPrivateFlowAdmission(
        admission, privateFlow, binding,
      );
      exactObject(admissionState, ['isCurrent'], 'Guardian admission state');
      const isCurrent = checkedFunction(admissionState.isCurrent, 'Guardian admission currentness');
      if (isCurrent() !== true) {
        fail('browser_kernel_private_client_phase_invalid', 'Guardian admission is no longer current');
      }
      this.#leaseId = binding.leaseId;
      this.#authority = authority(binding.authority);
      const result = await this.#call('lease.bind', {
        principalBindingSha256: binding.principalBindingSha256,
        custodyGenerationSha256: binding.custodyGenerationSha256,
        authorizationLeaseSha256: binding.authorizationLeaseSha256,
      }, { timeoutMs });
      if (isCurrent() !== true) {
        fail('browser_kernel_private_client_phase_invalid',
          'Guardian admission changed after its worker bind');
      }
      this.#guardianBound = true;
      return result;
    } catch (error) {
      // A local outer/admission rejection does not erase the retained root
      // observation.  The only surviving call is its matching cleanup.
      if (!this.#destroyed) this.#guardianAdmissionFailed = true;
      throw error;
    } finally {
      this.#guardianBindingPending = false;
    }
  }

  openContext({
    environmentProfileSha256,
    sessionCapsuleRefSha256 = null,
    sessionRestorePermitSha256 = null,
    timeoutMs = 5_000,
  } = {}) {
    return this.#call('context.open', {
      environmentProfileSha256: digest(environmentProfileSha256, 'environmentProfileSha256'),
      persistent: false,
      activePageLimit: 1,
      sessionCapsuleRefSha256: sessionCapsuleRefSha256 === null
        ? null : digest(sessionCapsuleRefSha256, 'sessionCapsuleRefSha256'),
      sessionRestorePermitSha256: sessionRestorePermitSha256 === null
        ? null : digest(sessionRestorePermitSha256, 'sessionRestorePermitSha256'),
    }, { timeoutMs });
  }

  navigate({ url, navigationPermitSha256, waitUntil = 'commit', timeoutMs = 45_000 } = {}) {
    return this.#call('page.navigate', {
      url,
      navigationPermitSha256: digest(navigationPermitSha256, 'navigationPermitSha256'),
      waitUntil,
    }, { timeoutMs });
  }

  acquireArtifact({ url, acquisitionPermitSha256, timeoutMs = 10_000 } = {}) {
    return this.#call('artifact.acquire', {
      url,
      acquisitionPermitSha256: digest(acquisitionPermitSha256, 'acquisitionPermitSha256'),
      timeoutMs,
    }, { timeoutMs });
  }

  executeApplicationRead({ url, applicationReadPermitSha256, timeoutMs = 10_000 } = {}) {
    return this.#call('application.read', {
      url,
      applicationReadPermitSha256: digest(applicationReadPermitSha256, 'applicationReadPermitSha256'),
      timeoutMs,
    }, { timeoutMs });
  }

  observe({ purpose = 'progress', maximumControls = 16, timeoutMs = 10_000 } = {}) {
    return this.#call('state.observe', { purpose, maximumControls }, { timeoutMs });
  }

  resolveAffordance({ intentTerms, maximumControls = 1, timeoutMs = 10_000 } = {}) {
    return this.#call('state.resolve', {
      affordanceClass: 'read_navigation', intentTerms, maximumControls,
    }, { timeoutMs });
  }

  revalidateTargets({ payload, timeoutMs = 10_000 } = {}) {
    return this.#call('state.revalidate', payload, { timeoutMs });
  }

  captureR3Readback({ payload, timeoutMs = 10_000 } = {}) {
    return this.#call('state.readback', payload, { timeoutMs });
  }

  dispatch({ payload, timeoutMs = 10_000 } = {}) {
    return this.#call('control.dispatch', payload, { timeoutMs });
  }

  activate({ payload, timeoutMs = 10_000 } = {}) {
    return this.#call('control.activate', payload, { timeoutMs });
  }

  awaitState({ expectedStates, timeoutMs = 15_000, timeoutDisposition = undefined } = {}) {
    return this.#call('state.await', {
      expectedStates,
      timeoutMs,
      ...(timeoutDisposition === undefined ? {} : { timeoutDisposition }),
    }, { timeoutMs: timeoutMs + 1_000 });
  }

  probeSession({ verificationClass, verificationPermitSha256,
    freshnessNonceSha256, expectedApplicationOriginSha256,
    timeoutMs = 15_000 } = {}) {
    return this.#call('session.probe', {
      verificationClass,
      verificationPermitSha256: digest(verificationPermitSha256, 'verificationPermitSha256'),
      freshnessNonceSha256: digest(freshnessNonceSha256, 'freshnessNonceSha256'),
      expectedApplicationOriginSha256: digest(
        expectedApplicationOriginSha256,
        'expectedApplicationOriginSha256',
      ),
    }, { timeoutMs });
  }

  checkpointSession({ checkpointPermitSha256, timeoutMs = 5_000 } = {}) {
    return this.#call('session.checkpoint', {
      checkpointPermitSha256: digest(checkpointPermitSha256, 'checkpointPermitSha256'),
    }, { timeoutMs });
  }

  closeContext({ reason = 'completed', timeoutMs = 5_000 } = {}) {
    return this.#call('context.close', { reason }, { timeoutMs });
  }

  async destroy({ reason = 'completed', timeoutMs = 5_000 } = {}) {
    if (this.#guardianObservation !== null && this.#guardianDestroying) {
      fail('browser_kernel_private_client_phase_invalid', 'Guardian worker destroy is already pending');
    }
    try {
      if (this.#guardianObservation !== null) {
        this.#guardianDestroying = true;
        const observed = this.#guardianObservation;
        const result = await this.#call('worker.destroy', {
          reason, guardianPhase: observed.guardianPhase,
        }, { timeoutMs, unbound: true });
        const guardian = validateBrowserKernelGuardianWorkerResult(result);
        if (guardian.lifecycle !== 'guardian_root_settled'
          || canonicalJson(guardian.components) !== canonicalJson(this.#components)
          || Object.entries(observed.guardianPhase).some(([key, value]) => key !== 'phase'
            && guardian.guardianPhase[key] !== value)) {
          fail('browser_kernel_private_client_phase_invalid', 'Guardian worker settlement is detached');
        }
        this.#guardianObservation = null;
        return guardian;
      }
      return await this.#call('worker.destroy', { reason }, { timeoutMs });
    } finally {
      this.#destroyed = true;
    }
  }
}

/**
 * Internal-only Guardian bind path.  The opaque admission is consumed by the
 * installed outer source after its durable supervisor transition; callers
 * cannot arm ordinary `client.bind()` with copied JSON.
 */
export function bindBrowserKernelGuardianPrivateClient(client, admission, privateFlow, options) {
  if (arguments.length !== 4 || !GUARDIAN_CLIENT_BINDERS.has(client)) {
    fail('browser_kernel_private_client_phase_invalid', 'Guardian client binding is source-owned');
  }
  return GUARDIAN_CLIENT_BINDERS.get(client)(admission, privateFlow, options);
}

export function browserKernelPrivateClientVersion() {
  return 'b3-browser-kernel-private-client-v2';
}
