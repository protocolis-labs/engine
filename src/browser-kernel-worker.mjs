import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  BROWSER_KERNEL_LIMITS,
  createBrowserKernelFailure,
  createBrowserKernelSuccess,
  decodeBrowserKernelRequestFrame,
  encodeBrowserKernelResponseFrame,
  validateBrowserKernelRequest,
} from './browser-kernel-protocol.mjs';
import { validateBrowserKernelGuardianContainmentPhase } from './browser-kernel-guardian-containment-phase.mjs';
import { validateBrowserKernelGuardianWorkerResult } from './browser-kernel-guardian-worker-result.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const CAPABILITY_PROFILES = new Set(['full', 'no_auth_read_r3']);
const OBSERVATION_OPERATIONS = new Set(['state.observe', 'state.resolve', 'state.revalidate', 'state.await']);
const READBACK_BINDING_FIELDS = Object.freeze([
  'observationId', 'documentGeneration', 'viewGeneration', 'semanticSnapshotSha256', 'contextLineageSha256',
]);
const RUNTIME_METHODS = Object.freeze([
  'attest',
  'bindLease',
  'openContext',
  'navigate',
  'observe',
  'revalidateTargets',
  'dispatchAtomic',
  'activate',
  'awaitState',
  'probeSession',
  'closeContext',
  'destroy',
]);

const FAILURE_BY_OPERATION = Object.freeze({
  'control.dispatch': Object.freeze({ status: 'uncertain', credential: 'secret_dispatch_uncertain', factor: 'factor_dispatch_uncertain' }),
  'state.observe': Object.freeze({ status: 'refused', code: 'semantic_state_unknown' }),
  'state.resolve': Object.freeze({ status: 'refused', code: 'semantic_state_unknown' }),
  'state.revalidate': Object.freeze({ status: 'refused', code: 'semantic_state_unknown' }),
  'state.await': Object.freeze({ status: 'refused', code: 'semantic_state_unknown' }),
  'session.probe': Object.freeze({ status: 'refused', code: 'semantic_state_unknown' }),
});
const SEMANTIC_FAILURE_BY_RUNTIME_CODE = Object.freeze({
  browser_kernel_playwright_semantic_control_absent: 'semantic_control_absent',
  browser_kernel_playwright_semantic_control_ambiguous: 'semantic_control_ambiguous',
  browser_kernel_playwright_control_stale: 'semantic_target_stale',
  browser_kernel_playwright_control_not_actionable: 'semantic_target_not_actionable',
  browser_kernel_playwright_semantic_origin_unavailable: 'semantic_origin_unavailable',
  browser_kernel_playwright_semantic_controls_unavailable: 'semantic_controls_unavailable',
  browser_kernel_playwright_semantic_policy_unavailable: 'semantic_policy_unavailable',
  browser_kernel_playwright_semantic_status_unavailable: 'semantic_status_unavailable',
  browser_kernel_playwright_semantic_proxy_unavailable: 'semantic_proxy_unavailable',
  browser_kernel_playwright_semantic_topology_unavailable: 'semantic_topology_unavailable',
  browser_kernel_playwright_semantic_observation_deadline_unavailable:
    'semantic_observation_deadline_unavailable',
  browser_kernel_playwright_semantic_transition_unavailable: 'semantic_transition_unavailable',
  browser_kernel_playwright_semantic_script_csp_unavailable: 'semantic_script_csp_unavailable',
  browser_kernel_playwright_semantic_script_crypto_unavailable: 'semantic_script_crypto_unavailable',
  browser_kernel_playwright_semantic_script_storage_unavailable: 'semantic_script_storage_unavailable',
  browser_kernel_playwright_semantic_script_network_unavailable: 'semantic_script_network_unavailable',
  browser_kernel_playwright_semantic_script_syntax_unavailable: 'semantic_script_syntax_unavailable',
  browser_kernel_playwright_semantic_script_syntax_html_unavailable: 'semantic_script_syntax_html_unavailable',
  browser_kernel_playwright_semantic_script_syntax_module_unavailable: 'semantic_script_syntax_module_unavailable',
  browser_kernel_playwright_semantic_script_syntax_truncated_unavailable: 'semantic_script_syntax_truncated_unavailable',
  browser_kernel_playwright_semantic_script_syntax_regex_unavailable: 'semantic_script_syntax_regex_unavailable',
  browser_kernel_playwright_semantic_script_syntax_invalid_token_unavailable: 'semantic_script_syntax_invalid_token_unavailable',
  browser_kernel_playwright_semantic_script_syntax_empty_unavailable: 'semantic_script_syntax_empty_unavailable',
  browser_kernel_playwright_semantic_script_syntax_redeclaration_unavailable: 'semantic_script_syntax_redeclaration_unavailable',
  browser_kernel_playwright_semantic_script_syntax_function_name_unavailable: 'semantic_script_syntax_function_name_unavailable',
  browser_kernel_playwright_semantic_script_syntax_assignment_unavailable: 'semantic_script_syntax_assignment_unavailable',
  browser_kernel_playwright_semantic_script_syntax_context_unavailable: 'semantic_script_syntax_context_unavailable',
  browser_kernel_playwright_semantic_script_syntax_missing_unavailable: 'semantic_script_syntax_missing_unavailable',
  browser_kernel_playwright_semantic_script_syntax_identifier_unavailable: 'semantic_script_syntax_identifier_unavailable',
  browser_kernel_playwright_semantic_script_syntax_number_unavailable: 'semantic_script_syntax_number_unavailable',
  browser_kernel_playwright_semantic_script_syntax_character_unavailable: 'semantic_script_syntax_character_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_unavailable: 'semantic_script_syntax_json_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_markup_unavailable: 'semantic_script_syntax_json_markup_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_empty_unavailable: 'semantic_script_syntax_json_empty_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_undefined_unavailable: 'semantic_script_syntax_json_undefined_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_structured_unavailable: 'semantic_script_syntax_json_structured_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_quoted_unavailable: 'semantic_script_syntax_json_quoted_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_scalar_unavailable: 'semantic_script_syntax_json_scalar_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_nonstring_unavailable: 'semantic_script_syntax_json_nonstring_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_response_unavailable: 'semantic_script_syntax_json_response_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_theme_unavailable: 'semantic_script_syntax_json_theme_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_component_unavailable: 'semantic_script_syntax_json_component_unavailable',
  browser_kernel_playwright_semantic_script_syntax_json_application_unavailable: 'semantic_script_syntax_json_application_unavailable',
  browser_kernel_playwright_semantic_script_syntax_generated_unavailable: 'semantic_script_syntax_generated_unavailable',
  browser_kernel_playwright_semantic_script_reference_unavailable: 'semantic_script_reference_unavailable',
  browser_kernel_playwright_semantic_script_type_unavailable: 'semantic_script_type_unavailable',
  browser_kernel_playwright_semantic_script_unknown_unavailable: 'semantic_script_unknown_unavailable',
  browser_kernel_policy_channel_refused: 'semantic_origin_unadmitted',
});

function semanticObservationContractFailure(error) {
  const code = error?.code;
  const message = typeof error?.message === 'string' ? error.message : '';
  if (!new Set([
    'browser_kernel_frame_invalid',
    'browser_kernel_observation_invalid',
    'browser_kernel_raw_state_forbidden',
    'browser_kernel_response_invalid',
    'browser_kernel_shape_invalid',
    'browser_kernel_value_invalid',
  ]).has(code)) return null;
  if (/documentGeneration/u.test(message)) return 'semantic_observation_generation_invalid';
  if (/control|Controls/u.test(message)) return 'semantic_observation_controls_invalid';
  if (/frameCount|workerCount|popupCount|topology/u.test(message)) {
    return 'semantic_observation_topology_invalid';
  }
  if (/pendingRequestCount|dispatchCounts/u.test(message)) {
    return 'semantic_observation_proxy_invalid';
  }
  if (/lifecycle|state/u.test(message)) return 'semantic_observation_state_invalid';
  return 'semantic_observation_shape_invalid';
}

export class BrowserKernelWorkerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelWorkerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelWorkerError(code, message);
}

function exactObject(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_worker_configuration_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_worker_configuration_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function checkedFunction(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_worker_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function componentSet(value) {
  exactObject(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'components');
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, digest(item, `components.${key}`)]),
  ));
}

function runtimePort(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('browser_kernel_worker_configuration_invalid', 'runtime must be an object');
  }
  for (const method of RUNTIME_METHODS) checkedFunction(value[method], `runtime.${method}`);
  return value;
}

function authorityDigest(authority) {
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-WORKER-AUTHORITY-V1\0${canonicalJson(authority)}`)
    .digest('hex');
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, frozen(item)]),
  ));
}

/**
 * Private request executor for one disposable Browser Kernel process tree.
 *
 * This class owns no policy, credential, factor, journal, or settlement
 * authority. It accepts only the exact framed ABI and delegates browser-local
 * mechanics to an injected runtime. The runtime receives opaque custody slot
 * IDs, never values, and may be replaced without changing APC's coordinator.
 */
export class BrowserKernelWorker {
  #attested = false;
  #authoritySha256 = null;
  #busy = false;
  #capabilityProfile;
  #clock;
  #components;
  #contextOpen = false;
  #destroyed = false;
  #guardianObservation = null;
  #guardianBindingPending = false;
  #guardianContextPending = false;
  #lastSequence = -1;
  #leaseId = null;
  #nativeReservationSha256;
  #principalBound = false;
  #runtime;
  #r3ReadbackObservation = null;
  #r3ReadbackRequiresTeardown = false;
  #usedActionPermits = new Set();
  #usedAttemptIds = new Set();

  constructor({ components, runtime, capabilityProfile = 'full',
    nativeReservationSha256 = null, clock = Date.now } = {}) {
    if (!CAPABILITY_PROFILES.has(capabilityProfile)
      || capabilityProfile === 'no_auth_read_r3'
        && (typeof nativeReservationSha256 !== 'string'
          || !SHA256.test(nativeReservationSha256))
      || capabilityProfile === 'full' && nativeReservationSha256 !== null) {
      fail('browser_kernel_worker_configuration_invalid', 'capability profile is invalid');
    }
    this.#components = componentSet(components);
    this.#runtime = runtimePort(runtime);
    this.#capabilityProfile = capabilityProfile;
    this.#nativeReservationSha256 = nativeReservationSha256;
    this.#clock = checkedFunction(clock, 'clock');
  }

  get state() {
    if (this.#destroyed) return 'destroyed';
    if (this.#contextOpen) return 'context_active';
    if (this.#principalBound) return 'principal_bound';
    if (this.#guardianObservation !== null) return 'guardian_observed_unbound';
    if (this.#attested) return 'attested_unbound';
    return 'allocated';
  }

  #failure(request, error) {
    if (request.operation === 'state.readback') {
      this.#r3ReadbackObservation = null;
      const ordinary = {
        browser_kernel_playwright_readback_input_invalid: 'readback_input_invalid',
        browser_kernel_worker_readback_binding_invalid: 'readback_transition',
        browser_kernel_playwright_readback_transition: 'readback_transition',
        browser_kernel_playwright_readback_namespace_unproved: 'readback_namespace_unproved',
        browser_kernel_playwright_readback_unavailable: 'readback_unavailable',
      }[error?.code];
      if (ordinary) return createBrowserKernelFailure(request, { status: 'refused', code: ordinary });
      this.#r3ReadbackRequiresTeardown = true;
      const code = error?.code === 'browser_kernel_playwright_readback_cleanup_unproved'
        ? 'readback_cleanup_unproved'
        : ['browser_kernel_worker_deadline_exceeded', 'browser_kernel_playwright_readback_deadline',
          'browser_kernel_playwright_readback_budget_exhausted'].includes(error?.code)
          ? 'budget_exhausted' : 'readback_unavailable';
      return createBrowserKernelFailure(request, { status: 'fatal', code });
    }
    if (request.operation === 'control.dispatch'
      && error?.code !== 'browser_kernel_worker_dispatch_replay') {
      const contract = FAILURE_BY_OPERATION[request.operation];
      return createBrowserKernelFailure(request, {
        status: contract.status,
        code: contract[request.payload.dispatchClass],
      });
    }
    const contract = FAILURE_BY_OPERATION[request.operation];
    if (['state.observe', 'state.resolve', 'state.revalidate', 'state.await']
      .includes(request.operation)) {
      if (error?.code === 'browser_kernel_worker_deadline_exceeded') {
        return createBrowserKernelFailure(request, { status: 'refused', code: 'budget_exhausted' });
      }
      const semanticCode = SEMANTIC_FAILURE_BY_RUNTIME_CODE[error?.code];
      if (semanticCode !== undefined) {
        return createBrowserKernelFailure(request, { status: 'refused', code: semanticCode });
      }
      if (error?.code === 'browser_kernel_playwright_budget_exhausted') {
        return createBrowserKernelFailure(request, { status: 'refused', code: 'budget_exhausted' });
      }
      const observationContractCode = semanticObservationContractFailure(error);
      if (observationContractCode !== null) {
        return createBrowserKernelFailure(request, {
          status: 'refused', code: observationContractCode,
        });
      }
      return createBrowserKernelFailure(request, {
        status: 'refused', code: 'semantic_worker_internal_unavailable',
      });
    }
    if (request.operation === 'session.probe'
      && typeof error?.code === 'string'
      && error.code.startsWith('session_verification_')) {
      return createBrowserKernelFailure(request, { status: 'refused', code: error.code });
    }
    if (contract && request.operation !== 'control.dispatch') {
      return createBrowserKernelFailure(request, contract);
    }
    const code = ['browser_kernel_worker_deadline_exceeded', 'browser_kernel_launch_deadline'].includes(error?.code)
      ? 'budget_exhausted'
      : request.operation === 'worker.attest'
        ? 'worker_attestation_failed'
        : error?.code === 'browser_kernel_worker_authority_invalid'
          ? 'authority_missing'
        : ['browser_kernel_worker_policy_uncertain', 'browser_kernel_worker_dispatch_replay']
          .includes(error?.code)
            ? 'policy_uncertain'
            : request.operation === 'context.close' || request.operation === 'worker.destroy'
              ? 'teardown_failed'
              : 'context_crashed';
    return createBrowserKernelFailure(request, {
      status: ['authority_missing', 'policy_uncertain', 'worker_attestation_failed'].includes(code)
        ? 'refused' : 'fatal',
      code,
    });
  }

  #accept(request) {
    const now = this.#clock();
    if (!Number.isSafeInteger(now) || request.deadlineAtMs <= now) {
      fail('browser_kernel_worker_deadline_exceeded', 'request deadline has expired');
    }
    if (this.#destroyed) fail('browser_kernel_worker_policy_uncertain', 'worker is destroyed');
    if (this.#r3ReadbackRequiresTeardown && !['context.close', 'worker.destroy'].includes(request.operation)) {
      fail('browser_kernel_worker_capability_refused', 'private readback failure requires teardown');
    }
    if (request.sequence !== this.#lastSequence + 1) {
      fail('browser_kernel_worker_policy_uncertain', 'request sequence is stale or skipped');
    }
    if (request.operation === 'worker.attest') {
      if (this.#attested || this.#guardianObservation !== null
        || this.#principalBound || request.sequence !== 0) {
        fail('browser_kernel_worker_policy_uncertain', 'worker attestation is not current');
      }
      return;
    }
    if (this.#guardianObservation !== null && request.operation === 'worker.destroy') {
      if (request.leaseId !== null || request.authority !== null) {
        fail('browser_kernel_worker_authority_invalid', 'Guardian destroy must remain unbound');
      }
      const prior = validateBrowserKernelGuardianContainmentPhase(request.payload.guardianPhase);
      if (prior.phase !== 'root_observed_unbound'
        || canonicalJson(prior) !== canonicalJson(this.#guardianObservation.guardianPhase)) {
        fail('browser_kernel_worker_authority_invalid', 'Guardian destroy phase is detached from its observation');
      }
      return;
    }
    if (this.#guardianObservation !== null && !this.#principalBound) {
      if (request.operation !== 'lease.bind' || request.sequence !== 1
        || request.leaseId === null || request.authority === null || this.#guardianBindingPending) {
        fail('browser_kernel_worker_authority_invalid',
          'Guardian observation permits only its reserved first bind');
      }
      return;
    }
    if ((!this.#attested && this.#guardianObservation === null) || request.leaseId === null) {
      fail('browser_kernel_worker_authority_invalid', 'worker is not attested and lease-bound');
    }
    if (request.operation === 'lease.bind') {
      if (this.#principalBound || request.sequence !== 1 || this.#guardianBindingPending) {
        fail('browser_kernel_worker_policy_uncertain', 'worker may bind one principal exactly once');
      }
      if (this.#capabilityProfile === 'no_auth_read_r3'
        && request.payload.authorizationLeaseSha256 !== this.#nativeReservationSha256) {
        fail('browser_kernel_worker_capability_refused',
          'R3 lease bind differs from the native reservation');
      }
      return;
    }
    if (!this.#principalBound || request.leaseId !== this.#leaseId
      || authorityDigest(request.authority) !== this.#authoritySha256) {
      fail('browser_kernel_worker_authority_invalid', 'request differs from the bound lease authority');
    }
    if (request.operation === 'context.open') {
      if (this.#contextOpen || this.#guardianContextPending) fail('browser_kernel_worker_policy_uncertain', 'context already exists');
      if (this.#capabilityProfile === 'no_auth_read_r3'
        && (request.payload.sessionCapsuleRefSha256 !== null
          || request.payload.sessionRestorePermitSha256 !== null)) {
        fail('browser_kernel_worker_capability_refused',
          'R3 context cannot restore a session');
      }
      return;
    }
    if (!this.#contextOpen && request.operation !== 'worker.destroy') {
      fail('browser_kernel_worker_policy_uncertain', 'operation requires the bound context');
    }
    if (['artifact.acquire', 'application.read'].includes(request.operation)
      && this.#capabilityProfile === 'no_auth_read_r3') {
      fail('browser_kernel_worker_capability_refused', 'private acquisition is unavailable in the no-auth R3 profile');
    }
    if (this.#capabilityProfile === 'no_auth_read_r3'
      && ['control.dispatch', 'session.probe', 'session.checkpoint'].includes(request.operation)) {
      fail('browser_kernel_worker_capability_refused',
        'operation is unavailable in the no-auth R3 capability profile');
    }
    if (request.operation === 'state.readback' && this.#capabilityProfile !== 'no_auth_read_r3') {
      fail('browser_kernel_worker_capability_refused', 'private static readback requires the no-auth R3 profile');
    }
    if (request.operation === 'control.activate') {
      if (this.#capabilityProfile === 'no_auth_read_r3'
        && (request.payload.dispatchClass !== 'nonsecret'
          || request.payload.activationKind !== 'follow_read')) {
        fail('browser_kernel_worker_capability_refused',
          'only nonsecret follow-read activation is available in the no-auth R3 capability profile');
      }
      if (this.#capabilityProfile !== 'no_auth_read_r3'
        && request.payload.activationKind === 'follow_read') {
        fail('browser_kernel_worker_capability_refused',
          'follow-read activation is reserved for the no-auth R3 capability profile');
      }
    }
  }

  async #execute(request) {
    if (request.operation === 'worker.attest') {
      const requested = request.payload;
      if (requested.expectedWorkerImageSha256 !== this.#components.workerImageSha256
        || requested.expectedBrowserBinarySha256 !== this.#components.browserBinarySha256
        || requested.expectedControllerSha256 !== this.#components.controllerSha256
        || requested.expectedContractSha256 !== this.#components.contractSha256) {
        fail('browser_kernel_worker_attestation_mismatch', 'component attestation does not match');
      }
      const runtimeResult = await this.#runtime.attest(frozen({
        ...this.#components,
        deadlineAtMs: request.deadlineAtMs,
      }));
      const result = snapshotBrowserKernelPlainData(runtimeResult, {
        fail,
        code: 'browser_kernel_worker_attestation_mismatch',
        field: 'runtime attestation result',
      });
      if (result?.schema === 'apc-browser-kernel-guardian-worker-result.v1') {
        const guardian = validateBrowserKernelGuardianWorkerResult(result);
        if (guardian.lifecycle !== 'guardian_observed_unbound'
          || canonicalJson(guardian.components) !== canonicalJson(this.#components)) {
          fail('browser_kernel_worker_attestation_mismatch', 'Guardian observation does not match worker components');
        }
        return guardian;
      }
      this.#attested = true;
      return result;
    }
    if (request.operation === 'lease.bind') {
      if (this.#guardianObservation !== null) this.#guardianBindingPending = true;
      try {
        await this.#runtime.bindLease(frozen({
          leaseId: request.leaseId, authority: request.authority,
          ...request.payload,
          deadlineAtMs: request.deadlineAtMs,
        }));
      } finally {
        this.#guardianBindingPending = false;
      }
      this.#leaseId = request.leaseId;
      this.#authoritySha256 = authorityDigest(request.authority);
      this.#principalBound = true;
      return {
        lifecycle: 'principal_bound',
        principalBindingSha256: request.payload.principalBindingSha256,
        candidateOnly: true,
      };
    }
    if (request.operation === 'context.open') {
      if (this.#guardianObservation !== null) this.#guardianContextPending = true;
      let result;
      try {
        result = await this.#runtime.openContext(frozen({
          ...request.payload,
          deadlineAtMs: request.deadlineAtMs,
        }));
      } finally {
        this.#guardianContextPending = false;
      }
      this.#contextOpen = true;
      return result;
    }
    if (request.operation === 'page.navigate') {
      return this.#runtime.navigate(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'artifact.acquire') {
      checkedFunction(this.#runtime.acquireArtifact, 'runtime.acquireArtifact');
      return this.#runtime.acquireArtifact(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'application.read') {
      checkedFunction(this.#runtime.executeApplicationRead, 'runtime.executeApplicationRead');
      return this.#runtime.executeApplicationRead(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'state.observe') {
      return this.#runtime.observe(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'state.resolve') {
      checkedFunction(this.#runtime.resolveAffordance, 'runtime.resolveAffordance');
      return this.#runtime.resolveAffordance(frozen({
        ...request.payload, deadlineAtMs: request.deadlineAtMs,
      }));
    }
    if (request.operation === 'state.revalidate') {
      return this.#runtime.revalidateTargets(frozen({
        ...request.payload, deadlineAtMs: request.deadlineAtMs,
      }));
    }
    if (request.operation === 'state.readback') {
      const observed = this.#r3ReadbackObservation;
      if (observed === null || READBACK_BINDING_FIELDS.some(field => request.payload[field] !== observed[field])
        || observed.originSha256 !== request.payload.goalContract.exactStartApplication.originSha256) {
        fail('browser_kernel_worker_readback_binding_invalid', 'private readback observation is not current');
      }
      checkedFunction(this.#runtime.captureR3Readback, 'runtime.captureR3Readback');
      return this.#runtime.captureR3Readback(frozen({
        goalContract: request.payload.goalContract, subjectPhrases: request.payload.subjectPhrases,
        observationId: request.payload.observationId, deadlineAtMs: request.deadlineAtMs,
      }));
    }
    if (request.operation === 'control.dispatch') {
      if (this.#usedActionPermits.has(request.payload.actionPermitSha256)
        || this.#usedAttemptIds.has(request.payload.attemptId)) {
        fail('browser_kernel_worker_dispatch_replay', 'dispatch permit or attempt was already consumed');
      }
      this.#usedActionPermits.add(request.payload.actionPermitSha256);
      this.#usedAttemptIds.add(request.payload.attemptId);
      return this.#runtime.dispatchAtomic(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'control.activate') {
      if (this.#usedActionPermits.has(request.payload.actionPermitSha256)
        || this.#usedAttemptIds.has(request.payload.attemptId)) {
        fail('browser_kernel_worker_dispatch_replay', 'activation permit or attempt was already consumed');
      }
      this.#usedActionPermits.add(request.payload.actionPermitSha256);
      this.#usedAttemptIds.add(request.payload.attemptId);
      return this.#runtime.activate(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'state.await') {
      return this.#runtime.awaitState(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'session.probe') {
      return this.#runtime.probeSession(frozen({ ...request.payload, deadlineAtMs: request.deadlineAtMs }));
    }
    if (request.operation === 'session.checkpoint') {
      checkedFunction(this.#runtime.checkpointSession, 'runtime.checkpointSession');
      return this.#runtime.checkpointSession(frozen({
        ...request.payload, deadlineAtMs: request.deadlineAtMs,
      }));
    }
    if (request.operation === 'context.close') {
      const result = await this.#runtime.closeContext(frozen({
        ...request.payload,
        deadlineAtMs: request.deadlineAtMs,
      }));
      this.#contextOpen = false;
      return result;
    }
    const result = await this.#runtime.destroy(frozen({
      ...request.payload,
      deadlineAtMs: request.deadlineAtMs,
    }));
    if (this.#guardianObservation !== null) {
      const guardian = validateBrowserKernelGuardianWorkerResult(result);
      const observed = this.#guardianObservation;
      if (guardian.lifecycle !== 'guardian_root_settled'
        || canonicalJson(guardian.components) !== canonicalJson(this.#components)
        || Object.entries(observed.guardianPhase).some(([key, value]) => key !== 'phase'
          && guardian.guardianPhase[key] !== value)) {
        fail('browser_kernel_worker_authority_invalid', 'Guardian settlement is detached from its observation');
      }
      this.#guardianObservation = null;
      this.#destroyed = true;
      this.#contextOpen = false;
      return guardian;
    }
    this.#destroyed = true;
    this.#contextOpen = false;
    return result;
  }

  async handleRequest(input) {
    if (this.#busy) fail('browser_kernel_worker_busy', 'worker accepts one request at a time');
    // The direct in-process API has the same immutable-data boundary as framed
    // requests. No caller mutation may change a request across runtime awaits.
    const request = validateBrowserKernelRequest(frozen(JSON.parse(canonicalJson(input, {
      maxBytes: BROWSER_KERNEL_LIMITS.maxFrameBytes, maxDepth: 12, maxNodes: 4096,
    }))));
    this.#busy = true;
    try {
      this.#accept(request);
      this.#lastSequence = request.sequence;
      const startedAtMs = this.#clock();
      if (OBSERVATION_OPERATIONS.has(request.operation)
        || ['page.navigate', 'artifact.acquire', 'application.read', 'control.dispatch', 'control.activate', 'context.open', 'context.close', 'worker.destroy']
          .includes(request.operation)) this.#r3ReadbackObservation = null;
      try {
        const result = await this.#execute(request);
        const completedAtMs = this.#clock();
        if (!Number.isSafeInteger(completedAtMs) || completedAtMs >= request.deadlineAtMs) {
          fail('browser_kernel_worker_deadline_exceeded', 'operation exceeded its deadline');
        }
        const response = createBrowserKernelSuccess(request, result);
        if (request.operation === 'state.readback'
          && (response.result.capturedAtMs < startedAtMs || response.result.capturedAtMs > this.#clock())) {
          fail('browser_kernel_response_invalid', 'private readback capture time is outside its execution');
        }
        if (request.operation === 'worker.attest') {
          try {
            this.#guardianObservation = validateBrowserKernelGuardianWorkerResult(response.result);
          } catch {
            // Legacy attestation remains separate. A malformed Guardian result
            // never reaches this point because the response validator refuses it.
          }
        }
        // Validate the wire shape first, then retain the bootstrap profile's
        // semantic distinction. A no-auth worker cannot publish an
        // authenticated candidate; the ordinary login worker cannot silently
        // downgrade its expected candidate to a public-page observation.
        const observation = ['state.observe', 'state.await'].includes(request.operation)
          ? response.result
          : ['state.resolve', 'state.revalidate'].includes(request.operation)
            ? response.result.observation : null;
        if (observation !== null
          && (this.#capabilityProfile === 'no_auth_read_r3'
            ? observation.state === 'authenticated_application'
            : observation.state === 'public_application')) {
          fail('browser_kernel_observation_invalid',
            'observation state differs from the bound worker capability profile');
        }
        if (this.#capabilityProfile === 'no_auth_read_r3' && observation?.state === 'public_application') {
          this.#r3ReadbackObservation = frozen(Object.fromEntries(
            [...READBACK_BINDING_FIELDS, 'originSha256'].map(field => [field, observation[field]]),
          ));
        }
        return response;
      } catch (error) {
        return this.#failure(request, error);
      }
    } finally {
      this.#busy = false;
    }
  }

  async handleFrame(frame) {
    const request = decodeBrowserKernelRequestFrame(frame);
    const response = await this.handleRequest(request);
    return encodeBrowserKernelResponseFrame(response, { request });
  }

  async emergencyDestroy({ deadlineAtMs } = {}) {
    if (this.#destroyed) return true;
    if (!Number.isSafeInteger(deadlineAtMs) || deadlineAtMs <= this.#clock()) {
      fail('browser_kernel_worker_deadline_exceeded', 'emergency destroy deadline is invalid');
    }
    await this.#runtime.destroy(frozen({
      reason: 'outer_containment', deadlineAtMs,
    }));
    this.#destroyed = true;
    this.#contextOpen = false;
    return true;
  }
}

export function browserKernelWorkerVersion() {
  return 'b3-browser-kernel-worker-v2';
}
