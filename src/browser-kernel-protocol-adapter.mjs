import {
  BROWSER_KERNEL_OBSERVATION_SCHEMA as SUPERVISOR_OBSERVATION_SCHEMA,
  normalizeBrowserKernelObservation,
  browserKernelAttemptPreparationDigest,
  browserKernelDispatchPermitDigest,
  normalizeBrowserKernelTargetRevalidation,
  validateBrowserKernelDispatchPermit,
  validateBrowserKernelAttemptPreparation,
  validateBrowserKernelTargetRevalidation,
  validateNormalizedBrowserKernelObservation,
} from './browser-kernel-contract.mjs';
import {
  BROWSER_KERNEL_OBSERVATION_SCHEMA as PROTOCOL_OBSERVATION_SCHEMA,
  validateBrowserKernelRequest,
  validateBrowserKernelResponse,
} from './browser-kernel-protocol.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const STATE_OPERATIONS = new Set([
  'state.observe', 'state.resolve', 'state.revalidate', 'state.await', 'session.probe',
]);
const WITNESS_MAX_AGE_MS = 5 * 60 * 1_000;
const COUNTER_KEYS = Object.freeze([
  'egressRequests',
  'wireBytes',
  'topLevelCommits',
  'redirects',
  'openSockets',
  'credentialDispatches',
  'factorDispatches',
  'applicationMutations',
  'rssBytes',
  'pids',
  'profileBytes',
]);
const ACTIVATION_KIND_BY_PURPOSE = new Map([
  ['submit_credentials', 'submit'],
  ['select_otp', 'select'],
  ['select_push', 'select'],
  ['select_webauthn', 'select'],
  ['submit_factor', 'submit'],
  ['continue', 'continue'],
  ['fresh_read', 'reload'],
]);

export class BrowserKernelProtocolAdapterError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProtocolAdapterError';
    this.code = code;
  }
}

function checkedFunction(value, field) {
  if (typeof value !== 'function') {
    throw new BrowserKernelProtocolAdapterError(
      'browser_kernel_protocol_adapter_port_invalid',
      `${field} must be an APC-owned function port`,
    );
  }
  return value;
}

function checkedInteger(value, field, { minimum = 0 } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    throw new BrowserKernelProtocolAdapterError(
      'browser_kernel_protocol_adapter_number_invalid',
      `${field} must be a bounded nonnegative integer`,
    );
  }
  return value;
}

function exactCounters(counters) {
  if (!counters || typeof counters !== 'object' || Array.isArray(counters)
    || JSON.stringify(Object.keys(counters).sort()) !== JSON.stringify([...COUNTER_KEYS].sort())) {
    throw new BrowserKernelProtocolAdapterError(
      'browser_kernel_protocol_adapter_counters_invalid',
      'transport counters have an invalid fixed shape',
    );
  }
  return Object.fromEntries(COUNTER_KEYS.map(key => [
    key,
    checkedInteger(counters[key], `trustedCounters.${key}`),
  ]));
}

function checkedSha256(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    throw new BrowserKernelProtocolAdapterError(
      'browser_kernel_protocol_adapter_commitment_invalid',
      `${field} must be a lowercase SHA-256 commitment`,
    );
  }
  return value;
}

function validateDocumentWitness(witness, {
  leaseId,
  request,
  wire,
  sourceSequence,
  nowMs,
  flowExpiresAtMs,
  lastProxySequence,
  lastRequestSequence,
  lastSourceSequence,
  lastDocumentBinding,
} = {}) {
  const keys = [
    'schema',
    'leaseId',
    'requestId',
    'requestSequence',
    'sourceSequence',
    'observationId',
    'documentGeneration',
    'reportedOriginSha256',
    'originHmacSha256',
    'pathHmacSha256',
    'sandboxAttestationSha256',
    'outerBoundaryAttestationSha256',
    'proxyAttestationSha256',
    'proxySequence',
    'browserSandboxEnabled',
    'outerBoundaryActive',
    'egressProxyActive',
    'trustedCounters',
    'observedAtMs',
    'expiresAtMs',
    'browserAuthority',
  ];
  if (!witness || typeof witness !== 'object' || Array.isArray(witness)
    || JSON.stringify(Object.keys(witness).sort()) !== JSON.stringify(keys.sort())) {
    throw new BrowserKernelProtocolAdapterError(
      'browser_kernel_document_witness_invalid',
      'APC document/containment witness is missing or has an invalid fixed shape',
    );
  }
  const normalized = {
    schema: witness.schema,
    leaseId: witness.leaseId,
    requestId: witness.requestId,
    requestSequence: checkedInteger(witness.requestSequence, 'witness.requestSequence'),
    sourceSequence: checkedInteger(witness.sourceSequence, 'witness.sourceSequence'),
    observationId: witness.observationId,
    documentGeneration: checkedInteger(
      witness.documentGeneration,
      'witness.documentGeneration',
      { minimum: 1 },
    ),
    reportedOriginSha256: checkedSha256(
      witness.reportedOriginSha256,
      'witness.reportedOriginSha256',
    ),
    originHmacSha256: checkedSha256(
      witness.originHmacSha256,
      'witness.originHmacSha256',
    ),
    pathHmacSha256: checkedSha256(
      witness.pathHmacSha256,
      'witness.pathHmacSha256',
    ),
    sandboxAttestationSha256: checkedSha256(
      witness.sandboxAttestationSha256,
      'witness.sandboxAttestationSha256',
    ),
    outerBoundaryAttestationSha256: checkedSha256(
      witness.outerBoundaryAttestationSha256,
      'witness.outerBoundaryAttestationSha256',
    ),
    proxyAttestationSha256: checkedSha256(
      witness.proxyAttestationSha256,
      'witness.proxyAttestationSha256',
    ),
    proxySequence: checkedInteger(witness.proxySequence, 'witness.proxySequence'),
    browserSandboxEnabled: witness.browserSandboxEnabled,
    outerBoundaryActive: witness.outerBoundaryActive,
    egressProxyActive: witness.egressProxyActive,
    trustedCounters: frozen(exactCounters(witness.trustedCounters)),
    observedAtMs: checkedInteger(witness.observedAtMs, 'witness.observedAtMs'),
    expiresAtMs: checkedInteger(witness.expiresAtMs, 'witness.expiresAtMs', { minimum: 1 }),
    browserAuthority: witness.browserAuthority,
  };
  if (normalized.schema !== 'apc-browser-kernel-document-witness.v1'
    || normalized.leaseId !== leaseId
    || normalized.requestId !== request.requestId
    || normalized.requestSequence !== request.sequence
    || normalized.sourceSequence !== sourceSequence
    || normalized.observationId !== wire.observationId
    || normalized.documentGeneration !== wire.documentGeneration
    || normalized.reportedOriginSha256 !== wire.originSha256
    || normalized.proxySequence < lastProxySequence
    || normalized.proxySequence === lastProxySequence
      && (lastDocumentBinding === null
        || normalized.documentGeneration !== lastDocumentBinding.documentGeneration
        || normalized.reportedOriginSha256 !== lastDocumentBinding.reportedOriginSha256
        || normalized.originHmacSha256 !== lastDocumentBinding.originHmacSha256
        || normalized.pathHmacSha256 !== lastDocumentBinding.pathHmacSha256)
    || normalized.requestSequence <= lastRequestSequence
    || normalized.sourceSequence <= lastSourceSequence
    || normalized.browserSandboxEnabled !== true
    || normalized.outerBoundaryActive !== true
    || normalized.egressProxyActive !== true
    || normalized.browserAuthority !== false
    || normalized.observedAtMs > nowMs
    || nowMs - normalized.observedAtMs > WITNESS_MAX_AGE_MS
    || normalized.expiresAtMs <= nowMs) {
    throw new BrowserKernelProtocolAdapterError(
      'browser_kernel_document_witness_invalid',
      'APC document/containment witness is stale, detached, inconsistent, or inactive',
    );
  }
  return frozen(normalized);
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, frozen(item)]),
  ));
}

export class BrowserKernelProtocolAdapter {
  #clock;
  #commitPrivate;
  #leaseId;
  #lastProxySequence = -1;
  #lastRequestSequence = -1;
  #lastSourceSequence = -1;
  #lastDocumentBinding = null;
  #lastViewBinding = null;
  #preparations = new Map();
  #references = new Map();
  #referenceTtlMs;
  #verifyDocumentWitness;
  #verifyDispatchPermit;
  #latestObservationSha256 = null;
  #latestObservation = null;

  constructor({
    leaseId,
    commitPrivate,
    verifyDocumentWitness,
    verifyDispatchPermit = () => false,
    clock = Date.now,
    referenceTtlMs = 10_000,
  } = {}) {
    if (typeof leaseId !== 'string' || !UUID.test(leaseId)) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_identity_invalid',
        'protocol adapter requires one exact Browser Kernel lease ID',
      );
    }
    if (!Number.isSafeInteger(referenceTtlMs) || referenceTtlMs < 1
      || referenceTtlMs > 60_000) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_ttl_invalid',
        'protocol adapter reference lifetime must be one to sixty seconds',
      );
    }
    this.#leaseId = leaseId;
    this.#commitPrivate = checkedFunction(commitPrivate, 'commitPrivate');
    this.#verifyDocumentWitness = checkedFunction(
      verifyDocumentWitness,
      'verifyDocumentWitness',
    );
    this.#verifyDispatchPermit = checkedFunction(
      verifyDispatchPermit,
      'verifyDispatchPermit',
    );
    this.#clock = checkedFunction(clock, 'clock');
    this.#referenceTtlMs = referenceTtlMs;
  }

  #commit(fieldClass, value) {
    const result = this.#commitPrivate(frozen({
      schema: 'apc-browser-kernel-private-commitment-input.v1',
      leaseId: this.#leaseId,
      fieldClass,
      value,
    }));
    if (result && typeof result.then === 'function' || typeof result !== 'string'
      || !SHA256_HEX.test(result)) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_commitment_invalid',
        'APC private commitment port did not return a synchronous HMAC-SHA-256 commitment',
      );
    }
    return result;
  }

  #prune(nowMs) {
    for (const [refId, reference] of this.#references) {
      if (reference.expiresAtMs <= nowMs) this.#references.delete(refId);
    }
  }

  adaptObservation({
    request,
    response,
    sourceSequence,
    flowExpiresAtMs,
    documentWitness,
  } = {}) {
    validateBrowserKernelRequest(request);
    validateBrowserKernelResponse(response, { request });
    if (!STATE_OPERATIONS.has(request.operation) || response.status !== 'ok'
      || request.leaseId !== this.#leaseId || response.leaseId !== this.#leaseId) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_response_invalid',
        'only a successful, request-bound state response for this lease may be adapted',
      );
    }
    checkedInteger(sourceSequence, 'sourceSequence');
    checkedInteger(flowExpiresAtMs, 'flowExpiresAtMs', { minimum: 1 });
    const nowMs = checkedInteger(this.#clock(), 'trusted time');
    if (nowMs >= flowExpiresAtMs) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_flow_expired',
        'protocol observation cannot be adapted after flow expiry',
      );
    }
    const sourceObservation = request.operation === 'state.revalidate'
      ? this.#latestObservation : null;
    const sourceReferences = request.operation === 'state.revalidate'
      ? new Map(this.#references) : null;
    const wire = ['session.probe', 'state.resolve', 'state.revalidate'].includes(request.operation)
      ? response.result.observation : response.result;
    if (wire.schema !== PROTOCOL_OBSERVATION_SCHEMA) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_observation_invalid',
        'wire observation schema is not the pinned Browser Kernel protocol schema',
      );
    }
    if (this.#lastViewBinding !== null && (
      wire.viewGeneration < this.#lastViewBinding.viewGeneration
      || wire.viewGeneration === this.#lastViewBinding.viewGeneration && (
        wire.semanticSnapshotSha256 !== this.#lastViewBinding.semanticSnapshotSha256
        || wire.contextLineageSha256 !== this.#lastViewBinding.contextLineageSha256
      )
    )) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_view_generation_invalid',
        'wire view generation regressed or changed meaning without advancing',
      );
    }
    const witness = validateDocumentWitness(documentWitness, {
      leaseId: this.#leaseId,
      request,
      wire,
      sourceSequence,
      nowMs,
      flowExpiresAtMs,
      lastProxySequence: this.#lastProxySequence,
      lastRequestSequence: this.#lastRequestSequence,
      lastSourceSequence: this.#lastSourceSequence,
      lastDocumentBinding: this.#lastDocumentBinding,
    });
    const witnessVerified = this.#verifyDocumentWitness(witness);
    if (witnessVerified && typeof witnessVerified.then === 'function'
      || witnessVerified !== true) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_document_witness_unverified',
        'APC document/containment witness verifier did not synchronously authenticate the witness',
      );
    }
    const counters = witness.trustedCounters;
    if (wire.dispatchCounts.credential !== counters.credentialDispatches
      || wire.dispatchCounts.factor !== counters.factorDispatches
      || wire.dispatchCounts.application !== counters.applicationMutations) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_dispatch_count_mismatch',
        'worker dispatch counts disagree with the authenticated APC proxy/supervisor witness',
      );
    }
    this.#prune(nowMs);
    const expiresAtMs = Math.min(nowMs + this.#referenceTtlMs, flowExpiresAtMs);
    const transientReferences = [];
    const references = wire.controls.map((control, index) => {
      if (control.frameOriginSha256 !== wire.originSha256
        || control.frameOriginSha256 !== witness.reportedOriginSha256) {
        throw new BrowserKernelProtocolAdapterError(
          'browser_kernel_control_frame_origin_unwitnessed',
          'POC control references require the APC-witnessed top-level document origin',
        );
      }
      const commitment = this.#commit(
        'control_handle',
        `${wire.observationId}\0${wire.documentGeneration}\0${wire.viewGeneration}`
          + `\0${wire.semanticSnapshotSha256}\0${wire.contextLineageSha256}`
          + `\0${control.frameOriginSha256}\0${control.frameLineageSha256}`
          + `\0${control.semanticDigestSha256}\0${control.resolverRecipeSha256}`
          + `\0${index}\0${control.handle}`,
      );
      const refId = `control:${commitment}`;
      transientReferences.push([refId, frozen({
        schema: 'apc-browser-kernel-transient-control-reference.v1',
        leaseId: this.#leaseId,
        refId,
        observationId: wire.observationId,
        documentGeneration: wire.documentGeneration,
        viewGeneration: wire.viewGeneration,
        semanticSnapshotSha256: wire.semanticSnapshotSha256,
        contextLineageSha256: wire.contextLineageSha256,
        frameOriginSha256: control.frameOriginSha256,
        frameLineageSha256: control.frameLineageSha256,
        semanticDigestSha256: control.semanticDigestSha256,
        resolverRecipeSha256: control.resolverRecipeSha256,
        originHmacSha256: witness.originHmacSha256,
        pathHmacSha256: witness.pathHmacSha256,
        controlHandle: control.handle,
        purpose: control.purpose,
        action: control.action,
        grantClass: control.grantClass,
        expiresAtMs,
      })]);
      return {
        refId,
        kind: 'control',
        purpose: control.purpose,
        action: control.action,
        grantClass: control.grantClass,
        epoch: wire.documentGeneration,
        frameLineageSha256: control.frameLineageSha256,
        semanticDigestSha256: control.semanticDigestSha256,
        resolverRecipeSha256: control.resolverRecipeSha256,
        expiresAtMs,
      };
    });
    const normalized = normalizeBrowserKernelObservation({
      schema: SUPERVISOR_OBSERVATION_SCHEMA,
      leaseId: this.#leaseId,
      sourceSequence,
      observedAtMs: nowMs,
      semanticState: wire.state,
      outcome: 'state',
      reasonCode: null,
      originHmacSha256: witness.originHmacSha256,
      pathHmacSha256: witness.pathHmacSha256,
      documentGeneration: wire.documentGeneration,
      viewGeneration: wire.viewGeneration,
      semanticSnapshotSha256: wire.semanticSnapshotSha256,
      contextLineageSha256: wire.contextLineageSha256,
      references,
      counters: {
        contexts: 1,
        pages: 1 + wire.popupCount,
        frames: wire.frameCount,
        workers: wire.workerCount,
        openSockets: counters.openSockets,
        topLevelCommits: counters.topLevelCommits,
        redirects: counters.redirects,
        egressRequests: counters.egressRequests,
        wireBytes: counters.wireBytes,
        credentialDispatches: counters.credentialDispatches,
        factorDispatches: counters.factorDispatches,
        applicationMutations: counters.applicationMutations,
        rssBytes: counters.rssBytes,
        pids: counters.pids,
        profileBytes: counters.profileBytes,
      },
      flags: {
        browserSandboxEnabled: witness.browserSandboxEnabled,
        outerBoundaryActive: witness.outerBoundaryActive,
        egressProxyActive: witness.egressProxyActive,
      },
    });
    this.#references.clear();
    this.#preparations.clear();
    for (const [refId, transient] of transientReferences) {
      this.#references.set(refId, transient);
    }
    this.#latestObservationSha256 = normalized.observationSha256;
    this.#latestObservation = normalized;
    this.#lastProxySequence = witness.proxySequence;
    this.#lastRequestSequence = witness.requestSequence;
    this.#lastSourceSequence = witness.sourceSequence;
    this.#lastDocumentBinding = frozen({
      documentGeneration: witness.documentGeneration,
      reportedOriginSha256: witness.reportedOriginSha256,
      originHmacSha256: witness.originHmacSha256,
      pathHmacSha256: witness.pathHmacSha256,
    });
    this.#lastViewBinding = frozen({
      viewGeneration: wire.viewGeneration,
      semanticSnapshotSha256: wire.semanticSnapshotSha256,
      contextLineageSha256: wire.contextLineageSha256,
    });
    if (request.operation !== 'state.revalidate') return normalized;
    if (!sourceObservation || !sourceReferences) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_target_revalidation_invalid',
        'target revalidation has no exact source observation',
      );
    }
    const sourceRefByHandle = new Map([...sourceReferences.entries()].map(([refId, reference]) => [
      reference.controlHandle,
      refId,
    ]));
    const currentRefByHandle = new Map([...this.#references.entries()].map(([refId, reference]) => [
      reference.controlHandle,
      refId,
    ]));
    const revalidation = normalizeBrowserKernelTargetRevalidation({
      schema: response.result.revalidation.schema,
      leaseId: this.#leaseId,
      revalidationId: response.result.revalidation.revalidationId,
      sourceObservationSha256: sourceObservation.observationSha256,
      observationSha256: normalized.observationSha256,
      sourceDocumentGeneration: response.result.revalidation.sourceDocumentGeneration,
      sourceViewGeneration: response.result.revalidation.sourceViewGeneration,
      finalDocumentGeneration: response.result.revalidation.finalDocumentGeneration,
      finalViewGeneration: response.result.revalidation.finalViewGeneration,
      semanticSnapshotSha256: response.result.revalidation.semanticSnapshotSha256,
      contextLineageSha256: response.result.revalidation.contextLineageSha256,
      bindings: response.result.revalidation.bindings.map(binding => ({
        sourceRefId: sourceRefByHandle.get(binding.sourceControlHandle),
        currentRefId: currentRefByHandle.get(binding.currentControlHandle),
        frameLineageSha256: binding.frameLineageSha256,
        semanticDigestSha256: binding.semanticDigestSha256,
        resolverRecipeSha256: binding.resolverRecipeSha256,
      })),
      actionabilityClass: response.result.revalidation.actionabilityClass,
      candidateOnly: response.result.revalidation.candidateOnly,
      browserAuthority: response.result.revalidation.browserAuthority,
    }, { sourceObservation, observation: normalized });
    return frozen({ observation: normalized, revalidation });
  }

  materializeRevalidation({ observation, refIds, actionabilityClass } = {}) {
    const normalized = validateNormalizedBrowserKernelObservation(observation);
    if (normalized.leaseId !== this.#leaseId
      || normalized.observationSha256 !== this.#latestObservationSha256
      || !Array.isArray(refIds) || refIds.length < 1 || refIds.length > 8
      || new Set(refIds).size !== refIds.length
      || !['atomic_dispatch', 'activation'].includes(actionabilityClass)) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_target_revalidation_invalid',
        'target revalidation requires the exact latest observation and bounded controls',
      );
    }
    const bindings = refIds.map(refId => {
      const declared = normalized.references.find(reference => reference.refId === refId);
      if (!declared || declared.kind !== 'control') {
        throw new BrowserKernelProtocolAdapterError(
          'browser_kernel_target_revalidation_invalid',
          'target revalidation reference is absent from the source observation',
        );
      }
      const transient = this.resolveControl(refId, {
        expectedEpoch: declared.epoch,
        expectedViewGeneration: normalized.viewGeneration,
        expectedFrameLineageSha256: declared.frameLineageSha256,
        expectedSemanticDigestSha256: declared.semanticDigestSha256,
        expectedResolverRecipeSha256: declared.resolverRecipeSha256,
      });
      return {
        controlHandle: transient.controlHandle,
        frameLineageSha256: transient.frameLineageSha256,
        semanticDigestSha256: transient.semanticDigestSha256,
        resolverRecipeSha256: transient.resolverRecipeSha256,
      };
    });
    const first = this.#references.get(refIds[0]);
    return frozen({
      observationId: first.observationId,
      documentGeneration: normalized.documentGeneration,
      viewGeneration: normalized.viewGeneration,
      semanticSnapshotSha256: normalized.semanticSnapshotSha256,
      contextLineageSha256: normalized.contextLineageSha256,
      bindings,
      actionabilityClass,
    });
  }

  resolveControl(refId, {
    expectedEpoch,
    expectedViewGeneration,
    expectedFrameLineageSha256,
    expectedSemanticDigestSha256,
    expectedResolverRecipeSha256,
  } = {}) {
    const nowMs = checkedInteger(this.#clock(), 'trusted time');
    this.#prune(nowMs);
    const reference = this.#references.get(refId);
    if (!reference || reference.leaseId !== this.#leaseId
      || !Number.isSafeInteger(expectedEpoch) || expectedEpoch < 1
      || reference.documentGeneration !== expectedEpoch
      || expectedViewGeneration !== undefined
        && reference.viewGeneration !== expectedViewGeneration
      || expectedFrameLineageSha256 !== undefined
        && reference.frameLineageSha256 !== expectedFrameLineageSha256
      || expectedSemanticDigestSha256 !== undefined
        && reference.semanticDigestSha256 !== expectedSemanticDigestSha256
      || expectedResolverRecipeSha256 !== undefined
        && reference.resolverRecipeSha256 !== expectedResolverRecipeSha256) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_protocol_adapter_reference_invalid',
        'control reference is absent, expired, cross-lease, stale-view, or semantically changed',
      );
    }
    return reference;
  }

  createAttemptPreparation({
    attemptId,
    actionClass,
    actionGrantSha256,
    observation,
    revalidation,
    refIds,
  } = {}) {
    if (typeof attemptId !== 'string' || !UUID.test(attemptId)
      || !new Set([
        'credential', 'factor_selection', 'factor', 'read', 'application',
      ]).has(actionClass)
      || this.#preparations.has(attemptId)
      || !Array.isArray(refIds) || refIds.length < 1 || refIds.length > 8) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_attempt_preparation_invalid',
        'attempt preparation requires one normalized observation and bounded control references',
      );
    }
    checkedSha256(actionGrantSha256, 'actionGrantSha256');
    const normalizedObservation = validateNormalizedBrowserKernelObservation(observation);
    const normalizedRevalidation = validateBrowserKernelTargetRevalidation(
      revalidation,
      { observation: normalizedObservation },
    );
    const selectedReferences = refIds.map(refId => (
      normalizedObservation.references.find(reference => reference.refId === refId)
    ));
    const expectedActionabilityClass = selectedReferences.some(reference => reference?.action === 'fill')
      ? 'atomic_dispatch' : 'activation';
    const revalidatedRefIds = normalizedRevalidation.bindings.map(binding => binding.currentRefId);
    if (normalizedObservation.leaseId !== this.#leaseId
      || normalizedObservation.observationSha256 !== this.#latestObservationSha256
      || normalizedRevalidation.actionabilityClass !== expectedActionabilityClass
      || new Set(refIds).size !== refIds.length
      || refIds.length !== revalidatedRefIds.length
      || refIds.some(refId => !revalidatedRefIds.includes(refId))) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_attempt_preparation_invalid',
        'attempt preparation is cross-lease, duplicate, or noncanonical',
      );
    }
    const bindings = refIds.map(refId => {
      const declared = normalizedObservation.references.find(reference => reference.refId === refId);
      if (!declared || declared.kind !== 'control') {
        throw new BrowserKernelProtocolAdapterError(
          'browser_kernel_attempt_preparation_invalid',
          'attempt reference is absent from the exact normalized observation',
        );
      }
      const transient = this.resolveControl(refId, {
        expectedEpoch: declared.epoch,
        expectedViewGeneration: normalizedObservation.viewGeneration,
        expectedFrameLineageSha256: declared.frameLineageSha256,
        expectedSemanticDigestSha256: declared.semanticDigestSha256,
        expectedResolverRecipeSha256: declared.resolverRecipeSha256,
      });
      if (transient.observationId === undefined
        || transient.frameOriginSha256 === undefined
        || transient.semanticSnapshotSha256 !== normalizedObservation.semanticSnapshotSha256
        || transient.contextLineageSha256 !== normalizedObservation.contextLineageSha256
        || transient.originHmacSha256 !== normalizedObservation.originHmacSha256
        || transient.pathHmacSha256 !== normalizedObservation.pathHmacSha256) {
        throw new BrowserKernelProtocolAdapterError(
          'browser_kernel_attempt_preparation_invalid',
          'attempt reference lacks its transient document binding',
        );
      }
      return { refId, epoch: declared.epoch };
    });
    const prepared = validateBrowserKernelAttemptPreparation({
      schema: 'apc-browser-kernel-attempt-preparation.v1',
      attemptId,
      leaseId: this.#leaseId,
      actionClass,
      observationSha256: normalizedObservation.observationSha256,
      originHmacSha256: normalizedObservation.originHmacSha256,
      pathHmacSha256: normalizedObservation.pathHmacSha256,
      actionGrantSha256,
      revalidationSha256: normalizedRevalidation.revalidationSha256,
      bindings,
      browserAuthority: false,
    }, {
      attemptId,
      leaseId: this.#leaseId,
      actionClass,
      actionGrantSha256,
      revalidationSha256: normalizedRevalidation.revalidationSha256,
      observation: normalizedObservation,
    });
    this.#preparations.set(attemptId, frozen({
      actionClass,
      actionGrantSha256,
      observationSha256: normalizedObservation.observationSha256,
      revalidationSha256: normalizedRevalidation.revalidationSha256,
      refIds: [...refIds],
      consumedRefIds: [],
    }));
    return prepared;
  }

  materializeControlOperation({
    attemptId,
    actionGrantSha256,
    observation,
    revalidation,
    refId,
    operation,
    grantSlotId = null,
    fillBindings = null,
    activationRefId = null,
    activationKind = null,
    dispatchPermit,
  } = {}) {
    const prepared = this.#preparations.get(attemptId);
    const normalizedRevalidation = validateBrowserKernelTargetRevalidation(
      revalidation,
      { observation },
    );
    const isAtomicDispatch = operation === 'control.dispatch';
    const requestedRefIds = isAtomicDispatch && Array.isArray(fillBindings)
      ? [...fillBindings.map(binding => binding?.refId), activationRefId]
      : [refId];
    if (!prepared || prepared.actionGrantSha256 !== actionGrantSha256
      || prepared.observationSha256 !== observation?.observationSha256
      || prepared.observationSha256 !== this.#latestObservationSha256
      || prepared.revalidationSha256 !== normalizedRevalidation.revalidationSha256
      || !['control.dispatch', 'control.activate'].includes(operation)
      || requestedRefIds.some(requestedRefId => !prepared.refIds.includes(requestedRefId)
        || prepared.consumedRefIds.includes(requestedRefId))) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_control_operation_unprepared',
        'control operation is detached from the exact APC attempt preparation',
      );
    }
    checkedSha256(actionGrantSha256, 'actionGrantSha256');
    const preparationSha256 = browserKernelAttemptPreparationDigest({
      schema: 'apc-browser-kernel-attempt-preparation.v1',
      attemptId,
      leaseId: this.#leaseId,
      actionClass: prepared.actionClass,
      observationSha256: prepared.observationSha256,
      originHmacSha256: observation.originHmacSha256,
      pathHmacSha256: observation.pathHmacSha256,
      actionGrantSha256,
      revalidationSha256: prepared.revalidationSha256,
      bindings: prepared.refIds.map(preparedRefId => {
        const reference = observation.references.find(item => item.refId === preparedRefId);
        return { refId: preparedRefId, epoch: reference.epoch };
      }),
      browserAuthority: false,
    });
    const normalizedPermit = validateBrowserKernelDispatchPermit(dispatchPermit, {
      attemptId,
      leaseId: this.#leaseId,
      actionGrantSha256,
      preparationSha256,
      nowMs: checkedInteger(this.#clock(), 'trusted time'),
    });
    const verifiedPermit = this.#verifyDispatchPermit(normalizedPermit);
    if (verifiedPermit && typeof verifiedPermit.then === 'function' || verifiedPermit !== true) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_dispatch_permit_unverified',
        'APC did not synchronously authenticate the post-durable-intent dispatch permit',
      );
    }
    const permitSha256 = browserKernelDispatchPermitDigest(normalizedPermit);
    if (prepared.activationConsumed === true
      || prepared.dispatchPermitSha256 !== undefined
        && prepared.dispatchPermitSha256 !== permitSha256) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_dispatch_permit_consumed',
        'post-intent permit differs from the prepared attempt or its activation was consumed',
      );
    }
    if (isAtomicDispatch) {
      if (!['credential', 'factor'].includes(prepared.actionClass)
        || !Array.isArray(fillBindings) || fillBindings.length < 1 || fillBindings.length > 3
        || typeof activationRefId !== 'string' || refId !== undefined
        || grantSlotId !== null
        || new Set(requestedRefIds).size !== requestedRefIds.length
        || requestedRefIds.length !== prepared.refIds.length
        || prepared.refIds.some(preparedRefId => !requestedRefIds.includes(preparedRefId))) {
        throw new BrowserKernelProtocolAdapterError(
          'browser_kernel_control_operation_unprepared',
          'atomic dispatch requires the complete bounded fill and activation preparation',
        );
      }
      const fills = fillBindings.map(binding => {
        if (!binding || typeof binding !== 'object' || Array.isArray(binding)
          || Object.keys(binding).sort().join(',') !== 'grantSlotId,refId'
          || typeof binding.grantSlotId !== 'string' || !UUID.test(binding.grantSlotId)) {
          throw new BrowserKernelProtocolAdapterError(
            'browser_kernel_control_operation_unprepared',
            'atomic dispatch fill requires one opaque APC custody slot per prepared field',
          );
        }
        const declared = observation.references?.find(reference => reference.refId === binding.refId);
        const transient = declared && this.resolveControl(
          binding.refId,
          { expectedEpoch: declared.epoch },
        );
        if (!transient || declared.action !== 'fill') {
          throw new BrowserKernelProtocolAdapterError(
            'browser_kernel_control_operation_unprepared',
            'atomic dispatch fill differs from its exact observed semantics',
          );
        }
        return {
          controlHandle: transient.controlHandle,
          grantSlotId: binding.grantSlotId,
          grantClass: transient.grantClass,
        };
      });
      const activationDeclared = observation.references?.find(
        reference => reference.refId === activationRefId,
      );
      const activationTransient = activationDeclared && this.resolveControl(
        activationRefId,
        { expectedEpoch: activationDeclared.epoch },
      );
      if (!activationTransient || activationDeclared.action !== 'activate'
        || ACTIVATION_KIND_BY_PURPOSE.get(activationDeclared.purpose) !== activationKind
        || prepared.actionClass === 'credential'
          && activationDeclared.purpose !== 'submit_credentials'
        || prepared.actionClass === 'factor'
          && activationDeclared.purpose !== 'submit_factor') {
        throw new BrowserKernelProtocolAdapterError(
          'browser_kernel_control_operation_unprepared',
          'atomic dispatch activation differs from its exact observed semantics',
        );
      }
      const materialized = frozen({
        operation,
        payload: {
          observationId: activationTransient.observationId,
          dispatchClass: prepared.actionClass,
          fills,
          activation: {
            controlHandle: activationTransient.controlHandle,
            activationKind,
          },
          attemptId,
          actionPermitSha256: actionGrantSha256,
          revalidationSha256: prepared.revalidationSha256,
          egressMode: 'proxy_guarded_atomic',
          stopOnFirstEgress: true,
        },
      });
      this.#preparations.set(attemptId, frozen({
        ...prepared,
        consumedRefIds: [...prepared.consumedRefIds, ...requestedRefIds],
        dispatchPermitSha256: permitSha256,
        activationConsumed: true,
      }));
      return materialized;
    }
    const declared = observation.references?.find(reference => reference.refId === refId);
    const transient = declared && this.resolveControl(refId, { expectedEpoch: declared.epoch });
    if (!transient || declared.action !== 'activate' || prepared.refIds.length !== 1
      || prepared.actionClass === 'credential'
      || prepared.actionClass === 'factor' && declared.purpose === 'submit_factor') {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_control_operation_unprepared',
        'control operation differs from its exact observed semantics or requires atomic custody',
      );
    }
    if (!['select', 'continue', 'reload'].includes(activationKind)
      || ACTIVATION_KIND_BY_PURPOSE.get(declared.purpose) !== activationKind
      || grantSlotId !== null || fillBindings !== null || activationRefId !== null) {
      throw new BrowserKernelProtocolAdapterError(
        'browser_kernel_control_operation_unprepared',
        'activation operation requires one closed activation kind',
      );
    }
    const materialized = frozen({
      operation,
      payload: {
        observationId: transient.observationId,
        controlHandle: transient.controlHandle,
        activationKind,
        dispatchClass: prepared.actionClass === 'factor' ? 'factor' : 'nonsecret',
        attemptId,
        actionPermitSha256: actionGrantSha256,
        revalidationSha256: prepared.revalidationSha256,
      },
    });
    this.#preparations.set(attemptId, frozen({
      ...prepared,
      consumedRefIds: [...prepared.consumedRefIds, refId],
      dispatchPermitSha256: permitSha256,
      activationConsumed: true,
    }));
    return materialized;
  }

  close() {
    this.#preparations.clear();
    this.#references.clear();
    this.#latestObservation = null;
    this.#latestObservationSha256 = null;
  }
}

export function browserKernelProtocolAdapterVersion() {
  return 'b3-browser-kernel-protocol-adapter-v2';
}
