const STATE_OPERATIONS = new Set([
  'state.observe', 'state.resolve', 'state.revalidate', 'state.await', 'session.probe',
]);

export class BrowserKernelObservationBridgeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelObservationBridgeError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelObservationBridgeError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_observation_bridge_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

/**
 * Private APC join from one validated worker state exchange to the existing
 * protocol adapter and BrowserKernelSupervisor. Wire handles remain transient;
 * only the adapter's committed observation reaches the supervisor/journal.
 */
export class BrowserKernelObservationBridge {
  #active = null;
  #adapter;
  #bindObservationDocument;
  #documentWitnessFor;
  #flowExpiresAtMs;
  #prepareDocumentWitness;
  #supervisor;

  constructor({ adapter, supervisor, documentWitnessFor, bindObservationDocument,
    prepareDocumentWitness = () => true, flowExpiresAtMs } = {}) {
    this.#adapter = adapter;
    this.#supervisor = supervisor;
    callable(adapter?.adaptObservation, 'adapter.adaptObservation');
    callable(supervisor?.recordObservation, 'supervisor.recordObservation');
    this.#documentWitnessFor = callable(documentWitnessFor, 'documentWitnessFor');
    this.#bindObservationDocument = callable(
      bindObservationDocument,
      'bindObservationDocument',
    );
    this.#prepareDocumentWitness = callable(
      prepareDocumentWitness,
      'prepareDocumentWitness',
    );
    if (!Number.isSafeInteger(flowExpiresAtMs) || flowExpiresAtMs < 1) {
      fail('browser_kernel_observation_bridge_configuration_invalid', 'flow expiry is invalid');
    }
    this.#flowExpiresAtMs = flowExpiresAtMs;
  }

  onValidatedExchange = ({ request, response } = {}) => {
    if (!STATE_OPERATIONS.has(request?.operation)) {
      if (this.#active !== null) {
        fail('browser_kernel_observation_bridge_exchange_invalid', 'a non-state exchange interrupted state adaptation');
      }
      return true;
    }
    const active = this.#active;
    if (active === null || active.operation !== request.operation || active.recorded !== null) {
      fail('browser_kernel_observation_bridge_exchange_invalid', 'state exchange was absent, duplicated, or unexpected');
    }
    if (response?.status !== 'ok') {
      // A validated fixed-vocabulary refusal contains no observation to join.
      // Preserve the worker refusal for the private client instead of turning
      // it into a transport failure by asking the outer observer for a
      // document witness that cannot exist.
      return true;
    }
    const documentWitness = this.#documentWitnessFor(Object.freeze({
      request,
      response,
      sourceSequence: active.sourceSequence,
    }));
    if (documentWitness && typeof documentWitness.then === 'function') {
      fail('browser_kernel_observation_bridge_witness_invalid', 'document witness must be available synchronously');
    }
    const adapted = this.#adapter.adaptObservation({
      request,
      response,
      sourceSequence: active.sourceSequence,
      flowExpiresAtMs: this.#flowExpiresAtMs,
      documentWitness,
    });
    const normalized = request.operation === 'state.revalidate'
      ? adapted.observation : adapted;
    const bound = this.#bindObservationDocument(Object.freeze({
      observationSha256: normalized.observationSha256,
      documentGeneration: documentWitness.documentGeneration,
      viewGeneration: normalized.viewGeneration,
      semanticSnapshotSha256: normalized.semanticSnapshotSha256,
      contextLineageSha256: normalized.contextLineageSha256,
      proxySequence: documentWitness.proxySequence,
    }));
    if (bound && typeof bound.then === 'function' || bound !== true) {
      fail(
        'browser_kernel_observation_bridge_witness_invalid',
        'normalized observation was not synchronously bound to its exact outer document',
      );
    }
    // Bind before publishing to the supervisor. A document race therefore
    // consumes/refuses only the source observation and cannot advance APC's
    // authoritative latest-observation state with evidence that never joined
    // the independently witnessed document.
    active.recorded = this.#supervisor.recordObservation(active.command, normalized);
    active.adapted = adapted;
    return true;
  };

  async #record({ client, command, sourceSequence, operation, invoke,
    project = observation => observation }) {
    if (this.#active !== null || !Number.isSafeInteger(sourceSequence) || sourceSequence < 0) {
      fail('browser_kernel_observation_bridge_phase_invalid', 'only one ordered state exchange may be active');
    }
    callable(invoke, 'state invocation');
    callable(project, 'state projection');
    const active = {
      command, sourceSequence, operation, recorded: null, result: null, adapted: null,
    };
    this.#active = active;
    try {
      const prepared = await this.#prepareDocumentWitness(Object.freeze({
        sourceSequence,
        operation,
        deadlineAtMs: Number.isSafeInteger(command?.deadlineMs)
          ? Math.min(command.deadlineMs, this.#flowExpiresAtMs)
          : this.#flowExpiresAtMs,
      }));
      if (prepared !== true) {
        fail(
          'browser_kernel_observation_bridge_witness_invalid',
          'outer document witness refresh was not proved',
        );
      }
      active.result = await invoke(client);
      if (active.recorded === null) {
        fail('browser_kernel_observation_bridge_exchange_invalid', 'validated state exchange was not adapted');
      }
      return project(active.recorded, active.result, active.adapted);
    } finally {
      this.#active = null;
    }
  }

  observe({ client, command, sourceSequence, purpose = 'progress', maximumControls = 16,
    timeoutMs = 10_000 } = {}) {
    return this.#record({
      client, command, sourceSequence, operation: 'state.observe',
      invoke: value => value.observe({ purpose, maximumControls, timeoutMs }),
    });
  }

  resolveAffordance({ client, command, sourceSequence, intentTerms,
    timeoutMs = 10_000 } = {}) {
    return this.#record({
      client, command, sourceSequence, operation: 'state.resolve',
      invoke: value => value.resolveAffordance({ intentTerms, maximumControls: 1, timeoutMs }),
      project: (observation, result) => Object.freeze({
        observation,
        candidate: Object.freeze({ ...result.candidate }),
      }),
    });
  }

  revalidateTargets({ client, command, sourceSequence, observation, refIds,
    actionabilityClass, timeoutMs = 10_000 } = {}) {
    const payload = callable(
      this.#adapter?.materializeRevalidation,
      'adapter.materializeRevalidation',
    ).call(this.#adapter, {
      observation,
      refIds,
      actionabilityClass,
    });
    return this.#record({
      client,
      command,
      sourceSequence,
      operation: 'state.revalidate',
      invoke: value => value.revalidateTargets({ payload, timeoutMs }),
      project: (recorded, _result, adapted) => Object.freeze({
        observation: recorded,
        revalidation: adapted.revalidation,
      }),
    });
  }

  awaitState({ client, command, sourceSequence, expectedStates,
    timeoutMs = 15_000, timeoutDisposition } = {}) {
    return this.#record({
      client, command, sourceSequence, operation: 'state.await',
      invoke: value => value.awaitState({ expectedStates, timeoutMs,
        ...(timeoutDisposition === undefined ? {} : { timeoutDisposition }) }),
    });
  }

  probeSession({ client, command, sourceSequence, verificationClass,
    verificationPermitSha256, freshnessNonceSha256,
    expectedApplicationOriginSha256,
    timeoutMs = 15_000 } = {}) {
    return this.#record({
      client, command, sourceSequence, operation: 'session.probe',
      invoke: value => value.probeSession({
        verificationClass,
        verificationPermitSha256,
        freshnessNonceSha256,
        expectedApplicationOriginSha256,
        timeoutMs,
      }),
      project: (observation, result) => Object.freeze({
        observation,
        sourceDocumentGeneration: result.sourceDocumentGeneration,
        finalDocumentGeneration: result.finalDocumentGeneration,
        sameContext: result.sameContext,
        freshRead: result.freshRead,
        candidateOnly: result.candidateOnly,
      }),
    });
  }
}

export function browserKernelObservationBridgeVersion() {
  return 'b3-browser-kernel-observation-bridge-v2';
}
