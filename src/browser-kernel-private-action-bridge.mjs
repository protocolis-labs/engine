const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;

export class BrowserKernelActionBridgeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelActionBridgeError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelActionBridgeError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_action_bridge_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_action_bridge_outcome_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function uncertaintyFor(actionClass) {
  return actionClass === 'credential'
    ? 'secret_dispatch_uncertain'
    : ['factor_selection', 'factor'].includes(actionClass)
      ? 'factor_dispatch_uncertain'
      : 'nonsecret_dispatch_uncertain';
}

/**
 * APC-owned action join. It runs only after the supervisor has durably issued
 * a one-use dispatch permit. Worker output never settles an attempt: an APC
 * proxy outcome must separately produce the witness consumed by supervisor.
 */
export class BrowserKernelActionBridge {
  #adapter;
  #client;
  #resolveProxyOutcome;
  #supervisor;

  constructor({ adapter, client, supervisor, resolveProxyOutcome } = {}) {
    this.#adapter = adapter;
    this.#client = client;
    this.#supervisor = supervisor;
    callable(adapter?.materializeControlOperation, 'adapter.materializeControlOperation');
    callable(client?.dispatch, 'client.dispatch');
    callable(client?.activate, 'client.activate');
    callable(supervisor?.snapshot, 'supervisor.snapshot');
    callable(supervisor?.witnessDispatch, 'supervisor.witnessDispatch');
    callable(supervisor?.witnessZeroEgress, 'supervisor.witnessZeroEgress');
    callable(supervisor?.markAttemptUncertain, 'supervisor.markAttemptUncertain');
    this.#resolveProxyOutcome = callable(resolveProxyOutcome, 'resolveProxyOutcome');
  }

  async execute({
    attemptId,
    actionGrantSha256,
    observation,
    revalidation,
    materialization,
    dispatchPermit,
    witnessCommand,
    zeroEgressCommand = witnessCommand,
    uncertainCommand,
    timeoutMs = 10_000,
  } = {}) {
    if (typeof attemptId !== 'string' || !UUID.test(attemptId)
      || typeof actionGrantSha256 !== 'string' || !SHA256.test(actionGrantSha256)
      || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) {
      fail('browser_kernel_action_bridge_input_invalid', 'action identity or deadline is invalid');
    }
    const active = this.#supervisor.snapshot().activeAttempt;
    if (!active || active.attemptId !== attemptId
      || active.phase !== 'dispatch_intent_durable'
      || active.actionGrantSha256 !== actionGrantSha256
      || active.dispatchPermitSha256 === null
      || !['credential', 'factor_selection', 'factor', 'read', 'application']
        .includes(active.actionClass)) {
      fail('browser_kernel_action_bridge_phase_invalid', 'supervisor durable intent is absent or detached');
    }
    const operation = this.#adapter.materializeControlOperation({
      ...materialization,
      attemptId,
      actionGrantSha256,
      observation,
      revalidation,
      dispatchPermit,
    });
    let result;
    try {
      result = operation.operation === 'control.dispatch'
        ? await this.#client.dispatch({ payload: operation.payload, timeoutMs })
        : operation.operation === 'control.activate'
          ? await this.#client.activate({ payload: operation.payload, timeoutMs })
          : fail('browser_kernel_action_bridge_operation_invalid', 'adapter emitted an unsupported operation');
    } catch (error) {
      this.#supervisor.markAttemptUncertain(uncertainCommand, {
        attemptId,
        reasonCode: uncertaintyFor(active.actionClass),
      });
      throw error;
    }

    let outcome;
    try {
      outcome = await this.#resolveProxyOutcome(Object.freeze({
        attemptId,
        actionClass: active.actionClass,
        operation: operation.operation,
        result,
        actionGrantSha256: active.actionGrantSha256,
        preparationSha256: active.preparationSha256,
        originHmacSha256: observation.originHmacSha256,
        pathHmacSha256: observation.pathHmacSha256,
        dispatchPermitSha256: active.dispatchPermitSha256,
      }));
    } catch (error) {
      this.#supervisor.markAttemptUncertain(uncertainCommand, {
        attemptId,
        reasonCode: uncertaintyFor(active.actionClass),
      });
      throw error;
    }
    if (outcome?.kind === 'dispatch') {
      try {
        exact(outcome, ['kind', 'witness'], 'dispatch outcome');
      } catch (error) {
        this.#supervisor.markAttemptUncertain(uncertainCommand, {
          attemptId,
          reasonCode: uncertaintyFor(active.actionClass),
        });
        throw error;
      }
      const witness = this.#supervisor.witnessDispatch(witnessCommand, {
        attemptId,
        witness: outcome.witness,
      });
      return Object.freeze({ outcome: 'dispatch_witnessed', witness });
    }
    if (outcome?.kind === 'zero_egress') {
      try {
        exact(outcome, ['kind', 'witness'], 'zero-egress outcome');
      } catch (error) {
        this.#supervisor.markAttemptUncertain(uncertainCommand, {
          attemptId,
          reasonCode: uncertaintyFor(active.actionClass),
        });
        throw error;
      }
      const preActionRefused = result?.outcome === 'pre_action_refused'
        && result.egressDisposition === 'none'
        && ['stale', 'not_actionable'].includes(result.refusalCode)
        && result.dispatchCountDelta === 0
        && result.privateValueUseCountDelta === 0;
      const legacyNoDispatch = ['factor_selection', 'factor'].includes(active.actionClass)
        && operation.operation === 'control.activate'
        && result?.outcome === 'no_dispatch';
      if (!preActionRefused && !legacyNoDispatch) {
        this.#supervisor.markAttemptUncertain(uncertainCommand, {
          attemptId,
          reasonCode: uncertaintyFor(active.actionClass),
        });
        fail('browser_kernel_action_bridge_outcome_invalid', 'zero egress is invalid for this action');
      }
      const witness = this.#supervisor.witnessZeroEgress(zeroEgressCommand, {
        attemptId,
        witness: outcome.witness,
        preActionRefusalCode: preActionRefused ? result.refusalCode : null,
      });
      return preActionRefused
        ? Object.freeze({
          outcome: 'pre_action_refused', refusalCode: result.refusalCode, witness,
        })
        : Object.freeze({ outcome: 'zero_egress_witnessed', witness });
    }
    if (outcome?.kind === 'uncertain') {
      try {
        exact(outcome, ['kind', 'reasonCode'], 'uncertain outcome');
      } catch (error) {
        this.#supervisor.markAttemptUncertain(uncertainCommand, {
          attemptId,
          reasonCode: uncertaintyFor(active.actionClass),
        });
        throw error;
      }
      if (![
        'secret_dispatch_uncertain', 'factor_dispatch_uncertain',
        'nonsecret_dispatch_uncertain',
      ].includes(outcome.reasonCode)) {
        this.#supervisor.markAttemptUncertain(uncertainCommand, {
          attemptId,
          reasonCode: uncertaintyFor(active.actionClass),
        });
        fail('browser_kernel_action_bridge_outcome_invalid', 'proxy uncertainty code is not closed');
      }
      this.#supervisor.markAttemptUncertain(uncertainCommand, {
        attemptId,
        reasonCode: outcome.reasonCode,
      });
      return Object.freeze({ outcome: 'uncertain', reasonCode: outcome.reasonCode });
    }
    this.#supervisor.markAttemptUncertain(uncertainCommand, {
      attemptId,
      reasonCode: uncertaintyFor(active.actionClass),
    });
    fail('browser_kernel_action_bridge_outcome_invalid', 'proxy outcome is missing or invalid');
  }
}

export function browserKernelActionBridgeVersion() {
  return 'b3-browser-kernel-action-bridge-v2';
}
