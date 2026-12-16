import { createHash, randomUUID } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  BrowserKernelFlowCustodyRouter,
  BrowserKernelFormCredentialCustody,
} from './browser-kernel-custody.mjs';
import { BrowserKernelProductFlow } from './browser-kernel-product-flow.mjs';
import {
  BrowserKernelProductManager,
  validateBrowserKernelProductStart,
} from './browser-kernel-product-manager.mjs';
import { brokerAccountBinding, EphemeralFormCredential } from './credential-packet.mjs';
import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const MAX_CREDENTIAL_LIFETIME_MS = 5 * 60 * 1_000;

export class BrowserKernelProductBootstrapError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProductBootstrapError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelProductBootstrapError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_product_bootstrap_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_product_bootstrap_allocation_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function sameRequest(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function plain(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_product_bootstrap_binding_invalid', field,
  });
}

function allocationCleanup(allocation) {
  // Capture an owner before validating the complete product allocation. A
  // malformed result may already own a live runtime. Never invoke getters to
  // discover its cleanup capability, and never replace its captured teardown.
  const options = {
    fail, code: 'browser_kernel_product_bootstrap_allocation_invalid', field: 'allocation owner',
  };
  try {
    const owner = snapshotBrowserKernelResourceRecord(allocation, { methods: ['teardown'] }, options);
    return async () => {
      await settleBrowserKernelPortValue(owner.teardown({ reasonCode: 'product_bootstrap_failed' }));
    };
  } catch {}
  try {
    const { privateFlow } = snapshotBrowserKernelResourceRecord(allocation, { data: ['privateFlow'] }, options);
    const owner = snapshotBrowserKernelResourceRecord(privateFlow, { methods: ['destroy'] }, options);
    return async () => {
      await settleBrowserKernelPortValue(owner.destroy({ reason: 'product_bootstrap_failed' }));
    };
  } catch {
    return null;
  }
}

/**
 * Dedicated APC process owner for one broker-materialized Browser Kernel login.
 *
 * The inherited credential never enters coordinator JSON. The owner binds it
 * to one exact public start request, transfers it once into flow custody, and
 * destroys it on mismatch, allocation failure, manager close, or teardown.
 */
export class BrowserKernelProductBootstrap {
  #allocateFlow;
  #clock;
  #credential;
  #credentialLifetimeMs;
  #expectedStart;
  #manager;
  #newIdentity;
  #failedAllocationCleanups = new Set();
  #pendingCustodies = new Set();
  #closed = false;
  #closing = null;

  constructor({
    credential,
    expectedStart,
    allocateFlow,
    acquireFactor,
    credentialLifetimeMs = 120_000,
    allowLoopbackHttp = false,
    clock = Date.now,
    newIdentity = randomUUID,
  } = {}) {
    if (!(credential instanceof EphemeralFormCredential) || credential.destroyed === true) {
      fail(
        'browser_kernel_product_bootstrap_credential_invalid',
        'one live inherited form credential is required',
      );
    }
    try {
      this.#clock = callable(clock, 'clock');
      this.#newIdentity = callable(newIdentity, 'newIdentity');
      this.#allocateFlow = callable(allocateFlow, 'allocateFlow');
      callable(acquireFactor, 'acquireFactor');
      if (!Number.isSafeInteger(credentialLifetimeMs) || credentialLifetimeMs < 1
        || credentialLifetimeMs > MAX_CREDENTIAL_LIFETIME_MS
        || typeof allowLoopbackHttp !== 'boolean') {
        fail(
          'browser_kernel_product_bootstrap_configuration_invalid',
          'credential lifetime or loopback policy is invalid',
        );
      }
      const admitted = validateBrowserKernelProductStart(plain(expectedStart, 'expected start'), { allowLoopbackHttp });
      const targetOrigin = new URL(admitted.targetUrl).origin;
      const accountBindingSha256 = sha256(canonicalJson(
        brokerAccountBinding(admitted.credentialRef, targetOrigin),
      ));
      if (credential.reference !== admitted.credentialRef
        || admitted.accountBindingSha256 !== accountBindingSha256) {
        fail(
          'browser_kernel_product_bootstrap_binding_invalid',
          'inherited credential and exact product request are not bound',
        );
      }
      this.#credential = credential;
      this.#expectedStart = admitted;
      this.#credentialLifetimeMs = credentialLifetimeMs;
      this.#manager = new BrowserKernelProductManager({
        maximumFlows: 1,
        allowLoopbackHttp,
        acquireFactor,
        createProductFlow: request => this.#createProductFlow(request),
      });
    } catch (error) {
      credential.destroy();
      throw error;
    }
  }

  async #createProductFlow(request) {
    if (!sameRequest(request, this.#expectedStart) || this.#credential === null) {
      this.#credential?.destroy();
      this.#credential = null;
      fail(
        'browser_kernel_product_bootstrap_binding_invalid',
        'product start differs from the dedicated broker bootstrap',
      );
    }
    const credential = this.#credential;
    this.#credential = null;
    let custodyRouter;
    let allocation;
    let cleanup = null;
    try {
      const nowMs = this.#clock();
      if (!Number.isSafeInteger(nowMs) || nowMs < 0
        || !Number.isSafeInteger(nowMs + this.#credentialLifetimeMs)) {
        fail('browser_kernel_product_bootstrap_configuration_invalid', 'clock is invalid');
      }
      const credentialSlots = Object.freeze([
        Object.freeze({ grantSlotId: this.#newIdentity(), grantClass: 'username' }),
        Object.freeze({ grantSlotId: this.#newIdentity(), grantClass: 'password' }),
      ]);
      custodyRouter = new BrowserKernelFlowCustodyRouter({
        credentialCustody: new BrowserKernelFormCredentialCustody({
          credential,
          slots: credentialSlots,
          expiresAtMs: nowMs + this.#credentialLifetimeMs,
          clock: this.#clock,
        }),
      });
      this.#pendingCustodies.add(custodyRouter);
      if (this.#closed) {
        fail('browser_kernel_product_bootstrap_closed', 'product bootstrap closed before allocation');
      }
      const credentialCustodyBindingSha256 = sha256(canonicalJson({
        schema: 'apc-browser-kernel-credential-custody-binding.v1',
        flowId: request.flowId,
        credentialRef: request.credentialRef,
        intentSha256: request.intentSha256,
        slots: credentialSlots,
        expiresAtMs: nowMs + this.#credentialLifetimeMs,
        privateValuesIncluded: false,
      }));
      const allocated = await settleBrowserKernelPortValue(this.#allocateFlow(Object.freeze({
        schema: 'apc-browser-kernel-product-allocation.v1',
        request,
        custodyRouter,
        credentialSlots,
        credentialCustodyBindingSha256,
      })));
      allocation = allocated.value;
      cleanup = allocationCleanup(allocation);
      if (this.#closed) {
        fail('browser_kernel_product_bootstrap_closed', 'product bootstrap closed during allocation');
      }
      allocation = snapshotBrowserKernelShallowRecord(allocation, {
        fail, code: 'browser_kernel_product_bootstrap_allocation_invalid', field: 'flow allocation',
      });
      const allocationKeys = [
        'authenticatedFollow', 'authenticatedRead', 'coordinator', 'privateFlow', 'supervisor',
        'verification', 'teardown',
      ];
      if (Object.hasOwn(allocation ?? {}, 'sessionCheckpoint')) allocationKeys.push('sessionCheckpoint');
      if (Object.hasOwn(allocation ?? {}, 'discoverApplication')) allocationKeys.push('discoverApplication');
      if (Object.hasOwn(allocation ?? {}, 'executeApplicationRead')) allocationKeys.push('executeApplicationRead');
      exact(allocation, allocationKeys, 'flow allocation');
      const resource = (value, methods, field) => snapshotBrowserKernelResourceRecord(value, { methods }, {
        fail, code: 'browser_kernel_product_bootstrap_allocation_invalid', field,
      });
      const operations = ['authenticatedFollow', 'authenticatedRead', 'teardown'];
      if (Object.hasOwn(allocation, 'sessionCheckpoint')) operations.push('sessionCheckpoint');
      if (Object.hasOwn(allocation, 'discoverApplication')) operations.push('discoverApplication');
      if (Object.hasOwn(allocation, 'executeApplicationRead')) operations.push('executeApplicationRead');
      const captured = Object.freeze({
        ...resource(allocated.value, operations, 'allocation operations'),
        coordinator: resource(allocation.coordinator, ['run'], 'allocation coordinator'),
        privateFlow: resource(allocation.privateFlow, ['destroy'], 'allocation private flow'),
        supervisor: resource(allocation.supervisor, ['snapshot'], 'allocation supervisor'),
        verification: plain(allocation.verification, 'allocation verification'),
      });
      return new BrowserKernelProductFlow({
        ...captured,
        custodyRouter,
        credentialSlots,
        credentialCustodyBindingSha256,
        clock: this.#clock,
      });
    } catch (error) {
      // Zero custody before awaiting cleanup: a hung owner cannot extend the
      // lifetime of a packet that no product flow accepted.
      try { custodyRouter?.destroy(); } finally { credential.destroy(); }
      if (cleanup !== null) {
        this.#failedAllocationCleanups.add(cleanup);
        try {
          await cleanup();
          this.#failedAllocationCleanups.delete(cleanup);
        } catch (cleanupCause) {
          const failure = new BrowserKernelProductBootstrapError(
            'browser_kernel_product_bootstrap_cleanup_pending',
            'failed product allocation still has a retained cleanup owner',
          );
          failure.cause = error;
          failure.cleanupCause = cleanupCause;
          throw failure;
        }
      }
      throw error;
    } finally {
      this.#pendingCustodies.delete(custodyRouter);
    }
  }

  start(input) {
    if (this.#closed) {
      fail('browser_kernel_product_bootstrap_closed', 'product bootstrap is closed');
    }
    try { input = plain(input, 'product start'); } catch (error) {
      this.#credential?.destroy();
      this.#credential = null;
      throw error;
    }
    if (!sameRequest(input, this.#expectedStart)) {
      this.#credential?.destroy();
      this.#credential = null;
      fail(
        'browser_kernel_product_bootstrap_binding_invalid',
        'product start differs from the dedicated broker bootstrap',
      );
    }
    return this.#manager.start(input);
  }

  status(input) {
    return this.#manager.status(input);
  }

  continueOtp(input) {
    return this.#manager.continueOtp(input);
  }

  continueOtpDirect(input) {
    return this.#manager.continueOtpDirect(input);
  }

  selectFactor(input) {
    return this.#manager.selectFactor(input);
  }

  read(input) {
    return this.#manager.read(input);
  }

  discover(input) {
    return this.#manager.discover(input);
  }

  executeApplicationRead(input) {
    return this.#manager.executeApplicationRead(input);
  }

  follow(input) {
    return this.#manager.follow(input);
  }

  closeFlow(input) {
    return this.#manager.closeFlow(input);
  }

  get failedAllocationCleanupCount() { return this.#failedAllocationCleanups.size; }

  close() {
    if (this.#closing !== null) return this.#closing;
    this.#closed = true;
    this.#credential?.destroy();
    this.#credential = null;
    for (const custody of this.#pendingCustodies) custody.destroy();
    const operation = (async () => {
      const failures = [];
      try { await this.#manager.close(); } catch (error) { failures.push(error); }
      for (const cleanup of [...this.#failedAllocationCleanups]) {
        try {
          await cleanup();
          this.#failedAllocationCleanups.delete(cleanup);
        } catch (error) { failures.push(error); }
      }
      if (failures.length) throw new AggregateError(failures, 'product bootstrap cleanup remains pending');
    })();
    this.#closing = operation.finally(() => { this.#closing = null; });
    return this.#closing;
  }
}

export function browserKernelProductBootstrapVersion() {
  return 'b3-browser-kernel-product-bootstrap-v2';
}
