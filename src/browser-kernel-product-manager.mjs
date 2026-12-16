import { createHash, randomUUID } from 'node:crypto';

import { BrowserKernelOneTimeFactorCustody } from './browser-kernel-custody.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { BrowserKernelProductFlow } from './browser-kernel-product-flow.mjs';
import { snapshotBrowserKernelUpstreamTlsTrust } from './browser-kernel-upstream-tls-trust.mjs';
import { snapshotBrowserKernelApplicationReadSelection } from './browser-kernel-application-read-result.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const CREDENTIAL_REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const MAX_FLOW_HISTORY = 10_000;

export class BrowserKernelProductManagerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProductManagerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelProductManagerError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_product_manager_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_product_manager_input_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_product_manager_input_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_product_manager_input_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function canonicalOrigin(value, field, allowLoopbackHttp) {
  let url;
  try {
    url = new URL(value);
  } catch {
    fail('browser_kernel_product_manager_input_invalid', `${field} is invalid`);
  }
  const loopback = allowLoopbackHttp === true && url.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(url.hostname);
  if ((!loopback && url.protocol !== 'https:') || url.origin !== value
    || url.username || url.password || url.hash) {
    fail('browser_kernel_product_manager_input_invalid', `${field} must be a canonical admitted origin`);
  }
  return value;
}

export function validateBrowserKernelProductStart(input, {
  allowLoopbackHttp = false,
} = {}) {
  if (typeof allowLoopbackHttp !== 'boolean') {
    fail('browser_kernel_product_manager_configuration_invalid', 'loopback policy is invalid');
  }
  // Snapshot before inspecting schema or fields. Product-start input crosses
  // multiple private boundaries, so an accessor/proxy must never decide which
  // contract applies or make a v2 field disappear during validation.
  input = snapshotBrowserKernelPlainData(input, {
    fail, code: 'browser_kernel_product_manager_input_invalid', field: 'start request',
  });
  const v2 = input?.schema === 'apc-browser-kernel-product-start.v2';
  exact(input, [
    'schema', 'flowId', 'targetUrl', 'credentialOrigin', 'allowedOrigins',
    'credentialRef', 'intentSha256', 'accountBindingSha256',
    ...(v2 ? ['upstreamTlsTrust'] : []),
  ], 'start request');
  if ((!v2 && input.schema !== 'apc-browser-kernel-product-start.v1')
    || typeof input.targetUrl !== 'string' || input.targetUrl.length > 4_096
    || !CREDENTIAL_REF.test(input.credentialRef)
    || !Array.isArray(input.allowedOrigins) || input.allowedOrigins.length > 16
    || new Set(input.allowedOrigins).size !== input.allowedOrigins.length) {
    fail('browser_kernel_product_manager_input_invalid', 'start request is invalid');
  }
  let target;
  try {
    target = new URL(input.targetUrl);
  } catch {
    fail('browser_kernel_product_manager_input_invalid', 'target URL is invalid');
  }
  if (target.username || target.password || target.hash) {
    fail(
      'browser_kernel_product_manager_input_invalid',
      'target URL cannot contain embedded credentials or a fragment',
    );
  }
  canonicalOrigin(target.origin, 'target origin', allowLoopbackHttp);
  canonicalOrigin(input.credentialOrigin, 'credential origin', allowLoopbackHttp);
  input.allowedOrigins.forEach((origin, index) =>
    canonicalOrigin(origin, `allowedOrigins[${index}]`, allowLoopbackHttp));
  let upstreamTlsTrust;
  if (v2) {
    const admittedOrigins = Object.freeze([...new Set([
      target.origin, input.credentialOrigin, ...input.allowedOrigins,
    ])].sort());
    try {
      upstreamTlsTrust = snapshotBrowserKernelUpstreamTlsTrust(input.upstreamTlsTrust, admittedOrigins);
    } catch {
      fail('browser_kernel_product_manager_input_invalid', 'upstream TLS trust is invalid');
    }
  }
  return Object.freeze({
    schema: input.schema,
    flowId: identity(input.flowId, 'flowId'),
    targetUrl: target.href,
    credentialOrigin: input.credentialOrigin,
    allowedOrigins: Object.freeze([...input.allowedOrigins]),
    credentialRef: input.credentialRef,
    intentSha256: digest(input.intentSha256, 'intentSha256'),
    accountBindingSha256: digest(input.accountBindingSha256, 'accountBindingSha256'),
    ...(v2 ? { upstreamTlsTrust } : {}),
  });
}

export function validateBrowserKernelProductRead(input, {
  allowLoopbackHttp = false,
} = {}) {
  if (typeof allowLoopbackHttp !== 'boolean') {
    fail('browser_kernel_product_manager_configuration_invalid', 'loopback policy is invalid');
  }
  exact(input, ['schema', 'flowId', 'targetUrl', 'intentSha256'], 'read request');
  if (input.schema !== 'apc-browser-kernel-product-read.v1'
    || typeof input.targetUrl !== 'string' || input.targetUrl.length > 4_096) {
    fail('browser_kernel_product_manager_input_invalid', 'read request is invalid');
  }
  let target;
  try {
    target = new URL(input.targetUrl);
  } catch {
    fail('browser_kernel_product_manager_input_invalid', 'read target URL is invalid');
  }
  canonicalOrigin(target.origin, 'read target origin', allowLoopbackHttp);
  if (target.username || target.password || target.hash) {
    fail(
      'browser_kernel_product_manager_input_invalid',
      'read target cannot contain embedded credentials or a fragment',
    );
  }
  return Object.freeze({
    schema: input.schema,
    flowId: identity(input.flowId, 'flowId'),
    targetUrl: target.href,
    intentSha256: digest(input.intentSha256, 'intentSha256'),
  });
}

export function validateBrowserKernelProductApplicationRead(input, options = {}) {
  const value = snapshotBrowserKernelPlainData(input, {
    fail, code: 'browser_kernel_product_manager_input_invalid', field: 'selected read request',
  });
  exact(value, ['schema', 'flowId', 'targetUrl', 'intentSha256', 'operationId', 'arguments'], 'selected read request');
  const { operationId, arguments: args, ...base } = value;
  return Object.freeze({ ...validateBrowserKernelProductRead(base, options),
    ...snapshotBrowserKernelApplicationReadSelection({ operationId, arguments: args }) });
}

export function validateBrowserKernelProductFollow(input) {
  exact(input, ['schema', 'flowId', 'intentSha256', 'intentTerms'], 'follow request');
  if (input.schema !== 'apc-browser-kernel-product-follow.v1'
    || !Array.isArray(input.intentTerms) || input.intentTerms.length < 1
    || input.intentTerms.length > 8 || new Set(input.intentTerms).size !== input.intentTerms.length
    || input.intentTerms.some(term => typeof term !== 'string'
      || !/^[a-z0-9][a-z0-9_-]{0,31}$/u.test(term))) {
    fail('browser_kernel_product_manager_input_invalid', 'follow request is invalid');
  }
  return Object.freeze({
    schema: input.schema,
    flowId: identity(input.flowId, 'flowId'),
    intentSha256: digest(input.intentSha256, 'intentSha256'),
    intentTerms: Object.freeze([...input.intentTerms]),
  });
}

/** APC coordinator owner for multiple isolated, never-reused product flows. */
export class BrowserKernelProductManager {
  #acquireFactor;
  #allowLoopbackHttp;
  #closed = false;
  #closePending = null;
  #createProductFlow;
  #flowIds = new Set();
  #flows = new Map();
  #maximumFlows;

  constructor({
    createProductFlow,
    acquireFactor,
    maximumFlows = 16,
    allowLoopbackHttp = false,
  } = {}) {
    this.#createProductFlow = callable(createProductFlow, 'createProductFlow');
    this.#acquireFactor = callable(acquireFactor, 'acquireFactor');
    if (!Number.isSafeInteger(maximumFlows) || maximumFlows < 1 || maximumFlows > 64
      || typeof allowLoopbackHttp !== 'boolean') {
      fail('browser_kernel_product_manager_configuration_invalid', 'flow bound is invalid');
    }
    this.#maximumFlows = maximumFlows;
    this.#allowLoopbackHttp = allowLoopbackHttp;
  }

  #assertLive() {
    if (this.#closed) fail('browser_kernel_product_manager_closed', 'product manager is closed');
  }

  #reserve(request) {
    if (this.#flowIds.has(request.flowId)) {
      fail('browser_kernel_product_flow_replay', 'flow identity was already used');
    }
    if (this.#flowIds.size >= MAX_FLOW_HISTORY) {
      fail(
        'browser_kernel_product_manager_history_capacity',
        'product flow identity history capacity is exhausted',
      );
    }
    if (this.#flows.size >= this.#maximumFlows) {
      fail('browser_kernel_product_manager_capacity', 'active flow capacity is exhausted');
    }
    let resolveProduct;
    const record = {
      flowId: request.flowId,
      targetUrl: request.targetUrl,
      intentSha256: request.intentSha256,
      product: null,
      factorySettled: false,
      productReady: new Promise(resolve => { resolveProduct = resolve; }),
      resolveProduct,
      closeRequested: false,
      closeReason: null,
      closePromise: null,
      closeComplete: false,
      state: 'starting',
    };
    this.#flowIds.add(request.flowId);
    this.#flows.set(request.flowId, record);
    return record;
  }

  #release(record) {
    if (this.#flows.get(record.flowId) === record) this.#flows.delete(record.flowId);
  }

  #settleFactory(record, product) {
    if (record.factorySettled) return;
    record.factorySettled = true;
    record.resolveProduct(product);
  }

  #productRecord(flowId) {
    const record = this.#flows.get(flowId);
    if (!record || record.product === null || record.state === 'starting') {
      fail('browser_kernel_product_flow_unknown', 'product flow is unknown');
    }
    return record;
  }

  #closeRecord(record, reasonCode) {
    record.closeRequested = true;
    record.closeReason ??= reasonCode;
    if (record.closeComplete) return Promise.resolve();
    if (record.closePromise !== null) return record.closePromise;
    record.closePromise = (async () => {
      const product = record.factorySettled ? record.product : await record.productReady;
      if (product !== null) {
        record.state = 'closing';
        await product.close(record.closeReason);
      }
      record.closeComplete = true;
      record.state = 'closed';
      this.#release(record);
    })().catch(error => {
      // A failed close leaves its exact product owner reachable for an explicit
      // retry.  Dropping this record would make a live private flow unreachable.
      record.state = 'close_failed';
      throw error;
    }).finally(() => { record.closePromise = null; });
    return record.closePromise;
  }

  async #closeAfterOperationFailure(record, reasonCode) {
    if (record.product === null || record.closeComplete) return;
    try { await this.#closeRecord(record, reasonCode); } catch {
      // The failed close remains in #flows for closeFlow()/close() recovery.
    }
  }

  async #closeIfNotResumable(record, product, reasonCode) {
    let resumable = false;
    try { resumable = product.status().state === 'waiting_factor'; } catch {}
    if (!resumable) await this.#closeAfterOperationFailure(record, reasonCode);
  }

  async start(input) {
    this.#assertLive();
    const request = validateBrowserKernelProductStart(input, {
      allowLoopbackHttp: this.#allowLoopbackHttp,
    });
    const record = this.#reserve(request);
    try {
      // Deferring the factory one microtask gives closeFlow()/close() a chance
      // to cancel an unstarted reservation without ever publishing a product.
      const product = await Promise.resolve().then(() => (
        record.closeRequested || this.#closed ? null : this.#createProductFlow(request)
      ));
      if (!(product instanceof BrowserKernelProductFlow)) {
        this.#settleFactory(record, null);
        if (record.closeRequested || this.#closed) {
          fail('browser_kernel_product_flow_closed', 'product flow was closed before creation');
        }
        fail('browser_kernel_product_manager_factory_invalid', 'factory did not return one private product flow');
      }
      record.product = product;
      this.#settleFactory(record, product);
      if (record.closeRequested || this.#closed) {
        await this.#closeRecord(record, record.closeReason ?? 'product_start_cancelled');
        fail('browser_kernel_product_flow_closed', 'product flow was closed during creation');
      }
      const status = product.status();
      if (status.flowId !== request.flowId) {
        fail('browser_kernel_product_manager_factory_invalid', 'factory flow differs from the request');
      }
      record.state = 'active';
      const result = await product.start();
      if (record.closeRequested || this.#closed) {
        await this.#closeRecord(record, record.closeReason ?? 'product_start_cancelled');
        fail('browser_kernel_product_flow_closed', 'product flow was closed while starting');
      }
      return result;
    } catch (error) {
      this.#settleFactory(record, null);
      if (record.product === null) this.#release(record);
      else await this.#closeAfterOperationFailure(record, 'product_start_failed');
      throw error;
    }
  }

  status({ flowId } = {}) {
    this.#assertLive();
    return this.#productRecord(identity(flowId, 'flowId')).product.status();
  }

  async continueOtp(input) {
    this.#assertLive();
    exact(input, ['schema', 'flowId', 'challengeSha256', 'factorRef'], 'factor request');
    if (input.schema !== 'apc-browser-kernel-product-factor.v1'
      || !CREDENTIAL_REF.test(input.factorRef)) {
      fail('browser_kernel_product_manager_input_invalid', 'factor request is invalid');
    }
    const flowId = identity(input.flowId, 'flowId');
    const challengeSha256 = digest(input.challengeSha256, 'challengeSha256');
    const record = this.#productRecord(flowId);
    const { product } = record;
    const acquired = await this.#acquireFactor(Object.freeze({
      schema: 'apc-browser-kernel-factor-acquisition.v1',
      flowId,
      challengeSha256,
      factorRef: input.factorRef,
    }));
    if (!acquired || typeof acquired !== 'object' || Array.isArray(acquired)
      || Object.keys(acquired).sort().join(',') !== [
        'factorCustody', 'factorCustodyBindingSha256', 'factorSlotId',
      ].sort().join(',')
      || !(acquired.factorCustody instanceof BrowserKernelOneTimeFactorCustody)) {
      acquired?.factorCustody?.destroy?.();
      fail('browser_kernel_product_manager_factor_invalid', 'factor acquisition was invalid');
    }
    let factorSlotId;
    let factorCustodyBindingSha256;
    try {
      factorSlotId = identity(acquired.factorSlotId, 'factorSlotId');
      factorCustodyBindingSha256 = digest(
        acquired.factorCustodyBindingSha256, 'factorCustodyBindingSha256',
      );
    } catch (error) {
      acquired.factorCustody.destroy();
      throw error;
    }
    try {
      return await product.continueOtp({
        challengeSha256,
        factorCustody: acquired.factorCustody,
        factorSlotId,
        factorCustodyBindingSha256,
      });
    } catch (error) {
      await this.#closeIfNotResumable(record, product, 'factor_continuation_failed');
      throw error;
    }
  }

  async continueOtpDirect(input) {
    this.#assertLive();
    exact(input, [
      'schema', 'flowId', 'challengeSha256', 'factorValue',
    ], 'direct factor request');
    if (input.schema !== 'apc-browser-kernel-product-direct-factor.v1'
      || typeof input.factorValue !== 'string'
      || !/^[0-9A-Za-z-]{4,16}$/u.test(input.factorValue)) {
      fail('browser_kernel_product_manager_input_invalid', 'direct factor request is invalid');
    }
    const flowId = identity(input.flowId, 'flowId');
    const challengeSha256 = digest(input.challengeSha256, 'challengeSha256');
    const record = this.#productRecord(flowId);
    const { product } = record;
    const factorBytes = Buffer.from(input.factorValue, 'utf8');
    const factorSlotId = randomUUID();
    const factorCustodyBindingSha256 = createHash('sha256')
      .update('APC-BROWSER-KERNEL-DIRECT-FACTOR-CUSTODY-V1\0')
      .update(flowId).update('\0').update(challengeSha256).update('\0')
      .update(factorSlotId).update('\0').update(randomUUID()).digest('hex');
    const factorCustody = new BrowserKernelOneTimeFactorCustody({
      factorBytes,
      slot: Object.freeze({ grantSlotId: factorSlotId, grantClass: 'otp' }),
      expiresAtMs: Date.now() + 60_000,
    });
    factorBytes.fill(0);
    try {
      return await product.continueOtp({
        challengeSha256,
        factorCustody,
        factorSlotId,
        factorCustodyBindingSha256,
      });
    } catch (error) {
      factorCustody.destroy();
      await this.#closeIfNotResumable(record, product, 'direct_factor_continuation_failed');
      throw error;
    } finally {
      try { input.factorValue = ''; } catch {}
    }
  }

  async selectFactor(input) {
    this.#assertLive();
    exact(input, ['schema', 'flowId', 'challengeSha256', 'method'], 'factor selection request');
    if (input.schema !== 'apc-browser-kernel-product-factor-selection.v1'
      || !['push', 'webauthn'].includes(input.method)) {
      fail('browser_kernel_product_manager_input_invalid', 'factor selection request is invalid');
    }
    const flowId = identity(input.flowId, 'flowId');
    const record = this.#productRecord(flowId);
    const { product } = record;
    try {
      return await product.selectFactor({
        challengeSha256: digest(input.challengeSha256, 'challengeSha256'),
        method: input.method,
      });
    } catch (error) {
      await this.#closeIfNotResumable(record, product, 'factor_selection_failed');
      throw error;
    }
  }

  async read(input) {
    this.#assertLive();
    const request = validateBrowserKernelProductRead(input, {
      allowLoopbackHttp: this.#allowLoopbackHttp,
    });
    return this.#productRecord(request.flowId).product.read(request);
  }

  async discover(input) {
    this.#assertLive();
    const request = validateBrowserKernelProductRead(input, {
      allowLoopbackHttp: this.#allowLoopbackHttp,
    });
    return this.#productRecord(request.flowId).product.discover(request);
  }

  async executeApplicationRead(input) {
    this.#assertLive();
    const request = validateBrowserKernelProductApplicationRead(input, { allowLoopbackHttp: this.#allowLoopbackHttp });
    const record = this.#productRecord(request.flowId);
    if (request.targetUrl !== record.targetUrl || request.intentSha256 !== record.intentSha256) {
      fail('browser_kernel_product_manager_input_invalid', 'selected read differs from its original target or intent');
    }
    return record.product.executeApplicationRead(request);
  }

  async follow(input) {
    this.#assertLive();
    const request = validateBrowserKernelProductFollow(input);
    return this.#productRecord(request.flowId).product.follow(request);
  }

  async closeFlow({ flowId, reasonCode = 'product_flow_closed' } = {}) {
    this.#assertLive();
    const id = identity(flowId, 'flowId');
    const record = this.#flows.get(id);
    if (!record) return Object.freeze({ status: 'already_absent', flowId: id });
    await this.#closeRecord(record, reasonCode);
    return Object.freeze({ status: 'closed', flowId: id });
  }

  async close() {
    this.#closed = true;
    if (this.#closePending !== null) return this.#closePending;
    this.#closePending = (async () => {
      const results = await Promise.allSettled(
        [...this.#flows.values()].map(record => this.#closeRecord(record, 'manager_closed')),
      );
      const failure = results.find(result => result.status === 'rejected');
      if (failure) throw failure.reason;
    })().finally(() => { this.#closePending = null; });
    return this.#closePending;
  }
}

export function browserKernelProductManagerVersion() {
  return 'b3-browser-kernel-product-manager-v3';
}
