import { randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const REQUEST_SCHEMA = 'apc-browser-kernel-proxy-control-request.v1';
const RESPONSE_SCHEMA = 'apc-browser-kernel-proxy-control-response.v1';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_FRAME_BYTES = 8 * 1_024;
const OPERATIONS = new Set(['begin', 'checkpoint', 'finish', 'snapshot']);

export class BrowserKernelProxyChannelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProxyChannelError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelProxyChannelError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_proxy_channel_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_proxy_channel_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_proxy_channel_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_proxy_channel_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function validateRequest(value) {
  exact(value, [
    'schema', 'requestId', 'leaseId', 'sequence', 'deadlineAtMs',
    'operation', 'attemptId', 'dispatchClass', 'permitSha256',
  ], 'proxy request');
  if (value.schema !== REQUEST_SCHEMA || !Number.isSafeInteger(value.sequence)
    || value.sequence < 0 || !Number.isSafeInteger(value.deadlineAtMs)
    || !OPERATIONS.has(value.operation)) {
    fail('browser_kernel_proxy_channel_shape_invalid', 'proxy request header is invalid');
  }
  const begin = value.operation === 'begin';
  const attemptOperation = ['begin', 'checkpoint', 'finish'].includes(value.operation);
  if (attemptOperation !== (value.attemptId !== null)
    || begin !== (value.dispatchClass !== null)
    || begin !== (value.permitSha256 !== null)
    || begin && !['credential', 'factor', 'nonsecret'].includes(value.dispatchClass)) {
    fail('browser_kernel_proxy_channel_shape_invalid', 'proxy operation fields are invalid');
  }
  return Object.freeze({
    schema: value.schema,
    requestId: identity(value.requestId, 'requestId'),
    leaseId: identity(value.leaseId, 'leaseId'),
    sequence: value.sequence,
    deadlineAtMs: value.deadlineAtMs,
    operation: value.operation,
    attemptId: value.attemptId === null ? null : identity(value.attemptId, 'attemptId'),
    dispatchClass: value.dispatchClass,
    permitSha256: value.permitSha256 === null
      ? null : digest(value.permitSha256, 'permitSha256'),
  });
}

function validateCounters(value) {
  exact(value, [
    'pendingRequestCount', 'credentialDispatches',
    'factorDispatches', 'applicationMutations',
  ], 'proxy counters');
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, integer(item, key)]),
  ));
}

function validateResponse(value, request) {
  exact(value, [
    'schema', 'requestId', 'status', 'bytesLeftBoundary', 'counters',
  ], 'proxy response');
  if (value.schema !== RESPONSE_SCHEMA || value.requestId !== request.requestId
    || !['ok', 'refused'].includes(value.status)) {
    fail('browser_kernel_proxy_channel_frame_invalid', 'proxy response is detached or invalid');
  }
  if (value.status === 'refused') {
    if (value.bytesLeftBoundary !== null || value.counters !== null) {
      fail('browser_kernel_proxy_channel_frame_invalid', 'refused proxy response leaks a result');
    }
    return value;
  }
  const resultOperation = ['checkpoint', 'finish'].includes(request.operation);
  if (resultOperation !== (typeof value.bytesLeftBoundary === 'boolean')
    || request.operation === 'snapshot' !== (value.counters !== null)
    || request.operation !== 'snapshot' && value.counters !== null
    || !resultOperation && value.bytesLeftBoundary !== null) {
    fail('browser_kernel_proxy_channel_frame_invalid', 'proxy response result is invalid');
  }
  if (value.counters !== null) validateCounters(value.counters);
  return value;
}

function encode(value) {
  const body = Buffer.from(canonicalJson(value), 'utf8');
  if (body.length > MAX_FRAME_BYTES) {
    fail('browser_kernel_proxy_channel_frame_invalid', 'proxy frame exceeds its bound');
  }
  const frame = Buffer.allocUnsafe(body.length + 4);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  return frame;
}

function decode(frame) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame);
  if (bytes.length < 5 || bytes.length > MAX_FRAME_BYTES + 4
    || bytes.readUInt32BE(0) !== bytes.length - 4) {
    fail('browser_kernel_proxy_channel_frame_invalid', 'proxy frame is invalid');
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
    const parsed = JSON.parse(text);
    if (canonicalJson(parsed) !== text) throw new Error('noncanonical');
    return parsed;
  } catch {
    fail('browser_kernel_proxy_channel_frame_invalid', 'proxy frame is not canonical JSON');
  }
}

/** APC-side endpoint over the runtime-only port of BrowserKernelWitnessLedger. */
export class BrowserKernelProxyChannelServer {
  #clock;
  #leaseId;
  #nextSequence = 0;
  #runtime;

  constructor({ leaseId, runtimePort, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    exact(runtimePort, ['beginAtomic', 'checkpointAtomic', 'finishAtomic', 'snapshot'], 'runtimePort');
    if (typeof clock !== 'function'
      || Object.values(runtimePort).some(method => typeof method !== 'function')) {
      fail('browser_kernel_proxy_channel_configuration_invalid', 'server configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#runtime = runtimePort;
    this.#clock = clock;
  }

  async handleFrame(frame) {
    let request;
    try {
      request = validateRequest(decode(frame));
      if (request.leaseId !== this.#leaseId || request.sequence !== this.#nextSequence
        || request.deadlineAtMs <= this.#clock()) {
        fail('browser_kernel_proxy_channel_not_current', 'proxy request is stale or detached');
      }
      this.#nextSequence += 1;
      let bytesLeftBoundary = null;
      let counters = null;
      if (request.operation === 'begin') {
        await this.#runtime.beginAtomic({
          attemptId: request.attemptId,
          dispatchClass: request.dispatchClass,
          permitSha256: request.permitSha256,
        });
      } else if (request.operation === 'checkpoint') {
        const result = await this.#runtime.checkpointAtomic({ attemptId: request.attemptId });
        exact(result, ['bytesLeftBoundary'], 'checkpoint result');
        if (typeof result.bytesLeftBoundary !== 'boolean') {
          fail('browser_kernel_proxy_channel_shape_invalid', 'checkpoint result is invalid');
        }
        bytesLeftBoundary = result.bytesLeftBoundary;
      } else if (request.operation === 'finish') {
        const result = await this.#runtime.finishAtomic({ attemptId: request.attemptId });
        exact(result, ['bytesLeftBoundary'], 'finish result');
        if (typeof result.bytesLeftBoundary !== 'boolean') {
          fail('browser_kernel_proxy_channel_shape_invalid', 'finish result is invalid');
        }
        bytesLeftBoundary = result.bytesLeftBoundary;
      } else {
        counters = validateCounters(await this.#runtime.snapshot());
      }
      return encode({
        schema: RESPONSE_SCHEMA,
        requestId: request.requestId,
        status: 'ok',
        bytesLeftBoundary,
        counters,
      });
    } catch {
      if (request) return encode({
        schema: RESPONSE_SCHEMA,
        requestId: request.requestId,
        status: 'refused',
        bytesLeftBoundary: null,
        counters: null,
      });
      throw new BrowserKernelProxyChannelError(
        'browser_kernel_proxy_channel_frame_invalid', 'proxy request frame is invalid',
      );
    }
  }
}

/** Worker-side proxy port installed into BrowserKernelPlaywrightRuntime. */
export class BrowserKernelProxyChannelClient {
  #clock;
  #exchange;
  #leaseId;
  #nextSequence = 0;
  #requestTtlMs;

  constructor({ leaseId, exchange, requestTtlMs = 5_000, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    if (typeof exchange !== 'function' || !Number.isSafeInteger(requestTtlMs)
      || requestTtlMs < 1 || requestTtlMs > 30_000 || typeof clock !== 'function') {
      fail('browser_kernel_proxy_channel_configuration_invalid', 'client configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#exchange = exchange;
    this.#requestTtlMs = requestTtlMs;
    this.#clock = clock;
  }

  async #call(operation, input = null) {
    if (operation === 'begin') exact(input, ['attemptId', 'dispatchClass', 'permitSha256'], 'atomic begin');
    else if (['checkpoint', 'finish'].includes(operation)) exact(input, ['attemptId'], `atomic ${operation}`);
    else if (input !== null) fail('browser_kernel_proxy_channel_shape_invalid', 'snapshot input is invalid');
    const now = this.#clock();
    if (!Number.isSafeInteger(now)) {
      fail('browser_kernel_proxy_channel_not_current', 'trusted time is invalid');
    }
    const request = validateRequest({
      schema: REQUEST_SCHEMA,
      requestId: randomUUID(),
      leaseId: this.#leaseId,
      sequence: this.#nextSequence,
      deadlineAtMs: now + this.#requestTtlMs,
      operation,
      attemptId: input?.attemptId ?? null,
      dispatchClass: input?.dispatchClass ?? null,
      permitSha256: input?.permitSha256 ?? null,
    });
    this.#nextSequence += 1;
    const response = validateResponse(decode(await this.#exchange(encode(request))), request);
    if (response.status !== 'ok') {
      fail('browser_kernel_proxy_channel_refused', 'APC refused the proxy-control request');
    }
    if (operation === 'snapshot') return Object.freeze({ ...response.counters });
    if (['checkpoint', 'finish'].includes(operation)) {
      return Object.freeze({ bytesLeftBoundary: response.bytesLeftBoundary });
    }
    return undefined;
  }

  beginAtomic(input) { return this.#call('begin', input); }
  checkpointAtomic(input) { return this.#call('checkpoint', input); }
  finishAtomic(input) { return this.#call('finish', input); }
  snapshot() { return this.#call('snapshot'); }
}

export function browserKernelProxyChannelVersion() {
  return 'b3-browser-kernel-proxy-control-channel-v1';
}
