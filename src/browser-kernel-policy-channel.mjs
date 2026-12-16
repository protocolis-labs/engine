import { randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const REQUEST_SCHEMA = 'apc-browser-kernel-policy-request.v1';
const DOCUMENT_REQUEST_SCHEMA = 'apc-browser-kernel-policy-request.v2';
const RESPONSE_SCHEMA = 'apc-browser-kernel-policy-response.v1';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_FRAME_BYTES = 8 * 1_024;
const DECISIONS = new Set([
  'allow_navigation', 'allow_artifact_acquisition', 'allow_application_read', 'application_origin_candidate', 'automation_blocked', 'unknown',
]);

export class BrowserKernelPolicyChannelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPolicyChannelError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPolicyChannelError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_policy_channel_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_policy_channel_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_policy_channel_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function checkedLoopbackOrigin(value) {
  if (value === null) return null;
  let origin;
  try { origin = new URL(value); } catch {
    fail('browser_kernel_policy_channel_configuration_invalid', 'loopback origin is invalid');
  }
  if (origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1'
    || !origin.port || origin.origin !== value || origin.pathname !== '/'
    || origin.search || origin.hash || origin.username || origin.password) {
    fail('browser_kernel_policy_channel_configuration_invalid', 'loopback origin is not exact');
  }
  return origin.origin;
}

function checkedUrl(value, { allowLoopbackHttp = false, allowedLoopbackOrigin = null } = {}) {
  let url;
  try {
    url = new URL(value);
  } catch {
    fail('browser_kernel_policy_channel_shape_invalid', 'policy URL is invalid');
  }
  const loopback = allowLoopbackHttp === true && url.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(url.hostname)
    && (allowedLoopbackOrigin === null || url.origin === allowedLoopbackOrigin);
  if ((!loopback && url.protocol !== 'https:') || url.username || url.password || url.hash
    || url.href.length > 4_096
    || allowedLoopbackOrigin !== null && url.origin !== allowedLoopbackOrigin) {
    fail('browser_kernel_policy_channel_shape_invalid', 'policy URL is outside the admitted scheme');
  }
  return url.href;
}

function validateRequest(value, options = {}) {
  const documentBound = value?.schema === DOCUMENT_REQUEST_SCHEMA;
  exact(value, [
    'schema', 'requestId', 'leaseId', 'sequence', 'deadlineAtMs',
    'operation', 'url', 'permitSha256',
    ...(documentBound ? ['documentGeneration'] : []),
  ], 'policy request');
  if (value.schema !== REQUEST_SCHEMA && !documentBound || !Number.isSafeInteger(value.sequence)
    || value.sequence < 0 || !Number.isSafeInteger(value.deadlineAtMs)
    || !['navigate', 'classify', 'acquire', 'application_read'].includes(value.operation)
    || value.operation === 'navigate' && value.permitSha256 === null
    || value.operation === 'classify' && value.permitSha256 !== null
    || value.operation === 'acquire' && value.permitSha256 === null
    || value.operation === 'application_read' && value.permitSha256 === null
    || value.operation === 'acquire' && !documentBound
    || value.operation === 'application_read' && !documentBound
    || documentBound && (!['classify', 'acquire', 'application_read'].includes(value.operation)
      || !Number.isSafeInteger(value.documentGeneration) || value.documentGeneration < 1)) {
    fail('browser_kernel_policy_channel_shape_invalid', 'policy request header is invalid');
  }
  return Object.freeze({
    schema: value.schema,
    requestId: identity(value.requestId, 'requestId'),
    leaseId: identity(value.leaseId, 'leaseId'),
    sequence: value.sequence,
    deadlineAtMs: value.deadlineAtMs,
    operation: value.operation,
    ...(documentBound ? { documentGeneration: value.documentGeneration } : {}),
    url: checkedUrl(value.url, options),
    permitSha256: value.permitSha256 === null
      ? null : digest(value.permitSha256, 'permitSha256'),
  });
}

function validateResponse(value, request) {
  exact(value, ['schema', 'requestId', 'status', 'decision'], 'policy response');
  if (value.schema !== RESPONSE_SCHEMA || value.requestId !== request.requestId
    || !['ok', 'refused'].includes(value.status)
    || value.status === 'refused' && value.decision !== null
    || value.status === 'ok' && !DECISIONS.has(value.decision)) {
    fail('browser_kernel_policy_channel_frame_invalid', 'policy response is detached or invalid');
  }
  return value;
}

function encode(value) {
  const body = Buffer.from(canonicalJson(value), 'utf8');
  if (body.length > MAX_FRAME_BYTES) {
    fail('browser_kernel_policy_channel_frame_invalid', 'policy frame exceeds its bound');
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
    fail('browser_kernel_policy_channel_frame_invalid', 'policy frame is invalid');
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
    const parsed = JSON.parse(text);
    if (canonicalJson(parsed) !== text) throw new Error('noncanonical');
    return parsed;
  } catch {
    fail('browser_kernel_policy_channel_frame_invalid', 'policy frame is not canonical JSON');
  }
}

export function createBrowserKernelPolicyDecider({
  supervisor,
  allowedOrigins,
  verifyNavigationPermit,
  classifyCurrent,
  allowLoopbackHttp = false,
} = {}) {
  if (!supervisor || typeof supervisor.snapshot !== 'function'
    || !Array.isArray(allowedOrigins) || allowedOrigins.length < 1 || allowedOrigins.length > 16
    || typeof verifyNavigationPermit !== 'function' || typeof classifyCurrent !== 'function'
    || typeof allowLoopbackHttp !== 'boolean') {
    fail('browser_kernel_policy_channel_configuration_invalid', 'policy decider is invalid');
  }
  const origins = new Set(allowedOrigins.map(origin => {
    const url = new URL(checkedUrl(`${origin}/`, { allowLoopbackHttp }));
    if (url.origin !== origin) {
      fail('browser_kernel_policy_channel_configuration_invalid', 'allowed origin is not canonical');
    }
    return origin;
  }));
  return request => {
    const snapshot = supervisor.snapshot();
    if (snapshot?.leaseId !== request.leaseId || !origins.has(new URL(request.url).origin)) {
      return null;
    }
    if (request.operation === 'navigate') {
      const verified = verifyNavigationPermit(Object.freeze({
        leaseId: request.leaseId,
        url: request.url,
        permitSha256: request.permitSha256,
      }));
      return verified && typeof verified.then === 'function' || verified !== true
        ? null : 'allow_navigation';
    }
    const decision = classifyCurrent(Object.freeze({
      leaseId: request.leaseId,
      operation: request.operation,
      url: request.url,
      permitSha256: request.permitSha256,
      ...(Object.hasOwn(request, 'documentGeneration')
        ? { documentGeneration: request.documentGeneration } : {}),
    }));
    if (decision && typeof decision.then === 'function'
      || request.operation === 'acquire' && decision !== 'allow_artifact_acquisition'
      || request.operation === 'application_read' && decision !== 'allow_application_read'
      || request.operation === 'classify'
        && !['application_origin_candidate', 'automation_blocked', 'unknown'].includes(decision)) {
      return null;
    }
    return decision;
  };
}

/** APC-side policy endpoint. */
export class BrowserKernelPolicyChannelServer {
  #allowLoopbackHttp;
  #clock;
  #decide;
  #leaseId;
  #nextSequence = 0;

  constructor({ leaseId, decide, allowLoopbackHttp = false, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    if (typeof decide !== 'function' || typeof allowLoopbackHttp !== 'boolean'
      || typeof clock !== 'function') {
      fail('browser_kernel_policy_channel_configuration_invalid', 'server configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#decide = decide;
    this.#allowLoopbackHttp = allowLoopbackHttp;
    this.#clock = clock;
  }

  handleFrame(frame) {
    let request;
    try {
      request = validateRequest(decode(frame), { allowLoopbackHttp: this.#allowLoopbackHttp });
      if (request.leaseId !== this.#leaseId || request.sequence !== this.#nextSequence
        || request.deadlineAtMs <= this.#clock()) {
        fail('browser_kernel_policy_channel_not_current', 'policy request is stale or detached');
      }
      this.#nextSequence += 1;
      const decision = this.#decide(request);
      if (decision && typeof decision.then === 'function' || !DECISIONS.has(decision)
        || request.operation === 'navigate' && decision !== 'allow_navigation'
      || request.operation === 'classify' && ![
        'application_origin_candidate', 'automation_blocked', 'unknown',
      ].includes(decision)
      || request.operation === 'acquire' && decision !== 'allow_artifact_acquisition'
      || request.operation === 'application_read' && decision !== 'allow_application_read') {
        return encode({
          schema: RESPONSE_SCHEMA, requestId: request.requestId,
          status: 'refused', decision: null,
        });
      }
      return encode({
        schema: RESPONSE_SCHEMA, requestId: request.requestId,
        status: 'ok', decision,
      });
    } catch {
      // Guest-controlled refusal traffic has no host persistence authority.
      // Return only the bounded protocol refusal; diagnostics belong to the
      // owning APC execution/journal, not an ambient append-only host file.
      if (request) return encode({
        schema: RESPONSE_SCHEMA, requestId: request.requestId,
        status: 'refused', decision: null,
      });
      throw new BrowserKernelPolicyChannelError(
        'browser_kernel_policy_channel_frame_invalid', 'policy request frame is invalid',
      );
    }
  }
}

/** Worker-side policy port installed into BrowserKernelPlaywrightRuntime. */
export class BrowserKernelPolicyChannelClient {
  #allowLoopbackHttp;
  #allowedLoopbackOrigin;
  #clock;
  #exchange;
  #leaseId;
  #nextSequence = 0;

  constructor({ leaseId, exchange, allowLoopbackHttp = false,
    allowedLoopbackOrigin = null, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    if (typeof exchange !== 'function' || typeof allowLoopbackHttp !== 'boolean'
      || typeof clock !== 'function') {
      fail('browser_kernel_policy_channel_configuration_invalid', 'client configuration is invalid');
    }
    const loopbackOrigin = checkedLoopbackOrigin(allowedLoopbackOrigin);
    if (loopbackOrigin !== null && allowLoopbackHttp !== true) {
      fail('browser_kernel_policy_channel_configuration_invalid', 'loopback origin requires loopback HTTP');
    }
    this.#leaseId = leaseId;
    this.#exchange = exchange;
    this.#allowLoopbackHttp = allowLoopbackHttp;
    this.#allowedLoopbackOrigin = loopbackOrigin;
    this.#clock = clock;
  }

  async classifyCurrent(input) {
    const documentBound = Object.hasOwn(input ?? {}, 'documentGeneration');
    exact(input, ['operation', 'url', 'permitSha256', 'deadlineAtMs',
      ...(documentBound ? ['documentGeneration'] : [])], 'runtime policy request');
    const request = validateRequest({
      schema: documentBound ? DOCUMENT_REQUEST_SCHEMA : REQUEST_SCHEMA,
      requestId: randomUUID(),
      leaseId: this.#leaseId,
      sequence: this.#nextSequence,
      deadlineAtMs: input.deadlineAtMs,
      operation: input.operation,
      ...(documentBound ? { documentGeneration: input.documentGeneration } : {}),
      url: input.url,
      permitSha256: input.permitSha256,
    }, {
      allowLoopbackHttp: this.#allowLoopbackHttp,
      allowedLoopbackOrigin: this.#allowedLoopbackOrigin,
    });
    if (request.deadlineAtMs <= this.#clock()) {
      fail('browser_kernel_policy_channel_not_current', 'policy request is expired');
    }
    this.#nextSequence += 1;
    const response = validateResponse(decode(await this.#exchange(encode(request))), request);
    if (response.status !== 'ok') {
      fail('browser_kernel_policy_channel_refused', 'APC refused the browser policy request');
    }
    return request.operation === 'navigate' ? true : response.decision;
  }
}

export function browserKernelPolicyChannelVersion() {
  return 'b3-browser-kernel-policy-channel-v1';
}
