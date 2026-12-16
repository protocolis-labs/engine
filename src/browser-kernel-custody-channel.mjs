import { randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { BrowserKernelFlowCustodyRouter } from './browser-kernel-custody.mjs';

const REQUEST_SCHEMA = 'apc-browser-kernel-custody-request.v1';
const RESPONSE_MAGIC = 'APCBKC01';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_REQUEST_BYTES = 4_096;
const MAX_RESPONSE_BYTES = 32 * 1_024;
const CLASS_CODE = new Map([['username', 1], ['password', 2], ['otp', 3]]);
const CODE_CLASS = new Map([...CLASS_CODE].map(([key, value]) => [value, key]));
const VALUE_LIMITS = Object.freeze({ username: 4_096, password: 16_384, otp: 64 });

export class BrowserKernelCustodyChannelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelCustodyChannelError';
    this.code = code;
  }
}

export function createBrowserKernelCustodyAuthorizer({ supervisor } = {}) {
  if (!supervisor || typeof supervisor.snapshot !== 'function') {
    fail('browser_kernel_custody_channel_configuration_invalid', 'supervisor is invalid');
  }
  return request => {
    const snapshot = supervisor.snapshot();
    const active = snapshot?.activeAttempt;
    const classes = request?.slots?.map(slot => slot.grantClass).join(',');
    const actionClass = classes === 'otp' ? 'factor'
      : ['username,password', 'password'].includes(classes) ? 'credential' : null;
    return snapshot?.leaseId === request?.leaseId
      && active?.attemptId === request?.attemptId
      && active?.phase === 'dispatch_intent_durable'
      && active?.actionClass === actionClass
      && active?.actionGrantSha256 === request?.actionPermitSha256
      && typeof active?.dispatchPermitSha256 === 'string'
      && SHA256.test(active.dispatchPermitSha256);
  };
}

function fail(code, message) {
  throw new BrowserKernelCustodyChannelError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_custody_channel_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_custody_channel_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_custody_channel_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function checkedSlots(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 2) {
    fail('browser_kernel_custody_channel_shape_invalid', 'custody slots are invalid');
  }
  const slots = value.map((slot, index) => {
    exact(slot, ['grantSlotId', 'grantClass'], `slots[${index}]`);
    identity(slot.grantSlotId, `slots[${index}].grantSlotId`);
    if (!CLASS_CODE.has(slot.grantClass)) {
      fail('browser_kernel_custody_channel_shape_invalid', 'custody grant class is invalid');
    }
    return Object.freeze({ ...slot });
  });
  const classes = slots.map(slot => slot.grantClass).join(',');
  if (!['username,password', 'password', 'otp'].includes(classes)
    || new Set(slots.map(slot => slot.grantSlotId)).size !== slots.length) {
    fail('browser_kernel_custody_channel_shape_invalid', 'custody slot matrix is invalid');
  }
  return Object.freeze(slots);
}

function validateRequest(value) {
  exact(value, [
    'schema', 'requestId', 'leaseId', 'sequence', 'attemptId',
    'actionPermitSha256', 'deadlineAtMs', 'slots',
  ], 'custody request');
  if (value.schema !== REQUEST_SCHEMA || !Number.isSafeInteger(value.sequence)
    || value.sequence < 0 || !Number.isSafeInteger(value.deadlineAtMs)) {
    fail('browser_kernel_custody_channel_shape_invalid', 'custody request header is invalid');
  }
  return Object.freeze({
    schema: value.schema,
    requestId: identity(value.requestId, 'requestId'),
    leaseId: identity(value.leaseId, 'leaseId'),
    sequence: value.sequence,
    attemptId: identity(value.attemptId, 'attemptId'),
    actionPermitSha256: digest(value.actionPermitSha256, 'actionPermitSha256'),
    deadlineAtMs: value.deadlineAtMs,
    slots: checkedSlots(value.slots),
  });
}

function encodeRequest(value) {
  const request = validateRequest(value);
  const body = Buffer.from(canonicalJson(request), 'utf8');
  if (body.length > MAX_REQUEST_BYTES) {
    fail('browser_kernel_custody_channel_frame_invalid', 'custody request exceeds its bound');
  }
  const frame = Buffer.allocUnsafe(4 + body.length);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  body.fill(0);
  return frame;
}

function decodeRequest(frame) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame);
  if (bytes.length < 5 || bytes.length > MAX_REQUEST_BYTES + 4
    || bytes.readUInt32BE(0) !== bytes.length - 4) {
    fail('browser_kernel_custody_channel_frame_invalid', 'custody request frame is invalid');
  }
  let parsed;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
    parsed = JSON.parse(text);
    if (canonicalJson(parsed) !== text) throw new Error('noncanonical');
  } catch {
    fail('browser_kernel_custody_channel_frame_invalid', 'custody request is not canonical JSON');
  }
  return validateRequest(parsed);
}

function responseHeader(requestId, status, count) {
  const header = Buffer.alloc(46);
  header.write(RESPONSE_MAGIC, 0, 'ascii');
  header[8] = status;
  header.write(requestId, 9, 36, 'ascii');
  header[45] = count;
  return header;
}

function encodeError(requestId) {
  return responseHeader(requestId, 0, 0);
}

function encodeValues(request, fields) {
  const values = [];
  let total = 46;
  try {
    for (const slot of request.slots) {
      const value = fields?.[slot.grantClass];
      if (typeof value !== 'string') {
        fail('browser_kernel_custody_channel_value_invalid', 'custody did not supply the requested field');
      }
      const bytes = Buffer.from(value, 'utf8');
      const minimum = slot.grantClass === 'otp' ? 4 : 1;
      if (bytes.length < minimum || bytes.length > VALUE_LIMITS[slot.grantClass]) {
        bytes.fill(0);
        fail('browser_kernel_custody_channel_value_invalid', 'custody field exceeds its bound');
      }
      values.push({ grantClass: slot.grantClass, bytes });
      total += 5 + bytes.length;
    }
    if (total > MAX_RESPONSE_BYTES) {
      fail('browser_kernel_custody_channel_value_invalid', 'custody response exceeds its bound');
    }
    const response = Buffer.allocUnsafe(total);
    responseHeader(request.requestId, 1, values.length).copy(response, 0);
    let offset = 46;
    for (const item of values) {
      response[offset] = CLASS_CODE.get(item.grantClass);
      response.writeUInt32BE(item.bytes.length, offset + 1);
      item.bytes.copy(response, offset + 5);
      offset += 5 + item.bytes.length;
    }
    return response;
  } finally {
    for (const item of values) item.bytes.fill(0);
  }
}

function decodeValues(frame, request) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame);
  if (bytes.length < 46 || bytes.length > MAX_RESPONSE_BYTES
    || bytes.subarray(0, 8).toString('ascii') !== RESPONSE_MAGIC
    || bytes.subarray(9, 45).toString('ascii') !== request.requestId) {
    fail('browser_kernel_custody_channel_frame_invalid', 'custody response is detached or invalid');
  }
  if (bytes[8] === 0 && bytes[45] === 0 && bytes.length === 46) {
    fail('browser_kernel_custody_channel_refused', 'APC refused the custody request');
  }
  if (bytes[8] !== 1 || bytes[45] !== request.slots.length) {
    fail('browser_kernel_custody_channel_frame_invalid', 'custody response status is invalid');
  }
  const fields = {};
  let offset = 46;
  for (const slot of request.slots) {
    if (offset + 5 > bytes.length || CODE_CLASS.get(bytes[offset]) !== slot.grantClass) {
      fail('browser_kernel_custody_channel_frame_invalid', 'custody response order is invalid');
    }
    const length = bytes.readUInt32BE(offset + 1);
    offset += 5;
    if (length < (slot.grantClass === 'otp' ? 4 : 1)
      || length > VALUE_LIMITS[slot.grantClass] || offset + length > bytes.length) {
      fail('browser_kernel_custody_channel_frame_invalid', 'custody response length is invalid');
    }
    try {
      fields[slot.grantClass] = new TextDecoder('utf-8', { fatal: true })
        .decode(bytes.subarray(offset, offset + length));
    } catch {
      fail('browser_kernel_custody_channel_frame_invalid', 'custody response text is invalid');
    }
    offset += length;
  }
  if (offset !== bytes.length) {
    fail('browser_kernel_custody_channel_frame_invalid', 'custody response has trailing data');
  }
  return Object.freeze(fields);
}

/** APC-side endpoint. Requests carry metadata only; response bytes are secret. */
export class BrowserKernelCustodyChannelServer {
  #authorize;
  #clock;
  #custody;
  #leaseId;
  #nextSequence = 0;
  #usedPermits = new Set();

  constructor({ leaseId, custodyRouter, authorize, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    if (!(custodyRouter instanceof BrowserKernelFlowCustodyRouter)
      || typeof authorize !== 'function' || typeof clock !== 'function') {
      fail('browser_kernel_custody_channel_configuration_invalid', 'server configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#custody = custodyRouter;
    this.#authorize = authorize;
    this.#clock = clock;
  }

  async handleFrame(frame) {
    let request;
    try {
      request = decodeRequest(frame);
      if (request.leaseId !== this.#leaseId || request.sequence !== this.#nextSequence
        || request.deadlineAtMs <= this.#clock()
        || this.#usedPermits.has(request.actionPermitSha256)) {
        fail('browser_kernel_custody_channel_not_current', 'custody request is stale or replayed');
      }
      const admitted = this.#authorize(request);
      if (admitted && typeof admitted.then === 'function' || admitted !== true) {
        fail('browser_kernel_custody_channel_unauthorized', 'custody request lacks APC authority');
      }
      this.#nextSequence += 1;
      this.#usedPermits.add(request.actionPermitSha256);
      return await this.#custody.withFields({
        slots: request.slots,
        use: async fields => encodeValues(request, fields),
      });
    } catch {
      if (request) return encodeError(request.requestId);
      throw new BrowserKernelCustodyChannelError(
        'browser_kernel_custody_channel_frame_invalid',
        'custody request frame is invalid',
      );
    }
  }
}

/** Worker-side port installed into BrowserKernelPlaywrightRuntime. */
export class BrowserKernelCustodyChannelClient {
  #clock;
  #exchange;
  #leaseId;
  #nextSequence = 0;

  constructor({ leaseId, exchange, clock = Date.now } = {}) {
    identity(leaseId, 'leaseId');
    if (typeof exchange !== 'function' || typeof clock !== 'function') {
      fail('browser_kernel_custody_channel_configuration_invalid', 'client configuration is invalid');
    }
    this.#leaseId = leaseId;
    this.#exchange = exchange;
    this.#clock = clock;
  }

  async withFields({
    slots, attemptId, actionPermitSha256, deadlineAtMs, use,
  } = {}) {
    if (typeof use !== 'function') {
      fail('browser_kernel_custody_channel_shape_invalid', 'custody callback is invalid');
    }
    const request = validateRequest({
      schema: REQUEST_SCHEMA,
      requestId: randomUUID(),
      leaseId: this.#leaseId,
      sequence: this.#nextSequence,
      attemptId,
      actionPermitSha256,
      deadlineAtMs,
      slots,
    });
    if (request.deadlineAtMs <= this.#clock()) {
      fail('browser_kernel_custody_channel_not_current', 'custody request is expired');
    }
    this.#nextSequence += 1;
    const requestFrame = encodeRequest(request);
    let responseFrame;
    try {
      responseFrame = await this.#exchange(requestFrame);
      if (!Buffer.isBuffer(responseFrame)) responseFrame = Buffer.from(responseFrame);
      const fields = decodeValues(responseFrame, request);
      return await use(fields);
    } finally {
      requestFrame.fill(0);
      responseFrame?.fill?.(0);
    }
  }
}

export function browserKernelCustodyChannelVersion() {
  return 'b3-browser-kernel-custody-channel-v1';
}
