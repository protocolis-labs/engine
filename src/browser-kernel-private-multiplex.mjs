import { randomBytes } from 'node:crypto';

const MAGIC = Buffer.from('APCBKM01', 'ascii');
const HEADER_BYTES = 30;
const MAX_PAYLOAD_BYTES = 128 * 1_024 + 4;
const MAX_PENDING = 32;
const MAX_REQUESTS = 4_096;
const TYPE_REQUEST = 1;
const TYPE_RESPONSE = 2;
const TYPE_ERROR = 3;
const CHANNEL_CODE = new Map([
  ['worker', 1], ['custody', 2], ['policy', 3], ['proxy', 4], ['containment', 5],
  ['session', 6],
]);
const CODE_CHANNEL = new Map([...CHANNEL_CODE].map(([name, code]) => [code, name]));

export class BrowserKernelPrivateMultiplexError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateMultiplexError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateMultiplexError(code, message);
}

function checkedPayload(value, { copy = true } = {}) {
  const payload = Buffer.isBuffer(value)
    ? copy ? Buffer.from(value) : value
    : Buffer.from(value ?? []);
  if (payload.length < 1 || payload.length > MAX_PAYLOAD_BYTES) {
    fail('browser_kernel_private_multiplex_frame_invalid', 'multiplex payload is outside its bound');
  }
  return payload;
}

function requestIdHex(bytes) {
  return bytes.toString('hex');
}

function encodeEnvelope({ type, channel, requestId, payload = null }) {
  const channelCode = CHANNEL_CODE.get(channel);
  const body = type === TYPE_ERROR
    ? Buffer.alloc(0) : checkedPayload(payload, { copy: false });
  if (![TYPE_REQUEST, TYPE_RESPONSE, TYPE_ERROR].includes(type) || !channelCode
    || !Buffer.isBuffer(requestId) || requestId.length !== 16
    || type === TYPE_ERROR && body.length !== 0) {
    fail('browser_kernel_private_multiplex_frame_invalid', 'multiplex envelope is invalid');
  }
  const frame = Buffer.allocUnsafe(HEADER_BYTES + body.length);
  MAGIC.copy(frame, 0);
  frame[8] = type;
  frame[9] = channelCode;
  requestId.copy(frame, 10);
  frame.writeUInt32BE(body.length, 26);
  body.copy(frame, HEADER_BYTES);
  return frame;
}

function decodeEnvelope(frame) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame ?? []);
  if (bytes.length < HEADER_BYTES || bytes.length > HEADER_BYTES + MAX_PAYLOAD_BYTES
    || !bytes.subarray(0, 8).equals(MAGIC)
    || ![TYPE_REQUEST, TYPE_RESPONSE, TYPE_ERROR].includes(bytes[8])
    || !CODE_CHANNEL.has(bytes[9])
    || bytes.readUInt32BE(26) !== bytes.length - HEADER_BYTES
    || bytes[8] === TYPE_ERROR && bytes.length !== HEADER_BYTES
    || bytes[8] !== TYPE_ERROR && bytes.length === HEADER_BYTES) {
    fail('browser_kernel_private_multiplex_frame_invalid', 'multiplex frame is malformed');
  }
  return Object.freeze({
    type: bytes[8],
    channel: CODE_CHANNEL.get(bytes[9]),
    requestId: Buffer.from(bytes.subarray(10, 26)),
    payload: Buffer.from(bytes.subarray(HEADER_BYTES)),
  });
}

function checkedHandlers(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('browser_kernel_private_multiplex_configuration_invalid', 'handlers must be an object');
  }
  const entries = Object.entries(value);
  if (entries.length < 1 || entries.some(([channel, handler]) =>
    !CHANNEL_CODE.has(channel) || typeof handler !== 'function')) {
    fail('browser_kernel_private_multiplex_configuration_invalid', 'handlers are invalid');
  }
  return new Map(entries);
}

/**
 * Bidirectional private transport endpoint. Both APC and the worker can issue
 * bounded requests, but each endpoint handles only its explicitly installed
 * channels. Payload semantics remain owned by the inner exact channel codecs.
 */
export class BrowserKernelPrivateMultiplexEndpoint {
  #closed = false;
  #handlers;
  #incoming = new Set();
  #pending = new Map();
  #sendFrame;
  #timeoutMs;

  constructor({ handlers, sendFrame, timeoutMs = 30_000 } = {}) {
    this.#handlers = checkedHandlers(handlers);
    if (typeof sendFrame !== 'function' || !Number.isSafeInteger(timeoutMs)
      || timeoutMs < 1 || timeoutMs > 90_000) {
      fail('browser_kernel_private_multiplex_configuration_invalid', 'endpoint configuration is invalid');
    }
    this.#sendFrame = sendFrame;
    this.#timeoutMs = timeoutMs;
  }

  get closed() { return this.#closed; }

  exchange(channel, payload) {
    if (this.#closed) {
      return Promise.reject(new BrowserKernelPrivateMultiplexError(
        'browser_kernel_private_multiplex_closed', 'private multiplex endpoint is closed',
      ));
    }
    if (!CHANNEL_CODE.has(channel) || this.#pending.size >= MAX_PENDING) {
      return Promise.reject(new BrowserKernelPrivateMultiplexError(
        'browser_kernel_private_multiplex_budget_exhausted', 'private multiplex budget is exhausted',
      ));
    }
    let body;
    try { body = checkedPayload(payload); } catch (error) { return Promise.reject(error); }
    const requestId = randomBytes(16);
    const key = requestIdHex(requestId);
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.#pending.delete(key);
        this.close('browser_kernel_private_multiplex_timeout');
        reject(new BrowserKernelPrivateMultiplexError(
          'browser_kernel_private_multiplex_timeout', 'private multiplex request timed out',
        ));
      }, this.#timeoutMs);
      timeout.unref?.();
      this.#pending.set(key, { channel, resolve, reject, timeout });
      let outbound;
      try {
        outbound = encodeEnvelope({
          type: TYPE_REQUEST, channel, requestId, payload: body,
        });
        const sent = this.#sendFrame(outbound);
        if (sent && typeof sent.then === 'function') {
          sent
            .catch(() => this.close('browser_kernel_private_multiplex_transport_failed'))
            .finally(() => outbound.fill(0));
        } else if (sent === false) {
          outbound.fill(0);
          this.close('browser_kernel_private_multiplex_transport_failed');
        } else {
          outbound.fill(0);
        }
      } catch {
        outbound?.fill(0);
        this.close('browser_kernel_private_multiplex_transport_failed');
      }
    });
  }

  exchangeFor(channel) {
    if (!CHANNEL_CODE.has(channel)) {
      fail('browser_kernel_private_multiplex_configuration_invalid', 'multiplex channel is invalid');
    }
    return payload => this.exchange(channel, payload);
  }

  async handleFrame(frame) {
    if (this.#closed) fail('browser_kernel_private_multiplex_closed', 'private multiplex endpoint is closed');
    let envelope;
    try {
      envelope = decodeEnvelope(frame);
    } catch (error) {
      this.close('browser_kernel_private_multiplex_frame_invalid');
      throw error;
    }
    const key = requestIdHex(envelope.requestId);
    if (envelope.type !== TYPE_REQUEST) {
      const pending = this.#pending.get(key);
      if (!pending || pending.channel !== envelope.channel) {
        this.close('browser_kernel_private_multiplex_response_detached');
        fail('browser_kernel_private_multiplex_response_detached', 'multiplex response is detached');
      }
      this.#pending.delete(key);
      clearTimeout(pending.timeout);
      if (envelope.type === TYPE_ERROR) {
        pending.reject(new BrowserKernelPrivateMultiplexError(
          'browser_kernel_private_multiplex_remote_refused', 'remote private channel refused the request',
        ));
      } else {
        pending.resolve(envelope.payload);
      }
      return;
    }
    if (this.#incoming.size >= MAX_REQUESTS || this.#incoming.has(key)
      || !this.#handlers.has(envelope.channel)) {
      this.close('browser_kernel_private_multiplex_request_invalid');
      fail('browser_kernel_private_multiplex_request_invalid', 'multiplex request is replayed or unsupported');
    }
    this.#incoming.add(key);
    let type = TYPE_RESPONSE;
    let payload;
    let handlerResult;
    try {
      handlerResult = await this.#handlers.get(envelope.channel)(envelope.payload);
      payload = checkedPayload(handlerResult);
    } catch {
      type = TYPE_ERROR;
      payload = null;
    }
    let outbound;
    try {
      outbound = encodeEnvelope({
        type, channel: envelope.channel, requestId: envelope.requestId, payload,
      });
      const sent = this.#sendFrame(outbound);
      if (sent && typeof sent.then === 'function') await sent;
      else if (sent === false) throw new Error('send refused');
    } catch {
      this.close('browser_kernel_private_multiplex_transport_failed');
      fail('browser_kernel_private_multiplex_transport_failed', 'multiplex response transport failed');
    } finally {
      outbound?.fill(0);
      payload?.fill(0);
      if (Buffer.isBuffer(handlerResult)) handlerResult.fill(0);
    }
  }

  close(code = 'browser_kernel_private_multiplex_closed') {
    if (this.#closed) return;
    this.#closed = true;
    for (const pending of this.#pending.values()) {
      clearTimeout(pending.timeout);
      pending.reject(new BrowserKernelPrivateMultiplexError(code, 'private multiplex endpoint closed'));
    }
    this.#pending.clear();
    this.#incoming.clear();
  }
}

/**
 * Exact Node Duplex binding for a process, UNIX-socket, vsock bridge, or test
 * transport. It owns the stream and never exposes an unframed message API.
 */
export class BrowserKernelPrivateMultiplexStream {
  #buffer = Buffer.alloc(0);
  #closed = false;
  #endpoint;
  #stream;

  constructor({ stream, handlers, timeoutMs = 30_000 } = {}) {
    if (!stream || typeof stream.on !== 'function' || typeof stream.write !== 'function'
      || typeof stream.destroy !== 'function') {
      fail('browser_kernel_private_multiplex_configuration_invalid', 'duplex stream is invalid');
    }
    if (stream.destroyed === true || stream.readableEnded === true || stream.writableEnded === true) {
      fail('browser_kernel_private_multiplex_transport_failed', 'duplex stream already ended');
    }
    this.#stream = stream;
    this.#endpoint = new BrowserKernelPrivateMultiplexEndpoint({
      handlers,
      timeoutMs,
      sendFrame: frame => new Promise((resolve, reject) => {
        if (this.#closed || stream.destroyed === true) {
          reject(new Error('stream closed'));
          return;
        }
        stream.write(frame, error => error ? reject(error) : resolve());
      }),
    });
    stream.on('data', chunk => this.#acceptBytes(chunk));
    stream.once('error', () => this.#shutdown('browser_kernel_private_multiplex_transport_failed'));
    stream.once('end', () => this.#shutdown('browser_kernel_private_multiplex_closed'));
    stream.once('close', () => this.#shutdown('browser_kernel_private_multiplex_closed'));
    // A transport handshake may deliberately hand off a paused Node Duplex.
    // Only the installed framed reader may start it; never rely on a deferred
    // resume in the previous owner. Minimal legacy test facades may lack it.
    try {
      if (this.#closed || stream.destroyed === true) throw new Error();
      if (typeof stream.resume === 'function') stream.resume();
      if (this.#closed || stream.destroyed === true
        || stream.readableEnded === true || stream.writableEnded === true) throw new Error();
    } catch {
      this.#shutdown('browser_kernel_private_multiplex_transport_failed');
      fail('browser_kernel_private_multiplex_transport_failed', 'duplex reader could not start');
    }
  }

  get closed() { return this.#closed || this.#endpoint.closed; }

  #acceptBytes(chunk) {
    if (this.#closed) return;
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk ?? []);
    if (incoming.length === 0
      || this.#buffer.length + incoming.length > HEADER_BYTES + MAX_PAYLOAD_BYTES) {
      this.#shutdown('browser_kernel_private_multiplex_frame_invalid');
      return;
    }
    const prior = this.#buffer;
    this.#buffer = Buffer.concat([prior, incoming]);
    prior.fill(0);
    if (Buffer.isBuffer(chunk)) incoming.fill(0);
    while (this.#buffer.length >= HEADER_BYTES) {
      if (!this.#buffer.subarray(0, 8).equals(MAGIC)) {
        this.#shutdown('browser_kernel_private_multiplex_frame_invalid');
        return;
      }
      const payloadLength = this.#buffer.readUInt32BE(26);
      if (payloadLength > MAX_PAYLOAD_BYTES) {
        this.#shutdown('browser_kernel_private_multiplex_frame_invalid');
        return;
      }
      const frameLength = HEADER_BYTES + payloadLength;
      if (this.#buffer.length < frameLength) return;
      const consumed = this.#buffer;
      const frame = Buffer.from(consumed.subarray(0, frameLength));
      this.#buffer = Buffer.from(consumed.subarray(frameLength));
      consumed.fill(0);
      // Do not serialize handlers: a worker command can synchronously enter a
      // reverse APC policy/custody/proxy exchange and must be able to consume
      // that response before it can produce the outer worker response.
      this.#endpoint.handleFrame(frame)
        .catch(() => this.#shutdown('browser_kernel_private_multiplex_frame_invalid'))
        .finally(() => frame.fill(0));
    }
  }

  #shutdown(code) {
    if (this.#closed) return;
    this.#closed = true;
    this.#buffer.fill(0);
    this.#buffer = Buffer.alloc(0);
    this.#endpoint.close(code);
    if (this.#stream.destroyed !== true) this.#stream.destroy();
  }

  exchange(channel, payload) { return this.#endpoint.exchange(channel, payload); }
  exchangeFor(channel) { return this.#endpoint.exchangeFor(channel); }
  close() { this.#shutdown('browser_kernel_private_multiplex_closed'); }
}

export function browserKernelPrivateMultiplexVersion() {
  return 'b3-browser-kernel-private-multiplex-v1';
}
