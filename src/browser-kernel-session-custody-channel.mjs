import { canonicalJson } from './canonical-json.mjs';
import {
  KeyringBrowserKernelSessionCustodyProvider,
  validateBrowserKernelSessionCustodyProvider,
} from './browser-kernel-session-custody-provider.mjs';

const REQUEST_SCHEMA = 'apc-browser-kernel-session-custody-request.v1';
const RESPONSE_SCHEMA = 'apc-browser-kernel-session-custody-response.v1';
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_FRAME_BYTES = 128 * 1024;

export class BrowserKernelSessionCustodyChannelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSessionCustodyChannelError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSessionCustodyChannelError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_session_custody_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function encode(value) {
  const bytes = Buffer.from(canonicalJson(value, {
    maxDepth: 12, maxNodes: 8_192, maxBytes: MAX_FRAME_BYTES,
  }), 'utf8');
  if (bytes.length < 1 || bytes.length > MAX_FRAME_BYTES) {
    bytes.fill(0);
    fail('browser_kernel_session_custody_frame_invalid', 'session custody frame exceeds its bound');
  }
  return bytes;
}

function decode(frame) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame ?? []);
  if (bytes.length < 1 || bytes.length > MAX_FRAME_BYTES) {
    fail('browser_kernel_session_custody_frame_invalid', 'session custody frame is invalid');
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const parsed = JSON.parse(text);
    if (canonicalJson(parsed, { maxDepth: 12, maxNodes: 8_192, maxBytes: MAX_FRAME_BYTES }) !== text) {
      throw new Error('noncanonical');
    }
    return parsed;
  } catch {
    fail('browser_kernel_session_custody_frame_invalid', 'session custody frame is not canonical JSON');
  }
}

function sequence(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_session_custody_shape_invalid', 'session custody sequence is invalid');
  }
  return value;
}

function sealResult(value) {
  exact(value, ['capsuleRefSha256'], 'provider seal result');
  if (!SHA256.test(value.capsuleRefSha256 ?? '')) {
    fail('browser_kernel_session_custody_provider_invalid', 'provider seal result is invalid');
  }
  return value;
}

function claimResult(value, capsuleRefSha256) {
  exact(value, [
    'schema', 'capsuleSha256', 'sessionGeneration', 'checkpointEpoch', 'state',
    'automaticRedispatch', 'browserAuthority',
  ], 'provider claim result');
  if (value.schema !== 'apc-browser-kernel-session-claim.v1'
    || value.capsuleSha256 !== capsuleRefSha256
    || !Number.isSafeInteger(value.sessionGeneration) || value.sessionGeneration < 2
    || !Number.isSafeInteger(value.checkpointEpoch) || value.checkpointEpoch < 2
    || value.automaticRedispatch !== false || value.browserAuthority !== false
    || !value.state || typeof value.state !== 'object' || Array.isArray(value.state)) {
    fail('browser_kernel_session_custody_provider_invalid', 'provider claim result is invalid');
  }
  return value;
}

/** APC-side encrypted capsule store. Raw state exists only inside this private call. */
export class BrowserKernelSessionCustodyChannelServer {
  #closed = false;
  #nextSequence = 0;
  #provider;
  #tail = Promise.resolve();

  constructor({ provider = null, context, keyring, allowedOrigins, clock = Date.now } = {}) {
    const legacy = provider === null;
    if (!legacy && [context, keyring, allowedOrigins].some(value => value !== undefined)) {
      fail('browser_kernel_session_custody_configuration_invalid', 'session custody server is invalid');
    }
    try {
      this.#provider = validateBrowserKernelSessionCustodyProvider(legacy
        ? new KeyringBrowserKernelSessionCustodyProvider({
          context, keyring, allowedOrigins, clock,
        })
        : provider);
    } catch {
      fail('browser_kernel_session_custody_configuration_invalid', 'session custody server is invalid');
    }
  }

  async #process(request) {
    if (request.operation === 'seal') {
      exact(request, [
        'schema', 'sequence', 'operation', 'checkpointPermitSha256', 'state',
      ], 'seal request');
      if (!SHA256.test(request.checkpointPermitSha256 ?? '')) {
        fail('browser_kernel_session_custody_shape_invalid', 'session checkpoint permit is invalid');
      }
      let result;
      try {
        result = sealResult(await this.#provider.sealState(
          request.state, request.checkpointPermitSha256,
        ));
      } catch (error) {
        if (error?.code === 'browser_kernel_session_custody_provider_state_unknown') {
          fail(
            'browser_kernel_session_custody_state_unknown',
            'session state seal outcome is unknown',
          );
        }
        fail('browser_kernel_session_custody_seal_refused', 'session state seal was refused');
      }
      return encode({
        schema: RESPONSE_SCHEMA,
        sequence: request.sequence,
        operation: 'seal',
        capsuleRefSha256: result.capsuleRefSha256,
      });
    }
    if (request.operation === 'open') {
      exact(request, [
        'schema', 'sequence', 'operation', 'capsuleRefSha256', 'restorePermitSha256',
      ], 'open request');
      if (!SHA256.test(request.capsuleRefSha256 ?? '')
        || !SHA256.test(request.restorePermitSha256 ?? '')) {
        fail('browser_kernel_session_custody_shape_invalid', 'session capsule reference is invalid');
      }
      let result;
      try {
        result = claimResult(
          await this.#provider.claimState(
            request.capsuleRefSha256, request.restorePermitSha256,
          ),
          request.capsuleRefSha256,
        );
      } catch (error) {
        if (error?.code === 'browser_kernel_session_custody_provider_state_unknown') {
          fail(
            'browser_kernel_session_custody_state_unknown',
            'session capsule claim outcome is unknown',
          );
        }
        fail('browser_kernel_session_custody_refused', 'session capsule is absent or consumed');
      }
      return encode({
        schema: RESPONSE_SCHEMA,
        sequence: request.sequence,
        operation: 'open',
        sessionGeneration: result.sessionGeneration,
        checkpointEpoch: result.checkpointEpoch,
        automaticRedispatch: false,
        state: result.state,
      });
    }
    fail('browser_kernel_session_custody_shape_invalid', 'session custody operation is invalid');
  }

  handleFrame(frame) {
    if (this.#closed) {
      return Promise.reject(new BrowserKernelSessionCustodyChannelError(
        'browser_kernel_session_custody_closed', 'session custody server is closed',
      ));
    }
    const request = decode(frame);
    if (request?.schema !== REQUEST_SCHEMA || sequence(request.sequence) !== this.#nextSequence) {
      fail('browser_kernel_session_custody_not_current', 'session custody request is stale');
    }
    this.#nextSequence += 1;
    const result = this.#tail.then(() => this.#process(request));
    this.#tail = result.catch(() => {});
    return result;
  }

  async destroy() {
    if (this.#closed) return;
    this.#closed = true;
    await this.#tail;
    await this.#provider.close();
  }
}

/** Worker-side client. It has no key, capsule bytes, journal, or authority. */
export class BrowserKernelSessionCustodyChannelClient {
  #exchange;
  #sequence = 0;

  constructor({ exchange, initialSequence = 0 } = {}) {
    if (typeof exchange !== 'function' || !Number.isSafeInteger(initialSequence)
      || initialSequence < 0) {
      fail('browser_kernel_session_custody_configuration_invalid', 'session custody exchange is invalid');
    }
    this.#exchange = exchange;
    this.#sequence = initialSequence;
  }

  async sealState(state, checkpointPermitSha256) {
    if (!SHA256.test(checkpointPermitSha256 ?? '')) {
      fail('browser_kernel_session_custody_shape_invalid', 'session checkpoint permit is invalid');
    }
    const current = this.#sequence++;
    const response = decode(await this.#exchange(encode({
      schema: REQUEST_SCHEMA, sequence: current, operation: 'seal',
      checkpointPermitSha256, state,
    })));
    exact(response, ['schema', 'sequence', 'operation', 'capsuleRefSha256'], 'seal response');
    if (response.schema !== RESPONSE_SCHEMA || response.sequence !== current
      || response.operation !== 'seal' || !SHA256.test(response.capsuleRefSha256 ?? '')) {
      fail('browser_kernel_session_custody_response_invalid', 'session seal response is invalid');
    }
    return Object.freeze({ capsuleRefSha256: response.capsuleRefSha256 });
  }

  async openState(capsuleRefSha256, restorePermitSha256) {
    if (!SHA256.test(capsuleRefSha256 ?? '') || !SHA256.test(restorePermitSha256 ?? '')) {
      fail('browser_kernel_session_custody_shape_invalid', 'session capsule reference is invalid');
    }
    const current = this.#sequence++;
    const response = decode(await this.#exchange(encode({
      schema: REQUEST_SCHEMA, sequence: current, operation: 'open',
      capsuleRefSha256, restorePermitSha256,
    })));
    exact(response, [
      'schema', 'sequence', 'operation', 'sessionGeneration', 'checkpointEpoch',
      'automaticRedispatch', 'state',
    ], 'open response');
    if (response.schema !== RESPONSE_SCHEMA || response.sequence !== current
      || response.operation !== 'open' || response.automaticRedispatch !== false
      || !Number.isSafeInteger(response.sessionGeneration) || response.sessionGeneration < 2
      || !Number.isSafeInteger(response.checkpointEpoch) || response.checkpointEpoch < 2) {
      fail('browser_kernel_session_custody_response_invalid', 'session open response is invalid');
    }
    return Object.freeze(response);
  }
}

export function browserKernelSessionCustodyChannelVersion() {
  return 'b3-browser-kernel-session-custody-channel-v1';
}
