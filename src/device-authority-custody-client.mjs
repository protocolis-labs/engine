import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  measureProviderOffCustodyArtifact,
  providerOffCustodyActorContextSha256,
} from './device-authority-custody-admission.mjs';
import {
  DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
  DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS,
  createDeviceAuthorityCustodyRequest,
  decodeDeviceAuthorityCustodyFrame,
  encodeDeviceAuthorityCustodyFrame,
  validateDeviceAuthorityCustodyResponse,
} from './device-authority-custody-protocol.mjs';
import {
  defaultDeviceAuthorityCustodyStateDirectory,
} from './device-authority-custody-store.mjs';

const RUNTIME_PATH = fileURLToPath(
  new URL('./device-authority-custody-runtime.mjs', import.meta.url),
);
const PACKAGE_VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;
const PROCESS_INSTANCE_ID = randomUUID();
const MAX_DIAGNOSTIC_BYTES = 4 * 1024;

export class DeviceAuthorityCustodyClientError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = 'DeviceAuthorityCustodyClientError';
    this.code = code;
    if (options.state !== undefined) this.state = options.state;
    if (options.retryClass !== undefined) this.retryClass = options.retryClass;
    if (options.currentSelectorSha256 !== undefined) {
      this.currentSelectorSha256 = options.currentSelectorSha256;
    }
    if (options.operation !== undefined) this.operation = options.operation;
    if (options.mutationId !== undefined) this.mutationId = options.mutationId;
    if (options.inputSha256 !== undefined) this.inputSha256 = options.inputSha256;
    if (options.cause !== undefined) this.cause = options.cause;
  }
}

function fail(code, message, options = {}) {
  throw new DeviceAuthorityCustodyClientError(code, message, options);
}

function cleanEnvironment() {
  const environment = {
    PATH: '/usr/bin:/bin',
    LANG: process.env.LANG || 'C.UTF-8',
  };
  for (const name of ['TMPDIR', 'SystemRoot', 'WINDIR']) {
    if (process.env[name]) environment[name] = process.env[name];
  }
  return environment;
}

// This UUID-shaped field is a deterministic artifact identifier for the
// provider-off wire fixture. It is not a provisioned per-install identity.
function providerOffClaimedInstallationId(actorContextSha256) {
  const bytes = createHash('sha256')
    .update(Buffer.from('APC-PROVIDER-OFF-ARTIFACT-INSTALLATION-ID-V1\0', 'utf8'))
    .update(Buffer.from(actorContextSha256, 'hex'))
    .digest();
  try {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.subarray(0, 16).toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`
      + `-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
  } finally {
    bytes.fill(0);
  }
}

class FixedFrameReader {
  #buffer = Buffer.alloc(0);
  #done = false;
  #iterator;
  #stream;

  constructor(stream) {
    this.#stream = stream;
    this.#iterator = stream[Symbol.asyncIterator]();
  }

  async #fill(minimum) {
    while (this.#buffer.length < minimum && !this.#done) {
      const { value, done } = await this.#iterator.next();
      if (done) {
        this.#done = true;
        break;
      }
      const incoming = Buffer.from(value);
      const combined = Buffer.concat([this.#buffer, incoming]);
      this.#buffer.fill(0);
      incoming.fill(0);
      this.#buffer = combined;
      if (this.#buffer.length > DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES + 8) {
        fail('custody_response_too_large', 'Custody runtime exceeded one response frame');
      }
    }
  }

  async read() {
    await this.#fill(4);
    if (this.#buffer.length < 4) {
      fail('custody_response_invalid', 'Custody runtime response prefix is missing');
    }
    const length = this.#buffer.readUInt32BE(0);
    if (length < 2 || length > DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES) {
      fail('custody_response_invalid', 'Custody runtime response length is invalid');
    }
    await this.#fill(length + 4);
    if (this.#buffer.length < length + 4) {
      fail('custody_response_invalid', 'Custody runtime response is truncated');
    }
    const frame = Buffer.from(this.#buffer.subarray(0, length + 4));
    const remainder = Buffer.from(this.#buffer.subarray(length + 4));
    this.#buffer.fill(0);
    this.#buffer = remainder;
    try {
      return decodeDeviceAuthorityCustodyFrame(frame);
    } finally {
      frame.fill(0);
    }
  }

  async assertEnd() {
    await this.#fill(1);
    if (this.#buffer.length !== 0 || !this.#done) {
      fail('custody_response_invalid', 'Custody runtime returned trailing output');
    }
  }

  destroy() {
    this.#buffer.fill(0);
    this.#buffer = Buffer.alloc(0);
    this.#stream.destroy?.();
  }
}

async function writeFrame(stream, value) {
  const frame = encodeDeviceAuthorityCustodyFrame(value);
  try {
    await new Promise((resolve, reject) => {
      let completed = false;
      const finish = error => {
        if (completed) return;
        completed = true;
        queueMicrotask(() => stream.off('error', onError));
        if (error) reject(error);
        else resolve();
      };
      const onError = error => finish(error);
      stream.once('error', onError);
      try {
        stream.write(frame, error => finish(error));
      } catch (error) {
        finish(error);
      }
    });
  } finally {
    frame.fill(0);
  }
}

function throwResponseError(response, request = null) {
  const receiptAcknowledgement = request?.operation === 'receipt.ack';
  throw new DeviceAuthorityCustodyClientError(
    response.error.code,
    `Custody broker refused ${response.operation}`,
    {
      state: response.error.state,
      retryClass: response.error.retryClass,
      currentSelectorSha256: response.error.currentSelectorSha256,
      operation: request?.operation ?? response.operation,
      mutationId: receiptAcknowledgement
        ? request.payload.mutationId : request?.mutationId ?? null,
      inputSha256: receiptAcknowledgement
        ? request.payload.inputSha256 : request?.inputSha256 ?? null,
    },
  );
}

export async function requestProviderOffDeviceAuthorityCustody({
  operation,
  payload,
  mutationId = null,
  stateDirectory = defaultDeviceAuthorityCustodyStateDirectory(),
  timeoutMs = 5_000,
} = {}) {
  if (typeof stateDirectory !== 'string' || stateDirectory.length === 0
    || !Number.isSafeInteger(timeoutMs) || timeoutMs < 250 || timeoutMs > 30_000) {
    fail('custody_client_input_invalid', 'Custody client options are invalid');
  }
  const absoluteStateDirectory = path.resolve(stateDirectory);
  const measurement = measureProviderOffCustodyArtifact();
  const actorContextSha256 = providerOffCustodyActorContextSha256(measurement);
  const handshakeRequest = createDeviceAuthorityCustodyRequest({
    operation: 'handshake',
    payload: {
      supportedProtocols: [DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID],
      client: {
        name: 'apc',
        version: PACKAGE_VERSION,
        installationId: providerOffClaimedInstallationId(actorContextSha256),
        instanceId: PROCESS_INSTANCE_ID,
        actorContextSha256,
      },
    },
  });
  const child = spawn(process.execPath, [
    '--disable-warning=ExperimentalWarning',
    '--max-old-space-size=96',
    RUNTIME_PATH,
    '--state-dir',
    absoluteStateDirectory,
  ], {
    cwd: path.dirname(RUNTIME_PATH),
    env: cleanEnvironment(),
    shell: false,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const reader = new FixedFrameReader(child.stdout);
  const diagnosticChunks = [];
  let diagnosticBytes = 0;
  let forcedFailure = null;
  let settled = false;
  let dispatchedRequest = null;
  let operationDispatched = false;
  const completion = new Promise(resolve => {
    const timer = setTimeout(() => {
      if (settled) return;
      forcedFailure = new DeviceAuthorityCustodyClientError(
        'custody_runtime_timeout',
        'Custody runtime exceeded its fixed deadline',
      );
      child.kill('SIGKILL');
    }, timeoutMs);
    child.stderr.on('data', chunk => {
      const copy = Buffer.from(chunk);
      diagnosticBytes += copy.length;
      if (diagnosticBytes > MAX_DIAGNOSTIC_BYTES) {
        forcedFailure = new DeviceAuthorityCustodyClientError(
          'custody_runtime_diagnostics_refused',
          'Custody runtime returned unsafe diagnostics',
        );
        child.kill('SIGKILL');
        copy.fill(0);
        return;
      }
      diagnosticChunks.push(copy);
    });
    child.once('error', error => {
      clearTimeout(timer);
      settled = true;
      forcedFailure = new DeviceAuthorityCustodyClientError(
        'custody_runtime_unavailable',
        'Custody runtime could not be launched',
        { cause: error },
      );
      resolve(1);
    });
    child.once('close', exitCode => {
      clearTimeout(timer);
      settled = true;
      resolve(exitCode ?? 1);
    });
  });
  const recordPipeFailure = error => {
    if (settled || forcedFailure !== null) return;
    forcedFailure = new DeviceAuthorityCustodyClientError(
      'custody_runtime_unavailable',
      'Custody runtime pipe failed',
      { cause: error },
    );
    child.kill('SIGKILL');
  };
  // Keep these listeners for the full child lifetime. A stream may report an
  // asynchronous EPIPE after its write callback or during end(), and removing
  // the last listener would turn a bounded transport failure into an uncaught
  // process exception.
  child.stdin.on('error', recordPipeFailure);
  child.stderr.on('error', recordPipeFailure);

  try {
    await writeFrame(child.stdin, handshakeRequest);
    const handshakeResponse = validateDeviceAuthorityCustodyResponse(
      await reader.read(),
      { request: handshakeRequest },
    );
    if (handshakeResponse.status === 'error') {
      child.stdin.end();
      const exitCode = await completion;
      await reader.assertEnd();
      if (forcedFailure) throw forcedFailure;
      if (diagnosticBytes !== 0) {
        fail('custody_runtime_diagnostics_refused', 'Custody runtime wrote diagnostics');
      }
      if (exitCode !== 17) {
        fail('custody_runtime_failed', 'Custody runtime error exit did not match its frame');
      }
      throwResponseError(handshakeResponse);
    }
    if (handshakeResponse.result.claimedClient.actorContextSha256
      !== actorContextSha256) {
      fail('custody_broker_substitution_refused', 'Custody broker bound another client context');
    }
    if (operation === 'handshake') {
      child.stdin.end();
      const exitCode = await completion;
      await reader.assertEnd();
      if (forcedFailure) throw forcedFailure;
      if (diagnosticBytes !== 0 || exitCode !== 0) {
        fail('custody_runtime_failed', 'Custody runtime did not end cleanly');
      }
      return handshakeResponse.result;
    }

    const operationRequest = createDeviceAuthorityCustodyRequest({
      operation,
      payload,
      sessionId: handshakeResponse.result.sessionId,
      mutationId,
      brokerChallengeSha256: handshakeResponse.result.brokerChallengeSha256,
    });
    dispatchedRequest = operationRequest;
    operationDispatched = true;
    await writeFrame(child.stdin, operationRequest);
    child.stdin.end();
    const operationResponse = validateDeviceAuthorityCustodyResponse(
      await reader.read(),
      { request: operationRequest, actorContextSha256 },
    );
    const exitCode = await completion;
    await reader.assertEnd();
    if (forcedFailure) throw forcedFailure;
    if (diagnosticBytes !== 0) {
      fail('custody_runtime_diagnostics_refused', 'Custody runtime wrote diagnostics');
    }
    if (operationResponse.status === 'error') {
      if (exitCode !== 17) {
        fail('custody_runtime_failed', 'Custody runtime error exit did not match its frame');
      }
      throwResponseError(operationResponse, operationRequest);
    }
    if (exitCode !== 0) {
      fail('custody_runtime_failed', 'Custody runtime failed after an accepted response');
    }
    return operationResponse.result;
  } catch (caught) {
    const error = forcedFailure ?? caught;
    if (operationDispatched
      && DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS
        .includes(operation)
      && error?.state === undefined) {
      const receiptAcknowledgement = operation === 'receipt.ack';
      throw new DeviceAuthorityCustodyClientError(
        typeof error?.code === 'string' ? error.code : 'custody_transport_ambiguous',
        'Custody mutation transport failed after dispatch; exact replay is required',
        {
          state: 'unknown',
          retryClass: 'after_reconnect',
          operation,
          mutationId: receiptAcknowledgement
            ? dispatchedRequest.payload.mutationId : dispatchedRequest.mutationId,
          inputSha256: receiptAcknowledgement
            ? dispatchedRequest.payload.inputSha256 : dispatchedRequest.inputSha256,
          cause: error,
        },
      );
    }
    throw error;
  } finally {
    if (!child.stdin.destroyed) child.stdin.destroy();
    reader.destroy();
    child.stderr.destroy();
    if (!settled) child.kill('SIGKILL');
    await completion.catch(() => {});
    for (const chunk of diagnosticChunks) chunk.fill(0);
  }
}

export function createProviderOffBrokerRpcRequest(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)
    || options.stateDirectory !== undefined
      && (typeof options.stateDirectory !== 'string' || options.stateDirectory.length === 0)) {
    fail('custody_client_input_invalid', 'Custody request adapter options are invalid');
  }
  const fixedStateDirectory = path.resolve(
    options.stateDirectory ?? defaultDeviceAuthorityCustodyStateDirectory(),
  );
  const timeoutMs = options.timeoutMs;
  return async ({ operation, payload, mutationId }) =>
    await requestProviderOffDeviceAuthorityCustody({
      operation,
      payload,
      mutationId,
      stateDirectory: fixedStateDirectory,
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
    });
}

export { defaultDeviceAuthorityCustodyStateDirectory };

export const deviceAuthorityCustodyClientVersion = () =>
  'provider-off-device-authority-custody-client-v1';
