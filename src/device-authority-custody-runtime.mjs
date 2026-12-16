#!/usr/bin/env -S node --disable-warning=ExperimentalWarning

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  measureProviderOffCustodyArtifact,
  providerOffCustodyActorContextSha256,
} from './device-authority-custody-admission.mjs';
import {
  DEVICE_AUTHORITY_CUSTODY_ERROR_CODES,
  DEVICE_AUTHORITY_CUSTODY_LIMITS,
  DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES,
  DEVICE_AUTHORITY_CUSTODY_OPERATIONS,
  DEVICE_AUTHORITY_CUSTODY_PROVIDER_OFF_LIMITATIONS,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
  DEVICE_AUTHORITY_CUSTODY_UNSUPPORTED_OPERATIONS,
  createDeviceAuthorityCustodyResponse,
  decodeDeviceAuthorityCustodyFrame,
  encodeDeviceAuthorityCustodyFrame,
  validateDeviceAuthorityCustodyRequest,
  verifyDeviceAuthorityCustodyConnectionProof,
} from './device-authority-custody-protocol.mjs';
import {
  executeDeviceAuthorityCustodyStoreRequest,
  inspectDeviceAuthorityCustodyStore,
} from './device-authority-custody-store.mjs';

const MAX_DIAGNOSTIC_FREE_RUNTIME_FRAMES = 2;
const RUNTIME_FRAME_TIMEOUT_MS = 5_000;
const RUNTIME_WRITE_TIMEOUT_MS = 1_000;

export class DeviceAuthorityCustodyRuntimeError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = 'DeviceAuthorityCustodyRuntimeError';
    this.code = code;
    if (options.stateChanged !== undefined) this.stateChanged = options.stateChanged;
  }
}

function fail(code, message, options = {}) {
  throw new DeviceAuthorityCustodyRuntimeError(code, message, options);
}

function parseArguments(argv) {
  if (argv.length !== 2 || argv[0] !== '--state-dir' || !path.isAbsolute(argv[1])) {
    fail(
      'invalid_custody_runtime_invocation',
      'Custody runtime requires one absolute fixed state directory',
    );
  }
  return { stateDirectory: argv[1] };
}

class FixedFrameReader {
  #buffer = Buffer.alloc(0);
  #done = false;
  #iterator;
  #frames = 0;

  constructor(stream) {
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
        fail('device_authority_custody_frame_too_large', 'Custody input exceeded one frame');
      }
    }
  }

  async read({ allowEnd = false } = {}) {
    if (this.#frames >= MAX_DIAGNOSTIC_FREE_RUNTIME_FRAMES) {
      fail('device_authority_custody_frame_invalid', 'Custody session sent too many frames');
    }
    await this.#fill(4);
    if (allowEnd && this.#buffer.length === 0 && this.#done) return null;
    if (this.#buffer.length < 4) {
      fail('device_authority_custody_frame_invalid', 'Custody frame prefix is missing');
    }
    const length = this.#buffer.readUInt32BE(0);
    if (length < 2 || length > DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES) {
      fail('device_authority_custody_frame_invalid', 'Custody frame length is invalid');
    }
    await this.#fill(length + 4);
    if (this.#buffer.length < length + 4) {
      fail('device_authority_custody_frame_invalid', 'Custody frame is truncated');
    }
    const frame = Buffer.from(this.#buffer.subarray(0, length + 4));
    const remainder = Buffer.from(this.#buffer.subarray(length + 4));
    this.#buffer.fill(0);
    this.#buffer = remainder;
    this.#frames += 1;
    try {
      return decodeDeviceAuthorityCustodyFrame(frame);
    } finally {
      frame.fill(0);
    }
  }

  async assertEnd() {
    await this.#fill(1);
    if (this.#buffer.length !== 0 || !this.#done) {
      fail('device_authority_custody_frame_invalid', 'Custody session has trailing input');
    }
  }

  destroy() {
    this.#buffer.fill(0);
    this.#buffer = Buffer.alloc(0);
    this.#iterator.return?.().catch?.(() => {});
  }
}

async function readWithDeadline(reader, options = undefined) {
  let timer;
  try {
    return await Promise.race([
      reader.read(options),
      new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new DeviceAuthorityCustodyRuntimeError(
          'device_authority_custody_frame_timeout',
          'Custody input exceeded its fixed frame deadline',
        )), RUNTIME_FRAME_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function assertEndWithDeadline(reader) {
  let timer;
  try {
    await Promise.race([
      reader.assertEnd(),
      new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new DeviceAuthorityCustodyRuntimeError(
          'device_authority_custody_frame_timeout',
          'Custody input did not close within its fixed frame deadline',
        )), RUNTIME_FRAME_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function challengeSha256() {
  const bytes = randomBytes(32);
  try {
    return createHash('sha256')
      .update(Buffer.from('APC-CUSTODY-PROVIDER-OFF-CHALLENGE-V1\0', 'utf8'))
      .update(bytes)
      .digest('hex');
  } finally {
    bytes.fill(0);
  }
}

function handshakeResult(request, sessionId, brokerChallengeSha256, store) {
  return {
    schema: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.handshake,
    selectedProtocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
    sessionId,
    brokerChallengeSha256,
    protocolContractSha256: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256,
    claimedClient: {
      installationId: request.payload.client.installationId,
      instanceId: request.payload.client.instanceId,
      actorContextSha256: request.payload.client.actorContextSha256,
      assurance: 'untrusted_self_measurement_only',
    },
    store,
    limits: { ...DEVICE_AUTHORITY_CUSTODY_LIMITS },
    operations: [...DEVICE_AUTHORITY_CUSTODY_OPERATIONS],
    unsupportedOperations: [...DEVICE_AUTHORITY_CUSTODY_UNSUPPORTED_OPERATIONS],
    authority: { ...DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.providerOffHandshakeAuthority },
    limitations: [...DEVICE_AUTHORITY_CUSTODY_PROVIDER_OFF_LIMITATIONS],
  };
}

function mutationResult(stateDirectory, request, actorContextSha256) {
  const receipt = executeDeviceAuthorityCustodyStoreRequest(
    stateDirectory,
    request,
    { actorContextSha256 },
  );
  return {
    schema: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.mutation,
    receipt,
  };
}

function executeOperation(stateDirectory, request, actorContextSha256) {
  if (['scope.enroll', 'owner.allocate', 'owner.burn', 'scope.advance']
    .includes(request.operation)) {
    return mutationResult(stateDirectory, request, actorContextSha256);
  }
  return executeDeviceAuthorityCustodyStoreRequest(
    stateDirectory,
    request,
    { actorContextSha256 },
  );
}

function redactedError(error) {
  const code = typeof error?.code === 'string'
    && DEVICE_AUTHORITY_CUSTODY_ERROR_CODES.includes(error.code)
    ? error.code
    : error?.stateChanged === 'unknown' ? 'custody_state_unknown' : 'custody_failed_safely';
  const state = error?.stateChanged === 'unknown' ? 'unknown' : 'unchanged';
  return {
    code,
    retryClass: state === 'unknown' || code === 'custody_store_busy'
      ? 'after_reconnect'
      : code === 'stale_custody_selector' ? 'after_read' : 'never',
    state,
    currentSelectorSha256: null,
  };
}

async function writeFrame(output, value) {
  const frame = encodeDeviceAuthorityCustodyFrame(value);
  try {
    await new Promise((resolve, reject) => {
      let completed = false;
      let timer;
      const finish = error => {
        if (completed) return;
        completed = true;
        clearTimeout(timer);
        if (error) reject(error);
        else resolve();
      };
      const onError = error => finish(error);
      output.once('error', onError);
      timer = setTimeout(() => {
        output.destroy?.();
        finish(new DeviceAuthorityCustodyRuntimeError(
          'device_authority_custody_output_timeout',
          'Custody output exceeded its fixed write deadline',
        ));
      }, RUNTIME_WRITE_TIMEOUT_MS);
      try {
        output.write(frame, error => finish(error));
      } catch (error) {
        finish(error);
      }
    });
  } finally {
    frame.fill(0);
  }
}

export async function runDeviceAuthorityCustodyRuntime({
  argv = process.argv.slice(2),
  input = process.stdin,
  output = process.stdout,
} = {}) {
  const reader = new FixedFrameReader(input);
  let sessionRequest = null;
  let operationRequest = null;
  let handshakeWriteAttempted = false;
  let operationExecuted = false;
  try {
    const { stateDirectory } = parseArguments(argv);
    const measurement = measureProviderOffCustodyArtifact();
    const actorContextSha256 = providerOffCustodyActorContextSha256(measurement);

    sessionRequest = validateDeviceAuthorityCustodyRequest(await readWithDeadline(reader));
    if (sessionRequest.operation !== 'handshake') {
      fail('custody_handshake_required', 'Custody session must begin with a handshake');
    }
    if (!sessionRequest.payload.supportedProtocols
      .includes(DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID)) {
      fail('custody_protocol_negotiation_failed', 'Custody protocol offer has no common version');
    }
    if (sessionRequest.payload.client.actorContextSha256 !== actorContextSha256) {
      fail(
        'custody_client_substitution_refused',
        'Custody handshake client context does not match the measured package',
      );
    }
    const sessionId = randomUUID();
    const brokerChallengeSha256 = challengeSha256();
    const handshakeResponse = createDeviceAuthorityCustodyResponse({
      request: sessionRequest,
      status: 'ok',
      result: handshakeResult(
        sessionRequest,
        sessionId,
        brokerChallengeSha256,
        inspectDeviceAuthorityCustodyStore(stateDirectory),
      ),
    });
    handshakeWriteAttempted = true;
    await writeFrame(output, handshakeResponse);

    const operationFrame = await readWithDeadline(reader, { allowEnd: true });
    if (operationFrame === null) return 0;
    operationRequest = validateDeviceAuthorityCustodyRequest(operationFrame);
    if (operationRequest.sessionId !== sessionId
      || !verifyDeviceAuthorityCustodyConnectionProof(
        brokerChallengeSha256,
        operationRequest,
      )) {
      fail(
        'custody_session_proof_refused',
        'Custody operation is not bound to the exact ephemeral session',
      );
    }
    await assertEndWithDeadline(reader);
    const result = executeOperation(
      stateDirectory,
      operationRequest,
      actorContextSha256,
    );
    operationExecuted = true;
    await writeFrame(output, createDeviceAuthorityCustodyResponse({
      request: operationRequest,
      status: 'ok',
      result,
      actorContextSha256,
    }));
    return 0;
  } catch (error) {
    if (operationExecuted) {
      // A post-execution construction/write failure is transport ambiguity.
      // Emitting a second frame could corrupt the stream or misstate mutation state.
    } else if (operationRequest !== null) {
      try {
        await writeFrame(output, createDeviceAuthorityCustodyResponse({
          request: operationRequest,
          status: 'error',
          error: redactedError(error),
        }));
      } catch {
        // Invalid or unauthenticated framing receives no substitute envelope.
      }
    } else if (sessionRequest !== null && !handshakeWriteAttempted) {
      try {
        await writeFrame(output, createDeviceAuthorityCustodyResponse({
          request: sessionRequest,
          status: 'error',
          error: redactedError(error),
        }));
      } catch {
        // Invalid handshake framing receives no substitute envelope.
      }
    }
    return 17;
  } finally {
    reader.destroy();
    input.destroy?.();
  }
}

const invokedDirectly = process.argv[1]
  && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  process.umask(0o077);
  process.exitCode = await runDeviceAuthorityCustodyRuntime();
}

export const deviceAuthorityCustodyRuntimeVersion = () =>
  'provider-off-device-authority-custody-runtime-v1';
