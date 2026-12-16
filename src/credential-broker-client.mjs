import { spawn } from 'node:child_process';
import path from 'node:path';
import { TextDecoder } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  createCredentialBrokerRequest,
  validateCredentialBrokerRequest,
  validateCredentialBrokerResponse,
} from './credential-broker-protocol.mjs';
import { defaultCredentialBrokerStateDirectory } from './credential-broker-store.mjs';

const RUNTIME_PATH = fileURLToPath(new URL('./credential-broker-runtime.mjs', import.meta.url));
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_DIAGNOSTIC_BYTES = 4 * 1024;
const FATAL_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export class CredentialBrokerClientError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'CredentialBrokerClientError';
    this.code = code;
    if (options.state !== undefined) this.state = options.state;
    if (options.retryClass !== undefined) this.retryClass = options.retryClass;
    if (options.operation !== undefined) this.operation = options.operation;
    if (options.requestId !== undefined) this.requestId = options.requestId;
  }
}

function fail(code, message) {
  throw new CredentialBrokerClientError(code, message);
}

function cleanRuntimeEnvironment() {
  const environment = {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    LANG: process.env.LANG || 'C.UTF-8',
  };
  for (const name of ['TMPDIR', 'SystemRoot', 'WINDIR']) {
    if (process.env[name]) environment[name] = process.env[name];
  }
  return environment;
}

function decodeExactResponse(output) {
  let decoded;
  try {
    decoded = FATAL_UTF8_DECODER.decode(output);
  } catch {
    fail('invalid_response', 'Credential-broker runtime returned invalid UTF-8');
  }
  const roundTrip = Buffer.from(decoded, 'utf8');
  try {
    if (!roundTrip.equals(output)) {
      fail('invalid_response', 'Credential-broker runtime UTF-8 is not exact');
    }
  } finally {
    roundTrip.fill(0);
  }
  if (!decoded.endsWith('\n') || decoded.indexOf('\n') !== decoded.length - 1) {
    fail('invalid_response', 'Credential-broker runtime response framing is invalid');
  }
  let response;
  try {
    response = JSON.parse(decoded.slice(0, -1));
  } catch {
    fail('invalid_response', 'Credential-broker runtime returned invalid JSON');
  }
  return response;
}

export async function invokeReferenceCredentialBroker(
  request,
  {
    stateDirectory = defaultCredentialBrokerStateDirectory(),
    timeoutMs = 5_000,
  } = {},
) {
  validateCredentialBrokerRequest(request);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 250 || timeoutMs > 30_000) {
    fail('invalid_client_options', 'Credential-broker timeout is outside its fixed bounds');
  }
  const absoluteStateDirectory = path.resolve(stateDirectory);
  const input = Buffer.from(JSON.stringify(request), 'utf8');
  if (input.length > 32 * 1024) fail('request_too_large', 'Credential-broker request is too large');

  const child = spawn(process.execPath, [
    '--disable-warning=ExperimentalWarning',
    RUNTIME_PATH,
    '--state-dir',
    absoluteStateDirectory,
  ], {
    env: cleanRuntimeEnvironment(),
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const outputChunks = [];
  const diagnosticChunks = [];
  let outputSize = 0;
  let diagnosticSize = 0;
  let forcedFailure = null;
  let settled = false;
  let requestDispatched = false;
  let runtimeResponseAccepted = false;

  const completion = new Promise(resolve => {
    const timer = setTimeout(() => {
      if (settled) return;
      forcedFailure = new CredentialBrokerClientError(
        'runtime_timeout',
        'Credential-broker runtime timed out',
      );
      child.kill('SIGKILL');
    }, timeoutMs);
    child.stdout.on('data', chunk => {
      if (forcedFailure) {
        if (Buffer.isBuffer(chunk)) chunk.fill(0);
        return;
      }
      const bytes = Buffer.from(chunk);
      outputSize += bytes.length;
      if (outputSize > MAX_RESPONSE_BYTES) {
        forcedFailure = new CredentialBrokerClientError(
          'response_too_large',
          'Credential-broker runtime returned too much output',
        );
        child.kill('SIGKILL');
        bytes.fill(0);
        return;
      }
      outputChunks.push(bytes);
    });
    child.stderr.on('data', chunk => {
      if (forcedFailure) {
        if (Buffer.isBuffer(chunk)) chunk.fill(0);
        return;
      }
      const bytes = Buffer.from(chunk);
      diagnosticSize += bytes.length;
      if (diagnosticSize > MAX_DIAGNOSTIC_BYTES) {
        forcedFailure = new CredentialBrokerClientError(
          'unsafe_runtime_output',
          'Credential-broker runtime returned unexpected diagnostics',
        );
        child.kill('SIGKILL');
        bytes.fill(0);
        return;
      }
      diagnosticChunks.push(bytes);
    });
    child.once('error', error => {
      clearTimeout(timer);
      settled = true;
      forcedFailure = new CredentialBrokerClientError(
        'runtime_unavailable',
        'Credential-broker runtime could not be started',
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
    forcedFailure = new CredentialBrokerClientError(
      'runtime_unavailable',
      'Credential-broker runtime pipe failed',
      { cause: error },
    );
    child.kill('SIGKILL');
  };
  // Keep guards for the entire child lifecycle. Writable.end() and stdio can
  // report an asynchronous EPIPE after their data/write callbacks; removing
  // the final listener would turn a bounded broker failure into an uncaught
  // exception in APC.
  child.stdin.on('error', recordPipeFailure);
  child.stdout.on('error', recordPipeFailure);
  child.stderr.on('error', recordPipeFailure);

  try {
    requestDispatched = true;
    try {
      child.stdin.end(input);
    } catch (error) {
      recordPipeFailure(error);
    }
    const exitCode = await completion;
    if (forcedFailure) throw forcedFailure;
    if (diagnosticSize !== 0) {
      fail('unsafe_runtime_output', 'Credential-broker runtime returned unexpected diagnostics');
    }
    const output = Buffer.concat(outputChunks, outputSize);
    let response;
    try {
      response = decodeExactResponse(output);
    } finally {
      output.fill(0);
    }
    validateCredentialBrokerResponse(response, request);
    if (response.status === 'error') {
      if (exitCode !== 11) {
        fail(
          'runtime_protocol_mismatch',
          'Credential-broker error response did not match its process exit',
        );
      }
      runtimeResponseAccepted = true;
      throw new CredentialBrokerClientError(response.reasonCode, response.message);
    }
    if (exitCode !== 0) {
      fail(
        'runtime_protocol_mismatch',
        'Credential-broker success response did not match its process exit',
      );
    }
    runtimeResponseAccepted = true;
    return response;
  } catch (caught) {
    const error = forcedFailure ?? caught;
    if (request.operation === 'store.initialize'
      && requestDispatched
      && !runtimeResponseAccepted
      && error?.state === undefined) {
      throw new CredentialBrokerClientError(
        typeof error?.code === 'string' ? error.code : 'runtime_transport_ambiguous',
        'Credential-broker initialization transport failed after dispatch; inspect broker status before any retry',
        {
          state: 'unknown',
          retryClass: 'after_status_read',
          operation: request.operation,
          requestId: request.requestId,
          cause: error,
        },
      );
    }
    throw error;
  } finally {
    if (!child.stdin.destroyed) child.stdin.destroy();
    child.stdout.destroy();
    child.stderr.destroy();
    if (!settled) child.kill('SIGKILL');
    await completion.catch(() => {});
    input.fill(0);
    for (const chunk of outputChunks) chunk.fill(0);
    for (const chunk of diagnosticChunks) chunk.fill(0);
  }
}

export async function requestReferenceCredentialBroker({
  operation,
  payload,
  clientVersion,
  stateDirectory = defaultCredentialBrokerStateDirectory(),
  timeoutMs,
}) {
  const request = createCredentialBrokerRequest({ operation, payload, clientVersion });
  return await invokeReferenceCredentialBroker(request, { stateDirectory, timeoutMs });
}

export { defaultCredentialBrokerStateDirectory };
