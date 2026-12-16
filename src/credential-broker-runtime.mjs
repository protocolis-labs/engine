#!/usr/bin/env -S node --disable-warning=ExperimentalWarning

import path from 'node:path';
import { TextDecoder } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  APC_CREDENTIAL_BROKER_PROTOCOL,
  createCredentialBrokerFailure,
  createCredentialBrokerSuccess,
  validateCredentialBrokerRequest,
  validateCredentialBrokerResponse,
} from './credential-broker-protocol.mjs';
import {
  initializeCredentialBrokerStore,
  inspectCredentialBrokerStore,
  listCredentialBrokerLabels,
} from './credential-broker-store.mjs';

export const CREDENTIAL_BROKER_RUNTIME_VERSION = '0.1.0';
const MAX_REQUEST_BYTES = 32 * 1024;
const RUNTIME_WRITE_TIMEOUT_MS = 1_000;
const FATAL_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function parseRuntimeArguments(argv) {
  if (argv.length !== 2 || argv[0] !== '--state-dir' || !path.isAbsolute(argv[1])) {
    const error = new Error('Credential-broker runtime requires one absolute state directory');
    error.code = 'invalid_runtime_invocation';
    throw error;
  }
  return { stateDirectory: argv[1] };
}

async function readRequest(stream) {
  const chunks = [];
  let size = 0;
  for await (const chunk of stream) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > MAX_REQUEST_BYTES) {
      bytes.fill(0);
      for (const retained of chunks) retained.fill(0);
      const error = new Error('Credential-broker request is too large');
      error.code = 'request_too_large';
      throw error;
    }
    chunks.push(bytes);
  }
  if (size < 2) {
    const error = new Error('Credential-broker request is missing');
    error.code = 'invalid_request';
    throw error;
  }
  const bytes = Buffer.concat(chunks, size);
  try {
    let decoded;
    try {
      decoded = FATAL_UTF8_DECODER.decode(bytes);
    } catch {
      const error = new Error('Credential-broker request is not valid UTF-8');
      error.code = 'invalid_request';
      throw error;
    }
    const roundTrip = Buffer.from(decoded, 'utf8');
    try {
      if (!roundTrip.equals(bytes)) {
        const error = new Error('Credential-broker request UTF-8 is not exact');
        error.code = 'invalid_request';
        throw error;
      }
    } finally {
      roundTrip.fill(0);
    }
    let request;
    try {
      request = JSON.parse(decoded);
    } catch {
      const error = new Error('Credential-broker request is not valid JSON');
      error.code = 'invalid_request';
      throw error;
    }
    return request;
  } finally {
    bytes.fill(0);
    for (const chunk of chunks) chunk.fill(0);
  }
}

function handshake(stateDirectory, supportedProtocols) {
  if (!supportedProtocols.includes(APC_CREDENTIAL_BROKER_PROTOCOL)) {
    const error = new Error('No mutually supported credential-broker protocol is available');
    error.code = 'protocol_negotiation_failed';
    throw error;
  }
  const store = inspectCredentialBrokerStore(stateDirectory);
  return {
    schema: 'apc-credential-broker-handshake.v1',
    selectedProtocol: APC_CREDENTIAL_BROKER_PROTOCOL,
    runtime: {
      component: 'apc-reference-credential-broker',
      version: CREDENTIAL_BROKER_RUNTIME_VERSION,
      processBoundary: 'reference-child-process',
    },
    store,
    features: {
      metadataStoreBootstrap: true,
      exactFieldLabelRead: true,
      metadataEntryWrite: false,
      privateValueCustody: false,
      privateValueUse: false,
      oauthConnections: false,
      authorizedTransport: false,
      auditLog: false,
    },
    authority: {
      mode: 'provider-off-same-user-bootstrap',
      productionReady: false,
    },
    limitations: [
      'provider-off',
      'metadata-only',
      'no-private-values',
      'no-provider-traffic',
      'no-production-authorization',
    ],
  };
}

export function handleCredentialBrokerRequest(request, stateDirectory) {
  const validated = validateCredentialBrokerRequest(request);
  if (validated.operation === 'broker.handshake') {
    return createCredentialBrokerSuccess(
      validated,
      handshake(stateDirectory, validated.payload.supportedProtocols),
    );
  }
  if (validated.operation === 'store.initialize') {
    const store = initializeCredentialBrokerStore(stateDirectory);
    return createCredentialBrokerSuccess(validated, {
      schema: 'apc-credential-broker-store-bootstrap.v1',
      status: store.created ? 'created' : 'already-initialized',
      store: {
        initialized: true,
        schemaVersion: store.schemaVersion,
        installationId: store.installationId,
        storeKind: store.storeKind,
        createdAtMs: store.createdAtMs,
      },
      privateValuesAccepted: false,
      providerTraffic: false,
    });
  }
  if (validated.operation === 'metadata.labels.list') {
    return createCredentialBrokerSuccess(
      validated,
      listCredentialBrokerLabels(stateDirectory, validated.payload.scope),
    );
  }
  const error = new Error('Credential-broker operation is not implemented');
  error.code = 'unsupported_request';
  throw error;
}

async function writeResponse(output, response) {
  const bytes = Buffer.from(`${JSON.stringify(response)}\n`, 'utf8');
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
      // Keep this one-use guard installed after a successful write callback:
      // stdout may surface an asynchronous EPIPE after the callback, and the
      // runtime must not turn that bounded transport loss into an uncaught
      // process exception.
      output.once('error', onError);
      timer = setTimeout(() => {
        output.destroy?.();
        const error = new Error('Credential-broker output exceeded its fixed write deadline');
        error.code = 'runtime_output_timeout';
        finish(error);
      }, RUNTIME_WRITE_TIMEOUT_MS);
      try {
        output.write(bytes, error => finish(error));
      } catch (error) {
        finish(error);
      }
    });
  } finally {
    bytes.fill(0);
  }
}

export async function runCredentialBrokerRuntime({
  argv = process.argv.slice(2),
  input = process.stdin,
  output = process.stdout,
} = {}) {
  const previousUmask = process.umask(0o077);
  let request;
  let requestId;
  let operation;
  let operationCompleted = false;
  let responseWriteAttempted = false;
  try {
    const { stateDirectory } = parseRuntimeArguments(argv);
    request = await readRequest(input);
    requestId = request?.requestId;
    operation = request?.operation;
    const response = handleCredentialBrokerRequest(request, stateDirectory);
    operationCompleted = true;
    validateCredentialBrokerResponse(response, request);
    responseWriteAttempted = true;
    await writeResponse(output, response);
    return 0;
  } catch (error) {
    // Never emit a substitute envelope after a write attempt. In particular,
    // store.initialize may have committed before output transport failed; a
    // second response would corrupt the stream and falsely collapse ambiguity.
    if (!responseWriteAttempted
      && !(operation === 'store.initialize'
        && (operationCompleted || error?.stateChanged === 'unknown'))) {
      const response = createCredentialBrokerFailure(requestId, operation, error);
      responseWriteAttempted = true;
      try {
        await writeResponse(output, response);
      } catch {
        // The caller observes a closed/invalid transport and classifies it.
      }
    }
    return 11;
  } finally {
    process.umask(previousUmask);
  }
}

const invokedDirectly = process.argv[1]
  && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) process.exitCode = await runCredentialBrokerRuntime();
