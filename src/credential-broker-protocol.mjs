import { randomUUID } from 'node:crypto';

export const APC_CREDENTIAL_BROKER_PROTOCOL = 'apc.credential-broker.admin-preview.v0';
export const APC_CREDENTIAL_BROKER_REQUEST_SCHEMA =
  'apc-credential-broker-request.v1';
export const APC_CREDENTIAL_BROKER_RESPONSE_SCHEMA =
  'apc-credential-broker-response.v1';

export const PROVIDER_OFF_OPERATIONS = Object.freeze([
  'broker.handshake',
  'store.initialize',
  'metadata.labels.list',
]);

const REQUEST_KEYS = Object.freeze([
  'schema',
  'requestId',
  'operation',
  'client',
  'payload',
]);
const CLIENT_KEYS = Object.freeze(['name', 'version', 'instanceId']);
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$/u;
const FORBIDDEN_PRIVATE_KEY_PATTERN =
  /(?:^|[_-])(?:password|passwd|secret|token|cookie|authorization|credential|code_verifier|private_key|session_material)(?:$|[_-])/iu;
const PROCESS_CLIENT_INSTANCE_ID = randomUUID();
const PROVIDER_OFF_LIMITATIONS = Object.freeze([
  'provider-off',
  'metadata-only',
  'no-private-values',
  'no-provider-traffic',
  'no-production-authorization',
]);

export class CredentialBrokerProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CredentialBrokerProtocolError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new CredentialBrokerProtocolError(code, message);
}

function assertExactKeys(value, expected, code, message) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(code, message);
  const actual = Object.keys(value);
  if (actual.length !== expected.length || expected.some(key => !Object.hasOwn(value, key))) {
    fail(code, message);
  }
}

function assertJsonValueBounds(value, depth = 0) {
  if (depth > 8) fail('request_too_deep', 'Credential-broker request nesting is too deep');
  if (value === null || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      fail('invalid_request', 'Credential-broker request numbers must be safe integers');
    }
    return;
  }
  if (typeof value === 'string') {
    if (Buffer.byteLength(value, 'utf8') > 8 * 1024 || /\u0000/u.test(value)) {
      fail('invalid_request', 'Credential-broker request text is invalid');
    }
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > 128) fail('invalid_request', 'Credential-broker request arrays are too large');
    for (const item of value) assertJsonValueBounds(item, depth + 1);
    return;
  }
  if (!value || typeof value !== 'object') {
    fail('invalid_request', 'Credential-broker request contains a non-JSON value');
  }
  const keys = Object.keys(value);
  if (keys.length > 128) fail('invalid_request', 'Credential-broker request objects are too large');
  for (const key of keys) {
    if (FORBIDDEN_PRIVATE_KEY_PATTERN.test(key)) {
      fail(
        'private_material_forbidden',
        'The provider-off credential-broker protocol does not accept private material',
      );
    }
    assertJsonValueBounds(value[key], depth + 1);
  }
}

function validateClient(client) {
  assertExactKeys(client, CLIENT_KEYS, 'invalid_client', 'Credential-broker client is malformed');
  if (client.name !== 'apc' || !VERSION_PATTERN.test(client.version)
    || !UUID_PATTERN.test(client.instanceId)) {
    fail('invalid_client', 'Credential-broker client is malformed');
  }
}

function validateHandshakePayload(payload) {
  assertExactKeys(
    payload,
    ['supportedProtocols'],
    'invalid_payload',
    'Credential-broker handshake payload is malformed',
  );
  if (!Array.isArray(payload.supportedProtocols)
    || payload.supportedProtocols.length < 1
    || payload.supportedProtocols.length > 8
    || payload.supportedProtocols.some(protocol => typeof protocol !== 'string')
    || new Set(payload.supportedProtocols).size !== payload.supportedProtocols.length) {
    fail('invalid_payload', 'Credential-broker handshake payload is malformed');
  }
}

function validateInitializePayload(payload) {
  assertExactKeys(
    payload,
    ['confirmEmptyStore'],
    'invalid_payload',
    'Credential-broker initialization payload is malformed',
  );
  if (payload.confirmEmptyStore !== true) {
    fail('confirmation_required', 'Empty credential-broker store creation requires confirmation');
  }
}

function validateLabelScope(scope) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) {
    fail('invalid_payload', 'Credential metadata scope is malformed');
  }
  const keys = Object.keys(scope);
  if (keys.length < 1 || keys.length > 2 || !Object.hasOwn(scope, 'mode')
    || keys.some(key => !['mode', 'entryIds'].includes(key))
    || scope.mode !== 'provider-off-metadata-only') {
    fail('invalid_payload', 'Credential metadata scope is malformed');
  }
  if (scope.entryIds !== undefined) {
    if (!Array.isArray(scope.entryIds) || scope.entryIds.length < 1
      || scope.entryIds.length > 64
      || scope.entryIds.some(id => typeof id !== 'string' || !IDENTIFIER_PATTERN.test(id))
      || new Set(scope.entryIds).size !== scope.entryIds.length) {
      fail('invalid_payload', 'Credential metadata entry scope is malformed');
    }
  }
}

function validateLabelsPayload(payload) {
  assertExactKeys(
    payload,
    ['scope'],
    'invalid_payload',
    'Credential metadata label request is malformed',
  );
  validateLabelScope(payload.scope);
}

export function validateCredentialBrokerRequest(request) {
  assertExactKeys(
    request,
    REQUEST_KEYS,
    'invalid_request',
    'Credential-broker request envelope is malformed',
  );
  assertJsonValueBounds(request);
  if (request.schema !== APC_CREDENTIAL_BROKER_REQUEST_SCHEMA
    || !UUID_PATTERN.test(request.requestId)
    || typeof request.operation !== 'string'
    || !PROVIDER_OFF_OPERATIONS.includes(request.operation)) {
    fail('unsupported_request', 'Credential-broker request is not supported');
  }
  validateClient(request.client);
  if (request.operation === 'broker.handshake') validateHandshakePayload(request.payload);
  else if (request.operation === 'store.initialize') validateInitializePayload(request.payload);
  else validateLabelsPayload(request.payload);
  return request;
}

export function createCredentialBrokerRequest({
  operation,
  payload,
  clientVersion,
  clientInstanceId = PROCESS_CLIENT_INSTANCE_ID,
}) {
  const request = {
    schema: APC_CREDENTIAL_BROKER_REQUEST_SCHEMA,
    requestId: randomUUID(),
    operation,
    client: {
      name: 'apc',
      version: clientVersion,
      instanceId: clientInstanceId,
    },
    payload,
  };
  return validateCredentialBrokerRequest(request);
}

export function createCredentialBrokerSuccess(request, result) {
  return {
    schema: APC_CREDENTIAL_BROKER_RESPONSE_SCHEMA,
    requestId: request.requestId,
    operation: request.operation,
    status: 'ok',
    result,
  };
}

export function createCredentialBrokerFailure(requestId, operation, error) {
  return {
    schema: APC_CREDENTIAL_BROKER_RESPONSE_SCHEMA,
    requestId: UUID_PATTERN.test(requestId ?? '') ? requestId : randomUUID(),
    operation: typeof operation === 'string' && operation.length <= 128
      ? operation : 'broker.invalid',
    status: 'error',
    reasonCode: typeof error?.code === 'string' && IDENTIFIER_PATTERN.test(error.code)
      ? error.code : 'broker_failed_safely',
    message: error instanceof CredentialBrokerProtocolError
      || error?.name === 'CredentialBrokerStoreError'
      ? error.message
      : 'Credential-broker action failed safely',
  };
}

function validateStoreStatus(store) {
  if (!store || typeof store !== 'object' || Array.isArray(store)) {
    fail('invalid_response', 'Credential-broker runtime returned invalid store status');
  }
  if (store.initialized === false) {
    assertExactKeys(
      store,
      ['initialized'],
      'invalid_response',
      'Credential-broker runtime returned invalid store status',
    );
    return;
  }
  assertExactKeys(
    store,
    [
      'initialized', 'schemaVersion', 'installationId', 'storeKind',
      'createdAtMs', 'updatedAtMs',
    ],
    'invalid_response',
    'Credential-broker runtime returned invalid store status',
  );
  if (store.initialized !== true || store.schemaVersion !== 1
    || !UUID_PATTERN.test(store.installationId)
    || store.storeKind !== 'metadata-only-provider-off'
    || !Number.isSafeInteger(store.createdAtMs) || store.createdAtMs < 0
    || !Number.isSafeInteger(store.updatedAtMs) || store.updatedAtMs < store.createdAtMs) {
    fail('invalid_response', 'Credential-broker runtime returned invalid store status');
  }
}

function validateHandshakeResult(result, request) {
  assertExactKeys(
    result,
    ['schema', 'selectedProtocol', 'runtime', 'store', 'features', 'authority', 'limitations'],
    'invalid_response',
    'Credential-broker runtime returned an invalid handshake',
  );
  assertExactKeys(
    result.runtime,
    ['component', 'version', 'processBoundary'],
    'invalid_response',
    'Credential-broker runtime returned an invalid handshake',
  );
  assertExactKeys(
    result.features,
    [
      'metadataStoreBootstrap', 'exactFieldLabelRead', 'metadataEntryWrite',
      'privateValueCustody', 'privateValueUse', 'oauthConnections',
      'authorizedTransport', 'auditLog',
    ],
    'invalid_response',
    'Credential-broker runtime returned an invalid handshake',
  );
  assertExactKeys(
    result.authority,
    ['mode', 'productionReady'],
    'invalid_response',
    'Credential-broker runtime returned an invalid handshake',
  );
  if (result.schema !== 'apc-credential-broker-handshake.v1'
    || result.selectedProtocol !== APC_CREDENTIAL_BROKER_PROTOCOL
    || !request.payload.supportedProtocols.includes(result.selectedProtocol)
    || result.runtime.component !== 'apc-reference-credential-broker'
    || !VERSION_PATTERN.test(result.runtime.version)
    || result.runtime.processBoundary !== 'reference-child-process'
    || Object.values(result.features).some(value => typeof value !== 'boolean')
    || result.features.metadataStoreBootstrap !== true
    || result.features.exactFieldLabelRead !== true
    || result.features.metadataEntryWrite !== false
    || result.features.privateValueCustody !== false
    || result.features.privateValueUse !== false
    || result.features.oauthConnections !== false
    || result.features.authorizedTransport !== false
    || result.features.auditLog !== false
    || result.authority.mode !== 'provider-off-same-user-bootstrap'
    || result.authority.productionReady !== false
    || !Array.isArray(result.limitations)
    || result.limitations.length !== PROVIDER_OFF_LIMITATIONS.length
    || PROVIDER_OFF_LIMITATIONS.some(
      (item, index) => result.limitations[index] !== item,
    )) {
    fail('invalid_response', 'Credential-broker runtime returned an invalid handshake');
  }
  validateStoreStatus(result.store);
}

function validateBootstrapResult(result) {
  assertExactKeys(
    result,
    ['schema', 'status', 'store', 'privateValuesAccepted', 'providerTraffic'],
    'invalid_response',
    'Credential-broker runtime returned invalid store bootstrap status',
  );
  assertExactKeys(
    result.store,
    ['initialized', 'schemaVersion', 'installationId', 'storeKind', 'createdAtMs'],
    'invalid_response',
    'Credential-broker runtime returned invalid store bootstrap status',
  );
  if (result.schema !== 'apc-credential-broker-store-bootstrap.v1'
    || !['created', 'already-initialized'].includes(result.status)
    || result.store.initialized !== true
    || result.store.schemaVersion !== 1
    || !UUID_PATTERN.test(result.store.installationId)
    || result.store.storeKind !== 'metadata-only-provider-off'
    || !Number.isSafeInteger(result.store.createdAtMs) || result.store.createdAtMs < 0
    || result.privateValuesAccepted !== false
    || result.providerTraffic !== false) {
    fail('invalid_response', 'Credential-broker runtime returned invalid store bootstrap status');
  }
}

function validateCatalogText(value, maximumBytes) {
  return typeof value === 'string'
    && value.length > 0
    && Buffer.byteLength(value, 'utf8') <= maximumBytes
    && !/[\u0000-\u001f\u007f]/u.test(value);
}

function validateLabelCatalogResult(result, request) {
  assertExactKeys(
    result,
    [
      'schema', 'store', 'scope', 'entryCount', 'fieldLabelCount',
      'entries', 'privateValuesReturned',
    ],
    'invalid_response',
    'Credential-broker runtime returned an invalid metadata catalog',
  );
  assertExactKeys(
    result.store,
    ['installationId', 'schemaVersion'],
    'invalid_response',
    'Credential-broker runtime returned an invalid metadata catalog',
  );
  assertExactKeys(
    result.scope,
    ['mode', 'entryIds'],
    'invalid_response',
    'Credential-broker runtime returned an invalid metadata catalog',
  );
  if (result.schema !== 'apc-credential-metadata-label-catalog.v1'
    || !UUID_PATTERN.test(result.store.installationId)
    || result.store.schemaVersion !== 1
    || result.scope.mode !== 'provider-off-metadata-only'
    || (result.scope.entryIds !== null && !Array.isArray(result.scope.entryIds))
    || !Number.isSafeInteger(result.entryCount) || result.entryCount < 0
    || !Number.isSafeInteger(result.fieldLabelCount) || result.fieldLabelCount < 0
    || !Array.isArray(result.entries) || result.entries.length !== result.entryCount
    || result.privateValuesReturned !== false) {
    fail('invalid_response', 'Credential-broker runtime returned an invalid metadata catalog');
  }
  const requestedIds = request.payload.scope.entryIds ?? null;
  if (JSON.stringify(result.scope.entryIds) !== JSON.stringify(requestedIds)) {
    fail('invalid_response', 'Credential-broker metadata scope does not match its request');
  }
  let labelCount = 0;
  const entryIds = new Set();
  const requestedIdSet = requestedIds === null ? null : new Set(requestedIds);
  for (const entry of result.entries) {
    assertExactKeys(
      entry,
      [
        'entryId', 'displayLabel', 'groupPath', 'entryKind', 'providerId',
        'accountLabel', 'revision', 'fieldLabels',
      ],
      'invalid_response',
      'Credential-broker runtime returned an invalid metadata catalog',
    );
    if (!IDENTIFIER_PATTERN.test(entry.entryId) || entryIds.has(entry.entryId)
      || (requestedIdSet !== null && !requestedIdSet.has(entry.entryId))
      || !validateCatalogText(entry.displayLabel, 4 * 1024)
      || !validateCatalogText(entry.groupPath, 4 * 1024)
      || !validateCatalogText(entry.entryKind, 128)
      || (entry.providerId !== null && !validateCatalogText(entry.providerId, 128))
      || (entry.accountLabel !== null && !validateCatalogText(entry.accountLabel, 4 * 1024))
      || !Number.isSafeInteger(entry.revision) || entry.revision < 1
      || !Array.isArray(entry.fieldLabels)) {
      fail('invalid_response', 'Credential-broker runtime returned an invalid metadata catalog');
    }
    entryIds.add(entry.entryId);
    const canonicalLabels = new Set();
    const ordinals = new Set();
    let previousOrdinal = -1;
    for (const field of entry.fieldLabels) {
      assertExactKeys(
        field,
        ['label', 'roleHint', 'ordinal'],
        'invalid_response',
        'Credential-broker runtime returned an invalid metadata catalog',
      );
      const canonical = typeof field.label === 'string' ? field.label.normalize('NFC') : '';
      if (!validateCatalogText(field.label, 512) || canonicalLabels.has(canonical)
        || (field.roleHint !== null && !validateCatalogText(field.roleHint, 128))
        || !Number.isSafeInteger(field.ordinal) || field.ordinal < 0 || field.ordinal > 4096
        || ordinals.has(field.ordinal) || field.ordinal <= previousOrdinal) {
        fail('invalid_response', 'Credential-broker runtime returned an invalid metadata catalog');
      }
      canonicalLabels.add(canonical);
      ordinals.add(field.ordinal);
      previousOrdinal = field.ordinal;
      labelCount += 1;
    }
  }
  if (labelCount !== result.fieldLabelCount) {
    fail('invalid_response', 'Credential-broker runtime returned an invalid metadata catalog');
  }
}

export function validateCredentialBrokerResponse(response, request) {
  if (!response || typeof response !== 'object' || Array.isArray(response)
    || response.schema !== APC_CREDENTIAL_BROKER_RESPONSE_SCHEMA
    || response.requestId !== request.requestId
    || response.operation !== request.operation
    || !['ok', 'error'].includes(response.status)) {
    fail('invalid_response', 'Credential-broker runtime returned an invalid response');
  }
  const expected = response.status === 'ok'
    ? ['schema', 'requestId', 'operation', 'status', 'result']
    : ['schema', 'requestId', 'operation', 'status', 'reasonCode', 'message'];
  if (Object.keys(response).length !== expected.length
    || expected.some(key => !Object.hasOwn(response, key))) {
    fail('invalid_response', 'Credential-broker runtime returned an invalid response');
  }
  assertJsonValueBounds(response.status === 'ok' ? response.result : {
    reasonCode: response.reasonCode,
    message: response.message,
  });
  if (response.status === 'error'
    && (!IDENTIFIER_PATTERN.test(response.reasonCode)
      || typeof response.message !== 'string'
      || response.message.length < 1
      || response.message.length > 1024)) {
    fail('invalid_response', 'Credential-broker runtime returned an invalid response');
  }
  if (response.status === 'ok') {
    if (request.operation === 'broker.handshake') {
      validateHandshakeResult(response.result, request);
    }
    else if (request.operation === 'store.initialize') validateBootstrapResult(response.result);
    else validateLabelCatalogResult(response.result, request);
  }
  return response;
}
