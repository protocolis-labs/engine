import {
  DEVICE_AUTHORITY_CUSTODY_LIMITS,
  DEVICE_AUTHORITY_CUSTODY_MUTATION_OPERATIONS,
  DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS,
  computeDeviceAuthorityCustodyMutationInputSha256,
} from './device-authority-custody-protocol.mjs';
import {
  validateAuthenticatedSessionAuthorityAnchor,
} from './authenticated-session-authority-head.mjs';

const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const ERROR_CODE = /^[a-z][a-z0-9_]{0,95}$/u;
const ERROR_STATES = new Set(['unchanged', 'unknown']);
const ERROR_RETRY_CLASSES = new Set(['never', 'after_read', 'after_reconnect']);

const AUTHORITY_STORE_METHODS = Object.freeze([
  'status',
  'enrollScope',
  'readScope',
  'allocateOwner',
  'burnOwner',
  'advanceScope',
  'listScopes',
  'classifyRecovery',
  'acknowledgeReceipt',
]);

export class AuthenticatedSessionAuthorityStoreError extends Error {
  constructor(code, message, {
    cause,
    state,
    retryClass,
    currentSelectorSha256,
    operation,
    mutationId,
    inputSha256,
  } = {}) {
    super(message);
    this.name = 'AuthenticatedSessionAuthorityStoreError';
    this.code = code;
    if (cause !== undefined) this.cause = cause;
    if (state !== undefined) this.state = state;
    if (retryClass !== undefined) this.retryClass = retryClass;
    if (currentSelectorSha256 !== undefined) {
      this.currentSelectorSha256 = currentSelectorSha256;
    }
    if (operation !== undefined) this.operation = operation;
    if (mutationId !== undefined) this.mutationId = mutationId;
    if (inputSha256 !== undefined) this.inputSha256 = inputSha256;
  }
}

function fail(code, message, cause = undefined) {
  throw new AuthenticatedSessionAuthorityStoreError(code, message, { cause });
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('authenticated_session_authority_store_input_invalid', `${field} is invalid`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (actual.length !== wanted.length
    || actual.some((key, index) => key !== wanted[index])) {
    fail(
      'authenticated_session_authority_store_input_invalid',
      `${field} does not have the fixed authority-store shape`,
    );
  }
  return value;
}

function checkedUuid(value, field) {
  if (!UUID.test(value ?? '')) {
    fail('authenticated_session_authority_store_input_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedDigest(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return value;
  if (!SHA256_HEX.test(value ?? '')) {
    fail('authenticated_session_authority_store_input_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedAnchor(anchor, scope) {
  let checked;
  try {
    checked = validateAuthenticatedSessionAuthorityAnchor(anchor);
  } catch (error) {
    fail(
      'authenticated_session_authority_store_input_invalid',
      'authority anchor is not a canonical J2 anchor',
      error,
    );
  }
  if (checked.restoreAuthority.scope !== scope) {
    fail(
      'authenticated_session_authority_store_input_invalid',
      'authority anchor does not belong to the requested scope',
    );
  }
  return checked;
}

function checkedPage({ afterScope, limit, snapshotMaxSerial }) {
  if (afterScope !== null) checkedUuid(afterScope, 'authority inventory cursor');
  if (!Number.isSafeInteger(limit) || limit < 1
    || limit > DEVICE_AUTHORITY_CUSTODY_LIMITS.maxInventoryPageSize
    || snapshotMaxSerial !== null
      && (!Number.isSafeInteger(snapshotMaxSerial) || snapshotMaxSerial < 0
        || snapshotMaxSerial > DEVICE_AUTHORITY_CUSTODY_LIMITS.maxScopes)) {
    fail(
      'authenticated_session_authority_store_input_invalid',
      'authority inventory request is invalid',
    );
  }
}

function normalizedBrokerError(error, { operation, payload, mutationId }) {
  const mutation = DEVICE_AUTHORITY_CUSTODY_MUTATION_OPERATIONS.includes(operation);
  const replayableStateChange =
    DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS.includes(operation);
  const recoveryMutationId = operation === 'receipt.ack'
    ? payload.mutationId : mutationId;
  const inputSha256 = operation === 'receipt.ack'
    ? payload.inputSha256 : mutation
    ? computeDeviceAuthorityCustodyMutationInputSha256(operation, payload)
    : null;
  if (error?.operation !== undefined && error.operation !== operation
    || error?.mutationId !== undefined && error.mutationId !== null
      && error.mutationId !== recoveryMutationId
    || error?.inputSha256 !== undefined && error.inputSha256 !== null
      && error.inputSha256 !== inputSha256
    || error?.state !== undefined && !ERROR_STATES.has(error.state)
    || error?.retryClass !== undefined && !ERROR_RETRY_CLASSES.has(error.retryClass)
    || error?.currentSelectorSha256 !== undefined
      && error.currentSelectorSha256 !== null
      && !SHA256_HEX.test(error.currentSelectorSha256)
    || error?.state === 'unknown' && error?.currentSelectorSha256 != null
    || error?.state === 'unknown' && error?.retryClass !== undefined
      && error.retryClass !== 'after_reconnect') {
    fail(
      'authenticated_session_authority_store_contract_invalid',
      'broker returned contradictory authority recovery metadata',
      error,
    );
  }
  const state = error?.state ?? (replayableStateChange ? 'unknown' : undefined);
  const retryClass = error?.retryClass
    ?? (state === 'unknown' ? 'after_reconnect' : undefined);
  if (state === 'unknown' && retryClass !== 'after_reconnect') {
    fail(
      'authenticated_session_authority_store_contract_invalid',
      'unknown broker settlement did not require exact reconnect recovery',
      error,
    );
  }
  return {
    code: ERROR_CODE.test(error?.code ?? '')
      ? error.code : 'authenticated_session_authority_store_request_failed',
    state,
    retryClass,
    currentSelectorSha256: state === 'unknown'
      ? null : error?.currentSelectorSha256,
    operation,
    mutationId: replayableStateChange ? recoveryMutationId : error?.mutationId,
    inputSha256: replayableStateChange ? inputSha256 : error?.inputSha256,
  };
}

export function validateAuthenticatedSessionAuthorityStore(store) {
  if (!store || typeof store !== 'object'
    || AUTHORITY_STORE_METHODS.some(method => typeof store[method] !== 'function')) {
    fail(
      'authenticated_session_authority_store_contract_invalid',
      'authenticated-session authority store does not implement the async fixed contract',
    );
  }
  return store;
}

/**
 * Async, transport-neutral adapter for the private broker custody protocol.
 *
 * `request` is the only injected function. It must perform one authenticated
 * broker session and return the already validated operation result. This
 * class deliberately does not implement the synchronous CheckpointKeyring
 * contract and cannot be substituted into the existing driver accidentally.
 */
export class BrokerRpcAuthenticatedSessionAuthorityStore {
  #request;

  constructor({ request } = {}) {
    if (typeof request !== 'function') {
      fail(
        'authenticated_session_authority_store_contract_invalid',
        'broker authority store requires one async request function',
      );
    }
    this.#request = request;
    Object.defineProperties(this, {
      contract: {
        value: 'apc.authenticated-session-authority-store.v1',
        enumerable: true,
      },
      asynchronous: { value: true, enumerable: true },
    });
  }

  async #invoke(operation, payload, mutationId = null) {
    try {
      return await this.#request({ operation, payload, mutationId });
    } catch (error) {
      const recovery = normalizedBrokerError(error, { operation, payload, mutationId });
      throw new AuthenticatedSessionAuthorityStoreError(
        recovery.code,
        `broker authority-store request failed: ${error?.message ?? 'unknown failure'}`,
        {
          cause: error,
          state: recovery.state,
          retryClass: recovery.retryClass,
          currentSelectorSha256: recovery.currentSelectorSha256,
          operation: recovery.operation,
          mutationId: recovery.mutationId,
          inputSha256: recovery.inputSha256,
        },
      );
    }
  }

  async status() {
    return await this.#invoke('handshake', { supportedProtocols: [
      'apc.authenticated-session-authority-custody.v1',
    ] });
  }

  async enrollScope(options) {
    exactKeys(options, ['anchor', 'mutationId', 'scope'], 'scope enrollment');
    const scope = checkedUuid(options.scope, 'authority scope');
    checkedUuid(options.mutationId, 'authority mutation identity');
    return await this.#invoke('scope.enroll', {
      scope,
      expectedSelectorSha256: null,
      anchor: checkedAnchor(options.anchor, scope),
    }, options.mutationId);
  }

  async readScope(scope) {
    return await this.#invoke('scope.read', {
      scope: checkedUuid(scope, 'authority scope'),
    });
  }

  async allocateOwner(options) {
    exactKeys(
      options,
      ['expectedSelectorSha256', 'mutationId', 'ownerGenerationSha256', 'scope'],
      'owner allocation',
    );
    return await this.#invoke('owner.allocate', {
      scope: checkedUuid(options.scope, 'authority scope'),
      expectedSelectorSha256: checkedDigest(
        options.expectedSelectorSha256,
        'expected authority selector',
      ),
      ownerGenerationSha256: checkedDigest(
        options.ownerGenerationSha256,
        'owner-generation digest',
      ),
    }, checkedUuid(options.mutationId, 'authority mutation identity'));
  }

  async burnOwner(options) {
    exactKeys(
      options,
      [
        'expectedSelectorSha256', 'mutationId', 'ownerGenerationSha256',
        'ownerSerial', 'scope',
      ],
      'owner burn',
    );
    if (!Number.isSafeInteger(options.ownerSerial) || options.ownerSerial < 1
      || options.ownerSerial > DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope) {
      fail(
        'authenticated_session_authority_store_input_invalid',
        'owner serial is invalid',
      );
    }
    return await this.#invoke('owner.burn', {
      scope: checkedUuid(options.scope, 'authority scope'),
      expectedSelectorSha256: checkedDigest(
        options.expectedSelectorSha256,
        'expected authority selector',
      ),
      ownerSerial: options.ownerSerial,
      ownerGenerationSha256: checkedDigest(
        options.ownerGenerationSha256,
        'owner-generation digest',
      ),
    }, checkedUuid(options.mutationId, 'authority mutation identity'));
  }

  async advanceScope(options) {
    exactKeys(
      options,
      ['anchor', 'expectedSelectorSha256', 'mutationId', 'scope'],
      'scope advance',
    );
    const scope = checkedUuid(options.scope, 'authority scope');
    return await this.#invoke('scope.advance', {
      scope,
      expectedSelectorSha256: checkedDigest(
        options.expectedSelectorSha256,
        'expected authority selector',
      ),
      anchor: checkedAnchor(options.anchor, scope),
    }, checkedUuid(options.mutationId, 'authority mutation identity'));
  }

  async listScopes({ afterScope = null, limit = 64, snapshotMaxSerial = null } = {}) {
    checkedPage({ afterScope, limit, snapshotMaxSerial });
    return await this.#invoke('scope.inventory', {
      afterScope,
      limit,
      snapshotMaxSerial,
    });
  }

  async classifyRecovery(options) {
    exactKeys(options, ['expectedSelectorSha256', 'scope'], 'recovery classification');
    return await this.#invoke('scope.recovery.classify', {
      scope: checkedUuid(options.scope, 'authority scope'),
      expectedSelectorSha256: checkedDigest(
        options.expectedSelectorSha256,
        'expected authority selector',
        { nullable: true },
      ),
    });
  }

  async acknowledgeReceipt(options) {
    exactKeys(options, ['inputSha256', 'mutationId'], 'receipt acknowledgement');
    return await this.#invoke('receipt.ack', {
      mutationId: checkedUuid(options.mutationId, 'authority mutation identity'),
      inputSha256: checkedDigest(options.inputSha256, 'mutation input digest'),
    });
  }
}

export const authenticatedSessionAuthorityStoreVersion = () =>
  'p1-async-authenticated-session-authority-store-v1';
