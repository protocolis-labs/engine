import { createHash } from 'node:crypto';

import {
  validateCheckpointKeyring,
} from './authenticated-session-checkpoint-keyring.mjs';
import {
  claimBrowserKernelSessionCapsule,
  sealBrowserKernelSessionCapsule,
  validateBrowserKernelStorageState,
} from './browser-kernel-session-capsule.mjs';
import {
  createBrowserKernelSessionCustodyBrokerRequest,
  validateBrowserKernelSessionCustodyBrokerAdmission,
  validateBrowserKernelSessionCustodyBrokerResponse,
} from './browser-kernel-session-custody-broker-protocol.mjs';
import { canonicalJson } from './canonical-json.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const PROVIDER_CLASSES = new Set(['ephemeral_test', 'provider_off_test', 'device_only']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class BrowserKernelSessionCustodyProviderError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSessionCustodyProviderError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSessionCustodyProviderError(code, message);
}

export function validateBrowserKernelSessionCustodyProvider(provider) {
  if (!provider || typeof provider !== 'object' || Array.isArray(provider)
    || typeof provider.sealState !== 'function'
    || typeof provider.claimState !== 'function'
    || typeof provider.close !== 'function'
    || !PROVIDER_CLASSES.has(provider.custodyClass)
    || typeof provider.realOriginAllowed !== 'boolean'
    || typeof provider.productionReady !== 'boolean'
    || !SHA256.test(provider.sessionBindingSha256 ?? '')
    || !Number.isSafeInteger(provider.custodySecurityEpoch)
    || provider.custodySecurityEpoch < 1
    || (provider.custodyClass === 'device_only') !== provider.productionReady
    || provider.realOriginAllowed !== provider.productionReady) {
    fail(
      'browser_kernel_session_custody_provider_invalid',
      'session custody provider does not implement the fixed APC contract',
    );
  }
  return provider;
}

/**
 * Adapter for the current local keyring. It deliberately exposes only an
 * asynchronous custody API so a device/broker provider can replace it without
 * changing the Browser Kernel channel, worker, allocator, or product result.
 */
export class KeyringBrowserKernelSessionCustodyProvider {
  #allowedOrigins;
  #capsules = new Map();
  #closed = false;
  #context;
  #keyring;
  #now;
  #usedCheckpointPermits = new Set();
  #usedRestorePermits = new Set();

  constructor({ context, keyring, allowedOrigins, clock = Date.now } = {}) {
    if (!context || typeof context !== 'object' || !keyring
      || !Array.isArray(allowedOrigins) || typeof clock !== 'function') {
      fail('browser_kernel_session_custody_provider_invalid', 'keyring provider is invalid');
    }
    this.#context = context;
    this.#keyring = validateCheckpointKeyring(keyring);
    this.#allowedOrigins = Object.freeze([...allowedOrigins]);
    this.#now = clock;
    Object.defineProperties(this, {
      custodyClass: { value: keyring.custodyClass, enumerable: true },
      custodySecurityEpoch: { value: keyring.custodySecurityEpoch, enumerable: true },
      productionReady: { value: false, enumerable: true },
      realOriginAllowed: { value: keyring.realOriginAllowed, enumerable: true },
      sessionBindingSha256: { value: sha256(canonicalJson(context)), enumerable: true },
    });
    validateBrowserKernelSessionCustodyProvider(this);
  }

  #assertLive() {
    if (this.#closed) {
      fail('browser_kernel_session_custody_provider_closed', 'session custody provider is closed');
    }
  }

  async sealState(state, checkpointPermitSha256) {
    this.#assertLive();
    if (!SHA256.test(checkpointPermitSha256 ?? '')) {
      fail('browser_kernel_session_custody_provider_refused', 'session checkpoint permit is invalid');
    }
    if (this.#usedCheckpointPermits.has(checkpointPermitSha256)) {
      fail('browser_kernel_session_custody_provider_refused', 'session checkpoint permit is consumed');
    }
    this.#usedCheckpointPermits.add(checkpointPermitSha256);
    const prior = this.#keyring.readHighWater(this.#context.flowId);
    const result = sealBrowserKernelSessionCapsule({
      context: this.#context,
      state,
      keyring: this.#keyring,
      allowedOrigins: this.#allowedOrigins,
      expectedHighWater: prior,
      nowMs: this.#now(),
    });
    this.#capsules.set(result.capsuleSha256, result.capsule);
    return Object.freeze({ capsuleRefSha256: result.capsuleSha256 });
  }

  async claimState(capsuleRefSha256, restorePermitSha256) {
    this.#assertLive();
    if (!SHA256.test(capsuleRefSha256 ?? '') || !SHA256.test(restorePermitSha256 ?? '')
      || !this.#capsules.has(capsuleRefSha256)
      || this.#usedRestorePermits.has(restorePermitSha256)) {
      fail('browser_kernel_session_custody_provider_refused', 'session capsule is absent or consumed');
    }
    this.#usedRestorePermits.add(restorePermitSha256);
    const result = claimBrowserKernelSessionCapsule({
      capsule: this.#capsules.get(capsuleRefSha256),
      expectedContext: this.#context,
      keyring: this.#keyring,
      allowedOrigins: this.#allowedOrigins,
      nowMs: this.#now(),
    });
    this.#capsules.delete(capsuleRefSha256);
    return result;
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    this.#capsules.clear();
    this.#usedCheckpointPermits.clear();
    this.#usedRestorePermits.clear();
  }
}

/**
 * Transport-neutral client for the future private broker-owned capsule plane.
 * `request` and `verifyAdmission` are APC-owned admitted ports; this object is
 * not a socket protocol, a public API, or an authority source.
 */
export class BrokerRpcBrowserKernelSessionCustodyProvider {
  #admission;
  #closeConnection;
  #closed = false;
  #allowedOrigins;
  #requestCounter = 0;
  #request;

  constructor({
    admission, verifyAdmission, request, closeConnection, allowedOrigins,
  } = {}) {
    let checkedAdmission;
    try {
      checkedAdmission = validateBrowserKernelSessionCustodyBrokerAdmission(admission);
    } catch {
      fail('browser_kernel_session_custody_provider_invalid', 'broker custody admission is invalid');
    }
    if (typeof verifyAdmission !== 'function' || verifyAdmission(checkedAdmission) !== true
      || typeof request !== 'function' || typeof closeConnection !== 'function'
      || !Array.isArray(allowedOrigins) || allowedOrigins.length < 1) {
      fail('browser_kernel_session_custody_provider_invalid', 'broker custody admission is invalid');
    }
    try {
      validateBrowserKernelStorageState({
        schema: 'apc-browser-kernel-storage-state.v1', cookies: [], origins: [],
      }, { allowedOrigins });
    } catch {
      fail('browser_kernel_session_custody_provider_invalid', 'broker custody origin policy is invalid');
    }
    this.#request = request;
    this.#closeConnection = closeConnection;
    this.#allowedOrigins = Object.freeze([...allowedOrigins]);
    this.#admission = checkedAdmission;
    Object.defineProperties(this, {
      custodyClass: { value: checkedAdmission.custodyClass, enumerable: true },
      custodySecurityEpoch: { value: checkedAdmission.custodySecurityEpoch, enumerable: true },
      productionReady: { value: checkedAdmission.productionReady, enumerable: true },
      realOriginAllowed: { value: checkedAdmission.realOriginAllowed, enumerable: true },
      contractSha256: { value: checkedAdmission.contractSha256, enumerable: true },
      providerIdSha256: { value: checkedAdmission.providerIdSha256, enumerable: true },
      sessionBindingSha256: { value: checkedAdmission.sessionBindingSha256, enumerable: true },
    });
    validateBrowserKernelSessionCustodyProvider(this);
  }

  #assertLive() {
    if (this.#closed) {
      fail('browser_kernel_session_custody_provider_closed', 'session custody provider is closed');
    }
  }

  async sealState(state, checkpointPermitSha256) {
    this.#assertLive();
    if (!SHA256.test(checkpointPermitSha256 ?? '')) {
      fail('browser_kernel_session_custody_provider_refused', 'session checkpoint permit is invalid');
    }
    const checkedState = validateBrowserKernelStorageState(state, {
      allowedOrigins: this.#allowedOrigins,
    });
    const request = createBrowserKernelSessionCustodyBrokerRequest({
      admission: this.#admission,
      operation: 'session.seal',
      payload: { checkpointPermitSha256, state: checkedState },
      allowedOrigins: this.#allowedOrigins,
      counter: this.#requestCounter++,
    });
    let response;
    try {
      response = validateBrowserKernelSessionCustodyBrokerResponse(
        await this.#request(request),
        { request, admission: this.#admission, allowedOrigins: this.#allowedOrigins },
      );
    } catch {
      fail(
        'browser_kernel_session_custody_provider_state_unknown',
        'session custody broker state is unknown',
      );
    }
    if (response.status !== 'ok') {
      fail(
        response.error.stateClass === 'unknown'
          ? 'browser_kernel_session_custody_provider_state_unknown'
          : 'browser_kernel_session_custody_provider_refused',
        'session state seal was refused',
      );
    }
    return response.result;
  }

  async claimState(capsuleRefSha256, restorePermitSha256) {
    this.#assertLive();
    if (!SHA256.test(capsuleRefSha256 ?? '') || !SHA256.test(restorePermitSha256 ?? '')) {
      fail('browser_kernel_session_custody_provider_refused', 'session capsule reference is invalid');
    }
    const request = createBrowserKernelSessionCustodyBrokerRequest({
      admission: this.#admission,
      operation: 'session.claim',
      payload: { capsuleRefSha256, restorePermitSha256 },
      allowedOrigins: this.#allowedOrigins,
      counter: this.#requestCounter++,
    });
    let response;
    try {
      response = validateBrowserKernelSessionCustodyBrokerResponse(
        await this.#request(request),
        { request, admission: this.#admission, allowedOrigins: this.#allowedOrigins },
      );
    } catch {
      fail(
        'browser_kernel_session_custody_provider_state_unknown',
        'session custody broker state is unknown',
      );
    }
    if (response.status !== 'ok') {
      fail(
        response.error.stateClass === 'unknown'
          ? 'browser_kernel_session_custody_provider_state_unknown'
          : 'browser_kernel_session_custody_provider_refused',
        'session capsule claim was refused',
      );
    }
    const result = response.result;
    return Object.freeze({
      schema: result.schema,
      capsuleSha256: result.capsuleSha256,
      sessionGeneration: result.sessionGeneration,
      checkpointEpoch: result.checkpointEpoch,
      state: validateBrowserKernelStorageState(result.state, {
        allowedOrigins: this.#allowedOrigins,
      }),
      automaticRedispatch: false,
      browserAuthority: false,
    });
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    await this.#closeConnection();
  }
}

export function browserKernelSessionCustodyProviderVersion() {
  return 'b3-browser-kernel-session-custody-provider-v1';
}
