import { EphemeralFormCredential } from './credential-packet.mjs';
import { BROWSER_KERNEL_MAX_FACTOR_DISPATCHES } from './browser-kernel-contract.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;

export class BrowserKernelCustodyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelCustodyError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelCustodyError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_custody_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

/**
 * One-attempt adapter from APC's existing ephemeral broker packet to the
 * internal Browser Kernel runtime. Values exist only inside one callback and
 * the broker packet is destroyed whether filling succeeds or fails.
 */
export class BrowserKernelFormCredentialCustody {
  #clock;
  #credential;
  #expiresAtMs;
  #slots;
  #used = false;

  constructor({ credential, slots, expiresAtMs, clock = Date.now } = {}) {
    if (!(credential instanceof EphemeralFormCredential) || credential.destroyed === true) {
      fail('browser_kernel_custody_credential_invalid', 'one live ephemeral form credential is required');
    }
    if (!Array.isArray(slots) || slots.length !== 2
      || !Number.isSafeInteger(expiresAtMs) || expiresAtMs < 1
      || typeof clock !== 'function') {
      fail('browser_kernel_custody_shape_invalid', 'credential slots or expiry are invalid');
    }
    const normalized = slots.map(slot => {
      exact(slot, ['grantSlotId', 'grantClass'], 'credential slot');
      if (typeof slot.grantSlotId !== 'string' || !UUID.test(slot.grantSlotId)
        || !['username', 'password'].includes(slot.grantClass)) {
        fail('browser_kernel_custody_shape_invalid', 'credential slot identity is invalid');
      }
      return Object.freeze({ ...slot });
    });
    if (new Set(normalized.map(slot => slot.grantSlotId)).size !== 2
      || new Set(normalized.map(slot => slot.grantClass)).size !== 2) {
      fail('browser_kernel_custody_shape_invalid', 'username and password slots must each be unique');
    }
    this.#credential = credential;
    this.#slots = Object.freeze(normalized);
    this.#expiresAtMs = expiresAtMs;
    this.#clock = clock;
  }

  async withFields({ slots, use } = {}) {
    if (this.#used || this.#credential.destroyed === true) {
      fail('browser_kernel_custody_not_current', 'credential custody is used, destroyed, or expired');
    }
    if (this.#clock() >= this.#expiresAtMs) {
      this.#used = true;
      this.#credential.destroy();
      fail('browser_kernel_custody_not_current', 'credential custody is used, destroyed, or expired');
    }
    if (!Array.isArray(slots) || slots.length !== 2 || typeof use !== 'function') {
      fail('browser_kernel_custody_shape_invalid', 'credential use request is invalid');
    }
    const expected = this.#slots.map(slot => `${slot.grantSlotId}\0${slot.grantClass}`).sort();
    const actual = slots.map(slot => {
      exact(slot, ['grantSlotId', 'grantClass'], 'requested credential slot');
      return `${slot.grantSlotId}\0${slot.grantClass}`;
    }).sort();
    if (JSON.stringify(actual) !== JSON.stringify(expected)) {
      fail('browser_kernel_custody_slot_mismatch', 'credential use differs from the exact granted slots');
    }
    this.#used = true;
    let fields;
    try {
      fields = this.#credential.text();
      return await use(Object.freeze({
        username: fields.username,
        password: fields.password,
      }));
    } finally {
      fields = null;
      this.#credential.destroy();
    }
  }

  destroy() {
    this.#used = true;
    if (this.#credential.destroyed !== true) this.#credential.destroy();
  }
}

let consumePrivateFactorBytes, readPrivateFactorMetadata;
// Private composition only: not a public credential endpoint or broker proof.
export function consumeBrowserKernelPrivateOneTimeFactorBytes(value) {
  if (arguments.length !== 1) fail('browser_kernel_custody_shape_invalid', 'one factor custody is required');
  return consumePrivateFactorBytes(value);
}

// Private preflight only. Reads the custody object's own deadline without
// copying its value or consuming a current factor; caller metadata cannot
// extend that deadline. Expired custody is erased, not made reusable.
export function readBrowserKernelPrivateOneTimeFactorMetadata(value) {
  if (arguments.length !== 1) fail('browser_kernel_custody_shape_invalid', 'one factor custody is required');
  return readPrivateFactorMetadata(value);
}

export class BrowserKernelOneTimeFactorCustody {
  #bytes;
  #clock;
  #expiresAtMs;
  #slot;
  #used = false;

  static {
    readPrivateFactorMetadata = value => {
      if (!value || typeof value !== 'object' || !(#bytes in value) || value.#used) {
        fail('browser_kernel_custody_not_current', 'factor custody is not current');
      }
      const now = value.#clock();
      if (!Number.isSafeInteger(now) || now < 0 || now >= value.#expiresAtMs) {
        value.#used = true;
        value.#bytes.fill(0);
        fail('browser_kernel_custody_not_current', 'factor custody expired');
      }
      return Object.freeze({ slotId: value.#slot.grantSlotId, expiresAtMs: value.#expiresAtMs });
    };
    consumePrivateFactorBytes = value => {
      if (!(#bytes in value) || value.#used) fail('browser_kernel_custody_not_current', 'factor custody was already consumed');
      value.#used = true;
      try {
        const now = value.#clock();
        if (!Number.isSafeInteger(now) || now < 0 || now >= value.#expiresAtMs) {
          fail('browser_kernel_custody_not_current', 'factor custody expired');
        }
        // Same closed OTP grammar as withFields, without creating a JS string.
        if (value.#bytes.length < 4 || value.#bytes.length > 16
          || !value.#bytes.every(byte => byte === 45 || byte >= 48 && byte <= 57
            || byte >= 65 && byte <= 90 || byte >= 97 && byte <= 122)) {
          fail('browser_kernel_custody_factor_invalid', 'factor value is outside the closed OTP grammar');
        }
        return Object.freeze({ factorBytes: Buffer.from(value.#bytes), slot: value.#slot, expiresAtMs: value.#expiresAtMs });
      } finally { value.#bytes.fill(0); }
    };
  }

  constructor({ factorBytes, slot, expiresAtMs, clock = Date.now } = {}) {
    if (!Buffer.isBuffer(factorBytes) || factorBytes.length < 4 || factorBytes.length > 64
      || !Number.isSafeInteger(expiresAtMs) || expiresAtMs < 1
      || typeof clock !== 'function') {
      fail('browser_kernel_custody_factor_invalid', 'one bounded factor buffer is required');
    }
    exact(slot, ['grantSlotId', 'grantClass'], 'factor slot');
    if (typeof slot.grantSlotId !== 'string' || !UUID.test(slot.grantSlotId)
      || slot.grantClass !== 'otp') {
      fail('browser_kernel_custody_factor_invalid', 'factor slot identity is invalid');
    }
    this.#bytes = Buffer.from(factorBytes);
    this.#slot = Object.freeze({ ...slot });
    this.#expiresAtMs = expiresAtMs;
    this.#clock = clock;
  }

  async withFields({ slots, use } = {}) {
    if (this.#used) fail('browser_kernel_custody_not_current', 'factor custody was already consumed');
    if (this.#clock() >= this.#expiresAtMs) {
      this.#used = true;
      this.#bytes.fill(0);
      fail('browser_kernel_custody_not_current', 'factor custody expired');
    }
    if (!Array.isArray(slots) || slots.length !== 1 || typeof use !== 'function') {
      fail('browser_kernel_custody_shape_invalid', 'factor use request is invalid');
    }
    exact(slots[0], ['grantSlotId', 'grantClass'], 'requested factor slot');
    if (slots[0].grantSlotId !== this.#slot.grantSlotId || slots[0].grantClass !== 'otp') {
      fail('browser_kernel_custody_slot_mismatch', 'factor use differs from the exact granted slot');
    }
    this.#used = true;
    let value;
    try {
      value = new TextDecoder('utf-8', { fatal: true }).decode(this.#bytes);
      if (!/^[0-9A-Za-z-]{4,16}$/u.test(value)) {
        fail('browser_kernel_custody_factor_invalid', 'factor value is outside the closed OTP grammar');
      }
      return await use(Object.freeze({ otp: value }));
    } catch (error) {
      if (error instanceof BrowserKernelCustodyError) throw error;
      fail('browser_kernel_custody_factor_invalid', 'factor value is not valid UTF-8');
    } finally {
      value = null;
      this.#bytes.fill(0);
    }
  }

  isZeroed() {
    return this.#bytes.every(byte => byte === 0);
  }

  slotId() {
    return this.#slot.grantSlotId;
  }

  destroy() {
    this.#used = true;
    this.#bytes.fill(0);
  }
}

/**
 * One-flow APC custody port. The browser runtime receives this one stable port
 * for the life of a context; APC may install one factor at a time and replace
 * it only after a typed, durably settled provider rejection. No private value
 * crosses this stable port.
 */
export class BrowserKernelFlowCustodyRouter {
  #credential;
  #destroyed = false;
  #factor = null;
  #factorInstallations = 0;
  #factorSlotId = null;
  #factorSlotIds = new Set();
  #rejectedAttemptIds = new Set();

  constructor({ credentialCustody } = {}) {
    if (!(credentialCustody instanceof BrowserKernelFormCredentialCustody)) {
      fail('browser_kernel_custody_router_invalid', 'flow custody requires form credential custody');
    }
    this.#credential = credentialCustody;
  }

  installFactor(factorCustody) {
    const factorSlotId = factorCustody instanceof BrowserKernelOneTimeFactorCustody
      ? factorCustody.slotId() : null;
    if (this.#destroyed || this.#factorInstallations !== 0
      || !(factorCustody instanceof BrowserKernelOneTimeFactorCustody)
      || this.#factorSlotIds.has(factorSlotId)) {
      factorCustody?.destroy?.();
      fail('browser_kernel_custody_router_invalid', 'factor custody is absent, repeated, or late');
    }
    this.#factor = factorCustody;
    this.#factorSlotId = factorSlotId;
    this.#factorSlotIds.add(factorSlotId);
    this.#factorInstallations = 1;
    return true;
  }

  replaceFactor(factorCustody, rejectionSettlement) {
    const factorSlotId = factorCustody instanceof BrowserKernelOneTimeFactorCustody
      ? factorCustody.slotId() : null;
    let validSettlement = false;
    try {
      exact(rejectionSettlement, [
        'schema', 'attemptId', 'factorSlotId', 'observationSha256',
        'verificationSha256', 'outcome', 'durableSettlement',
        'automaticRedispatch', 'browserAuthority',
      ], 'factor rejection settlement');
      validSettlement = rejectionSettlement.schema
          === 'apc-browser-kernel-factor-rejection-settlement.v1'
        && UUID.test(rejectionSettlement.attemptId ?? '')
        && rejectionSettlement.factorSlotId === this.#factorSlotId
        && SHA256.test(rejectionSettlement.observationSha256 ?? '')
        && SHA256.test(rejectionSettlement.verificationSha256 ?? '')
        && rejectionSettlement.outcome === 'provider_rejected'
        && rejectionSettlement.durableSettlement === true
        && rejectionSettlement.automaticRedispatch === false
        && rejectionSettlement.browserAuthority === false;
    } catch {
      validSettlement = false;
    }
    if (this.#destroyed
      || !(factorCustody instanceof BrowserKernelOneTimeFactorCustody)
      || this.#factor === null || !this.#factor.isZeroed()
      || this.#factorInstallations < 1
      || this.#factorInstallations >= BROWSER_KERNEL_MAX_FACTOR_DISPATCHES
      || this.#factorSlotIds.has(factorSlotId)
      || !validSettlement
      || this.#rejectedAttemptIds.has(rejectionSettlement?.attemptId)) {
      factorCustody?.destroy?.();
      fail(
        'browser_kernel_custody_factor_replacement_invalid',
        'factor replacement lacks one current consumed and durably rejected attempt',
      );
    }
    this.#factor.destroy();
    this.#rejectedAttemptIds.add(rejectionSettlement.attemptId);
    this.#factor = factorCustody;
    this.#factorSlotId = factorSlotId;
    this.#factorSlotIds.add(factorSlotId);
    this.#factorInstallations += 1;
    return true;
  }

  async withFields({ slots, use } = {}) {
    if (this.#destroyed || !Array.isArray(slots) || slots.length < 1) {
      fail('browser_kernel_custody_not_current', 'flow custody is closed or malformed');
    }
    const classes = new Set(slots.map(slot => slot?.grantClass));
    if (classes.size === 1 && classes.has('otp')) {
      if (this.#factor === null) {
        fail('browser_kernel_custody_factor_required', 'one APC-authorized factor is required');
      }
      return this.#factor.withFields({ slots, use });
    }
    if (classes.size === 2 && classes.has('username') && classes.has('password')) {
      return this.#credential.withFields({ slots, use });
    }
    fail('browser_kernel_custody_slot_mismatch', 'flow custody classes are mixed or unsupported');
  }

  destroy() {
    if (this.#destroyed) return;
    this.#credential.destroy();
    this.#factor?.destroy();
    this.#factor = null;
    this.#factorSlotId = null;
    this.#destroyed = true;
  }

  snapshot() {
    return Object.freeze({
      schema: 'apc-browser-kernel-flow-custody-state.v1',
      factorInstalled: this.#factorInstallations > 0,
      destroyed: this.#destroyed,
      privateValuesIncluded: false,
      browserAuthority: false,
    });
  }
}

export function browserKernelCustodyVersion() {
  return 'b3-browser-kernel-custody-v2';
}
