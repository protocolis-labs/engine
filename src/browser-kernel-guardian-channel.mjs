// Host-side transport for the separately rooted guardian.  A valid reply is
// deliberately only a bounded transport candidate; evidence verification and
// containment decisions remain outside this channel.
import { randomBytes } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { BROWSER_KERNEL_HARD_BUDGETS } from './browser-kernel-contract.mjs';
import {
  browserKernelGuardianRootIdentityDigest,
  validateBrowserKernelGuardianRootIdentity,
  validateBrowserKernelGuardianTransportBinding,
} from './browser-kernel-guardian-root-identity.mjs';
import { validateBrowserKernelGuardianResourcePolicy } from './browser-kernel-guardian-resource-policy.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const QUERY_SCHEMA = 'apc-browser-kernel-guardian-query.v3';
const RESPONSE_SCHEMA = 'apc-browser-kernel-guardian-response.v3';
const MAX_BODY_BYTES = 131_072;
const MAX_FRAME_BYTES = MAX_BODY_BYTES + 4;
const MAX_TOTAL_INPUT_BYTES = 3 * MAX_FRAME_BYTES;
export const BROWSER_KERNEL_GUARDIAN_CHANNEL_LIMITS = Object.freeze({
  requestMs: 90_000,
  leaseMs: BROWSER_KERNEL_HARD_BUDGETS.wallTimeMs,
  cleanupMs: BROWSER_KERNEL_HARD_BUDGETS.teardownDeadlineMs,
});
const MAX_REQUEST_MS = BROWSER_KERNEL_GUARDIAN_CHANNEL_LIMITS.requestMs;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const COMPONENT_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
]);
const BINDING_KEYS = Object.freeze([
  'leaseId', 'targetBindingSha256', 'planSha256', 'components', 'guardianBinarySha256',
  'guardianReleaseSha256', 'transport', 'guestResourcePolicy',
]);
const BRANDS = new WeakSet();

export class BrowserKernelGuardianChannelError extends Error {
  constructor(code, message = 'browser kernel guardian channel failed') {
    super(message);
    this.name = 'BrowserKernelGuardianChannelError';
    this.code = code;
  }
}

function fail(code, message) { throw new BrowserKernelGuardianChannelError(code, message); }

function guarded(fn) {
  try { return fn(); } catch (error) {
    if (error instanceof BrowserKernelGuardianChannelError) throw error;
    fail('browser_kernel_guardian_channel_invalid', 'guardian channel input is invalid');
  }
}

function exact(value, keys, field, code = 'browser_kernel_guardian_channel_invalid') {
  return guarded(() => snapshotBrowserKernelExactRecord(value, keys, {
    code, field, fail: (failureCode, message) => fail(failureCode, message),
  }));
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) fail('browser_kernel_guardian_channel_invalid', `${field} must be a UUID`);
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail('browser_kernel_guardian_channel_invalid', `${field} must be SHA-256`);
  return value;
}

function integer(value, field, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_guardian_channel_invalid', `${field} is outside its bound`);
  }
  return value;
}

function binding(value) {
  const candidate = exact(value, BINDING_KEYS, 'guardian binding');
  const componentRecord = exact(candidate.components, COMPONENT_KEYS, 'guardian components');
  return Object.freeze({
    leaseId: uuid(candidate.leaseId, 'leaseId'),
    targetBindingSha256: digest(candidate.targetBindingSha256, 'targetBindingSha256'),
    planSha256: digest(candidate.planSha256, 'planSha256'),
    components: Object.freeze(Object.fromEntries(COMPONENT_KEYS.map(key => [key, digest(componentRecord[key], key)]))),
    guardianBinarySha256: digest(candidate.guardianBinarySha256, 'guardianBinarySha256'),
    guardianReleaseSha256: digest(candidate.guardianReleaseSha256, 'guardianReleaseSha256'),
    transport: guarded(() => validateBrowserKernelGuardianTransportBinding(candidate.transport)),
    guestResourcePolicy: guarded(() => validateBrowserKernelGuardianResourcePolicy(candidate.guestResourcePolicy)),
  });
}

function equalBinding(left, right) {
  return left.leaseId === right.leaseId
    && left.targetBindingSha256 === right.targetBindingSha256
    && left.planSha256 === right.planSha256
    && left.guardianBinarySha256 === right.guardianBinarySha256
    && left.guardianReleaseSha256 === right.guardianReleaseSha256
    && canonicalJson(left.transport) === canonicalJson(right.transport)
    && canonicalJson(left.guestResourcePolicy) === canonicalJson(right.guestResourcePolicy)
    && COMPONENT_KEYS.every(key => left.components[key] === right.components[key]);
}

function encode(value) {
  let body;
  try { body = Buffer.from(canonicalJson(value), 'utf8'); } catch {
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian query is not canonical JSON');
  }
  if (body.length > MAX_BODY_BYTES) fail('browser_kernel_guardian_channel_frame_invalid', 'guardian query exceeds its frame bound');
  const frame = Buffer.allocUnsafe(body.length + 4);
  frame.writeUInt32BE(body.length, 0); body.copy(frame, 4); body.fill(0);
  return frame;
}

function decode(frame) {
  if (!Buffer.isBuffer(frame) || frame.length < 5 || frame.length > MAX_FRAME_BYTES
    || frame.readUInt32BE(0) !== frame.length - 4) {
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian frame is invalid');
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(frame.subarray(4));
    const value = JSON.parse(text);
    // This rejects duplicate keys, escaped duplicate keys, whitespace and all
    // noncanonical spellings accepted by JSON.parse.
    if (canonicalJson(value) !== text) throw new Error('noncanonical JSON');
    return value;
  } catch {
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian frame is not canonical JSON');
  }
}

function checkedResult(value, resultKind) {
  let snapshot;
  try {
    snapshot = snapshotBrowserKernelPlainData(value, {
      code: 'browser_kernel_guardian_channel_frame_invalid', field: 'guardian result',
      fail: (code, message) => fail(code, message),
    });
  } catch (error) {
    if (error instanceof BrowserKernelGuardianChannelError) throw error;
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian result is not inert data');
  }
  if (snapshot === null || Array.isArray(snapshot) || snapshot.kind !== resultKind) {
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian result has the wrong stage');
  }
  try {
    if (Buffer.byteLength(canonicalJson(snapshot), 'utf8') > MAX_BODY_BYTES) throw new Error('large');
  } catch { fail('browser_kernel_guardian_channel_frame_invalid', 'guardian result exceeds its bound'); }
  return snapshot;
}

function response(value, expected) {
  const candidate = exact(value, ['schema', 'stage', 'sequence', 'nonce', 'binding', 'result'], 'guardian response', 'browser_kernel_guardian_channel_frame_invalid');
  if (candidate.schema !== RESPONSE_SCHEMA || candidate.stage !== expected.stage
    || candidate.sequence !== expected.sequence || candidate.nonce !== expected.nonce
    || !Number.isSafeInteger(candidate.sequence) || !equalBinding(binding(candidate.binding), expected.binding)) {
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian response is detached');
  }
  return checkedResult(candidate.result, expected.resultKind);
}

function checkRootJoin(result, expected, priorDigest) {
  const schemas = {
    initialized: ['apc-browser-kernel-guardian-initialized.v3'],
    postlaunch: ['apc-browser-kernel-guardian-postlaunch.v6'],
    guest_teardown: ['apc-browser-kernel-guardian-browser-settlement.v6'],
  };
  try {
    if (!schemas[result.kind]?.includes(result.schema) || result.outerBindingRequired !== true) throw new Error();
    // This channel can carry browser settlement, never final worker/VM
    // completion. Preserve that evidence boundary even for unverified data.
    for (const key of ['workerWaited', 'adoptedChildrenReaped', 'outerTeardownComplete']) {
      if ((result.kind === 'guest_teardown' || Object.hasOwn(result, key)) && result[key] !== false) throw new Error();
    }
    if (result.kind !== 'initialized') {
      if (priorDigest === null || result.rootIdentitySha256 !== priorDigest
        || Object.hasOwn(result, 'rootIdentity')) throw new Error();
      return priorDigest;
    }
    if (priorDigest !== null || canonicalJson(validateBrowserKernelGuardianResourcePolicy(result.guestResourcePolicy))
      !== canonicalJson(expected.guestResourcePolicy)) throw new Error();
    const root = validateBrowserKernelGuardianRootIdentity(result.rootIdentity);
    const hash = browserKernelGuardianRootIdentityDigest(root);
    if (result.rootIdentitySha256 !== hash || root.releaseSha256 !== expected.guardianReleaseSha256
      || canonicalJson(root.transport) !== canonicalJson(expected.transport)
      || root.release.guardianSha256 !== expected.guardianBinarySha256
      || root.release.chromiumSha256 !== expected.components.browserBinarySha256
      || root.release.controllerSha256 !== expected.components.controllerSha256
      || root.release.contractSha256 !== expected.components.contractSha256) throw new Error();
    return hash;
  } catch {
    fail('browser_kernel_guardian_channel_frame_invalid', 'guardian root identity is missing or detached');
  }
}

export function isBrowserKernelGuardianChannel(value) { return BRANDS.has(value); }

export class BrowserKernelGuardianChannel {
  #binding; #clock; #closed = false; #executionDeadlineAtMs; #input = Buffer.alloc(0);
  #inputBytes = 0; #lastNow = null; #listeners; #nextSequence = 0; #pending = null;
  #stream; #streamApi; #teardownBudgetMs;
  #rootIdentitySha256 = null;
  #postlaunchVersion = null;

  constructor(configurationValue = {}) {
    const configuration = guarded(() => snapshotBrowserKernelShallowRecord(configurationValue, {
      code: 'browser_kernel_guardian_channel_invalid', field: 'guardian channel configuration',
      fail: (code, message) => fail(code, message),
    }));
    if (Object.keys(configuration).some(key => !['stream', 'binding', 'executionDeadlineAtMs', 'teardownBudgetMs', 'clock'].includes(key))
      || !['stream', 'binding', 'executionDeadlineAtMs', 'teardownBudgetMs'].every(key => Object.hasOwn(configuration, key))) {
      fail('browser_kernel_guardian_channel_invalid', 'guardian channel configuration has an invalid fixed shape');
    }
    this.#stream = configuration.stream;
    try {
      this.#streamApi = guarded(() => snapshotBrowserKernelResourceRecord(this.#stream, {
        methods: ['on', 'write', 'destroy', 'removeListener'],
      }, { code: 'browser_kernel_guardian_channel_invalid', field: 'guardian duplex', fail: (code, message) => fail(code, message) }));
    } catch (error) {
      // The caller handed this channel an owned duplex; retire it even when
      // method discovery failed so no partially-installed transport survives.
      try { this.#stream?.destroy?.(); } catch { /* best-effort setup disposal */ }
      throw error;
    }
    this.#listeners = Object.freeze({
      error: () => this.#terminal('browser_kernel_guardian_channel_transport_failed'),
      close: () => this.#onStreamClose(),
      data: chunk => this.#onData(chunk),
      end: () => this.#terminal('browser_kernel_guardian_channel_eof'),
    });
    try {
      for (const [event, listener] of Object.entries(this.#listeners)) {
        this.#streamApi.on(event, listener);
        if (this.#closed) fail('browser_kernel_guardian_channel_transport_failed', 'guardian stream closed during setup');
      }
      // Install content-blind terminal handling before calling the supplied
      // clock or traversing binding data. Any subsequent setup error retires
      // the handed-off duplex rather than leaving it live.
      if (this.#closed) fail('browser_kernel_guardian_channel_transport_failed', 'guardian stream closed during setup');
      this.#clock = configuration.clock ?? Date.now;
      if (typeof this.#clock !== 'function') fail('browser_kernel_guardian_channel_invalid', 'clock is not callable');
      const now = this.#now();
      this.#executionDeadlineAtMs = integer(configuration.executionDeadlineAtMs, 'executionDeadlineAtMs', now + 1, now + BROWSER_KERNEL_GUARDIAN_CHANNEL_LIMITS.leaseMs);
      this.#teardownBudgetMs = integer(configuration.teardownBudgetMs, 'teardownBudgetMs', 1, BROWSER_KERNEL_GUARDIAN_CHANNEL_LIMITS.cleanupMs);
      this.#binding = binding(configuration.binding);
      if (this.#closed) fail('browser_kernel_guardian_channel_transport_failed', 'guardian stream closed during setup');
      BRANDS.add(this);
      Object.setPrototypeOf(this, BrowserKernelGuardianChannel.prototype);
      Object.freeze(this);
    } catch (error) {
      this.#terminal(error?.code ?? 'browser_kernel_guardian_channel_invalid');
      throw error;
    }
  }

  #now() {
    let current;
    try { current = this.#clock(); } catch { fail('browser_kernel_guardian_channel_clock_invalid', 'clock failed'); }
    if (!Number.isSafeInteger(current) || current < 0 || this.#lastNow !== null && current < this.#lastNow) {
      fail('browser_kernel_guardian_channel_clock_invalid', 'clock is invalid or regressed');
    }
    this.#lastNow = current;
    return current;
  }

  #terminal(code) {
    if (this.#closed) return;
    this.#closed = true;
    const pending = this.#pending; this.#pending = null;
    if (pending) {
      clearTimeout(pending.timer);
      if (typeof pending.reject === 'function') pending.reject(new BrowserKernelGuardianChannelError(code));
    }
    this.#input.fill(0); this.#input = Buffer.alloc(0);
    // Keep error and close listeners installed through destroy: Node may emit
    // an asynchronous write/destroy error after the state became terminal.
    try { this.#streamApi.destroy(); } catch { /* terminal */ }
  }

  #onStreamClose() {
    if (!this.#closed) this.#terminal('browser_kernel_guardian_channel_eof');
    try { for (const [event, listener] of Object.entries(this.#listeners ?? {})) this.#streamApi.removeListener(event, listener); } catch { /* terminal */ }
  }

  #onData(chunk) {
    try {
      if (this.#closed || !Buffer.isBuffer(chunk) && !(chunk instanceof Uint8Array) || !this.#pending
        || typeof this.#pending.resolve !== 'function'
        || this.#pending.replyReceived) {
        this.#terminal('browser_kernel_guardian_channel_frame_invalid'); return;
      }
      const bytes = Buffer.from(chunk);
      this.#inputBytes += bytes.length;
      if (this.#inputBytes > MAX_TOTAL_INPUT_BYTES || this.#input.length + bytes.length > MAX_FRAME_BYTES) {
        bytes.fill(0); this.#terminal('browser_kernel_guardian_channel_frame_invalid'); return;
      }
      const joined = Buffer.concat([this.#input, bytes]); this.#input.fill(0); bytes.fill(0); this.#input = joined;
      if (this.#input.length < 4) return;
      const bodyLength = this.#input.readUInt32BE(0);
      if (bodyLength < 2 || bodyLength > MAX_BODY_BYTES) { this.#terminal('browser_kernel_guardian_channel_frame_invalid'); return; }
      const frameLength = bodyLength + 4;
      if (this.#input.length < frameLength) return;
      if (this.#input.length !== frameLength) { this.#terminal('browser_kernel_guardian_channel_frame_invalid'); return; }
      const frame = this.#input; this.#input = Buffer.alloc(0);
      const pending = this.#pending;
      if (pending.replyReceived) { frame.fill(0); this.#terminal('browser_kernel_guardian_channel_frame_invalid'); return; }
      try { pending.reply = decode(frame); pending.replyReceived = true; }
      finally { frame.fill(0); }
      this.#settlePending(pending);
    } catch { this.#terminal('browser_kernel_guardian_channel_frame_invalid'); }
  }

  #settlePending(pending) {
    if (this.#closed || this.#pending !== pending || !pending.replyReceived || !pending.writeFinished) return;
    clearTimeout(pending.timer); pending.resolve(pending.reply);
  }

  #dispatch(stage, resultKind, value) {
    if (this.#closed || this.#pending || this.#nextSequence > 2
      || ['initialize', 'postlaunch', 'guest_teardown'][this.#nextSequence] !== stage) {
      this.#terminal('browser_kernel_guardian_channel_not_current');
      return Promise.reject(new BrowserKernelGuardianChannelError('browser_kernel_guardian_channel_not_current'));
    }
    // Reserve before inspecting caller data or reading the injected clock: both
    // are untrusted callback surfaces and may try to re-enter this instance.
    const sequence = this.#nextSequence; this.#nextSequence += 1;
    const reservation = { reserved: true }; this.#pending = reservation;
    return this.#request(stage, resultKind, value, sequence, reservation);
  }

  async #request(stage, resultKind, value, sequence, pending) {
    try {
      const nonce = randomBytes(32).toString('hex');
      const input = exact(value, ['deadlineAtMs'], `${stage} request`);
      if (this.#closed || this.#pending !== pending) fail('browser_kernel_guardian_channel_not_current', 'guardian channel was re-entered');
      const caller = integer(input.deadlineAtMs, 'deadlineAtMs', 0);
      const now = this.#now();
      if (this.#closed || this.#pending !== pending) fail('browser_kernel_guardian_channel_not_current', 'guardian channel was re-entered');
      if (caller <= now) fail('browser_kernel_guardian_channel_not_current', 'guardian request deadline elapsed');
      const ceiling = stage === 'guest_teardown'
        ? this.#executionDeadlineAtMs + this.#teardownBudgetMs : this.#executionDeadlineAtMs;
      if (now >= ceiling) fail('browser_kernel_guardian_channel_not_current', 'guardian execution deadline elapsed');
      const requestBudgetMs = Math.min(caller - now, MAX_REQUEST_MS, ceiling - now);
      if (requestBudgetMs < 1) fail('browser_kernel_guardian_channel_not_current', 'guardian request has no budget');
      const effectiveDeadlineAtMs = now + requestBudgetMs;
      const query = Object.freeze({ schema: QUERY_SCHEMA, stage, sequence, nonce, binding: this.#binding,
        requestBudgetMs, executionRemainingMs: Math.max(0, this.#executionDeadlineAtMs - now), teardownBudgetMs: this.#teardownBudgetMs });
      const frame = encode(query);
      let raw;
      try {
        raw = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => this.#terminal('browser_kernel_guardian_channel_timeout'), requestBudgetMs);
          Object.assign(pending, { resolve, reject, timer, replyReceived: false, writeFinished: false, frame });
          try {
            this.#streamApi.write(frame, error => {
              // Write completion does not release downstream queues' references
              // to this frame. It contains commitments/nonces/budgets, not
              // credentials. Never mutate it after handing it to the stream.
              if (error) { this.#terminal('browser_kernel_guardian_channel_transport_failed'); return; }
              pending.writeFinished = true; this.#settlePending(pending);
            });
          } catch {
            // A throwing write may already have queued the exact frame.
            this.#terminal('browser_kernel_guardian_channel_transport_failed');
          }
        });
      } finally { /* The stream may retain the accepted frame beyond settlement. */ }
      const result = response(raw, { ...query, resultKind });
      const rootIdentitySha256 = checkRootJoin(result, this.#binding, this.#rootIdentitySha256);
      const resultVersion = Number(result.schema.match(/\.v([0-9]+)$/u)?.[1]);
      if (!Number.isSafeInteger(resultVersion)) {
        fail('browser_kernel_guardian_channel_frame_invalid', 'guardian result version is invalid');
      }
      if (result.kind === 'guest_teardown' && resultVersion !== this.#postlaunchVersion) {
        fail('browser_kernel_guardian_channel_frame_invalid', 'guardian settlement observation version changed');
      }
      if (this.#closed || this.#pending !== pending) fail('browser_kernel_guardian_channel_not_current', 'guardian channel changed before publication');
      const finalNow = this.#now();
      if (finalNow >= effectiveDeadlineAtMs) fail('browser_kernel_guardian_channel_not_current', 'guardian effective deadline elapsed');
      if (this.#closed || this.#pending !== pending) fail('browser_kernel_guardian_channel_not_current', 'guardian channel changed before publication');
      this.#rootIdentitySha256 = rootIdentitySha256;
      if (result.kind === 'postlaunch') this.#postlaunchVersion = resultVersion;
      this.#pending = null;
      return Object.freeze({ transport: 'guardian_unverified_candidate', result });
    } catch (error) {
      this.#terminal(error?.code ?? 'browser_kernel_guardian_channel_transport_failed');
      throw error;
    }
  }

  initialize(value) { return this.#dispatch('initialize', 'initialized', value); }
  observePostlaunch(value) { return this.#dispatch('postlaunch', 'postlaunch', value); }
  observeTeardown(value) { return this.#dispatch('guest_teardown', 'guest_teardown', value); }
  close() { this.#terminal('browser_kernel_guardian_channel_closed'); }
}
