import {
  createHash, createHmac, timingSafeEqual,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_EVIDENCE_BYTES = 16 * 1024;
const MAX_AGE_MS = 30_000;
const MAX_DEADLINE_MS = 90_000;
const COMPONENT_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
]);
const BINDING_KEYS = Object.freeze([
  'leaseId', 'targetBindingSha256', 'planSha256', 'components', 'guardianBinarySha256',
]);
const BODY_KEYS = Object.freeze([
  'schema', 'stage', 'sequence', 'leaseId', 'targetBindingSha256', 'planSha256',
  'components', 'guardianBinarySha256', 'deadlineAtMs', 'observedAtMs', 'factsSha256',
  'censusSha256', 'browserProcessCount', 'threadCount', 'scopedThreadCount',
  'browserWaited', 'browserLeafEmpty', 'shimLifetimeEOF',
]);
const EVIDENCE_KEYS = Object.freeze(['body', 'macSha256']);
const BRANDS = new WeakSet();

class GuardianEvidenceError extends Error {
  constructor(code) {
    super('guardian evidence is invalid');
    this.name = 'GuardianEvidenceError';
    this.code = code;
  }
}

function fail(code = 'browser_kernel_guardian_evidence_invalid') {
  throw new GuardianEvidenceError(code);
}

function snapshotExact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: (code) => fail(code),
    code: 'browser_kernel_guardian_evidence_invalid',
    field,
  });
}

function snapshotPlain(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail: (code) => fail(code),
    code: 'browser_kernel_guardian_evidence_invalid',
    field,
  });
}

function sha256(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function integer(value, { minimum = 0, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail();
  return value;
}

function uuid(value) {
  if (typeof value !== 'string' || !UUID.test(value)) fail();
  return value;
}

function components(value) {
  const snapshot = snapshotExact(value, COMPONENT_KEYS, 'guardian components');
  return Object.freeze(Object.fromEntries(COMPONENT_KEYS.map(key => [key, digest(snapshot[key], key)])));
}

function equalComponents(left, right) {
  return COMPONENT_KEYS.every(key => left[key] === right[key]);
}

function canonical(value) {
  try { return canonicalJson(value); } catch { fail(); }
}

function factsSnapshot(value) {
  const facts = snapshotPlain(value, 'guardian facts');
  if (facts === null || typeof facts !== 'object' || Array.isArray(facts)
    || Object.hasOwn(facts, 'guardianEvidence')
    || facts.schema !== 'apc-browser-kernel-guest-containment-facts.v1'
    || !['postlaunch', 'guest_teardown'].includes(facts.stage)) {
    fail();
  }
  integer(facts.observedAtMs);
  return facts;
}

function factsDigestFromSnapshot(facts) {
  return sha256(`APC-BROWSER-KERNEL-GUARDIAN-FACTS-V1\0${canonical(facts)}`);
}

/** Digest of inert legacy guest-containment facts; this is not a signing API. */
export function guardianFactsDigest(facts) {
  if (arguments.length !== 1) fail('browser_kernel_guardian_evidence_invalid');
  return factsDigestFromSnapshot(factsSnapshot(facts));
}

function checkedKey(value) {
  if (!Buffer.isBuffer(value) || value.length !== 32) {
    fail('browser_kernel_guardian_evidence_configuration_invalid');
  }
  return Buffer.from(value);
}

function checkedBinding(value) {
  const binding = snapshotExact(value, BINDING_KEYS, 'guardian binding');
  return Object.freeze({
    leaseId: uuid(binding.leaseId),
    targetBindingSha256: digest(binding.targetBindingSha256, 'targetBindingSha256'),
    planSha256: digest(binding.planSha256, 'planSha256'),
    components: components(binding.components),
    guardianBinarySha256: digest(binding.guardianBinarySha256, 'guardianBinarySha256'),
  });
}

function macFor(key, body) {
  return createHmac('sha256', key)
    .update(`APC-BROWSER-KERNEL-GUARDIAN-EVIDENCE-V1\0${canonical(body)}`, 'utf8')
    .digest();
}

function checkedBody(value) {
  const body = snapshotExact(value, BODY_KEYS, 'guardian evidence body');
  if (Buffer.byteLength(canonical(body), 'utf8') > MAX_EVIDENCE_BYTES
    || body.schema !== 'apc-browser-kernel-guardian-evidence.v1'
    || !['postlaunch', 'guest_teardown'].includes(body.stage)) {
    fail();
  }
  return Object.freeze({
    ...body,
    sequence: integer(body.sequence, { minimum: 1, maximum: 2 }),
    leaseId: uuid(body.leaseId),
    targetBindingSha256: digest(body.targetBindingSha256, 'targetBindingSha256'),
    planSha256: digest(body.planSha256, 'planSha256'),
    components: components(body.components),
    guardianBinarySha256: digest(body.guardianBinarySha256, 'guardianBinarySha256'),
    deadlineAtMs: integer(body.deadlineAtMs),
    observedAtMs: integer(body.observedAtMs),
    factsSha256: digest(body.factsSha256, 'factsSha256'),
    censusSha256: digest(body.censusSha256, 'censusSha256'),
    browserProcessCount: integer(body.browserProcessCount, { maximum: 256 }),
    threadCount: integer(body.threadCount, { maximum: 256 }),
    scopedThreadCount: integer(body.scopedThreadCount, { maximum: 256 }),
  });
}

function checkedEvidence(value, key) {
  const evidence = snapshotExact(value, EVIDENCE_KEYS, 'guardian evidence');
  const body = checkedBody(evidence.body);
  const macSha256 = digest(evidence.macSha256, 'macSha256');
  const expected = macFor(key, body);
  const actual = Buffer.from(macSha256, 'hex');
  let valid = false;
  try { valid = actual.length === expected.length && timingSafeEqual(actual, expected); }
  finally { expected.fill(0); actual.fill(0); }
  if (!valid) fail();
  return body;
}

function checkedNow(clock, previous) {
  const current = clock();
  if (!Number.isSafeInteger(current) || current < 0 || previous !== null && current < previous) fail();
  return current;
}

function checkedRequest(value) {
  const request = snapshotExact(value, [
    'evidence', 'facts', 'stage', 'sequence', 'deadlineAtMs',
  ], 'guardian verification request');
  if (!['postlaunch', 'guest_teardown'].includes(request.stage)) fail();
  return Object.freeze({
    ...request,
    sequence: integer(request.sequence, { minimum: 1, maximum: 2 }),
    deadlineAtMs: integer(request.deadlineAtMs),
  });
}

/**
 * Host-side verifier for guardian-produced evidence. It owns only a copied
 * verification key and deliberately exposes no signing operation.
 */
export class BrowserKernelGuardianEvidenceVerifier {
  #binding;
  #censusSha256 = null;
  #clock;
  #key;
  #lastNow = null;
  #nextSequence = 1;
  #state = 'ready';

  constructor(configurationValue = {}) {
    const configuration = snapshotBrowserKernelShallowRecord(configurationValue, {
      fail: (code) => fail(code),
      code: 'browser_kernel_guardian_evidence_configuration_invalid',
      field: 'guardian verifier configuration',
    });
    if (Object.keys(configuration).some(key => !['key', 'binding', 'clock'].includes(key))) {
      fail('browser_kernel_guardian_evidence_configuration_invalid');
    }
    const { key, binding, clock = Date.now } = configuration;
    if (typeof clock !== 'function') {
      fail('browser_kernel_guardian_evidence_configuration_invalid');
    }
    // Validate every non-secret capability before copying secret material.
    // A failed binding must never leave a new key copy retained by this object.
    this.#binding = checkedBinding(binding);
    this.#key = checkedKey(key);
    this.#clock = clock;
    BRANDS.add(this);
    // A branded subclass must not replace verification/retirement dispatch.
    Object.setPrototypeOf(this, BrowserKernelGuardianEvidenceVerifier.prototype);
    Object.freeze(this);
  }

  #retire(state) {
    this.#state = state;
    this.#censusSha256 = null;
    this.#key.fill(0);
  }

  #failAttempt() {
    this.#retire('failed');
    fail();
  }

  verify(value) {
    if (this.#state === 'verifying') {
      this.#retire('failed');
      fail();
    }
    if (this.#state !== 'ready') {
      fail();
    }
    if (arguments.length !== 1) this.#failAttempt();
    this.#state = 'verifying';
    try {
      const request = checkedRequest(value);
      const nowMs = checkedNow(this.#clock, this.#lastNow);
      if (this.#state !== 'verifying') this.#failAttempt();
      const expectedStage = this.#nextSequence === 1 ? 'postlaunch' : 'guest_teardown';
      const expectedSequence = this.#nextSequence;
      if (request.stage !== expectedStage || request.sequence !== expectedSequence
        || request.deadlineAtMs <= nowMs || request.deadlineAtMs > nowMs + MAX_DEADLINE_MS) {
        this.#failAttempt();
      }
      const facts = factsSnapshot(request.facts);
      const body = checkedEvidence(request.evidence, this.#key);
      if (body.stage !== expectedStage || body.sequence !== expectedSequence
        || body.leaseId !== this.#binding.leaseId
        || body.targetBindingSha256 !== this.#binding.targetBindingSha256
        || body.planSha256 !== this.#binding.planSha256
        || !equalComponents(body.components, this.#binding.components)
        || body.guardianBinarySha256 !== this.#binding.guardianBinarySha256
        || body.deadlineAtMs !== request.deadlineAtMs
        || body.observedAtMs !== facts.observedAtMs || facts.stage !== body.stage
        || body.factsSha256 !== factsDigestFromSnapshot(facts)
        || body.observedAtMs > nowMs || nowMs - body.observedAtMs > MAX_AGE_MS
        || body.observedAtMs >= body.deadlineAtMs) {
        this.#failAttempt();
      }
      if (expectedStage === 'postlaunch') {
        if (body.browserProcessCount < 1 || body.threadCount < body.browserProcessCount
          || body.scopedThreadCount > body.threadCount
          || body.browserWaited !== false || body.browserLeafEmpty !== false
          || body.shimLifetimeEOF !== false
          || facts.browserProcessCount !== body.browserProcessCount) {
          this.#failAttempt();
        }
        this.#censusSha256 = body.censusSha256;
        this.#nextSequence = 2;
      } else {
        if (body.browserProcessCount !== 0 || body.threadCount !== 0 || body.scopedThreadCount !== 0
          || body.browserWaited !== true || body.browserLeafEmpty !== true
          || body.shimLifetimeEOF !== true || facts.browserProcessCount !== 0
          || body.censusSha256 !== this.#censusSha256) {
          this.#failAttempt();
        }
      }
      // The injected clock is the last externally callable operation before
      // publication. A reentrant verify/close or an advanced deadline must
      // fail closed rather than returning an old success verdict.
      const publishNowMs = checkedNow(this.#clock, nowMs);
      if (this.#state !== 'verifying' || request.deadlineAtMs <= publishNowMs || body.observedAtMs > publishNowMs
        || publishNowMs - body.observedAtMs > MAX_AGE_MS
        || body.observedAtMs >= request.deadlineAtMs) {
        this.#failAttempt();
      }
      this.#lastNow = publishNowMs;
      if (expectedStage === 'postlaunch') this.#state = 'ready';
      else this.#retire('complete');
      return true;
    } catch (error) {
      if (this.#state !== 'failed') this.#retire('failed');
      if (error instanceof GuardianEvidenceError) throw error;
      fail();
    }
  }

  close() {
    if (arguments.length !== 0) fail();
    if (this.#state === 'verifying') {
      this.#retire('failed');
      fail();
    }
    if (this.#state !== 'closed') this.#retire('closed');
    return true;
  }
}

export function isBrowserKernelGuardianEvidenceVerifier(value) {
  return Boolean(value && typeof value === 'object' && BRANDS.has(value));
}

Object.freeze(BrowserKernelGuardianEvidenceVerifier.prototype);
Object.freeze(BrowserKernelGuardianEvidenceVerifier);
