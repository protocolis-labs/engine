import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelArtifactReceipt,
  snapshotBrowserKernelApplicationReadReceipt,
} from './browser-kernel-private-artifact-lease.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
// OPTIONS admits CORS preflights: bodyless, effect-free browser-issued
// requests that precede any cross-origin action with custom headers. The
// actual effect request carries its own transition and authorization.
const METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS']);
const TRANSITION_KINDS = new Set([
  'initial_navigation', 'redirect_navigation', 'authentication_continuation', 'subresource',
  'frame_navigation', 'popup_navigation', 'worker_request',
  'service_worker_request', 'websocket', 'stream',
]);
const PAGE_ROLES = new Set(['main', 'popup', 'background']);
const FRAME_ROLES = new Set([
  'top', 'same_origin_child', 'cross_origin_child', 'worker', 'service_worker',
]);
const CREDENTIAL_MODES = new Set(['omit', 'same_origin', 'include']);
const DISPATCH_CLASSES = new Set(['credential', 'factor', 'nonsecret']);
const ADDRESS_CLASSES = new Set(['public', 'loopback_test']);
const PROTOCOLS = new Set(['http1', 'http2', 'websocket', 'stream']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_TRANSITIONS = 256;
const MAX_DOCUMENT_WITNESS_MS = 5 * 60 * 1_000;
const MAX_WIRE_BYTES = 64 * 1024 * 1024;
const MAX_OPEN_SOCKETS = 64;
const CARRIER_ARMS = Object.freeze([
  'candidate_stripped', 'candidate_present', 'fresh_browser_read',
]);
const OUTER_CARRIER_BOUNDARY_PORTS = new WeakMap();
const OUTER_CARRIER_RESERVATIONS = new WeakMap();

export class BrowserKernelOuterNetworkBoundaryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelOuterNetworkBoundaryError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelOuterNetworkBoundaryError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_outer_network_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function identity(value, field, nullable = false) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_outer_network_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field, nullable = false) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_outer_network_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_outer_network_shape_invalid', `${field} is outside its bound`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function hmac(key, label, value) {
  return createHmac('sha256', key)
    .update(`APC-BROWSER-KERNEL-OUTER-${label}-V1\0${canonicalJson(value)}`)
    .digest('hex');
}

function carrierSchemaVersion(value, stem, field) {
  if (value?.schema === `${stem}.v1`) return 1;
  if (value?.schema === `${stem}.v2`) return 2;
  fail('browser_kernel_outer_network_carrier_receipt_invalid', `${field} schema is invalid`);
}

function carrierKeys(keys, version) {
  if (version === 1) return keys;
  const output = [...keys];
  output.splice(output.indexOf('browserAuthority'), 0, 'transportBindingHmacSha256');
  return output;
}

function carrierHmac(key, label, version, value) {
  return createHmac('sha256', key)
    .update(`APC-BROWSER-KERNEL-OUTER-${label}-V${version}\0${canonicalJson(value)}`)
    .digest('hex');
}

function redirectMethodAllowed(status, method, effectiveMethod) {
  if (status === null) return method === effectiveMethod;
  if ([307, 308].includes(status)) return method === effectiveMethod;
  if (status === 303) {
    return ['GET', 'HEAD'].includes(method)
      ? effectiveMethod === method : effectiveMethod === 'GET';
  }
  return method === 'POST' ? effectiveMethod === 'GET' : method === effectiveMethod;
}

function validateTransition(value, { leaseId, nowMs, allowLoopback }) {
  exact(value, [
    'schema', 'leaseId', 'transitionId', 'parentTransitionId', 'sequence',
    'transitionKind', 'pageRole', 'frameRole', 'attemptId', 'method',
    'dispatchClass', 'actionGrantSha256',
    'sourceDocumentGeneration', 'sourceDocumentOriginSha256',
    'sourceDocumentPathHmacSha256',
    'effectiveMethod', 'redirectFromStatus', 'sourceOriginSha256',
    'destinationOriginSha256', 'pathHmacSha256', 'dnsDecisionSha256',
    'resolvedAddressClass', 'credentialMode', 'credentialsForwarded',
    'originGraphEdgeSha256', 'observedAtMs', 'deadlineAtMs', 'candidateOnly',
  ], 'outer transition candidate');
  if (value.schema !== 'apc-browser-kernel-outer-transition-candidate.v1'
    || value.leaseId !== leaseId || !TRANSITION_KINDS.has(value.transitionKind)
    || !PAGE_ROLES.has(value.pageRole) || !FRAME_ROLES.has(value.frameRole)
    || !METHODS.has(value.method) || !METHODS.has(value.effectiveMethod)
    || !CREDENTIAL_MODES.has(value.credentialMode)
    || typeof value.credentialsForwarded !== 'boolean'
    || !ADDRESS_CLASSES.has(value.resolvedAddressClass)
    || value.candidateOnly !== true) {
    fail('browser_kernel_outer_network_transition_invalid', 'outer transition is unsupported');
  }
  identity(value.transitionId, 'transitionId');
  identity(value.parentTransitionId, 'parentTransitionId', true);
  identity(value.attemptId, 'attemptId', true);
  if (value.dispatchClass !== null && !DISPATCH_CLASSES.has(value.dispatchClass)) {
    fail('browser_kernel_outer_network_transition_invalid', 'outer dispatch class is unsupported');
  }
  digest(value.actionGrantSha256, 'actionGrantSha256', true);
  if (value.sourceDocumentGeneration !== null) integer(
    value.sourceDocumentGeneration, 'sourceDocumentGeneration', 1,
  );
  digest(value.sourceDocumentOriginSha256, 'sourceDocumentOriginSha256', true);
  digest(value.sourceDocumentPathHmacSha256, 'sourceDocumentPathHmacSha256', true);
  integer(value.sequence, 'sequence');
  integer(value.observedAtMs, 'observedAtMs');
  integer(value.deadlineAtMs, 'deadlineAtMs', 1);
  digest(value.sourceOriginSha256, 'sourceOriginSha256', true);
  for (const field of [
    'destinationOriginSha256', 'pathHmacSha256', 'dnsDecisionSha256',
    'originGraphEdgeSha256',
  ]) digest(value[field], field);
  if (value.observedAtMs > nowMs || value.deadlineAtMs <= nowMs
    || value.deadlineAtMs > nowMs + 60_000
    || value.resolvedAddressClass === 'loopback_test' && !allowLoopback
    || value.credentialsForwarded && value.credentialMode !== 'include'
    || (value.attemptId === null) !== (value.dispatchClass === null)
    || (value.attemptId === null) !== (value.actionGrantSha256 === null)
    || (value.attemptId === null) !== (value.sourceDocumentGeneration === null)
    || (value.attemptId === null) !== (value.sourceDocumentOriginSha256 === null)
    || (value.attemptId === null) !== (value.sourceDocumentPathHmacSha256 === null)
    || ['redirect_navigation', 'authentication_continuation'].includes(value.transitionKind)
      !== (value.parentTransitionId !== null && value.redirectFromStatus !== null)
    || !['redirect_navigation', 'authentication_continuation'].includes(value.transitionKind)
      && (value.parentTransitionId !== null || value.redirectFromStatus !== null
        || value.method !== value.effectiveMethod)
    || value.transitionKind === 'redirect_navigation'
      && (!REDIRECT_STATUSES.has(value.redirectFromStatus)
        || !redirectMethodAllowed(value.redirectFromStatus, value.method, value.effectiveMethod))
    || value.transitionKind === 'authentication_continuation'
      && (value.redirectFromStatus !== 200
        || value.method !== 'POST' || value.effectiveMethod !== 'POST')) {
    fail('browser_kernel_outer_network_transition_invalid', 'outer transition policy is invalid');
  }
  return Object.freeze({ ...value });
}

function validateDecision(value, candidate, candidateSha256, nowMs) {
  exact(value, [
    'schema', 'transitionId', 'candidateSha256', 'authorized',
    'policyDecisionSha256', 'originGraphEdgeSha256', 'expiresAtMs',
  ], 'outer transition decision');
  if (value.schema !== 'apc-browser-kernel-outer-transition-decision.v1'
    || value.transitionId !== candidate.transitionId
    || value.candidateSha256 !== candidateSha256 || value.authorized !== true
    || value.originGraphEdgeSha256 !== candidate.originGraphEdgeSha256
    || !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs <= nowMs
    || value.expiresAtMs > candidate.deadlineAtMs) {
    fail('browser_kernel_outer_network_transition_refused', 'APC refused the outer transition');
  }
  digest(value.policyDecisionSha256, 'policyDecisionSha256');
  return Object.freeze({ ...value });
}

function receiptUnsigned(value) {
  const { receiptHmacSha256: _ignored, ...unsigned } = value;
  return unsigned;
}

// Legacy receipts omit the field and cannot prove an unchallenged document.
// When present, this finite value is part of the existing signed bytes.
function documentMitigationKeys(value) {
  const descriptor = value && Object.getOwnPropertyDescriptor(value, 'documentMitigation');
  if (!descriptor) return [];
  if (!Object.hasOwn(descriptor, 'value')
    || ![null, 'challenge'].includes(descriptor.value)
    || value.documentGeneration === null
    || descriptor.value === null && value.statusCode !== 200
    || descriptor.value === 'challenge'
      && (!(value.statusCode >= 200 && value.statusCode < 300
        || value.statusCode >= 400 && value.statusCode <= 599)
        || [204, 205].includes(value.statusCode))) {
    fail('browser_kernel_outer_network_receipt_invalid', 'document mitigation is invalid');
  }
  return ['documentMitigation'];
}

function carrierReceiptUnsigned(value) {
  const { receiptHmacSha256: _ignored, ...unsigned } = value;
  return unsigned;
}

function validateCarrierReceipt(value, { leaseId, boundaryId }) {
  const version = carrierSchemaVersion(
    value, 'apc-browser-kernel-outer-carrier-arm-receipt', 'outer carrier arm receipt',
  );
  const keys = [
    ...documentMitigationKeys(value),
    'schema', 'leaseId', 'boundaryId', 'flowId', 'effectTransactionId',
    'arm', 'proxySequence', 'journalAttemptId', 'journalIntentSha256',
    'permitSha256', 'authorizationSha256', 'dispatchSha256',
    'outerAttestationSha256', 'protectedResourceHmacSha256',
    'requestHeadersHmacSha256', 'noncandidateRequestHeadersHmacSha256',
    'ambientCarrierSetHmacSha256', 'candidateCarrierSetHmacSha256',
    'candidateCarriersIncluded', 'upstreamStackHmacSha256', 'statusCode',
    'renderableHtml', 'redirected', 'responseSetCookiePresent', 'bytesSent',
    'bytesReceived', 'documentGeneration', 'committedOriginSha256',
    'responseEvidenceHmacSha256', 'observedAtMs',
    'expiresAtMs', 'browserAuthority', 'receiptHmacSha256',
  ];
  if (version === 2) keys.splice(keys.indexOf('browserAuthority'), 0, 'transportBindingHmacSha256');
  exact(value, keys, 'outer carrier arm receipt');
  if (value.schema !== `apc-browser-kernel-outer-carrier-arm-receipt.v${version}`
    || value.leaseId !== leaseId || value.boundaryId !== boundaryId
    || !CARRIER_ARMS.includes(value.arm) || value.browserAuthority !== false
    || typeof value.candidateCarriersIncluded !== 'boolean'
    || typeof value.renderableHtml !== 'boolean'
    || typeof value.redirected !== 'boolean'
    || typeof value.responseSetCookiePresent !== 'boolean') {
    fail('browser_kernel_outer_network_carrier_receipt_invalid', 'carrier arm receipt is unsupported');
  }
  for (const field of [
    'flowId', 'effectTransactionId', 'journalAttemptId',
  ]) identity(value[field], field);
  for (const field of [
    'journalIntentSha256', 'permitSha256', 'authorizationSha256',
    'dispatchSha256', 'outerAttestationSha256', 'protectedResourceHmacSha256',
    'requestHeadersHmacSha256', 'noncandidateRequestHeadersHmacSha256',
    'ambientCarrierSetHmacSha256', 'candidateCarrierSetHmacSha256',
    'upstreamStackHmacSha256', 'responseEvidenceHmacSha256',
    'receiptHmacSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(value[field], field);
  digest(value.committedOriginSha256, 'committedOriginSha256', true);
  integer(value.proxySequence, 'proxySequence');
  integer(value.statusCode, 'statusCode', 100, 599);
  integer(value.bytesSent, 'bytesSent');
  integer(value.bytesReceived, 'bytesReceived');
  integer(value.observedAtMs, 'observedAtMs');
  integer(value.expiresAtMs, 'expiresAtMs', 1);
  if (value.documentGeneration !== null) {
    integer(value.documentGeneration, 'documentGeneration', 1);
  }
  if (value.bytesSent + value.bytesReceived < 1
    || value.bytesSent + value.bytesReceived > MAX_WIRE_BYTES) {
    fail('browser_kernel_outer_network_carrier_receipt_invalid', 'carrier arm byte bounds are invalid');
  }
  return Object.freeze({ ...value });
}

function validateReceipt(value, { leaseId, boundaryId }) {
  const version = carrierSchemaVersion(value, 'apc-browser-kernel-outer-transition-receipt', 'outer transition receipt');
  exact(value, [
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
    ...documentMitigationKeys(value),
    ...(Object.hasOwn(value, 'artifactAcquisition') ? ['artifactAcquisition'] : []),
    ...(Object.hasOwn(value, 'applicationRead') ? ['applicationRead'] : []),
    'schema', 'leaseId', 'boundaryId', 'transitionId', 'candidateSha256',
    'transitionPermitSha256', 'outerAttestationSha256', 'boundarySequence',
    'protocol', 'statusCode', 'bytesSent', 'bytesReceived', 'openSockets',
    'documentGeneration', 'committedOriginSha256',
    'protectedResourceHmacSha256', 'observedAtMs',
    'credentialRootAttemptId',
    'authenticationCarrierEstablished', 'authenticationCarrierEstablishmentHmacSha256',
    'authenticationCarrierForwarded', 'authenticationCarrierForwardingHmacSha256',
    'authenticationCarrierContinuityHmacSha256',
    'candidateOnly', 'receiptHmacSha256',
  ], 'outer transition receipt');
  if (value.schema !== `apc-browser-kernel-outer-transition-receipt.v${version}`
    || value.leaseId !== leaseId || value.boundaryId !== boundaryId
    || !PROTOCOLS.has(value.protocol) || value.candidateOnly !== true) {
    fail('browser_kernel_outer_network_receipt_invalid', 'outer receipt is unsupported');
  }
  identity(value.transitionId, 'transitionId');
  digest(value.candidateSha256, 'candidateSha256');
  digest(value.transitionPermitSha256, 'transitionPermitSha256');
  digest(value.outerAttestationSha256, 'outerAttestationSha256');
  digest(value.committedOriginSha256, 'committedOriginSha256', true);
  digest(value.protectedResourceHmacSha256, 'protectedResourceHmacSha256');
  if (version === 2) {
    digest(value.transportBindingHmacSha256, 'transportBindingHmacSha256');
    if (value.documentGeneration === null || value.authenticationCarrierForwarded !== true) {
      fail('browser_kernel_outer_network_receipt_invalid', 'native carrier entry is not a credential-causal document');
    }
  }
  identity(value.credentialRootAttemptId, 'credentialRootAttemptId', true);
  digest(
    value.authenticationCarrierEstablishmentHmacSha256,
    'authenticationCarrierEstablishmentHmacSha256',
  );
  digest(
    value.authenticationCarrierForwardingHmacSha256,
    'authenticationCarrierForwardingHmacSha256',
  );
  digest(
    value.authenticationCarrierContinuityHmacSha256,
    'authenticationCarrierContinuityHmacSha256',
  );
  digest(value.receiptHmacSha256, 'receiptHmacSha256');
  integer(value.boundarySequence, 'boundarySequence');
  integer(value.statusCode, 'statusCode', 100, 599);
  integer(value.bytesSent, 'bytesSent');
  integer(value.bytesReceived, 'bytesReceived');
  integer(value.openSockets, 'openSockets', 0, MAX_OPEN_SOCKETS);
  integer(value.observedAtMs, 'observedAtMs');
  if (value.documentGeneration !== null) integer(
    value.documentGeneration, 'documentGeneration', 1,
  );
  if ((value.documentGeneration === null) !== (value.committedOriginSha256 === null)
    || typeof value.authenticationCarrierEstablished !== 'boolean'
    || typeof value.authenticationCarrierForwarded !== 'boolean'
    || value.bytesSent + value.bytesReceived < 1
    || value.bytesSent + value.bytesReceived > MAX_WIRE_BYTES) {
    fail('browser_kernel_outer_network_receipt_invalid', 'outer receipt bounds are invalid');
  }
  if (Object.hasOwn(value, 'artifactAcquisition') && Object.hasOwn(value, 'applicationRead')) {
    fail('browser_kernel_outer_network_receipt_invalid', 'outer receipt cannot mix private response purposes');
  }
  return Object.freeze({ ...value,
    ...(Object.hasOwn(value, 'artifactAcquisition')
      ? { artifactAcquisition: snapshotBrowserKernelArtifactReceipt(value.artifactAcquisition) } : {}),
    ...(Object.hasOwn(value, 'applicationRead')
      ? { applicationRead: snapshotBrowserKernelApplicationReadReceipt(value.applicationRead) } : {}),
  });
}

/**
 * Outer-host-only signer. The key belongs to the target host/observer boundary,
 * never the browser worker, controller, Playwright runtime, or page.
 */
export class BrowserKernelOuterReceiptSigner {
  #boundaryId;
  #closed = false;
  #key;
  #leaseId;

  constructor({ leaseId, boundaryId, receiptKey } = {}) {
    identity(leaseId, 'leaseId');
    identity(boundaryId, 'boundaryId');
    if (!Buffer.isBuffer(receiptKey) || receiptKey.length !== 32) {
      fail('browser_kernel_outer_network_configuration_invalid', 'receipt signer key is invalid');
    }
    this.#leaseId = leaseId;
    this.#boundaryId = boundaryId;
    this.#key = Buffer.from(receiptKey);
  }

  sign(receipt) {
    if (this.#closed) fail('browser_kernel_outer_network_closed', 'receipt signer is closed');
    const candidate = validateReceipt({ ...receipt, receiptHmacSha256: '0'.repeat(64) }, {
      leaseId: this.#leaseId, boundaryId: this.#boundaryId,
    });
    const unsigned = receiptUnsigned(candidate);
    return Object.freeze({
      ...unsigned,
      receiptHmacSha256: carrierHmac(this.#key, 'RECEIPT',
        carrierSchemaVersion(candidate, 'apc-browser-kernel-outer-transition-receipt', 'outer transition receipt'), unsigned),
    });
  }

  signCarrierArm(receipt) {
    if (this.#closed) fail('browser_kernel_outer_network_closed', 'receipt signer is closed');
    const candidate = validateCarrierReceipt({
      ...receipt, receiptHmacSha256: '0'.repeat(64),
    }, { leaseId: this.#leaseId, boundaryId: this.#boundaryId });
    const unsigned = carrierReceiptUnsigned(candidate);
    const version = carrierSchemaVersion(
      candidate, 'apc-browser-kernel-outer-carrier-arm-receipt', 'outer carrier arm receipt',
    );
    return Object.freeze({
      ...unsigned,
      receiptHmacSha256: carrierHmac(this.#key, 'CARRIER-ARM-RECEIPT', version, unsigned),
    });
  }

  close() {
    if (this.#closed) return;
    this.#key.fill(0);
    this.#closed = true;
  }
}

/**
 * APC-owned authority and evidence join for every browser-network transition.
 * It sees only commitments and fixed enums. A browser worker cannot authorize,
 * sign, record, or verify its own transition.
 */
export class BrowserKernelOuterNetworkBoundary {
  #allowLoopback;
  #authorize;
  #boundaryId;
  #closed = false;
  #completed = new Map();
  #credentialDispatches = [];
  #credentialRootAttemptId = null;
  #currentTopDocument = null;
  #documentLineage = new Map();
  #expectedDocuments = new Map();
  #expectedEgress = new Map();
  #evidenceSink;
  #key;
  #lastBoundarySequence = -1;
  #leaseId;
  #nextCandidateSequence = 0;
  #nextProxySequence = 0;
  #observer = null;
  #outerAttestationSha256;
  #outstanding = new Map();
  #pendingAuthorization = new Set();
  #receiptChain = Promise.resolve();
  #queuedReceiptOperations = 0;
  #receiptKey;
  #totalWireBytes = 0;
  #carrierEstablishments = [];
  #clock;
  #carrierFence = null;
  #sealedCarrierFence = null;
  #carrierPoisoned = false;
  #carrierBoundaryPort = null;

  constructor({
    leaseId,
    boundaryId = randomUUID(),
    permitKey,
    receiptKey,
    outerAttestationSha256,
    authorizeTransition,
    evidenceSink,
    allowLoopbackTest = false,
    clock = Date.now,
  } = {}) {
    identity(leaseId, 'leaseId');
    identity(boundaryId, 'boundaryId');
    digest(outerAttestationSha256, 'outerAttestationSha256');
    if (!Buffer.isBuffer(permitKey) || permitKey.length !== 32
      || !Buffer.isBuffer(receiptKey) || receiptKey.length !== 32
      || typeof authorizeTransition !== 'function' || typeof evidenceSink !== 'function'
      || typeof clock !== 'function'
      || typeof allowLoopbackTest !== 'boolean') {
      fail('browser_kernel_outer_network_configuration_invalid', 'outer boundary is invalid');
    }
    this.#leaseId = leaseId;
    this.#boundaryId = boundaryId;
    this.#key = Buffer.from(permitKey);
    this.#receiptKey = Buffer.from(receiptKey);
    this.#authorize = authorizeTransition;
    this.#evidenceSink = evidenceSink;
    this.#allowLoopback = allowLoopbackTest;
    this.#clock = clock;
    this.#outerAttestationSha256 = outerAttestationSha256;
  }

  get boundaryId() { return this.#boundaryId; }

  get leaseId() { return this.#leaseId; }

  get outerAttestationSha256() { return this.#outerAttestationSha256; }

  attachObserver(observerPort) {
    if (this.#closed || this.#observer !== null
      || !observerPort || typeof observerPort !== 'object'
      || typeof observerPort.recordEgress !== 'function'
      || typeof observerPort.recordDocument !== 'function') {
      fail('browser_kernel_outer_network_configuration_invalid', 'outer observer attachment is invalid');
    }
    this.#observer = observerPort;
  }

  async authorize(candidateInput) {
    if (this.#closed || this.#observer === null) {
      fail('browser_kernel_outer_network_closed', 'outer boundary is not active');
    }
    if (this.#carrierFence !== null || this.#carrierPoisoned) {
      fail(
        'browser_kernel_outer_network_carrier_fenced',
        'ordinary transition admission is fenced by a carrier challenge',
      );
    }
    if (this.#nextCandidateSequence >= MAX_TRANSITIONS) {
      fail('browser_kernel_outer_network_budget_exceeded', 'transition capacity is exhausted');
    }
    const nowMs = this.#clock();
    const candidate = validateTransition(candidateInput, {
      leaseId: this.#leaseId, nowMs, allowLoopback: this.#allowLoopback,
    });
    if (candidate.sequence !== this.#nextCandidateSequence
      || this.#outstanding.has(candidate.transitionId)
      || this.#completed.has(candidate.transitionId)
      || this.#pendingAuthorization.has(candidate.transitionId)) {
      fail('browser_kernel_outer_network_not_current', 'transition sequence is stale or replayed');
    }
    if (candidate.transitionKind === 'redirect_navigation') {
      const parent = this.#completed.get(candidate.parentTransitionId);
      if (!parent || parent.statusCode !== candidate.redirectFromStatus
        || !REDIRECT_STATUSES.has(parent.statusCode)
        || candidate.sourceOriginSha256 !== parent.destinationOriginSha256) {
        fail(
          'browser_kernel_outer_network_not_current',
          'redirect transition is not bound to the completed parent response',
        );
      }
    }
    if (candidate.transitionKind === 'authentication_continuation') {
      const parent = this.#completed.get(candidate.parentTransitionId);
      if (!parent || parent.statusCode !== 200
        || candidate.sourceOriginSha256 !== parent.destinationOriginSha256
        || candidate.destinationOriginSha256 !== parent.destinationOriginSha256) {
        fail(
          'browser_kernel_outer_network_not_current',
          'document continuation is not bound to the completed same-origin parent response',
        );
      }
    }
    let sourceDocument = null;
    if (candidate.attemptId !== null) {
      const current = this.#currentTopDocument;
      if (!current
        || candidate.sourceDocumentGeneration !== current.documentGeneration
        || candidate.sourceDocumentOriginSha256 !== current.originSha256
        || candidate.sourceDocumentPathHmacSha256 !== current.pathHmacSha256) {
        fail('browser_kernel_outer_network_not_current', 'protected transition source document is stale');
      }
      sourceDocument = current;
    }
    const candidateSha256 = sha256(canonicalJson(candidate));
    this.#pendingAuthorization.add(candidate.transitionId);
    this.#nextCandidateSequence += 1;
    let decision;
    try {
      decision = validateDecision(
        await this.#authorize(candidate), candidate, candidateSha256, nowMs,
      );
    } finally {
      this.#pendingAuthorization.delete(candidate.transitionId);
    }
    const permit = Object.freeze({
      schema: 'apc-browser-kernel-outer-transition-permit.v1',
      leaseId: this.#leaseId,
      boundaryId: this.#boundaryId,
      transitionId: candidate.transitionId,
      candidateSha256,
      policyDecisionSha256: decision.policyDecisionSha256,
      sourceDocument,
      originGraphEdgeSha256: candidate.originGraphEdgeSha256,
      expiresAtMs: decision.expiresAtMs,
      oneUse: true,
      browserAuthority: false,
    });
    const transitionPermitSha256 = hmac(this.#key, 'PERMIT', permit);
    this.#outstanding.set(candidate.transitionId, Object.freeze({
      candidate,
      candidateSha256,
      transitionPermitSha256,
      expiresAtMs: decision.expiresAtMs,
      policyDecisionSha256: decision.policyDecisionSha256,
      sourceDocument,
    }));
    return Object.freeze({ ...permit, transitionPermitSha256 });
  }

  recordReceipt(receiptInput) {
    if (this.#carrierFence !== null || this.#carrierPoisoned) {
      fail(
        'browser_kernel_outer_network_carrier_fenced',
        'ordinary receipt admission is fenced by a carrier challenge',
      );
    }
    this.#queuedReceiptOperations += 1;
    const pending = this.#receiptChain.then(() => this.#recordReceipt(receiptInput));
    const tracked = pending.finally(() => { this.#queuedReceiptOperations -= 1; });
    this.#receiptChain = tracked.catch(() => undefined);
    return tracked;
  }

  reserveAtomicSettlement(request) {
    if (this.#carrierFence !== null || this.#carrierPoisoned) {
      fail(
        'browser_kernel_outer_network_carrier_fenced',
        'atomic settlement is fenced by a carrier challenge',
      );
    }
    this.#queuedReceiptOperations += 1;
    const pending = this.#receiptChain.then(() => {
      exact(request, [
        'schema', 'leaseId', 'settlementCandidateSha256', 'browserAuthority',
      ], 'atomic settlement sequence request');
      if (this.#closed || request.schema !== 'apc-browser-kernel-atomic-settlement-sequence-request.v1'
        || request.leaseId !== this.#leaseId || request.browserAuthority !== false) {
        fail('browser_kernel_outer_network_closed', 'atomic settlement sequence is unavailable');
      }
      digest(request.settlementCandidateSha256, 'settlementCandidateSha256');
      return Object.freeze({
        schema: 'apc-browser-kernel-atomic-settlement-sequence.v1',
        leaseId: this.#leaseId,
        settlementCandidateSha256: request.settlementCandidateSha256,
        proxySequence: this.#nextProxySequence++,
        browserAuthority: false,
      });
    });
    const tracked = pending.finally(() => { this.#queuedReceiptOperations -= 1; });
    this.#receiptChain = tracked.catch(() => undefined);
    return tracked;
  }

  async #recordReceipt(receiptInput) {
    if (this.#closed || this.#observer === null) {
      fail('browser_kernel_outer_network_closed', 'outer boundary is not active');
    }
    const receipt = validateReceipt(receiptInput, {
      leaseId: this.#leaseId, boundaryId: this.#boundaryId,
    });
    const version = carrierSchemaVersion(receipt, 'apc-browser-kernel-outer-transition-receipt', 'outer transition receipt');
    const active = this.#outstanding.get(receipt.transitionId);
    const expectedHmac = carrierHmac(this.#receiptKey, 'RECEIPT', version, receiptUnsigned(receipt));
    const authentic = timingSafeEqual(
      Buffer.from(receipt.receiptHmacSha256, 'hex'), Buffer.from(expectedHmac, 'hex'),
    );
    if (!active || !authentic || receipt.candidateSha256 !== active.candidateSha256
      || receipt.transitionPermitSha256 !== active.transitionPermitSha256
      || receipt.outerAttestationSha256 !== this.#outerAttestationSha256
      || receipt.boundarySequence !== this.#lastBoundarySequence + 1
      || receipt.observedAtMs > this.#clock() || receipt.observedAtMs > active.expiresAtMs) {
      fail('browser_kernel_outer_network_receipt_invalid', 'outer receipt is detached or stale');
    }
    const candidate = active.candidate;
    const redirectParent = ['redirect_navigation', 'authentication_continuation']
      .includes(candidate.transitionKind)
      ? this.#completed.get(candidate.parentTransitionId) : null;
    const protectedOrRedirectCredentialRootAttemptId = candidate.dispatchClass === 'credential'
      ? candidate.attemptId
      : candidate.dispatchClass === 'factor'
        ? this.#credentialRootAttemptId
        : redirectParent?.credentialEstablishmentLineageAttemptId ?? null;
    const credentialEstablishmentLineageAttemptId =
      protectedOrRedirectCredentialRootAttemptId
      ?? (receipt.authenticationCarrierForwarded ? receipt.credentialRootAttemptId : null);
    const channelMatches = candidate.transitionKind === 'websocket'
      ? receipt.protocol === 'websocket' && receipt.statusCode === 101
      : candidate.transitionKind === 'stream'
        ? receipt.protocol === 'stream'
        : ['http1', 'http2'].includes(receipt.protocol);
    const documentAllowed = ['initial_navigation', 'redirect_navigation',
      'authentication_continuation', 'frame_navigation',
      'popup_navigation'].includes(candidate.transitionKind);
    if (!channelMatches
      || receipt.artifactAcquisition !== undefined && (
        candidate.transitionKind !== 'subresource' || candidate.method !== 'GET' || candidate.effectiveMethod !== 'GET'
        || candidate.attemptId !== null || receipt.documentGeneration !== null
        || receipt.artifactAcquisition.statusCode !== receipt.statusCode
        || receipt.artifactAcquisition.compressedBytes > receipt.bytesReceived
        || receipt.artifactAcquisition.sourceDocumentGeneration !== this.#currentTopDocument?.documentGeneration
        || receipt.artifactAcquisition.sourceOriginSha256 !== this.#currentTopDocument?.originSha256
        || receipt.artifactAcquisition.sourceOriginSha256 !== candidate.destinationOriginSha256)
      || receipt.applicationRead !== undefined && (
        candidate.transitionKind !== 'subresource' || candidate.method !== 'GET' || candidate.effectiveMethod !== 'GET'
        || candidate.attemptId !== null || receipt.documentGeneration !== null
        || receipt.applicationRead.statusCode !== receipt.statusCode
        || receipt.applicationRead.compressedBytes > receipt.bytesReceived
        || receipt.applicationRead.sourceDocumentGeneration !== this.#currentTopDocument?.documentGeneration
        || receipt.applicationRead.sourceOriginSha256 !== this.#currentTopDocument?.originSha256
        || receipt.applicationRead.sourceOriginSha256 !== candidate.destinationOriginSha256)
      || receipt.documentGeneration !== null && !documentAllowed
      || receipt.documentGeneration !== null && REDIRECT_STATUSES.has(receipt.statusCode)
      || Object.hasOwn(receipt, 'documentMitigation')
        && (candidate.pageRole !== 'main' || candidate.frameRole !== 'top')
      || receipt.documentGeneration !== null
        && candidate.pageRole === 'main' && candidate.frameRole === 'top'
        && receipt.documentGeneration <= (this.#currentTopDocument?.documentGeneration ?? 0)
      || receipt.committedOriginSha256 !== null
        && receipt.committedOriginSha256 !== candidate.destinationOriginSha256
      || receipt.authenticationCarrierForwarded && !candidate.credentialsForwarded
      || receipt.authenticationCarrierForwarded
        && receipt.credentialRootAttemptId === null
      || protectedOrRedirectCredentialRootAttemptId !== null
        && receipt.credentialRootAttemptId !== protectedOrRedirectCredentialRootAttemptId
      || protectedOrRedirectCredentialRootAttemptId === null
        && !receipt.authenticationCarrierForwarded
        && receipt.credentialRootAttemptId !== null
      || receipt.authenticationCarrierEstablished
        && (credentialEstablishmentLineageAttemptId === null
          || receipt.credentialRootAttemptId !== credentialEstablishmentLineageAttemptId)) {
      fail('browser_kernel_outer_network_receipt_invalid', 'outer receipt contradicts its transition');
    }
    const wireBytes = receipt.bytesSent + receipt.bytesReceived;
    if (this.#totalWireBytes + wireBytes > MAX_WIRE_BYTES) {
      fail('browser_kernel_outer_network_budget_exceeded', 'outer wire budget is exhausted');
    }
    // Consume before publishing. If the independent observer refuses after
    // bytes crossed, this transition cannot be replayed or silently retried.
    this.#outstanding.delete(receipt.transitionId);
    this.#completed.set(receipt.transitionId, Object.freeze({
      statusCode: receipt.statusCode,
      destinationOriginSha256: candidate.destinationOriginSha256,
      candidateSha256: active.candidateSha256,
      effectiveMethod: candidate.effectiveMethod,
      credentialsForwarded: candidate.credentialsForwarded,
      protectedResourceHmacSha256: receipt.protectedResourceHmacSha256,
      credentialRootAttemptId: receipt.credentialRootAttemptId,
      credentialEstablishmentLineageAttemptId:
        credentialEstablishmentLineageAttemptId,
    }));
    this.#lastBoundarySequence = receipt.boundarySequence;
    this.#totalWireBytes += wireBytes;
    const evidence = Object.freeze({
      schema: `apc-browser-kernel-outer-transition-evidence.v${version}`,
      ...(version === 2 ? { transportBindingHmacSha256: receipt.transportBindingHmacSha256 } : {}),
      leaseId: this.#leaseId,
      boundaryId: this.#boundaryId,
      transitionId: candidate.transitionId,
      parentTransitionId: candidate.parentTransitionId,
      sequence: candidate.sequence,
      transitionKind: candidate.transitionKind,
      pageRole: candidate.pageRole,
      frameRole: candidate.frameRole,
      attemptId: candidate.attemptId,
      dispatchClass: candidate.dispatchClass,
      actionGrantSha256: candidate.actionGrantSha256,
      sourceDocumentGeneration: candidate.sourceDocumentGeneration,
      sourceDocumentOriginSha256: candidate.sourceDocumentOriginSha256,
      sourceDocumentPathHmacSha256: candidate.sourceDocumentPathHmacSha256,
      method: candidate.method,
      effectiveMethod: candidate.effectiveMethod,
      redirectFromStatus: candidate.redirectFromStatus,
      sourceOriginSha256: candidate.sourceOriginSha256,
      destinationOriginSha256: candidate.destinationOriginSha256,
      dnsDecisionSha256: candidate.dnsDecisionSha256,
      resolvedAddressClass: candidate.resolvedAddressClass,
      credentialMode: candidate.credentialMode,
      credentialsForwarded: candidate.credentialsForwarded,
      originGraphEdgeSha256: candidate.originGraphEdgeSha256,
      policyDecisionSha256: active.policyDecisionSha256,
      candidateSha256: active.candidateSha256,
      transitionPermitSha256: active.transitionPermitSha256,
      receiptHmacSha256: receipt.receiptHmacSha256,
      boundarySequence: receipt.boundarySequence,
      protocol: receipt.protocol,
      statusCode: receipt.statusCode,
      bytesSent: receipt.bytesSent,
      bytesReceived: receipt.bytesReceived,
      openSockets: receipt.openSockets,
      documentGeneration: receipt.documentGeneration,
      ...(Object.hasOwn(receipt, 'documentMitigation')
        ? { documentMitigation: receipt.documentMitigation } : {}),
      ...(Object.hasOwn(receipt, 'artifactAcquisition')
        ? { artifactAcquisition: receipt.artifactAcquisition } : {}),
      ...(Object.hasOwn(receipt, 'applicationRead')
        ? { applicationRead: receipt.applicationRead } : {}),
      protectedResourceHmacSha256: receipt.protectedResourceHmacSha256,
      observedAtMs: receipt.observedAtMs,
      browserAuthority: false,
    });
    const persisted = this.#evidenceSink(evidence);
    if (persisted && typeof persisted.then === 'function' || persisted !== true) {
      fail(
        'browser_kernel_outer_network_evidence_not_durable',
        'outer transition evidence was not durably accepted',
      );
    }
    const witnessOriginSha256 = active.sourceDocument?.originSha256
      ?? candidate.destinationOriginSha256;
    const witnessOriginHmacSha256 = active.sourceDocument?.originHmacSha256
      ?? hmac(this.#key, 'ORIGIN', {
        transitionId: candidate.transitionId,
        originSha256: candidate.destinationOriginSha256,
      });
    const witnessPathHmacSha256 = active.sourceDocument?.pathHmacSha256
      ?? candidate.pathHmacSha256;
    const egress = Object.freeze({
      schema: 'apc-browser-kernel-proxy-egress-event.v1',
      leaseId: this.#leaseId,
      proxySequence: this.#nextProxySequence++,
      attemptId: candidate.attemptId,
      method: candidate.effectiveMethod,
      originSha256: witnessOriginSha256,
      originHmacSha256: witnessOriginHmacSha256,
      pathHmacSha256: witnessPathHmacSha256,
      requestHmacSha256: receipt.receiptHmacSha256,
      wireBytes,
      topLevelCommit: receipt.documentGeneration !== null
        && candidate.pageRole === 'main' && candidate.frameRole === 'top',
      redirect: REDIRECT_STATUSES.has(receipt.statusCode),
      openSockets: receipt.openSockets,
      observedAtMs: receipt.observedAtMs,
    });
    const egressKey = sha256(canonicalJson(egress));
    this.#expectedEgress.set(egressKey, egress);
    try {
      await this.#observer.recordEgress(egress);
    } finally {
      this.#expectedEgress.delete(egressKey);
    }
    if (candidate.dispatchClass === 'credential') {
      this.#credentialRootAttemptId = candidate.attemptId;
      this.#credentialDispatches.push(Object.freeze({
        attemptId: candidate.attemptId,
        proxySequence: egress.proxySequence,
        destinationOriginSha256: candidate.destinationOriginSha256,
        receiptHmacSha256: receipt.receiptHmacSha256,
      }));
    }
    if (receipt.authenticationCarrierEstablished) {
      this.#carrierEstablishments.push(Object.freeze({
        credentialRootAttemptId: receipt.credentialRootAttemptId,
        proxySequence: egress.proxySequence,
        carrierEstablishmentHmacSha256:
          receipt.authenticationCarrierEstablishmentHmacSha256,
      }));
    }
    let document = null;
    if (receipt.documentGeneration !== null
      && candidate.pageRole === 'main' && candidate.frameRole === 'top') {
      document = Object.freeze({
        schema: 'apc-browser-kernel-proxy-document-event.v1',
        leaseId: this.#leaseId,
        proxySequence: this.#nextProxySequence++,
        documentGeneration: receipt.documentGeneration,
        originSha256: candidate.destinationOriginSha256,
        originHmacSha256: egress.originHmacSha256,
        pathHmacSha256: candidate.pathHmacSha256,
        ...(Object.hasOwn(receipt, 'documentMitigation')
          ? { documentMitigation: receipt.documentMitigation } : {}),
        observedAtMs: receipt.observedAtMs,
        // The transition permit is short-lived and already consumed. Keep the
        // settled document current for the bounded interactive MFA window;
        // any later action still needs a fresh command and one-use permit.
        expiresAtMs: receipt.observedAtMs + MAX_DOCUMENT_WITNESS_MS,
      });
      const documentKey = sha256(canonicalJson(document));
      this.#expectedDocuments.set(documentKey, document);
      try {
        await this.#observer.recordDocument(document);
      } finally {
        this.#expectedDocuments.delete(documentKey);
      }
      if (candidate.pageRole === 'main' && candidate.frameRole === 'top') {
        this.#currentTopDocument = Object.freeze({
          documentGeneration: receipt.documentGeneration,
          originSha256: candidate.destinationOriginSha256,
          originHmacSha256: document.originHmacSha256,
          pathHmacSha256: document.pathHmacSha256,
        });
        this.#documentLineage.set(receipt.documentGeneration, Object.freeze({
          documentGeneration: receipt.documentGeneration,
          ...(version === 2 ? { transportBindingHmacSha256: receipt.transportBindingHmacSha256 } : {}),
          ...(Object.hasOwn(document, 'documentMitigation')
            ? { documentMitigation: document.documentMitigation } : {}),
          originSha256: candidate.destinationOriginSha256,
          originHmacSha256: document.originHmacSha256,
          pathHmacSha256: document.pathHmacSha256,
          egressProxySequence: egress.proxySequence,
          documentProxySequence: document.proxySequence,
          credentialRootAttemptId: receipt.credentialRootAttemptId,
          authenticationCarrierForwarded: receipt.authenticationCarrierForwarded,
          protectedResourceHmacSha256: receipt.protectedResourceHmacSha256,
          carrierForwardingHmacSha256:
            receipt.authenticationCarrierForwardingHmacSha256,
          carrierContinuityHmacSha256:
            receipt.authenticationCarrierContinuityHmacSha256,
          observedAtMs: document.observedAtMs,
          expiresAtMs: document.expiresAtMs,
        }));
      }
    }
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-transition-record.v1',
      transitionId: candidate.transitionId,
      candidateSha256: active.candidateSha256,
      receiptHmacSha256: receipt.receiptHmacSha256,
      evidenceSha256: sha256(canonicalJson(evidence)),
      egressProxySequence: egress.proxySequence,
      documentProxySequence: document?.proxySequence ?? null,
      browserAuthority: false,
    });
  }

  carrierEffectBoundaryPort() {
    if (this.#closed) {
      fail(
        'browser_kernel_outer_network_closed',
        'carrier boundary port is unavailable after close',
      );
    }
    if (this.#carrierBoundaryPort !== null) return this.#carrierBoundaryPort;
    const port = Object.freeze({
      schema: 'apc-browser-kernel-outer-carrier-boundary-port.v1',
      browserAuthority: false,
    });
    OUTER_CARRIER_BOUNDARY_PORTS.set(port, Object.freeze({
      acquire: request => this.#acquireCarrierFence(request),
      recordArm: request => this.#recordCarrierArmQueued(request),
      release: request => this.#releaseCarrierFence(request),
      recover: request => this.#recoverCarrierFence(request),
      snapshot: () => this.#carrierFenceSnapshot(),
    }));
    this.#carrierBoundaryPort = port;
    return port;
  }

  #acquireCarrierFence(request) {
    const version = carrierSchemaVersion(
      request, 'apc-browser-kernel-outer-carrier-fence-request', 'outer carrier fence request',
    );
    const keys = [
      'schema', 'leaseId', 'flowId', 'effectTransactionId',
      'entryDocumentGeneration', 'entryProxySequence',
      'verificationStartProxySequence',
      'credentialOriginSha256', 'credentialDispatchAttemptId',
      'credentialDispatchProxySequence',
      'protectedResourceHmacSha256', 'upstreamStackHmacSha256',
      'noncandidateRequestHeadersHmacSha256', 'ambientCarrierSetHmacSha256',
      'candidateCarrierSetHmacSha256', 'strippedRequestHeadersHmacSha256',
      'presentRequestHeadersHmacSha256', 'expiresAtMs', 'browserAuthority',
    ];
    if (version === 2) keys.splice(keys.indexOf('browserAuthority'), 0, 'transportBindingHmacSha256');
    exact(request, keys, 'outer carrier fence request');
    if (this.#closed || this.#observer === null
      || request.schema !== `apc-browser-kernel-outer-carrier-fence-request.v${version}`
      || request.leaseId !== this.#leaseId || request.browserAuthority !== false) {
      fail('browser_kernel_outer_network_carrier_fence_invalid', 'carrier fence is unavailable');
    }
    identity(request.flowId, 'flowId');
    identity(request.effectTransactionId, 'effectTransactionId');
    identity(request.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
    digest(request.credentialOriginSha256, 'credentialOriginSha256');
    integer(request.entryDocumentGeneration, 'entryDocumentGeneration', 1);
    integer(request.entryProxySequence, 'entryProxySequence');
    integer(request.verificationStartProxySequence, 'verificationStartProxySequence');
    integer(request.credentialDispatchProxySequence, 'credentialDispatchProxySequence');
    integer(request.expiresAtMs, 'expiresAtMs', 1);
    for (const field of [
      'protectedResourceHmacSha256', 'upstreamStackHmacSha256',
      'noncandidateRequestHeadersHmacSha256', 'ambientCarrierSetHmacSha256',
      'candidateCarrierSetHmacSha256', 'strippedRequestHeadersHmacSha256',
      'presentRequestHeadersHmacSha256',
      ...(version === 2 ? ['transportBindingHmacSha256'] : []),
    ]) digest(request[field], field);
    const nowMs = this.#clock();
    const document = this.#documentLineage.get(request.entryDocumentGeneration);
    const credentialMatches = this.#credentialDispatches.filter(item => (
      item.attemptId === request.credentialDispatchAttemptId
        && item.proxySequence === request.credentialDispatchProxySequence
    ));
    if (this.#carrierFence !== null || this.#sealedCarrierFence !== null
      || this.#carrierPoisoned
      || this.#queuedReceiptOperations !== 0
      || this.#pendingAuthorization.size !== 0 || this.#outstanding.size !== 0
      || this.#expectedEgress.size !== 0 || this.#expectedDocuments.size !== 0
      || !document || this.#currentTopDocument?.documentGeneration
        !== request.entryDocumentGeneration
      || document.documentProxySequence !== request.entryProxySequence
      || document.protectedResourceHmacSha256 !== request.protectedResourceHmacSha256
      || version === 2 && document.transportBindingHmacSha256 !== request.transportBindingHmacSha256
      || version === 1 && Object.hasOwn(document, 'transportBindingHmacSha256')
      || document.credentialRootAttemptId !== request.credentialDispatchAttemptId
      || document.authenticationCarrierForwarded !== true
      || credentialMatches.length !== 1
      || credentialMatches[0]?.destinationOriginSha256 !== request.credentialOriginSha256
      || request.credentialDispatchProxySequence >= request.entryProxySequence
      || request.verificationStartProxySequence < request.entryProxySequence
      || document.expiresAtMs <= nowMs || request.expiresAtMs <= nowMs
      || request.expiresAtMs > document.expiresAtMs
      || this.#nextProxySequence !== request.verificationStartProxySequence + 1
      || request.candidateCarrierSetHmacSha256 === request.ambientCarrierSetHmacSha256
      || request.strippedRequestHeadersHmacSha256
        === request.presentRequestHeadersHmacSha256) {
      fail(
        'browser_kernel_outer_network_carrier_fence_invalid',
        'carrier fence is stale, ambiguous, or not contiguous',
      );
    }
    const reservationCore = Object.freeze({
      schema: `apc-browser-kernel-outer-carrier-sequence-reservation.v${version}`,
      leaseId: this.#leaseId,
      flowId: request.flowId,
      effectTransactionId: request.effectTransactionId,
      afterProxySequence: request.verificationStartProxySequence,
      firstProxySequence: request.verificationStartProxySequence + 1,
      secondProxySequence: request.verificationStartProxySequence + 2,
      freshEgressProxySequence: request.verificationStartProxySequence + 3,
      freshDocumentProxySequence: request.verificationStartProxySequence + 4,
      count: 4,
      expiresAtMs: request.expiresAtMs,
      oneUse: true,
      ...(version === 2 ? { transportBindingHmacSha256: request.transportBindingHmacSha256 } : {}),
      browserAuthority: false,
    });
    const reservation = Object.freeze({
      ...reservationCore,
      reservationHmacSha256: carrierHmac(this.#key, 'CARRIER-SEQUENCE-RESERVATION', version, reservationCore),
    });
    const fence = {
      request: Object.freeze({ ...request }), reservation, document,
      nextArmIndex: 0, phase: 'reserved_prebyte', bytesAccounted: 0,
    };
    OUTER_CARRIER_RESERVATIONS.set(reservation, fence);
    this.#carrierFence = fence;
    return reservation;
  }

  #recordCarrierArmQueued(request) {
    this.#queuedReceiptOperations += 1;
    const pending = this.#receiptChain.then(() => this.#recordCarrierArm(request));
    const tracked = pending.finally(() => { this.#queuedReceiptOperations -= 1; });
    this.#receiptChain = tracked.catch(() => undefined);
    return tracked;
  }

  async #recordCarrierArm(request) {
    exact(request, ['reservation', 'receipt'], 'outer carrier arm record request');
    const fence = this.#carrierFence;
    if (!fence || this.#carrierPoisoned
      || request.reservation !== fence.reservation
      || OUTER_CARRIER_RESERVATIONS.get(request.reservation) !== fence
      || fence.phase === 'poisoned') {
      fail('browser_kernel_outer_network_carrier_fence_invalid', 'carrier reservation is detached');
    }
    const receipt = validateCarrierReceipt(request.receipt, {
      leaseId: this.#leaseId, boundaryId: this.#boundaryId,
    });
    const expectedArm = CARRIER_ARMS[fence.nextArmIndex] ?? null;
    const expectedSequence = fence.nextArmIndex === 0
      ? fence.reservation.firstProxySequence
      : fence.nextArmIndex === 1
        ? fence.reservation.secondProxySequence
        : fence.reservation.freshEgressProxySequence;
    const expectedRequestHeaders = receipt.arm === 'candidate_stripped'
      ? fence.request.strippedRequestHeadersHmacSha256
      : receipt.arm === 'candidate_present'
        ? fence.request.presentRequestHeadersHmacSha256 : null;
    const version = carrierSchemaVersion(
      receipt, 'apc-browser-kernel-outer-carrier-arm-receipt', 'outer carrier arm receipt',
    );
    const expectedHmac = carrierHmac(
      this.#receiptKey, 'CARRIER-ARM-RECEIPT', version, carrierReceiptUnsigned(receipt),
    );
    const authentic = timingSafeEqual(
      Buffer.from(receipt.receiptHmacSha256, 'hex'), Buffer.from(expectedHmac, 'hex'),
    );
    const nowMs = this.#clock();
    const strippedStatusValid = receipt.arm === 'candidate_stripped'
      && [401, 403].includes(receipt.statusCode);
    const presentStatusValid = receipt.arm === 'candidate_present'
      && receipt.statusCode === 200 && receipt.renderableHtml === true;
    const freshStatusValid = receipt.arm === 'fresh_browser_read'
      && receipt.statusCode === 200 && receipt.renderableHtml === true;
    const freshDocumentValid = receipt.arm === 'fresh_browser_read'
      ? receipt.documentGeneration === fence.request.entryDocumentGeneration + 1
        && receipt.committedOriginSha256 === fence.document.originSha256
      : receipt.documentGeneration === null && receipt.committedOriginSha256 === null;
    if (!authentic || receipt.flowId !== fence.request.flowId
      || version !== carrierSchemaVersion(
        fence.request, 'apc-browser-kernel-outer-carrier-fence-request', 'outer carrier fence request',
      )
      || version === 2 && receipt.transportBindingHmacSha256
        !== fence.request.transportBindingHmacSha256
      || receipt.documentMitigation === 'challenge'
      || receipt.arm === 'fresh_browser_read'
        && (!Object.hasOwn(receipt, 'documentMitigation') || receipt.documentMitigation !== null)
      || receipt.effectTransactionId !== fence.request.effectTransactionId
      || receipt.outerAttestationSha256 !== this.#outerAttestationSha256
      || receipt.arm !== expectedArm || receipt.proxySequence !== expectedSequence
      || this.#nextProxySequence !== expectedSequence
      || receipt.protectedResourceHmacSha256
        !== fence.request.protectedResourceHmacSha256
      || expectedRequestHeaders !== null
        && receipt.requestHeadersHmacSha256 !== expectedRequestHeaders
      || receipt.noncandidateRequestHeadersHmacSha256
        !== fence.request.noncandidateRequestHeadersHmacSha256
      || receipt.ambientCarrierSetHmacSha256
        !== fence.request.ambientCarrierSetHmacSha256
      || receipt.candidateCarrierSetHmacSha256
        !== fence.request.candidateCarrierSetHmacSha256
      || receipt.candidateCarriersIncluded
        !== (receipt.arm !== 'candidate_stripped')
      || receipt.upstreamStackHmacSha256 !== fence.request.upstreamStackHmacSha256
      || !strippedStatusValid && !presentStatusValid && !freshStatusValid
      || !freshDocumentValid
      || receipt.redirected || receipt.responseSetCookiePresent
      || receipt.observedAtMs > nowMs || receipt.expiresAtMs <= nowMs
      || receipt.expiresAtMs > fence.request.expiresAtMs) {
      fence.phase = 'poisoned';
      fail('browser_kernel_outer_network_carrier_receipt_invalid', 'carrier receipt drifted or expired');
    }
    const wireBytes = receipt.bytesSent + receipt.bytesReceived;
    if (this.#totalWireBytes + wireBytes > MAX_WIRE_BYTES) {
      fence.phase = 'poisoned';
      fail('browser_kernel_outer_network_budget_exceeded', 'outer wire budget is exhausted');
    }
    fence.phase = `${receipt.arm}_publishing`;
    fence.nextArmIndex += 1;
    fence.bytesAccounted += wireBytes;
    this.#totalWireBytes += wireBytes;
    this.#nextProxySequence += receipt.arm === 'fresh_browser_read' ? 2 : 1;
    const responseClass = receipt.arm === 'candidate_stripped'
      ? 'authentication_challenge_401_403'
      : receipt.arm === 'candidate_present'
        ? 'renderable_application_200' : 'fresh_same_context_authenticated_read';
    const evidence = Object.freeze({
      schema: `apc-browser-kernel-outer-carrier-arm-evidence.v${version}`,
      leaseId: this.#leaseId,
      boundaryId: this.#boundaryId,
      flowId: receipt.flowId,
      effectTransactionId: receipt.effectTransactionId,
      ...(version === 2 ? { transportBindingHmacSha256: receipt.transportBindingHmacSha256 } : {}),
      arm: receipt.arm,
      proxySequence: receipt.proxySequence,
      journalAttemptId: receipt.journalAttemptId,
      journalIntentSha256: receipt.journalIntentSha256,
      permitSha256: receipt.permitSha256,
      dispatchSha256: receipt.dispatchSha256,
      protectedResourceHmacSha256: receipt.protectedResourceHmacSha256,
      requestHeadersHmacSha256: receipt.requestHeadersHmacSha256,
      upstreamStackHmacSha256: receipt.upstreamStackHmacSha256,
      responseClass,
      statusCode: receipt.statusCode,
      bytesSent: receipt.bytesSent,
      bytesReceived: receipt.bytesReceived,
      responseEvidenceHmacSha256: receipt.responseEvidenceHmacSha256,
      receiptHmacSha256: receipt.receiptHmacSha256,
      observedAtMs: receipt.observedAtMs,
      browserAuthority: false,
    });
    try {
      const persisted = this.#evidenceSink(evidence);
      if (persisted && typeof persisted.then === 'function' || persisted !== true) {
        fail(
          'browser_kernel_outer_network_evidence_not_durable',
          'outer carrier evidence was not durably accepted',
        );
      }
      const egress = Object.freeze({
        schema: 'apc-browser-kernel-proxy-egress-event.v1',
        leaseId: this.#leaseId,
        proxySequence: receipt.proxySequence,
        // Carrier probes are independently journal-authorized reads but are
        // not Browser Kernel interaction-atomic actions. Their exact journal
        // attempt remains in carrier evidence; the witness-ledger egress join
        // therefore correctly receives a null interaction attempt here.
        attemptId: null,
        method: 'GET',
        originSha256: fence.document.originSha256,
        originHmacSha256: this.#currentTopDocument.originHmacSha256,
        pathHmacSha256: fence.document.pathHmacSha256,
        requestHmacSha256: receipt.receiptHmacSha256,
        wireBytes,
        topLevelCommit: receipt.arm === 'fresh_browser_read',
        redirect: false,
        openSockets: 0,
        observedAtMs: receipt.observedAtMs,
      });
      const egressKey = sha256(canonicalJson(egress));
      this.#expectedEgress.set(egressKey, egress);
      try { await this.#observer.recordEgress(egress); } finally {
        this.#expectedEgress.delete(egressKey);
      }
      if (receipt.arm === 'fresh_browser_read') {
        const freshCarrierDerivation = Object.freeze({
          ...(version === 2 ? { transportBindingHmacSha256: receipt.transportBindingHmacSha256 } : {}),
          receiptHmacSha256: receipt.receiptHmacSha256,
          responseEvidenceHmacSha256: receipt.responseEvidenceHmacSha256,
          freshRequestHeadersHmacSha256: receipt.requestHeadersHmacSha256,
          presentRequestHeadersHmacSha256:
            fence.request.presentRequestHeadersHmacSha256,
          candidateCarrierSetHmacSha256:
            fence.request.candidateCarrierSetHmacSha256,
          freshEgressProxySequence: fence.reservation.freshEgressProxySequence,
          freshDocumentProxySequence: fence.reservation.freshDocumentProxySequence,
        });
        const carrierForwardingHmacSha256 = hmac(
          this.#key, 'FRESH-CARRIER-FORWARDING', freshCarrierDerivation,
        );
        const carrierContinuityHmacSha256 = hmac(
          this.#key, 'FRESH-CARRIER-CONTINUITY', {
            ...freshCarrierDerivation,
            carrierForwardingHmacSha256,
          },
        );
        const document = Object.freeze({
          schema: 'apc-browser-kernel-proxy-document-event.v1',
          leaseId: this.#leaseId,
          proxySequence: fence.reservation.freshDocumentProxySequence,
          documentGeneration: receipt.documentGeneration,
          originSha256: fence.document.originSha256,
          originHmacSha256: this.#currentTopDocument.originHmacSha256,
          pathHmacSha256: fence.document.pathHmacSha256,
          ...(Object.hasOwn(receipt, 'documentMitigation')
            ? { documentMitigation: receipt.documentMitigation } : {}),
          observedAtMs: receipt.observedAtMs,
          expiresAtMs: fence.request.expiresAtMs,
        });
        const documentKey = sha256(canonicalJson(document));
        this.#expectedDocuments.set(documentKey, document);
        try { await this.#observer.recordDocument(document); } finally {
          this.#expectedDocuments.delete(documentKey);
        }
        this.#currentTopDocument = Object.freeze({
          documentGeneration: receipt.documentGeneration,
          originSha256: document.originSha256,
          originHmacSha256: document.originHmacSha256,
          pathHmacSha256: document.pathHmacSha256,
          entryProxySequence: document.proxySequence,
          protectedResourceHmacSha256: receipt.protectedResourceHmacSha256,
        });
        this.#documentLineage.set(receipt.documentGeneration, Object.freeze({
          documentGeneration: receipt.documentGeneration,
          documentMitigation: document.documentMitigation,
          ...(version === 2 ? { transportBindingHmacSha256: receipt.transportBindingHmacSha256 } : {}),
          originSha256: document.originSha256,
          originHmacSha256: document.originHmacSha256,
          pathHmacSha256: document.pathHmacSha256,
          egressProxySequence: receipt.proxySequence,
          documentProxySequence: document.proxySequence,
          credentialRootAttemptId: fence.request.credentialDispatchAttemptId,
          authenticationCarrierForwarded: true,
          protectedResourceHmacSha256: receipt.protectedResourceHmacSha256,
          carrierForwardingHmacSha256,
          carrierContinuityHmacSha256,
          observedAtMs: receipt.observedAtMs,
          expiresAtMs: document.expiresAtMs,
        }));
      }
    } catch (error) {
      fence.phase = 'poisoned';
      throw error;
    }
    if (fence.nextArmIndex === 1) {
      fence.phase = 'awaiting_candidate_present';
    } else if (fence.nextArmIndex === 2) {
      fence.phase = 'awaiting_fresh_browser_read';
    } else {
      // The exclusive counterfactual interval ends once the source has
      // authenticated the fresh top-document response and document commit.
      // Keep the immutable transcript sealed and one-use for final attestation,
      // while ordinary APC-authorized descendants may load.
      fence.phase = 'sealed_pending_consume';
      this.#carrierFence = null;
      this.#sealedCarrierFence = fence;
    }
    return Object.freeze({
      schema: `apc-browser-kernel-outer-carrier-arm-record.v${version}`,
      leaseId: this.#leaseId,
      flowId: receipt.flowId,
      effectTransactionId: receipt.effectTransactionId,
      ...(version === 2 ? { transportBindingHmacSha256: receipt.transportBindingHmacSha256 } : {}),
      arm: receipt.arm,
      journalAttemptId: receipt.journalAttemptId,
      proxySequence: receipt.proxySequence,
      documentProxySequence: receipt.arm === 'fresh_browser_read'
        ? fence.reservation.freshDocumentProxySequence : null,
      responseClass,
      statusCode: receipt.statusCode,
      freshRequestHeadersHmacSha256: receipt.arm === 'fresh_browser_read'
        ? receipt.requestHeadersHmacSha256 : null,
      responseEvidenceHmacSha256: receipt.responseEvidenceHmacSha256,
      receiptHmacSha256: receipt.receiptHmacSha256,
      evidenceSha256: sha256(canonicalJson(evidence)),
      observedAtMs: receipt.observedAtMs,
      expiresAtMs: receipt.expiresAtMs,
      oneUse: true,
      browserAuthority: false,
    });
  }

  #releaseCarrierFence(request) {
    exact(request, ['reservation', 'status', 'browserAuthority'], 'outer carrier release');
    const fence = this.#sealedCarrierFence;
    if (!fence || this.#carrierPoisoned
      || request.reservation !== fence.reservation
      || OUTER_CARRIER_RESERVATIONS.get(request.reservation) !== fence
      || request.status !== 'verified' || request.browserAuthority !== false
      || fence.phase !== 'sealed_pending_consume'
      || fence.request.expiresAtMs <= this.#clock()
      || fence.nextArmIndex !== CARRIER_ARMS.length
      || this.#queuedReceiptOperations !== 0) {
      fail('browser_kernel_outer_network_carrier_release_invalid', 'carrier release is unproved');
    }
    OUTER_CARRIER_RESERVATIONS.delete(fence.reservation);
    this.#sealedCarrierFence = null;
    return true;
  }

  #recoverCarrierFence(request) {
    exact(request, [
      'reservation', 'status', 'bytesMayHaveLeft', 'pendingProbeCount',
      'browserAuthority',
    ], 'outer carrier recovery');
    const fence = this.#carrierFence ?? this.#sealedCarrierFence;
    if (!fence || request.reservation !== fence.reservation
      || OUTER_CARRIER_RESERVATIONS.get(request.reservation) !== fence
      || request.status !== 'unknown_outcome' || request.browserAuthority !== false
      || typeof request.bytesMayHaveLeft !== 'boolean') {
      fail('browser_kernel_outer_network_carrier_recovery_invalid', 'carrier recovery is detached');
    }
    integer(request.pendingProbeCount, 'pendingProbeCount');
    if (request.pendingProbeCount !== 0 || this.#queuedReceiptOperations !== 0) {
      fail('browser_kernel_outer_network_carrier_recovery_invalid', 'carrier probes remain pending');
    }
    if (!request.bytesMayHaveLeft && fence.nextArmIndex === 0
      && fence.phase === 'reserved_prebyte') {
      OUTER_CARRIER_RESERVATIONS.delete(fence.reservation);
      this.#carrierFence = null;
      return Object.freeze({ status: 'recovered_prebyte', teardownRequired: false });
    }
    OUTER_CARRIER_RESERVATIONS.delete(fence.reservation);
    this.#carrierFence = null;
    this.#sealedCarrierFence = null;
    this.#carrierPoisoned = true;
    return Object.freeze({ status: 'poisoned_unknown', teardownRequired: true });
  }

  #carrierFenceSnapshot() {
    const activeFence = this.#carrierFence;
    const fence = activeFence ?? this.#sealedCarrierFence;
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-carrier-fence-snapshot.v1',
      active: activeFence !== null,
      phase: fence?.phase ?? (this.#carrierPoisoned ? 'poisoned' : 'idle'),
      recordedArmCount: fence?.nextArmIndex ?? 0,
      bytesAccounted: fence?.bytesAccounted ?? 0,
      teardownRequired: this.#carrierPoisoned || fence?.phase === 'poisoned',
      browserAuthority: false,
    });
  }

  verifyProjectedEgress(event) {
    const key = sha256(canonicalJson(event));
    return this.#expectedEgress.has(key)
      && canonicalJson(this.#expectedEgress.get(key)) === canonicalJson(event);
  }

  verifyProjectedDocument(event) {
    const key = sha256(canonicalJson(event));
    return this.#expectedDocuments.has(key)
      && canonicalJson(this.#expectedDocuments.get(key)) === canonicalJson(event);
  }

  /**
   * Private APC-side source for credential-causal session evidence. It exposes
   * only keyed commitments and fixed counters to the witness ledger; raw
   * Cookie/Authorization/Set-Cookie fields never enter this boundary object.
   */
  sessionEvidenceSourcePort() {
    return Object.freeze({
      read: input => this.#readSessionEvidence(input),
    });
  }


  #readSessionEvidence(input) {
    exact(input, [
      'leaseId', 'targetOriginSha256', 'documentGeneration',
    ], 'session evidence source request');
    if (this.#closed || this.#carrierPoisoned || input.leaseId !== this.#leaseId) {
      fail('browser_kernel_outer_network_closed', 'session evidence source is unavailable');
    }
    digest(input.targetOriginSha256, 'targetOriginSha256');
    integer(input.documentGeneration, 'documentGeneration', 1);
    const document = this.#documentLineage.get(input.documentGeneration);
    if (!document || document.originSha256 !== input.targetOriginSha256
      || !Object.hasOwn(document, 'documentMitigation') || document.documentMitigation !== null
      || document.expiresAtMs <= this.#clock()) {
      fail(
        'browser_kernel_outer_network_not_current',
        'session evidence document is absent, stale, or on the wrong origin',
      );
    }
    const credentialDispatches = this.#credentialDispatches.filter(
      item => item.proxySequence <= document.egressProxySequence,
    );
    if (credentialDispatches.length !== 1) {
      fail(
        'browser_kernel_outer_network_not_current',
        'session evidence is not bound to exactly one credential dispatch',
      );
    }
    const credential = credentialDispatches[0];
    if (document.credentialRootAttemptId !== credential.attemptId) {
      fail(
        'browser_kernel_outer_network_not_current',
        'session evidence document carrier is detached from its credential dispatch',
      );
    }
    const establishments = this.#carrierEstablishments.filter(item => (
      item.credentialRootAttemptId === credential.attemptId
        && item.proxySequence >= credential.proxySequence
        && item.proxySequence <= document.egressProxySequence
    ));
    if (establishments.length < 1) {
      fail(
        'browser_kernel_outer_network_not_current',
        'session evidence has no post-credential carrier establishment',
      );
    }
    const establishment = establishments.at(-1);
    const version = Object.hasOwn(document, 'transportBindingHmacSha256') ? 2 : 1;
    const nativeBinding = version === 2 ? { transportBindingHmacSha256: document.transportBindingHmacSha256 } : {};
    if (version === 2) digest(document.transportBindingHmacSha256, 'transportBindingHmacSha256');
    const carrierEvidenceSha256 = carrierHmac(this.#key, 'SESSION-CARRIER', version, {
      ...nativeBinding,
      credentialDispatchAttemptId: credential.attemptId,
      credentialDispatchProxySequence: credential.proxySequence,
      credentialReceiptHmacSha256: credential.receiptHmacSha256,
      establishmentProxySequence: establishment.proxySequence,
      carrierEstablishmentHmacSha256:
        establishment.carrierEstablishmentHmacSha256,
      forwardingProxySequence: document.authenticationCarrierForwarded
        ? document.egressProxySequence : null,
      carrierForwardingHmacSha256: document.authenticationCarrierForwarded
        ? document.carrierForwardingHmacSha256 : null,
      carrierContinuityHmacSha256: document.authenticationCarrierForwarded
        ? document.carrierContinuityHmacSha256 : null,
    });
    const lineageEvidenceSha256 = carrierHmac(this.#key, 'SESSION-LINEAGE', version, {
      ...nativeBinding,
      credentialDispatchAttemptId: credential.attemptId,
      targetOriginSha256: input.targetOriginSha256,
      documentGeneration: document.documentGeneration,
      egressProxySequence: document.egressProxySequence,
      documentProxySequence: document.documentProxySequence,
    });
    return Object.freeze({
      schema: `apc-browser-kernel-outer-session-evidence-source.v${version}`,
      ...nativeBinding,
      leaseId: this.#leaseId,
      targetOriginSha256: input.targetOriginSha256,
      documentGeneration: document.documentGeneration,
      egressProxySequence: document.egressProxySequence,
      documentProxySequence: document.documentProxySequence,
      credentialDispatchAttemptId: credential.attemptId,
      credentialDispatchProxySequence: credential.proxySequence,
      authenticationCarrierEstablished: true,
      authenticationCarrierForwarded: document.authenticationCarrierForwarded,
      carrierEvidenceSha256,
      lineageEvidenceSha256,
      protectedResourceHmacSha256: document.protectedResourceHmacSha256,
      observedAtMs: document.observedAtMs,
      expiresAtMs: document.expiresAtMs,
      browserAuthority: false,
    });
  }

  snapshot() {
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-network-snapshot.v1',
      leaseId: this.#leaseId,
      boundaryId: this.#boundaryId,
      transitionCount: this.#nextCandidateSequence,
      completedTransitionCount: this.#lastBoundarySequence + 1,
      outstandingTransitionCount: this.#outstanding.size,
      wireBytes: this.#totalWireBytes,
      open: !this.#closed,
      browserAuthority: false,
    });
  }

  close() {
    if (this.#closed) return;
    if (this.#carrierFence !== null) {
      OUTER_CARRIER_RESERVATIONS.delete(this.#carrierFence.reservation);
      this.#carrierFence = null;
    }
    if (this.#sealedCarrierFence !== null) {
      OUTER_CARRIER_RESERVATIONS.delete(this.#sealedCarrierFence.reservation);
      this.#sealedCarrierFence = null;
    }
    if (this.#carrierBoundaryPort !== null) {
      OUTER_CARRIER_BOUNDARY_PORTS.delete(this.#carrierBoundaryPort);
    }
    this.#key.fill(0);
    this.#receiptKey.fill(0);
    this.#outstanding.clear();
    this.#completed.clear();
    this.#credentialDispatches.length = 0;
    this.#credentialRootAttemptId = null;
    this.#carrierEstablishments.length = 0;
    this.#documentLineage.clear();
    this.#pendingAuthorization.clear();
    this.#expectedEgress.clear();
    this.#expectedDocuments.clear();
    this.#currentTopDocument = null;
    this.#carrierPoisoned = false;
    this.#carrierBoundaryPort = null;
    this.#observer = null;
    this.#closed = true;
  }
}

export function isBrowserKernelOuterCarrierBoundaryPort(value) {
  return OUTER_CARRIER_BOUNDARY_PORTS.has(value);
}

export function browserKernelOuterCarrierBoundaryPortMethods(value) {
  const current = () => {
    const methods = OUTER_CARRIER_BOUNDARY_PORTS.get(value);
    if (!methods) {
      fail(
        'browser_kernel_outer_network_carrier_port_invalid',
        'carrier boundary port is not owned by a live boundary',
      );
    }
    return methods;
  };
  current();
  return Object.freeze({
    acquire: request => current().acquire(request),
    recordArm: request => current().recordArm(request),
    release: request => current().release(request),
    recover: request => current().recover(request),
    snapshot: () => current().snapshot(),
  });
}

export function browserKernelOuterNetworkBoundaryVersion() {
  return 'p1-browser-kernel-outer-network-boundary-v1';
}
