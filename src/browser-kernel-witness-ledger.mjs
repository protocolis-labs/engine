import { createHmac } from 'node:crypto';

import { BROWSER_KERNEL_OBSERVATION_SCHEMA } from './browser-kernel-protocol.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
// OPTIONS admits CORS preflights: bodyless, effect-free browser-issued
// requests that precede any cross-origin action with custom headers. The
// actual effect request carries its own transition and authorization.
const METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS']);
const MAX_OBSERVATION_DOCUMENT_BINDINGS = 4_096;
const ACTION_TO_DISPATCH = new Map([
  ['credential', 'credential'],
  ['factor', 'factor'],
  ['factor_selection', 'nonsecret'],
  ['read', 'nonsecret'],
  ['application', 'nonsecret'],
]);

export class BrowserKernelWitnessLedgerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelWitnessLedgerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelWitnessLedgerError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_witness_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_witness_shape_invalid', `${field} is not SHA-256`);
  }
  return value;
}

function sessionVersion(value, prefix) {
  if (value?.schema === `${prefix}.v1` && !Object.hasOwn(value, 'transportBindingHmacSha256')) return 1;
  if (value?.schema === `${prefix}.v2`) {
    digest(value.transportBindingHmacSha256, 'transportBindingHmacSha256');
    return 2;
  }
  fail('browser_kernel_witness_shape_invalid', 'session evidence version or transport binding is invalid');
}

function sessionSnapshot(value) {
  return snapshotBrowserKernelPlainData(value, { fail, code: 'browser_kernel_witness_shape_invalid', field: 'session evidence' });
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_witness_shape_invalid', `${field} is not a UUID`);
  }
  return value;
}

function integer(value, field, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    fail('browser_kernel_witness_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function verified(result, field) {
  if (result && typeof result.then === 'function' || result !== true) {
    fail('browser_kernel_witness_unverified', `${field} was not synchronously authenticated`);
  }
}

function uncertaintyFor(actionClass) {
  return actionClass === 'credential'
    ? 'secret_dispatch_uncertain'
    : ['factor_selection', 'factor'].includes(actionClass)
      ? 'factor_dispatch_uncertain'
      : 'nonsecret_dispatch_uncertain';
}

/**
 * APC-owned evidence join between an outer egress observer and the private
 * Browser Kernel. The browser-facing runtime port cannot record traffic,
 * documents, or settlements. Those arrive only through observerPort after
 * independent authentication by the containment/proxy boundary.
 */
export class BrowserKernelWitnessLedger {
  #active = null;
  #clock;
  #commitKey;
  #completed = new Map();
  #counters;
  #destroyed = false;
  #lastProxySequence = -1;
  #latestDocument = null;
  #leaseId;
  #observationDocumentBindings = new Map();
  #seenObservationDocumentBindings = new Set();
  #issuedDispatchWitnesses = new Set();
  #issuedZeroEgressWitnesses = new Set();
  #sessionEvidenceChallenges = new Map();
  #issuedSessionEvidenceReceipts = new Set();
  #sessionEvidenceVerificationBindings = new Set();
  #outerBoundaryAttestationSha256;
  #proxyAttestationSha256;
  #sandboxAttestationSha256;
  #settleAtomic;
  #readSessionEvidenceSource;
  #verifyAtomicSettlementEvent;
  #verifyDocumentEvent;
  #verifyEgressEvent;

  constructor({
    leaseId,
    commitmentKey,
    attestations,
    resourceSnapshot,
    verifyDocumentEvent,
    verifyEgressEvent,
    settleAtomic,
    verifyAtomicSettlementEvent,
    readSessionEvidenceSource = null,
    clock = Date.now,
  } = {}) {
    if (typeof leaseId !== 'string' || !UUID.test(leaseId)
      || !Buffer.isBuffer(commitmentKey) || commitmentKey.length !== 32
      || typeof verifyDocumentEvent !== 'function'
      || typeof verifyEgressEvent !== 'function'
      || typeof settleAtomic !== 'function'
      || typeof verifyAtomicSettlementEvent !== 'function'
      || readSessionEvidenceSource !== null
        && typeof readSessionEvidenceSource !== 'function'
      || typeof clock !== 'function') {
      fail('browser_kernel_witness_configuration_invalid', 'witness ledger configuration is invalid');
    }
    exact(attestations, [
      'sandboxAttestationSha256', 'outerBoundaryAttestationSha256', 'proxyAttestationSha256',
    ], 'attestations');
    exact(resourceSnapshot, ['rssBytes', 'pids', 'profileBytes'], 'resourceSnapshot');
    this.#leaseId = leaseId;
    this.#commitKey = Buffer.from(commitmentKey);
    this.#sandboxAttestationSha256 = digest(attestations.sandboxAttestationSha256, 'sandbox attestation');
    this.#outerBoundaryAttestationSha256 = digest(attestations.outerBoundaryAttestationSha256, 'outer attestation');
    this.#proxyAttestationSha256 = digest(attestations.proxyAttestationSha256, 'proxy attestation');
    this.#verifyDocumentEvent = verifyDocumentEvent;
    this.#verifyEgressEvent = verifyEgressEvent;
    this.#settleAtomic = settleAtomic;
    this.#verifyAtomicSettlementEvent = verifyAtomicSettlementEvent;
    this.#readSessionEvidenceSource = readSessionEvidenceSource;
    this.#clock = clock;
    this.#counters = {
      pendingRequestCount: 0,
      egressRequests: 0,
      wireBytes: 0,
      topLevelCommits: 0,
      redirects: 0,
      openSockets: 0,
      credentialDispatches: 0,
      factorDispatches: 0,
      applicationMutations: 0,
      rssBytes: integer(resourceSnapshot.rssBytes, 'rssBytes'),
      pids: integer(resourceSnapshot.pids, 'pids'),
      profileBytes: integer(resourceSnapshot.profileBytes, 'profileBytes'),
    };
  }

  #assertLive() {
    if (this.#destroyed) {
      fail('browser_kernel_witness_destroyed', 'witness ledger is destroyed');
    }
  }

  #commit(label, ...values) {
    this.#assertLive();
    return createHmac('sha256', this.#commitKey)
      .update(`APC-BROWSER-KERNEL-${label}-V1\0${values.join('\0')}`)
      .digest('hex');
  }

  #sessionCommit(version, label, ...values) {
    if (version === 1) return this.#commit(label, ...values);
    this.#assertLive();
    return createHmac('sha256', this.#commitKey)
      .update(`APC-BROWSER-KERNEL-${label}-V2\0${values.join('\0')}`).digest('hex');
  }

  runtimePort() {
    this.#assertLive();
    return Object.freeze({
      beginAtomic: input => this.beginAtomic(input),
      checkpointAtomic: input => this.checkpointAtomic(input),
      finishAtomic: input => this.finishAtomic(input),
      snapshot: () => this.snapshot(),
    });
  }

  observerPort() {
    this.#assertLive();
    return Object.freeze({
      recordEgress: event => this.recordEgress(event),
      recordDocument: event => this.recordDocument(event),
    });
  }

  #witnessFingerprint(kind, witness) {
    return this.#commit(`ISSUED-${kind}`, JSON.stringify(witness));
  }

  verifyDocumentWitness(witness) {
    this.#assertLive();
    const document = this.#latestDocument;
    if (!document || !witness || typeof witness !== 'object' || Array.isArray(witness)) return false;
    try {
      exact(witness, [
        'schema', 'leaseId', 'requestId', 'requestSequence', 'sourceSequence',
        'observationId', 'documentGeneration', 'reportedOriginSha256',
        'originHmacSha256', 'pathHmacSha256', 'sandboxAttestationSha256',
        'outerBoundaryAttestationSha256', 'proxyAttestationSha256', 'proxySequence',
        'browserSandboxEnabled', 'outerBoundaryActive', 'egressProxyActive',
        'trustedCounters', 'observedAtMs', 'expiresAtMs', 'browserAuthority',
      ], 'document witness');
      return witness.schema === 'apc-browser-kernel-document-witness.v1'
        && witness.leaseId === this.#leaseId
        && witness.documentGeneration === document.documentGeneration
        && witness.reportedOriginSha256 === document.originSha256
        && witness.originHmacSha256 === document.originHmacSha256
        && witness.pathHmacSha256 === document.pathHmacSha256
        && witness.sandboxAttestationSha256 === this.#sandboxAttestationSha256
        && witness.outerBoundaryAttestationSha256 === this.#outerBoundaryAttestationSha256
        && witness.proxyAttestationSha256 === this.#proxyAttestationSha256
        && witness.proxySequence === document.proxySequence
        && witness.observedAtMs === document.observedAtMs
        && witness.expiresAtMs === document.expiresAtMs
        && witness.expiresAtMs > this.#clock()
        && witness.browserSandboxEnabled === true
        && witness.outerBoundaryActive === true
        && witness.egressProxyActive === true
        && witness.browserAuthority === false
        && JSON.stringify(witness.trustedCounters) === JSON.stringify({
          egressRequests: this.#counters.egressRequests,
          wireBytes: this.#counters.wireBytes,
          topLevelCommits: this.#counters.topLevelCommits,
          redirects: this.#counters.redirects,
          openSockets: this.#counters.openSockets,
          credentialDispatches: this.#counters.credentialDispatches,
          factorDispatches: this.#counters.factorDispatches,
          applicationMutations: this.#counters.applicationMutations,
          rssBytes: this.#counters.rssBytes,
          pids: this.#counters.pids,
          profileBytes: this.#counters.profileBytes,
        });
    } catch {
      return false;
    }
  }

  verifyDispatchWitness(witness) {
    this.#assertLive();
    const fingerprint = this.#witnessFingerprint('DISPATCH', witness);
    if (!this.#issuedDispatchWitnesses.delete(fingerprint)) return false;
    return true;
  }

  verifyZeroEgressWitness(witness) {
    this.#assertLive();
    const fingerprint = this.#witnessFingerprint('ZERO-EGRESS', witness);
    if (!this.#issuedZeroEgressWitnesses.delete(fingerprint)) return false;
    return true;
  }

  verifySessionEvidenceReceipt(receipt) {
    this.#assertLive();
    const original = receipt;
    let fingerprint;
    let version;
    try {
      receipt = sessionSnapshot(receipt);
      version = sessionVersion(receipt, 'apc-browser-kernel-session-evidence-receipt');
      exact(receipt, [
        'schema', 'leaseId', 'evidenceClass', 'targetOriginSha256',
        'verificationPermitSha256', 'freshnessNonceSha256',
        'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
        'freshObservationSha256', 'freshDocumentGeneration',
        'freshEgressProxySequence', 'freshDocumentProxySequence',
        'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
        'protectedResourceHmacSha256', 'carrierEvidenceSha256',
        'lineageEvidenceSha256', 'observedAtMs', 'expiresAtMs',
        'browserAuthority', 'evidenceSha256',
        ...(version === 2 ? ['transportBindingHmacSha256'] : []),
      ], 'session evidence receipt');
      fingerprint = version === 1 ? this.#witnessFingerprint('SESSION-EVIDENCE', original)
        : this.#sessionCommit(version, 'ISSUED-SESSION-EVIDENCE', JSON.stringify(receipt));
    } catch {
      return false;
    }
    if (!this.#issuedSessionEvidenceReceipts.delete(fingerprint)) return false;
    try {
      for (const field of [
        'targetOriginSha256', 'verificationPermitSha256', 'freshnessNonceSha256',
        'entryObservationSha256', 'freshObservationSha256',
        'protectedResourceHmacSha256', 'carrierEvidenceSha256',
        'lineageEvidenceSha256', 'evidenceSha256',
      ]) digest(receipt[field], field);
      identity(receipt.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
      for (const field of [
        'entryDocumentGeneration', 'entryProxySequence', 'freshDocumentGeneration',
        'freshEgressProxySequence', 'freshDocumentProxySequence',
        'credentialDispatchProxySequence', 'observedAtMs',
        'expiresAtMs',
      ]) integer(receipt[field], field, field.includes('DocumentGeneration') ? 1 : 0);
      return receipt.schema === `apc-browser-kernel-session-evidence-receipt.v${version}`
        && receipt.leaseId === this.#leaseId
        && receipt.evidenceClass === 'credential_causal_fresh_session'
        && receipt.browserAuthority === false
        && receipt.entryDocumentGeneration < receipt.freshDocumentGeneration
        && receipt.credentialDispatchProxySequence < receipt.entryProxySequence
        && receipt.entryProxySequence < receipt.freshEgressProxySequence
        && receipt.freshDocumentProxySequence
          === receipt.freshEgressProxySequence + 1
        && receipt.observedAtMs <= this.#clock()
        && receipt.expiresAtMs > this.#clock();
    } catch {
      return false;
    }
  }

  #sessionSource({ targetOriginSha256, documentGeneration }) {
    if (this.#readSessionEvidenceSource === null) {
      fail(
        'browser_kernel_witness_session_evidence_unavailable',
        'outer session evidence source is unavailable',
      );
    }
    const source = sessionSnapshot(this.#readSessionEvidenceSource(Object.freeze({
      leaseId: this.#leaseId,
      targetOriginSha256,
      documentGeneration,
    })));
    const version = sessionVersion(source, 'apc-browser-kernel-outer-session-evidence-source');
    exact(source, [
      'schema', 'leaseId', 'targetOriginSha256', 'documentGeneration',
      'egressProxySequence', 'documentProxySequence',
      'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
      'authenticationCarrierEstablished',
      'authenticationCarrierForwarded', 'carrierEvidenceSha256',
      'lineageEvidenceSha256', 'protectedResourceHmacSha256',
      'observedAtMs', 'expiresAtMs',
      'browserAuthority',
      ...(version === 2 ? ['transportBindingHmacSha256'] : []),
    ], 'outer session evidence source');
    if (source.schema !== `apc-browser-kernel-outer-session-evidence-source.v${version}`
      || source.leaseId !== this.#leaseId
      || source.targetOriginSha256 !== targetOriginSha256
      || source.documentGeneration !== documentGeneration
      || source.authenticationCarrierEstablished !== true
      || typeof source.authenticationCarrierForwarded !== 'boolean'
      || source.browserAuthority !== false
      || source.observedAtMs > this.#clock()
      || source.expiresAtMs <= this.#clock()) {
      fail(
        'browser_kernel_witness_session_evidence_invalid',
        'outer session evidence source is stale or contradictory',
      );
    }
    for (const field of [
      'targetOriginSha256', 'carrierEvidenceSha256', 'lineageEvidenceSha256',
      'protectedResourceHmacSha256',
    ]) digest(source[field], field);
    identity(source.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
    for (const field of [
      'documentGeneration', 'egressProxySequence', 'documentProxySequence',
      'credentialDispatchProxySequence', 'observedAtMs', 'expiresAtMs',
    ]) integer(source[field], field, field === 'documentGeneration' ? 1 : 0);
    if (source.egressProxySequence >= source.documentProxySequence
      || source.credentialDispatchProxySequence >= source.documentProxySequence) {
      fail(
        'browser_kernel_witness_session_evidence_invalid',
        'outer session evidence source lineage is contradictory',
      );
    }
    return Object.freeze({ ...source });
  }

  beginSessionEvidenceChallenge(input) {
    this.#assertLive();
    exact(input, [
      'leaseId', 'targetOriginSha256', 'entryObservationSha256',
      'verificationPermitSha256', 'freshnessNonceSha256', 'expiresAtMs',
    ], 'session evidence challenge input');
    if (input.leaseId !== this.#leaseId) {
      fail('browser_kernel_witness_session_evidence_invalid', 'session evidence lease is detached');
    }
    for (const field of [
      'targetOriginSha256', 'entryObservationSha256',
      'verificationPermitSha256', 'freshnessNonceSha256',
    ]) digest(input[field], field);
    integer(input.expiresAtMs, 'expiresAtMs', 1);
    const issuedAtMs = integer(this.#clock(), 'trusted time');
    if (input.expiresAtMs <= issuedAtMs || input.expiresAtMs > issuedAtMs + 60_000) {
      fail(
        'browser_kernel_witness_session_evidence_invalid',
        'session evidence challenge deadline is stale or unbounded',
      );
    }
    const observationBinding = this.#observationDocumentBindings
      .get(input.entryObservationSha256);
    if (!observationBinding) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'session evidence entry observation is absent or already consumed',
      );
    }
    // Consume before consulting current outer state. A raced, detached, or
    // wrong-origin begin can never turn this observation back into authority.
    this.#observationDocumentBindings.delete(input.entryObservationSha256);
    const document = this.#latestDocument;
    if (!document || document.originSha256 !== input.targetOriginSha256
      || document.expiresAtMs <= issuedAtMs
      || observationBinding.originSha256 !== input.targetOriginSha256
      || observationBinding.documentGeneration !== document.documentGeneration
      || observationBinding.proxySequence !== document.proxySequence
      || observationBinding.expiresAtMs !== document.expiresAtMs) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'session evidence entry observation and document are absent, stale, raced, or detached',
      );
    }
    const source = this.#sessionSource({
      targetOriginSha256: input.targetOriginSha256,
      documentGeneration: document.documentGeneration,
    });
    if (source.documentProxySequence !== document.proxySequence) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'session evidence entry document is not the current witnessed document',
      );
    }
    const verificationBindingSha256 = this.#commit(
      'SESSION-EVIDENCE-VERIFICATION-BINDING',
      input.verificationPermitSha256,
      input.freshnessNonceSha256,
    );
    // Expired challenges are no longer useful, but their permit+nonce binding
    // remains retained so expiry cannot turn verification authority reusable.
    for (const [challengeSha256, retained] of this.#sessionEvidenceChallenges) {
      if (retained.challenge.expiresAtMs <= issuedAtMs) {
        this.#sessionEvidenceChallenges.delete(challengeSha256);
      }
    }
    if (this.#sessionEvidenceVerificationBindings.has(verificationBindingSha256)
      || this.#sessionEvidenceChallenges.size >= 32) {
      fail(
        'browser_kernel_witness_session_evidence_replayed',
        'session evidence verification authority is replayed or capacity is exhausted',
      );
    }
    const expiresAtMs = Math.min(input.expiresAtMs, source.expiresAtMs);
    const version = sessionVersion(source, 'apc-browser-kernel-outer-session-evidence-source');
    const unsigned = Object.freeze({
      schema: `apc-browser-kernel-session-evidence-challenge.v${version}`,
      ...(version === 2 ? { transportBindingHmacSha256: source.transportBindingHmacSha256 } : {}),
      leaseId: this.#leaseId,
      targetOriginSha256: input.targetOriginSha256,
      entryObservationSha256: input.entryObservationSha256,
      entryDocumentGeneration: document.documentGeneration,
      entryProxySequence: document.proxySequence,
      verificationPermitSha256: input.verificationPermitSha256,
      freshnessNonceSha256: input.freshnessNonceSha256,
      issuedAtMs,
      expiresAtMs,
      oneUse: true,
      browserAuthority: false,
    });
    const challengeSha256 = this.#sessionCommit(version, 'SESSION-EVIDENCE-CHALLENGE', JSON.stringify(unsigned));
    const challenge = Object.freeze({ ...unsigned, challengeSha256 });
    this.#sessionEvidenceVerificationBindings.add(verificationBindingSha256);
    this.#sessionEvidenceChallenges.set(challengeSha256, Object.freeze({
      challenge,
      verificationBindingSha256,
      credentialDispatchAttemptId: source.credentialDispatchAttemptId,
      credentialDispatchProxySequence: source.credentialDispatchProxySequence,
      entryCarrierEvidenceSha256: source.carrierEvidenceSha256,
      entryLineageEvidenceSha256: source.lineageEvidenceSha256,
      protectedResourceHmacSha256: source.protectedResourceHmacSha256,
    }));
    return challenge;
  }

  completeSessionEvidenceChallenge(input) {
    this.#assertLive();
    exact(input, [
      'leaseId', 'challengeSha256', 'freshObservationSha256',
      'freshDocumentGeneration',
    ], 'session evidence completion input');
    if (input.leaseId !== this.#leaseId) {
      fail('browser_kernel_witness_session_evidence_invalid', 'session evidence lease is detached');
    }
    digest(input.challengeSha256, 'challengeSha256');
    digest(input.freshObservationSha256, 'freshObservationSha256');
    integer(input.freshDocumentGeneration, 'freshDocumentGeneration', 1);
    const retained = this.#sessionEvidenceChallenges.get(input.challengeSha256);
    if (!retained) {
      fail(
        'browser_kernel_witness_session_evidence_replayed',
        'session evidence challenge is absent or already consumed',
      );
    }
    // Consume before consulting fresh evidence. A stale, contradictory, or
    // failing fresh read can never turn into a reusable verification grant.
    this.#sessionEvidenceChallenges.delete(input.challengeSha256);
    const challenge = retained.challenge;
    const nowMs = integer(this.#clock(), 'trusted time');
    if (challenge.expiresAtMs <= nowMs
      || input.freshObservationSha256 === challenge.entryObservationSha256
      || input.freshDocumentGeneration <= challenge.entryDocumentGeneration) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'session evidence completion is stale or did not advance',
      );
    }
    const observationBinding = this.#observationDocumentBindings
      .get(input.freshObservationSha256);
    if (!observationBinding) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'fresh session evidence observation is absent or already consumed',
      );
    }
    // Consume before consulting the current outer document. A raced,
    // detached, or wrong-origin completion can never turn the normalized
    // observation back into verification authority.
    this.#observationDocumentBindings.delete(input.freshObservationSha256);
    const document = this.#latestDocument;
    if (!document || document.originSha256 !== challenge.targetOriginSha256
      || document.documentGeneration !== input.freshDocumentGeneration
      || observationBinding.originSha256 !== challenge.targetOriginSha256
      || observationBinding.documentGeneration !== input.freshDocumentGeneration
      || observationBinding.proxySequence !== document.proxySequence
      || observationBinding.expiresAtMs !== document.expiresAtMs) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'fresh session evidence document is absent or on the wrong origin',
      );
    }
    const source = this.#sessionSource({
      targetOriginSha256: challenge.targetOriginSha256,
      documentGeneration: input.freshDocumentGeneration,
    });
    const version = sessionVersion(challenge, 'apc-browser-kernel-session-evidence-challenge');
    if (sessionVersion(source, 'apc-browser-kernel-outer-session-evidence-source') !== version
      || version === 2 && source.transportBindingHmacSha256 !== challenge.transportBindingHmacSha256
      || !source.authenticationCarrierForwarded
      || source.documentProxySequence !== document.proxySequence
      || source.documentProxySequence <= challenge.entryProxySequence
      || source.credentialDispatchAttemptId
        !== retained.credentialDispatchAttemptId
      || source.credentialDispatchProxySequence
        !== retained.credentialDispatchProxySequence
      || source.protectedResourceHmacSha256
        !== retained.protectedResourceHmacSha256) {
      fail(
        'browser_kernel_witness_session_evidence_not_current',
        'fresh document lacks credential-causal carrier lineage',
      );
    }
    const carrierEvidenceSha256 = this.#sessionCommit(version,
      'SESSION-EVIDENCE-CARRIER',
      retained.entryCarrierEvidenceSha256,
      source.carrierEvidenceSha256,
    );
    const lineageEvidenceSha256 = this.#sessionCommit(version,
      'SESSION-EVIDENCE-LINEAGE',
      retained.entryLineageEvidenceSha256,
      source.lineageEvidenceSha256,
    );
    const unsigned = Object.freeze({
      schema: `apc-browser-kernel-session-evidence-receipt.v${version}`,
      ...(version === 2 ? { transportBindingHmacSha256: challenge.transportBindingHmacSha256 } : {}),
      leaseId: this.#leaseId,
      evidenceClass: 'credential_causal_fresh_session',
      targetOriginSha256: challenge.targetOriginSha256,
      verificationPermitSha256: challenge.verificationPermitSha256,
      freshnessNonceSha256: challenge.freshnessNonceSha256,
      entryObservationSha256: challenge.entryObservationSha256,
      entryDocumentGeneration: challenge.entryDocumentGeneration,
      entryProxySequence: challenge.entryProxySequence,
      freshObservationSha256: input.freshObservationSha256,
      freshDocumentGeneration: input.freshDocumentGeneration,
      freshEgressProxySequence: source.egressProxySequence,
      freshDocumentProxySequence: source.documentProxySequence,
      credentialDispatchAttemptId: source.credentialDispatchAttemptId,
      credentialDispatchProxySequence: source.credentialDispatchProxySequence,
      protectedResourceHmacSha256: source.protectedResourceHmacSha256,
      carrierEvidenceSha256,
      lineageEvidenceSha256,
      observedAtMs: nowMs,
      expiresAtMs: Math.min(challenge.expiresAtMs, source.expiresAtMs),
      browserAuthority: false,
    });
    const receipt = Object.freeze({
      ...unsigned,
      evidenceSha256: this.#sessionCommit(version, 'SESSION-EVIDENCE-RECEIPT', JSON.stringify(unsigned)),
    });
    this.#issuedSessionEvidenceReceipts.add(
      version === 1 ? this.#witnessFingerprint('SESSION-EVIDENCE', receipt)
        : this.#sessionCommit(version, 'ISSUED-SESSION-EVIDENCE', JSON.stringify(sessionSnapshot(receipt))),
    );
    return receipt;
  }

  beginAtomic(input) {
    this.#assertLive();
    exact(input, ['attemptId', 'dispatchClass', 'permitSha256'], 'atomic begin');
    if (this.#active !== null || typeof input.attemptId !== 'string' || !UUID.test(input.attemptId)
      || !['credential', 'factor', 'nonsecret'].includes(input.dispatchClass)
      || this.#completed.has(input.attemptId)) {
      fail('browser_kernel_witness_atomic_invalid', 'atomic begin is overlapping, replayed, or invalid');
    }
    digest(input.permitSha256, 'atomic action grant');
    this.#active = {
      ...input,
      startedAtMs: integer(this.#clock(), 'trusted time'),
      startProxySequence: this.#lastProxySequence,
      startEgressRequests: this.#counters.egressRequests,
      firstEvent: null,
      protectedEgressRequests: 0,
      protectedCounted: false,
    };
  }

  checkpointAtomic(input) {
    this.#assertLive();
    exact(input, ['attemptId'], 'atomic checkpoint');
    if (!this.#active || input.attemptId !== this.#active.attemptId) {
      fail('browser_kernel_witness_atomic_invalid', 'atomic checkpoint is detached');
    }
    return Object.freeze({
      bytesLeftBoundary: this.#active.protectedEgressRequests > 0,
    });
  }

  async finishAtomic(input) {
    this.#assertLive();
    exact(input, ['attemptId'], 'atomic finish');
    if (!this.#active || input.attemptId !== this.#active.attemptId) {
      fail('browser_kernel_witness_atomic_invalid', 'atomic finish is detached');
    }
    const active = this.#active;
    const bytesLeftBoundary = active.protectedEgressRequests > 0;
    const settlementCandidate = Object.freeze({
      schema: 'apc-browser-kernel-proxy-atomic-settlement-candidate.v1',
      leaseId: this.#leaseId,
      attemptId: active.attemptId,
      actionGrantSha256: active.permitSha256,
      dispatchClass: active.dispatchClass,
      startProxySequence: active.startProxySequence,
      observedEgressRequests: active.protectedEgressRequests,
      bytesLeftBoundary,
    });
    let settlement;
    try {
      settlement = await this.#settleAtomic(settlementCandidate);
      exact(settlement, [
        'schema', 'leaseId', 'attemptId', 'actionGrantSha256', 'dispatchClass',
        'proxySequence', 'observedEgressRequests', 'bytesLeftBoundary', 'observedAtMs',
        'settlementHmacSha256',
      ], 'atomic settlement');
      // The target host may already have issued the protected request while
      // its authenticated response receipt is still being projected through
      // recordEgress(). settleAtomic() is allowed to wait for that receipt.
      // Re-read the trusted ledger count after the await so an independently
      // verified in-flight receipt can advance 0 -> 1 without being mistaken
      // for a contradictory worker claim.
      const settledBytesLeftBoundary = active.protectedEgressRequests > 0;
      if (settlement.schema !== 'apc-browser-kernel-proxy-atomic-settlement.v1'
        || settlement.leaseId !== this.#leaseId
        || settlement.attemptId !== active.attemptId
        || settlement.actionGrantSha256 !== active.permitSha256
        || settlement.dispatchClass !== active.dispatchClass
        || settlement.observedEgressRequests
          !== active.protectedEgressRequests
        || settlement.bytesLeftBoundary !== settledBytesLeftBoundary
        || settlement.proxySequence <= this.#lastProxySequence
        || settlement.observedAtMs < active.startedAtMs
        || settlement.observedAtMs > this.#clock()) {
        fail('browser_kernel_witness_settlement_invalid', 'atomic settlement is detached, stale, or contradictory');
      }
      integer(settlement.proxySequence, 'proxySequence');
      integer(settlement.observedEgressRequests, 'observedEgressRequests');
      integer(settlement.observedAtMs, 'observedAtMs');
      digest(settlement.actionGrantSha256, 'actionGrantSha256');
      digest(settlement.settlementHmacSha256, 'settlementHmacSha256');
      verified(
        this.#verifyAtomicSettlementEvent(Object.freeze({ ...settlement })),
        'atomic settlement',
      );
    } catch (error) {
      this.#active = null;
      throw error;
    }
    const settledBytesLeftBoundary = active.protectedEgressRequests > 0;
    const completed = Object.freeze({
      ...active,
      finishedAtMs: settlement.observedAtMs,
      bytesLeftBoundary: settledBytesLeftBoundary,
      settlement: Object.freeze({ ...settlement }),
    });
    this.#lastProxySequence = settlement.proxySequence;
    this.#completed.set(completed.attemptId, completed);
    this.#active = null;
    return Object.freeze({ bytesLeftBoundary: completed.bytesLeftBoundary });
  }

  recordEgress(event) {
    this.#assertLive();
    exact(event, [
      'schema', 'leaseId', 'proxySequence', 'attemptId', 'method', 'originSha256',
      'originHmacSha256', 'pathHmacSha256', 'requestHmacSha256', 'wireBytes',
      'topLevelCommit', 'redirect', 'openSockets', 'observedAtMs',
    ], 'egress event');
    integer(event.proxySequence, 'proxySequence');
    integer(event.wireBytes, 'wireBytes', 1);
    integer(event.openSockets, 'openSockets');
    integer(event.observedAtMs, 'observedAtMs');
    if (event.schema !== 'apc-browser-kernel-proxy-egress-event.v1'
      || event.leaseId !== this.#leaseId || !METHODS.has(event.method)
      || (event.attemptId !== null
        && (!this.#active || event.attemptId !== this.#active.attemptId))
      || event.proxySequence <= this.#lastProxySequence
      || event.observedAtMs > this.#clock()
      || typeof event.topLevelCommit !== 'boolean' || typeof event.redirect !== 'boolean') {
      fail('browser_kernel_witness_egress_invalid', 'egress event is detached, stale, or unsupported');
    }
    for (const field of ['originSha256', 'originHmacSha256', 'pathHmacSha256', 'requestHmacSha256']) {
      digest(event[field], field);
    }
    verified(this.#verifyEgressEvent(Object.freeze({ ...event })), 'egress event');
    this.#lastProxySequence = event.proxySequence;
    this.#counters.egressRequests += 1;
    this.#counters.wireBytes += event.wireBytes;
    this.#counters.topLevelCommits += event.topLevelCommit ? 1 : 0;
    this.#counters.redirects += event.redirect ? 1 : 0;
    this.#counters.openSockets = event.openSockets;
    if (event.attemptId !== null && this.#active) {
      this.#active.protectedEgressRequests += 1;
      this.#active.firstEvent ??= Object.freeze({ ...event });
      if (!this.#active.protectedCounted) {
        if (this.#active.dispatchClass === 'credential') this.#counters.credentialDispatches += 1;
        else if (this.#active.dispatchClass === 'factor') this.#counters.factorDispatches += 1;
        this.#active.protectedCounted = true;
      }
    }
  }

  recordDocument(event) {
    this.#assertLive();
    exact(event, [
      'schema', 'leaseId', 'proxySequence', 'documentGeneration', 'originSha256',
      'originHmacSha256', 'pathHmacSha256', 'observedAtMs', 'expiresAtMs',
      ...(Object.hasOwn(event ?? {}, 'documentMitigation') ? ['documentMitigation'] : []),
    ], 'document event');
    integer(event.proxySequence, 'proxySequence');
    integer(event.documentGeneration, 'documentGeneration', 1);
    integer(event.observedAtMs, 'observedAtMs');
    integer(event.expiresAtMs, 'expiresAtMs');
    if (event.schema !== 'apc-browser-kernel-proxy-document-event.v1'
      || event.leaseId !== this.#leaseId
      || event.proxySequence <= this.#lastProxySequence
      || event.documentGeneration <= (this.#latestDocument?.documentGeneration ?? 0)
      || Object.hasOwn(event, 'documentMitigation')
        && ![null, 'challenge'].includes(
          Object.getOwnPropertyDescriptor(event, 'documentMitigation')?.value,
        )
      || event.observedAtMs > this.#clock() || event.expiresAtMs <= this.#clock()) {
      fail('browser_kernel_witness_document_invalid', 'document event is detached, stale, or expired');
    }
    for (const field of ['originSha256', 'originHmacSha256', 'pathHmacSha256']) digest(event[field], field);
    verified(this.#verifyDocumentEvent(Object.freeze({ ...event })), 'document event');
    this.#lastProxySequence = event.proxySequence;
    this.#latestDocument = Object.freeze({ ...event });
  }

  classifyDocument(input) {
    this.#assertLive();
    exact(input, ['leaseId', 'documentGeneration', 'originSha256'], 'document classification');
    const document = this.#latestDocument;
    if (input.leaseId !== this.#leaseId
      || !Number.isSafeInteger(input.documentGeneration) || input.documentGeneration < 1
      || !document || document.expiresAtMs <= this.#clock()
      || input.documentGeneration !== document.documentGeneration
      || input.originSha256 !== document.originSha256
      || !Object.hasOwn(document, 'documentMitigation')) return 'unknown';
    // Admission to this record already required the independent signed outer
    // event. This method neither accepts response data nor authenticates a user.
    return document.documentMitigation === 'challenge' ? 'challenge' : 'unchallenged';
  }

  documentWitnessFor({ request, response, sourceSequence } = {}) {
    this.#assertLive();
    const wire = response?.result?.schema === BROWSER_KERNEL_OBSERVATION_SCHEMA
      ? response.result : response?.result?.observation;
    const document = this.#latestDocument;
    if (!document) fail(
      'browser_kernel_witness_document_absent',
      'no current outer document exists for this observation',
    );
    if (request?.leaseId !== this.#leaseId) fail(
      'browser_kernel_witness_document_lease_invalid',
      'the observation lease differs from the outer document lease',
    );
    if (wire?.originSha256 !== document.originSha256) fail(
      'browser_kernel_witness_document_origin_mismatch',
      'the observation origin differs from the outer document origin',
    );
    if (wire?.documentGeneration !== document.documentGeneration) fail(
      'browser_kernel_witness_document_generation_mismatch',
      'the observation generation differs from the outer document generation',
    );
    if (document.expiresAtMs <= this.#clock()) fail(
      'browser_kernel_witness_document_expired',
      'the outer document witness has expired',
    );
    integer(sourceSequence, 'sourceSequence');
    return Object.freeze({
      schema: 'apc-browser-kernel-document-witness.v1',
      leaseId: this.#leaseId,
      requestId: request.requestId,
      requestSequence: request.sequence,
      sourceSequence,
      observationId: wire.observationId,
      documentGeneration: wire.documentGeneration,
      reportedOriginSha256: wire.originSha256,
      originHmacSha256: document.originHmacSha256,
      pathHmacSha256: document.pathHmacSha256,
      sandboxAttestationSha256: this.#sandboxAttestationSha256,
      outerBoundaryAttestationSha256: this.#outerBoundaryAttestationSha256,
      proxyAttestationSha256: this.#proxyAttestationSha256,
      proxySequence: document.proxySequence,
      browserSandboxEnabled: true,
      outerBoundaryActive: true,
      egressProxyActive: true,
      trustedCounters: Object.freeze({
        egressRequests: this.#counters.egressRequests,
        wireBytes: this.#counters.wireBytes,
        topLevelCommits: this.#counters.topLevelCommits,
        redirects: this.#counters.redirects,
        openSockets: this.#counters.openSockets,
        credentialDispatches: this.#counters.credentialDispatches,
        factorDispatches: this.#counters.factorDispatches,
        applicationMutations: this.#counters.applicationMutations,
        rssBytes: this.#counters.rssBytes,
        pids: this.#counters.pids,
        profileBytes: this.#counters.profileBytes,
      }),
      observedAtMs: document.observedAtMs,
      expiresAtMs: document.expiresAtMs,
      browserAuthority: false,
    });
  }

  /**
   * Bind one supervisor-admitted normalized observation to the exact outer
   * document witness used to derive it. This port is APC/source-owned: the
   * browser runtime and observer ports cannot manufacture a binding.
   */
  bindObservationDocument(input) {
    this.#assertLive();
    exact(input, [
      'observationSha256', 'documentGeneration', 'viewGeneration',
      'semanticSnapshotSha256', 'contextLineageSha256', 'proxySequence',
    ], 'observation document binding');
    digest(input.observationSha256, 'observationSha256');
    integer(input.documentGeneration, 'documentGeneration', 1);
    integer(input.viewGeneration, 'viewGeneration', 1);
    digest(input.semanticSnapshotSha256, 'semanticSnapshotSha256');
    digest(input.contextLineageSha256, 'contextLineageSha256');
    integer(input.proxySequence, 'proxySequence');
    const nowMs = integer(this.#clock(), 'trusted time');
    for (const [observationSha256, retained] of this.#observationDocumentBindings) {
      if (retained.expiresAtMs <= nowMs) {
        this.#observationDocumentBindings.delete(observationSha256);
      }
    }
    const document = this.#latestDocument;
    if (!document || document.expiresAtMs <= nowMs
      || document.documentGeneration !== input.documentGeneration
      || document.proxySequence !== input.proxySequence) {
      fail(
        'browser_kernel_witness_observation_binding_invalid',
        'normalized observation is detached from the current outer document',
      );
    }
    if (this.#seenObservationDocumentBindings.has(input.observationSha256)
      || this.#seenObservationDocumentBindings.size
        >= MAX_OBSERVATION_DOCUMENT_BINDINGS) {
      fail(
        'browser_kernel_witness_observation_binding_replayed',
        'normalized observation binding is replayed or capacity is exhausted',
      );
    }
    this.#seenObservationDocumentBindings.add(input.observationSha256);
    this.#observationDocumentBindings.set(input.observationSha256, Object.freeze({
      observationSha256: input.observationSha256,
      documentGeneration: input.documentGeneration,
      viewGeneration: input.viewGeneration,
      semanticSnapshotSha256: input.semanticSnapshotSha256,
      contextLineageSha256: input.contextLineageSha256,
      proxySequence: input.proxySequence,
      originSha256: document.originSha256,
      expiresAtMs: document.expiresAtMs,
    }));
    return true;
  }

  resolveProxyOutcome(input) {
    this.#assertLive();
    exact(input, [
      'attemptId', 'actionClass', 'operation', 'result', 'actionGrantSha256',
      'preparationSha256', 'originHmacSha256', 'pathHmacSha256',
      'dispatchPermitSha256',
    ], 'proxy outcome input');
    if (typeof input.attemptId !== 'string' || !UUID.test(input.attemptId)
      || !ACTION_TO_DISPATCH.has(input.actionClass)) {
      fail('browser_kernel_witness_shape_invalid', 'proxy outcome identity is invalid');
    }
    for (const field of [
      'actionGrantSha256', 'preparationSha256', 'originHmacSha256',
      'pathHmacSha256', 'dispatchPermitSha256',
    ]) digest(input[field], field);
    const completed = this.#completed.get(input.attemptId);
    const preActionRefused = input.result?.outcome === 'pre_action_refused'
      && input.result.egressDisposition === 'none'
      && ['stale', 'not_actionable'].includes(input.result.refusalCode)
      && input.result.dispatchCountDelta === 0
      && input.result.privateValueUseCountDelta === 0;
    if (preActionRefused && completed === undefined && this.#active === null) {
      const observedAtMs = integer(this.#clock(), 'trusted time');
      const proxySequence = Math.max(0, this.#lastProxySequence);
      const witness = Object.freeze({
        schema: 'apc-browser-kernel-zero-egress-witness.v1',
        attemptId: input.attemptId,
        leaseId: this.#leaseId,
        actionClass: input.actionClass,
        actionGrantSha256: input.actionGrantSha256,
        preparationSha256: input.preparationSha256,
        originHmacSha256: input.originHmacSha256,
        pathHmacSha256: input.pathHmacSha256,
        proxySequence,
        zeroEgressHmacSha256: this.#commit(
          'PRE-ACTION-ZERO-EGRESS', input.attemptId, input.dispatchPermitSha256,
          input.result.refusalCode, proxySequence,
          this.#counters.credentialDispatches, this.#counters.factorDispatches,
          this.#counters.applicationMutations,
        ),
        bytesLeftBoundary: false,
        observedAtMs,
      });
      this.#issuedZeroEgressWitnesses.add(
        this.#witnessFingerprint('ZERO-EGRESS', witness),
      );
      return Object.freeze({ kind: 'zero_egress', witness });
    }
    if (!completed
      || completed.permitSha256 !== input.actionGrantSha256
      || completed.dispatchClass !== ACTION_TO_DISPATCH.get(input.actionClass)) {
      return Object.freeze({ kind: 'uncertain', reasonCode: uncertaintyFor(input.actionClass) });
    }
    this.#completed.delete(input.attemptId);
    if (completed.bytesLeftBoundary && completed.firstEvent
      && completed.firstEvent.originHmacSha256 === input.originHmacSha256
      && completed.firstEvent.pathHmacSha256 === input.pathHmacSha256) {
      const witness = Object.freeze({
        schema: 'apc-browser-kernel-dispatch-witness.v1',
        attemptId: input.attemptId,
        leaseId: this.#leaseId,
        actionClass: input.actionClass,
        actionGrantSha256: input.actionGrantSha256,
        preparationSha256: input.preparationSha256,
        originHmacSha256: input.originHmacSha256,
        pathHmacSha256: input.pathHmacSha256,
        proxySequence: completed.firstEvent.proxySequence,
        requestHmacSha256: completed.firstEvent.requestHmacSha256,
        bytesLeftBoundary: true,
        observedAtMs: completed.firstEvent.observedAtMs,
      });
      this.#issuedDispatchWitnesses.add(this.#witnessFingerprint('DISPATCH', witness));
      return Object.freeze({
        kind: 'dispatch',
        witness,
      });
    }
    if (!completed.bytesLeftBoundary
      && completed.settlement.bytesLeftBoundary === false
      && ['factor_selection', 'factor'].includes(input.actionClass)
      && input.operation === 'control.activate'
      && input.result?.outcome === 'no_dispatch') {
      const witness = Object.freeze({
        schema: 'apc-browser-kernel-zero-egress-witness.v1',
        attemptId: input.attemptId,
        leaseId: this.#leaseId,
        actionClass: input.actionClass,
        actionGrantSha256: input.actionGrantSha256,
        preparationSha256: input.preparationSha256,
        originHmacSha256: input.originHmacSha256,
        pathHmacSha256: input.pathHmacSha256,
        proxySequence: completed.settlement.proxySequence,
        zeroEgressHmacSha256: this.#commit(
          'ZERO-EGRESS', input.attemptId, input.dispatchPermitSha256,
          completed.settlement.settlementHmacSha256,
        ),
        bytesLeftBoundary: false,
        observedAtMs: completed.settlement.observedAtMs,
      });
      this.#issuedZeroEgressWitnesses.add(
        this.#witnessFingerprint('ZERO-EGRESS', witness),
      );
      return Object.freeze({
        kind: 'zero_egress',
        witness,
      });
    }
    return Object.freeze({ kind: 'uncertain', reasonCode: uncertaintyFor(input.actionClass) });
  }

  diagnoseProxyOutcome(input) {
    this.#assertLive();
    const completed = typeof input?.attemptId === 'string'
      ? this.#completed.get(input.attemptId) : null;
    const expectedDispatch = ACTION_TO_DISPATCH.get(input?.actionClass);
    return Object.freeze({
      schema: 'apc-browser-kernel-proxy-outcome-diagnostic.v1',
      completedAttempt: completed !== undefined && completed !== null,
      actionGrantMatches: completed?.permitSha256 === input?.actionGrantSha256,
      dispatchClassMatches: completed?.dispatchClass === expectedDispatch,
      bytesLeftBoundary: completed?.bytesLeftBoundary === true,
      firstEgressPresent: completed?.firstEvent != null,
      originMatches: completed?.firstEvent?.originHmacSha256 === input?.originHmacSha256,
      pathMatches: completed?.firstEvent?.pathHmacSha256 === input?.pathHmacSha256,
      browserAuthority: false,
    });
  }

  snapshot() {
    this.#assertLive();
    return Object.freeze({
      pendingRequestCount: this.#counters.pendingRequestCount,
      credentialDispatches: this.#counters.credentialDispatches,
      factorDispatches: this.#counters.factorDispatches,
      applicationMutations: this.#counters.applicationMutations,
    });
  }

  destroy() {
    if (this.#destroyed) return;
    this.#commitKey.fill(0);
    this.#completed.clear();
    this.#issuedDispatchWitnesses.clear();
    this.#issuedZeroEgressWitnesses.clear();
    this.#sessionEvidenceChallenges.clear();
    this.#issuedSessionEvidenceReceipts.clear();
    this.#sessionEvidenceVerificationBindings.clear();
    this.#observationDocumentBindings.clear();
    this.#seenObservationDocumentBindings.clear();
    this.#active = null;
    this.#latestDocument = null;
    this.#destroyed = true;
  }
}

export function browserKernelWitnessLedgerVersion() {
  return 'b3-browser-kernel-witness-ledger-v2';
}
