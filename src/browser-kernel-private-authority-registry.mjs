import { createHmac } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const AUTHENTICATION_EVIDENCE_CLASS = 'credential_causal_effective_fresh_session';
const MAX_REPLAY_FINGERPRINTS = 8_192;
const ARTIFACT_KINDS = new Set([
  'flow_grant',
  'sterile_attestation',
  'action_grant',
  'observation',
  'teardown_attestation',
]);

export class BrowserKernelAuthorityRegistryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelAuthorityRegistryError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelAuthorityRegistryError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_authority_registry_invalid',
    field,
  });
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_authority_registry_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_authority_registry_invalid', `${field} must be a UUID`);
  }
  return value;
}

function generation(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_authority_registry_invalid', `${field} must be a nonnegative integer`);
  }
  return value;
}

function orderedJournalAttemptIds(value) {
  if (!Array.isArray(value) || value.length !== 3 || !Object.isFrozen(value)) {
    fail(
      'browser_kernel_authority_registry_invalid',
      'journalAttemptIds must be an exact frozen three-attempt lineage',
    );
  }
  value.forEach((attemptId, index) => identity(attemptId, `journalAttemptIds[${index}]`));
  if (new Set(value).size !== value.length) {
    fail(
      'browser_kernel_authority_registry_invalid',
      'journalAttemptIds must contain three distinct attempts in transaction order',
    );
  }
  return value;
}

function sameOrderedValues(left, right) {
  return left.length === right.length
    && left.every((value, index) => value === right[index]);
}

function artifact(value, field) {
  const snapshot = snapshotBrowserKernelPlainData(value, {
    fail,
    code: 'browser_kernel_authority_registry_invalid',
    field,
  });
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    fail('browser_kernel_authority_registry_invalid', `${field} must be an artifact`);
  }
  canonicalJson(snapshot);
  return snapshot;
}

/**
 * APC-owned one-use registry for authority and settlement evidence.
 *
 * It is deliberately not a browser-facing signing service. APC registers only
 * artifacts produced by its authority, adapter, verifier and containment
 * ports. The supervisor receives read-only verifier closures. Successful
 * verification consumes the exact issued artifact, preventing replay.
 */
export class BrowserKernelAuthorityRegistry {
  #attemptAttestations = new Map();
  #attemptTombstones = new Set();
  #authenticationAttestations = new Map();
  #authenticationTombstones = new Set();
  #consumedIssued = new Set();
  #destroyed = false;
  #issued = new Map();
  #key;

  constructor({ commitmentKey } = {}) {
    if (!Buffer.isBuffer(commitmentKey) || commitmentKey.length !== 32) {
      fail('browser_kernel_authority_registry_configuration_invalid', 'registry key is invalid');
    }
    this.#key = Buffer.from(commitmentKey);
  }

  #assertLive() {
    if (this.#destroyed) {
      fail('browser_kernel_authority_registry_destroyed', 'authority registry is destroyed');
    }
  }

  #commit(label, value) {
    this.#assertLive();
    return createHmac('sha256', this.#key)
      .update(`APC-BROWSER-KERNEL-AUTHORITY-${label}-V1\0${canonicalJson(value)}`)
      .digest('hex');
  }

  #issue(kind, value) {
    if (!ARTIFACT_KINDS.has(kind)) {
      fail('browser_kernel_authority_registry_invalid', 'artifact kind is unsupported');
    }
    const normalized = Object.freeze({ ...artifact(value, kind) });
    const fingerprint = this.#commit(`ISSUED-${kind}`, normalized);
    if (this.#issued.has(fingerprint) || this.#consumedIssued.has(fingerprint)) {
      fail('browser_kernel_authority_registry_replay', 'authority artifact identity was already registered');
    }
    if (this.#issued.size >= MAX_REPLAY_FINGERPRINTS) {
      fail('browser_kernel_authority_registry_capacity_exceeded', 'pending authority capacity is exhausted');
    }
    this.#issued.set(fingerprint, normalized);
    return normalized;
  }

  #remember(tombstones, fingerprint) {
    if (!tombstones.has(fingerprint) && tombstones.size >= MAX_REPLAY_FINGERPRINTS) {
      fail('browser_kernel_authority_registry_capacity_exceeded', 'replay history capacity is exhausted');
    }
    tombstones.add(fingerprint);
  }

  #requireTombstoneCapacity(tombstones, fingerprint) {
    if (!tombstones.has(fingerprint) && tombstones.size >= MAX_REPLAY_FINGERPRINTS) {
      fail('browser_kernel_authority_registry_capacity_exceeded', 'replay history capacity is exhausted');
    }
  }

  #consume(kind, value) {
    this.#assertLive();
    try {
      const fingerprint = this.#commit(`ISSUED-${kind}`, artifact(value, kind));
      if (!this.#issued.has(fingerprint)) return false;
      this.#requireTombstoneCapacity(this.#consumedIssued, fingerprint);
      this.#issued.delete(fingerprint);
      this.#remember(this.#consumedIssued, fingerprint);
      return true;
    } catch {
      return false;
    }
  }

  issueFlowGrant(value) { return this.#issue('flow_grant', value); }
  verifyFlowGrant(value) { return this.#consume('flow_grant', value); }
  issueSterileAttestation(value) { return this.#issue('sterile_attestation', value); }
  verifySterileAttestation(value) { return this.#consume('sterile_attestation', value); }
  issueActionGrant(value) { return this.#issue('action_grant', value); }
  verifyActionGrant(value) { return this.#consume('action_grant', value); }
  issueObservation(value) { return this.#issue('observation', value); }
  verifyObservation(value) { return this.#consume('observation', value); }
  issueTeardownAttestation(value) { return this.#issue('teardown_attestation', value); }
  verifyTeardownAttestation(value) {
    this.#assertLive();
    try {
      value = exact(value, [
        'schema', 'slotId', 'leaseId', 'teardownOperationSha256',
        'egressRevoked', 'ipcClosed', 'processTreeGone', 'sandboxGone',
        'profileGone', 'postCloseActivityCount', 'observedAtMs', 'complete',
      ], 'teardown attestation');
      const { complete, ...issued } = value;
      const expectedComplete = issued.egressRevoked === true
        && issued.ipcClosed === true
        && issued.processTreeGone === true
        && issued.sandboxGone === true
        && issued.profileGone === true
        && issued.postCloseActivityCount === 0;
      return complete === expectedComplete && this.#consume('teardown_attestation', issued);
    } catch {
      return false;
    }
  }

  attestAttempt(value) {
    this.#assertLive();
    value = exact(value, [
      'schema', 'attemptId', 'leaseId', 'actionClass', 'beforeObservationSha256',
      'afterObservationSha256', 'actionOutcome', 'flowId', 'actionGrantSha256',
      'candidateOnly', 'browserAuthority',
    ], 'attempt verification candidate');
    if (value.schema !== 'apc-browser-kernel-attempt-verification-candidate.v1'
      || value.candidateOnly !== true || value.browserAuthority !== false) {
      fail('browser_kernel_authority_registry_invalid', 'attempt candidate is invalid');
    }
    identity(value.attemptId, 'attemptId');
    identity(value.leaseId, 'leaseId');
    identity(value.flowId, 'flowId');
    digest(value.actionGrantSha256, 'actionGrantSha256');
    digest(value.beforeObservationSha256, 'beforeObservationSha256');
    digest(value.afterObservationSha256, 'afterObservationSha256');
    const proof = this.#commit('ATTEMPT-VERIFICATION', value);
    if (this.#attemptAttestations.has(proof) || this.#attemptTombstones.has(proof)) {
      fail('browser_kernel_authority_registry_replay', 'attempt candidate was already attested');
    }
    if (this.#attemptAttestations.size >= MAX_REPLAY_FINGERPRINTS) {
      fail('browser_kernel_authority_registry_capacity_exceeded', 'pending attempt capacity is exhausted');
    }
    this.#attemptAttestations.set(proof, Object.freeze({ ...value }));
    return proof;
  }

  verifyAttemptSettlement(value) {
    this.#assertLive();
    try {
      value = exact(value, [
        'schema', 'leaseId', 'flowId', 'attemptId', 'actionClass',
        'actionGrantSha256', 'observationSha256', 'verificationSha256',
        'candidateOnly', 'browserAuthority',
      ], 'attempt settlement candidate');
      const attested = this.#attemptAttestations.get(value.verificationSha256);
      if (!attested || value.schema !== 'apc-browser-kernel-attempt-settlement-candidate.v1'
        || value.leaseId !== attested.leaseId || value.attemptId !== attested.attemptId
        || value.flowId !== attested.flowId
        || value.actionClass !== attested.actionClass
        || value.actionGrantSha256 !== attested.actionGrantSha256
        || value.observationSha256 !== attested.afterObservationSha256
        || value.candidateOnly !== true || value.browserAuthority !== false) return false;
      this.#requireTombstoneCapacity(this.#attemptTombstones, value.verificationSha256);
      this.#attemptAttestations.delete(value.verificationSha256);
      this.#remember(this.#attemptTombstones, value.verificationSha256);
      return true;
    } catch {
      return false;
    }
  }

  attestAuthentication(value) {
    this.#assertLive();
    const input = value;
    value = exact(value, [
      'schema', 'leaseId', 'flowId', 'observationSha256', 'accountBindingSha256',
      'evidenceClass', 'sessionEvidenceSha256', 'transactionId',
      'targetOriginSha256', 'credentialDispatchAttemptId',
      'credentialDispatchProxySequence', 'carrierEffectEvidenceSha256',
      'effectivenessEvidenceSha256', 'protectedResourceHmacSha256',
      'journalAttemptIds', 'sourceDocumentGeneration', 'finalDocumentGeneration',
      'sameContext', 'freshRead', 'candidateOnly', 'browserAuthority',
    ], 'authentication verification candidate');
    if (value.schema !== 'apc-browser-kernel-authentication-verification-candidate.v1'
      || value.evidenceClass !== AUTHENTICATION_EVIDENCE_CLASS
      || value.sameContext !== true || value.freshRead !== true
      || value.candidateOnly !== true || value.browserAuthority !== false) {
      fail('browser_kernel_authority_registry_invalid', 'authentication candidate is invalid');
    }
    identity(value.leaseId, 'leaseId');
    identity(value.flowId, 'flowId');
    digest(value.observationSha256, 'observationSha256');
    digest(value.accountBindingSha256, 'accountBindingSha256');
    digest(value.sessionEvidenceSha256, 'sessionEvidenceSha256');
    identity(value.transactionId, 'transactionId');
    digest(value.targetOriginSha256, 'targetOriginSha256');
    identity(value.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
    generation(value.credentialDispatchProxySequence, 'credentialDispatchProxySequence');
    digest(value.carrierEffectEvidenceSha256, 'carrierEffectEvidenceSha256');
    digest(value.effectivenessEvidenceSha256, 'effectivenessEvidenceSha256');
    digest(value.protectedResourceHmacSha256, 'protectedResourceHmacSha256');
    if (!Object.isFrozen(input.journalAttemptIds)) {
      fail('browser_kernel_authority_registry_invalid', 'journalAttemptIds must be frozen at ingress');
    }
    orderedJournalAttemptIds(value.journalAttemptIds);
    generation(value.sourceDocumentGeneration, 'sourceDocumentGeneration');
    generation(value.finalDocumentGeneration, 'finalDocumentGeneration');
    if (value.finalDocumentGeneration <= value.sourceDocumentGeneration) {
      fail(
        'browser_kernel_authority_registry_invalid',
        'finalDocumentGeneration must advance beyond sourceDocumentGeneration',
      );
    }
    const proof = this.#commit('AUTHENTICATION-VERIFICATION', value);
    if (this.#authenticationAttestations.has(proof) || this.#authenticationTombstones.has(proof)) {
      fail('browser_kernel_authority_registry_replay', 'authentication candidate was already attested');
    }
    if (this.#authenticationAttestations.size >= MAX_REPLAY_FINGERPRINTS) {
      fail('browser_kernel_authority_registry_capacity_exceeded', 'pending authentication capacity is exhausted');
    }
    this.#authenticationAttestations.set(proof, Object.freeze({ ...value }));
    return proof;
  }

  verifyAuthentication(value) {
    this.#assertLive();
    try {
      const input = value;
      value = exact(value, [
        'schema', 'leaseId', 'flowId', 'observationSha256', 'accountBindingSha256',
        'evidenceClass', 'sessionEvidenceSha256', 'transactionId',
        'targetOriginSha256', 'credentialDispatchAttemptId',
        'credentialDispatchProxySequence', 'carrierEffectEvidenceSha256',
        'effectivenessEvidenceSha256', 'protectedResourceHmacSha256',
        'journalAttemptIds', 'sourceDocumentGeneration', 'finalDocumentGeneration',
        'verificationSha256', 'sameContext', 'freshRead', 'candidateOnly',
        'browserAuthority',
      ], 'authentication verification');
      if (!Object.isFrozen(input.journalAttemptIds)) return false;
      orderedJournalAttemptIds(value.journalAttemptIds);
      const attested = this.#authenticationAttestations.get(value.verificationSha256);
      if (!attested || value.schema !== 'apc-browser-kernel-authentication-verification.v1'
        || value.leaseId !== attested.leaseId || value.flowId !== attested.flowId
        || value.observationSha256 !== attested.observationSha256
        || value.accountBindingSha256 !== attested.accountBindingSha256
        || value.evidenceClass !== AUTHENTICATION_EVIDENCE_CLASS
        || value.evidenceClass !== attested.evidenceClass
        || value.sessionEvidenceSha256 !== attested.sessionEvidenceSha256
        || value.transactionId !== attested.transactionId
        || value.targetOriginSha256 !== attested.targetOriginSha256
        || value.credentialDispatchAttemptId !== attested.credentialDispatchAttemptId
        || value.credentialDispatchProxySequence
          !== attested.credentialDispatchProxySequence
        || value.carrierEffectEvidenceSha256 !== attested.carrierEffectEvidenceSha256
        || value.effectivenessEvidenceSha256 !== attested.effectivenessEvidenceSha256
        || value.protectedResourceHmacSha256 !== attested.protectedResourceHmacSha256
        || !sameOrderedValues(value.journalAttemptIds, attested.journalAttemptIds)
        || value.sourceDocumentGeneration !== attested.sourceDocumentGeneration
        || value.finalDocumentGeneration !== attested.finalDocumentGeneration
        || value.sameContext !== true || value.freshRead !== true
        || value.candidateOnly !== true || value.browserAuthority !== false) return false;
      this.#requireTombstoneCapacity(this.#authenticationTombstones, value.verificationSha256);
      this.#authenticationAttestations.delete(value.verificationSha256);
      this.#remember(this.#authenticationTombstones, value.verificationSha256);
      return true;
    } catch {
      return false;
    }
  }

  destroy() {
    if (this.#destroyed) return;
    this.#key.fill(0);
    this.#issued.clear();
    this.#consumedIssued.clear();
    this.#attemptAttestations.clear();
    this.#attemptTombstones.clear();
    this.#authenticationAttestations.clear();
    this.#authenticationTombstones.clear();
    this.#destroyed = true;
  }
}

export function browserKernelAuthorityRegistryVersion() {
  return 'b4-browser-kernel-authority-registry-v1';
}
