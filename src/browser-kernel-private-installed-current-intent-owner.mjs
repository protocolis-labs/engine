// Private trusted-operator composition, not a public IPC/authentication boundary.
// The installed service manager must have selected the immutable executable
// release before loading Node. This module cannot attest that premise itself.
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { brokerAccountBinding } from './credential-packet.mjs';
import { lowerBrowserKernelCandidateLoginCommand } from './browser-kernel-login-command.mjs';
import { snapshotBrowserKernelPrivateOwnerRequest } from './browser-kernel-private-owner-form-transfer.mjs';
import { readBrowserKernelPrivateInstalledDeploymentRecord } from './browser-kernel-private-installed-deployment-record.mjs';
import { createBrowserKernelPrivateProductStartAdmission } from './browser-kernel-private-product-start-admission.mjs';
import { createBrowserKernelPrivateStartConsumptionStore } from './browser-kernel-private-start-consumption-store.mjs';
import { createBrowserKernelPrivateInstalledProductOwner } from './browser-kernel-private-installed-product-owner.mjs';
import {
  browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';

const NOW = Date.now.bind(Date);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const LEDGER_DIRECTORY = '/var/lib/apc/browser-kernel/start-consumptions';
const LIFETIME_MS = 300_000;
const PREFIX = 'browser_kernel_private_current_intent_';
const ROLES = Object.freeze({ browser: 'browserBinarySha256', capability: 'capabilityProfileSha256',
  controller: 'controllerSha256', contract: 'contractSha256', environment: 'environmentProfileSha256',
  image: 'imageSha256', worker: 'workerImageSha256' });
let reserved = false;

export class BrowserKernelPrivateCurrentIntentError extends Error {
  constructor(code, message) { super(message); this.name = 'BrowserKernelPrivateCurrentIntentError'; this.code = code; }
}
function fail(suffix, message) { throw new BrowserKernelPrivateCurrentIntentError(PREFIX + suffix, message); }
const sha = value => createHash('sha256').update(value).digest('hex');
const commitment = (domain, value) => sha(`${domain}\0${canonicalJson(value)}`);

function currentRequest(value) {
  let input;
  try { input = snapshotBrowserKernelPrivateOwnerRequest(value); }
  catch { fail('invalid', 'current operator intent must be an exact supported request'); }
  if (typeof input.requestId !== 'string' || !UUID.test(input.requestId)) fail('invalid', 'requestId must be a stable UUID retry identifier');
  if (input.schema === 'apc-private-owner-committed-start.v1') {
    const start = input.expectedStart;
    const origins = [...new Set([new URL(start.targetUrl).origin, start.credentialOrigin, ...start.allowedOrigins])].sort();
    // The parent dispatch ledger burns requestId with the complete request
    // digest. The existing start-consumption store independently makes flowId
    // unique, including across new request IDs, keys and process generations.
    return { requestId: input.requestId, start, origins };
  }
  const candidate = lowerBrowserKernelCandidateLoginCommand({ action: 'start', requestedFlowId: null,
    targetUrl: input.targetUrl, requestedCredentialOrigin: input.credentialOrigin,
    requestedOrigins: input.allowedOrigins, credentialRef: input.credentialRef, intent: input.intent });
  // A new issuer/key/build must not turn retry of this request into a new flow.
  // This is an owner-derived UUIDv8 identifier, not caller-selected flow authority.
  const bytes = Buffer.from(sha(`APC-CURRENT-INTENT-REQUEST-FLOW-V1\0${input.requestId}`).slice(0, 32), 'hex');
  bytes[6] = (bytes[6] & 0x0f) | 0x80;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const h = bytes.toString('hex');
  const flowId = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  const targetOrigin = new URL(candidate.targetUrl).origin;
  const origins = [...new Set([targetOrigin, candidate.requestedCredentialOrigin, ...candidate.requestedOrigins])].sort();
  const hasTrust = Object.hasOwn(input, 'upstreamTlsTrust');
  const start = Object.freeze({ schema: hasTrust ? 'apc-browser-kernel-product-start.v2' : 'apc-browser-kernel-product-start.v1', flowId,
    targetUrl: candidate.targetUrl, credentialOrigin: candidate.requestedCredentialOrigin,
    allowedOrigins: candidate.requestedOrigins, credentialRef: candidate.credentialRef,
    intentSha256: candidate.intentSha256,
    accountBindingSha256: sha(canonicalJson(brokerAccountBinding(candidate.credentialRef, targetOrigin))),
    ...(hasTrust ? { upstreamTlsTrust: input.upstreamTlsTrust } : {}) });
  return { requestId: input.requestId, start, origins };
}

/**
 * Connect a structurally checked current request to the existing durable
 * admission/owner chain. One fresh process owns one inherited descriptor
 * lifecycle. The upstream operator retains requestId across retries; changing
 * it is a new request, never an automatic retry after an uncertain outcome.
 * Credential/allowed origins must be supplied from current operator/broker
 * context, not inferred from prose or a site catalog. Ref hashing is not proof
 * of broker-parent authentication. No external envelope is accepted here.
 */
export async function createBrowserKernelPrivateInstalledCurrentIntentOwner(value) {
  if (arguments.length !== 1) fail('invalid', 'one current request is required');
  const request = currentRequest(value); // No installed I/O for malformed input.
  if (reserved) fail('reserved', 'this process already reserved its one-shot descriptor lifecycle');
  reserved = true; // Synchronous before any I/O/await. Never refund an uncertain lifecycle.
  const { installedIdentity, deploymentRecordSha256 } = readBrowserKernelPrivateInstalledDeploymentRecord();
  let store = null;
  let owner = null;
  let retained = null;
  let closing = false;
  let closed = false;
  let closePending = null;
  let startInvoked = false;
  let expiryTimer = null;
  let ownerCloseCompleted = false;
  let ownerTeardownObservation;
  const close = (...args) => {
    if (args.length) fail('invalid', 'close accepts no caller arguments');
    closing = true;
    clearTimeout(expiryTimer);
    if (closed) return Promise.resolve(ownerTeardownObservation);
    if (closePending === null) closePending = (async () => {
      // Keep the durable claim connection alive until every owner/recovery
      // resource is closed. A cleanup failure retains the same store and owner.
      if (owner !== null && !ownerCloseCompleted) {
        ownerTeardownObservation = await owner.close();
        ownerCloseCompleted = true;
      }
      else if (retained !== null) await retained.destroy();
      store?.destroy();
      closed = true;
      return ownerTeardownObservation;
    })().finally(() => { closePending = null; });
    return closePending;
  };
  const recoveryOwner = Object.freeze({ destroy: close });
  const failed = async error => {
    retained ??= browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    try { await close(); } catch (cleanupCause) {
      const pending = new BrowserKernelPrivateCurrentIntentError(PREFIX + 'cleanup_pending', 'current-intent owner cleanup remains pending');
      pending.cause = error;
      pending.cleanupCause = cleanupCause;
      throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending, recoveryOwner);
    }
    throw error;
  };
  try {
    store = createBrowserKernelPrivateStartConsumptionStore({ directoryPath: LEDGER_DIRECTORY });
    const issuedAtMs = NOW();
    if (!Number.isSafeInteger(issuedAtMs) || issuedAtMs < 0
      || !Number.isSafeInteger(issuedAtMs + LIFETIME_MS)) fail('clock_invalid', 'current time is invalid');
    const goalContractDigest = commitment('APC-CURRENT-INTENT-AUTHENTICATION-V1', {
      requestId: request.requestId, effectClass: 'authentication', start: request.start,
    });
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const spki = publicKey.export({ format: 'der', type: 'spki' });
    // The legacy issuerBinarySha256 ABI field binds this composer's whole
    // installed RootImage release, not a standalone ELF or self-measured Node.
    const root = { issuerKeyId: 'apc-current-intent-internal', publicKeySpkiDerBase64: spki.toString('base64'),
      publicKeySpkiSha256: sha(spki), issuerBinarySha256: installedIdentity.apcBuildSha256 };
    const gate = createBrowserKernelPrivateProductStartAdmission({ expectedStart: request.start,
      goalContractDigest, installedIdentity, pinnedRoots: [root], trustedClock: NOW, admissionStore: store });
    const scopePolicy = { schema: 'apc-approval-scope-policy.v1', approvedOrigins: request.origins,
      // Exact current operator origins, not a permanent site/address catalog.
      // This is not standalone egress permission: native resolution, request
      // mediation and journaled effect checks remain mandatory downstream.
      forbiddenOrigins: [], forbiddenAddressClasses: [], allowedMethods: ['GET', 'HEAD', 'POST'],
      redirectPolicy: 'approved_origin_only', framePolicy: 'approved_origin_only', popupPolicy: 'approved_origin_only' };
    const componentPolicy = { schema: 'apc-approval-component-policy.v1', apcBuildSha256: installedIdentity.apcBuildSha256,
      components: Object.entries(ROLES).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([componentId, key]) => ({ componentId,
        componentSha256: installedIdentity[key], componentVersion: 'sha256-pinned' })) };
    const budgetPolicy = { schema: 'apc-approval-budget-policy.v1', maxRequests: 1024,
      maxRequestsPerMinute: 1024, maxConcurrentRequests: 32, maxEncodedBytes: 64 * 1024 * 1024,
      maxDecodedBytes: 128 * 1024 * 1024, maxCpuMs: 120_000, maxWallMs: LIFETIME_MS,
      maxRssBytes: 2 * 1024 * 1024 * 1024,
      cancelOnBudgetExceeded: true, teardownOnCompletion: true, teardownOnBudgetExceeded: true };
    // Internal ABI adaptation only: same-call pin/sign/verify does not
    // authenticate a caller or constitute approval from an external party.
    const unsigned = { schema: 'apc-approval-envelope.v1', envelopeId: randomUUID(),
      issuerKeyId: root.issuerKeyId, issuerPublicKeySpkiSha256: root.publicKeySpkiSha256,
      issuerBinarySha256: root.issuerBinarySha256,
      approvalRecordSha256: commitment('APC-CURRENT-INTENT-RECORD-V1', {
        requestId: request.requestId, start: request.start, deploymentRecordSha256,
      }), approvalProfile: 'CURRENT_INTENT', goalContractDigest,
      accountScopeSha256: gate.commitments.accountScopeSha256,
      controllerRunAdmissionSha256: gate.commitments.controllerRunAdmissionSha256,
      scopePolicySha256: sha(canonicalJson(scopePolicy)), componentPolicySha256: sha(canonicalJson(componentPolicy)),
      budgetPolicySha256: sha(canonicalJson(budgetPolicy)), resetPolicySha256: null,
      issuedAtMs, expiresAtMs: issuedAtMs + LIFETIME_MS, parentEnvelopeSha256: null };
    const envelope = { ...unsigned, signature: { algorithm: 'Ed25519',
      value: sign(null, Buffer.from(`APC-APPROVAL-ENVELOPE-V1\0${canonicalJson(unsigned)}`), privateKey).toString('base64') } };
    const admission = gate.admit({ envelope, scopePolicy, componentPolicy, budgetPolicy, resetPolicy: null });
    owner = await createBrowserKernelPrivateInstalledProductOwner({ admission });
    const remaining = issuedAtMs + LIFETIME_MS - NOW();
    if (remaining <= 0) fail('expired', 'the current request expired during owner construction');
    // The inner owner's expiry closes its resources but cannot own this
    // wrapper's ledger connection. Keep both lifetimes coupled here too.
    expiryTimer = setTimeout(() => { void close().catch(() => {}); }, remaining);
    expiryTimer.unref();
  } catch (error) { return failed(error); }
  const live = () => { if (closing || closed) fail('closed', 'current-intent owner is closed or closing'); };
  return Object.freeze({
    async start(...args) {
      live();
      if (args.length) fail('invalid', 'start accepts no caller arguments');
      if (startInvoked) fail('replayed', 'this current request already invoked its one start');
      startInvoked = true;
      try { return await owner.start(); } catch (error) { return failed(error); }
    },
    status(...args) { live(); return owner.status(...args); },
    read(...args) { live(); return owner.read(...args); },
    discover(...args) { live(); return owner.discover(...args); },
    executeApplicationRead(...args) { live(); return owner.executeApplicationRead(...args); },
    follow(...args) { live(); return owner.follow(...args); },
    selectFactor(...args) { live(); return owner.selectFactor(...args); },
    continueOtp(...args) { live(); return owner.continueOtp(...args); },
    close,
    async drainFailedCleanup(...args) {
      if (args.length) fail('invalid', 'cleanup accepts no caller arguments');
      await close();
      return Object.freeze({ remaining: 0 });
    },
  });
}
