// Internal transfer from already-held APC custody. A brand prevents accidental
// substitution/reuse; it does NOT attest a broker or authorize a human request.
import { types } from 'node:util';
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { EphemeralFormCredential, brokerAccountBinding } from './credential-packet.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { lowerBrowserKernelCandidateLoginCommand } from './browser-kernel-login-command.mjs';
import { snapshotBrowserKernelUpstreamTlsTrust } from './browser-kernel-upstream-tls-trust.mjs';
import { validateBrowserKernelProductStart } from './browser-kernel-product-manager.mjs';
const TRANSFERS = new WeakMap(), CLAIMED = new WeakSet();
const fail = () => { throw Object.assign(new Error('private owner custody transfer is invalid'), { code: 'browser_kernel_private_owner_transfer_invalid' }); };
const options = { fail, code: 'browser_kernel_private_owner_transfer_invalid', field: 'private owner custody' };
const FIELDS = ['requestId', 'targetUrl', 'credentialOrigin', 'allowedOrigins', 'credentialRef', 'intent'];
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
export const BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES = 96 * 1024;
export function snapshotBrowserKernelPrivateOwnerRequest(value) {
  if (arguments.length !== 1) fail();
  const shape = snapshotBrowserKernelShallowRecord(value, options);
  // A trusted broker may already have committed the flow and intent digest.
  // Preserve that exact structured selection; never invent plaintext intent or
  // derive a replacement flow. This format does not authenticate its producer.
  if (shape.schema === 'apc-private-owner-committed-start.v1') {
    const request = snapshotBrowserKernelExactRecord(shape, ['schema', 'requestId', 'expectedStart'], options);
    if (typeof request.requestId !== 'string' || !UUID.test(request.requestId)) fail();
    let start;
    try { start = validateBrowserKernelProductStart(request.expectedStart); } catch { fail(); }
    const accountBindingSha256 = createHash('sha256')
      .update(canonicalJson(brokerAccountBinding(start.credentialRef, new URL(start.targetUrl).origin))).digest('hex');
    // The validator normalizes URLs for other callers. A committed start must
    // already be canonical: normalization here would change the broker's bytes.
    if (canonicalJson(start) !== canonicalJson(request.expectedStart)
      || start.accountBindingSha256 !== accountBindingSha256) fail();
    const envelope = { schema: 'apc-private-parent-intent.v3', handoffExpiresAtMs: Number.MAX_SAFE_INTEGER,
      deploymentRecordSha256: '0'.repeat(64), request };
    if (Buffer.byteLength(canonicalJson(envelope), 'utf8') > BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES) fail();
    return request;
  }
  const hasTrust = Object.hasOwn(shape, 'upstreamTlsTrust');
  const request = snapshotBrowserKernelExactRecord(shape, [...FIELDS, ...(hasTrust ? ['upstreamTlsTrust'] : [])], options);
  if (typeof request.requestId !== 'string' || !UUID.test(request.requestId)) fail();
  lowerBrowserKernelCandidateLoginCommand({ action: 'start', requestedFlowId: null,
    targetUrl: request.targetUrl, requestedCredentialOrigin: request.credentialOrigin,
    requestedOrigins: request.allowedOrigins, credentialRef: request.credentialRef, intent: request.intent });
  let snapshot = request;
  if (hasTrust) {
    const origins = [...new Set([new URL(request.targetUrl).origin, request.credentialOrigin, ...request.allowedOrigins])].sort();
    try {
      snapshot = Object.freeze({ ...request, upstreamTlsTrust: snapshotBrowserKernelUpstreamTlsTrust(request.upstreamTlsTrust, origins) });
    } catch { fail(); }
  }
  // Individual field limits do not bound their combined canonical wire size.
  // Reserve the largest valid timestamp and fixed deployment commitment before
  // claiming custody or preparing an installed process. This changes no digest.
  const envelope = { schema: hasTrust ? 'apc-private-parent-intent.v2' : 'apc-private-parent-intent.v1',
    handoffExpiresAtMs: Number.MAX_SAFE_INTEGER, deploymentRecordSha256: '0'.repeat(64), request: snapshot };
  if (Buffer.byteLength(canonicalJson(envelope), 'utf8') > BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES) fail();
  return snapshot;
}
export function browserKernelPrivateOwnerRequestDigest(request) {
  const snapshot = snapshotBrowserKernelPrivateOwnerRequest(request);
  // Keep legacy six-field identities byte-for-byte stable. Explicit trust is a
  // different context and binds every existing credential/factor/ledger consumer.
  const domain = snapshot.schema === 'apc-private-owner-committed-start.v1' ? 'APC-PRIVATE-OWNER-REQUEST-V3\0'
    : Object.hasOwn(snapshot, 'upstreamTlsTrust') ? 'APC-PRIVATE-OWNER-REQUEST-V2\0' : 'APC-PRIVATE-OWNER-REQUEST-V1\0';
  return createHash('sha256').update(domain).update(canonicalJson(snapshot)).digest('hex');
}
export function createBrowserKernelPrivateOwnerFormTransfer(value) {
  if (arguments.length !== 1) fail();
  const fields = snapshotBrowserKernelShallowRecord(value, options);
  if (Reflect.ownKeys(fields).sort().join(',') !== 'credential,request') fail();
  const request = snapshotBrowserKernelPrivateOwnerRequest(fields.request), credential = fields.credential;
  const credentialRef = request.schema === 'apc-private-owner-committed-start.v1'
    ? request.expectedStart.credentialRef : request.credentialRef;
  if (!credential || types.isProxy(credential) || Object.getPrototypeOf(credential) !== EphemeralFormCredential.prototype
    || CLAIMED.has(credential)) fail();
  const descriptors = Object.getOwnPropertyDescriptors(credential);
  if (Reflect.ownKeys(descriptors).sort().join(',') !== 'destroyed,password,reference,username'
    || Object.values(descriptors).some(item => !Object.hasOwn(item, 'value') || !item.enumerable || !item.writable)
    || descriptors.destroyed.value !== false || descriptors.reference.value !== credentialRef) fail();
  const username = descriptors.username.value, password = descriptors.password.value;
  if (types.isProxy(username) || types.isProxy(password) || !Buffer.isBuffer(username) || !Buffer.isBuffer(password)
    || username.length < 1 || username.length > 4096 || password.length < 1 || password.length > 16384) fail();
  CLAIMED.add(credential);
  let frame;
  try {
    frame = Buffer.alloc(17 + username.length + password.length); frame.write('KVUWC001', 0, 'ascii'); frame[8] = 3;
    frame.writeUInt32BE(username.length, 9); frame.writeUInt32BE(password.length, 13);
    Buffer.prototype.copy.call(username, frame, 17); Buffer.prototype.copy.call(password, frame, 17 + username.length);
    const handle = Object.freeze({});
    const timer = setTimeout(() => { frame.fill(0); TRANSFERS.delete(handle); }, 5000); timer.unref();
    TRANSFERS.set(handle, { frame, timer, expiresAtMs: Date.now() + 5000,
      requestSha256: browserKernelPrivateOwnerRequestDigest(request) });
    return handle;
  } catch (error) { frame?.fill(0); throw error; }
  finally { Buffer.prototype.fill.call(username, 0); Buffer.prototype.fill.call(password, 0); credential.destroyed = true; }
}
// Only trusted parent composition imports this private consumer; never expose it
// through the public APC command/router or return its bytes to an agent.
export function consumeBrowserKernelPrivateOwnerFormTransfer(handle, request) {
  if (arguments.length !== 2 || types.isProxy(handle)) fail();
  const item = TRANSFERS.get(handle);
  if (!item) fail();
  TRANSFERS.delete(handle); clearTimeout(item.timer);
  try { if (Date.now() >= item.expiresAtMs || item.requestSha256 !== browserKernelPrivateOwnerRequestDigest(request)) fail(); }
  catch (error) { item.frame.fill(0); throw error; }
  return item.frame;
}

// Cancellation destroys only this exact unconsumed private transfer. It never
// recreates custody, refunds a claimed credential, or closes a descriptor.
export function destroyBrowserKernelPrivateOwnerFormTransfer(handle) {
  if (arguments.length !== 1 || types.isProxy(handle)) fail();
  const item = TRANSFERS.get(handle);
  if (!item) return;
  TRANSFERS.delete(handle); clearTimeout(item.timer); item.frame.fill(0);
}
