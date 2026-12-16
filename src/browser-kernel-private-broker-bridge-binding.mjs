// Pure, explicit Mac-to-guest bootstrap correspondence. This record carries
// two independently canonical v1 bootstraps; it never rewrites either one,
// opens a transport, authenticates a peer, or selects an authority.
import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { snapshotBrowserKernelPrivateBrokerBootstrap } from './browser-kernel-private-broker-bootstrap.mjs';

const SCHEMA = 'apc-private-broker-bridge-binding.v1';
const FIELDS = Object.freeze([
  'schema', 'vmGeneration', 'serviceGeneration', 'deploymentSha256', 'hostBootstrap', 'guestBootstrap',
]);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const BOOTSTRAP_MAX_BYTES = 96 * 1024;
const HEADER_MAX_BYTES = 4 * 1024;
export const BROWSER_KERNEL_PRIVATE_BROKER_BRIDGE_BINDING_MAX_BYTES = (2 * BOOTSTRAP_MAX_BYTES) + HEADER_MAX_BYTES;
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;

export class BrowserKernelPrivateBrokerBridgeBindingError extends Error {
  constructor(code = 'browser_kernel_private_broker_bridge_binding_invalid') {
    super('private broker bridge binding is invalid');
    this.name = 'BrowserKernelPrivateBrokerBridgeBindingError';
    this.code = code;
  }
}

const fail = () => { throw new BrowserKernelPrivateBrokerBridgeBindingError(); };
const options = Object.freeze({ fail, code: 'browser_kernel_private_broker_bridge_binding_invalid', field: 'private broker bridge binding' });

function canonical(value) {
  try { return canonicalJson(value, { maxBytes: BROWSER_KERNEL_PRIVATE_BROKER_BRIDGE_BINDING_MAX_BYTES }); }
  catch { fail(); }
}

function bootstrap(value) {
  try { return snapshotBrowserKernelPrivateBrokerBootstrap(value); }
  catch { fail(); }
}

function sameStart(host, guest) {
  // The bootstrap validator separately checks each account binding against its
  // own start. This additional equality join prevents a path translation from
  // becoming a different committed target, account, flow, or intent.
  return canonicalJson(host.expectedStart, { maxBytes: BOOTSTRAP_MAX_BYTES })
    === canonicalJson(guest.expectedStart, { maxBytes: BOOTSTRAP_MAX_BYTES });
}

/** Snapshots an inert correspondence record. A producer must explicitly select
 * this v1 record; callers cannot use it to change either v1 bootstrap path. */
export function snapshotBrowserKernelPrivateBrokerBridgeBinding(value) {
  if (arguments.length !== 1) fail();
  let record;
  try { record = snapshotBrowserKernelExactRecord(value, FIELDS, options); }
  catch { fail(); }
  if (record.schema !== SCHEMA || typeof record.vmGeneration !== 'string' || !UUID.test(record.vmGeneration)
    || typeof record.serviceGeneration !== 'string' || !UUID.test(record.serviceGeneration)
    || record.vmGeneration === record.serviceGeneration || typeof record.deploymentSha256 !== 'string'
    || !SHA256.test(record.deploymentSha256)) fail();
  const hostBootstrap = bootstrap(record.hostBootstrap);
  const guestBootstrap = bootstrap(record.guestBootstrap);
  try {
    if (!sameStart(hostBootstrap, guestBootstrap)
      || hostBootstrap.credentialRef !== guestBootstrap.credentialRef
      || hostBootstrap.coordinatorOptions.ownerGeneration !== guestBootstrap.coordinatorOptions.ownerGeneration
      || hostBootstrap.readyNonceSha256 !== guestBootstrap.readyNonceSha256
      || hostBootstrap.allowLoopbackHttp !== guestBootstrap.allowLoopbackHttp) fail();
  } catch (error) {
    if (error instanceof BrowserKernelPrivateBrokerBridgeBindingError) throw error;
    fail();
  }
  const result = Object.freeze({ schema: SCHEMA, vmGeneration: record.vmGeneration,
    serviceGeneration: record.serviceGeneration, deploymentSha256: record.deploymentSha256,
    hostBootstrap, guestBootstrap });
  // Bound the combined record independently of each valid bootstrap. The
  // header allowance is intentionally fixed rather than a caller option.
  canonical(result);
  return result;
}

export function encodeBrowserKernelPrivateBrokerBridgeBinding(value) {
  if (arguments.length !== 1) fail();
  const snapshot = snapshotBrowserKernelPrivateBrokerBridgeBinding(value);
  return Buffer.from(canonical(snapshot), 'utf8');
}

function ordinaryBuffer(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) fail();
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  if (length < 1 || length > BROWSER_KERNEL_PRIVATE_BROKER_BRIDGE_BINDING_MAX_BYTES) fail();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some((key, index) => key !== String(index))) fail();
  return length;
}

export function decodeBrowserKernelPrivateBrokerBridgeBinding(bytes) {
  if (arguments.length !== 1) fail();
  let text;
  try {
    ordinaryBuffer(bytes);
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const result = snapshotBrowserKernelPrivateBrokerBridgeBinding(JSON.parse(text));
    if (canonical(result) !== text) fail();
    return result;
  } catch (error) {
    if (error instanceof BrowserKernelPrivateBrokerBridgeBindingError) throw error;
    fail();
  }
}

/** A domain-separated commitment for an externally authenticated carrier join.
 * It is not a peer identity, authority grant, or deployment attestation. */
export function browserKernelPrivateBrokerBridgeBindingDigest(value) {
  if (arguments.length !== 1) fail();
  const snapshot = snapshotBrowserKernelPrivateBrokerBridgeBinding(value);
  return createHash('sha256').update('APC-PRIVATE-BROKER-BRIDGE-BINDING-V1\0', 'utf8')
    .update(canonical(snapshot), 'utf8').digest('hex');
}
