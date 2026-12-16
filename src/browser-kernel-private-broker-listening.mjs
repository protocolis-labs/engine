// Parses only the generation-bound, credential-free listening metadata written
// by the installed guest bridge service to the VM owner's console.  A matching
// record is neither VM/peer authentication nor an authority grant.
import { posix } from 'node:path';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const SCHEMA = 'apc-private-broker-bridge-listening.v1';
const BASE = '/var/lib/apc/browser-kernel/bridge';
const PORT = 49171;
const MAX_LINE_BYTES = 4096;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const RECORD_FIELDS = Object.freeze([
  'schema', 'vmGeneration', 'serviceGeneration', 'deploymentSha256',
  'coordinatorSocketPath', 'journalPath', 'keyPath', 'factorSocketPath',
  'port', 'browserAuthority',
]);
const EXPECTED_FIELDS = Object.freeze(['vmGeneration', 'serviceGeneration', 'deploymentSha256']);
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;

export const BROWSER_KERNEL_PRIVATE_BROKER_LISTENING_MAX_LINE_BYTES = MAX_LINE_BYTES;

export class BrowserKernelPrivateBrokerListeningError extends Error {
  constructor() {
    super('private broker listening record is invalid');
    this.name = 'BrowserKernelPrivateBrokerListeningError';
    this.code = 'browser_kernel_private_broker_listening_invalid';
  }
}

const fail = () => { throw new BrowserKernelPrivateBrokerListeningError(); };
const options = Object.freeze({ fail, code: 'browser_kernel_private_broker_listening_invalid',
  field: 'private broker listening record' });

function pathValue(value, maximumBytes) {
  // Match the broker bootstrap's lexical path rules before joining the
  // source-owned generation directory below.
  if (typeof value !== 'string' || value.includes('\0') || value === '/' || value.endsWith('/')
    || !posix.isAbsolute(value) || posix.normalize(value) !== value
    || Buffer.byteLength(value, 'utf8') > maximumBytes) fail();
  return value;
}

function generation(value) {
  if (typeof value !== 'string' || !UUID.test(value)) fail();
  return value;
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function exact(value, keys, field) {
  try {
    return snapshotBrowserKernelExactRecord(value, keys, { ...options, field });
  } catch { fail(); }
}

function expectedPaths(serviceGeneration) {
  const root = `${BASE}/${serviceGeneration}`;
  return Object.freeze({
    coordinatorSocketPath: `${root}/c.sock`,
    journalPath: `${root}/journal.sqlite`,
    keyPath: `${root}/key.json`,
    factorSocketPath: `${root}/f.sock`,
  });
}

/** Snapshots a previously bound owned-VM/service tuple, for checking a later
 * copy of its listening line. Linux boot/service UUIDs are discovered through
 * the owned console, not predicted by the Mac before boot; this helper does
 * not establish that provenance or make a self-reported tuple trustworthy. */
export function snapshotBrowserKernelPrivateBrokerListeningExpectation(value) {
  if (arguments.length !== 1) fail();
  const input = exact(value, EXPECTED_FIELDS, 'private broker listening expectation');
  const vmGeneration = generation(input.vmGeneration);
  const serviceGeneration = generation(input.serviceGeneration);
  if (vmGeneration === serviceGeneration) fail();
  return Object.freeze({ vmGeneration, serviceGeneration, deploymentSha256: digest(input.deploymentSha256) });
}

/** Validates the guest's exact emitted metadata shape.  This function does not
 * open a console, socket, VM, credential, or browser resource. */
export function snapshotBrowserKernelPrivateBrokerListeningRecord(value) {
  if (arguments.length !== 1) fail();
  const input = exact(value, RECORD_FIELDS, 'private broker listening record');
  const vmGeneration = generation(input.vmGeneration);
  const serviceGeneration = generation(input.serviceGeneration);
  if (vmGeneration === serviceGeneration || input.schema !== SCHEMA || input.port !== PORT
    || input.browserAuthority !== false) fail();
  const paths = Object.freeze({
    coordinatorSocketPath: pathValue(input.coordinatorSocketPath, 96),
    journalPath: pathValue(input.journalPath, 4096),
    keyPath: pathValue(input.keyPath, 4096),
    factorSocketPath: pathValue(input.factorSocketPath, 96),
  });
  if (new Set(Object.values(paths)).size !== 4) fail();
  const requiredPaths = expectedPaths(serviceGeneration);
  if (Object.keys(requiredPaths).some(key => paths[key] !== requiredPaths[key])) fail();
  const record = Object.freeze({ schema: SCHEMA, vmGeneration, serviceGeneration,
    deploymentSha256: digest(input.deploymentSha256), ...paths, port: PORT, browserAuthority: false });
  try { canonicalJson(record, { maxBytes: MAX_LINE_BYTES - 1 }); } catch { fail(); }
  return record;
}

function ordinaryLine(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) fail();
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  if (length < 2 || length > MAX_LINE_BYTES) fail();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some((key, index) => key !== String(index))) fail();
  return length;
}

function joined(record, expected) {
  const paths = expectedPaths(expected.serviceGeneration);
  if (record.vmGeneration !== expected.vmGeneration || record.serviceGeneration !== expected.serviceGeneration
    || record.deploymentSha256 !== expected.deploymentSha256
    || record.coordinatorSocketPath !== paths.coordinatorSocketPath || record.journalPath !== paths.journalPath
    || record.keyPath !== paths.keyPath || record.factorSocketPath !== paths.factorSocketPath) fail();
  return record;
}

/** Decodes one bounded canonical UTF-8 console line supplied by an already-owned
 * host console reader.  The returned record is metadata only. */
export function decodeBrowserKernelPrivateBrokerListeningLine(line, expectation) {
  if (arguments.length !== 2) fail();
  try {
    ordinaryLine(line);
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(line);
    if (!text.endsWith('\n') || text.slice(0, -1).includes('\n')) fail();
    const record = snapshotBrowserKernelPrivateBrokerListeningRecord(JSON.parse(text.slice(0, -1)));
    const expected = snapshotBrowserKernelPrivateBrokerListeningExpectation(expectation);
    if (`${canonicalJson(record, { maxBytes: MAX_LINE_BYTES - 1 })}\n` !== text) fail();
    return joined(record, expected);
  } catch (error) {
    if (error instanceof BrowserKernelPrivateBrokerListeningError) throw error;
    fail();
  }
}
