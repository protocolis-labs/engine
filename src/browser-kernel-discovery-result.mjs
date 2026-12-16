// Bounded catalog data, never dispatch authority or private response bodies.
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const SHA = /^[a-f0-9]{64}$/u;
const OPERATION = /^apc-operation:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const digest = value => typeof value === 'string' && SHA.test(value);
// The inherited owner channel admits 128 KiB for the whole response envelope.
// Leave a fixed framing reserve; a valid catalog must not fail only in IPC.
export const BROWSER_KERNEL_DISCOVERY_MAX_BYTES = 120 * 1024;
export const browserKernelDiscoveryParameterName = value => typeof value === 'string'
  && /^[\p{L}\p{N}_$@][\p{L}\p{N}_.$@\[\]-]{0,127}$/u.test(value) && Buffer.byteLength(value) <= 512;
const fail = () => { throw Object.assign(new Error('kernel discovery result is not a bounded catalog'), {
  code: 'browser_kernel_discovery_result_invalid',
}); };
const options = { fail, code: 'browser_kernel_discovery_result_invalid', field: 'kernel discovery result' };
const exact = (value, keys) => snapshotBrowserKernelExactRecord(value, keys, options);

export function snapshotBrowserKernelDiscoveryResult(value) {
  const input = exact(value, ['schema', 'flowId', 'intentSha256', 'targetUrlSha256', 'status',
    'catalog', 'provenance', 'operationExecuted', 'taskPlanningUsed', 'browserAuthority']);
  if (input.schema !== 'apc-browser-kernel-private-discovery-result.v1'
    || typeof input.flowId !== 'string' || !UUID.test(input.flowId)
    || !digest(input.intentSha256) || !digest(input.targetUrlSha256)
    || input.operationExecuted !== false || input.taskPlanningUsed !== false || input.browserAuthority !== false) fail();
  const provenance = exact(input.provenance, ['bodyExposure', 'reusableProtocolAuthority', 'rawArtifactsIncluded']);
  if (provenance.bodyExposure !== 'session_private' || provenance.reusableProtocolAuthority !== false
    || provenance.rawArtifactsIncluded !== false) fail();
  const catalog = exact(input.catalog, ['schema', 'artifactSetSha256', 'operations', 'dispatchAuthority']);
  if (catalog.schema !== 'apc-application-operation-catalog.v1' || !digest(catalog.artifactSetSha256)
    || catalog.dispatchAuthority !== false || !Array.isArray(catalog.operations) || catalog.operations.length > 1024
    || input.status !== (catalog.operations.length ? 'catalog_discovered' : 'no_callable_operations')) fail();
  const ids = new Set();
  for (const value of catalog.operations) {
    const operation = exact(value, ['operationId', 'protocol', 'method', 'effectClass', 'functionHint',
      'parameterNames', 'dispatchAuthority']);
    if (typeof operation.operationId !== 'string' || !OPERATION.test(operation.operationId)
      || ids.has(operation.operationId) || operation.dispatchAuthority !== false
      || !Array.isArray(operation.parameterNames) || operation.parameterNames.length > 64
      || operation.parameterNames.some(name => !browserKernelDiscoveryParameterName(name))
      || operation.functionHint !== null && (typeof operation.functionHint !== 'string'
        || !/^[A-Za-z_$][A-Za-z0-9_.$-]{0,127}$/u.test(operation.functionHint))) fail();
    ids.add(operation.operationId);
    for (const field of ['protocol', 'method', 'effectClass']) {
      if (operation[field] !== null && (typeof operation[field] !== 'string'
        || !/^[A-Za-z_][A-Za-z0-9_-]{0,47}$/u.test(operation[field]))) fail();
    }
  }
  if (Buffer.byteLength(canonicalJson(input)) > BROWSER_KERNEL_DISCOVERY_MAX_BYTES) fail();
  return input;
}
