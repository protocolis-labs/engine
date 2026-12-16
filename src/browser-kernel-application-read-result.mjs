// Public data projections, not execution capabilities. Response-derived result
// data is intentional; source artifacts, transport locators and handles are not.
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { browserKernelDiscoveryParameterName } from './browser-kernel-discovery-result.mjs';

const SHA = /^[a-f0-9]{64}$/u;
const OPERATION = /^apc-operation:[a-f0-9]{64}$/u;
const CAPABILITY = /^cap_sha256:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => typeof value === 'string' && SHA.test(value);
const fail = () => { throw Object.assign(new Error('kernel application read data is invalid'), {
  code: 'browser_kernel_application_read_result_invalid',
}); };
const options = { fail, code: 'browser_kernel_application_read_result_invalid', field: 'kernel application read data' };
const exact = (value, keys) => snapshotBrowserKernelExactRecord(value, keys, options);
export const BROWSER_KERNEL_APPLICATION_READ_RESULT_MAX_BYTES = 120 * 1024;

export function snapshotBrowserKernelApplicationReadSelection(value) {
  const selection = exact(value, ['operationId', 'arguments']);
  if (typeof selection.operationId !== 'string' || !OPERATION.test(selection.operationId)
    || !selection.arguments || Array.isArray(selection.arguments) || typeof selection.arguments !== 'object'
    || Object.keys(selection.arguments).length > 64
    || Object.entries(selection.arguments).some(([name, arg]) => !browserKernelDiscoveryParameterName(name)
      || typeof arg !== 'string' || Buffer.byteLength(arg) > 4096)
    || Buffer.byteLength(canonicalJson(selection)) > 32 * 1024) fail();
  return selection;
}

export function snapshotBrowserKernelApplicationReadResult(value) {
  const result = exact(value, ['schema', 'flowId', 'intentSha256', 'targetUrlSha256',
    'selectedOperationId', 'argumentsSha256', 'status', 'result', 'resultSha256', 'verification', 'provenance',
    'dispatchCount', 'replayCount', 'operationExecuted', 'taskPlanningUsed', 'browserAuthority']);
  if (result.schema !== 'apc-browser-kernel-private-application-read-result.v1'
    || typeof result.flowId !== 'string' || !UUID.test(result.flowId)
    || !digest(result.intentSha256) || !digest(result.targetUrlSha256)
    || typeof result.selectedOperationId !== 'string' || !OPERATION.test(result.selectedOperationId)
    || !digest(result.argumentsSha256)
    || result.status !== 'verified_read' || !digest(result.resultSha256)
    || result.resultSha256 !== hash(canonicalJson(result.result))
    || result.dispatchCount !== 1 || result.replayCount !== 0 || result.operationExecuted !== true
    || result.taskPlanningUsed !== false || result.browserAuthority !== false) fail();
  const proof = exact(result.verification, ['qualification', 'independentGoalVerification',
    'capabilityId', 'artifactSetSha256', 'proofStateSha256', 'requestSha256', 'responseBodySha256', 'attemptId']);
  if (proof.qualification !== 'source_bound_response_representation' || proof.independentGoalVerification !== false
    || typeof proof.capabilityId !== 'string' || !CAPABILITY.test(proof.capabilityId)
    || !['artifactSetSha256', 'proofStateSha256', 'requestSha256', 'responseBodySha256'].every(key => digest(proof[key]))
    || typeof proof.attemptId !== 'string' || !UUID.test(proof.attemptId)) fail();
  const provenance = exact(result.provenance, ['bodyExposure', 'rawArtifactsIncluded', 'reusableProtocolAuthority']);
  if (provenance.bodyExposure !== 'session_private' || provenance.rawArtifactsIncluded !== false
    || provenance.reusableProtocolAuthority !== false
    || Buffer.byteLength(canonicalJson(result)) > BROWSER_KERNEL_APPLICATION_READ_RESULT_MAX_BYTES) fail();
  return result;
}
