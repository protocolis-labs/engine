// The application front door is a fixed projection over one already prepared
// owner. This DTO carries commitments, never a session, callback or admission.
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelProductStart } from './browser-kernel-product-manager.mjs';
import { snapshotBrowserKernelApplicationReadSelection } from './browser-kernel-application-read-result.mjs';
import { snapshotBrowserKernelPrivateOwnerResult } from './browser-kernel-private-owner-result.mjs';

const fail = () => { throw Object.assign(new Error('committed application request or response is invalid'), {
  code: 'browser_kernel_application_request_invalid',
}); };
const options = { fail, code: 'browser_kernel_application_request_invalid', field: 'committed application' };
const sha = value => createHash('sha256').update(value).digest('hex');

export function snapshotBrowserKernelApplicationRequest(value) {
  const input = snapshotBrowserKernelExactRecord(value,
    ['schema', 'start', 'operationId', 'arguments', 'executeRead'], options);
  if (input.schema !== 'apc-browser-kernel-application-request.v1') fail();
  const start = validateBrowserKernelProductStart(input.start);
  if (canonicalJson(start) !== canonicalJson(input.start)) fail();
  if (input.executeRead === true) {
    snapshotBrowserKernelApplicationReadSelection({ operationId: input.operationId, arguments: input.arguments });
  } else if (input.executeRead !== false || input.operationId !== null) fail();
  else snapshotBrowserKernelExactRecord(input.arguments, [], options);
  return input;
}

export function snapshotBrowserKernelApplicationResponse(value, request) {
  const selected = snapshotBrowserKernelApplicationRequest(request);
  const input = snapshotBrowserKernelPlainData(value, options);
  const start = selected.start;
  const binding = { flowId: start.flowId, intentSha256: start.intentSha256,
    accountBindingSha256: start.accountBindingSha256 };
  if (input?.schema === 'apc-browser-kernel-product-flow.v1') {
    // An authentication success alone is not application success. The owner
    // must continue to discovery or the selected read before returning success.
    if (!['mfa_required', 'factor_rejected'].includes(input.status)) fail();
    return snapshotBrowserKernelPrivateOwnerResult(input, { ...binding, method: 'start' });
  }
  if (input?.schema === 'apc-browser-kernel-product-flow-status.v1') {
    if (input.state === 'authenticated_verified') fail();
    return snapshotBrowserKernelPrivateOwnerResult(input, { ...binding, method: 'status' });
  }
  const result = snapshotBrowserKernelPrivateOwnerResult(input, { ...binding,
    method: selected.executeRead ? 'executeApplicationRead' : 'discover' });
  if (result.targetUrlSha256 !== sha(start.targetUrl)
    || selected.executeRead && (result.selectedOperationId !== selected.operationId
      || result.argumentsSha256 !== sha(canonicalJson(selected.arguments)))) fail();
  return result;
}
