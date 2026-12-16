// Command client for an ALREADY broker-prepared coordinator. The request file
// contains public commitments, not credential custody or an authority grant.
// The private owner must independently match its original committed start.
// A validated response is the selected peer's reported projection, not proof
// of peer identity, broker authentication or an installed/native execution.
import { constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelProductRead, validateBrowserKernelProductStart, validateBrowserKernelProductApplicationRead } from './browser-kernel-product-manager.mjs';
import { lowerBrowserKernelCandidateLoginCommand } from './browser-kernel-login-command.mjs';
import { snapshotBrowserKernelPrivateOwnerResult } from './browser-kernel-private-owner-result.mjs';
import { requestCoordinator } from './job-coordinator.mjs';
import { snapshotBrowserKernelApplicationRequest, snapshotBrowserKernelApplicationResponse } from './browser-kernel-application-request.mjs';

const MAX_REQUEST_BYTES = 96 * 1024;
const SAFE_REFUSALS = new Set([
  'browser_kernel_product_unavailable',
  'browser_kernel_private_coordinator_start_mismatch',
  'browser_kernel_private_coordinator_start_replayed',
  'browser_kernel_private_coordinator_busy',
  'browser_kernel_private_coordinator_closed',
  'browser_kernel_private_coordinator_flow_mismatch',
  'browser_kernel_private_coordinator_not_started',
  'browser_kernel_private_coordinator_intent_mismatch',
  'browser_kernel_private_coordinator_authentication_required',
  'browser_kernel_private_coordinator_target_mismatch',
  'browser_kernel_private_coordinator_application_read_unavailable',
  'browser_kernel_private_coordinator_discovery_unavailable',
  'browser_kernel_private_coordinator_challenge_not_current',
  'browser_kernel_private_coordinator_private_factor_required',
  'browser_kernel_private_coordinator_factor_expired',
  'browser_kernel_private_coordinator_factor_already_staged',
]);
const ACTION_FIELDS = Object.freeze({ start: [], status: [], close: [], discover: [],
  continue: ['challengeSha256', 'factorRef'], select: ['challengeSha256', 'method'], read: ['targetUrl'],
  application: ['operationId', 'arguments', 'executeRead'],
  'execute-read': ['operationId', 'arguments'] });
const RESULT_METHOD = Object.freeze({ start: 'start', status: 'status', continue: 'continueOtp', select: 'selectFactor', read: 'read', discover: 'discover', 'execute-read': 'executeApplicationRead' });
const sha = value => createHash('sha256').update(value).digest('hex');

export class BrowserKernelCommittedLoginClientError extends Error {
  constructor(code, message) { super(message); this.name = 'BrowserKernelCommittedLoginClientError'; this.code = code; }
}
const invalid = () => { throw new BrowserKernelCommittedLoginClientError(
  'browser_kernel_committed_login_request_invalid', 'committed login requires a bounded canonical ProductStart file and an explicit socket'); };
const unconfirmed = action => new BrowserKernelCommittedLoginClientError(
  `browser_kernel_committed_login_${action}_unconfirmed`, `committed ${action} outcome is unconfirmed; do not automatically resubmit`);
const snapshotOptions = { fail: invalid, code: 'browser_kernel_committed_login_request_invalid', field: 'committed login' };

async function readRequest(requestPath) {
  let file;
  const bytes = Buffer.alloc(MAX_REQUEST_BYTES + 1);
  try {
    file = await open(requestPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await file.stat();
    if (!before.isFile() || before.size < 1 || before.size > MAX_REQUEST_BYTES) invalid();
    let total = 0;
    while (total < bytes.length) {
      const { bytesRead } = await file.read(bytes, total, bytes.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    const after = await file.stat();
    if (total !== before.size || total > MAX_REQUEST_BYTES || after.size !== before.size
      || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) invalid();
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, total));
    const input = JSON.parse(text);
    const selected = validateBrowserKernelProductStart(input);
    // Reject duplicate keys, BOM/trailing bytes and URL normalization rather
    // than quietly changing any broker-committed v1/v2 field.
    if (canonicalJson(input) !== text || canonicalJson(selected) !== text) invalid();
    return selected;
  } catch { invalid(); }
  finally {
    bytes.fill(0);
    try { await file?.close(); } catch { invalid(); }
  }
}

export async function runBrowserKernelCommittedLoginStart(value) {
  if (arguments.length !== 1) invalid();
  const input = snapshotBrowserKernelExactRecord(value, ['requestPath', 'socketPath'], snapshotOptions);
  return runBrowserKernelCommittedLoginCommand({ ...input, action: 'start' });
}

export async function runBrowserKernelCommittedApplicationCommand(value) {
  if (arguments.length !== 1) invalid();
  const input = snapshotBrowserKernelExactRecord(value,
    ['requestPath', 'socketPath', 'operationId', 'arguments', 'executeRead'], snapshotOptions);
  return runBrowserKernelCommittedLoginCommand({ ...input, action: 'application' });
}

function operation(request, input) {
  if (input.action === 'application') return snapshotBrowserKernelApplicationRequest({
    schema: 'apc-browser-kernel-application-request.v1', start: request,
    operationId: input.operationId, arguments: input.arguments, executeRead: input.executeRead,
  });
  if (input.action === 'start') return request;
  if (input.action === 'status' || input.action === 'close') return { flowId: request.flowId };
  if (input.action === 'discover') return { flowId: request.flowId, intentSha256: request.intentSha256 };
  if (input.action === 'execute-read') return validateBrowserKernelProductApplicationRead({
    schema: 'apc-browser-kernel-product-read.v1', flowId: request.flowId,
    targetUrl: request.targetUrl, intentSha256: request.intentSha256,
    operationId: input.operationId, arguments: input.arguments,
  });
  if (input.action === 'read') {
    const value = { schema: 'apc-browser-kernel-product-read.v1', flowId: request.flowId,
      targetUrl: input.targetUrl, intentSha256: request.intentSha256 };
    const selected = validateBrowserKernelProductRead(value);
    if (canonicalJson(value) !== canonicalJson(selected)) invalid();
    return selected;
  }
  // Reuse inert field validation only. A candidate is never treated as a grant;
  // the prepared private owner still checks the current challenge and custody.
  const selected = lowerBrowserKernelCandidateLoginCommand({ action: input.action,
    requestedFlowId: request.flowId, requestedChallengeSha256: input.challengeSha256,
    ...(input.action === 'continue' ? { factorRef: input.factorRef } : { method: input.method }) });
  return { schema: input.action === 'continue' ? 'apc-browser-kernel-product-factor.v1'
    : 'apc-browser-kernel-product-factor-selection.v1', flowId: request.flowId,
  challengeSha256: selected.requestedChallengeSha256,
  ...(input.action === 'continue' ? { factorRef: selected.factorRef } : { method: selected.method }) };
}

export async function runBrowserKernelCommittedLoginCommand(value) {
  if (arguments.length !== 1) invalid();
  const candidate = snapshotBrowserKernelPlainData(value, snapshotOptions);
  if (candidate === null || typeof candidate !== 'object' || typeof candidate.action !== 'string'
    || !Object.hasOwn(ACTION_FIELDS, candidate.action)) invalid();
  const input = snapshotBrowserKernelExactRecord(candidate,
    ['action', 'requestPath', 'socketPath', ...ACTION_FIELDS[candidate.action]], snapshotOptions);
  for (const field of ['requestPath', 'socketPath']) {
    const path = input[field];
    if (typeof path !== 'string' || !isAbsolute(path) || resolve(path) !== path || path.includes('\0')
      || Buffer.byteLength(path) > (field === 'socketPath' ? 96 : 4096)) invalid();
  }
  const request = await readRequest(input.requestPath);
  let payload;
  try { payload = operation(request, input); } catch { invalid(); }
  let result;
  try {
    // Fixed source-owned transport, one command, no fallback or automatic retry.
    result = await requestCoordinator({ socketPath: input.socketPath,
      command: input.action === 'application' ? 'browser.app.compile' : `browser.auth.${input.action}`,
      payload, timeoutMs: 180_000 });
  } catch (error) {
    if (SAFE_REFUSALS.has(error?.code)) throw new BrowserKernelCommittedLoginClientError(
      error.code, `the selected coordinator refused committed ${input.action}`);
    throw unconfirmed(input.action);
  }
  try {
    if (input.action === 'application') return snapshotBrowserKernelApplicationResponse(result, payload);
    if (input.action === 'close') {
      const closed = snapshotBrowserKernelExactRecord(result, ['status', 'flowId'], snapshotOptions);
      if (closed.status !== 'closed' || closed.flowId !== request.flowId) invalid();
      // This is a reported close, not an independently observed teardown.
      return closed;
    }
    const selected = snapshotBrowserKernelPrivateOwnerResult(result, { method: RESULT_METHOD[input.action], flowId: request.flowId,
      intentSha256: request.intentSha256, accountBindingSha256: request.accountBindingSha256 });
    if (input.action === 'read' && (selected.targetUrlSha256 !== sha(payload.targetUrl)
      || selected.originSha256 !== sha(new URL(payload.targetUrl).origin))) invalid();
    if (input.action === 'discover' && selected.targetUrlSha256 !== sha(request.targetUrl)) invalid();
    if (input.action === 'execute-read' && (selected.targetUrlSha256 !== sha(request.targetUrl)
      || selected.selectedOperationId !== payload.operationId
      || selected.argumentsSha256 !== sha(canonicalJson(payload.arguments)))) invalid();
    // Status/MFA projections carry no account/intent echo. Their fixed shape
    // and flow can be checked; those absent commitments cannot be re-attested.
    return selected;
  } catch { throw unconfirmed(input.action); }
}
