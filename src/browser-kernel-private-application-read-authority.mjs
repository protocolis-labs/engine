// Private owner composition: bind a genuine, already-dispatching selected read
// to the kernel transport. The read engine alone owns its journal settlement;
// this authority never creates a duplicate discovery attempt or grants a retry.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { isVerifiedReadApplicationExecutionPort,
  consumeVerifiedReadApplicationDispatchAuthority,
  assertVerifiedReadApplicationDispatchCurrent } from './verified-read-engine.mjs';
import { snapshotBrowserKernelApplicationReadBinding,
  browserKernelApplicationReadBindingSha256 } from './browser-kernel-private-artifact-lease.mjs';
import { isBrowserKernelMockttpApplicationReadAcquisitionPort,
  browserKernelMockttpApplicationReadAcquisitionPortMethods } from './browser-kernel-mockttp-outer-host.mjs';

const SHA = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => typeof value === 'string' && SHA.test(value);
const uuid = value => typeof value === 'string' && UUID.test(value);
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_REQUESTS = 256;
const AUTHORITIES = new WeakSet();
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const FILL = Uint8Array.prototype.fill;
function ordinaryBody(body, maxBytes) {
  if (!body || types.isProxy(body) || !Buffer.isBuffer(body) || Object.getPrototypeOf(body) !== Buffer.prototype) return false;
  const length = Reflect.apply(BYTE_LENGTH, body, []);
  if (length > maxBytes) return false;
  const keys = Reflect.ownKeys(body);
  return keys.length === length && keys.every(key => typeof key === 'string' && /^(?:0|[1-9][0-9]*)$/u.test(key));
}
function wipe(body) {
  if (body && !types.isProxy(body) && Buffer.isBuffer(body)) Reflect.apply(FILL, body, [0]);
}
function responseBodyForCleanup(response) {
  if (!response || typeof response !== 'object' || types.isProxy(response)) return null;
  const descriptor = Object.getOwnPropertyDescriptor(response, 'body');
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : null;
}
const fail = (suffix, message) => { throw Object.assign(new Error(message), {
  name: 'BrowserKernelPrivateApplicationReadAuthorityError',
  code: `browser_kernel_private_application_read_${suffix}`,
}); };
const exact = (value, keys, field) => snapshotBrowserKernelExactShallowRecord(value, keys, {
  fail: (_code, message) => fail('input_invalid', message),
  code: 'browser_kernel_private_application_read_input_invalid', field,
});
function integer(value, name, minimum, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail('input_invalid', `${name} is outside its bound`);
  return value;
}
function requestUrl(value, origin) {
  if (typeof value !== 'string' || Buffer.byteLength(value) > 4096) fail('request_invalid', 'read URL is not bounded');
  let parsed;
  try { parsed = new URL(value); } catch { fail('request_invalid', 'read URL is invalid'); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.href !== value || parsed.origin !== origin
    || parsed.username || parsed.password || parsed.hash) fail('request_invalid', 'read URL is outside the exact current origin');
  return parsed;
}
function sameAuthentication(a, b) {
  return a.sourceDocumentGeneration === b.sourceDocumentGeneration && a.expiresAtMs === b.expiresAtMs
    && a.effectivenessEvidenceSha256 === b.effectivenessEvidenceSha256 && a.accountBindingSha256 === b.accountBindingSha256;
}

function validateResponse(value, state) {
  const response = exact(value, ['requestId', 'status', 'finalUrl', 'headers', 'body', 'bodySha256',
    'compressedBytes', 'decodedBytes', 'receiptEvidence'], 'application read response');
  const { binding } = state;
  if (response.requestId !== binding.requestId || response.finalUrl !== binding.url
    || !Number.isSafeInteger(response.status) || response.status < 200 || response.status >= 300
    || !ordinaryBody(response.body, binding.maxBytes) || !digest(response.bodySha256) || hash(response.body) !== response.bodySha256
    || !Number.isSafeInteger(response.compressedBytes) || response.compressedBytes < 0
    || !Number.isSafeInteger(response.decodedBytes) || response.decodedBytes !== response.body.length
    || response.compressedBytes > binding.maxBytes || response.decodedBytes > binding.maxBytes) {
    fail('response_invalid', 'read response is detached from its execution transport');
  }
  const headers = exact(response.headers, ['content-type'], 'application read response headers');
  if (!['application/json; charset=utf-8', 'text/html; charset=utf-8',
    'application/xhtml+xml; charset=utf-8'].includes(headers['content-type'])) fail('response_invalid', 'read response media is unsupported');
  const evidence = exact(response.receiptEvidence, ['schema', 'leaseId', 'bindingSha256', 'requestId',
    'permitSha256', 'executionAuthoritySha256', 'sourceDocumentGeneration', 'sourceOriginSha256', 'targetUrlSha256',
    'bodySha256', 'compressedBytes', 'decodedBytes', 'contentType', 'statusCode', 'responseHeadersSha256',
    'transitionId', 'candidateSha256', 'receiptHmacSha256', 'evidenceSha256', 'egressProxySequence'], 'application read receipt');
  if (evidence.schema !== 'apc-browser-kernel-application-read-evidence.v1'
    || evidence.leaseId !== binding.leaseId || evidence.bindingSha256 !== browserKernelApplicationReadBindingSha256(binding)
    || evidence.requestId !== binding.requestId || evidence.permitSha256 !== binding.permitSha256
    || evidence.executionAuthoritySha256 !== binding.executionAuthoritySha256
    || evidence.sourceDocumentGeneration !== binding.sourceDocumentGeneration
    || evidence.sourceOriginSha256 !== hash(state.targetOrigin) || evidence.targetUrlSha256 !== hash(binding.url)
    || evidence.bodySha256 !== response.bodySha256 || evidence.compressedBytes !== response.compressedBytes
    || evidence.decodedBytes !== response.decodedBytes || evidence.contentType !== headers['content-type']
    || evidence.statusCode !== response.status || evidence.responseHeadersSha256 !== hash(canonicalJson(headers))
    || !uuid(evidence.transitionId) || !['candidateSha256', 'receiptHmacSha256', 'evidenceSha256'].every(key => digest(evidence[key]))
    || !Number.isSafeInteger(evidence.egressProxySequence) || evidence.egressProxySequence < 0) {
    fail('response_invalid', 'read response receipt does not match current execution');
  }
  return Object.freeze({ ...response, headers, receiptEvidence: evidence });
}

export function createBrowserKernelPrivateApplicationReadAuthority(configuration) {
  const { flowId, leaseId, intentSha256, targetOrigin, expiresAtMs, executionPort,
    getOuterPort, readAuthentication, assertLive, clock, commit } = exact(configuration,
  ['flowId', 'leaseId', 'intentSha256', 'targetOrigin', 'expiresAtMs', 'executionPort',
    'getOuterPort', 'readAuthentication', 'assertLive', 'clock', 'commit'], 'application read authority configuration');
  if (!uuid(flowId) || !uuid(leaseId) || !digest(intentSha256)
    || !isVerifiedReadApplicationExecutionPort(executionPort)
    || [getOuterPort, readAuthentication, assertLive, clock, commit].some(value => typeof value !== 'function')) {
    fail('configuration_invalid', 'application read authority requires genuine private dependencies');
  }
  if (typeof targetOrigin !== 'string' || requestUrl(`${targetOrigin}/`, targetOrigin).origin !== targetOrigin) {
    fail('configuration_invalid', 'application read origin is not canonical');
  }
  integer(expiresAtMs, 'flow expiry', 1);
  const executionOptions = Object.freeze({ executionPort, sessionScopeId: leaseId });
  const tickets = new WeakMap();
  const ownedBodies = new Set();
  let destroyed = false;
  let active = null;
  let sequence = 0;
  const live = () => {
    if (destroyed) fail('destroyed', 'application read authority is closed');
    assertLive();
    const now = integer(clock(), 'clock', 0);
    if (destroyed) fail('destroyed', 'application read authority closed during currentness check');
    if (now >= expiresAtMs) fail('expired', 'application read flow expired');
    return now;
  };
  const authentication = () => {
    const value = exact(readAuthentication(), ['sourceDocumentGeneration', 'expiresAtMs',
      'effectivenessEvidenceSha256', 'accountBindingSha256'], 'current authentication');
    integer(value.sourceDocumentGeneration, 'document generation', 1);
    integer(value.expiresAtMs, 'authentication expiry', 1);
    if (!digest(value.effectivenessEvidenceSha256) || !digest(value.accountBindingSha256)
      || live() >= value.expiresAtMs) fail('authentication_not_current', 'application read has no current authentication');
    return value;
  };
  const current = state => {
    if (live() >= state.binding.expiresAtMs) fail('expired', 'application read ticket expired');
    if (!sameAuthentication(authentication(), state.authentication)) fail('authentication_not_current', 'application read authentication changed');
    assertVerifiedReadApplicationDispatchCurrent(state.dispatchAuthority, executionOptions);
    if (live() >= state.binding.expiresAtMs) fail('expired', 'application read ticket expired during currentness check');
    if (state.closed || active !== state) fail('ticket_invalid', 'application read ticket is detached');
  };
  const abandonState = state => {
    if (state.closed) return;
    state.closed = true;
    if (active === state) active = null;
    try { state.methods.abandon(state.handle); } catch {}
  };
  function prepare(value) {
    if (destroyed || active !== null || sequence >= MAX_REQUESTS) fail('lifecycle_invalid', 'application read overlaps or is closed');
    const input = exact(value, ['requestId', 'url', 'maxBytes', 'timeoutMs', 'dispatchAuthority'], 'application read prepare');
    if (!uuid(input.requestId)) fail('input_invalid', 'application read request ID is invalid');
    const url = requestUrl(input.url, targetOrigin);
    integer(input.maxBytes, 'maximum response bytes', 1, MAX_BYTES);
    integer(input.timeoutMs, 'read timeout', 1, 60_000);
    const reservation = {};
    active = reservation;
    sequence += 1;
    let methods = null;
    let handle = null;
    const reserved = () => {
      live();
      if (active !== reservation) fail('lifecycle_invalid', 'application read preparation was detached');
    };
    try {
      const issuedAtMs = live();
      const proof = authentication();
      reserved();
      // Only the genuine engine invocation can supply this already-journaled
      // handle. Hash-only provider evidence and copied handles grant nothing.
      const execution = consumeVerifiedReadApplicationDispatchAuthority(input.dispatchAuthority, executionOptions);
      reserved();
      const request = exact(execution.request, ['method', 'url', 'headers', 'bodySha256', 'bodyBytes'], 'signed application read request');
      const headers = exact(request.headers, [], 'signed read headers');
      if (request.method !== 'GET' || request.url !== url.href || request.bodySha256 !== hash(Buffer.alloc(0))
        || request.bodyBytes !== 0 || execution.sessionScopeId !== leaseId
        || execution.requestDigest !== hash(canonicalJson({ operationId: execution.operationId,
          method: 'GET', url: url.href, headers, bodySha256: request.bodySha256, bodyBytes: 0 }))) {
        fail('request_invalid', 'private transport does not match the signed selected operation');
      }
      const executionAuthoritySha256 = hash(canonicalJson(execution));
      const expiry = Math.min(expiresAtMs, proof.expiresAtMs, issuedAtMs + input.timeoutMs);
      const permitSha256 = commit('APPLICATION-READ-PERMIT', Object.freeze({
        flowId, leaseId, intentSha256, requestId: input.requestId, sequence,
        executionAuthoritySha256, targetUrlSha256: hash(url.href),
        sourceDocumentGeneration: proof.sourceDocumentGeneration, issuedAtMs,
        expiresAtMs: expiry, maxBytes: input.maxBytes,
      }));
      reserved();
      if (!digest(permitSha256)) fail('commit_invalid', 'application read permit commitment is invalid');
      const binding = snapshotBrowserKernelApplicationReadBinding({
        schema: 'apc-browser-kernel-application-read-binding.v1', flowId, leaseId, intentSha256,
        attemptId: execution.attemptId, requestId: input.requestId, permitSha256,
        executionAuthoritySha256, url: url.href, sourceDocumentGeneration: proof.sourceDocumentGeneration,
        issuedAtMs, expiresAtMs: expiry, maxBytes: input.maxBytes,
      });
      const port = getOuterPort();
      reserved();
      if (!isBrowserKernelMockttpApplicationReadAcquisitionPort(port)) fail('outer_port_invalid', 'application read outer port is not genuine');
      methods = browserKernelMockttpApplicationReadAcquisitionPortMethods(port);
      assertVerifiedReadApplicationDispatchCurrent(input.dispatchAuthority, executionOptions);
      if (!sameAuthentication(authentication(), proof)) fail('authentication_not_current', 'authentication changed during read preparation');
      reserved();
      if (live() >= expiry) fail('expired', 'application read expired before outer preparation');
      handle = methods.prepare(binding);
      reserved();
      if (!handle || typeof handle !== 'object') fail('outer_port_invalid', 'application read outer handle is absent');
      const ticket = Object.freeze({});
      const state = { ticket, binding, handle, methods, authentication: proof, targetOrigin,
        dispatchAuthority: input.dispatchAuthority, dispatched: false, decisionUsed: false, consuming: false, closed: false };
      active = state;
      current(state);
      tickets.set(ticket, state);
      return ticket;
    } catch (error) {
      if (handle !== null) { try { methods.abandon(handle); } catch {} }
      // Only this synchronous preparation owns the reservation/current ticket.
      // Destruction has already revoked any genuine outer handle it observed.
      active = null;
      throw error;
    }
  }
  function stateFor(ticket) {
    const state = tickets.get(ticket);
    if (!state || state.closed || active !== state) fail('ticket_invalid', 'application read ticket is absent or retired');
    current(state);
    return state;
  }
  function dispatch(ticket) {
    const state = stateFor(ticket);
    if (state.dispatched || state.consuming) fail('lifecycle_invalid', 'application read cannot dispatch again');
    state.dispatched = true;
    current(state);
    return Object.freeze({ url: state.binding.url, applicationReadPermitSha256: state.binding.permitSha256,
      timeoutMs: state.binding.expiresAtMs - live() });
  }
  function decide(value) {
    try {
      const input = exact(value, ['schema', 'requestId', 'leaseId', 'sequence', 'deadlineAtMs',
        'operation', 'url', 'permitSha256', 'documentGeneration'], 'application read policy request');
      const state = active;
      if (!state?.binding || state.closed || !state.dispatched || state.decisionUsed) return 'unknown';
      current(state);
      if (input.schema !== 'apc-browser-kernel-policy-request.v2' || input.operation !== 'application_read'
        || !uuid(input.requestId) || !Number.isSafeInteger(input.sequence) || input.sequence < 0
        || !Number.isSafeInteger(input.deadlineAtMs) || input.deadlineAtMs < live()
        || input.leaseId !== leaseId || input.url !== state.binding.url
        || input.permitSha256 !== state.binding.permitSha256
        || input.documentGeneration !== state.binding.sourceDocumentGeneration) return 'unknown';
      // RPC identity/deadline is independent of the execution transport ticket;
      // current() enforces the latter and a longer RPC cannot extend it.
      current(state);
      state.decisionUsed = true;
      return 'allow_application_read';
    } catch { return 'unknown'; }
  }
  async function consume(ticket) {
    const state = stateFor(ticket);
    if (!state.dispatched || !state.decisionUsed || state.consuming) fail('lifecycle_invalid', 'application read requires one decided dispatch');
    state.consuming = true;
    let response = null;
    try {
      response = await state.methods.consume(state.handle);
      current(state);
      const checked = validateResponse(response, state);
      current(state);
      ownedBodies.add(checked.body);
      state.closed = true;
      active = null;
      // Still dispatching in the engine's journal. It independently validates
      // and settles this response after its provider call returns.
      return checked;
    } catch (error) {
      wipe(responseBodyForCleanup(response));
      abandonState(state);
      throw error;
    }
  }
  function abandon(ticket) {
    const state = tickets.get(ticket);
    if (!state) fail('ticket_invalid', 'application read ticket is not owned');
    abandonState(state);
    return Object.freeze({ status: 'abandoned', automaticRedispatch: false });
  }
  function destroy() {
    if (!destroyed) {
      destroyed = true;
      if (active?.binding) abandonState(active);
      active = null;
      for (const body of ownedBodies) wipe(body);
      ownedBodies.clear();
    }
    return Object.freeze({ destroyed: true });
  }
  const authority = Object.freeze({ prepare, dispatch, decide, consume, abandon, destroy });
  AUTHORITIES.add(authority);
  return authority;
}

export const isBrowserKernelPrivateApplicationReadAuthority = value => AUTHORITIES.has(value);
