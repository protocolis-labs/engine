// Fixed result projection for the private installed-owner bridge. Selected
// application reads intentionally include bounded caller-requested result data.
// It validates an already-produced product result; it cannot create authority.
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';
import { BROWSER_KERNEL_MAX_FACTOR_DISPATCHES } from './browser-kernel-contract.mjs';
import { snapshotBrowserKernelDiscoveryResult } from './browser-kernel-discovery-result.mjs';
import { snapshotBrowserKernelApplicationReadResult } from './browser-kernel-application-read-result.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const FACTORS = Object.freeze(['otp', 'push', 'webauthn']);
const FLOW_STATES = new Set([
  'allocating', 'attesting', 'sterile_ready', 'bound', 'context_ready', 'active', 'waiting_factor',
  'authenticated_verified', 'session_sealing', 'uncertain_submission', 'failed_safe', 'closing',
  'closed_attested', 'quarantined',
]);
const FLOW_OUTCOMES = new Set([
  'open', 'uncertain_submission', 'failed_safe', 'quarantined', 'closed_clean',
]);

export class BrowserKernelPrivateOwnerResultError extends Error {
  constructor() {
    super('private owner result is not an admitted safe projection');
    this.name = 'BrowserKernelPrivateOwnerResultError';
    this.code = 'browser_kernel_private_owner_result_invalid';
  }
}

const fail = () => { throw new BrowserKernelPrivateOwnerResultError(); };
const options = Object.freeze({
  fail: () => fail(),
  code: 'browser_kernel_private_owner_result_invalid',
  field: 'private owner result',
});
const digest = value => typeof value === 'string' && SHA256.test(value);
const flow = value => typeof value === 'string' && UUID.test(value);
const count = value => Number.isSafeInteger(value) && value >= 0;

function requestBinding(value) {
  const binding = snapshotBrowserKernelExactRecord(value,
    ['method', 'flowId', 'intentSha256', 'accountBindingSha256'], options);
  if (!['start', 'status', 'read', 'discover', 'executeApplicationRead', 'selectFactor', 'continueOtp'].includes(binding.method)
    || !flow(binding.flowId) || !digest(binding.intentSha256) || !digest(binding.accountBindingSha256)) fail();
  return binding;
}

function factors(value, allowEmpty = true) {
  if (!Array.isArray(value) || value.length > FACTORS.length || !allowEmpty && value.length === 0
    || new Set(value).size !== value.length || value.some(item => !FACTORS.includes(item))
    || value.some((item, index) => FACTORS.indexOf(item) < (index === 0 ? 0 : FACTORS.indexOf(value[index - 1])))) fail();
  return value;
}

function exact(value, keys) { return snapshotBrowserKernelExactRecord(value, keys, options); }

function productResult(value, binding) {
  const candidate = snapshotBrowserKernelPlainData(value, options);
  // Re-snapshot with the status-specific complete key list before projecting.
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)
    || candidate.schema !== 'apc-browser-kernel-product-flow.v1') fail();
  if (candidate.status === 'authenticated_verified') {
    const keys = ['schema', 'flowId', 'status', 'accountBindingSha256', 'observationSha256',
      'sameContext', 'freshRead', 'challengeSha256', 'dispatched', 'browserAuthority'];
    const input = Object.hasOwn(candidate, 'sessionCapsuleRefSha256')
      ? exact(candidate, [...keys, 'sessionCapsuleRefSha256']) : exact(candidate, keys);
    if (input.flowId !== binding.flowId || input.accountBindingSha256 !== binding.accountBindingSha256
      || !digest(input.observationSha256) || input.challengeSha256 !== null || input.sameContext !== true
      || input.freshRead !== true || input.dispatched !== true || input.browserAuthority !== false
      || Object.hasOwn(input, 'sessionCapsuleRefSha256') && !digest(input.sessionCapsuleRefSha256)) fail();
    return input;
  }
  if (candidate.status === 'mfa_required') {
    const input = exact(candidate, ['schema', 'flowId', 'status', 'factor', 'factors', 'challengeSha256',
      'credentialDispatches', 'factorDispatches', 'applicationMutations', 'dispatched', 'browserAuthority']);
    if (input.flowId !== binding.flowId || ![null, 'otp'].includes(input.factor)
      || !digest(input.challengeSha256) || !count(input.credentialDispatches)
      || !count(input.factorDispatches) || !count(input.applicationMutations)
      || input.dispatched !== true || input.browserAuthority !== false) fail();
    factors(input.factors, false);
    if (input.factor !== (input.factors.includes('otp') ? 'otp' : null)) fail();
    return input;
  }
  if (candidate.status === 'factor_rejected') {
    const input = exact(candidate, ['schema', 'flowId', 'status', 'factor', 'factors', 'challengeSha256',
      'factorAttemptId', 'factorAttemptsRemaining', 'credentialDispatches', 'factorDispatches',
      'applicationMutations', 'automaticRedispatch', 'dispatched', 'browserAuthority']);
    if (input.flowId !== binding.flowId || input.factor !== 'otp' || !digest(input.challengeSha256)
      || !flow(input.factorAttemptId) || !Number.isSafeInteger(input.factorAttemptsRemaining)
      || input.factorDispatches < 1 || input.factorDispatches >= BROWSER_KERNEL_MAX_FACTOR_DISPATCHES
      || input.factorAttemptsRemaining !== BROWSER_KERNEL_MAX_FACTOR_DISPATCHES - input.factorDispatches
      || !count(input.credentialDispatches) || !count(input.factorDispatches)
      || !count(input.applicationMutations) || input.automaticRedispatch !== false
      || input.dispatched !== true || input.browserAuthority !== false) fail();
    factors(input.factors, false);
    if (input.factors.length !== 1 || input.factors[0] !== 'otp') fail();
    return input;
  }
  fail();
}

function statusResult(value, binding) {
  const input = exact(value, ['schema', 'flowId', 'state', 'outcome', 'challengeSha256', 'factors',
    'credentialDispatches', 'factorDispatches', 'applicationMutations', 'automaticRedispatch',
    'browserAuthority']);
  if (input.schema !== 'apc-browser-kernel-product-flow-status.v1' || input.flowId !== binding.flowId
    || !FLOW_STATES.has(input.state) || !FLOW_OUTCOMES.has(input.outcome)
    || !(input.challengeSha256 === null || digest(input.challengeSha256))
    || !count(input.credentialDispatches) || !count(input.factorDispatches)
    || !count(input.applicationMutations) || input.automaticRedispatch !== false
    || input.browserAuthority !== false) fail();
  factors(input.factors);
  return input;
}

function readResult(value, binding) {
  const input = exact(value, ['schema', 'flowId', 'status', 'targetUrlSha256', 'originSha256',
    'observationSha256', 'accountBindingSha256', 'effectivenessEvidenceSha256', 'sameContext',
    'freshRead', 'applicationMutations', 'browserAuthority']);
  if (input.schema !== 'apc-browser-kernel-product-read-result.v1' || input.status !== 'verified_read'
    || input.flowId !== binding.flowId || input.accountBindingSha256 !== binding.accountBindingSha256
    || ![input.targetUrlSha256, input.originSha256, input.observationSha256,
      input.effectivenessEvidenceSha256].every(digest) || input.sameContext !== true
    || input.freshRead !== true || input.applicationMutations !== 0 || input.browserAuthority !== false) fail();
  return input;
}

export function snapshotBrowserKernelPrivateOwnerResult(value, binding) {
  if (arguments.length !== 2) fail();
  const expected = requestBinding(binding);
  if (expected.method === 'executeApplicationRead') {
    let result;
    try { result = snapshotBrowserKernelApplicationReadResult(value); } catch { fail(); }
    if (result.flowId !== expected.flowId || result.intentSha256 !== expected.intentSha256) fail();
    return result;
  }
  if (expected.method === 'discover') {
    let result;
    try { result = snapshotBrowserKernelDiscoveryResult(value); } catch { fail(); }
    if (result.flowId !== expected.flowId || result.intentSha256 !== expected.intentSha256) fail();
    return result;
  }
  if (expected.method === 'status') return statusResult(value, expected);
  if (expected.method === 'read') return readResult(value, expected);
  return productResult(value, expected);
}
