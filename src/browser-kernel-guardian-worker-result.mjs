import { validateBrowserKernelGuardianContainmentPhase } from './browser-kernel-guardian-containment-phase.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const COMPONENT_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
]);
const RESULT_KEYS = Object.freeze([
  'schema', 'lifecycle', 'components', 'guardianPhase', 'candidateOnly', 'grantsAuthority',
]);

export class BrowserKernelGuardianWorkerResultError extends Error {
  constructor() {
    super('browser kernel guardian worker result is invalid');
    this.name = 'BrowserKernelGuardianWorkerResultError';
    this.code = 'browser_kernel_guardian_worker_result_invalid';
  }
}

function fail() { throw new BrowserKernelGuardianWorkerResultError(); }

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_guardian_worker_result_invalid',
    field,
  });
}

function components(value) {
  const input = exact(value, COMPONENT_KEYS, 'guardian worker components');
  return Object.freeze(Object.fromEntries(COMPONENT_KEYS.map(key => {
    if (typeof input[key] !== 'string' || !SHA256.test(input[key])) fail();
    return [key, input[key]];
  })));
}

/**
 * Validates an inert Guardian worker observation or settlement. It binds only
 * fixed digests and an unbound containment phase; it grants no browser,
 * lifecycle, context, principal, dispatch, or containment authority.
 */
export function validateBrowserKernelGuardianWorkerResult(value) {
  if (arguments.length !== 1) fail();
  try {
    const input = exact(value, RESULT_KEYS, 'guardian worker result');
    if (input.schema !== 'apc-browser-kernel-guardian-worker-result.v1'
      || !['guardian_observed_unbound', 'guardian_root_settled'].includes(input.lifecycle)
      || input.candidateOnly !== true || input.grantsAuthority !== false) fail();
    const guardianPhase = validateBrowserKernelGuardianContainmentPhase(input.guardianPhase);
    const expectedPhase = input.lifecycle === 'guardian_observed_unbound'
      ? 'root_observed_unbound' : 'root_settled_unbound';
    if (guardianPhase.phase !== expectedPhase) fail();
    return Object.freeze({
      schema: input.schema,
      lifecycle: input.lifecycle,
      components: components(input.components),
      guardianPhase,
      candidateOnly: true,
      grantsAuthority: false,
    });
  } catch (error) {
    if (error instanceof BrowserKernelGuardianWorkerResultError) throw error;
    fail();
  }
}
