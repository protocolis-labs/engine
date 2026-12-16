/**
 * Explicitly non-authoritative source brand for local candidate-only tests.
 *
 * This seam is intentionally separate from both installed pinned-plan brands:
 * the installed composition root accepts only the production generic source,
 * and no installed source imports or constructs this capability.  It exists so
 * focused no-native tests can exercise the consumer boundary with synthetic
 * artifact bytes without relabelling those bytes as production pins.
 */
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

const CANDIDATE_SOURCES = new WeakSet();

export class BrowserKernelFirecrackerCandidatePlanSourceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerCandidatePlanSourceError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerCandidatePlanSourceError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_firecracker_candidate_plan_source_invalid', `${field} must be callable`);
  }
  return value;
}

/** Only test-only candidate launches may use this synthetic source brand. */
export function createBrowserKernelFirecrackerCandidatePlanSource(value = {}) {
  const configuration = snapshotBrowserKernelExactShallowRecord(
    value,
    ['createPlan', 'verifyPlan'],
    {
      fail,
      code: 'browser_kernel_firecracker_candidate_plan_source_invalid',
      field: 'candidate plan source configuration',
    },
  );
  const render = callable(configuration.createPlan, 'createPlan');
  const verify = callable(configuration.verifyPlan, 'verifyPlan');
  const snapshot = (value, field) => snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_firecracker_candidate_plan_source_invalid', field,
  });
  const source = Object.freeze({
    createPlan(context) {
      // Candidate source data crosses an async native boundary later. Copy it
      // while it is still inert data so proxies, accessors, symbols, cycles,
      // and caller mutation cannot affect the admitted synthetic plan.
      return snapshot(render(snapshot(context, 'candidate plan context')), 'candidate plan');
    },
    verifyPlan(candidate, request) {
      return verify(
        snapshot(candidate, 'candidate plan verification input'),
        snapshot(request, 'candidate launch verification input'),
      ) === true;
    },
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-candidate-plan-source.v1',
      candidateOnly: true,
      grantsAuthority: false,
    }),
  });
  CANDIDATE_SOURCES.add(source);
  return source;
}

export function isBrowserKernelFirecrackerCandidatePlanSource(value) {
  return Boolean(value && typeof value === 'object' && CANDIDATE_SOURCES.has(value));
}
