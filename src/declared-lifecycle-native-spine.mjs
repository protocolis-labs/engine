import { checkAdapterCurrentEvidence } from './adapter-current-evidence.mjs';
import { falsifyEvidenceBackedAdapter } from './adapter-falsification.mjs';
import { minimizeEvidenceBackedAdapter } from './adapter-minimization.mjs';
import { reconcileEvidenceBackedAdapterCandidates } from './adapter-reconciliation.mjs';
import { canonicalJson } from './canonical-json.mjs';

const MINIMUM_RUNS = 2;
const MAXIMUM_RUNS = 16;

export class DeclaredLifecycleNativeSpineError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DeclaredLifecycleNativeSpineError';
    this.code = code;
  }
}

function sameJson(left, right) {
  return canonicalJson(left, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  }) === canonicalJson(right, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  });
}

export function compileDeclaredLifecycleNativeSpine({
  journal,
  runIds,
  currentGraph,
  currentLifecycle,
  expectedAdapterDigest = null,
  expectedPortableProgramDigest = null,
} = {}) {
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || !Array.isArray(runIds) || runIds.length < MINIMUM_RUNS
    || runIds.length > MAXIMUM_RUNS || new Set(runIds).size !== runIds.length
    || runIds.some(runId => typeof runId !== 'string' || runId.length === 0)) {
    throw new DeclaredLifecycleNativeSpineError(
      'declared_lifecycle_native_spine_input_invalid',
      `native declared-lifecycle spine requires ${MINIMUM_RUNS}-${MAXIMUM_RUNS} distinct runs`,
    );
  }

  let reconciled;
  let minimized;
  let falsified;
  let currentEvidence;
  try {
    reconciled = reconcileEvidenceBackedAdapterCandidates({ journal, runIds });
    minimized = minimizeEvidenceBackedAdapter({ journal, runIds });
    falsified = falsifyEvidenceBackedAdapter({ journal, runIds });
    currentEvidence = checkAdapterCurrentEvidence({
      falsified,
      currentGraph,
      currentLifecycle,
    });
  } catch (error) {
    throw new DeclaredLifecycleNativeSpineError(
      error.code ?? 'declared_lifecycle_native_spine_failed',
      `native declared-lifecycle R32-R35 spine refused admission: ${error.message}`,
    );
  }

  const adapter = reconciled.adapter;
  if (!sameJson(minimized.sourceReconciliation, reconciled)
    || !sameJson(falsified.sourceMinimization, minimized)
    || !sameJson(currentEvidence.sourceFalsification, falsified)
    || reconciled.independence.distinctInputBindings < MINIMUM_RUNS
    || (expectedAdapterDigest !== null && adapter.adapterDigest !== expectedAdapterDigest)
    || (expectedPortableProgramDigest !== null
      && adapter.portableProgram.portableProgramDigest !== expectedPortableProgramDigest)) {
    throw new DeclaredLifecycleNativeSpineError(
      'declared_lifecycle_native_spine_detached',
      'native R32-R35 products do not preserve one exact admitted lifecycle adapter identity',
    );
  }

  return {
    schema: 'apc-declared-lifecycle-native-spine-result.v1',
    status: currentEvidence.status,
    runIds: [...runIds],
    reconciled,
    minimized,
    falsified,
    currentEvidence,
    targetRequests: 0,
    authority: false,
  };
}

export const declaredLifecycleNativeSpineLimits = Object.freeze({
  minimumRuns: MINIMUM_RUNS,
  maximumRuns: MAXIMUM_RUNS,
});
