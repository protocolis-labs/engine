import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelResponse } from './browser-kernel-protocol.mjs';
import { validateR3GraphCaptureChain, validateR3NativeGraphCaptureChain } from './no-auth-read-r3-capture-admission.mjs';
import { contextGraphDigest, validateContextGraph } from './semantic-controller-contracts.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const digest = (domain, value) => sha(`${domain}\0${canonicalJson(value)}`);
const same = (left, right) => canonicalJson(left) === canonicalJson(right);
const OBSERVATION_BINDING = ['observationId', 'documentGeneration', 'viewGeneration',
  'semanticSnapshotSha256', 'contextLineageSha256'];

export class NoAuthReadR3ControlCorrespondenceError extends Error {
  constructor(message) {
    super(message);
    this.name = 'NoAuthReadR3ControlCorrespondenceError';
    this.code = 'r3_control_correspondence_invalid';
  }
}

function fail(_code, message) { throw new NoAuthReadR3ControlCorrespondenceError(message); }
function requireThat(condition, message) { if (!condition) fail(null, message); }
function inert(value) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'r3_control_correspondence_invalid', field: 'R3 control correspondence',
  });
}
function exact(value, keys) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value)
    && same(Object.keys(value).sort(), [...keys].sort()), 'Invalid fixed correspondence shape');
}
function boundTo(payload, observation) {
  return OBSERVATION_BINDING.every(key => payload[key] === observation[key]);
}

function readControl(observation, originSha256) {
  requireThat(observation.state === 'public_application' && observation.lifecycle === 'context_active'
    && observation.originSha256 === originSha256 && observation.frameCount === 1
    && observation.workerCount === 0 && observation.pendingRequestCount === 0
    && Object.values(observation.dispatchCounts).every(value => value === 0)
    && observation.controls.length === 1, 'Not one idle, public, undispatched main-frame control');
  const control = observation.controls[0];
  // This is the existing runtime's Page/main scope (index zero, no engine name),
  // not a digest of the readback graph's independently named CDP context ID.
  const mainLineage = sha(['APC-BROWSER-KERNEL-FRAME-LINEAGE-V1',
    observation.contextLineageSha256, 'main', observation.contextLineageSha256,
    '0', originSha256, sha('')].join('\0'));
  requireThat(control.role === 'link' && control.purpose === 'follow_read'
    && control.action === 'activate' && control.grantClass === null
    && control.frameOriginSha256 === originSha256 && control.frameLineageSha256 === mainLineage
    && control.readLabelEvidence !== undefined && control.readStructureEvidence !== undefined,
  'Control lacks its exact main-frame label and structural evidence');
  return control;
}

/**
 * First-action candidate projection only. This validates coherent data; it is
 * NOT an exchange issuer, native attestation, effect classifier, or authority.
 * Coherent copied fixtures can pass. The installed foundation supplies its own
 * private client-hook exchanges, never exchanges supplied by its caller.
 *
 * Fixed sequence: resolve -> root readback -> activation revalidation ->
 * pre-dispatch readback. No intervening command or earlier action is supported.
 */
export function projectR3ControlCorrespondence(exchangesValue, optionsValue) {
  requireThat(arguments.length === 2, 'Correspondence requires its two fixed inputs');
  return projectCorrespondence(exchangesValue, optionsValue, false);
}

// Native and legacy profiles share correspondence semantics, never their
// runtime admission or output schema. This is still plain candidate validation.
export function projectR3NativeControlCorrespondence(exchangesValue, optionsValue) {
  requireThat(arguments.length === 2, 'Native correspondence requires its two fixed inputs');
  return projectCorrespondence(exchangesValue, optionsValue, true);
}

function projectCorrespondence(exchangesValue, optionsValue, native) {
  const exchanges = inert(exchangesValue);
  const options = inert(optionsValue);
  exact(options, [...(native ? ['runtimeProvenance'] : ['expectedPins', 'runtimeBinding']),
    'captureChain', 'goalContract', 'nowMs']);
  requireThat(Array.isArray(exchanges) && exchanges.length === 4
    && Array.isArray(options.captureChain) && options.captureChain.length === 2,
  'First-action correspondence requires four exchanges and two captures');
  const operations = ['state.resolve', 'state.readback', 'state.revalidate', 'state.readback'];
  const chain = native ? validateR3NativeGraphCaptureChain(options.captureChain, {
    runtimeProvenance: options.runtimeProvenance, goalContract: options.goalContract, nowMs: options.nowMs,
  }) : validateR3GraphCaptureChain(options.captureChain, {
    expectedPins: options.expectedPins, goalContract: options.goalContract,
    runtimeBinding: options.runtimeBinding, nowMs: options.nowMs,
  });
  const runtime = chain.runtimeBinding;
  const ids = new Set();
  for (const [index, exchange] of exchanges.entries()) {
    exact(exchange, ['request', 'response']);
    const { request, response } = exchange;
    validateBrowserKernelResponse(response, { request });
    requireThat(request.operation === operations[index] && response.status === 'ok'
      && request.leaseId !== null && request.authority !== null
      && request.deadlineAtMs > options.nowMs && request.deadlineAtMs <= runtime.expiresAtMs
      && !ids.has(request.requestId)
      && (index === 0 || request.sequence === exchanges[index - 1].request.sequence + 1
        && request.leaseId === exchanges[0].request.leaseId
        && same(request.authority, exchanges[0].request.authority)),
    'Exchange sequence, authority, status, or lifetime is detached');
    ids.add(request.requestId);
  }
  const [resolved, rootReadback, revalidated, finalReadback] = exchanges;
  const [root, pre] = chain.captures;
  requireThat(root.captureSequence === 0 && root.captureClass === 'state_observation'
    && pre.captureSequence === 1 && pre.captureClass === 'pre_dispatch_revalidation'
    && same({ request: root.request, response: root.response }, rootReadback)
    && same({ request: pre.request, response: pre.response }, finalReadback),
  'Capture chain is not the exact retained first-action readback pair');
  const before = resolved.response.result.observation;
  const after = revalidated.response.result.observation;
  const originSha256 = options.goalContract.exactStartApplication.originSha256;
  const source = readControl(before, originSha256);
  const current = readControl(after, originSha256);
  const binding = { controlHandle: source.handle, frameLineageSha256: source.frameLineageSha256,
    semanticDigestSha256: source.semanticDigestSha256, resolverRecipeSha256: source.resolverRecipeSha256 };
  requireThat(boundTo(rootReadback.request.payload, before)
    && boundTo(revalidated.request.payload, before)
    && boundTo(finalReadback.request.payload, after)
    && before.observationId !== after.observationId
    && OBSERVATION_BINDING.slice(1).every(key => before[key] === after[key])
    && same(revalidated.request.payload.bindings, [binding])
    && revalidated.request.payload.actionabilityClass === 'activation'
    && same({ ...source, handle: current.handle }, current)
    && resolved.response.result.candidate.originSha256 === originSha256,
  'Resolution, revalidation, and captures do not describe the same current control');

  const captureGraph = pre.contextGraph;
  const context = captureGraph.contexts[0];
  requireThat(context.exactOriginSha256 === after.originSha256
    && context.documentGeneration === after.documentGeneration
    && context.contextViewGeneration === after.viewGeneration,
  'Control is detached from the sole current capture context');
  const trial = revalidated.response.result.revalidation.actionabilityWitness;
  if (native && trial !== undefined) {
    // The wire binds this witness to the exact revalidated control and its
    // measured structure. The retained capture pair must bracket the trial;
    // an actionabilityClass echo or an old trial cannot fill this field.
    requireThat(trial.trialStartedAtMs >= root.capturedAtMs
      && trial.postTrialCheckedAtMs <= pre.capturedAtMs && trial.expiresAtMs > options.nowMs,
    'Native actionability witness is outside its current capture interval');
  }
  const correspondenceSha256 = digest('APC-NO-AUTH-READ-R3-CONTROL-CORRESPONDENCE-V1', {
    exchanges, captureChain: chain.captures, runtimeBindingSha256: chain.runtimeBindingSha256,
  });
  const target = {
    schema: 'apc-candidate-target.v1', candidateId: `r3-control-${correspondenceSha256.slice(0, 32)}`,
    candidateViewGeneration: captureGraph.viewGeneration, contextId: context.contextId,
    frameLineage: context.frameLineage, exactOriginSha256: context.exactOriginSha256,
    documentGeneration: context.documentGeneration, role: current.role,
    accessibleNameSha256: null, localTextSha256: null, formRelationSha256: null,
    semanticTokenSha256: current.readLabelEvidence.semanticTokenSha256,
    relationClasses: [], state: current.readStructureEvidence.state,
    geometryClass: current.readStructureEvidence.geometryClass, visibility: 'visible',
    // Clear means engine-accepted hit targeting at the bound trial, not whole
    // paint visibility or future actionability. Application effects are separate.
    occlusion: native && trial !== undefined ? 'clear' : 'unknown',
    effectHints: ['unknown'], formBehaviorClass: 'unknown',
    networkEffectClass: 'unknown', semanticControlClass: 'navigation_control',
    goalSubjectSha256: [], observedValueSha256: [],
    resolverRecipeSha256: current.resolverRecipeSha256,
    sourceProvenanceSha256: correspondenceSha256,
  };
  const graphSeed = digest('APC-NO-AUTH-READ-R3-CONTROL-GRAPH-V1', {
    correspondenceSha256, captureContextGraphSha256: pre.contextGraphSha256,
  });
  const graphId = `${graphSeed.slice(0, 8)}-${graphSeed.slice(8, 12)}-4${graphSeed.slice(13, 16)}`
    + `-8${graphSeed.slice(17, 20)}-${graphSeed.slice(20, 32)}`;
  const contextGraph = validateContextGraph({
    ...captureGraph, graphId, observationDigest: graphSeed, targets: [target],
    budgets: { ...captureGraph.budgets, capturedTargets: 1 },
  }, { goalContract: options.goalContract });
  return inert({
    schema: native ? 'apc-no-auth-read-r3-native-control-correspondence.v1' : 'apc-no-auth-read-r3-control-correspondence.v1',
    contextGraph, contextGraphSha256: contextGraphDigest(contextGraph, { goalContract: options.goalContract }),
    correspondenceSha256, preCaptureSha256: chain.lastCaptureSha256,
    captureContextGraphSha256: pre.contextGraphSha256,
    runtimeBindingSha256: chain.runtimeBindingSha256, sessionNonceSha256: runtime.sessionNonceSha256,
    goalContractDigest: runtime.goalContractDigest,
    expiresAtMs: Math.min(pre.expiresAtMs, ...exchanges.map(value => value.request.deadlineAtMs)),
    candidateOnly: true, grantsAuthority: false, browserAuthority: false,
  });
}
