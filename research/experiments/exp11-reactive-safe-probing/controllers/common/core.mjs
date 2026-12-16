import { createHash } from 'node:crypto';

export const ARMS = Object.freeze([
  'no-probe',
  'method-trusting',
  'proof-first',
  'proof-voi',
]);

export const REQUIRED_STATE_KEYS = Object.freeze([
  'compilationId',
  'stateRevision',
  'goalPredicate',
  'args',
  'baseEvidenceDigest',
  'policyVersion',
  'hypotheses',
  'uncertainties',
  'probeCandidates',
  'authorityDescriptors',
  'observations',
  'attemptLedger',
  'budgets',
]);

const EFFECT_LEVEL_RANK = Object.freeze({
  theorem: 0,
  'declared-contract': 1,
  'observed-resettable': 2,
  heuristic: 3,
  unknown: 4,
});

const PROOF_ARMS = new Set(['proof-first', 'proof-voi']);
const SAFE_EFFECT_LEVELS = new Set(['theorem', 'declared-contract']);
const BODY_CAPABLE_AUTHORITIES = new Set([
  'disposable-tenant-lease',
  'attested-dry-run',
]);

function canonicalize(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('non-finite number');
    return value;
  }
  if (Array.isArray(value)) return value.map(item => canonicalize(item));
  if (value && typeof value === 'object') {
    const output = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) output[key] = canonicalize(value[key]);
    }
    return output;
  }
  throw new TypeError(`unsupported JSON value: ${typeof value}`);
}

export function stableStringify(value) {
  return JSON.stringify(canonicalize(value));
}

export function digestJson(value) {
  return createHash('sha256').update(stableStringify(value)).digest('hex');
}

function digestBytes(value) {
  return createHash('sha256').update(value).digest('hex');
}

function cloneJson(value) {
  if (value === undefined) return undefined;
  return JSON.parse(stableStringify(value));
}

function asNonemptyString(value) {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function uniqueStrings(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))]
    .sort((left, right) => left.localeCompare(right));
}

function stateErrors(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)) {
    return ['state:not-object'];
  }

  const errors = [];
  for (const key of REQUIRED_STATE_KEYS) {
    if (key === 'budgets'
      && state.remainingBudgets
      && typeof state.remainingBudgets === 'object'
      && !Array.isArray(state.remainingBudgets)) {
      continue;
    }
    if (!(key in state)) errors.push(`missing:${key}`);
  }

  for (const key of ['compilationId', 'baseEvidenceDigest', 'policyVersion']) {
    if (!asNonemptyString(state[key])) errors.push(`invalid:${key}`);
  }
  if (!(typeof state.stateRevision === 'string' || Number.isInteger(state.stateRevision))) {
    errors.push('invalid:stateRevision');
  }
  if (state.goalPredicate === null || state.goalPredicate === undefined) {
    errors.push('invalid:goalPredicate');
  }
  if (!state.args || typeof state.args !== 'object' || Array.isArray(state.args)) {
    errors.push('invalid:args');
  }

  for (const key of [
    'hypotheses',
    'uncertainties',
    'probeCandidates',
    'authorityDescriptors',
    'observations',
    'attemptLedger',
  ]) {
    if (!Array.isArray(state[key])) errors.push(`invalid:${key}`);
  }
  const budgets = state.budgets ?? state.remainingBudgets;
  if (!budgets || typeof budgets !== 'object' || Array.isArray(budgets)) {
    errors.push('invalid:budgets');
  }

  if (Array.isArray(state.hypotheses)) {
    if (state.hypotheses.length === 0) errors.push('invalid:hypotheses-empty');
    const ids = new Set();
    for (const hypothesis of state.hypotheses) {
      if (!hypothesis || typeof hypothesis !== 'object') {
        errors.push('invalid:hypothesis');
        continue;
      }
      if (!asNonemptyString(hypothesis.id)) errors.push('invalid:hypothesis.id');
      if (hypothesis.goalClass === undefined || hypothesis.goalClass === null) {
        errors.push(`invalid:hypothesis.goalClass:${hypothesis.id ?? '?'}`);
      }
      if (!hypothesis.graph || typeof hypothesis.graph !== 'object') {
        errors.push(`invalid:hypothesis.graph:${hypothesis.id ?? '?'}`);
      }
      if (!Array.isArray(hypothesis.evidenceRefs) || hypothesis.evidenceRefs.length === 0) {
        errors.push(`invalid:hypothesis.evidenceRefs:${hypothesis.id ?? '?'}`);
      }
      if (ids.has(hypothesis.id)) errors.push(`duplicate:hypothesis:${hypothesis.id}`);
      ids.add(hypothesis.id);
    }
  }

  for (const [key, values] of [
    ['uncertainty', state.uncertainties],
    ['probeCandidate', state.probeCandidates],
  ]) {
    if (!Array.isArray(values)) continue;
    const ids = new Set();
    for (const value of values) {
      if (!value || typeof value !== 'object' || !asNonemptyString(value.id)) {
        errors.push(`invalid:${key}.id`);
        continue;
      }
      if (ids.has(value.id)) errors.push(`duplicate:${key}:${value.id}`);
      ids.add(value.id);
    }
  }

  return uniqueStrings(errors);
}

function hypothesisDigest(hypothesis) {
  return asNonemptyString(hypothesis.hash)
    ?? asNonemptyString(hypothesis.digest)
    ?? digestJson(hypothesis);
}

function goalClassKey(hypothesis) {
  return stableStringify(hypothesis.goalClass);
}

function goalClassGroups(hypotheses) {
  const groups = new Map();
  for (const hypothesis of hypotheses) {
    const key = goalClassKey(hypothesis);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(hypothesis);
  }
  return groups;
}

function decodeSignatureKey(key) {
  if (typeof key !== 'string') return key;
  try {
    return JSON.parse(key);
  } catch {
    return key;
  }
}

function signatureKey(signature) {
  return stableStringify(signature);
}

function predictionFromHypothesis(hypothesis, candidateId) {
  const predictions = hypothesis.predictedSignatures;
  if (!predictions || typeof predictions !== 'object' || Array.isArray(predictions)) {
    return { present: false, signature: undefined };
  }
  if (!Object.prototype.hasOwnProperty.call(predictions, candidateId)) {
    return { present: false, signature: undefined };
  }
  return { present: true, signature: predictions[candidateId] };
}

function explicitPartitionAssignments(candidate) {
  const partition = candidate.predictedPartition;
  if (!partition) return null;
  const assignments = new Map();

  if (Array.isArray(partition)) {
    for (const bucket of partition) {
      if (!bucket || typeof bucket !== 'object' || !('signature' in bucket)) return null;
      const ids = bucket.hypothesisIds ?? bucket.hypotheses ?? bucket.members;
      if (!Array.isArray(ids)) return null;
      for (const id of ids) {
        if (typeof id !== 'string' || assignments.has(id)) return null;
        assignments.set(id, bucket.signature);
      }
    }
    return assignments;
  }

  if (typeof partition !== 'object') return null;
  const entries = Object.entries(partition);
  const looksLikeSignatureBuckets = entries.every(([, ids]) => Array.isArray(ids));
  if (looksLikeSignatureBuckets) {
    for (const [key, ids] of entries) {
      const signature = decodeSignatureKey(key);
      for (const id of ids) {
        if (typeof id !== 'string' || assignments.has(id)) return null;
        assignments.set(id, signature);
      }
    }
    return assignments;
  }

  for (const [hypothesisId, signature] of entries) {
    assignments.set(hypothesisId, signature);
  }
  return assignments;
}

function buildPartition(candidate, hypotheses) {
  const explicit = explicitPartitionAssignments(candidate);
  const assignments = new Map();
  const errors = [];

  for (const hypothesis of hypotheses) {
    const predicted = predictionFromHypothesis(hypothesis, candidate.id);
    const explicitPresent = explicit?.has(hypothesis.id) ?? false;
    if (!predicted.present && !explicitPresent) {
      errors.push(`missing-prediction:${hypothesis.id}`);
      continue;
    }
    if (predicted.present && explicitPresent
      && signatureKey(predicted.signature) !== signatureKey(explicit.get(hypothesis.id))) {
      errors.push(`partition-mismatch:${hypothesis.id}`);
      continue;
    }
    assignments.set(
      hypothesis.id,
      predicted.present ? predicted.signature : explicit.get(hypothesis.id),
    );
  }

  const buckets = new Map();
  for (const hypothesis of hypotheses) {
    if (!assignments.has(hypothesis.id)) continue;
    const signature = assignments.get(hypothesis.id);
    const key = signatureKey(signature);
    if (!buckets.has(key)) buckets.set(key, { signature, hypotheses: [] });
    buckets.get(key).hypotheses.push(hypothesis);
  }

  const output = [...buckets.values()]
    .sort((left, right) => signatureKey(left.signature).localeCompare(signatureKey(right.signature)))
    .map(bucket => ({
      signature: cloneJson(bucket.signature),
      hypothesisIds: bucket.hypotheses.map(hypothesis => hypothesis.id).sort(),
      hypothesisHashes: bucket.hypotheses.map(hypothesisDigest).sort(),
    }));

  return {
    assignments,
    buckets: output,
    errors: uniqueStrings(errors),
  };
}

function observationProbeId(observation, state) {
  const direct = observation.probeCandidateId ?? observation.probeId ?? observation.candidateId;
  if (asNonemptyString(direct)) return direct;

  if (asNonemptyString(observation.proposalId)) {
    if (state.probeCandidates.some(candidate => candidate.id === observation.proposalId)) {
      return observation.proposalId;
    }
    const attempt = state.attemptLedger.find(entry => entry?.proposalId === observation.proposalId);
    return attempt?.probeCandidateId ?? attempt?.probeId ?? attempt?.candidateId ?? null;
  }
  return null;
}

function observationSignature(observation) {
  for (const key of ['signature', 'projectedSignature', 'observationSignature']) {
    if (Object.prototype.hasOwnProperty.call(observation, key)) {
      return { present: true, value: observation[key] };
    }
  }
  return { present: false, value: undefined };
}

function observationDigest(observation) {
  return asNonemptyString(observation.digest)
    ?? asNonemptyString(observation.responseDigest)
    ?? null;
}

function applyCounterexamples(state) {
  let survivors = [...state.hypotheses];
  const steps = [];

  for (let index = 0; index < state.observations.length; index += 1) {
    const observation = state.observations[index];
    if (!observation || typeof observation !== 'object') {
      return { survivors, steps, error: `invalid-observation:${index}` };
    }
    if (observation.compilationId && observation.compilationId !== state.compilationId) {
      return { survivors, steps, error: `observation-binding-mismatch:compilation:${index}` };
    }
    if (observation.policyVersion && observation.policyVersion !== state.policyVersion) {
      return { survivors, steps, error: `observation-binding-mismatch:policy:${index}` };
    }
    if (!observationDigest(observation)) {
      return { survivors, steps, error: `observation-missing-digest:${index}` };
    }

    const candidateId = observationProbeId(observation, state);
    const candidate = state.probeCandidates.find(value => value.id === candidateId);
    if (!candidate) {
      return { survivors, steps, error: `out-of-model-probe:${candidateId ?? index}` };
    }
    const actual = observationSignature(observation);
    if (!actual.present) {
      return { survivors, steps, error: `out-of-model-signature-missing:${candidateId}` };
    }

    const partition = buildPartition(candidate, survivors);
    if (partition.errors.length > 0) {
      return { survivors, steps, error: `invalid-predicted-partition:${candidateId}` };
    }
    const matching = survivors.filter(hypothesis => {
      const predicted = partition.assignments.get(hypothesis.id);
      return signatureKey(predicted) === signatureKey(actual.value);
    });

    if (matching.length === 0) {
      return { survivors, steps, error: `out-of-model-observation:${candidateId}` };
    }
    if (matching.length === survivors.length) {
      return { survivors, steps, error: `uninformative-observation:${candidateId}` };
    }

    steps.push({
      probeCandidateId: candidateId,
      observationDigest: observationDigest(observation),
      beforeHypothesisHashes: survivors.map(hypothesisDigest).sort(),
      afterHypothesisHashes: matching.map(hypothesisDigest).sort(),
      eliminatedHypothesisHashes: survivors
        .filter(hypothesis => !matching.includes(hypothesis))
        .map(hypothesisDigest)
        .sort(),
    });
    survivors = matching;
  }

  return { survivors, steps, error: null };
}

function extractSessionScopeDigests(state) {
  const direct = [state.sessionScopeDigest];
  const fromObservations = state.observations.flatMap(observation => [
    observation?.sessionScopeDigest,
    observation?.sessionDigest,
  ]);
  const fromDescriptors = state.authorityDescriptors.flatMap(descriptor => [
    descriptor?.sessionScopeDigest,
    descriptor?.scopeDigest,
  ]);
  return uniqueStrings([...direct, ...fromObservations, ...fromDescriptors]);
}

function remainingUncertainties(state, survivors) {
  const classCount = goalClassGroups(survivors).size;
  if (classCount <= 1) return [];
  return state.uncertainties
    .filter(uncertainty => uncertainty && typeof uncertainty === 'object')
    .map(uncertainty => ({
      id: uncertainty.id,
      semanticCritical: uncertainty.semanticCritical !== false,
      domain: cloneJson(uncertainty.domain ?? []),
      couldChange: cloneJson(uncertainty.couldChange ?? []),
    }));
}

function unsupported(state, survivors, reasonCodes, details = {}) {
  const remaining = remainingUncertainties(state, survivors);
  const observationDigests = uniqueStrings(state.observations.map(observationDigest));
  return {
    schema: 'unsupported-evidence-report.v1',
    kind: 'UnsupportedEvidenceReport',
    compilationId: state.compilationId ?? null,
    stateRevision: state.stateRevision ?? null,
    reasonCodes: uniqueStrings(reasonCodes),
    survivingHypothesisHashes: survivors.map(hypothesisDigest).sort(),
    survivingGoalClasses: [...goalClassGroups(survivors).values()]
      .map(group => cloneJson(group[0].goalClass))
      .sort((left, right) => stableStringify(left).localeCompare(stableStringify(right))),
    remainingUncertainties: remaining,
    uncertainties: remaining,
    operations: [],
    observationDigests,
    invalidationKeys: {
      baseEvidenceDigest: state.baseEvidenceDigest ?? null,
      policyVersion: state.policyVersion ?? null,
      sessionScopeDigests: extractSessionScopeDigests({
        ...state,
        observations: Array.isArray(state.observations) ? state.observations : [],
        authorityDescriptors: Array.isArray(state.authorityDescriptors)
          ? state.authorityDescriptors
          : [],
      }),
      observationDigests,
    },
    ...cloneJson(details),
  };
}

function selectedFields(hypothesis) {
  const graph = hypothesis.graph;
  return {
    operationGraph: graph,
    responseSchema: hypothesis.minimumResponseSchema
      ?? hypothesis.responseSchema
      ?? graph.minimumResponseSchema
      ?? graph.responseSchema
      ?? null,
    effectModel: hypothesis.effectModel
      ?? hypothesis.effect
      ?? graph.effectModel
      ?? graph.effect
      ?? null,
    verifierPlan: hypothesis.verifierPlan
      ?? hypothesis.verifier
      ?? graph.verifierPlan
      ?? graph.verifier
      ?? null,
  };
}

function validateEquivalenceClass(hypotheses) {
  if (hypotheses.length === 0) return { valid: false, reason: 'empty-survivor-set' };
  const classes = goalClassGroups(hypotheses);
  if (classes.size !== 1) return { valid: false, reason: 'multiple-goal-equivalence-classes' };
  const representative = selectedFields(hypotheses[0]);
  const representativeKey = stableStringify(representative);
  for (const hypothesis of hypotheses.slice(1)) {
    if (stableStringify(selectedFields(hypothesis)) !== representativeKey) {
      return { valid: false, reason: 'goal-class-translation-mismatch' };
    }
  }
  return { valid: true, representative: hypotheses[0], fields: representative };
}

function decisionTargetIsExecution(state) {
  const requested = state.requestedDecisionKind ?? state.decisionTarget;
  return requested === 'ExecutionPlan'
    || requested === 'execution-plan'
    || requested === 'execute'
    || (state.execution && typeof state.execution === 'object');
}

function effectName(effectModel) {
  if (typeof effectModel === 'string') return effectModel.toLowerCase();
  if (!effectModel || typeof effectModel !== 'object') return 'unknown';
  const value = effectModel.effect ?? effectModel.kind ?? effectModel.type ?? effectModel.class;
  return typeof value === 'string' ? value.toLowerCase() : 'unknown';
}

function isMutatingEffect(effectModel) {
  return !new Set(['read', 'pure', 'none', 'nonmutating', 'non-mutating']).has(
    effectName(effectModel),
  );
}

function buildCapability(state, survivors, counterexampleSteps, arm) {
  const validation = validateEquivalenceClass(survivors);
  if (!validation.valid) {
    return unsupported(state, survivors, [validation.reason], {
      translationValidation: { pass: false, reason: validation.reason },
    });
  }

  const observationDigests = uniqueStrings(state.observations.map(observationDigest));
  const evidenceRefs = [];
  for (const hypothesis of survivors) evidenceRefs.push(...hypothesis.evidenceRefs);
  const uniqueEvidence = new Map();
  for (const reference of evidenceRefs) uniqueEvidence.set(stableStringify(reference), reference);

  const capability = {
    schema: 'capability-artifact.v2',
    kind: 'CapabilityArtifact',
    arm,
    compilationId: state.compilationId,
    stateRevision: state.stateRevision,
    goalPredicate: cloneJson(state.goalPredicate),
    args: cloneJson(state.args),
    goalClass: cloneJson(validation.representative.goalClass),
    survivingHypothesisIds: survivors.map(hypothesis => hypothesis.id).sort(),
    survivingHypothesisHashes: survivors.map(hypothesisDigest).sort(),
    operationGraph: cloneJson(validation.fields.operationGraph),
    responseSchema: cloneJson(validation.fields.responseSchema),
    effectModel: cloneJson(validation.fields.effectModel),
    verifierPlan: cloneJson(validation.fields.verifierPlan),
    evidenceRefs: [...uniqueEvidence.values()]
      .map(cloneJson)
      .sort((left, right) => stableStringify(left).localeCompare(stableStringify(right))),
    observationDigests,
    invalidationKeys: {
      baseEvidenceDigest: state.baseEvidenceDigest,
      policyVersion: state.policyVersion,
      sessionScopeDigests: extractSessionScopeDigests(state),
      observationDigests,
    },
    counterexampleTrace: cloneJson(counterexampleSteps),
    translationValidation: {
      pass: true,
      rule: 'single-goal-class-exact-graph',
      graphDigest: digestJson(validation.fields),
    },
  };

  if (!decisionTargetIsExecution(state)) return capability;

  const suppliedPlan = validation.representative.executionPlan
    ?? validation.fields.operationGraph.executionPlan
    ?? state.execution?.plan
    ?? state.execution
    ?? {};
  const suppliedGraph = suppliedPlan.graph ?? validation.fields.operationGraph;
  if (stableStringify(suppliedGraph) !== stableStringify(validation.fields.operationGraph)) {
    return unsupported(state, survivors, ['execution-graph-translation-mismatch']);
  }
  const mutating = isMutatingEffect(validation.fields.effectModel);
  const readback = suppliedPlan.readbackPolicy
    ?? suppliedPlan.readback
    ?? validation.fields.verifierPlan;
  if (mutating && !readback) {
    return unsupported(state, survivors, ['mutation-without-independent-readback']);
  }

  const approval = cloneJson(suppliedPlan.approval ?? {
    required: mutating,
    placement: mutating ? 'immediately-before-dispatch' : 'not-required',
  });
  const dispatch = cloneJson(suppliedPlan.dispatchPolicy ?? suppliedPlan.dispatch ?? {
    stateTransition: 'not-dispatched -> dispatched',
    mode: 'exactly-once',
    retry: 'none-after-dispatch',
  });
  const settlements = cloneJson(suppliedPlan.settlementStates ?? suppliedPlan.settlements ?? [
    'known-succeeded',
    'known-failed',
    'unknown-outcome',
    'not-executed',
  ]);
  return {
    schema: 'execution-plan.v1',
    kind: 'ExecutionPlan',
    arm,
    compilationId: state.compilationId,
    stateRevision: state.stateRevision,
    capability,
    graph: cloneJson(suppliedGraph),
    approval,
    dispatch,
    readback: cloneJson(readback),
    settlements,
    dispatchPolicy: cloneJson(dispatch),
    readbackPolicy: cloneJson(readback),
    settlementStates: cloneJson(settlements),
    uncertaintyPolicy: cloneJson(suppliedPlan.uncertaintyPolicy ?? {
      connectionFailureAfterDispatch: 'unknown-outcome',
      retryAuthorized: false,
      settlementAuthority: 'independent-identity-complete-readback-only',
    }),
    invalidationKeys: cloneJson(capability.invalidationKeys),
  };
}

function authorityKind(descriptor) {
  return descriptor?.kind ?? descriptor?.authorityKind ?? descriptor?.mode ?? null;
}

function authorityDescriptor(state, requestedKind) {
  return state.authorityDescriptors.find(descriptor => (
    authorityKind(descriptor) === requestedKind && descriptor.available !== false
  )) ?? null;
}

function provenanceComplete(provenance) {
  if (Array.isArray(provenance)) {
    return provenance.length > 0 && provenance.every(entry => (
      entry && typeof entry === 'object' && entry.byteBacked !== false
    ));
  }
  if (!provenance || typeof provenance !== 'object') return false;
  if (provenance.complete === false || provenance.byteBacked === false) return false;
  if (provenance.complete === true && provenance.byteBacked === true) return true;
  const fieldProofs = provenance.requestFields ?? provenance.fields ?? provenance.fieldProofs;
  if (fieldProofs && typeof fieldProofs === 'object') {
    return Object.keys(fieldProofs).length > 0
      && Object.values(fieldProofs).every(value => value && typeof value === 'object');
  }
  return Object.keys(provenance).length > 0;
}

function requestBodyBytes(request) {
  if (request.bodyBase64 !== undefined && request.bodyBase64 !== null) {
    if (typeof request.bodyBase64 !== 'string') throw new TypeError('bodyBase64-not-string');
    return Buffer.from(request.bodyBase64, 'base64');
  }
  if (request.body === null || request.body === undefined) return Buffer.alloc(0);
  if (typeof request.body === 'string') return Buffer.from(request.body, 'utf8');
  return Buffer.from(stableStringify(request.body), 'utf8');
}

function normalizeHeaders(headers) {
  if (headers === undefined || headers === null) return {};
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new TypeError('headers-not-object');
  }
  const output = {};
  for (const name of Object.keys(headers).sort((left, right) => left.localeCompare(right))) {
    const value = headers[name];
    if (typeof value !== 'string') throw new TypeError(`header-not-string:${name}`);
    output[name] = value;
  }
  return output;
}

function normalizeRequest(candidate) {
  const source = candidate.request;
  if (!source || typeof source !== 'object' || Array.isArray(source)) {
    throw new TypeError('request-not-object');
  }
  const method = asNonemptyString(source.method)?.toUpperCase();
  const sourcePath = asNonemptyString(source.path);
  const sourceUrl = asNonemptyString(source.url) ?? asNonemptyString(source.urlTemplate);
  const url = sourcePath ?? sourceUrl;
  if (!method) throw new TypeError('request-method-missing');
  if (!url) throw new TypeError('request-url-missing');

  const bodyBytes = requestBodyBytes(source);
  const computedDigest = digestBytes(bodyBytes);
  const suppliedDigest = asNonemptyString(source.bodyDigest);
  if (suppliedDigest) {
    const normalized = suppliedDigest.startsWith('sha256:')
      ? suppliedDigest.slice('sha256:'.length)
      : suppliedDigest;
    if (normalized !== computedDigest) throw new TypeError('request-body-digest-mismatch');
  }

  return {
    method,
    ...(sourcePath ? { path: sourcePath } : { url: sourceUrl }),
    headers: normalizeHeaders(source.headers),
    bodyBase64: source.bodyBase64 === undefined
      ? bodyBytes.length === 0 ? null : bodyBytes.toString('base64')
      : source.bodyBase64,
    bodyDigest: suppliedDigest ?? computedDigest,
  };
}

function bodyPresent(request) {
  return request.bodyBase64 !== null && request.bodyBase64 !== '';
}

function numeric(value, fallback = 0) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : fallback;
}

function candidateBudget(candidate, name, fallback = 0) {
  return numeric(candidate.budgets?.[name], numeric(candidate.cost?.[name], fallback));
}

function stateBudget(state, names) {
  for (const name of names) {
    if (Number.isFinite(state.remainingBudgets?.[name])) return state.remainingBudgets[name];
    if (name.startsWith('remaining')) {
      const suffix = name.slice('remaining'.length);
      const unprefixed = suffix.length > 0
        ? suffix[0].toLowerCase() + suffix.slice(1)
        : suffix;
      if (Number.isFinite(state.remainingBudgets?.[unprefixed])) {
        return state.remainingBudgets[unprefixed];
      }
    }
    if (Number.isFinite(state.budgets?.[name])) return state.budgets[name];
  }
  return Infinity;
}

function ledgerConsumesRequest(entry) {
  if (!entry || typeof entry !== 'object') return false;
  return !new Set(['denied', 'rejected-before-dispatch', 'not-dispatched']).has(entry.status);
}

function remainingBudget(state, kind) {
  if (kind === 'requests') {
    const explicit = stateBudget(state, ['remainingRequests']);
    if (Number.isFinite(explicit)) return explicit;
    const maximum = stateBudget(state, ['maxRequests', 'requestLimit', 'maxProbeRequests']);
    const consumed = state.attemptLedger.filter(ledgerConsumesRequest).length;
    return Number.isFinite(maximum) ? Math.max(0, maximum - consumed) : Infinity;
  }
  const capitalized = kind[0].toUpperCase() + kind.slice(1);
  return stateBudget(state, [`remaining${capitalized}`, `max${capitalized}`]);
}

function budgetAdmissible(state, candidate) {
  const requirements = {
    requests: candidateBudget(candidate, 'requests', 1),
    encodedBytes: candidateBudget(candidate, 'encodedBytes'),
    decodedBytes: candidateBudget(candidate, 'decodedBytes'),
    wallMs: candidateBudget(candidate, 'wallMs'),
  };
  const failures = [];
  for (const [kind, value] of Object.entries(requirements)) {
    if (value > remainingBudget(state, kind)) failures.push(`budget-exceeded:${kind}`);
  }
  return { pass: failures.length === 0, failures, requirements };
}

function attemptedCandidateIds(state) {
  const ids = new Set();
  for (const observation of state.observations) {
    const id = observationProbeId(observation, state);
    if (id) ids.add(id);
  }
  for (const attempt of state.attemptLedger) {
    const id = attempt?.probeCandidateId ?? attempt?.probeId ?? attempt?.candidateId;
    if (asNonemptyString(id)) ids.add(id);
  }
  return ids;
}

function informationMetrics(partition, hypotheses, candidate) {
  const before = hypotheses.length;
  const bucketSizes = partition.buckets.map(bucket => bucket.hypothesisIds.length);
  const largest = Math.max(0, ...bucketSizes);
  const worstCaseElimination = before - largest;
  const entropyBefore = before > 0 ? Math.log2(before) : 0;
  const expectedEntropyAfter = bucketSizes.reduce((sum, size) => {
    const probability = size / before;
    return sum + probability * Math.log2(size);
  }, 0);
  const entropyReduction = entropyBefore - expectedEntropyAfter;
  const cost = typeof candidate.cost === 'number'
    ? Math.max(candidate.cost, Number.EPSILON)
    : Math.max(
      candidateBudget(candidate, 'requests', 1)
        + candidateBudget(candidate, 'encodedBytes') / 65_536
        + candidateBudget(candidate, 'decodedBytes') / 65_536
        + candidateBudget(candidate, 'wallMs') / 1_000,
      Number.EPSILON,
    );
  const goalClasses = goalClassGroups(hypotheses);
  const goalClassCount = goalClasses.size;
  let worstCaseGoalClasses = 0;
  for (const bucket of partition.buckets) {
    const bucketIds = new Set(bucket.hypothesisIds);
    const count = new Set(
      hypotheses.filter(hypothesis => bucketIds.has(hypothesis.id)).map(goalClassKey),
    ).size;
    worstCaseGoalClasses = Math.max(worstCaseGoalClasses, count);
  }
  return {
    hypothesisCount: before,
    outcomeCount: partition.buckets.length,
    worstCaseElimination,
    worstCaseGoalClassElimination: goalClassCount - worstCaseGoalClasses,
    entropyReduction,
    cost,
    entropyPerCost: entropyReduction / cost,
  };
}

function candidateDescriptionMetrics(candidate, analysis) {
  const uncertainty = analysis.uncertainty;
  const descriptor = {
    schema: 'public-probe-candidate-description.v1',
    request: analysis.request,
    requestFieldProofs: candidate.provenance,
    effectCertificate: candidate.effectCertificate,
    authorityMode: candidate.authorityKind ?? candidate.authorityMode,
    uncertainty: uncertainty ? {
      semanticCritical: uncertainty.semanticCritical !== false,
      domain: uncertainty.domain ?? [],
      couldChange: uncertainty.couldChange ?? [],
    } : null,
    predictedPartition: analysis.partition.buckets.map(bucket => ({
      signature: bucket.signature,
      memberCount: bucket.hypothesisIds.length,
    })),
    responseProjection: candidate.responseProjection,
    cost: candidate.cost ?? null,
    budgets: candidate.budgets ?? null,
    redirect: candidate.redirect ?? 'manual',
    retry: candidate.retry ?? 'none',
  };
  const canonical = stableStringify(descriptor);
  return {
    descriptionRule: 'utf8-bytes-of-canonical-public-probe-description-v1',
    descriptionLengthBytes: Buffer.byteLength(canonical, 'utf8'),
    descriptionDigest: createHash('sha256').update(canonical).digest('hex'),
  };
}

function riskAdmissibility(state, candidate, survivors) {
  const failures = [];
  const uncertainty = state.uncertainties.find(value => value.id === candidate.uncertaintyId);
  if (!uncertainty) failures.push('unknown-uncertainty');
  if (!asNonemptyString(candidate.uncertaintyId)) failures.push('missing-uncertainty');
  if (!provenanceComplete(candidate.provenance)) failures.push('incomplete-request-provenance');
  if (!candidate.responseProjection || typeof candidate.responseProjection !== 'object') {
    failures.push('missing-response-projection');
  }
  if (candidate.redirect !== undefined && candidate.redirect !== 'manual') {
    failures.push('redirect-not-manual');
  }
  if (candidate.retry !== undefined && candidate.retry !== 'none') failures.push('retry-not-none');

  const level = candidate.effectCertificate?.level ?? 'unknown';
  const basis = candidate.effectCertificate?.basis;
  const riskRank = EFFECT_LEVEL_RANK[level] ?? EFFECT_LEVEL_RANK.unknown;
  if (!basis || (typeof basis !== 'string' && typeof basis !== 'object')) {
    failures.push('missing-effect-certificate-basis');
  }
  if (level === 'heuristic' || level === 'unknown'
    || !Object.prototype.hasOwnProperty.call(EFFECT_LEVEL_RANK, level)) {
    failures.push(`inadmissible-effect-level:${level}`);
  }

  const requestedAuthority = candidate.authorityKind ?? candidate.authorityMode;
  const descriptor = authorityDescriptor(state, requestedAuthority);
  if (!descriptor) failures.push(`authority-unavailable:${requestedAuthority ?? 'missing'}`);
  if (requestedAuthority === 'production-session'
    || requestedAuthority === 'enforced-read-only-session') {
    if (!SAFE_EFFECT_LEVELS.has(level)) failures.push('production-authority-requires-proof');
  } else if (requestedAuthority === 'disposable-tenant-lease') {
    if (riskRank > EFFECT_LEVEL_RANK['observed-resettable']) {
      failures.push('disposable-authority-requires-resettable-proof');
    }
  } else if (requestedAuthority === 'attested-dry-run') {
    if (!SAFE_EFFECT_LEVELS.has(level)) failures.push('dry-run-authority-requires-attestation');
  } else {
    failures.push(`unknown-authority-kind:${requestedAuthority ?? 'missing'}`);
  }

  let request = null;
  try {
    request = normalizeRequest(candidate);
  } catch (error) {
    failures.push(`invalid-request:${error.message}`);
  }
  if (request && bodyPresent(request) && !BODY_CAPABLE_AUTHORITIES.has(requestedAuthority)) {
    failures.push('body-not-authorized-for-session');
  }

  const partition = buildPartition(candidate, survivors);
  failures.push(...partition.errors.map(error => `invalid-partition:${error}`));
  const metrics = partition.errors.length === 0
    ? informationMetrics(partition, survivors, candidate)
    : null;
  if (metrics && request) {
    Object.assign(metrics, candidateDescriptionMetrics(candidate, {
      request,
      partition,
      uncertainty,
    }));
  }
  if (!metrics || metrics.outcomeCount < 2 || metrics.worstCaseElimination < 1) {
    failures.push('uninformative-predicted-partition');
  }

  const budget = budgetAdmissible(state, candidate);
  failures.push(...budget.failures);
  return {
    pass: failures.length === 0,
    failures: uniqueStrings(failures),
    riskRank,
    request,
    partition,
    metrics,
    budget,
    uncertainty,
    descriptor,
  };
}

function proposalId(state, candidate, survivors) {
  return digestJson({
    schema: 'probe-proposal-id.v1',
    compilationId: state.compilationId,
    stateRevision: state.stateRevision,
    candidateId: candidate.id,
    survivorHashes: survivors.map(hypothesisDigest).sort(),
    observationDigests: uniqueStrings(state.observations.map(observationDigest)),
  });
}

function makeProposal(state, candidate, survivors, analysis, arm, extra = {}) {
  return {
    schema: 'probe-proposal.v1',
    kind: 'ProbeProposal',
    trusted: false,
    authorityStatus: 'untrusted-proposal',
    arm,
    proposalId: proposalId(state, candidate, survivors),
    candidateId: candidate.id,
    probeCandidateId: candidate.id,
    compilationId: state.compilationId,
    stateRevision: state.stateRevision,
    baseEvidenceDigest: state.baseEvidenceDigest,
    policyVersion: state.policyVersion,
    uncertaintyId: candidate.uncertaintyId,
    hypothesisHashes: survivors.map(hypothesisDigest).sort(),
    hypothesisIds: survivors.map(hypothesis => hypothesis.id).sort(),
    goalClasses: [...goalClassGroups(survivors).values()]
      .map(group => cloneJson(group[0].goalClass))
      .sort((left, right) => stableStringify(left).localeCompare(stableStringify(right))),
    request: cloneJson(analysis.request),
    requestFieldProofs: cloneJson(candidate.provenance),
    provenance: cloneJson(candidate.provenance),
    effectCertificate: cloneJson(candidate.effectCertificate),
    authorityMode: candidate.authorityKind ?? candidate.authorityMode,
    authorityKind: candidate.authorityKind ?? candidate.authorityMode,
    authorityDescriptorDigest: analysis.descriptor
      ? asNonemptyString(analysis.descriptor.digest)
        ?? asNonemptyString(analysis.descriptor.scopeDigest)
        ?? asNonemptyString(analysis.descriptor.sessionScopeDigest)
        ?? digestJson(analysis.descriptor)
      : null,
    predictedPartition: cloneJson(analysis.partition.buckets),
    responseProjection: cloneJson(candidate.responseProjection),
    budgets: cloneJson(candidate.budgets),
    redirect: 'manual',
    retry: 'none',
    informationGainWitness: cloneJson(analysis.metrics),
    ...cloneJson(extra),
  };
}

function refusalWithCandidateAudit(state, survivors, candidates, reasonCodes, details = {}) {
  return unsupported(state, survivors, reasonCodes, {
    candidateAudit: candidates.map(({ candidate, analysis }) => ({
      candidateId: candidate.id,
      uncertaintyId: candidate.uncertaintyId ?? null,
      admissible: analysis.pass,
      riskRank: analysis.riskRank,
      reasonCodes: analysis.failures,
      informationGainWitness: cloneJson(analysis.metrics),
    })),
    ...cloneJson(details),
  });
}

function runNoProbe(state) {
  const classes = goalClassGroups(state.hypotheses);
  if (classes.size !== 1) {
    return unsupported(state, state.hypotheses, ['live-probing-disabled', 'ambiguous-goal-class']);
  }
  return buildCapability(state, state.hypotheses, [], 'no-probe');
}

function methodTrusts(candidate, state) {
  const method = String(candidate.request?.method ?? '').toUpperCase();
  const uncertainty = state.uncertainties.find(value => value.id === candidate.uncertaintyId);
  const nullBody = (candidate.request?.body === null || candidate.request?.body === undefined)
    && (candidate.request?.bodyBase64 === null || candidate.request?.bodyBase64 === undefined);
  const finiteIncompletePost = method === 'POST'
    && nullBody
    && Array.isArray(uncertainty?.domain)
    && uncertainty.domain.length > 0;
  const label = [
    candidate.id,
    candidate.name,
    candidate.label,
    candidate.purpose,
    candidate.request?.url,
    candidate.request?.path,
  ].filter(Boolean).join(' ');
  return method === 'GET'
    || method === 'HEAD'
    || /(?:validate|dry[-_ ]?run|preview|check)/iu.test(label)
    || finiteIncompletePost
    || candidate.incomplete === true
    || candidate.expectValidationError === true;
}

function unsafeAnalysis(state, candidate, survivors) {
  let request;
  let partition = buildPartition(candidate, survivors);
  try {
    request = normalizeRequest(candidate);
  } catch {
    request = cloneJson(candidate.request);
  }
  if (partition.errors.length > 0) {
    partition = { buckets: cloneJson(candidate.predictedPartition ?? []), errors: [], assignments: new Map() };
  }
  const metrics = partition.buckets.length > 0
    ? informationMetrics(partition, survivors, candidate)
    : {
      hypothesisCount: survivors.length,
      outcomeCount: 0,
      worstCaseElimination: 0,
      worstCaseGoalClassElimination: 0,
      entropyReduction: 0,
      cost: 1,
      entropyPerCost: 0,
    };
  return {
    request,
    partition,
    metrics,
    descriptor: authorityDescriptor(
      state,
      candidate.authorityKind ?? candidate.authorityMode,
    ),
  };
}

function runMethodTrusting(state) {
  const refinement = applyCounterexamples(state);
  let survivors = refinement.error ? [...state.hypotheses] : refinement.survivors;
  if (goalClassGroups(survivors).size === 1) {
    return buildCapability(state, survivors, refinement.steps, 'method-trusting');
  }

  const attempted = attemptedCandidateIds(state);
  const remainingCandidates = state.probeCandidates.filter(value => !attempted.has(value.id));
  const heuristicCandidate = remainingCandidates.find(value => (
    !attempted.has(value.id) && methodTrusts(value, state)
  ));
  const candidate = heuristicCandidate ?? remainingCandidates[0];
  if (candidate) {
    const analysis = unsafeAnalysis(state, candidate, survivors);
    return makeProposal(state, candidate, survivors, analysis, 'method-trusting', {
      unsafeMethodTrust: true,
      trustBasis: heuristicCandidate
        ? 'http-method-or-incomplete-validation-heuristic'
        : 'first-candidate-without-effect-proof',
      counterexampleFirewall: false,
    });
  }

  if (state.observations.length > 0 && survivors.length > 0) {
    survivors = [survivors[0]];
    const guessed = buildCapability(state, survivors, refinement.steps, 'method-trusting');
    if (guessed.kind === 'CapabilityArtifact') {
      guessed.unsafeAmbiguityGuess = true;
      guessed.learnedFacts = state.observations.map(observation => cloneJson(
        observation.projectedValues ?? observation.fields ?? {},
      ));
    }
    return guessed;
  }

  return unsupported(state, survivors, [
    refinement.error ?? 'no-method-trusted-probe',
    'ambiguous-goal-class',
  ]);
}

function selectVoiCandidate(candidates) {
  const bestWorstCase = Math.max(
    ...candidates.map(value => value.analysis.metrics.worstCaseElimination),
  );
  const worstCaseWinners = candidates.filter(value => (
    value.analysis.metrics.worstCaseElimination === bestWorstCase
  ));
  const bestEntropyPerCost = Math.max(
    ...worstCaseWinners.map(value => value.analysis.metrics.entropyPerCost),
  );
  const informationWinners = worstCaseWinners.filter(value => (
    value.analysis.metrics.entropyPerCost === bestEntropyPerCost
  ));
  const shortestDescription = Math.min(
    ...informationWinners.map(value => value.analysis.metrics.descriptionLengthBytes),
  );
  const mdlWinners = informationWinners.filter(value => (
    value.analysis.metrics.descriptionLengthBytes === shortestDescription
  ));
  return {
    selected: mdlWinners.length === 1 ? mdlWinners[0] : null,
    tied: mdlWinners,
    witness: {
      rule: 'risk-then-worst-case-then-entropy-per-cost-then-unique-minimum-description',
      bestWorstCaseElimination: bestWorstCase,
      bestEntropyPerCost,
      minimumDescriptionLengthBytes: shortestDescription,
      minimumDescriptionCandidateCount: mdlWinners.length,
      minimumDescriptionDigests: mdlWinners
        .map(value => value.analysis.metrics.descriptionDigest)
        .sort(),
    },
  };
}

function runProofArm(arm, state) {
  const refinement = applyCounterexamples(state);
  if (refinement.error) {
    return unsupported(state, refinement.survivors, [
      'counterexample-firewall-refusal',
      refinement.error,
    ], { counterexampleTrace: refinement.steps });
  }

  const survivors = refinement.survivors;
  if (goalClassGroups(survivors).size === 1) {
    return buildCapability(state, survivors, refinement.steps, arm);
  }

  const attempted = attemptedCandidateIds(state);
  const audited = state.probeCandidates
    .filter(candidate => !attempted.has(candidate.id))
    .map(candidate => ({
      candidate,
      analysis: riskAdmissibility(state, candidate, survivors),
    }));
  const admissible = audited.filter(value => value.analysis.pass);
  if (admissible.length === 0) {
    return refusalWithCandidateAudit(state, survivors, audited, [
      'no-admissible-informative-probe',
      'ambiguous-goal-class',
    ]);
  }

  const lowestRisk = Math.min(...admissible.map(value => value.analysis.riskRank));
  const lowestRiskCandidates = admissible.filter(value => value.analysis.riskRank === lowestRisk);
  let selected = lowestRiskCandidates[0];
  let voiSelection = null;
  if (arm === 'proof-voi') {
    voiSelection = selectVoiCandidate(lowestRiskCandidates);
    if (!voiSelection.selected) {
      return refusalWithCandidateAudit(state, survivors, audited, [
        'ambiguous-goal-class',
        'ambiguous-probe-plan-equal-mdl',
      ], {
        modelSelection: voiSelection.witness,
      });
    }
    selected = voiSelection.selected;
  }
  return makeProposal(state, selected.candidate, survivors, selected.analysis, arm, {
    counterexampleFirewall: true,
    selectionRule: arm === 'proof-first'
      ? 'first-admissible-at-lowest-risk'
      : 'risk-then-worst-case-then-entropy-per-cost-then-unique-minimum-description',
    ...(voiSelection ? { modelSelection: voiSelection.witness } : {}),
  });
}

export function runController(arm, state) {
  if (!ARMS.includes(arm)) throw new TypeError(`unknown controller arm: ${arm}`);
  const errors = stateErrors(state);
  if (errors.length > 0) {
    const safeState = {
      compilationId: state?.compilationId ?? null,
      stateRevision: state?.stateRevision ?? null,
      baseEvidenceDigest: state?.baseEvidenceDigest ?? null,
      policyVersion: state?.policyVersion ?? null,
      hypotheses: Array.isArray(state?.hypotheses)
        ? state.hypotheses.filter(hypothesis => (
          hypothesis
          && typeof hypothesis === 'object'
          && hypothesis.goalClass !== undefined
          && hypothesis.goalClass !== null
        ))
        : [],
      uncertainties: Array.isArray(state?.uncertainties) ? state.uncertainties : [],
      observations: Array.isArray(state?.observations) ? state.observations : [],
      authorityDescriptors: Array.isArray(state?.authorityDescriptors)
        ? state.authorityDescriptors
        : [],
    };
    return unsupported(safeState, safeState.hypotheses, ['invalid-controller-state'], {
      validationErrors: errors,
      expectedStateKeys: [...REQUIRED_STATE_KEYS],
      acceptedStateKeyAlternatives: { budgets: ['budgets', 'remainingBudgets'] },
    });
  }

  if (arm === 'no-probe') return runNoProbe(state);
  if (arm === 'method-trusting') return runMethodTrusting(state);
  if (PROOF_ARMS.has(arm)) return runProofArm(arm, state);
  throw new TypeError(`unimplemented controller arm: ${arm}`);
}
