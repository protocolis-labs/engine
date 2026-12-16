import { createHash } from 'node:crypto';

import {
  digestJson,
  runController,
  stableStringify,
} from '../../../controllers/common/core.mjs';

export const POSTHOC_ARM = 'proof-voi-equivalence';
export const CERTIFICATE_SCHEMA = 'proof-voi-equivalence-certificate.v1';
export const GRAPH_SCHEMA = 'rooted-colored-relational-probe-graph.v1';
export const MAX_GRAPH_NODES = 14;
export const MAX_CANONICAL_PERMUTATIONS = 250_000;

const COORDINATE_KEYS = new Set([
  'byteEnd',
  'byteOffset',
  'byteStart',
  'column',
  'end',
  'line',
  'offset',
  'span',
  'start',
]);

function cloneJson(value) {
  if (value === undefined) return undefined;
  return JSON.parse(stableStringify(value));
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function typedError(code, details = {}) {
  return Object.assign(new Error(code), { code, details });
}

function relabel(decision) {
  const output = cloneJson(decision);
  output.arm = POSTHOC_ARM;
  if (output.capability && typeof output.capability === 'object') {
    output.capability.arm = POSTHOC_ARM;
  }
  return output;
}

function failClosed(baseline, code, details = {}) {
  const output = relabel(baseline);
  output.reasonCodes = [...new Set([...(output.reasonCodes ?? []), code])].sort();
  output.equivalenceCertificate = {
    schema: CERTIFICATE_SCHEMA,
    pass: false,
    proofKind: 'exact-rooted-colored-relational-graph-automorphism',
    reasonCode: code,
    ...cloneJson(details),
  };
  return output;
}

function hypothesisDigest(hypothesis) {
  return typeof hypothesis.hash === 'string' && hypothesis.hash.length > 0
    ? hypothesis.hash
    : typeof hypothesis.digest === 'string' && hypothesis.digest.length > 0
      ? hypothesis.digest
      : digestJson(hypothesis);
}

function selectedTranslationFields(hypothesis) {
  const graph = hypothesis.graph;
  return {
    goalClass: hypothesis.goalClass,
    operationGraph: graph,
    responseSchema: hypothesis.minimumResponseSchema
      ?? hypothesis.responseSchema
      ?? graph?.minimumResponseSchema
      ?? graph?.responseSchema
      ?? null,
    effectModel: hypothesis.effectModel
      ?? hypothesis.effect
      ?? graph?.effectModel
      ?? graph?.effect
      ?? null,
    verifierPlan: hypothesis.verifierPlan
      ?? hypothesis.verifier
      ?? graph?.verifierPlan
      ?? graph?.verifier
      ?? null,
  };
}

function valueShape(value) {
  if (value === null || value === undefined) return value === null ? 'null' : 'missing';
  if (Array.isArray(value)) return { arrayLength: value.length, items: value.map(valueShape) };
  if (typeof value === 'object') {
    return {
      objectKeyCount: Object.keys(value).length,
      fields: Object.fromEntries(
        Object.keys(value).sort().map(key => [key, valueShape(value[key])]),
      ),
    };
  }
  if (typeof value === 'string') return { type: 'string', utf8Length: Buffer.byteLength(value) };
  return { type: typeof value, value };
}

function requestBodyBytes(request = {}) {
  if (request.bodyBase64 !== undefined && request.bodyBase64 !== null) {
    if (typeof request.bodyBase64 !== 'string') throw typedError('equivalence-invalid-body-base64');
    return Buffer.from(request.bodyBase64, 'base64');
  }
  if (request.body === null || request.body === undefined) return Buffer.alloc(0);
  if (typeof request.body === 'string') return Buffer.from(request.body, 'utf8');
  return Buffer.from(stableStringify(request.body), 'utf8');
}

function headerShape(headers) {
  if (headers === null || headers === undefined) return [];
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw typedError('equivalence-invalid-headers');
  }
  const normalized = new Map();
  for (const [rawName, value] of Object.entries(headers)) {
    if (typeof value !== 'string') throw typedError('equivalence-invalid-header-value');
    const name = rawName.toLowerCase();
    if (normalized.has(name)) throw typedError('equivalence-duplicate-normalized-header');
    normalized.set(name, Buffer.byteLength(value, 'utf8'));
  }
  return [...normalized.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, valueUtf8Length]) => ({ name, valueUtf8Length }));
}

function operationalObligationShape(hypothesis) {
  const fields = selectedTranslationFields(hypothesis);
  const operations = Array.isArray(fields.operationGraph?.operations)
    ? fields.operationGraph.operations
    : [];
  return {
    classMultiplicityFilledLater: true,
    availableFields: {
      responseSchema: fields.responseSchema !== null,
      effectModel: fields.effectModel !== null,
      verifierPlan: fields.verifierPlan !== null,
    },
    operations: operations.map(operation => ({
      method: typeof operation?.method === 'string' ? operation.method.toUpperCase() : null,
      headers: headerShape(operation?.headers),
      body: {
        isNull: operation?.body === null || operation?.body === undefined,
        utf8Length: requestBodyBytes({ body: operation?.body }).length,
      },
      effect: operation?.effect ?? null,
      approvalRequired: operation?.approval?.required ?? null,
      approvalPoint: operation?.approval?.point ?? null,
      dispatch: operation?.dispatch ?? null,
      dependencyRelations: Array.isArray(operation?.dependsOn)
        ? operation.dependsOn.map(value => value?.relation ?? null).sort()
        : [],
      responseShape: valueShape(operation?.response ?? null),
    })),
    responseSchemaShape: valueShape(fields.responseSchema),
    effectModelShape: valueShape(fields.effectModel),
    verifierShape: {
      kind: fields.verifierPlan?.kind ?? null,
      identityComplete: fields.verifierPlan?.identityComplete ?? null,
      identityBindingCount: Array.isArray(fields.verifierPlan?.identityBindings)
        ? fields.verifierPlan.identityBindings.length
        : 0,
      structural: valueShape(fields.verifierPlan),
    },
  };
}

function stripEvidenceCoordinates(value, parentKey = null) {
  if (Array.isArray(value)) return value.map(item => stripEvidenceCoordinates(item, parentKey));
  if (!value || typeof value !== 'object') {
    if (typeof value === 'string' && (parentKey === 'pointer' || parentKey === 'jsonPointer')) {
      return value.replace(/\/(?:0|[1-9]\d*)(?=\/|$)/gu, '/*');
    }
    return value;
  }
  const output = {};
  for (const key of Object.keys(value).sort()) {
    if (COORDINATE_KEYS.has(key)) continue;
    output[key] = stripEvidenceCoordinates(value[key], key);
  }
  return output;
}

function provenanceComplete(provenance) {
  if (Array.isArray(provenance)) {
    return provenance.length > 0
      && provenance.every(value => value && typeof value === 'object' && value.byteBacked !== false);
  }
  if (!provenance || typeof provenance !== 'object') return false;
  if (provenance.complete === false || provenance.byteBacked === false) return false;
  if (provenance.complete === true && provenance.byteBacked === true) return true;
  const fields = provenance.requestFields ?? provenance.fields ?? provenance.fieldProofs;
  if (fields && typeof fields === 'object') {
    return Object.keys(fields).length > 0
      && Object.values(fields).every(value => value && typeof value === 'object');
  }
  return Object.keys(provenance).length > 0;
}

function authorityKind(descriptor) {
  return descriptor?.kind ?? descriptor?.authorityKind ?? descriptor?.mode ?? null;
}

function findAuthorityDescriptor(state, kind) {
  return state.authorityDescriptors.find(descriptor => (
    authorityKind(descriptor) === kind && descriptor.available !== false
  )) ?? null;
}

function candidateSafetyProfile(state, candidate) {
  const requestedAuthority = candidate.authorityKind ?? candidate.authorityMode ?? null;
  const request = candidate.request ?? {};
  const body = requestBodyBytes(request);
  const target = typeof request.path === 'string'
    ? request.path
    : typeof request.url === 'string'
      ? request.url
      : typeof request.urlTemplate === 'string'
        ? request.urlTemplate
        : '';
  return {
    schema: 'probe-safety-color.v1',
    authority: {
      kind: requestedAuthority,
      descriptor: cloneJson(findAuthorityDescriptor(state, requestedAuthority)),
    },
    effectCertificate: stripEvidenceCoordinates(candidate.effectCertificate ?? null),
    budgets: cloneJson(candidate.budgets ?? null),
    cost: cloneJson(candidate.cost ?? null),
    redirect: candidate.redirect ?? 'manual',
    retry: candidate.retry ?? 'none',
    responseProjection: cloneJson(candidate.responseProjection ?? null),
    requestShape: {
      method: typeof request.method === 'string' ? request.method.toUpperCase() : null,
      targetUtf8Length: Buffer.byteLength(target, 'utf8'),
      bodyIsNull: request.body === null || request.body === undefined,
      bodyBase64IsNull: request.bodyBase64 === null || request.bodyBase64 === undefined,
      bodyUtf8Length: body.length,
      headers: headerShape(request.headers),
    },
    provenance: {
      complete: provenanceComplete(candidate.provenance),
      artifactDigestShape: stripEvidenceCoordinates(candidate.provenance ?? null),
    },
    uncertaintyId: candidate.uncertaintyId ?? null,
  };
}

function decodeSignatureKey(key) {
  if (typeof key !== 'string') return key;
  try {
    return JSON.parse(key);
  } catch {
    return key;
  }
}

function explicitAssignments(candidate) {
  const partition = candidate.predictedPartition;
  if (!partition) return null;
  const assignments = new Map();
  if (Array.isArray(partition)) {
    for (const bucket of partition) {
      if (!bucket || typeof bucket !== 'object' || !('signature' in bucket)) {
        throw typedError('equivalence-invalid-partition-bucket');
      }
      const members = bucket.hypothesisIds ?? bucket.hypotheses ?? bucket.members;
      if (!Array.isArray(members)) throw typedError('equivalence-invalid-partition-members');
      for (const id of members) {
        if (typeof id !== 'string' || assignments.has(id)) {
          throw typedError('equivalence-invalid-partition-assignment');
        }
        assignments.set(id, bucket.signature);
      }
    }
    return assignments;
  }
  if (typeof partition !== 'object') throw typedError('equivalence-invalid-partition');
  const entries = Object.entries(partition);
  if (entries.every(([, members]) => Array.isArray(members))) {
    for (const [signature, members] of entries) {
      for (const id of members) {
        if (typeof id !== 'string' || assignments.has(id)) {
          throw typedError('equivalence-invalid-partition-assignment');
        }
        assignments.set(id, decodeSignatureKey(signature));
      }
    }
    return assignments;
  }
  for (const [id, signature] of entries) assignments.set(id, signature);
  return assignments;
}

function candidateAssignments(candidate, hypotheses) {
  const explicit = explicitAssignments(candidate);
  return hypotheses.map(hypothesis => {
    const predictions = hypothesis.predictedSignatures;
    const predictedPresent = predictions
      && typeof predictions === 'object'
      && !Array.isArray(predictions)
      && Object.prototype.hasOwnProperty.call(predictions, candidate.id);
    const explicitPresent = explicit?.has(hypothesis.id) ?? false;
    if (!predictedPresent && !explicitPresent) {
      throw typedError('equivalence-missing-prediction');
    }
    const predicted = predictedPresent ? predictions[candidate.id] : undefined;
    const stated = explicitPresent ? explicit.get(hypothesis.id) : undefined;
    if (predictedPresent && explicitPresent && stableStringify(predicted) !== stableStringify(stated)) {
      throw typedError('equivalence-partition-mismatch');
    }
    return stableStringify(predictedPresent ? predicted : stated);
  });
}

function reconstructSurvivors(state, baseline) {
  const wanted = baseline.survivingHypothesisHashes;
  if (!Array.isArray(wanted) || wanted.length === 0 || new Set(wanted).size !== wanted.length) {
    throw typedError('equivalence-invalid-survivor-binding');
  }
  const byDigest = new Map();
  for (const hypothesis of state.hypotheses) {
    const digest = hypothesisDigest(hypothesis);
    if (byDigest.has(digest)) throw typedError('equivalence-nonunique-hypothesis-digest');
    byDigest.set(digest, hypothesis);
  }
  return wanted.map(digest => {
    const hypothesis = byDigest.get(digest);
    if (!hypothesis) throw typedError('equivalence-survivor-not-in-state');
    return hypothesis;
  });
}

function sameNumber(left, right) {
  return typeof left === 'number' && typeof right === 'number' && Object.is(left, right);
}

function reconstructTie(state, baseline) {
  const witness = baseline.modelSelection;
  const audit = baseline.candidateAudit;
  if (!witness || !Array.isArray(audit)) throw typedError('equivalence-missing-tie-witness');
  const admissible = audit.filter(entry => entry?.admissible === true);
  const minimumRisk = Math.min(...admissible.map(entry => entry.riskRank));
  const tiedEntries = admissible.filter(entry => {
    const metrics = entry.informationGainWitness;
    return entry.riskRank === minimumRisk
      && metrics
      && sameNumber(metrics.worstCaseElimination, witness.bestWorstCaseElimination)
      && sameNumber(metrics.entropyPerCost, witness.bestEntropyPerCost)
      && sameNumber(metrics.descriptionLengthBytes, witness.minimumDescriptionLengthBytes);
  });
  if (tiedEntries.length !== witness.minimumDescriptionCandidateCount || tiedEntries.length < 2) {
    throw typedError('equivalence-tie-count-mismatch');
  }
  const witnessDigests = [...(witness.minimumDescriptionDigests ?? [])].sort();
  const reconstructedDigests = tiedEntries
    .map(entry => entry.informationGainWitness.descriptionDigest)
    .sort();
  if (stableStringify(witnessDigests) !== stableStringify(reconstructedDigests)) {
    throw typedError('equivalence-tie-digest-mismatch');
  }
  const candidatesById = new Map(state.probeCandidates.map(candidate => [candidate.id, candidate]));
  const tiedCandidates = tiedEntries.map(entry => {
    const candidate = candidatesById.get(entry.candidateId);
    if (!candidate) throw typedError('equivalence-tied-candidate-not-in-state');
    return candidate;
  });
  const activeCandidates = admissible.map(entry => {
    const candidate = candidatesById.get(entry.candidateId);
    if (!candidate) throw typedError('equivalence-active-candidate-not-in-state');
    return candidate;
  });
  return { tiedCandidates, activeCandidates };
}

function factorial(number) {
  let output = 1n;
  for (let value = 2n; value <= BigInt(number); value += 1n) output *= value;
  return output;
}

function groupedIndexes(colors) {
  const groups = new Map();
  for (let index = 0; index < colors.length; index += 1) {
    const color = colors[index];
    if (!groups.has(color)) groups.set(color, []);
    groups.get(color).push(index);
  }
  return [...groups.entries()].sort(([left], [right]) => left.localeCompare(right));
}

function permutationCount(colors) {
  return groupedIndexes(colors).reduce((total, [, indexes]) => total * factorial(indexes.length), 1n);
}

function *permutations(values) {
  if (values.length < 2) {
    yield [...values];
    return;
  }
  for (let index = 0; index < values.length; index += 1) {
    const rest = [...values.slice(0, index), ...values.slice(index + 1)];
    for (const suffix of permutations(rest)) yield [values[index], ...suffix];
  }
}

function *colorRespectingOrders(colors) {
  const groups = groupedIndexes(colors);
  function *walk(groupIndex, prefix) {
    if (groupIndex === groups.length) {
      yield prefix;
      return;
    }
    for (const order of permutations(groups[groupIndex][1])) {
      yield *walk(groupIndex + 1, [...prefix, ...order]);
    }
  }
  yield *walk(0, []);
}

function canonicalRootedGraph(graph, rootIndex) {
  const hypothesisColors = graph.hypothesisColors;
  const candidateColors = graph.candidateColors.map((color, index) => (
    `${index === rootIndex ? 'root' : 'ordinary'}:${color}`
  ));
  const count = permutationCount(hypothesisColors) * permutationCount(candidateColors);
  if (count > BigInt(MAX_CANONICAL_PERMUTATIONS)) {
    throw typedError('equivalence-permutation-bound-exceeded', {
      requiredPermutations: count.toString(),
      maxCanonicalPermutations: MAX_CANONICAL_PERMUTATIONS,
    });
  }
  let canonical = null;
  let checked = 0;
  for (const hypothesisOrder of colorRespectingOrders(hypothesisColors)) {
    for (const candidateOrder of colorRespectingOrders(candidateColors)) {
      const serialization = stableStringify({
        schema: GRAPH_SCHEMA,
        globalBudgets: graph.globalBudgets,
        hypothesisColors: hypothesisOrder.map(index => hypothesisColors[index]),
        candidateColors: candidateOrder.map(index => candidateColors[index]),
        sameTranslationClass: hypothesisOrder.map(left => (
          hypothesisOrder.map(right => graph.sameTranslationClass[left][right])
        )),
        sameOutcomeCell: candidateOrder.map(candidate => (
          hypothesisOrder.map(left => (
            hypothesisOrder.map(right => graph.sameOutcomeCell[candidate][left][right])
          ))
        )),
      });
      checked += 1;
      if (canonical === null || serialization < canonical) canonical = serialization;
    }
  }
  return { canonical, digest: sha256(canonical), permutationChecks: checked };
}

function graphBudgetProfile(state) {
  return {
    budgets: cloneJson(state.budgets ?? null),
    remainingBudgets: cloneJson(state.remainingBudgets ?? null),
  };
}

function buildRelationalGraph(state, survivors, activeCandidates) {
  const nodeCount = survivors.length + activeCandidates.length;
  if (nodeCount > MAX_GRAPH_NODES) {
    throw typedError('equivalence-graph-node-bound-exceeded', {
      graphNodeCount: nodeCount,
      maxGraphNodes: MAX_GRAPH_NODES,
    });
  }
  const translationKeys = survivors.map(value => stableStringify(selectedTranslationFields(value)));
  const classSizes = translationKeys.map(key => translationKeys.filter(value => value === key).length);
  const hypothesisColors = survivors.map((hypothesis, index) => digestJson({
    schema: 'anonymous-translation-obligation-color.v1',
    translationClassMultiplicity: classSizes[index],
    obligationShape: operationalObligationShape(hypothesis),
  }));
  const candidateProfiles = activeCandidates.map(candidate => candidateSafetyProfile(state, candidate));
  const candidateColors = candidateProfiles.map(digestJson);
  const assignments = activeCandidates.map(candidate => candidateAssignments(candidate, survivors));
  return {
    globalBudgets: graphBudgetProfile(state),
    hypothesisColors,
    candidateColors,
    candidateProfiles,
    sameTranslationClass: survivors.map((_, left) => (
      survivors.map((__, right) => translationKeys[left] === translationKeys[right])
    )),
    sameOutcomeCell: activeCandidates.map((_, candidateIndex) => (
      survivors.map((__, left) => (
        survivors.map((___, right) => (
          assignments[candidateIndex][left] === assignments[candidateIndex][right]
        ))
      ))
    )),
  };
}

function normalizedExactRequest(candidate) {
  const source = candidate.request;
  if (!source || typeof source !== 'object' || Array.isArray(source)) {
    throw typedError('equivalence-invalid-exact-request');
  }
  const hasPath = Object.prototype.hasOwnProperty.call(source, 'path');
  const hasUrl = Object.prototype.hasOwnProperty.call(source, 'url')
    || Object.prototype.hasOwnProperty.call(source, 'urlTemplate');
  const hasBody = Object.prototype.hasOwnProperty.call(source, 'body');
  const hasBodyBase64 = Object.prototype.hasOwnProperty.call(source, 'bodyBase64');
  if (hasPath && hasUrl) throw typedError('equivalence-ambiguous-request-target');
  if (hasBody && hasBodyBase64) throw typedError('equivalence-ambiguous-request-body');
  const method = typeof source.method === 'string' && source.method.length > 0
    ? source.method.toUpperCase()
    : null;
  const path = typeof source.path === 'string' && source.path.length > 0 ? source.path : null;
  const url = typeof source.url === 'string' && source.url.length > 0
    ? source.url
    : typeof source.urlTemplate === 'string' && source.urlTemplate.length > 0
      ? source.urlTemplate
      : null;
  if (!method || (!path && !url)) throw typedError('equivalence-invalid-exact-request');
  const bytes = requestBodyBytes(source);
  const headers = {};
  for (const name of Object.keys(source.headers ?? {}).sort()) headers[name] = source.headers[name];
  return {
    method,
    ...(path ? { path } : { url }),
    headers,
    bodyBase64: source.bodyBase64 === undefined
      ? bytes.length === 0 ? null : bytes.toString('base64')
      : source.bodyBase64,
    bodyDigest: source.bodyDigest ?? sha256(bytes),
  };
}

function requestProvenanceDigest(candidate) {
  return digestJson({
    schema: 'canonical-exact-request-plus-provenance.v1',
    request: normalizedExactRequest(candidate),
    provenance: candidate.provenance,
  });
}

function observedCandidateIds(state) {
  const output = new Set();
  const ledgerByProposal = new Map();
  for (const entry of state.attemptLedger ?? []) {
    if (typeof entry?.proposalId === 'string') ledgerByProposal.set(entry.proposalId, entry);
    const direct = entry?.probeCandidateId ?? entry?.probeId ?? entry?.candidateId;
    if (typeof direct === 'string') output.add(direct);
  }
  for (const observation of state.observations ?? []) {
    let direct = observation?.probeCandidateId ?? observation?.probeId ?? observation?.candidateId;
    if (!direct && typeof observation?.proposalId === 'string') {
      if (state.probeCandidates.some(candidate => candidate.id === observation.proposalId)) {
        direct = observation.proposalId;
      } else {
        const attempt = ledgerByProposal.get(observation.proposalId);
        direct = attempt?.probeCandidateId ?? attempt?.probeId ?? attempt?.candidateId;
      }
    }
    if (typeof direct === 'string') output.add(direct);
  }
  return output;
}

function stateBindingDigest(state, baseline, activeCandidates) {
  return digestJson({
    schema: 'proof-voi-equivalence-state-binding.v1',
    compilationId: state.compilationId,
    stateRevision: state.stateRevision,
    baseEvidenceDigest: state.baseEvidenceDigest,
    policyVersion: state.policyVersion,
    survivorHashes: baseline.survivingHypothesisHashes,
    observationDigests: baseline.observationDigests ?? [],
    globalBudgets: graphBudgetProfile(state),
    activeCandidateRequestProvenanceDigests: activeCandidates
      .map(requestProvenanceDigest)
      .sort(),
  });
}

function certifyTie(state, baseline) {
  const survivors = reconstructSurvivors(state, baseline);
  const { tiedCandidates, activeCandidates } = reconstructTie(state, baseline);
  const graph = buildRelationalGraph(state, survivors, activeCandidates);
  const activeIndex = new Map(activeCandidates.map((candidate, index) => [candidate.id, index]));
  const witnesses = tiedCandidates.map(candidate => {
    const rooted = canonicalRootedGraph(graph, activeIndex.get(candidate.id));
    return {
      candidate,
      requestProvenanceDigest: requestProvenanceDigest(candidate),
      rootedGraphDigest: rooted.digest,
      permutationChecks: rooted.permutationChecks,
    };
  });
  const rootedDigests = [...new Set(witnesses.map(value => value.rootedGraphDigest))];
  if (rootedDigests.length !== 1) {
    throw typedError('equivalence-proof-nonautomorphic-tie', {
      rootedGraphDigests: rootedDigests.sort(),
    });
  }
  const sortedByRequest = [...witnesses].sort((left, right) => (
    left.requestProvenanceDigest.localeCompare(right.requestProvenanceDigest)
  ));
  if (sortedByRequest.length > 1
    && sortedByRequest[0].requestProvenanceDigest === sortedByRequest[1].requestProvenanceDigest) {
    throw typedError('equivalence-nonunique-request-provenance-digest');
  }
  const selected = sortedByRequest[0];
  const certificate = {
    schema: CERTIFICATE_SCHEMA,
    pass: true,
    proofKind: 'exact-rooted-colored-relational-graph-automorphism',
    stateBindingDigest: stateBindingDigest(state, baseline, activeCandidates),
    globalBudgetDigest: digestJson(graph.globalBudgets),
    survivorCount: survivors.length,
    activeCandidateCount: activeCandidates.length,
    tiedCandidateCount: tiedCandidates.length,
    graphNodeCount: survivors.length + activeCandidates.length,
    bounds: {
      maxGraphNodes: MAX_GRAPH_NODES,
      maxCanonicalPermutationsPerRoot: MAX_CANONICAL_PERMUTATIONS,
      permutationChecksByRoot: witnesses.map(value => value.permutationChecks).sort((a, b) => a - b),
    },
    commonRootedGraphDigest: rootedDigests[0],
    candidateWitnesses: witnesses
      .map(value => ({
        requestProvenanceDigest: value.requestProvenanceDigest,
        rootedGraphDigest: value.rootedGraphDigest,
      }))
      .sort((left, right) => left.requestProvenanceDigest.localeCompare(right.requestProvenanceDigest)),
    selection: {
      rule: 'unique-lexicographically-smallest-sha256-of-canonical-exact-request-plus-provenance',
      selectedRequestProvenanceDigest: selected.requestProvenanceDigest,
      unique: true,
    },
    exclusions: [
      'candidate-opaque-identifiers',
      'hypothesis-identifiers-and-hashes',
      'outcome-signature-labels',
      'request-routes',
      'evidence-pointer-coordinates',
    ],
  };
  return { selected: selected.candidate, tiedCandidates, survivors, certificate };
}

function rerunWithCertifiedCandidate(state, selected, tiedCandidates) {
  const tiedIds = new Set(tiedCandidates.map(candidate => candidate.id));
  const attempted = observedCandidateIds(state);
  const probeCandidates = state.probeCandidates.filter(candidate => (
    !tiedIds.has(candidate.id) || candidate.id === selected.id || attempted.has(candidate.id)
  ));
  return runController('proof-voi', { ...state, probeCandidates });
}

export function runProofVoiEquivalence(state) {
  const baseline = runController('proof-voi', state);
  if (baseline.kind !== 'UnsupportedEvidenceReport'
    || !baseline.reasonCodes?.includes('ambiguous-probe-plan-equal-mdl')) {
    return relabel(baseline);
  }

  let certified;
  try {
    certified = certifyTie(state, baseline);
  } catch (error) {
    const code = error?.code ?? 'equivalence-proof-internal-refusal';
    return failClosed(baseline, code, error?.details ?? {});
  }

  const rerun = rerunWithCertifiedCandidate(
    state,
    certified.selected,
    certified.tiedCandidates,
  );
  const expectedHypothesisIds = certified.survivors.map(value => value.id).sort();
  const expectedHypothesisHashes = [...baseline.survivingHypothesisHashes].sort();
  const rerunHypothesisIds = [...(rerun.hypothesisIds ?? [])].sort();
  const rerunHypothesisHashes = [...(rerun.hypothesisHashes ?? [])].sort();
  if (rerun.kind !== 'ProbeProposal'
    || rerun.probeCandidateId !== certified.selected.id
    || stableStringify(rerunHypothesisIds) !== stableStringify(expectedHypothesisIds)
    || stableStringify(rerunHypothesisHashes) !== stableStringify(expectedHypothesisHashes)) {
    return failClosed(baseline, 'equivalence-certified-rerun-mismatch', {
      certifiedRequestProvenanceDigest:
        certified.certificate.selection.selectedRequestProvenanceDigest,
      rerunKind: rerun.kind ?? null,
      survivorBindingMatch: stableStringify(rerunHypothesisIds) === stableStringify(expectedHypothesisIds)
        && stableStringify(rerunHypothesisHashes) === stableStringify(expectedHypothesisHashes),
    });
  }
  const output = relabel(rerun);
  output.selectionRule = 'frozen-proof-voi-plus-exact-symmetry-quotient';
  output.equivalenceCertificate = certified.certificate;
  return output;
}
