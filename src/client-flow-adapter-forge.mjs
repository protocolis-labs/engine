import { isClientCallSiteInference } from './application-call-site-inference.mjs';
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  validateApplicationAmbientSessionTransportProof,
  validateApplicationFetchContract,
  verifyApplicationAmbientSessionTransportProofSource,
} from './application-ambient-session-transport.mjs';
import { validateClosedClientFlowResult } from './client-flow-proof.mjs';
import {
  validateClientFlowProofReachedSeed,
  verifyClientFlowProofReachedSeedSource,
} from './client-flow-proof-reached-seed.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const FORGE_VERSION = 'r44g-e-b5f-proof-reached-adapter-forge-v2';
const MAX_ARTIFACTS = 24;
const MAX_OPERATIONS = 512;
const sha256 = value => createHash('sha256').update(value).digest('hex');

const REQUEST_SEMANTIC_KEYS = [
  'method',
  'clientCall',
  'inferenceStatus', 'artifactSet',
  'publicUrlTemplate',
  'sourceBinding',
  'urlTemplate',
  'sourceUrlTemplate',
  'clientUrlTemplate',
  'parameterNames',
  'requestArgumentNames',
  'predicateArgumentNames',
  'requestTemplate',
  'urlBindings',
  'queryFlowProof',
  'payloadFlowProof',
  'headerFlowProof',
  'fetchContract',
  'ambientSessionTransportProof',
  'headerSecurityIntent',
  'securityMode',
];

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || productJson(Object.keys(value).sort()) !== productJson([...expected].sort())) {
    throw new TypeError(`${field} has an invalid fixed shape`);
  }
}

function exactJson(left, right) {
  return productJson(left) === productJson(right);
}

function sortedUnique(values, compare = (left, right) => left.localeCompare(right)) {
  return values.length === new Set(values).size
    && exactJson(values, [...values].sort(compare));
}

function digestCore(domain, core) {
  return sha256(`${domain}\0${productJson(core)}`);
}

function sourceBytes(artifact) {
  if (Buffer.isBuffer(artifact?.body)) return Buffer.from(artifact.body);
  if (typeof artifact?.source === 'string') return Buffer.from(artifact.source, 'utf8');
  return null;
}

function artifactSet(artifacts) {
  if (!Array.isArray(artifacts) || artifacts.length < 1 || artifacts.length > MAX_ARTIFACTS) {
    throw new TypeError('client-flow adapter forge artifact set is invalid');
  }
  const result = artifacts.map(artifact => {
    if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
      || !SHA256_RE.test(artifact.bodySha256 ?? '')) {
      throw new TypeError('client-flow adapter forge artifact is invalid');
    }
    const url = new URL(artifact.url).href;
    const bytes = sourceBytes(artifact);
    if (url !== artifact.url || !bytes || sha256(bytes) !== artifact.bodySha256) {
      throw new TypeError('client-flow adapter forge artifact bytes are stale');
    }
    return {
      artifactUrl: url,
      artifactBodySha256: artifact.bodySha256,
      sourceMap: artifact.sourceMap ?? null,
      source: artifact.source,
      body: bytes,
    };
  }).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  if (new Set(result.map(item => item.artifactUrl)).size !== result.length) {
    throw new TypeError('client-flow adapter forge artifact URLs must be unique');
  }
  return result;
}

function decodeInlineSourceMap(value) {
  const match = /^data:application\/json(?:;charset=[^;,]+)?(;base64)?,(.*)$/isu.exec(value ?? '');
  if (!match) throw new TypeError('inline source-map evidence is not decodable');
  try {
    return match[1]
      ? Buffer.from(match[2], 'base64')
      : Buffer.from(decodeURIComponent(match[2]), 'utf8');
  } catch {
    throw new TypeError('inline source-map evidence is not decodable');
  }
}

function closeDirectEvidence(evidence, artifact) {
  const provenance = evidence.provenance ?? {};
  const referenced = [
    provenance.artifactSha256,
    provenance.bundleSha256,
    provenance.embeddedSourceSha256,
  ];
  if (!artifact || !referenced.includes(artifact.artifactBodySha256)) return null;
  const core = {
    schema: 'apc-client-flow-adapter-evidence-closure.v1',
    mode: 'direct_artifact',
    evidenceSourceUrl: evidence.sourceUrl,
    evidenceSha256: evidence.sha256,
    dependencies: [{
      kind: 'artifact',
      url: artifact.artifactUrl,
      sha256: artifact.artifactBodySha256,
    }],
    generatedAnchor: null,
  };
  return { ...core, closureSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-EVIDENCE-CLOSURE-V1', core) };
}

function sourceMapBytes(bundle, artifactsByUrl, provenance) {
  const external = artifactsByUrl.get(provenance.mapUrl);
  if (external && external.artifactBodySha256 === provenance.mapSha256) {
    return { bytes: external.body, dependency: {
      kind: 'external_source_map',
      url: external.artifactUrl,
      sha256: external.artifactBodySha256,
    } };
  }
  if (bundle.sourceMap?.kind !== 'inline' || bundle.sourceMap.url !== provenance.mapUrl) {
    throw new TypeError('lifted evidence source map is not present in the closed artifact set');
  }
  const bytes = decodeInlineSourceMap(bundle.sourceMap.value);
  if (sha256(bytes) !== provenance.mapSha256) {
    throw new TypeError('lifted evidence source-map bytes are stale');
  }
  return { bytes, dependency: {
    kind: 'inline_source_map',
    url: provenance.mapUrl,
    sha256: provenance.mapSha256,
  } };
}

function closeLiftedEvidence(evidence, artifactsByUrl) {
  const provenance = evidence.provenance ?? {};
  if (provenance.mode !== 'source-map' || provenance.roundTripExact !== true
    || provenance.generatedAnchorValid !== true
    || !SHA256_RE.test(provenance.bundleSha256 ?? '')
    || !SHA256_RE.test(provenance.mapSha256 ?? '')
    || !SHA256_RE.test(provenance.embeddedSourceSha256 ?? '')
    || !SHA256_RE.test(provenance.originalEvidenceSha256 ?? '')
    || !SHA256_RE.test(provenance.generatedSnippetSha256 ?? '')
    || evidence.sha256 !== provenance.originalEvidenceSha256
    || !Number.isInteger(provenance.sourceIndex) || provenance.sourceIndex < 0
    || !Number.isInteger(provenance.generatedByteStart) || provenance.generatedByteStart < 0
    || !Number.isInteger(provenance.generatedByteEnd)
    || provenance.generatedByteEnd <= provenance.generatedByteStart) {
    throw new TypeError('lifted evidence does not carry an exact round-trip closure');
  }
  const bundle = artifactsByUrl.get(provenance.bundleUrl);
  if (!bundle || bundle.artifactBodySha256 !== provenance.bundleSha256
    || provenance.generatedByteEnd > bundle.body.length
    || sha256(bundle.body.subarray(
      provenance.generatedByteStart,
      provenance.generatedByteEnd,
    )) !== provenance.generatedSnippetSha256) {
    throw new TypeError('lifted evidence generated anchor is stale');
  }
  const map = sourceMapBytes(bundle, artifactsByUrl, provenance);
  let decoded;
  try {
    decoded = JSON.parse(map.bytes.toString('utf8'));
  } catch {
    throw new TypeError('lifted evidence source map is not JSON');
  }
  const source = decoded.sourcesContent?.[provenance.sourceIndex];
  const sourceName = decoded.sources?.[provenance.sourceIndex];
  const expectedNames = [provenance.originalSource, provenance.resolvedSource].filter(Boolean);
  if (typeof source !== 'string' || typeof sourceName !== 'string'
    || sha256(Buffer.from(source, 'utf8')) !== provenance.embeddedSourceSha256
    || !expectedNames.includes(sourceName) || !expectedNames.includes(evidence.sourceUrl)) {
    throw new TypeError('lifted evidence embedded source is stale');
  }
  const core = {
    schema: 'apc-client-flow-adapter-evidence-closure.v1',
    mode: 'source_map_round_trip',
    evidenceSourceUrl: evidence.sourceUrl,
    evidenceSha256: evidence.sha256,
    dependencies: [
      { kind: 'bundle', url: bundle.artifactUrl, sha256: bundle.artifactBodySha256 },
      map.dependency,
      { kind: 'embedded_source', url: evidence.sourceUrl, sha256: provenance.embeddedSourceSha256 },
    ],
    generatedAnchor: {
      byteStart: provenance.generatedByteStart,
      byteEnd: provenance.generatedByteEnd,
      snippetSha256: provenance.generatedSnippetSha256,
    },
  };
  return { ...core, closureSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-EVIDENCE-CLOSURE-V1', core) };
}

function evidenceClosure(evidence, artifactsByUrl) {
  if (!evidence || typeof evidence.sourceUrl !== 'string'
    || typeof evidence.role !== 'string' || !SHA256_RE.test(evidence.sha256 ?? '')) {
    throw new TypeError('client-flow adapter evidence is invalid');
  }
  const direct = closeDirectEvidence(evidence, artifactsByUrl.get(evidence.sourceUrl));
  return direct ?? closeLiftedEvidence(evidence, artifactsByUrl);
}

function requestSemantics(operation) {
  const value = {};
  for (const key of REQUEST_SEMANTIC_KEYS) {
    if (operation[key] !== undefined) value[key] = clone(operation[key]);
  }
  return value;
}

function operationProjection(operation, artifactsByUrl) {
  if (!operation || typeof operation.id !== 'string' || typeof operation.method !== 'string'
    || !(operation.destinationProof?.status === 'proved' && !operation.clientCall || isClientCallSiteInference(operation)) || !Array.isArray(operation.evidence)
    || operation.evidence.length < 1 || operation.evidence.length > 64) {
    throw new TypeError('client-flow adapter operation evidence is inadmissible');
  }
  const evidenceDigest = sha256(productJson(operation.evidence));
  if (operation.destinationProof.evidenceDigest !== evidenceDigest) {
    throw new TypeError('client-flow adapter destination evidence is stale');
  }
  if (operation.ambientSessionTransportProof) {
    verifyApplicationAmbientSessionTransportProofSource({
      proof: operation.ambientSessionTransportProof,
      operation,
      artifacts: [...artifactsByUrl.values()].map(artifact => ({
        url: artifact.artifactUrl,
        source: artifact.source,
        bodySha256: artifact.artifactBodySha256,
      })),
    });
  }
  if (operation.fetchContract) {
    const fetchContract = validateApplicationFetchContract(operation.fetchContract, {
      method: operation.method,
    });
    if (operation.ambientSessionTransportProof
      && !exactJson(fetchContract, operation.ambientSessionTransportProof.fetchContract)) {
      throw new TypeError('client-flow adapter Fetch contract is detached from its ambient proof');
    }
  }
  const closures = operation.evidence.map(item => evidenceClosure(item, artifactsByUrl))
    .sort((left, right) => left.closureSha256.localeCompare(right.closureSha256));
  const structural = {
    schema: 'apc-client-flow-adapter-protocol-program.v1',
    effectClass: operation.effectClass ?? null,
    protocol: operation.protocol ?? null,
    requestSemantics: requestSemantics(operation),
    destinationProof: {
      kind: operation.destinationProof.kind,
      transport: operation.destinationProof.transport,
      sourceClass: operation.destinationProof.sourceClass,
    },
  };
  const programSha256 = digestCore('APC-CLIENT-FLOW-ADAPTER-PROTOCOL-PROGRAM-V1', structural);
  const core = {
    operationId: operation.id,
    programSha256,
    closureSha256s: [...new Set(closures.map(item => item.closureSha256))].sort(),
  };
  return {
    structural,
    closures,
    alias: {
      ...core,
      operationProjectionSha256: digestCore(
        'APC-CLIENT-FLOW-ADAPTER-OPERATION-PROJECTION-V1',
        core,
      ),
    },
  };
}

function sourceRecord({ entries, result, seed }) {
  const artifacts = entries.map(item => ({
    artifactUrl: item.artifactUrl,
    artifactBodySha256: item.artifactBodySha256,
  }));
  const core = {
    schema: 'apc-client-flow-adapter-source.v1',
    proofKind: seed ? 'proof_reached_seed' : 'closed_lifted_evidence',
    seedSha256: seed?.seedSha256 ?? null,
    seedImplementationSha256: seed?.implementationSha256 ?? null,
    artifactSet: artifacts,
    artifactSetSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-ARTIFACT-SET-V1', artifacts),
    queryRootSha256: result.report.queryRoot?.queryRootSha256 ?? null,
    coldResultSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-COLD-RESULT-V1', result),
  };
  if (!SHA256_RE.test(core.queryRootSha256 ?? '')) {
    throw new TypeError('client-flow adapter source has no exact query root');
  }
  return { ...core, sourceSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-SOURCE-V1', core) };
}

function replayContract(source, projections, programs) {
  const mappings = projections.map(item => ({
    operationId: item.alias.operationId,
    operationProjectionSha256: item.alias.operationProjectionSha256,
    programSha256: item.alias.programSha256,
  })).sort((left, right) => left.operationProjectionSha256
    .localeCompare(right.operationProjectionSha256));
  const core = {
    schema: 'apc-client-flow-adapter-replay-contract.v1',
    sourceSha256: source.sourceSha256,
    operationMappings: mappings,
    requiredProgramSha256s: programs.map(item => item.programSha256).sort(),
    oracle: 'full_cold_client_flow_exact_reprojection',
    targetRequests: 0,
    executable: false,
  };
  return { ...core, replayContractSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-REPLAY-V1', core) };
}

function minimalityRecord(projections, programs) {
  const core = {
    schema: 'apc-client-flow-adapter-minimality.v1',
    transformSet: ['exact_protocol_program_deduplication'],
    sourceOperationCount: projections.length,
    retainedProgramCount: programs.length,
    acceptedReductions: projections.length - programs.length,
    fixpoint: true,
    oneMinimalWithinTransformSet: true,
    globalBehavioralOneMinimalClaimed: false,
  };
  return { ...core, minimalitySha256: digestCore('APC-CLIENT-FLOW-ADAPTER-MINIMALITY-V1', core) };
}

function invalidationRecord(source) {
  const core = {
    schema: 'apc-client-flow-adapter-invalidation.v1',
    forgeVersion: FORGE_VERSION,
    artifactSetSha256: source.artifactSetSha256,
    queryRootSha256: source.queryRootSha256,
    seedImplementationSha256: source.seedImplementationSha256,
    onMismatch: 'full_cold_recompile_before_use',
    reuseAuthority: false,
  };
  return { ...core, invalidationSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-INVALIDATION-V1', core) };
}

function promotionRecord() {
  return {
    schema: 'apc-client-flow-adapter-promotion-state.v1',
    status: 'unpromoted',
    strictSourceVerificationRequired: true,
    fullColdOracleReplayRequired: true,
    settledEvidenceLoopRequired: true,
    independentLiveTrialsRequired: true,
    mayEnterR31Forge: false,
    mayInstallWarmAdapter: false,
    mayIssueCapability: false,
  };
}

function compileFromValidated({ entries, result, seed }) {
  const artifactsByUrl = new Map(entries.map(item => [item.artifactUrl, item]));
  const admittedOperations = result.operations.filter(operation =>
    operation.destinationProof?.status === 'proved' && !operation.clientCall || isClientCallSiteInference(operation));
  if (admittedOperations.length < 1 || admittedOperations.length > MAX_OPERATIONS) {
    throw new TypeError('client-flow adapter forge operation set is invalid');
  }
  const projections = admittedOperations.map(operation => operationProjection(operation, artifactsByUrl));
  const closures = new Map();
  const grouped = new Map();
  for (const projection of projections) {
    for (const closure of projection.closures) closures.set(closure.closureSha256, closure);
    const existing = grouped.get(projection.alias.programSha256) ?? {
      ...projection.structural,
      programSha256: projection.alias.programSha256,
      aliases: [],
      closureSha256s: new Set(),
    };
    existing.aliases.push(projection.alias);
    for (const digest of projection.alias.closureSha256s) existing.closureSha256s.add(digest);
    grouped.set(projection.alias.programSha256, existing);
  }
  const programs = [...grouped.values()].map(item => ({
    schema: item.schema,
    effectClass: item.effectClass,
    protocol: item.protocol,
    requestSemantics: item.requestSemantics,
    destinationProof: item.destinationProof,
    aliases: item.aliases.sort((left, right) => left.operationProjectionSha256
      .localeCompare(right.operationProjectionSha256)),
    closureSha256s: [...item.closureSha256s].sort(),
    programSha256: item.programSha256,
  })).sort((left, right) => left.programSha256.localeCompare(right.programSha256));
  const source = sourceRecord({ entries, result, seed });
  const replay = replayContract(source, projections, programs);
  const minimality = minimalityRecord(projections, programs);
  const invalidation = invalidationRecord(source);
  const promotion = promotionRecord();
  const evidenceClosures = [...closures.values()].sort((left, right) => left.closureSha256
    .localeCompare(right.closureSha256));
  const structuralCore = {
    forgeVersion: FORGE_VERSION,
    protocolProgramSha256s: programs.map(item => item.programSha256),
  };
  const core = {
    schema: 'apc-client-flow-adapter-candidate.v1',
    status: 'candidate',
    dispatchAuthority: false,
    forgeVersion: FORGE_VERSION,
    source,
    evidenceClosures,
    protocolPrograms: programs,
    replayContract: replay,
    minimality,
    invalidation,
    promotion,
    adapterSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-STRUCTURAL-V1', structuralCore),
  };
  return { ...core, candidateSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-CANDIDATE-V1', core) };
}

export function compileClientFlowAdapterCandidate({ artifacts, result, seed = null } = {}) {
  const entries = artifactSet(artifacts);
  const validatedResult = validateClosedClientFlowResult(result);
  let validatedSeed = null;
  if (seed) {
    validatedSeed = validateClientFlowProofReachedSeed(seed);
    const sourceVerification = verifyClientFlowProofReachedSeedSource({
      seed: validatedSeed,
      artifacts,
      result: validatedResult,
    });
    if (sourceVerification.status !== 'verified' || sourceVerification.promotionEligible !== true) {
      throw new TypeError('client-flow adapter seed failed strict source verification');
    }
  }
  const candidate = compileFromValidated({ entries, result: validatedResult, seed: validatedSeed });
  validateClientFlowAdapterCandidate(candidate);
  return candidate;
}

function verifyDigestRecord(value, digestField, domain) {
  if (!SHA256_RE.test(value?.[digestField] ?? '')) return false;
  const core = { ...value };
  delete core[digestField];
  return value[digestField] === digestCore(domain, core);
}

export function validateClientFlowAdapterCandidate(candidate) {
  const value = clone(candidate);
  exactKeys(value, [
    'adapterSha256', 'candidateSha256', 'dispatchAuthority', 'evidenceClosures', 'forgeVersion',
    'invalidation', 'minimality', 'promotion', 'protocolPrograms', 'replayContract', 'schema',
    'source', 'status',
  ], 'client-flow adapter candidate');
  if (value.schema !== 'apc-client-flow-adapter-candidate.v1' || value.status !== 'candidate'
    || value.dispatchAuthority !== false || value.forgeVersion !== FORGE_VERSION
    || !Array.isArray(value.evidenceClosures) || !Array.isArray(value.protocolPrograms)
    || value.protocolPrograms.length < 1 || value.protocolPrograms.length > MAX_OPERATIONS) {
    throw new TypeError('client-flow adapter candidate header is invalid');
  }
  exactKeys(value.source, [
    'artifactSet', 'artifactSetSha256', 'coldResultSha256', 'proofKind', 'queryRootSha256',
    'schema', 'seedImplementationSha256', 'seedSha256', 'sourceSha256',
  ], 'client-flow adapter source');
  exactKeys(value.replayContract, [
    'executable', 'operationMappings', 'oracle', 'replayContractSha256',
    'requiredProgramSha256s', 'schema', 'sourceSha256', 'targetRequests',
  ], 'client-flow adapter replay contract');
  exactKeys(value.minimality, [
    'acceptedReductions', 'fixpoint', 'globalBehavioralOneMinimalClaimed', 'minimalitySha256',
    'oneMinimalWithinTransformSet', 'retainedProgramCount', 'schema', 'sourceOperationCount',
    'transformSet',
  ], 'client-flow adapter minimality');
  exactKeys(value.invalidation, [
    'artifactSetSha256', 'forgeVersion', 'invalidationSha256', 'onMismatch',
    'queryRootSha256', 'reuseAuthority', 'schema', 'seedImplementationSha256',
  ], 'client-flow adapter invalidation');
  exactKeys(value.promotion, [
    'fullColdOracleReplayRequired', 'independentLiveTrialsRequired', 'mayEnterR31Forge',
    'mayInstallWarmAdapter', 'mayIssueCapability', 'schema', 'settledEvidenceLoopRequired',
    'status', 'strictSourceVerificationRequired',
  ], 'client-flow adapter promotion');
  if (!verifyDigestRecord(value.source, 'sourceSha256', 'APC-CLIENT-FLOW-ADAPTER-SOURCE-V1')
    || !verifyDigestRecord(value.replayContract, 'replayContractSha256', 'APC-CLIENT-FLOW-ADAPTER-REPLAY-V1')
    || !verifyDigestRecord(value.minimality, 'minimalitySha256', 'APC-CLIENT-FLOW-ADAPTER-MINIMALITY-V1')
    || !verifyDigestRecord(value.invalidation, 'invalidationSha256', 'APC-CLIENT-FLOW-ADAPTER-INVALIDATION-V1')) {
    throw new TypeError('client-flow adapter candidate record digest is invalid');
  }
  if (!exactJson(value.promotion, promotionRecord())
    || value.replayContract.sourceSha256 !== value.source.sourceSha256
    || value.replayContract.oracle !== 'full_cold_client_flow_exact_reprojection'
    || value.replayContract.targetRequests !== 0 || value.replayContract.executable !== false
    || value.minimality.sourceOperationCount !== value.replayContract.operationMappings.length
    || value.minimality.retainedProgramCount !== value.protocolPrograms.length
    || !exactJson(value.minimality, minimalityRecord(
      new Array(value.replayContract.operationMappings.length),
      new Array(value.protocolPrograms.length),
    ))) {
    throw new TypeError('client-flow adapter candidate policy is invalid');
  }
  if (value.source.schema !== 'apc-client-flow-adapter-source.v1'
    || !['proof_reached_seed', 'closed_lifted_evidence'].includes(value.source.proofKind)
    || !Array.isArray(value.source.artifactSet) || value.source.artifactSet.length < 1
    || value.source.artifactSet.length > MAX_ARTIFACTS
    || value.source.artifactSet.some(item => {
      exactKeys(item, ['artifactBodySha256', 'artifactUrl'], 'client-flow adapter source artifact');
      if (typeof item.artifactUrl !== 'string' || !SHA256_RE.test(item.artifactBodySha256 ?? '')) {
        return true;
      }
      try {
        return new URL(item.artifactUrl).href !== item.artifactUrl;
      } catch {
        return true;
      }
    })
    || !sortedUnique(value.source.artifactSet.map(item => item.artifactUrl))
    || value.source.artifactSetSha256 !== digestCore(
      'APC-CLIENT-FLOW-ADAPTER-ARTIFACT-SET-V1',
      value.source.artifactSet,
    )
    || !SHA256_RE.test(value.source.queryRootSha256 ?? '')
    || !SHA256_RE.test(value.source.coldResultSha256 ?? '')
    || (value.source.proofKind === 'proof_reached_seed'
      && (!SHA256_RE.test(value.source.seedSha256 ?? '')
        || !SHA256_RE.test(value.source.seedImplementationSha256 ?? '')))
    || (value.source.proofKind === 'closed_lifted_evidence'
      && (value.source.seedSha256 !== null || value.source.seedImplementationSha256 !== null))
    || value.invalidation.artifactSetSha256 !== value.source.artifactSetSha256
    || value.invalidation.queryRootSha256 !== value.source.queryRootSha256
    || value.invalidation.seedImplementationSha256 !== value.source.seedImplementationSha256
    || value.invalidation.forgeVersion !== FORGE_VERSION
    || value.invalidation.reuseAuthority !== false
    || value.invalidation.onMismatch !== 'full_cold_recompile_before_use') {
    throw new TypeError('client-flow adapter source or invalidation contract is invalid');
  }
  const closureDigests = new Set();
  for (const closure of value.evidenceClosures) {
    exactKeys(closure, [
      'closureSha256', 'dependencies', 'evidenceSha256', 'evidenceSourceUrl',
      'generatedAnchor', 'mode', 'schema',
    ], 'client-flow adapter evidence closure');
    if (!verifyDigestRecord(
      closure,
      'closureSha256',
      'APC-CLIENT-FLOW-ADAPTER-EVIDENCE-CLOSURE-V1',
    ) || closureDigests.has(closure.closureSha256)) {
      throw new TypeError('client-flow adapter evidence closure is invalid');
    }
    if (closure.schema !== 'apc-client-flow-adapter-evidence-closure.v1'
      || !['direct_artifact', 'source_map_round_trip'].includes(closure.mode)
      || typeof closure.evidenceSourceUrl !== 'string'
      || !SHA256_RE.test(closure.evidenceSha256 ?? '')
      || !Array.isArray(closure.dependencies) || closure.dependencies.length < 1
      || closure.dependencies.some(dependency => {
        exactKeys(dependency, ['kind', 'sha256', 'url'], 'client-flow adapter closure dependency');
        return typeof dependency.kind !== 'string' || typeof dependency.url !== 'string'
          || !SHA256_RE.test(dependency.sha256 ?? '');
      })
      || closure.mode === 'direct_artifact' && closure.generatedAnchor !== null
      || closure.mode === 'source_map_round_trip' && (
        !closure.generatedAnchor || !Number.isInteger(closure.generatedAnchor.byteStart)
        || !Number.isInteger(closure.generatedAnchor.byteEnd)
        || closure.generatedAnchor.byteEnd <= closure.generatedAnchor.byteStart
        || !SHA256_RE.test(closure.generatedAnchor.snippetSha256 ?? '')
      )) {
      throw new TypeError('client-flow adapter evidence closure shape is invalid');
    }
    if (closure.generatedAnchor) exactKeys(
      closure.generatedAnchor,
      ['byteEnd', 'byteStart', 'snippetSha256'],
      'client-flow adapter generated anchor',
    );
    closureDigests.add(closure.closureSha256);
  }
  if (!sortedUnique(value.evidenceClosures.map(item => item.closureSha256))) {
    throw new TypeError('client-flow adapter evidence closures are not canonical');
  }
  const programDigests = new Set();
  const projectionDigests = new Set();
  const expectedMappings = [];
  for (const program of value.protocolPrograms) {
    exactKeys(program, [
      'aliases', 'closureSha256s', 'destinationProof', 'effectClass', 'programSha256',
      'protocol', 'requestSemantics', 'schema',
    ], 'client-flow adapter protocol program');
    exactKeys(program.destinationProof, ['kind', 'sourceClass', 'transport'],
      'client-flow adapter destination proof');
    const structural = {
      schema: program.schema,
      effectClass: program.effectClass,
      protocol: program.protocol,
      requestSemantics: program.requestSemantics,
      destinationProof: program.destinationProof,
    };
    if (!program.requestSemantics || typeof program.requestSemantics !== 'object'
      || Array.isArray(program.requestSemantics)
      || Object.keys(program.requestSemantics)
        .some(key => !REQUEST_SEMANTIC_KEYS.includes(key))) {
      throw new TypeError('client-flow adapter request semantics are invalid');
    }
    if (program.requestSemantics?.ambientSessionTransportProof) {
      const proof = validateApplicationAmbientSessionTransportProof(
        program.requestSemantics.ambientSessionTransportProof,
        {
          operation: {
            method: program.requestSemantics.method,
            urlTemplate: program.requestSemantics.urlTemplate,
            requestTemplate: program.requestSemantics.requestTemplate,
            destinationProof: {
              ...program.destinationProof,
              status: 'proved',
            },
          },
        },
      );
      const expectedSourceSet = value.source.artifactSet.map(entry => ({
        artifactUrl: entry.artifactUrl,
        artifactBodySha256: entry.artifactBodySha256,
      }));
      const sourceClosure = value.evidenceClosures.find(closure =>
        program.closureSha256s.includes(closure.closureSha256)
        && closure.evidenceSourceUrl === proof.sourceArtifactUrl
        && closure.evidenceSha256 === proof.sourceCall.sha256
        && closure.dependencies.some(dependency =>
          dependency.url === proof.sourceArtifactUrl
          && dependency.sha256 === proof.sourceArtifactBodySha256));
      if (!exactJson(proof.sourceSet, expectedSourceSet) || !sourceClosure) {
        throw new TypeError('client-flow adapter ambient transport source is detached');
      }
    }
    if (program.requestSemantics?.fetchContract) {
      const fetchContract = validateApplicationFetchContract(
        program.requestSemantics.fetchContract,
        { method: program.requestSemantics.method },
      );
      if (program.requestSemantics.ambientSessionTransportProof
        && !exactJson(
          fetchContract,
          program.requestSemantics.ambientSessionTransportProof.fetchContract,
        )) {
        throw new TypeError('client-flow adapter Fetch contract is detached from its ambient proof');
      }
    }
    if (program.schema !== 'apc-client-flow-adapter-protocol-program.v1'
      || program.programSha256 !== digestCore(
        'APC-CLIENT-FLOW-ADAPTER-PROTOCOL-PROGRAM-V1',
        structural,
      ) || programDigests.has(program.programSha256)
      || !Array.isArray(program.aliases) || program.aliases.length < 1
      || !Array.isArray(program.closureSha256s)
      || program.closureSha256s.some(digest => !closureDigests.has(digest))) {
      throw new TypeError('client-flow adapter protocol program is invalid');
    }
    programDigests.add(program.programSha256);
    for (const alias of program.aliases) {
      exactKeys(alias, [
        'closureSha256s', 'operationId', 'operationProjectionSha256', 'programSha256',
      ], 'client-flow adapter operation alias');
      const core = {
        operationId: alias.operationId,
        programSha256: alias.programSha256,
        closureSha256s: alias.closureSha256s,
      };
      if (alias.programSha256 !== program.programSha256
        || alias.operationProjectionSha256 !== digestCore(
          'APC-CLIENT-FLOW-ADAPTER-OPERATION-PROJECTION-V1',
          core,
        ) || projectionDigests.has(alias.operationProjectionSha256)
        || alias.closureSha256s.some(digest => !closureDigests.has(digest))) {
        throw new TypeError('client-flow adapter operation alias is invalid');
      }
      projectionDigests.add(alias.operationProjectionSha256);
      expectedMappings.push({
        operationId: alias.operationId,
        operationProjectionSha256: alias.operationProjectionSha256,
        programSha256: alias.programSha256,
      });
    }
    if (!sortedUnique(program.aliases.map(item => item.operationProjectionSha256))) {
      throw new TypeError('client-flow adapter operation aliases are not canonical');
    }
    const exactClosureUnion = [...new Set(program.aliases
      .flatMap(alias => alias.closureSha256s))].sort();
    if (productJson(exactClosureUnion) !== productJson(program.closureSha256s)) {
      throw new TypeError('client-flow adapter protocol closure is invalid');
    }
  }
  if (!sortedUnique(value.protocolPrograms.map(item => item.programSha256))) {
    throw new TypeError('client-flow adapter protocol programs are not canonical');
  }
  const replayProgramDigests = [...new Set(value.replayContract.requiredProgramSha256s)].sort();
  for (const mapping of value.replayContract.operationMappings) {
    exactKeys(mapping, ['operationId', 'operationProjectionSha256', 'programSha256'],
      'client-flow adapter replay mapping');
  }
  const replayProjectionDigests = [...new Set(value.replayContract.operationMappings
    .map(item => item.operationProjectionSha256))].sort();
  expectedMappings.sort((left, right) => left.operationProjectionSha256
    .localeCompare(right.operationProjectionSha256));
  if (!exactJson(replayProgramDigests, [...programDigests].sort())
    || !exactJson(replayProjectionDigests, [...projectionDigests].sort())
    || !exactJson(value.replayContract.operationMappings, expectedMappings)
    || !sortedUnique(value.replayContract.requiredProgramSha256s)
    || !sortedUnique(value.replayContract.operationMappings
      .map(item => item.operationProjectionSha256))
    || value.replayContract.requiredProgramSha256s.some(digest => !programDigests.has(digest))
    || value.replayContract.operationMappings.some(mapping =>
      !projectionDigests.has(mapping.operationProjectionSha256)
      || !programDigests.has(mapping.programSha256))) {
    throw new TypeError('client-flow adapter replay coverage is invalid');
  }
  const structuralCore = {
    forgeVersion: FORGE_VERSION,
    protocolProgramSha256s: value.protocolPrograms.map(item => item.programSha256),
  };
  if (value.adapterSha256 !== digestCore(
    'APC-CLIENT-FLOW-ADAPTER-STRUCTURAL-V1',
    structuralCore,
  )) throw new TypeError('client-flow adapter structural digest is invalid');
  const core = { ...value };
  delete core.candidateSha256;
  if (value.candidateSha256 !== digestCore('APC-CLIENT-FLOW-ADAPTER-CANDIDATE-V1', core)) {
    throw new TypeError('client-flow adapter candidate digest is invalid');
  }
  return value;
}

export function replayClientFlowAdapterCandidate({ candidate, artifacts, result, seed = null } = {}) {
  try {
    const validated = validateClientFlowAdapterCandidate(candidate);
    const expected = compileClientFlowAdapterCandidate({ artifacts, result, seed });
    const green = expected.candidateSha256 === validated.candidateSha256;
    return {
      schema: 'apc-client-flow-adapter-replay.v1',
      status: green ? 'green' : 'red',
      reasonCode: green ? null : 'client_flow_adapter_cold_oracle_changed',
      candidateSha256: validated.candidateSha256,
      expectedCandidateSha256: expected.candidateSha256,
      adapterSha256: validated.adapterSha256,
      fullColdOracleEquivalent: green,
      targetRequests: 0,
      authority: false,
    };
  } catch {
    return {
      schema: 'apc-client-flow-adapter-replay.v1',
      status: 'refused',
      reasonCode: 'client_flow_adapter_replay_input_invalid',
      fullColdOracleEquivalent: false,
      targetRequests: 0,
      authority: false,
    };
  }
}

export function compileClientFlowAdapterPromotionProposal({ candidate, replay } = {}) {
  const validated = validateClientFlowAdapterCandidate(candidate);
  exactKeys(replay, [
    'adapterSha256', 'authority', 'candidateSha256', 'expectedCandidateSha256',
    'fullColdOracleEquivalent', 'reasonCode', 'schema', 'status', 'targetRequests',
  ], 'client-flow adapter replay');
  if (replay?.schema !== 'apc-client-flow-adapter-replay.v1' || replay.status !== 'green'
    || replay.fullColdOracleEquivalent !== true || replay.targetRequests !== 0
    || replay.authority !== false || replay.candidateSha256 !== validated.candidateSha256
    || replay.expectedCandidateSha256 !== validated.candidateSha256
    || replay.adapterSha256 !== validated.adapterSha256 || replay.reasonCode !== null) {
    throw new TypeError('client-flow adapter promotion requires a green full-cold replay');
  }
  const core = {
    schema: 'apc-client-flow-adapter-promotion-proposal.v1',
    status: 'cold_oracle_verified_candidate',
    candidateSha256: validated.candidateSha256,
    adapterSha256: validated.adapterSha256,
    sourceSha256: validated.source.sourceSha256,
    replayContractSha256: validated.replayContract.replayContractSha256,
    minimalitySha256: validated.minimality.minimalitySha256,
    nextGate: 'settled_evidence_loop_then_r31_forge',
    durableInstallationAuthority: false,
    warmReuseAuthority: false,
    capabilityAuthority: false,
    dispatchAuthority: false,
  };
  return { ...core, proposalSha256: digestCore('APC-CLIENT-FLOW-ADAPTER-PROMOTION-PROPOSAL-V1', core) };
}

export function validateClientFlowAdapterPromotionProposal(proposal) {
  const value = clone(proposal);
  exactKeys(value, [
    'adapterSha256', 'candidateSha256', 'capabilityAuthority', 'dispatchAuthority',
    'durableInstallationAuthority', 'minimalitySha256', 'nextGate', 'proposalSha256',
    'replayContractSha256', 'schema', 'sourceSha256', 'status', 'warmReuseAuthority',
  ], 'client-flow adapter promotion proposal');
  if (!verifyDigestRecord(
    value,
    'proposalSha256',
    'APC-CLIENT-FLOW-ADAPTER-PROMOTION-PROPOSAL-V1',
  ) || value.schema !== 'apc-client-flow-adapter-promotion-proposal.v1'
    || value.status !== 'cold_oracle_verified_candidate'
    || value.durableInstallationAuthority !== false || value.warmReuseAuthority !== false
    || value.capabilityAuthority !== false || value.dispatchAuthority !== false
    || !SHA256_RE.test(value.candidateSha256 ?? '') || !SHA256_RE.test(value.adapterSha256 ?? '')) {
    throw new TypeError('client-flow adapter promotion proposal is invalid');
  }
  return value;
}

export const clientFlowAdapterForgeVersion = () => FORGE_VERSION;
