import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import {
  compileEvidenceBackedAdapterCandidate,
  declaredAdapterForgeVersion,
  validateAdapterCandidate,
} from './adapter-candidate.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';
import {
  recompilePublisherSdkLifecycleCandidate,
  validatePublisherSdkLifecycleCandidate,
} from './publisher-sdk-lifecycle.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const BRIDGE_VERSION = 'r44g-e-b5i1p1-protocol-lifecycle-evidence-bridge-v1';
const SIGNING_DOMAIN = Buffer.from(
  'APC-PROTOCOL-LIFECYCLE-EVIDENCE-BRIDGE-SIGNATURE-V1\0',
  'utf8',
);
const MAPPING_KINDS = ['guard', 'effect', 'readback'];
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ProtocolLifecycleEvidenceBridgeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProtocolLifecycleEvidenceBridgeError';
    this.code = code;
  }
}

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

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function sortedUnique(values) {
  return Array.isArray(values) && values.length === new Set(values).size
    && sameJson(values, [...values].sort());
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    sourceCandidateMayIssueCapability: false,
    matureCandidateConstructorUnchanged: true,
  };
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_signer_invalid',
      'protocol lifecycle bridge signer is invalid',
    );
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  if (signer.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_signer_invalid',
      'protocol lifecycle bridge signer identity is stale',
    );
  }
  return signer;
}

function signatureBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(productJson(body), 'utf8')]);
}

function signedEnvelope(body, signer) {
  const checked = checkedSigner(signer);
  return {
    schema: 'apc-protocol-lifecycle-evidence-bridge-envelope.v1',
    payloadType: 'application/vnd.apc.protocol-lifecycle-evidence-bridge.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(null, signatureBytes(body), checked.privateKey).toString('base64'),
    },
  };
}

function templateHeaders(request) {
  const headers = request?.headers;
  if (headers?.kind !== 'object' || !Array.isArray(headers.fields)) return null;
  const result = {};
  for (const field of headers.fields) {
    if (typeof field?.key !== 'string' || Object.hasOwn(result, field.key)) return null;
    result[field.key] = clone(field.value);
  }
  return result;
}

function requiredTopology(lifecycle) {
  return lifecycle.phases.flatMap(phase => [
    {
      phaseIndex: phase.index,
      phaseRole: phase.role,
      mappingKind: 'guard',
      graphNodeId: phase.guard.nodeId,
    },
    {
      phaseIndex: phase.index,
      phaseRole: phase.role,
      mappingKind: 'effect',
      graphNodeId: phase.effectNodeId,
    },
    {
      phaseIndex: phase.index,
      phaseRole: phase.role,
      mappingKind: 'readback',
      graphNodeId: phase.readbackNodeId,
    },
  ]);
}

function exactOne(values, code, message) {
  if (values.length !== 1) throw new ProtocolLifecycleEvidenceBridgeError(code, message);
  return values[0];
}

function sourceMapping(candidate, required) {
  const graphNode = exactOne(
    candidate.coldPlan.graph.nodes.filter(node => node.id === required.graphNodeId),
    'protocol_lifecycle_bridge_graph_node_not_exact',
    `source graph node ${required.graphNodeId} is not exact-one`,
  );
  const planNode = exactOne(
    candidate.plan.nodes.filter(node => node.id === required.graphNodeId),
    'protocol_lifecycle_bridge_plan_node_not_exact',
    `source plan node ${required.graphNodeId} is not exact-one`,
  );
  const binding = exactOne(
    candidate.compilerInputs.applicationSecurityBindings.bindings
      .filter(item => item.operationId === planNode.operationId),
    'protocol_lifecycle_bridge_operation_binding_not_exact',
    `publisher operation ${planNode.operationId} does not have one exact hypothesis binding`,
  );
  const hypothesis = exactOne(
    candidate.compilerInputs.applicationSecurityBindings.hypothesisSet.candidates
      .filter(item => item.id === binding.candidateId),
    'protocol_lifecycle_bridge_hypothesis_not_exact',
    `publisher hypothesis ${binding.candidateId} is not exact-one`,
  );
  const claim = exactOne(
    candidate.compilerInputs.inventory.protocolClaims
      .filter(item => item.operationId === planNode.operationId),
    'protocol_lifecycle_bridge_protocol_claim_not_exact',
    `publisher protocol claim ${planNode.operationId} is not exact-one`,
  );
  const sourceHeaders = templateHeaders(hypothesis.template?.request);
  const sourceRequest = {
    method: hypothesis.template?.method,
    urlTemplate: hypothesis.template?.urlTemplate,
    headers: sourceHeaders,
    body: hypothesis.template?.request?.body ?? null,
  };
  const graphRequest = {
    method: graphNode.method,
    urlTemplate: graphNode.urlTemplate,
    headers: graphNode.request?.headers ?? null,
    body: graphNode.request?.body ?? null,
  };
  const declaredStatuses = claim.responses?.map(response => Number(response.status)) ?? [];
  const acceptedStatuses = graphNode.response?.successStatuses ?? [];
  const expectedEffectClass = required.mappingKind === 'effect' ? 'mutation' : 'read';
  const protocolDigest = claim.claimDigest;
  const requestContract = hypothesis.template?.publisherRequestContract;
  const responseContract = hypothesis.template?.publisherResponseContract;
  const securityIntent = hypothesis.template?.headerSecurityIntent;
  const responseContractRequired = (claim.responses ?? [])
    .some(response => response.representation !== 'empty');
  if (!sameJson(sourceRequest, graphRequest)
    || claim.method !== graphNode.method || claim.urlTemplate !== graphNode.urlTemplate
    || hypothesis.effectClass !== expectedEffectClass
    || acceptedStatuses.length < 1
    || acceptedStatuses.some(status => !declaredStatuses.includes(status))
    || (graphRequest.body !== null && requestContract === null)
    || (requestContract !== null
      && requestContract?.protocolClaimDigest !== protocolDigest)
    || (responseContractRequired && responseContract === null)
    || (responseContract !== null
      && responseContract?.protocolClaimDigest !== protocolDigest)
    || securityIntent?.protocolClaimDigest !== protocolDigest
    || (requestContract !== null && requestContract?.dispatchAuthority !== false)
    || (responseContract !== null && responseContract?.dispatchAuthority !== false)
    || securityIntent?.dispatchAuthority !== false
    || hypothesis.graphSource?.destinationProof?.status !== 'proved'
    || hypothesis.graphSource?.destinationProof?.targetOrigin
      !== candidate.coldPlan.graph.origin) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_request_mismatch',
      `publisher operation ${planNode.operationId} does not equal graph node ${graphNode.id}`,
    );
  }
  const evidenceSha256s = [...new Set([
    ...(hypothesis.evidenceRoots ?? []).map(item => item?.artifactSha256),
    ...(hypothesis.graphSource?.evidence ?? []).map(item => item.sha256),
    protocolDigest,
  ])].sort();
  if (evidenceSha256s.length < 2 || evidenceSha256s.some(value => !SHA256_RE.test(value ?? ''))) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_source_evidence_invalid',
      `publisher operation ${planNode.operationId} lacks bounded source evidence`,
    );
  }
  const semantics = {
    operationId: planNode.operationId,
    hypothesisCandidateId: hypothesis.id,
    hypothesisSha256: hypothesis.hypothesisSha256,
    protocolClaimDigest: protocolDigest,
    requestTemplateSha256: hypothesis.requestTemplateSha256,
    graphSourceSha256: hypothesis.graphSourceSha256,
    sourceRequest,
    acceptedStatuses,
  };
  const core = {
    phaseIndex: required.phaseIndex,
    phaseRole: required.phaseRole,
    mappingKind: required.mappingKind,
    graphNodeId: required.graphNodeId,
    operationId: planNode.operationId,
    hypothesisCandidateId: hypothesis.id,
    hypothesisSha256: hypothesis.hypothesisSha256,
    protocolClaimDigest: protocolDigest,
    requestTemplateSha256: hypothesis.requestTemplateSha256,
    graphSourceSha256: hypothesis.graphSourceSha256,
    sourceEvidenceSha256s: evidenceSha256s,
    requestSemanticsSha256: digestCore(
      'APC-PROTOCOL-LIFECYCLE-SOURCE-REQUEST-SEMANTICS-V1',
      semantics,
    ),
  };
  return {
    ...core,
    mappingSha256: digestCore('APC-PROTOCOL-LIFECYCLE-SOURCE-MAPPING-V1', core),
  };
}

export function projectPublisherProtocolLifecycleSource(input) {
  const candidate = validatePublisherSdkLifecycleCandidate(input);
  const mappings = requiredTopology(candidate.coldPlan.lifecycle)
    .map(required => sourceMapping(candidate, required));
  const uniqueOperations = [...new Map(mappings.map(mapping => [mapping.operationId, {
    operationId: mapping.operationId,
    hypothesisCandidateId: mapping.hypothesisCandidateId,
    hypothesisSha256: mapping.hypothesisSha256,
    protocolClaimDigest: mapping.protocolClaimDigest,
    requestTemplateSha256: mapping.requestTemplateSha256,
    graphSourceSha256: mapping.graphSourceSha256,
    sourceEvidenceSha256s: mapping.sourceEvidenceSha256s,
  }])).values()].sort((left, right) => left.operationId.localeCompare(right.operationId));
  if (uniqueOperations.length !== 3 || mappings.length !== 6) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_source_topology_invalid',
      'publisher source projection requires three operations over one six-node lifecycle',
    );
  }
  const sourceCore = {
    sourceClass: 'publisher_sdk',
    candidateDigest: candidate.candidateDigest,
    hypothesisSetSha256: candidate.hypothesisSetSha256,
    descriptionRootSha256: candidate.descriptionRootSha256,
    referenceSetSha256: candidate.referenceSetSha256,
    motifClass: candidate.motif.class,
    operationSemantics: uniqueOperations,
    targetCodeExecuted: false,
  };
  return {
    candidate,
    mappings,
    source: {
      ...sourceCore,
      sourceProtocolSha256: digestCore(
        'APC-PROTOCOL-LIFECYCLE-PUBLISHER-SOURCE-V1',
        sourceCore,
      ),
    },
  };
}

function matureSubject({ matureCandidate, runId, graph, lifecycle }) {
  const source = matureCandidate.source;
  const evidenceLoopRootDigests = source.evidence
    .map(item => item.evidenceLoopRootDigest).sort();
  if (matureCandidate.forgeVersion !== declaredAdapterForgeVersion()
    || source.runId !== runId || source.graphDigest !== graph.graphDigest
    || source.lifecycleDigest !== lifecycle.lifecycleDigest
    || source.artifactDigest !== graph.artifactDigest
    || source.evidence.length !== lifecycle.phases.length
    || !sortedUnique(evidenceLoopRootDigests)) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_mature_candidate_detached',
      'mature adapter candidate is detached from the completed publisher lifecycle',
    );
  }
  return {
    runId,
    candidateDigest: matureCandidate.candidateDigest,
    adapterDigest: matureCandidate.adapterDigest,
    sourceDigest: source.sourceDigest,
    graphDigest: source.graphDigest,
    lifecycleDigest: source.lifecycleDigest,
    artifactDigest: source.artifactDigest,
    portableProgramDigest: matureCandidate.portableProgram.portableProgramDigest,
    phaseCount: lifecycle.phases.length,
    evidenceLoopRootDigests,
  };
}

export function compilePublisherProtocolLifecycleEvidenceBridge({
  candidate,
  accountBinding,
  journal,
  runId,
  signer,
} = {}) {
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || typeof journal.readJob !== 'function' || typeof journal.readEvidenceLoop !== 'function'
    || !UUID_RE.test(runId ?? '')) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_run_invalid',
      'publisher protocol bridge requires one durable lifecycle run',
    );
  }
  const projection = projectPublisherProtocolLifecycleSource(candidate);
  const compiled = recompilePublisherSdkLifecycleCandidate(projection.candidate, { accountBinding });
  const row = journal.readLifecycleRun(runId);
  if (!row) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_run_missing',
      `publisher lifecycle run ${runId} is missing`,
    );
  }
  let payload;
  try {
    payload = validateOperationGraphLifecycleRunRecord(row);
  } catch (error) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_run_invalid',
      `publisher lifecycle run is invalid: ${error.message}`,
    );
  }
  if (!sameJson(payload.graph, compiled.graph)
    || !sameJson(payload.lifecycle, compiled.lifecycle)
    || payload.typedArguments === null || typeof payload.typedArguments !== 'object'
    || Array.isArray(payload.typedArguments)
    || !sameJson(payload.graph.accountBinding, accountBinding)) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_run_detached',
      'publisher source candidate does not reproduce the durable lifecycle graph',
    );
  }
  const matureCandidate = compileEvidenceBackedAdapterCandidate({ journal, runId });
  validateAdapterCandidate(matureCandidate);
  const mature = matureSubject({
    matureCandidate,
    runId,
    graph: compiled.graph,
    lifecycle: compiled.lifecycle,
  });
  const topologyCore = {
    sourceProtocolSha256: projection.source.sourceProtocolSha256,
    graphDigest: compiled.graph.graphDigest,
    lifecycleDigest: compiled.lifecycle.lifecycleDigest,
    invocationContractDigest: compiled.invocationContract.contractDigest,
    mappings: projection.mappings,
  };
  const core = {
    schema: 'apc-protocol-lifecycle-evidence-bridge.v1',
    status: 'settled_lifecycle_evidence_attested',
    bridgeVersion: BRIDGE_VERSION,
    targetRequests: 0,
    authority: authorityBoundary(),
    subject: {
      source: projection.source,
      mature,
    },
    predicate: {
      mappingKind: 'exact_source_operation_to_declared_lifecycle_topology',
      compilerEvidence: 'publisher_routes_transport_plus_pinned_protocol_claims',
      liveEvidence: 'separately_approved_effects_plus_independent_settlement_and_cleanup',
      topologyBindingSha256: digestCore(
        'APC-PROTOCOL-LIFECYCLE-TOPOLOGY-BINDING-V1',
        topologyCore,
      ),
      invocationContractDigest: compiled.invocationContract.contractDigest,
      mappings: projection.mappings,
      sourceCandidateIncludedByReferenceOnly: true,
      matureCandidateIncludedByReferenceOnly: true,
      rawSourceIncluded: false,
      privateValuesIncluded: false,
    },
  };
  const body = {
    ...core,
    bridgeStatementSha256: digestCore(
      'APC-PROTOCOL-LIFECYCLE-EVIDENCE-BRIDGE-V1',
      core,
    ),
  };
  const bridge = signedEnvelope(body, signer);
  validateProtocolLifecycleEvidenceBridge(bridge, { trustedKeyIds: [signer.keyId] });
  const resultCore = {
    schema: 'apc-protocol-lifecycle-evidence-bridge-result.v1',
    status: body.status,
    bridge,
    matureCandidate,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  return {
    ...resultCore,
    resultSha256: digestCore(
      'APC-PROTOCOL-LIFECYCLE-EVIDENCE-BRIDGE-RESULT-V1',
      resultCore,
    ),
  };
}

function validateMapping(mapping) {
  exactKeys(mapping, [
    'graphNodeId', 'graphSourceSha256', 'hypothesisCandidateId', 'hypothesisSha256',
    'mappingKind', 'mappingSha256', 'operationId', 'phaseIndex', 'phaseRole',
    'protocolClaimDigest', 'requestSemanticsSha256', 'requestTemplateSha256',
    'sourceEvidenceSha256s',
  ], 'protocol lifecycle source mapping');
  const core = { ...mapping };
  delete core.mappingSha256;
  if (!Number.isInteger(mapping.phaseIndex) || mapping.phaseIndex < 0
    || !['provision', 'mutate', 'compensate', 'cleanup'].includes(mapping.phaseRole)
    || !MAPPING_KINDS.includes(mapping.mappingKind)
    || [mapping.graphNodeId, mapping.operationId, mapping.hypothesisCandidateId]
      .some(value => typeof value !== 'string' || value.length === 0)
    || !sortedUnique(mapping.sourceEvidenceSha256s)
    || mapping.sourceEvidenceSha256s.length < 2
    || [mapping.graphSourceSha256, mapping.hypothesisSha256, mapping.mappingSha256,
      mapping.protocolClaimDigest, mapping.requestSemanticsSha256,
      mapping.requestTemplateSha256, ...mapping.sourceEvidenceSha256s]
      .some(value => !SHA256_RE.test(value ?? ''))
    || mapping.mappingSha256 !== digestCore(
      'APC-PROTOCOL-LIFECYCLE-SOURCE-MAPPING-V1',
      core,
    )) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_mapping_invalid',
      'protocol lifecycle source mapping is invalid',
    );
  }
}

function validateOperationSemantics(operation) {
  exactKeys(operation, [
    'graphSourceSha256', 'hypothesisCandidateId', 'hypothesisSha256', 'operationId',
    'protocolClaimDigest', 'requestTemplateSha256',
    'sourceEvidenceSha256s',
  ], 'protocol lifecycle source operation');
  if ([operation.operationId, operation.hypothesisCandidateId]
    .some(value => typeof value !== 'string' || value.length === 0)
    || !sortedUnique(operation.sourceEvidenceSha256s)
    || operation.sourceEvidenceSha256s.length < 2
    || [operation.graphSourceSha256, operation.hypothesisSha256,
      operation.protocolClaimDigest,
      operation.requestTemplateSha256, ...operation.sourceEvidenceSha256s]
      .some(value => !SHA256_RE.test(value ?? ''))) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_source_operation_invalid',
      'protocol lifecycle source operation semantics are invalid',
    );
  }
}

function validateSourceSubject(source) {
  exactKeys(source, [
    'candidateDigest', 'descriptionRootSha256', 'hypothesisSetSha256', 'motifClass',
    'operationSemantics', 'referenceSetSha256', 'sourceClass', 'sourceProtocolSha256',
    'targetCodeExecuted',
  ], 'protocol lifecycle source subject');
  const core = { ...source };
  delete core.sourceProtocolSha256;
  if (source.sourceClass !== 'publisher_sdk'
    || source.motifClass !== 'publisher_collection_item_reversible_crud'
    || source.targetCodeExecuted !== false
    || !Array.isArray(source.operationSemantics) || source.operationSemantics.length !== 3
    || [source.candidateDigest, source.descriptionRootSha256, source.hypothesisSetSha256,
      source.referenceSetSha256, source.sourceProtocolSha256]
      .some(value => !SHA256_RE.test(value ?? ''))
    || source.sourceProtocolSha256 !== digestCore(
      'APC-PROTOCOL-LIFECYCLE-PUBLISHER-SOURCE-V1',
      core,
    )) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_source_invalid',
      'protocol lifecycle source subject is invalid',
    );
  }
  source.operationSemantics.forEach(validateOperationSemantics);
  const operationIds = source.operationSemantics.map(operation => operation.operationId);
  if (!sortedUnique(operationIds)) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_source_operation_invalid',
      'protocol lifecycle source operations must be sorted and unique',
    );
  }
}

export function validateProtocolLifecycleEvidenceBridge(envelope, { trustedKeyIds } = {}) {
  const value = clone(envelope);
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'],
    'protocol lifecycle bridge envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'protocol lifecycle bridge signature');
  const body = value.body;
  exactKeys(body, [
    'authority', 'bridgeStatementSha256', 'bridgeVersion', 'predicate', 'schema',
    'status', 'subject', 'targetRequests',
  ], 'protocol lifecycle bridge');
  exactKeys(body.subject, ['mature', 'source'], 'protocol lifecycle bridge subject');
  exactKeys(body.subject.mature, [
    'adapterDigest', 'artifactDigest', 'candidateDigest', 'evidenceLoopRootDigests',
    'graphDigest', 'lifecycleDigest', 'phaseCount', 'portableProgramDigest', 'runId',
    'sourceDigest',
  ], 'protocol lifecycle mature subject');
  exactKeys(body.predicate, [
    'compilerEvidence', 'liveEvidence', 'mappingKind', 'mappings',
    'invocationContractDigest',
    'matureCandidateIncludedByReferenceOnly', 'privateValuesIncluded', 'rawSourceIncluded',
    'sourceCandidateIncludedByReferenceOnly', 'topologyBindingSha256',
  ], 'protocol lifecycle bridge predicate');
  validateSourceSubject(body.subject.source);
  const mature = body.subject.mature;
  const digests = [
    mature.adapterDigest, mature.artifactDigest, mature.candidateDigest, mature.graphDigest,
    mature.lifecycleDigest, mature.portableProgramDigest, mature.sourceDigest,
    body.predicate.topologyBindingSha256, body.bridgeStatementSha256,
    body.predicate.invocationContractDigest,
    ...(mature.evidenceLoopRootDigests ?? []),
  ];
  if (value.schema !== 'apc-protocol-lifecycle-evidence-bridge-envelope.v1'
    || value.payloadType
      !== 'application/vnd.apc.protocol-lifecycle-evidence-bridge.v1+json'
    || body.schema !== 'apc-protocol-lifecycle-evidence-bridge.v1'
    || body.status !== 'settled_lifecycle_evidence_attested'
    || body.bridgeVersion !== BRIDGE_VERSION || body.targetRequests !== 0
    || !sameJson(body.authority, authorityBoundary())
    || body.predicate.mappingKind
      !== 'exact_source_operation_to_declared_lifecycle_topology'
    || body.predicate.compilerEvidence
      !== 'publisher_routes_transport_plus_pinned_protocol_claims'
    || body.predicate.liveEvidence
      !== 'separately_approved_effects_plus_independent_settlement_and_cleanup'
    || body.predicate.sourceCandidateIncludedByReferenceOnly !== true
    || body.predicate.matureCandidateIncludedByReferenceOnly !== true
    || body.predicate.rawSourceIncluded !== false
    || body.predicate.privateValuesIncluded !== false
    || !UUID_RE.test(mature.runId ?? '')
    || !Number.isInteger(mature.phaseCount) || mature.phaseCount < 2
    || !sortedUnique(mature.evidenceLoopRootDigests)
    || mature.evidenceLoopRootDigests.length !== mature.phaseCount
    || !Array.isArray(body.predicate.mappings)
    || body.predicate.mappings.length !== mature.phaseCount * 3
    || digests.some(value => !SHA256_RE.test(value ?? ''))) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_invalid',
      'protocol lifecycle bridge header, policy, or subject is invalid',
    );
  }
  body.predicate.mappings.forEach(validateMapping);
  const sourceOperations = new Map(
    body.subject.source.operationSemantics.map(operation => [operation.operationId, operation]),
  );
  if (body.predicate.mappings.some(mapping => {
    const operation = sourceOperations.get(mapping.operationId);
    return !operation || !sameJson(operation, {
      operationId: mapping.operationId,
      hypothesisCandidateId: mapping.hypothesisCandidateId,
      hypothesisSha256: mapping.hypothesisSha256,
      protocolClaimDigest: mapping.protocolClaimDigest,
      requestTemplateSha256: mapping.requestTemplateSha256,
      graphSourceSha256: mapping.graphSourceSha256,
      sourceEvidenceSha256s: mapping.sourceEvidenceSha256s,
    });
  })) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_source_mapping_detached',
      'protocol lifecycle mappings are detached from source operation semantics',
    );
  }
  for (let phaseIndex = 0; phaseIndex < mature.phaseCount; phaseIndex += 1) {
    const phase = body.predicate.mappings.filter(mapping => mapping.phaseIndex === phaseIndex);
    if (phase.length !== 3
      || phase.map(mapping => mapping.mappingKind).sort().join(',') !== 'effect,guard,readback'
      || new Set(phase.map(mapping => mapping.phaseRole)).size !== 1) {
      throw new ProtocolLifecycleEvidenceBridgeError(
        'protocol_lifecycle_bridge_mapping_invalid',
        'protocol lifecycle bridge does not cover every phase exactly',
      );
    }
  }
  const topologyCore = {
    sourceProtocolSha256: body.subject.source.sourceProtocolSha256,
    graphDigest: mature.graphDigest,
    lifecycleDigest: mature.lifecycleDigest,
    invocationContractDigest: body.predicate.invocationContractDigest,
    mappings: body.predicate.mappings,
  };
  if (body.predicate.topologyBindingSha256 !== digestCore(
    'APC-PROTOCOL-LIFECYCLE-TOPOLOGY-BINDING-V1',
    topologyCore,
  )) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_topology_digest_invalid',
      'protocol lifecycle topology binding digest is invalid',
    );
  }
  const bridgeCore = { ...body };
  delete bridgeCore.bridgeStatementSha256;
  if (body.bridgeStatementSha256 !== digestCore(
    'APC-PROTOCOL-LIFECYCLE-EVIDENCE-BRIDGE-V1',
    bridgeCore,
  )) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_digest_invalid',
      'protocol lifecycle bridge statement digest is invalid',
    );
  }
  if (!Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(value.signature.keyId)
    || value.signature.algorithm !== 'Ed25519'
    || !KEY_ID_RE.test(value.signature.keyId ?? '')) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_signature_untrusted',
      'protocol lifecycle bridge signature is untrusted',
    );
  }
  let publicKey;
  let signature;
  try {
    publicKey = createPublicKey({
      key: Buffer.from(value.signature.publicKeySpki, 'base64'),
      format: 'der',
      type: 'spki',
    });
    signature = Buffer.from(value.signature.value, 'base64');
  } catch {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_signature_invalid',
      'protocol lifecycle bridge signature encoding is invalid',
    );
  }
  const publicDer = publicKey.export({ format: 'der', type: 'spki' });
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || value.signature.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || value.signature.publicKeySpki !== publicDer.toString('base64')
    || signature.length !== 64
    || !verify(null, signatureBytes(body), publicKey, signature)) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_signature_invalid',
      'protocol lifecycle bridge signature is invalid',
    );
  }
  return value;
}

export function validateProtocolLifecycleEvidenceBridgeResult(input, { trustedKeyIds } = {}) {
  const value = clone(input);
  exactKeys(value, [
    'authority', 'bridge', 'matureCandidate', 'resultSha256', 'schema', 'status',
    'targetRequests',
  ], 'protocol lifecycle bridge result');
  const bridge = validateProtocolLifecycleEvidenceBridge(value.bridge, { trustedKeyIds });
  const mature = validateAdapterCandidate(value.matureCandidate);
  const expectedMatureSubject = {
    runId: mature.source.runId,
    candidateDigest: mature.candidateDigest,
    adapterDigest: mature.adapterDigest,
    sourceDigest: mature.source.sourceDigest,
    graphDigest: mature.source.graphDigest,
    lifecycleDigest: mature.source.lifecycleDigest,
    artifactDigest: mature.source.artifactDigest,
    portableProgramDigest: mature.portableProgram.portableProgramDigest,
    phaseCount: mature.portableProgram.lifecycle.phases.length,
    evidenceLoopRootDigests: mature.source.evidence
      .map(item => item.evidenceLoopRootDigest).sort(),
  };
  if (value.schema !== 'apc-protocol-lifecycle-evidence-bridge-result.v1'
    || value.status !== bridge.body.status || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || mature.candidateDigest !== bridge.body.subject.mature.candidateDigest
    || mature.adapterDigest !== bridge.body.subject.mature.adapterDigest
    || mature.source.sourceDigest !== bridge.body.subject.mature.sourceDigest
    || mature.portableProgram.portableProgramDigest
      !== bridge.body.subject.mature.portableProgramDigest
    || !sameJson(expectedMatureSubject, bridge.body.subject.mature)) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_result_invalid',
      'protocol lifecycle bridge result is detached from its signed subjects',
    );
  }
  const core = { ...value };
  delete core.resultSha256;
  if (!SHA256_RE.test(value.resultSha256 ?? '')
    || value.resultSha256 !== digestCore(
      'APC-PROTOCOL-LIFECYCLE-EVIDENCE-BRIDGE-RESULT-V1',
      core,
    )) {
    throw new ProtocolLifecycleEvidenceBridgeError(
      'protocol_lifecycle_bridge_result_digest_invalid',
      'protocol lifecycle bridge result digest is invalid',
    );
  }
  return value;
}

export const protocolLifecycleEvidenceBridgeVersion = () => BRIDGE_VERSION;
