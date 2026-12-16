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
import {
  compileClientFlowAdapterPromotionProposal,
  replayClientFlowAdapterCandidate,
  validateClientFlowAdapterCandidate,
  validateClientFlowAdapterPromotionProposal,
} from './client-flow-adapter-forge.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import {
  compilePublicOmitFetchContractReconciliation,
} from './public-omit-fetch-reconciliation.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const SIGNING_DOMAIN = Buffer.from(
  'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-SIGNATURE-V1\0',
  'utf8',
);
const ADMISSION_SIGNING_DOMAIN = Buffer.from(
  'APC-CLIENT-FLOW-LIFECYCLE-ADMISSION-BRIDGE-SIGNATURE-V1\0',
  'utf8',
);
const BRIDGE_VERSION = 'r44g-e-b5i0-declared-lifecycle-evidence-bridge-v1';
const ADMISSION_BRIDGE_VERSION =
  'r44g-e-b5i1b1-d3b4-authenticated-read-admission-v1';
const MAPPING_KINDS = ['guard', 'effect', 'readback'];
const URL_PLACEHOLDER = /\{([^}]+)\}/gu;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ClientFlowLifecycleEvidenceBridgeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowLifecycleEvidenceBridgeError';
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

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || productJson(Object.keys(value).sort()) !== productJson([...expected].sort())) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function sortedUnique(values) {
  return values.length === new Set(values).size
    && sameJson(values, [...values].sort());
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_signer_invalid',
      'client-flow lifecycle bridge signer is invalid',
    );
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  const expectedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (signer.keyId !== expectedKeyId || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_signer_invalid',
      'client-flow lifecycle bridge signer identity is stale',
    );
  }
  return signer;
}

function signatureBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(productJson(body), 'utf8')]);
}

function admissionSignatureBytes(body) {
  return Buffer.concat([
    ADMISSION_SIGNING_DOMAIN,
    Buffer.from(productJson(body), 'utf8'),
  ]);
}

function signedEnvelope(body, signer) {
  const checked = checkedSigner(signer);
  return {
    schema: 'apc-client-flow-lifecycle-evidence-bridge-envelope.v1',
    payloadType: 'application/vnd.apc.client-flow-lifecycle-evidence-bridge.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(null, signatureBytes(body), checked.privateKey).toString('base64'),
    },
  };
}

function signedAdmissionEnvelope(body, signer) {
  const checked = checkedSigner(signer);
  return {
    schema: 'apc-client-flow-lifecycle-admission-bridge-envelope.v1',
    payloadType:
      'application/vnd.apc.client-flow-lifecycle-admission-bridge.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(
        null,
        admissionSignatureBytes(body),
        checked.privateKey,
      ).toString('base64'),
    },
  };
}

function bridgeAuthority() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    coldCandidateMayEnterR31Forge: false,
    matureCandidateConstructorUnchanged: true,
  };
}

function requestTemplateCore(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value ?? null;
  const core = clone(value);
  delete core.templateSha256;
  return core;
}

function coldRequestProjection(program) {
  return {
    method: program.requestSemantics.method,
    urlTemplate: program.requestSemantics.urlTemplate,
    request: requestTemplateCore(program.requestSemantics.requestTemplate),
    publicOmitFetchContractReconciliation:
      compilePublicOmitFetchContractReconciliation(program),
  };
}

function graphRequestProjection(node) {
  return {
    method: node.method,
    urlTemplate: node.urlTemplate,
    body: node.request?.body ?? null,
  };
}

function derivationColdRequestProjection(program) {
  return {
    protocol: program.protocol,
    method: program.requestSemantics.method,
    urlTemplate: program.requestSemantics.urlTemplate,
    request: requestTemplateCore(program.requestSemantics.requestTemplate),
    urlBindings: program.requestSemantics.urlBindings ?? null,
    queryFlowProof: program.requestSemantics.queryFlowProof ?? null,
    payloadFlowProof: program.requestSemantics.payloadFlowProof ?? null,
    headerFlowProof: program.requestSemantics.headerFlowProof ?? null,
    headerSecurityIntent: program.requestSemantics.headerSecurityIntent ?? null,
    securityMode: program.requestSemantics.securityMode ?? null,
    publicOmitFetchContractReconciliation:
      compilePublicOmitFetchContractReconciliation(program),
    destinationProof: {
      kind: program.destinationProof.kind,
      transport: program.destinationProof.transport,
    },
  };
}

function collectArguments(value, output = new Set()) {
  if (!value || typeof value !== 'object') return output;
  if (value.kind === 'argument') output.add(value.name);
  if (value.kind === 'object') value.fields.forEach(field => collectArguments(field.value, output));
  if (value.kind === 'array') value.items.forEach(item => collectArguments(item, output));
  if (value.kind === 'concat') value.parts.forEach(item => collectArguments(item, output));
  if (value.kind === 'encode') collectArguments(value.input, output);
  return output;
}

function graphRequestTemplate(node) {
  const headers = {
    kind: 'object',
    fields: Object.entries(node.request?.headers ?? {}).map(([key, value]) => ({
      key,
      value: clone(value),
    })),
  };
  const boundArguments = collectArguments(node.request?.body ?? null);
  collectArguments(headers, boundArguments);
  return {
    schema: 'apc-application-request-template.v1',
    bodyEncoding: node.request?.body === null
      ? null : node.request?.bodyEncoding ?? 'json',
    body: clone(node.request?.body ?? null),
    headers,
    boundArguments: [...boundArguments].sort(),
    unresolvedProofObligations: [],
    transportClosure: 'proved',
  };
}

function derivationGraphRequestProjection(node) {
  return {
    protocol: 'http',
    method: node.method,
    urlTemplate: node.urlTemplate,
    request: graphRequestTemplate(node),
    destinationProof: {
      kind: node.destinationProof.kind,
      transport: node.destinationProof.transport,
    },
  };
}

function defaultUrlSlotShape(urlTemplate) {
  return [...new Set([...urlTemplate.matchAll(URL_PLACEHOLDER)].map(match => match[1]))]
    .sort()
    .map(placeholder => ({ placeholder, codec: 'uri_component' }));
}

function graphUrlSlotShape(node) {
  return node.bindings.map(binding => ({
    placeholder: binding.placeholder,
    codec: binding.value.codec,
  }));
}

function unrepresentedColdFlowSemantics(program) {
  const semantics = program.requestSemantics;
  const fields = [
    'queryFlowProof',
    'payloadFlowProof',
    'headerFlowProof',
    'headerSecurityIntent',
    'securityMode',
  ].filter(key => semantics[key] !== undefined && semantics[key] !== null);
  if (semantics.fetchContract !== undefined && semantics.fetchContract !== null
    && compilePublicOmitFetchContractReconciliation(program) === null) {
    fields.push('fetchContract');
  }
  if (semantics.urlBindings !== undefined && semantics.urlBindings !== null
    && (!Array.isArray(semantics.urlBindings)
      || semantics.urlBindings.some(binding => binding?.kind !== 'uri-component-argument'))) {
    fields.push('urlBindings');
  }
  return fields.sort();
}

function aliasIndex(candidate) {
  const records = [];
  for (const program of candidate.protocolPrograms) {
    for (const alias of program.aliases) records.push({ alias, program });
  }
  return records;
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

function normalizedOperationBindings(input, topology) {
  if (!Array.isArray(input) || input.length !== topology.length) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_binding_invalid',
      'client-flow lifecycle binding must map every guard, effect, and readback node',
    );
  }
  const byKey = new Map();
  for (const item of input) {
    exactKeys(item, ['graphNodeId', 'mappingKind', 'operationId', 'phaseIndex'],
      'client-flow lifecycle operation binding');
    const key = `${item.phaseIndex}\0${item.mappingKind}`;
    if (!Number.isInteger(item.phaseIndex) || item.phaseIndex < 0
      || !MAPPING_KINDS.includes(item.mappingKind)
      || typeof item.graphNodeId !== 'string' || item.graphNodeId.length === 0
      || typeof item.operationId !== 'string' || item.operationId.length === 0
      || byKey.has(key)) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_binding_invalid',
        'client-flow lifecycle operation binding is invalid or duplicated',
      );
    }
    byKey.set(key, clone(item));
  }
  return topology.map(required => {
    const item = byKey.get(`${required.phaseIndex}\0${required.mappingKind}`);
    if (!item || item.graphNodeId !== required.graphNodeId) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_binding_invalid',
        'client-flow lifecycle operation binding is detached from declared topology',
      );
    }
    return { ...required, operationId: item.operationId };
  });
}

function derivationRequestMismatches({ required, node, program }) {
  const cold = derivationColdRequestProjection(program);
  const graphRequest = derivationGraphRequestProjection(node);
  const coldUrlSlots = defaultUrlSlotShape(cold.urlTemplate);
  const graphUrlSlots = graphUrlSlotShape(node);
  const expectedEffectClass = required.mappingKind === 'effect' ? 'mutation' : 'read';
  const mismatches = [];
  const unrepresentedSemantics = unrepresentedColdFlowSemantics(program);
  if (cold.protocol !== graphRequest.protocol) mismatches.push('protocol');
  if (cold.method !== graphRequest.method) mismatches.push('method');
  if (cold.urlTemplate !== graphRequest.urlTemplate) mismatches.push('url_template');
  if (!sameJson(coldUrlSlots, graphUrlSlots)) mismatches.push('url_slot_codec');
  if (!sameJson(cold.request, graphRequest.request)) mismatches.push('request_template');
  if (cold.destinationProof.kind !== graphRequest.destinationProof.kind
    || cold.destinationProof.transport !== graphRequest.destinationProof.transport) {
    mismatches.push('transport');
  }
  if (program.effectClass !== expectedEffectClass) mismatches.push('effect_class');
  if (required.mappingKind === 'effect' && node.role !== required.phaseRole) {
    mismatches.push('phase_role');
  }
  if (required.mappingKind !== 'effect' && node.effect?.class !== 'read') {
    mismatches.push('read_role');
  }
  if (unrepresentedSemantics.length > 0) mismatches.push('unrepresented_semantics');
  return {
    cold,
    graphRequest,
    coldUrlSlots,
    graphUrlSlots,
    mismatches,
    unrepresentedSemantics,
    bindingScope: 'http_protocol_operation_shape_only_graph_owns_value_flow',
    urlBindingValueFlowCompared: false,
  };
}

export function deriveClientFlowLifecycleOperationBindings({
  coldCandidate,
  graph,
  lifecycle,
} = {}) {
  let candidate;
  try {
    candidate = validateClientFlowAdapterCandidate(coldCandidate);
  } catch (error) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_candidate_invalid',
      `client-flow lifecycle binding derivation requires one valid candidate: ${error.message}`,
    );
  }
  const checked = checkedDeclaredLifecycle({ graph, lifecycle });
  const aliases = aliasIndex(candidate);
  return requiredTopology(checked.lifecycle).map(required => {
    const node = checked.graph.nodes.find(item => item.id === required.graphNodeId);
    if (!node) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_binding_not_exact_one',
        `client-flow lifecycle ${required.mappingKind} binding derivation found no graph node`,
      );
    }
    const analyses = aliases.map(item => ({
      item,
      analysis: derivationRequestMismatches({
        required,
        node,
        program: item.program,
      }),
    }));
    const matches = analyses.filter(item => item.analysis.mismatches.length === 0);
    const unrepresentable = analyses.filter(item =>
      item.analysis.unrepresentedSemantics.length > 0
      && item.analysis.mismatches.every(reason => reason === 'unrepresented_semantics'));
    if (matches.length === 0 && unrepresentable.length > 0) {
      const fields = [...new Set(unrepresentable.flatMap(item => (
        item.analysis.unrepresentedSemantics
      )))].sort();
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_binding_semantics_unrepresentable',
        `client-flow lifecycle ${required.mappingKind} binding requires cold flow/security semantics that cannot be reduced to the declared graph's protocol shape (${fields.join(',')})`,
      );
    }
    if (matches.length !== 1) {
      const mismatchSummary = analyses.map(item => (
        `${item.item.alias.operationId}:${item.analysis.mismatches.join('+') || 'compatible'}`
          + (item.analysis.unrepresentedSemantics.length > 0
            ? `[${item.analysis.unrepresentedSemantics.join('+')}]`
            : '')
      )).join(',');
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_binding_not_exact_one',
        `client-flow lifecycle ${required.mappingKind} binding derivation found ${matches.length} compatible operations (${mismatchSummary})`,
      );
    }
    return {
      phaseIndex: required.phaseIndex,
      mappingKind: required.mappingKind,
      graphNodeId: required.graphNodeId,
      operationId: matches[0].item.alias.operationId,
    };
  });
}

function mappingFor({ required, graph, aliases }) {
  const node = graph.nodes.find(item => item.id === required.graphNodeId);
  const matches = aliases.filter(item => item.alias.operationId === required.operationId);
  if (!node || matches.length !== 1) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_mapping_not_exact',
      `client-flow lifecycle ${required.mappingKind} mapping is not exact-one`,
    );
  }
  const [{ alias, program }] = matches;
  const cold = coldRequestProjection(program);
  const graphRequest = graphRequestProjection(node);
  const expectedEffectClass = required.mappingKind === 'effect' ? 'mutation' : 'read';
  const mismatches = [];
  if (cold.method !== graphRequest.method) mismatches.push('method');
  if (cold.urlTemplate !== graphRequest.urlTemplate) mismatches.push('url_template');
  if (!sameJson(cold.request?.body ?? null, graphRequest.body)) mismatches.push('body');
  if (program.effectClass !== expectedEffectClass) mismatches.push('effect_class');
  if (required.mappingKind === 'effect' && node.role !== required.phaseRole) {
    mismatches.push('phase_role');
  }
  if (required.mappingKind !== 'effect' && node.effect?.class !== 'read') {
    mismatches.push('read_role');
  }
  if (mismatches.length > 0) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_request_mismatch',
      `client-flow lifecycle ${required.mappingKind} request changed (${mismatches.join(',')})`,
    );
  }
  const identity = {
    phaseIndex: required.phaseIndex,
    phaseRole: required.phaseRole,
    mappingKind: required.mappingKind,
    cold,
    graphRequest,
  };
  const requestSemantics = { cold, graphRequest };
  return {
    phaseIndex: required.phaseIndex,
    phaseRole: required.phaseRole,
    mappingKind: required.mappingKind,
    graphNodeId: required.graphNodeId,
    operationId: alias.operationId,
    operationProjectionSha256: alias.operationProjectionSha256,
    programSha256: alias.programSha256,
    closureSha256s: alias.closureSha256s,
    requestSemanticsSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-BRIDGE-REQUEST-SEMANTICS-V1',
      requestSemantics,
    ),
    requestIdentitySha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-BRIDGE-REQUEST-V1',
      identity,
    ),
  };
}

function validateAliasReuse(mappings) {
  const byAlias = new Map();
  for (const mapping of mappings) {
    const prior = byAlias.get(mapping.operationProjectionSha256);
    const identity = {
      operationId: mapping.operationId,
      programSha256: mapping.programSha256,
      requestSemanticsSha256: mapping.requestSemanticsSha256,
    };
    if (prior && !sameJson(prior, identity)) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_alias_reuse_invalid',
        'one cold alias cannot witness structurally different lifecycle requests',
      );
    }
    byAlias.set(mapping.operationProjectionSha256, identity);
  }
}

function classifyWitnesses(candidate, mappings) {
  const witnessed = new Set(mappings.map(item => item.operationProjectionSha256));
  const unwitnessedOperationProjectionSha256s = [];
  const fullyWitnessedProgramSha256s = [];
  const partiallyWitnessedProgramSha256s = [];
  const unwitnessedProgramSha256s = [];
  for (const program of candidate.protocolPrograms) {
    const count = program.aliases.filter(alias => witnessed.has(alias.operationProjectionSha256)).length;
    for (const alias of program.aliases) {
      if (!witnessed.has(alias.operationProjectionSha256)) {
        unwitnessedOperationProjectionSha256s.push(alias.operationProjectionSha256);
      }
    }
    if (count === 0) unwitnessedProgramSha256s.push(program.programSha256);
    else if (count === program.aliases.length) fullyWitnessedProgramSha256s.push(program.programSha256);
    else partiallyWitnessedProgramSha256s.push(program.programSha256);
  }
  return {
    mappedNodeCount: mappings.length,
    witnessedOperationCount: witnessed.size,
    reusedAliasCount: mappings.length - witnessed.size,
    coldOperationCount: candidate.replayContract.operationMappings.length,
    fullyWitnessedProgramSha256s: fullyWitnessedProgramSha256s.sort(),
    partiallyWitnessedProgramSha256s: partiallyWitnessedProgramSha256s.sort(),
    unwitnessedOperationProjectionSha256s: unwitnessedOperationProjectionSha256s.sort(),
    unwitnessedProgramSha256s: unwitnessedProgramSha256s.sort(),
  };
}

function checkedDeclaredLifecycle({ graph, lifecycle }) {
  let checkedGraph;
  let checkedLifecycle;
  try {
    checkedGraph = validateOperationGraph(graph);
    checkedLifecycle = validateDeclaredPhaseLifecycle(checkedGraph, lifecycle);
  } catch (error) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_topology_invalid',
      `client-flow lifecycle topology is invalid: ${error.message}`,
    );
  }
  if (checkedLifecycle.riskTier !== 'D3' || checkedLifecycle.phases.length < 2
    || checkedLifecycle.phases.at(-1)?.role !== 'cleanup') {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_topology_invalid',
      'client-flow lifecycle bridge requires a multi-phase D3 lifecycle ending in cleanup',
    );
  }
  return { graph: checkedGraph, lifecycle: checkedLifecycle };
}

function compileBridgeBody({
  coldCandidate,
  coldReplay,
  coldProposal,
  matureCandidate,
  graph,
  lifecycle,
  operationBindings,
  runId,
}) {
  const aliases = aliasIndex(coldCandidate);
  const topology = requiredTopology(lifecycle);
  const bindings = normalizedOperationBindings(operationBindings, topology);
  const mappings = bindings.map(required => mappingFor({ required, graph, aliases }));
  validateAliasReuse(mappings);
  const source = matureCandidate.source;
  const evidenceLoopRootDigests = source.evidence.map(item => item.evidenceLoopRootDigest).sort();
  if (matureCandidate.forgeVersion !== declaredAdapterForgeVersion()
    || matureCandidate.portableProgram.lifecycle.schema
      !== 'apc-operation-graph-declared-lifecycle.v1'
    || source.schema !== 'apc-adapter-evidence-source.v1'
    || source.runId !== runId
    || source.graphDigest !== graph.graphDigest
    || source.lifecycleDigest !== lifecycle.lifecycleDigest
    || source.artifactDigest !== graph.artifactDigest
    || source.evidence.length !== lifecycle.phases.length
    || !sortedUnique(evidenceLoopRootDigests)) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_mature_candidate_detached',
      'client-flow lifecycle mature candidate is detached from the completed lifecycle run',
    );
  }
  const topologyCore = {
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    mappings,
  };
  const core = {
    schema: 'apc-client-flow-lifecycle-evidence-bridge.v1',
    status: 'settled_lifecycle_evidence_correlated',
    bridgeVersion: BRIDGE_VERSION,
    targetRequests: 0,
    authority: bridgeAuthority(),
    subject: {
      cold: {
        candidateSha256: coldCandidate.candidateSha256,
        adapterSha256: coldCandidate.adapterSha256,
        sourceSha256: coldCandidate.source.sourceSha256,
        artifactSetSha256: coldCandidate.source.artifactSetSha256,
        queryRootSha256: coldCandidate.source.queryRootSha256,
        replayContractSha256: coldCandidate.replayContract.replayContractSha256,
        promotionProposalSha256: coldProposal.proposalSha256,
      },
      mature: {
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
      },
    },
    predicate: {
      mappingKind: 'exact_cold_operation_alias_to_declared_lifecycle_topology',
      compilerEvidence: 'strict_source_plus_full_cold_oracle',
      liveEvidence: 'separately_approved_effects_plus_independent_settlement_and_cleanup',
      topologyBindingSha256: digestCore(
        'APC-CLIENT-FLOW-LIFECYCLE-TOPOLOGY-BINDING-V1',
        topologyCore,
      ),
      mappings,
      witnessClassification: classifyWitnesses(coldCandidate, mappings),
      coldReplayStatus: coldReplay.status,
      matureCandidateIncludedByReferenceOnly: true,
      rawSourceIncluded: false,
      privateValuesIncluded: false,
    },
  };
  return {
    ...core,
    bridgeStatementSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-V1',
      core,
    ),
  };
}

function checkedAdmissionEffects({
  effects,
  lifecycle,
  mappings,
  argumentDigest,
}) {
  if (!SHA256_RE.test(argumentDigest ?? '')
    || !Array.isArray(effects) || effects.length !== lifecycle.phases.length) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_effect_set_invalid',
      'zero-mutation admission requires one exact D1b effect commitment per phase',
    );
  }
  const checked = effects.map((effect, index) => {
    exactKeys(effect, [
      'argumentDigest', 'attestationSha256', 'bodyBytes', 'bodySha256',
      'compilerLineageSha256', 'erasureProofSha256', 'graphNodeId', 'method',
      'operationId', 'operationProjectionSha256', 'phaseIndex', 'phaseRole',
      'programSha256', 'reconciliationSha256', 'requestDigest',
      'targetUrlSha256',
    ], `client-flow lifecycle admission effect ${index}`);
    const phase = lifecycle.phases[index];
    const mapping = mappings.find(item => (
      item.phaseIndex === index && item.mappingKind === 'effect'
    ));
    if (effect.phaseIndex !== index || phase?.index !== index
      || effect.phaseRole !== phase.role
      || effect.graphNodeId !== phase.effectNodeId
      || effect.argumentDigest !== argumentDigest
      || effect.operationId !== mapping?.operationId
      || effect.operationProjectionSha256
        !== mapping?.operationProjectionSha256
      || effect.programSha256 !== mapping?.programSha256
      || typeof effect.method !== 'string' || !/^[A-Z]+$/u.test(effect.method)
      || !Number.isSafeInteger(effect.bodyBytes) || effect.bodyBytes < 0
      || effect.bodyBytes > 64 * 1024
      || [
        effect.argumentDigest, effect.attestationSha256, effect.bodySha256,
        effect.compilerLineageSha256, effect.erasureProofSha256,
        effect.operationProjectionSha256, effect.programSha256,
        effect.reconciliationSha256, effect.requestDigest,
        effect.targetUrlSha256,
      ].some(value => !SHA256_RE.test(value ?? ''))) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_admission_effect_set_invalid',
        'zero-mutation D1b effect commitments are stale or detached from topology',
      );
    }
    return clone(effect);
  });
  if (new Set(checked.map(item => item.attestationSha256)).size
      !== checked.length) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_effect_set_invalid',
      'zero-mutation admission effect attestations must be distinct and canonical',
    );
  }
  return checked;
}

function checkedAdmissionReads({
  reads,
  lifecycle,
  mappings,
  aliases,
  argumentDigest,
}) {
  const required = mappings.filter(mapping => {
    if (mapping.mappingKind === 'effect') return false;
    const records = aliases.filter(item => (
      item.alias.operationProjectionSha256
        === mapping.operationProjectionSha256
    ));
    return records.length !== 1
      || compilePublicOmitFetchContractReconciliation(records[0].program) === null;
  });
  if (!Array.isArray(reads) || reads.length !== required.length) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_read_security_set_invalid',
      'zero-mutation admission requires one security commitment for every non-public lifecycle read',
    );
  }
  const ordered = [...reads].sort((left, right) => (
    left?.phaseIndex - right?.phaseIndex
      || String(left?.mappingKind).localeCompare(String(right?.mappingKind))
  ));
  if (!sameJson(reads, ordered)) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_read_security_set_invalid',
      'lifecycle read security commitments are not in canonical topology order',
    );
  }
  const checked = reads.map((read, index) => {
    exactKeys(read, [
      'ambientTransportProofSha256', 'argumentDigest', 'attestationSha256',
      'compilerLineageSha256', 'credentialsMode', 'erasureProofSha256',
      'fetchContractSha256', 'graphNodeId', 'mappingKind', 'method',
      'operationId', 'operationProjectionSha256', 'phaseIndex', 'phaseRole',
      'programSha256', 'publicHeaderTreeSha256', 'reconciliationSha256',
      'securityIntentSha256',
    ], `client-flow lifecycle admission read security ${index}`);
    const mapping = mappings.find(item => (
      item.phaseIndex === read.phaseIndex
        && item.mappingKind === read.mappingKind
    ));
    const phase = lifecycle.phases[read.phaseIndex];
    if (!mapping || mapping.mappingKind === 'effect'
      || !phase || phase.index !== read.phaseIndex
      || read.phaseRole !== phase.role
      || read.graphNodeId !== mapping.graphNodeId
      || read.operationId !== mapping.operationId
      || read.operationProjectionSha256
        !== mapping.operationProjectionSha256
      || read.programSha256 !== mapping.programSha256
      || read.argumentDigest !== argumentDigest
      || !['guard', 'readback'].includes(read.mappingKind)
      || !['GET', 'HEAD'].includes(read.method)
      || !['same-origin', 'include'].includes(read.credentialsMode)
      || [
        read.ambientTransportProofSha256, read.argumentDigest,
        read.attestationSha256, read.compilerLineageSha256,
        read.erasureProofSha256, read.fetchContractSha256,
        read.operationProjectionSha256, read.programSha256,
        read.publicHeaderTreeSha256, read.reconciliationSha256,
        read.securityIntentSha256,
      ].some(value => !SHA256_RE.test(value ?? ''))) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_admission_read_security_set_invalid',
        'lifecycle read security commitment is malformed or detached from topology',
      );
    }
    return clone(read);
  });
  const requiredKeys = new Set(required.map(item => (
    `${item.phaseIndex}\0${item.mappingKind}\0${item.operationProjectionSha256}`
  )));
  if (checked.some(item => !requiredKeys.delete(
    `${item.phaseIndex}\0${item.mappingKind}\0${item.operationProjectionSha256}`,
  )) || requiredKeys.size !== 0
    || new Set(checked.map(item => item.attestationSha256)).size
      !== checked.length) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_read_security_set_invalid',
      'lifecycle read security commitments do not exactly cover authenticated reads',
    );
  }
  return checked;
}

export function compileClientFlowLifecycleAdmissionBridge({
  coldCandidate,
  graph,
  lifecycle,
  operationBindings,
  argumentDigest,
  effectAdmissions,
  readSecurityAdmissions = [],
  signer,
} = {}) {
  let candidate;
  try {
    candidate = validateClientFlowAdapterCandidate(coldCandidate);
  } catch (error) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_candidate_invalid',
      `zero-mutation lifecycle admission requires one valid candidate: ${error.message}`,
    );
  }
  const checked = checkedDeclaredLifecycle({ graph, lifecycle });
  const aliases = aliasIndex(candidate);
  const topology = requiredTopology(checked.lifecycle);
  const bindings = normalizedOperationBindings(operationBindings, topology);
  const mappings = bindings.map(required => mappingFor({
    required,
    graph: checked.graph,
    aliases,
  }));
  validateAliasReuse(mappings);
  const effects = checkedAdmissionEffects({
    effects: effectAdmissions,
    lifecycle: checked.lifecycle,
    mappings,
    argumentDigest,
  });
  const reads = checkedAdmissionReads({
    reads: readSecurityAdmissions,
    lifecycle: checked.lifecycle,
    mappings,
    aliases,
    argumentDigest,
  });
  const topologyCore = {
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.lifecycle.lifecycleDigest,
    mappings,
  };
  const core = {
    schema: 'apc-client-flow-lifecycle-admission-bridge.v1',
    status: 'zero_mutation_lifecycle_admission_correlated',
    bridgeVersion: ADMISSION_BRIDGE_VERSION,
    targetRequests: 0,
    authority: bridgeAuthority(),
    subject: {
      cold: {
        candidateSha256: candidate.candidateSha256,
        adapterSha256: candidate.adapterSha256,
        sourceSha256: candidate.source.sourceSha256,
        artifactSetSha256: candidate.source.artifactSetSha256,
        queryRootSha256: candidate.source.queryRootSha256,
        replayContractSha256:
          candidate.replayContract.replayContractSha256,
      },
      admission: {
        graphDigest: checked.graph.graphDigest,
        lifecycleDigest: checked.lifecycle.lifecycleDigest,
        phaseCount: checked.lifecycle.phases.length,
        argumentDigest,
        effectAdmissions: effects,
        readSecurityAdmissions: reads,
      },
    },
    predicate: {
      mappingKind: 'exact_cold_operation_alias_to_declared_lifecycle_topology',
      compilerEvidence:
        'strict_current_source_plus_signed_d1b_effect_and_d1r_read_erasure',
      liveEvidence: 'none_admission_precedes_first_lifecycle',
      topologyBindingSha256: digestCore(
        'APC-CLIENT-FLOW-LIFECYCLE-TOPOLOGY-BINDING-V1',
        topologyCore,
      ),
      mappings,
      witnessClassification: classifyWitnesses(candidate, mappings),
      targetRequestValidation: 'local_graph_materialization_only',
      applyRevalidationRequired: true,
      rawSourceIncluded: false,
      privateValuesIncluded: false,
      rawArgumentValuesIncluded: false,
    },
  };
  const body = {
    ...core,
    bridgeStatementSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-ADMISSION-BRIDGE-V1',
      core,
    ),
  };
  const envelope = signedAdmissionEnvelope(body, signer);
  return validateClientFlowLifecycleEvidenceBridge(envelope, {
    trustedKeyIds: [signer?.keyId],
  });
}

export function compileClientFlowLifecycleEvidenceBridge({
  coldCandidate,
  artifacts,
  result,
  seed = null,
  graph,
  lifecycle,
  operationBindings,
  journal,
  runId,
  signer,
} = {}) {
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || typeof journal.readJob !== 'function'
    || typeof journal.readEvidenceLoop !== 'function'
    || !UUID_RE.test(runId ?? '')) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_run_invalid',
      'client-flow lifecycle bridge requires one durable completed lifecycle run',
    );
  }
  const checkedCold = validateClientFlowAdapterCandidate(coldCandidate);
  const coldReplay = replayClientFlowAdapterCandidate({
    candidate: checkedCold,
    artifacts,
    result,
    seed,
  });
  if (coldReplay.status !== 'green' || coldReplay.fullColdOracleEquivalent !== true
    || coldReplay.targetRequests !== 0 || coldReplay.authority !== false) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_cold_replay_invalid',
      'client-flow lifecycle bridge requires one green current cold replay',
    );
  }
  const coldProposal = compileClientFlowAdapterPromotionProposal({
    candidate: checkedCold,
    replay: coldReplay,
  });
  validateClientFlowAdapterPromotionProposal(coldProposal);
  const checked = checkedDeclaredLifecycle({ graph, lifecycle });
  const matureCandidate = compileEvidenceBackedAdapterCandidate({ journal, runId });
  validateAdapterCandidate(matureCandidate);
  const body = compileBridgeBody({
    coldCandidate: checkedCold,
    coldReplay,
    coldProposal,
    matureCandidate,
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    operationBindings,
    runId,
  });
  const bridge = signedEnvelope(body, signer);
  validateClientFlowLifecycleEvidenceBridge(bridge, { trustedKeyIds: [signer.keyId] });
  const core = {
    schema: 'apc-client-flow-lifecycle-evidence-bridge-result.v1',
    status: 'settled_lifecycle_evidence_correlated',
    bridge,
    matureCandidate,
    coldReplay,
    coldPromotionProposal: coldProposal,
    targetRequests: 0,
    authority: bridgeAuthority(),
  };
  return {
    ...core,
    resultSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-RESULT-V1',
      core,
    ),
  };
}

function validateMapping(mapping) {
  exactKeys(mapping, [
    'closureSha256s', 'graphNodeId', 'mappingKind', 'operationId',
    'operationProjectionSha256', 'phaseIndex', 'phaseRole', 'programSha256',
    'requestIdentitySha256', 'requestSemanticsSha256',
  ], 'client-flow lifecycle bridge mapping');
  if (!Number.isInteger(mapping.phaseIndex) || mapping.phaseIndex < 0
    || !['provision', 'mutate', 'compensate', 'cleanup'].includes(mapping.phaseRole)
    || !MAPPING_KINDS.includes(mapping.mappingKind)
    || typeof mapping.graphNodeId !== 'string' || mapping.graphNodeId.length === 0
    || typeof mapping.operationId !== 'string' || mapping.operationId.length === 0
    || !Array.isArray(mapping.closureSha256s) || !sortedUnique(mapping.closureSha256s)
    || [mapping.operationProjectionSha256, mapping.programSha256,
      mapping.requestIdentitySha256, mapping.requestSemanticsSha256,
      ...mapping.closureSha256s]
      .some(value => !SHA256_RE.test(value ?? ''))) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_mapping_invalid',
      'client-flow lifecycle bridge mapping is invalid',
    );
  }
}

function validateWitnessClassification(value, mappings) {
  exactKeys(value, [
    'coldOperationCount', 'fullyWitnessedProgramSha256s', 'mappedNodeCount',
    'partiallyWitnessedProgramSha256s', 'reusedAliasCount',
    'unwitnessedOperationProjectionSha256s', 'unwitnessedProgramSha256s',
    'witnessedOperationCount',
  ], 'client-flow lifecycle bridge witness classification');
  const digestArrays = [
    value.fullyWitnessedProgramSha256s,
    value.partiallyWitnessedProgramSha256s,
    value.unwitnessedOperationProjectionSha256s,
    value.unwitnessedProgramSha256s,
  ];
  const witnessed = new Set(mappings.map(item => item.operationProjectionSha256));
  if (!Number.isInteger(value.coldOperationCount) || value.coldOperationCount < 1
    || value.mappedNodeCount !== mappings.length
    || value.witnessedOperationCount !== witnessed.size
    || value.reusedAliasCount !== mappings.length - witnessed.size
    || value.coldOperationCount < value.witnessedOperationCount
    || digestArrays.some(items => !Array.isArray(items) || !sortedUnique(items)
      || items.some(item => !SHA256_RE.test(item ?? '')))
    || value.unwitnessedOperationProjectionSha256s.length
      !== value.coldOperationCount - value.witnessedOperationCount) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_witness_invalid',
      'client-flow lifecycle bridge witness classification is invalid',
    );
  }
}

function validateBridgeEnvelopeSignature(
  value,
  body,
  trustedKeyIds,
  bytes,
) {
  if (!Array.isArray(trustedKeyIds)
    || !trustedKeyIds.includes(value.signature.keyId)
    || value.signature.algorithm !== 'Ed25519'
    || !KEY_ID_RE.test(value.signature.keyId ?? '')) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_signature_untrusted',
      'client-flow lifecycle bridge signature is untrusted',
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
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_signature_invalid',
      'client-flow lifecycle bridge signature encoding is invalid',
    );
  }
  const publicDer = publicKey.export({ format: 'der', type: 'spki' });
  const keyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || keyId !== value.signature.keyId
    || publicDer.toString('base64') !== value.signature.publicKeySpki
    || !verify(null, bytes(body), publicKey, signature)) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_signature_invalid',
      'client-flow lifecycle bridge signature is invalid',
    );
  }
}

function validateAdmissionBridgeEnvelope(value, { trustedKeyIds } = {}) {
  const body = value.body;
  exactKeys(body, [
    'authority', 'bridgeStatementSha256', 'bridgeVersion', 'predicate', 'schema',
    'status', 'subject', 'targetRequests',
  ], 'client-flow lifecycle admission bridge');
  exactKeys(body.authority, [
    'capabilityAuthority', 'coldCandidateMayEnterR31Forge', 'dispatchAuthority',
    'matureCandidateConstructorUnchanged', 'promotionAuthority',
    'warmInstallationAuthority',
  ], 'client-flow lifecycle admission bridge authority');
  exactKeys(body.subject, ['admission', 'cold'],
    'client-flow lifecycle admission bridge subject');
  exactKeys(body.subject.cold, [
    'adapterSha256', 'artifactSetSha256', 'candidateSha256', 'queryRootSha256',
    'replayContractSha256', 'sourceSha256',
  ], 'client-flow lifecycle admission bridge cold subject');
  exactKeys(body.subject.admission, [
    'argumentDigest', 'effectAdmissions', 'graphDigest', 'lifecycleDigest',
    'phaseCount', 'readSecurityAdmissions',
  ], 'client-flow lifecycle admission bridge plan subject');
  exactKeys(body.predicate, [
    'applyRevalidationRequired', 'compilerEvidence', 'liveEvidence',
    'mappingKind', 'mappings', 'privateValuesIncluded',
    'rawArgumentValuesIncluded', 'rawSourceIncluded',
    'targetRequestValidation', 'topologyBindingSha256',
    'witnessClassification',
  ], 'client-flow lifecycle admission bridge predicate');
  const admission = body.subject.admission;
  const coldDigests = Object.values(body.subject.cold);
  if (value.schema
      !== 'apc-client-flow-lifecycle-admission-bridge-envelope.v1'
    || value.payloadType
      !== 'application/vnd.apc.client-flow-lifecycle-admission-bridge.v1+json'
    || body.schema !== 'apc-client-flow-lifecycle-admission-bridge.v1'
    || body.status !== 'zero_mutation_lifecycle_admission_correlated'
    || body.bridgeVersion !== ADMISSION_BRIDGE_VERSION
    || body.targetRequests !== 0
    || !sameJson(body.authority, bridgeAuthority())
    || body.predicate.mappingKind
      !== 'exact_cold_operation_alias_to_declared_lifecycle_topology'
    || body.predicate.compilerEvidence
      !== 'strict_current_source_plus_signed_d1b_effect_and_d1r_read_erasure'
    || body.predicate.liveEvidence
      !== 'none_admission_precedes_first_lifecycle'
    || body.predicate.targetRequestValidation
      !== 'local_graph_materialization_only'
    || body.predicate.applyRevalidationRequired !== true
    || body.predicate.rawSourceIncluded !== false
    || body.predicate.privateValuesIncluded !== false
    || body.predicate.rawArgumentValuesIncluded !== false
    || !Number.isInteger(admission.phaseCount) || admission.phaseCount < 2
    || !Array.isArray(body.predicate.mappings)
    || body.predicate.mappings.length !== admission.phaseCount * 3
    || !Array.isArray(admission.effectAdmissions)
    || admission.effectAdmissions.length !== admission.phaseCount
    || !Array.isArray(admission.readSecurityAdmissions)
    || admission.readSecurityAdmissions.length > admission.phaseCount * 2
    || [
      ...coldDigests, admission.argumentDigest, admission.graphDigest,
      admission.lifecycleDigest, body.predicate.topologyBindingSha256,
      body.bridgeStatementSha256,
    ].some(item => !SHA256_RE.test(item ?? ''))) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_bridge_invalid',
      'zero-mutation lifecycle admission bridge header or subject is invalid',
    );
  }
  for (const mapping of body.predicate.mappings) validateMapping(mapping);
  for (let phaseIndex = 0; phaseIndex < admission.phaseCount; phaseIndex += 1) {
    const phaseMappings = body.predicate.mappings.filter(item => (
      item.phaseIndex === phaseIndex
    ));
    const effect = admission.effectAdmissions[phaseIndex];
    const effectMapping = phaseMappings.find(item => item.mappingKind === 'effect');
    exactKeys(effect, [
      'argumentDigest', 'attestationSha256', 'bodyBytes', 'bodySha256',
      'compilerLineageSha256', 'erasureProofSha256', 'graphNodeId', 'method',
      'operationId', 'operationProjectionSha256', 'phaseIndex', 'phaseRole',
      'programSha256', 'reconciliationSha256', 'requestDigest',
      'targetUrlSha256',
    ], `client-flow lifecycle admission effect ${phaseIndex}`);
    if (phaseMappings.length !== 3
      || phaseMappings.map(item => item.mappingKind).sort().join(',')
        !== 'effect,guard,readback'
      || new Set(phaseMappings.map(item => item.phaseRole)).size !== 1
      || effect.phaseIndex !== phaseIndex
      || effect.phaseRole !== effectMapping?.phaseRole
      || effect.graphNodeId !== effectMapping?.graphNodeId
      || effect.operationId !== effectMapping?.operationId
      || effect.operationProjectionSha256
        !== effectMapping?.operationProjectionSha256
      || effect.programSha256 !== effectMapping?.programSha256
      || effect.argumentDigest !== admission.argumentDigest
      || typeof effect.method !== 'string' || !/^[A-Z]+$/u.test(effect.method)
      || !Number.isSafeInteger(effect.bodyBytes) || effect.bodyBytes < 0
      || effect.bodyBytes > 64 * 1024
      || [
        effect.attestationSha256, effect.bodySha256,
        effect.compilerLineageSha256, effect.erasureProofSha256,
        effect.reconciliationSha256, effect.requestDigest,
        effect.targetUrlSha256,
      ].some(item => !SHA256_RE.test(item ?? ''))) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_admission_effect_set_invalid',
        'zero-mutation lifecycle admission effect set is malformed or detached',
      );
    }
  }
  if (new Set(admission.effectAdmissions
    .map(item => item.attestationSha256)).size !== admission.phaseCount) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_effect_set_invalid',
      'zero-mutation lifecycle admission effect attestations are duplicated',
    );
  }
  const readSecurity = admission.readSecurityAdmissions;
  const readKeys = new Set();
  for (const [index, read] of readSecurity.entries()) {
    exactKeys(read, [
      'ambientTransportProofSha256', 'argumentDigest', 'attestationSha256',
      'compilerLineageSha256', 'credentialsMode', 'erasureProofSha256',
      'fetchContractSha256', 'graphNodeId', 'mappingKind', 'method',
      'operationId', 'operationProjectionSha256', 'phaseIndex', 'phaseRole',
      'programSha256', 'publicHeaderTreeSha256', 'reconciliationSha256',
      'securityIntentSha256',
    ], `client-flow lifecycle admission read security ${index}`);
    const mapping = body.predicate.mappings.find(item => (
      item.phaseIndex === read.phaseIndex
        && item.mappingKind === read.mappingKind
    ));
    const key = `${read.phaseIndex}\0${read.mappingKind}`;
    if (!mapping || mapping.mappingKind === 'effect' || readKeys.has(key)
      || read.phaseRole !== mapping.phaseRole
      || read.graphNodeId !== mapping.graphNodeId
      || read.operationId !== mapping.operationId
      || read.operationProjectionSha256
        !== mapping.operationProjectionSha256
      || read.programSha256 !== mapping.programSha256
      || read.argumentDigest !== admission.argumentDigest
      || !['guard', 'readback'].includes(read.mappingKind)
      || !['GET', 'HEAD'].includes(read.method)
      || !['same-origin', 'include'].includes(read.credentialsMode)
      || [
        read.ambientTransportProofSha256, read.attestationSha256,
        read.compilerLineageSha256, read.erasureProofSha256,
        read.fetchContractSha256, read.publicHeaderTreeSha256,
        read.reconciliationSha256, read.securityIntentSha256,
      ].some(item => !SHA256_RE.test(item ?? ''))) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_admission_read_security_set_invalid',
        'zero-mutation lifecycle admission read security set is malformed or detached',
      );
    }
    readKeys.add(key);
  }
  const orderedReadSecurity = [...readSecurity].sort((left, right) => (
    left.phaseIndex - right.phaseIndex
      || left.mappingKind.localeCompare(right.mappingKind)
  ));
  if (!sameJson(readSecurity, orderedReadSecurity)
    || new Set(readSecurity.map(item => item.attestationSha256)).size
      !== readSecurity.length) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_admission_read_security_set_invalid',
      'zero-mutation lifecycle admission read security set is duplicated or noncanonical',
    );
  }
  validateAliasReuse(body.predicate.mappings);
  validateWitnessClassification(
    body.predicate.witnessClassification,
    body.predicate.mappings,
  );
  const topologyCore = {
    graphDigest: admission.graphDigest,
    lifecycleDigest: admission.lifecycleDigest,
    mappings: body.predicate.mappings,
  };
  if (body.predicate.topologyBindingSha256 !== digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-TOPOLOGY-BINDING-V1',
    topologyCore,
  )) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_binding_invalid',
      'zero-mutation lifecycle admission topology digest is invalid',
    );
  }
  const core = clone(body);
  delete core.bridgeStatementSha256;
  if (body.bridgeStatementSha256 !== digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-ADMISSION-BRIDGE-V1',
    core,
  )) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_digest_invalid',
      'zero-mutation lifecycle admission bridge digest is invalid',
    );
  }
  validateBridgeEnvelopeSignature(
    value,
    body,
    trustedKeyIds,
    admissionSignatureBytes,
  );
  return value;
}

export function validateClientFlowLifecycleEvidenceBridge(envelope, { trustedKeyIds } = {}) {
  const value = clone(envelope);
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'],
    'client-flow lifecycle bridge envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'client-flow lifecycle bridge signature');
  if (value.schema
      === 'apc-client-flow-lifecycle-admission-bridge-envelope.v1') {
    return validateAdmissionBridgeEnvelope(value, { trustedKeyIds });
  }
  const body = value.body;
  exactKeys(body, [
    'authority', 'bridgeStatementSha256', 'bridgeVersion', 'predicate', 'schema',
    'status', 'subject', 'targetRequests',
  ], 'client-flow lifecycle bridge');
  exactKeys(body.authority, [
    'capabilityAuthority', 'coldCandidateMayEnterR31Forge', 'dispatchAuthority',
    'matureCandidateConstructorUnchanged', 'promotionAuthority', 'warmInstallationAuthority',
  ], 'client-flow lifecycle bridge authority');
  exactKeys(body.subject, ['cold', 'mature'], 'client-flow lifecycle bridge subject');
  exactKeys(body.subject.cold, [
    'adapterSha256', 'artifactSetSha256', 'candidateSha256', 'promotionProposalSha256',
    'queryRootSha256', 'replayContractSha256', 'sourceSha256',
  ], 'client-flow lifecycle bridge cold subject');
  exactKeys(body.subject.mature, [
    'adapterDigest', 'artifactDigest', 'candidateDigest', 'evidenceLoopRootDigests',
    'graphDigest', 'lifecycleDigest', 'phaseCount', 'portableProgramDigest', 'runId',
    'sourceDigest',
  ], 'client-flow lifecycle bridge mature subject');
  exactKeys(body.predicate, [
    'coldReplayStatus', 'compilerEvidence', 'liveEvidence', 'mappingKind', 'mappings',
    'matureCandidateIncludedByReferenceOnly', 'privateValuesIncluded', 'rawSourceIncluded',
    'topologyBindingSha256', 'witnessClassification',
  ], 'client-flow lifecycle bridge predicate');
  const digests = [
    ...Object.values(body.subject.cold),
    body.subject.mature.adapterDigest,
    body.subject.mature.artifactDigest,
    body.subject.mature.candidateDigest,
    body.subject.mature.graphDigest,
    body.subject.mature.lifecycleDigest,
    body.subject.mature.portableProgramDigest,
    body.subject.mature.sourceDigest,
    body.predicate.topologyBindingSha256,
    body.bridgeStatementSha256,
    ...(body.subject.mature.evidenceLoopRootDigests ?? []),
  ];
  if (value.schema !== 'apc-client-flow-lifecycle-evidence-bridge-envelope.v1'
    || value.payloadType
      !== 'application/vnd.apc.client-flow-lifecycle-evidence-bridge.v1+json'
    || body.schema !== 'apc-client-flow-lifecycle-evidence-bridge.v1'
    || body.status !== 'settled_lifecycle_evidence_correlated'
    || body.bridgeVersion !== BRIDGE_VERSION || body.targetRequests !== 0
    || !sameJson(body.authority, bridgeAuthority())
    || body.predicate.mappingKind
      !== 'exact_cold_operation_alias_to_declared_lifecycle_topology'
    || body.predicate.compilerEvidence !== 'strict_source_plus_full_cold_oracle'
    || body.predicate.liveEvidence
      !== 'separately_approved_effects_plus_independent_settlement_and_cleanup'
    || body.predicate.coldReplayStatus !== 'green'
    || body.predicate.matureCandidateIncludedByReferenceOnly !== true
    || body.predicate.rawSourceIncluded !== false
    || body.predicate.privateValuesIncluded !== false
    || !UUID_RE.test(body.subject.mature.runId ?? '')
    || !Number.isInteger(body.subject.mature.phaseCount)
    || body.subject.mature.phaseCount < 2
    || !Array.isArray(body.subject.mature.evidenceLoopRootDigests)
    || body.subject.mature.evidenceLoopRootDigests.length !== body.subject.mature.phaseCount
    || !sortedUnique(body.subject.mature.evidenceLoopRootDigests)
    || !Array.isArray(body.predicate.mappings)
    || body.predicate.mappings.length !== body.subject.mature.phaseCount * 3
    || digests.some(item => !SHA256_RE.test(item ?? ''))) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_invalid',
      'client-flow lifecycle bridge header, policy, or subject is invalid',
    );
  }
  for (const mapping of body.predicate.mappings) validateMapping(mapping);
  for (let phaseIndex = 0; phaseIndex < body.subject.mature.phaseCount; phaseIndex += 1) {
    const phase = body.predicate.mappings.filter(item => item.phaseIndex === phaseIndex);
    if (phase.length !== 3
      || phase.map(item => item.mappingKind).sort().join(',') !== 'effect,guard,readback'
      || new Set(phase.map(item => item.phaseRole)).size !== 1) {
      throw new ClientFlowLifecycleEvidenceBridgeError(
        'client_flow_lifecycle_bridge_mapping_invalid',
        'client-flow lifecycle bridge does not cover each phase exactly',
      );
    }
  }
  validateAliasReuse(body.predicate.mappings);
  validateWitnessClassification(body.predicate.witnessClassification, body.predicate.mappings);
  const topologyCore = {
    graphDigest: body.subject.mature.graphDigest,
    lifecycleDigest: body.subject.mature.lifecycleDigest,
    mappings: body.predicate.mappings,
  };
  if (body.predicate.topologyBindingSha256 !== digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-TOPOLOGY-BINDING-V1',
    topologyCore,
  )) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_binding_invalid',
      'client-flow lifecycle topology binding digest is invalid',
    );
  }
  const core = { ...body };
  delete core.bridgeStatementSha256;
  if (body.bridgeStatementSha256 !== digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-V1',
    core,
  )) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_digest_invalid',
      'client-flow lifecycle bridge statement digest is invalid',
    );
  }
  validateBridgeEnvelopeSignature(
    value,
    body,
    trustedKeyIds,
    signatureBytes,
  );
  return value;
}

export function validateClientFlowLifecycleEvidenceBridgeResult(input, { trustedKeyIds } = {}) {
  const value = clone(input);
  exactKeys(value, [
    'authority', 'bridge', 'coldPromotionProposal', 'coldReplay', 'matureCandidate',
    'resultSha256', 'schema', 'status', 'targetRequests',
  ], 'client-flow lifecycle bridge result');
  if (value.schema !== 'apc-client-flow-lifecycle-evidence-bridge-result.v1'
    || value.status !== 'settled_lifecycle_evidence_correlated'
    || value.targetRequests !== 0 || !sameJson(value.authority, bridgeAuthority())) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_result_invalid',
      'client-flow lifecycle bridge result header is invalid',
    );
  }
  const bridge = validateClientFlowLifecycleEvidenceBridge(value.bridge, { trustedKeyIds });
  const mature = validateAdapterCandidate(value.matureCandidate);
  validateClientFlowAdapterPromotionProposal(value.coldPromotionProposal);
  const subject = bridge.body.subject;
  if (subject.mature.candidateDigest !== mature.candidateDigest
    || subject.mature.adapterDigest !== mature.adapterDigest
    || subject.mature.sourceDigest !== mature.source.sourceDigest
    || subject.mature.runId !== mature.source.runId
    || subject.cold.promotionProposalSha256 !== value.coldPromotionProposal.proposalSha256
    || value.coldReplay.status !== 'green'
    || value.coldReplay.targetRequests !== 0
    || value.coldReplay.authority !== false) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_result_detached',
      'client-flow lifecycle bridge result is detached from its products',
    );
  }
  const core = { ...value };
  delete core.resultSha256;
  if (!SHA256_RE.test(value.resultSha256 ?? '') || value.resultSha256 !== digestCore(
    'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-RESULT-V1',
    core,
  )) {
    throw new ClientFlowLifecycleEvidenceBridgeError(
      'client_flow_lifecycle_bridge_result_digest_invalid',
      'client-flow lifecycle bridge result digest is invalid',
    );
  }
  return value;
}

export const clientFlowLifecycleEvidenceBridgeVersion = () => BRIDGE_VERSION;
