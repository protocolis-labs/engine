import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import {
  compileEvidenceBackedApplicationActionAdapterCandidate,
  validateAdapterCandidate,
} from './adapter-candidate.mjs';
import {
  validateApplicationDevActionPackage,
  validateApplicationDevActionPackageForRecovery,
} from './application-dev-action-package.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import {
  compileClientFlowAdapterPromotionProposal,
  replayClientFlowAdapterCandidate,
  validateClientFlowAdapterCandidate,
  validateClientFlowAdapterPromotionProposal,
} from './client-flow-adapter-forge.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const SIGNING_DOMAIN = Buffer.from('APC-CLIENT-FLOW-EVIDENCE-BRIDGE-SIGNATURE-V1\0', 'utf8');
const BRIDGE_VERSION = 'r44g-e-b5g-settled-evidence-bridge-v2';
const sha256 = value => createHash('sha256').update(value).digest('hex');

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

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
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

function sortedUnique(values) {
  return values.length === new Set(values).size
    && exactJson(values, [...values].sort());
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new TypeError('client-flow evidence bridge signer is invalid');
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  const expectedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (signer.keyId !== expectedKeyId || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new TypeError('client-flow evidence bridge signer identity is stale');
  }
  return signer;
}

function signatureBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(productJson(body), 'utf8')]);
}

function signedEnvelope(body, signer) {
  const checked = checkedSigner(signer);
  return {
    schema: 'apc-client-flow-evidence-bridge-envelope.v1',
    payloadType: 'application/vnd.apc.client-flow-evidence-bridge.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(null, signatureBytes(body), checked.privateKey).toString('base64'),
    },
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
    urlBindings: program.requestSemantics.urlBindings ?? null,
    queryFlowProof: program.requestSemantics.queryFlowProof ?? null,
    payloadFlowProof: program.requestSemantics.payloadFlowProof ?? null,
    headerFlowProof: program.requestSemantics.headerFlowProof ?? null,
    fetchContract: program.requestSemantics.fetchContract ?? null,
    ...(program.requestSemantics.ambientSessionTransportProof
      ? { ambientSessionTransportProof: program.requestSemantics.ambientSessionTransportProof }
      : {}),
    headerSecurityIntent: program.requestSemantics.headerSecurityIntent ?? null,
    securityMode: program.requestSemantics.securityMode ?? null,
  };
}

function hypothesisRequestProjection(candidate) {
  return {
    method: candidate.template.method,
    urlTemplate: candidate.template.urlTemplate,
    request: candidate.template.request,
    urlBindings: candidate.template.urlBindings ?? null,
    queryFlowProof: candidate.template.queryFlowProof ?? null,
    payloadFlowProof: candidate.template.payloadFlowProof ?? null,
    headerFlowProof: candidate.template.headerFlowProof ?? null,
    fetchContract: candidate.template.fetchContract ?? null,
    ...(candidate.template.ambientSessionTransportProof
      ? { ambientSessionTransportProof: candidate.template.ambientSessionTransportProof }
      : {}),
    headerSecurityIntent: candidate.template.headerSecurityIntent ?? null,
    securityMode: candidate.template.securityMode ?? null,
  };
}

function graphRequestProjection(node) {
  return {
    method: node.method,
    urlTemplate: node.urlTemplate,
    body: node.request?.body ?? null,
  };
}

function aliasIndex(candidate) {
  const records = [];
  for (const program of candidate.protocolPrograms) {
    for (const alias of program.aliases) records.push({ alias, program });
  }
  return records;
}

function mappingFor({ role, graphNode, hypothesis, aliases }) {
  const matches = aliases.filter(item => item.alias.operationId === hypothesis.operationId);
  if (matches.length !== 1) {
    throw new TypeError(`client-flow evidence bridge ${role} operation mapping is not exact-one`);
  }
  const [{ alias, program }] = matches;
  const coldRequest = coldRequestProjection(program);
  const hypothesisRequest = hypothesisRequestProjection(hypothesis);
  const graphRequest = graphRequestProjection(graphNode);
  const mismatches = [];
  for (const field of [
    'method', 'urlTemplate', 'request', 'urlBindings', 'queryFlowProof',
    'payloadFlowProof', 'headerFlowProof', 'fetchContract', 'ambientSessionTransportProof',
    'headerSecurityIntent', 'securityMode',
  ]) {
    if (field === 'ambientSessionTransportProof'
      && coldRequest[field] === undefined && hypothesisRequest[field] === undefined) continue;
    if (!exactJson(coldRequest[field], hypothesisRequest[field])) {
      mismatches.push(`cold_to_hypothesis_${field}`);
    }
  }
  if (graphRequest.method !== hypothesisRequest.method) mismatches.push('graph_method');
  if (graphRequest.urlTemplate !== hypothesisRequest.urlTemplate) mismatches.push('graph_url');
  if (!exactJson(graphRequest.body, hypothesisRequest.request?.body ?? null)) {
    mismatches.push('graph_body');
  }
  if (mismatches.length > 0) {
    throw new TypeError(
      `client-flow evidence bridge ${role} request semantics changed before settlement (${mismatches.join(',')})`,
    );
  }
  const identity = {
    hypothesisRequest,
    graphRequest,
  };
  const fetchContract = hypothesisRequest.fetchContract === null
    ? null
    : validateApplicationFetchContract(hypothesisRequest.fetchContract, {
        method: hypothesisRequest.method,
      });
  return {
    role,
    graphNodeId: graphNode.id,
    hypothesisCandidateId: hypothesis.id,
    hypothesisSha256: hypothesis.hypothesisSha256,
    operationId: alias.operationId,
    operationProjectionSha256: alias.operationProjectionSha256,
    programSha256: alias.programSha256,
    closureSha256s: alias.closureSha256s,
    credentialsMode: fetchContract?.credentialsMode ?? null,
    fetchContractSha256: fetchContract === null
      ? null : sha256(productJson(fetchContract)),
    requestIdentitySha256: digestCore('APC-CLIENT-FLOW-EVIDENCE-BRIDGE-REQUEST-V2', identity),
  };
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
    witnessedOperationCount: witnessed.size,
    coldOperationCount: candidate.replayContract.operationMappings.length,
    fullyWitnessedProgramSha256s: fullyWitnessedProgramSha256s.sort(),
    partiallyWitnessedProgramSha256s: partiallyWitnessedProgramSha256s.sort(),
    unwitnessedOperationProjectionSha256s: unwitnessedOperationProjectionSha256s.sort(),
    unwitnessedProgramSha256s: unwitnessedProgramSha256s.sort(),
  };
}

function applicationHypotheses(packaged) {
  const policy = packaged.application.lowering.effectPolicy;
  const hypotheses = packaged.application.hypothesisSet;
  const effect = hypotheses.candidates.find(item => item.id === policy.effectCandidateId);
  const readback = hypotheses.candidates.find(item => item.id === policy.readbackCandidateId);
  if (!effect || !readback || effect.effectClass !== 'mutation' || readback.effectClass !== 'read') {
    throw new TypeError('client-flow evidence bridge application hypotheses are detached');
  }
  return { effect, readback, hypotheses, policy };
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

function compileBridgeBody({
  coldCandidate,
  coldReplay,
  coldProposal,
  matureCandidate,
  packaged,
  jobId,
}) {
  const { effect, readback, hypotheses, policy } = applicationHypotheses(packaged);
  const graph = packaged.application.lowering.graph;
  const settlement = packaged.application.lowering.settlement;
  const effectNode = graph.nodes.find(item => item.id === settlement.effectNodeId);
  const readbackNode = graph.nodes.find(item => item.id === settlement.readbackNodeId);
  const evidence = matureCandidate.source.evidence;
  if (!effectNode || !readbackNode || matureCandidate.source.runId !== jobId
    || matureCandidate.source.runKind !== 'action_job'
    || matureCandidate.source.graphDigest !== graph.graphDigest
    || matureCandidate.source.artifactDigest !== graph.artifactDigest
    || evidence.length !== 1
    || evidence[0].effectNodeId !== effectNode.id
    || evidence[0].readbackNodeId !== readbackNode.id
    || evidence[0].settlementDigest !== settlement.settlementDigest) {
    throw new TypeError('client-flow evidence bridge mature candidate is detached from the application job');
  }
  const aliases = aliasIndex(coldCandidate);
  const mappings = [
    mappingFor({ role: 'effect', graphNode: effectNode, hypothesis: effect, aliases }),
    mappingFor({ role: 'readback', graphNode: readbackNode, hypothesis: readback, aliases }),
  ].sort((left, right) => left.role.localeCompare(right.role));
  if (new Set(mappings.map(item => item.operationProjectionSha256)).size !== mappings.length) {
    throw new TypeError('client-flow evidence bridge effect and readback cannot share one alias witness');
  }
  const witnessClassification = classifyWitnesses(coldCandidate, mappings);
  const core = {
    schema: 'apc-client-flow-evidence-bridge.v1',
    status: 'settled_evidence_correlated',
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
        jobId,
        candidateDigest: matureCandidate.candidateDigest,
        adapterDigest: matureCandidate.adapterDigest,
        sourceDigest: matureCandidate.source.sourceDigest,
        graphDigest: graph.graphDigest,
        lifecycleDigest: matureCandidate.source.lifecycleDigest,
        settlementDigest: settlement.settlementDigest,
        portableProgramDigest: matureCandidate.portableProgram.portableProgramDigest,
        evidenceLoopRootDigest: evidence[0].evidenceLoopRootDigest,
        packageDigest: packaged.packageDigest,
        hypothesisSetSha256: hypotheses.hypothesisSetSha256,
        effectPolicySha256: policy.policySha256,
      },
    },
    predicate: {
      mappingKind: 'exact_application_hypothesis_operation_alias_to_settled_action',
      compilerEvidence: 'strict_source_plus_full_cold_oracle',
      liveEvidence: 'authorized_one_shot_plus_independent_settlement',
      mappings,
      witnessClassification,
      coldReplayStatus: coldReplay.status,
      matureCandidateIncludedByReferenceOnly: true,
      rawSourceIncluded: false,
      privateValuesIncluded: false,
    },
  };
  return {
    ...core,
    bridgeStatementSha256: digestCore('APC-CLIENT-FLOW-EVIDENCE-BRIDGE-V1', core),
  };
}

export function compileClientFlowApplicationPreflightLineage({
  coldCandidate,
  artifacts,
  result,
  seed = null,
  applicationPackage,
  trustedIdempotencyKeyIds,
  nowMs = Date.now(),
} = {}) {
  const checkedCold = validateClientFlowAdapterCandidate(coldCandidate);
  const coldReplay = replayClientFlowAdapterCandidate({
    candidate: checkedCold,
    artifacts,
    result,
    seed,
  });
  if (coldReplay.status !== 'green' || coldReplay.fullColdOracleEquivalent !== true
    || coldReplay.targetRequests !== 0 || coldReplay.authority !== false) {
    throw new TypeError(
      'client-flow application preflight lineage requires one green current cold replay',
    );
  }
  const packaged = validateApplicationDevActionPackage(applicationPackage, {
    trustedIdempotencyKeyIds,
    nowMs,
  });
  const { effect, readback, hypotheses, policy } = applicationHypotheses(packaged);
  const graph = packaged.application.lowering.graph;
  const settlement = packaged.application.lowering.settlement;
  const effectNode = graph.nodes.find(item => item.id === settlement.effectNodeId);
  const readbackNode = graph.nodes.find(item => item.id === settlement.readbackNodeId);
  if (!effectNode || !readbackNode) {
    throw new TypeError('client-flow application preflight lineage graph is detached');
  }
  const aliases = aliasIndex(checkedCold);
  const mappings = [
    mappingFor({ role: 'effect', graphNode: effectNode, hypothesis: effect, aliases }),
    mappingFor({ role: 'readback', graphNode: readbackNode, hypothesis: readback, aliases }),
  ].sort((left, right) => left.role.localeCompare(right.role));
  if (new Set(mappings.map(item => item.operationProjectionSha256)).size !== mappings.length) {
    throw new TypeError(
      'client-flow application preflight lineage effect and readback share one alias witness',
    );
  }
  const witnessClassification = classifyWitnesses(checkedCold, mappings);
  const core = {
    schema: 'apc-client-flow-application-preflight-lineage.v1',
    status: 'cold_oracle_package_bound',
    cold: {
      candidateSha256: checkedCold.candidateSha256,
      adapterSha256: checkedCold.adapterSha256,
      sourceSha256: checkedCold.source.sourceSha256,
      artifactSetSha256: checkedCold.source.artifactSetSha256,
      coldResultSha256: checkedCold.source.coldResultSha256,
      queryRootSha256: checkedCold.source.queryRootSha256,
      replayContractSha256: checkedCold.replayContract.replayContractSha256,
      seedSha256: checkedCold.source.seedSha256,
      seedImplementationSha256: checkedCold.source.seedImplementationSha256,
    },
    application: {
      packageDigest: packaged.packageDigest,
      hypothesisSetSha256: hypotheses.hypothesisSetSha256,
      effectCandidateId: effect.id,
      effectHypothesisSha256: effect.hypothesisSha256,
      readbackCandidateId: readback.id,
      readbackHypothesisSha256: readback.hypothesisSha256,
      effectPolicySha256: policy.policySha256,
      loweringSha256: packaged.application.lowering.loweringSha256,
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
      effectNodeId: settlement.effectNodeId,
      readbackNodeId: settlement.readbackNodeId,
    },
    invocation: {
      argumentDigest: sha256(productJson(packaged.invocation.arguments)),
      entryUrlSha256: sha256(packaged.invocation.entryUrl),
      intentSha256: sha256(packaged.invocation.intent),
    },
    mappings,
    witnessClassification,
    fullColdOracleEquivalent: true,
    rawSourceIncluded: false,
    rawPrivateValuesIncluded: false,
    targetRequests: 0,
    authority: false,
  };
  return {
    ...core,
    lineageProjectionSha256: digestCore(
      'APC-CLIENT-FLOW-APPLICATION-PREFLIGHT-LINEAGE-V1',
      core,
    ),
  };
}

export function compileClientFlowEvidenceBridge({
  coldCandidate,
  artifacts,
  result,
  seed = null,
  applicationPackage,
  journal,
  jobId,
  signer,
  trustedIdempotencyKeyIds = [signer?.keyId].filter(Boolean),
  arguments: privateArguments = null,
  verifiedResponseProjection = null,
} = {}) {
  if (!journal || typeof journal.readEvidenceLoop !== 'function' || !UUID_RE.test(jobId ?? '')) {
    throw new TypeError('client-flow evidence bridge requires one durable APC action job');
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
    throw new TypeError('client-flow evidence bridge requires one green current cold replay');
  }
  const coldProposal = compileClientFlowAdapterPromotionProposal({
    candidate: checkedCold,
    replay: coldReplay,
  });
  validateClientFlowAdapterPromotionProposal(coldProposal);
  const packaged = validateApplicationDevActionPackageForRecovery(applicationPackage, {
    trustedIdempotencyKeyIds,
  });
  const matureCandidate = compileEvidenceBackedApplicationActionAdapterCandidate({
    journal,
    jobId,
    arguments: privateArguments,
    verifiedResponseProjection,
  });
  validateAdapterCandidate(matureCandidate);
  const body = compileBridgeBody({
    coldCandidate: checkedCold,
    coldReplay,
    coldProposal,
    matureCandidate,
    packaged,
    jobId,
  });
  const bridge = signedEnvelope(body, signer);
  validateClientFlowEvidenceBridge(bridge, { trustedKeyIds: [signer.keyId] });
  const authority = bridgeAuthority();
  const core = {
    schema: 'apc-client-flow-evidence-bridge-result.v1',
    status: 'settled_evidence_correlated',
    bridge,
    matureCandidate,
    coldReplay,
    coldPromotionProposal: coldProposal,
    targetRequests: 0,
    authority,
  };
  return {
    ...core,
    resultSha256: digestCore('APC-CLIENT-FLOW-EVIDENCE-BRIDGE-RESULT-V1', core),
  };
}

function validateMapping(mapping) {
  exactKeys(mapping, [
    'closureSha256s', 'graphNodeId', 'hypothesisCandidateId', 'hypothesisSha256',
    'credentialsMode', 'fetchContractSha256', 'operationId',
    'operationProjectionSha256', 'programSha256', 'requestIdentitySha256', 'role',
  ], 'client-flow evidence bridge mapping');
  if (!['effect', 'readback'].includes(mapping.role)
    || !/^application-protocol-[a-f0-9]{16}$/u.test(mapping.hypothesisCandidateId ?? '')
    || typeof mapping.graphNodeId !== 'string' || typeof mapping.operationId !== 'string'
    || !Array.isArray(mapping.closureSha256s) || !sortedUnique(mapping.closureSha256s)
    || (mapping.credentialsMode === null) !== (mapping.fetchContractSha256 === null)
    || mapping.credentialsMode !== null
      && !['omit', 'same-origin', 'include'].includes(mapping.credentialsMode)
    || mapping.fetchContractSha256 !== null
      && !SHA256_RE.test(mapping.fetchContractSha256)
    || [mapping.hypothesisSha256, mapping.operationProjectionSha256, mapping.programSha256,
      mapping.requestIdentitySha256, ...mapping.closureSha256s]
      .some(value => !SHA256_RE.test(value ?? ''))) {
    throw new TypeError('client-flow evidence bridge mapping is invalid');
  }
}

function validateWitnessClassification(value, mappings) {
  exactKeys(value, [
    'coldOperationCount', 'fullyWitnessedProgramSha256s', 'partiallyWitnessedProgramSha256s',
    'unwitnessedOperationProjectionSha256s', 'unwitnessedProgramSha256s',
    'witnessedOperationCount',
  ], 'client-flow evidence bridge witness classification');
  const digestArrays = [
    value.fullyWitnessedProgramSha256s,
    value.partiallyWitnessedProgramSha256s,
    value.unwitnessedOperationProjectionSha256s,
    value.unwitnessedProgramSha256s,
  ];
  if (!Number.isInteger(value.coldOperationCount) || value.coldOperationCount < 2
    || value.witnessedOperationCount !== mappings.length
    || value.coldOperationCount < value.witnessedOperationCount
    || digestArrays.some(items => !Array.isArray(items) || !sortedUnique(items)
      || items.some(item => !SHA256_RE.test(item ?? '')))
    || value.unwitnessedOperationProjectionSha256s.length
      !== value.coldOperationCount - value.witnessedOperationCount) {
    throw new TypeError('client-flow evidence bridge witness classification is invalid');
  }
  const programClasses = [
    ...value.fullyWitnessedProgramSha256s,
    ...value.partiallyWitnessedProgramSha256s,
    ...value.unwitnessedProgramSha256s,
  ];
  if (programClasses.length !== new Set(programClasses).size) {
    throw new TypeError('client-flow evidence bridge program witness classes overlap');
  }
}

export function validateClientFlowApplicationPreflightLineageProjection(input) {
  const value = clone(input);
  exactKeys(value, [
    'application', 'authority', 'cold', 'fullColdOracleEquivalent', 'invocation',
    'lineageProjectionSha256', 'mappings', 'rawPrivateValuesIncluded',
    'rawSourceIncluded', 'schema', 'status', 'targetRequests', 'witnessClassification',
  ], 'client-flow application preflight lineage');
  exactKeys(value.cold, [
    'adapterSha256', 'artifactSetSha256', 'candidateSha256', 'coldResultSha256',
    'queryRootSha256', 'replayContractSha256', 'seedImplementationSha256',
    'seedSha256', 'sourceSha256',
  ], 'client-flow application preflight cold lineage');
  exactKeys(value.application, [
    'effectCandidateId', 'effectHypothesisSha256', 'effectNodeId',
    'effectPolicySha256', 'graphDigest', 'hypothesisSetSha256', 'loweringSha256',
    'packageDigest', 'readbackCandidateId', 'readbackHypothesisSha256',
    'readbackNodeId', 'settlementDigest',
  ], 'client-flow application preflight package lineage');
  exactKeys(value.invocation, [
    'argumentDigest', 'entryUrlSha256', 'intentSha256',
  ], 'client-flow application preflight invocation lineage');
  const coldDigests = [
    value.cold.adapterSha256, value.cold.artifactSetSha256,
    value.cold.candidateSha256, value.cold.coldResultSha256,
    value.cold.queryRootSha256, value.cold.replayContractSha256,
    value.cold.sourceSha256,
  ];
  const nodeId = /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/u;
  if (value.schema !== 'apc-client-flow-application-preflight-lineage.v1'
    || value.status !== 'cold_oracle_package_bound'
    || value.fullColdOracleEquivalent !== true
    || value.rawSourceIncluded !== false || value.rawPrivateValuesIncluded !== false
    || value.targetRequests !== 0 || value.authority !== false
    || coldDigests.some(item => !SHA256_RE.test(item ?? ''))
    || (value.cold.seedSha256 === null) !== (value.cold.seedImplementationSha256 === null)
    || (value.cold.seedSha256 !== null
      && (!SHA256_RE.test(value.cold.seedSha256 ?? '')
        || !SHA256_RE.test(value.cold.seedImplementationSha256 ?? '')))
    || [
      value.application.packageDigest, value.application.hypothesisSetSha256,
      value.application.effectHypothesisSha256,
      value.application.readbackHypothesisSha256,
      value.application.effectPolicySha256, value.application.loweringSha256,
      value.application.graphDigest, value.application.settlementDigest,
      value.invocation.argumentDigest, value.invocation.entryUrlSha256,
      value.invocation.intentSha256,
    ].some(item => !SHA256_RE.test(item ?? ''))
    || !/^application-protocol-[a-f0-9]{16}$/u
      .test(value.application.effectCandidateId ?? '')
    || !/^application-protocol-[a-f0-9]{16}$/u
      .test(value.application.readbackCandidateId ?? '')
    || value.application.effectCandidateId === value.application.readbackCandidateId
    || !nodeId.test(value.application.effectNodeId ?? '')
    || !nodeId.test(value.application.readbackNodeId ?? '')
    || value.application.effectNodeId === value.application.readbackNodeId
    || !Array.isArray(value.mappings) || value.mappings.length !== 2
    || value.mappings.map(item => item.role).sort().join(',') !== 'effect,readback') {
    throw new TypeError('client-flow application preflight lineage policy is invalid');
  }
  for (const mapping of value.mappings) validateMapping(mapping);
  const effectMapping = value.mappings.find(item => item.role === 'effect');
  const readbackMapping = value.mappings.find(item => item.role === 'readback');
  if (new Set(value.mappings.map(item => item.operationProjectionSha256)).size !== 2
    || value.mappings.some(mapping => !nodeId.test(mapping.graphNodeId ?? '')
      || typeof mapping.operationId !== 'string' || mapping.operationId.length < 1
      || Buffer.byteLength(mapping.operationId, 'utf8') > 256
      || mapping.closureSha256s.length < 1 || mapping.closureSha256s.length > 64)
    || effectMapping.graphNodeId !== value.application.effectNodeId
    || effectMapping.hypothesisCandidateId !== value.application.effectCandidateId
    || effectMapping.hypothesisSha256 !== value.application.effectHypothesisSha256
    || readbackMapping.graphNodeId !== value.application.readbackNodeId
    || readbackMapping.hypothesisCandidateId !== value.application.readbackCandidateId
    || readbackMapping.hypothesisSha256 !== value.application.readbackHypothesisSha256) {
    throw new TypeError('client-flow application preflight lineage aliases are not distinct');
  }
  validateWitnessClassification(value.witnessClassification, value.mappings);
  const witness = value.witnessClassification;
  const witnessArrays = [
    witness.fullyWitnessedProgramSha256s,
    witness.partiallyWitnessedProgramSha256s,
    witness.unwitnessedOperationProjectionSha256s,
    witness.unwitnessedProgramSha256s,
  ];
  const mappedPrograms = [...new Set(value.mappings.map(item => item.programSha256))].sort();
  const witnessedPrograms = [
    ...witness.fullyWitnessedProgramSha256s,
    ...witness.partiallyWitnessedProgramSha256s,
  ].sort();
  const mappedOperations = new Set(
    value.mappings.map(item => item.operationProjectionSha256),
  );
  if (!Number.isSafeInteger(witness.coldOperationCount)
    || witness.coldOperationCount < 2 || witness.coldOperationCount > 512
    || witness.witnessedOperationCount !== 2
    || witnessArrays.some(items => items.length > 512)
    || !exactJson(mappedPrograms, witnessedPrograms)
    || witness.unwitnessedOperationProjectionSha256s
      .some(digest => mappedOperations.has(digest))) {
    throw new TypeError('client-flow application preflight witness closure is invalid');
  }
  const { lineageProjectionSha256, ...core } = value;
  if (!SHA256_RE.test(lineageProjectionSha256 ?? '')
    || lineageProjectionSha256
      !== digestCore('APC-CLIENT-FLOW-APPLICATION-PREFLIGHT-LINEAGE-V1', core)) {
    throw new TypeError('client-flow application preflight lineage digest is invalid');
  }
  return value;
}

export function validateClientFlowEvidenceBridge(envelope, { trustedKeyIds } = {}) {
  const value = clone(envelope);
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'],
    'client-flow evidence bridge envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'client-flow evidence bridge signature');
  const body = value.body;
  exactKeys(body, [
    'authority', 'bridgeStatementSha256', 'bridgeVersion', 'predicate', 'schema',
    'status', 'subject', 'targetRequests',
  ], 'client-flow evidence bridge');
  exactKeys(body.authority, [
    'capabilityAuthority', 'coldCandidateMayEnterR31Forge', 'dispatchAuthority',
    'matureCandidateConstructorUnchanged', 'promotionAuthority', 'warmInstallationAuthority',
  ], 'client-flow evidence bridge authority');
  exactKeys(body.subject, ['cold', 'mature'], 'client-flow evidence bridge subject');
  exactKeys(body.subject.cold, [
    'adapterSha256', 'artifactSetSha256', 'candidateSha256', 'promotionProposalSha256',
    'queryRootSha256', 'replayContractSha256', 'sourceSha256',
  ], 'client-flow evidence bridge cold subject');
  exactKeys(body.subject.mature, [
    'adapterDigest', 'candidateDigest', 'effectPolicySha256', 'evidenceLoopRootDigest',
    'graphDigest', 'hypothesisSetSha256', 'jobId', 'lifecycleDigest', 'packageDigest',
    'portableProgramDigest', 'settlementDigest', 'sourceDigest',
  ], 'client-flow evidence bridge mature subject');
  exactKeys(body.predicate, [
    'coldReplayStatus', 'compilerEvidence', 'liveEvidence', 'mappingKind', 'mappings',
    'matureCandidateIncludedByReferenceOnly', 'privateValuesIncluded', 'rawSourceIncluded',
    'witnessClassification',
  ], 'client-flow evidence bridge predicate');
  if (value.schema !== 'apc-client-flow-evidence-bridge-envelope.v1'
    || value.payloadType !== 'application/vnd.apc.client-flow-evidence-bridge.v1+json'
    || body.schema !== 'apc-client-flow-evidence-bridge.v1'
    || body.status !== 'settled_evidence_correlated' || body.bridgeVersion !== BRIDGE_VERSION
    || body.targetRequests !== 0 || !exactJson(body.authority, bridgeAuthority())
    || body.predicate.mappingKind
      !== 'exact_application_hypothesis_operation_alias_to_settled_action'
    || body.predicate.compilerEvidence !== 'strict_source_plus_full_cold_oracle'
    || body.predicate.liveEvidence !== 'authorized_one_shot_plus_independent_settlement'
    || body.predicate.coldReplayStatus !== 'green'
    || body.predicate.matureCandidateIncludedByReferenceOnly !== true
    || body.predicate.rawSourceIncluded !== false
    || body.predicate.privateValuesIncluded !== false
    || !Array.isArray(body.predicate.mappings) || body.predicate.mappings.length !== 2
    || body.predicate.mappings.map(item => item.role).sort().join(',') !== 'effect,readback'
    || !UUID_RE.test(body.subject.mature.jobId ?? '')) {
    throw new TypeError('client-flow evidence bridge policy is invalid');
  }
  for (const mapping of body.predicate.mappings) validateMapping(mapping);
  validateWitnessClassification(body.predicate.witnessClassification, body.predicate.mappings);
  const subjectDigests = [
    ...Object.entries(body.subject.cold)
      .filter(([name]) => name !== 'jobId').map(([, digest]) => digest),
    ...Object.entries(body.subject.mature)
      .filter(([name]) => name !== 'jobId').map(([, digest]) => digest),
  ];
  if (subjectDigests.some(digest => !SHA256_RE.test(digest ?? ''))) {
    throw new TypeError('client-flow evidence bridge subject digest is invalid');
  }
  const bodyCore = { ...body };
  delete bodyCore.bridgeStatementSha256;
  if (body.bridgeStatementSha256
    !== digestCore('APC-CLIENT-FLOW-EVIDENCE-BRIDGE-V1', bodyCore)) {
    throw new TypeError('client-flow evidence bridge statement digest is invalid');
  }
  if (value.signature.algorithm !== 'Ed25519' || !KEY_ID_RE.test(value.signature.keyId ?? '')
    || !Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(value.signature.keyId)) {
    throw new TypeError('client-flow evidence bridge signature is untrusted');
  }
  let publicDer;
  let publicKey;
  let signature;
  try {
    publicDer = Buffer.from(value.signature.publicKeySpki, 'base64');
    publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
    signature = Buffer.from(value.signature.value, 'base64');
  } catch {
    throw new TypeError('client-flow evidence bridge signature encoding is invalid');
  }
  const expectedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || publicDer.toString('base64') !== value.signature.publicKeySpki
    || signature.toString('base64') !== value.signature.value
    || value.signature.keyId !== expectedKeyId
    || !verify(null, signatureBytes(body), publicKey, signature)) {
    throw new TypeError('client-flow evidence bridge signature is invalid');
  }
  return value;
}

export function validateClientFlowEvidenceBridgeResult(input, { trustedKeyIds } = {}) {
  const value = clone(input);
  exactKeys(value, [
    'authority', 'bridge', 'coldPromotionProposal', 'coldReplay', 'matureCandidate',
    'resultSha256', 'schema', 'status', 'targetRequests',
  ], 'client-flow evidence bridge result');
  if (value.schema !== 'apc-client-flow-evidence-bridge-result.v1'
    || value.status !== 'settled_evidence_correlated' || value.targetRequests !== 0
    || !exactJson(value.authority, bridgeAuthority())) {
    throw new TypeError('client-flow evidence bridge result policy is invalid');
  }
  const bridge = validateClientFlowEvidenceBridge(value.bridge, { trustedKeyIds });
  const mature = validateAdapterCandidate(value.matureCandidate);
  validateClientFlowAdapterPromotionProposal(value.coldPromotionProposal);
  if (value.coldReplay?.status !== 'green' || value.coldReplay.targetRequests !== 0
    || value.coldReplay.authority !== false
    || bridge.body.subject.mature.candidateDigest !== mature.candidateDigest
    || bridge.body.subject.mature.adapterDigest !== mature.adapterDigest
    || bridge.body.subject.cold.promotionProposalSha256
      !== value.coldPromotionProposal.proposalSha256) {
    throw new TypeError('client-flow evidence bridge result is detached');
  }
  const core = { ...value };
  delete core.resultSha256;
  if (value.resultSha256 !== digestCore('APC-CLIENT-FLOW-EVIDENCE-BRIDGE-RESULT-V1', core)) {
    throw new TypeError('client-flow evidence bridge result digest is invalid');
  }
  return value;
}

export const clientFlowEvidenceBridgeVersion = () => BRIDGE_VERSION;
