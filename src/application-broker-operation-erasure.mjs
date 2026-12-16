import { createHash } from 'node:crypto';

import {
  validateApplicationAmbientSessionTransportProof,
  validateApplicationFetchContract,
} from './application-ambient-session-transport.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import {
  validateApplicationSecurityCompilerLineage,
} from './application-security-split-join.mjs';
import {
  normalizeApplicationSecurityMaterializationRecipe,
} from './application-security-materialization.mjs';
import {
  compileApplicationSecurityErasedRequestProfile,
} from './application-security-request-profile.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import { materializeOperationGraphActionRequest } from './operation-graph-action-lowering.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const AUTHORITY_HEADER = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf).*)$/iu;
const LIFECYCLE_LINEAGE_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-lifecycle-phase-lineage.v1+json';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationBrokerOperationErasureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationBrokerOperationErasureError';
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

function clone(value, field = 'broker operation erasure reconciliation') {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    materializationAuthority: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function exactColdOperation(candidate, erasureProof) {
  const matches = candidate.protocolPrograms.flatMap(program => program.aliases
    .filter(alias => alias.operationProjectionSha256
      === erasureProof.operationProjectionSha256)
    .map(alias => ({ alias, program })));
  if (matches.length !== 1) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_alias_not_exact_one',
      'D3B2 requires one exact cold operation projection for the D1 erasure proof',
    );
  }
  const [{ alias, program }] = matches;
  if (alias.operationId !== erasureProof.operationId
    || alias.programSha256 !== erasureProof.protocolProgramSha256
    || program.programSha256 !== erasureProof.protocolProgramSha256) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_alias_detached',
      'cold operation identity is detached from the D1 erasure proof',
    );
  }
  return { alias, program };
}

function publicHeaderProjection(program, authorityHeaderNames) {
  const headers = program.requestSemantics?.requestTemplate?.headers;
  if (headers?.kind !== 'object' || !Array.isArray(headers.fields)) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_headers_invalid',
      'broker operation requires one closed shipped-source header object',
    );
  }
  const slots = new Set(authorityHeaderNames);
  const seen = new Set();
  const fields = [];
  for (const field of headers.fields) {
    const name = String(field?.key ?? '').toLowerCase();
    if (!HEADER_NAME.test(name) || seen.has(name)) {
      throw new ApplicationBrokerOperationErasureError(
        'application_broker_operation_erasure_header_collision',
        'broker operation header names are invalid or collide case-insensitively',
      );
    }
    seen.add(name);
    if (slots.has(name)) {
      if (name === 'cookie') {
        throw new ApplicationBrokerOperationErasureError(
          'application_broker_operation_erasure_explicit_cookie_refused',
          'ambient Cookie authority must not appear in the cold request header value tree',
        );
      }
      continue;
    }
    if (AUTHORITY_HEADER.test(name)) {
      throw new ApplicationBrokerOperationErasureError(
        'application_broker_operation_erasure_unclaimed_authority',
        'cold request contains an authority-looking header not claimed by exact D1 erasure',
      );
    }
    if (field.value?.kind !== 'literal' || typeof field.value.value !== 'string'
      || /[\r\n]/u.test(field.value.value)) {
      throw new ApplicationBrokerOperationErasureError(
        'application_broker_operation_erasure_public_header_unproved',
        'public broker-operation headers require exact literal-string source provenance',
      );
    }
    fields.push({ key: name, value: clone(field.value, `header ${name}`) });
  }
  fields.sort((left, right) => left.key.localeCompare(right.key));
  return { kind: 'object', fields };
}

function graphHeaderProjection(node) {
  if (!node?.request?.headers || typeof node.request.headers !== 'object'
    || Array.isArray(node.request.headers)) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_graph_headers_invalid',
      'authority-erased graph headers are not one exact object',
    );
  }
  return {
    kind: 'object',
    fields: Object.entries(node.request.headers)
      .map(([key, value]) => ({ key: key.toLowerCase(), value: clone(value) }))
      .sort((left, right) => left.key.localeCompare(right.key)),
  };
}

function checkedInputs({
  coldCandidate: coldInput,
  graph: graphInput,
  compilerLineage: compilerLineageInput,
  erasureProof: erasureProofInput,
  trustedKeyIds,
}) {
  let coldCandidate;
  let graph;
  let lineage;
  try {
    coldCandidate = validateClientFlowAdapterCandidate(coldInput);
    graph = validateOperationGraph(graphInput);
    lineage = validateApplicationSecurityCompilerLineage(
      compilerLineageInput,
      { trustedKeyIds, erasureProof: erasureProofInput },
    );
  } catch (error) {
    if (error instanceof ApplicationBrokerOperationErasureError) throw error;
    throw new ApplicationBrokerOperationErasureError(
      error.code ?? 'application_broker_operation_erasure_input_invalid',
      `D3B2 broker operation input is invalid: ${error.message}`,
    );
  }
  const erasureProof = lineage.erasureProof;
  if (erasureProof?.schema !== 'apc-application-security-erasure-proof.v2'
    || lineage.artifact.schema
      !== 'apc-application-security-compiler-lineage-envelope.v2'
    || lineage.lineage.schema !== 'apc-application-security-compiler-lineage.v2') {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_family_unsupported',
      'the first D3B2 slice accepts only shipped-source-proved ambient-cookie D1b',
    );
  }
  const { alias, program } = exactColdOperation(coldCandidate, erasureProof);
  const effectMapping = lineage.projection.mappings
    .find(mapping => mapping.role === 'effect');
  const node = graph.nodes.find(item => item.id === erasureProof.nodeId);
  if (coldCandidate.candidateSha256 !== erasureProof.coldCandidateSha256
    || coldCandidate.source.artifactSetSha256 !== erasureProof.coldArtifactSetSha256
    || graph.graphDigest !== erasureProof.graphDigest
    || lineage.projection.application.graphDigest !== graph.graphDigest
    || !effectMapping
    || effectMapping.graphNodeId !== node?.id
    || effectMapping.operationId !== alias.operationId
    || effectMapping.operationProjectionSha256 !== alias.operationProjectionSha256
    || effectMapping.programSha256 !== program.programSha256) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_lineage_detached',
      'cold candidate, graph node, D1 mapping, and erasure proof are detached',
    );
  }
  const semantics = program.requestSemantics;
  let intent;
  let fetchContract;
  let ambientProof;
  try {
    intent = validateApplicationHeaderSecurityIntent(semantics.headerSecurityIntent);
    fetchContract = validateApplicationFetchContract(semantics.fetchContract, {
      method: semantics.method,
    });
    ambientProof = validateApplicationAmbientSessionTransportProof(
      semantics.ambientSessionTransportProof,
    );
  } catch (error) {
    throw new ApplicationBrokerOperationErasureError(
      error.code ?? 'application_broker_operation_erasure_security_invalid',
      `D3B2 broker operation security evidence is invalid: ${error.message}`,
    );
  }
  const ambientIntents = intent.intents
    .filter(item => item.kind === 'ambient_session_cookie_transport');
  const authorityHeaderNames = [...erasureProof.authorityHeaderNames].sort();
  if (intent.schema !== 'apc-application-header-security-intent.v2'
    || intent.artifactMode !== 'session-bound'
    || ambientIntents.length !== 1 || intent.intents.length !== 1
    || ambientIntents[0].headerName !== 'cookie'
    || semantics.securityMode !== 'opaque-session'
    || authorityHeaderNames.length !== 1 || authorityHeaderNames[0] !== 'cookie'
    || fetchContract.credentialsMode !== erasureProof.credentialsMode
    || sha256(productJson(fetchContract)) !== erasureProof.fetchContractSha256
    || ambientProof.proofSha256 !== erasureProof.ambientTransportProofSha256
    || ambientProof.proofSha256 !== ambientIntents[0].transportProofSha256
    || ambientProof.fetchContract.credentialsMode !== fetchContract.credentialsMode
    || ambientProof.fetchContract.credentialsMode !== ambientIntents[0].credentialsMode
    || intent.intentSha256 !== erasureProof.intentSha256
    || intent.operationId !== erasureProof.operationId
    || intent.requestTemplateSha256 !== erasureProof.requestTemplateSha256
    || semantics.method !== erasureProof.method
    || semantics.urlTemplate !== node.urlTemplate
    || semantics.requestTemplate.templateSha256
      !== erasureProof.requestTemplateSha256) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_security_detached',
      'ambient-session intent, transport, Fetch contract, or D1 erasure differs',
    );
  }
  const publicHeaders = publicHeaderProjection(program, authorityHeaderNames);
  const graphHeaders = graphHeaderProjection(node);
  if (!sameJson(publicHeaders, graphHeaders)) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_public_headers_mismatch',
      'authority-erased cold headers differ from the operation graph',
    );
  }
  return {
    coldCandidate,
    graph,
    lineage,
    erasureProof,
    alias,
    program,
    node,
    intent,
    fetchContract,
    ambientProof,
    publicHeaders,
  };
}

function reconciliationCore(checked) {
  return {
    schema: 'apc-application-broker-operation-erasure-reconciliation.v1',
    status: 'cold_operation_d1b_authority_erasure_reconciled',
    family: 'd1b_ambient_cookie',
    coldCandidateSha256: checked.coldCandidate.candidateSha256,
    coldArtifactSetSha256: checked.coldCandidate.source.artifactSetSha256,
    compilerLineage: checked.lineage.artifact,
    compilerLineageSha256: checked.lineage.artifact.compilerLineageSha256,
    erasureProof: checked.erasureProof,
    erasureProofSha256: checked.erasureProof.erasureProofSha256,
    lineageProjectionSha256:
      checked.lineage.projection.lineageProjectionSha256,
    graphDigest: checked.graph.graphDigest,
    graphNodeId: checked.node.id,
    operationId: checked.alias.operationId,
    operationProjectionSha256: checked.alias.operationProjectionSha256,
    programSha256: checked.program.programSha256,
    method: checked.program.requestSemantics.method,
    urlTemplate: checked.program.requestSemantics.urlTemplate,
    requestTemplateSha256:
      checked.program.requestSemantics.requestTemplate.templateSha256,
    securityIntentSha256: checked.intent.intentSha256,
    ambientTransportProofSha256: checked.ambientProof.proofSha256,
    fetchContractSha256: checked.erasureProof.fetchContractSha256,
    credentialsMode: checked.fetchContract.credentialsMode,
    authorityHeaderNames: [...checked.erasureProof.authorityHeaderNames].sort(),
    publicHeaderTree: checked.publicHeaders,
    publicHeaderTreeSha256: sha256(
      `APC-APPLICATION-BROKER-PUBLIC-HEADER-TREE-V1\0${productJson(checked.publicHeaders)}`,
    ),
    securityErasureCompared: true,
    securityMaterializationCompared: false,
    implicitTransportAuthorityCompared: false,
    rawAuthorityValuesIncluded: false,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function compileApplicationBrokerOperationErasureReconciliation(options = {}) {
  const checked = checkedInputs(options);
  const core = reconciliationCore(checked);
  const artifact = {
    ...core,
    reconciliationSha256: sha256(
      `APC-APPLICATION-BROKER-OPERATION-ERASURE-RECONCILIATION-V1\0${productJson(core)}`,
    ),
  };
  return validateApplicationBrokerOperationErasureReconciliation(artifact, {
    coldCandidate: checked.coldCandidate,
    graph: checked.graph,
    trustedKeyIds: options.trustedKeyIds,
  });
}

export function validateApplicationBrokerOperationErasureReconciliation(input, {
  coldCandidate,
  graph,
  trustedKeyIds,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'ambientTransportProofSha256', 'authority', 'authorityHeaderNames',
    'coldArtifactSetSha256', 'coldCandidateSha256', 'compilerLineage',
    'compilerLineageSha256', 'credentialsMode', 'erasureProof',
    'erasureProofSha256', 'family', 'fetchContractSha256', 'graphDigest',
    'graphNodeId', 'implicitTransportAuthorityCompared',
    'lineageProjectionSha256', 'method', 'operationId',
    'operationProjectionSha256', 'programSha256', 'publicHeaderTree',
    'publicHeaderTreeSha256', 'rawAuthorityValuesIncluded',
    'reconciliationSha256', 'requestTemplateSha256', 'schema',
    'securityErasureCompared', 'securityIntentSha256',
    'securityMaterializationCompared', 'status', 'targetRequests',
    'urlTemplate',
  ], 'broker operation erasure reconciliation');
  const checked = checkedInputs({
    coldCandidate,
    graph,
    compilerLineage: value.compilerLineage,
    erasureProof: value.erasureProof,
    trustedKeyIds,
  });
  const expectedCore = reconciliationCore(checked);
  const expectedSha256 = sha256(
    `APC-APPLICATION-BROKER-OPERATION-ERASURE-RECONCILIATION-V1\0${productJson(expectedCore)}`,
  );
  const { reconciliationSha256, ...core } = value;
  if (value.schema
      !== 'apc-application-broker-operation-erasure-reconciliation.v1'
    || value.status !== 'cold_operation_d1b_authority_erasure_reconciled'
    || value.family !== 'd1b_ambient_cookie'
    || value.targetRequests !== 0
    || value.securityErasureCompared !== true
    || value.securityMaterializationCompared !== false
    || value.implicitTransportAuthorityCompared !== false
    || value.rawAuthorityValuesIncluded !== false
    || !sameJson(value.authority, authorityBoundary())
    || [
      value.coldArtifactSetSha256, value.coldCandidateSha256,
      value.compilerLineageSha256, value.erasureProofSha256,
      value.lineageProjectionSha256, value.graphDigest,
      value.operationProjectionSha256, value.programSha256,
      value.publicHeaderTreeSha256, value.requestTemplateSha256,
      value.securityIntentSha256, value.ambientTransportProofSha256,
      value.fetchContractSha256, value.reconciliationSha256,
    ].some(digest => !SHA256_HEX.test(digest ?? ''))
    || !sameJson(core, expectedCore)
    || reconciliationSha256 !== expectedSha256) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_operation_erasure_reconciliation_invalid',
      'broker operation erasure reconciliation is stale, detached, or authoritative',
    );
  }
  return value;
}

function exactLifecycleColdOperation(candidate, operationId) {
  const matches = candidate.protocolPrograms.flatMap(program => program.aliases
    .filter(alias => alias.operationId === operationId)
    .map(alias => ({ alias, program })));
  if (matches.length !== 1) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_operation_alias_not_exact_one',
      'lifecycle D1 requires one exact cold operation alias',
    );
  }
  return matches[0];
}

function lifecycleErasureDigest(core) {
  return sha256(
    `APC-APPLICATION-SECURITY-LIFECYCLE-PHASE-ERASURE-PROOF-V1\0${productJson(core)}`,
  );
}

function lifecycleLineageProjectionDigest(core) {
  return sha256(
    `APC-APPLICATION-SECURITY-LIFECYCLE-PHASE-PROJECTION-V1\0${productJson(core)}`,
  );
}

function lifecycleLineageCore({ erasureProof, projection }) {
  return {
    schema: 'apc-application-security-lifecycle-phase-lineage.v1',
    status: 'cold_operation_lifecycle_phase_bound',
    coldCandidateSha256: erasureProof.coldCandidateSha256,
    coldArtifactSetSha256: erasureProof.coldArtifactSetSha256,
    graphDigest: erasureProof.graphDigest,
    lifecycleDigest: erasureProof.lifecycleDigest,
    phaseIndex: erasureProof.phaseIndex,
    phaseRole: erasureProof.phaseRole,
    graphNodeId: erasureProof.graphNodeId,
    operationId: erasureProof.operationId,
    operationProjectionSha256: erasureProof.operationProjectionSha256,
    programSha256: erasureProof.protocolProgramSha256,
    lineageProjection: projection,
    lineageProjectionSha256: lifecycleLineageProjectionDigest(projection),
    erasureProof,
    erasureProofSha256: erasureProof.erasureProofSha256,
    fullColdOperationCompared: true,
    rawSourceIncluded: false,
    rawPrivateValuesIncluded: false,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

function signedLifecycleLineage({ erasureProof, projection, signer }) {
  const core = lifecycleLineageCore({ erasureProof, projection });
  const envelope = signCanonicalJsonDsse({
    payloadType: LIFECYCLE_LINEAGE_PAYLOAD_TYPE,
    value: core,
    signer,
  });
  return {
    schema: 'apc-application-security-lifecycle-phase-lineage-envelope.v1',
    status: core.status,
    envelope,
    compilerLineageSha256: sha256(productJson(core)),
    targetRequests: 0,
    dispatchAuthority: false,
  };
}

function validateLifecycleErasureProof(input) {
  const value = clone(input, 'lifecycle phase erasure proof');
  exactKeys(value, [
    'adapterSha256', 'ambientTransportProofSha256', 'authority',
    'authorityHeaderNames', 'authoritySlots', 'bodyBytes', 'bodySha256', 'coldArtifactSetSha256',
    'coldCandidateSha256', 'credentialsMode', 'erasedRequestSha256',
    'erasureProofSha256', 'fetchContractSha256', 'graphDigest', 'graphNodeId',
    'invocationArgumentsSha256', 'lifecycleDigest', 'method', 'operationId',
    'operationProjectionSha256', 'phaseIndex', 'phaseRole',
    'protocolProgramSha256', 'publicHeaderTree', 'publicHeaderTreeSha256',
    'publicHeadersSha256', 'queryPresent', 'requestDigest',
    'requestTemplateSha256', 'schema', 'securityIntentSha256', 'status',
    'targetOrigin', 'targetPath', 'targetRequests', 'targetUrlSha256',
    'urlTemplate',
  ], 'lifecycle phase erasure proof');
  const { erasureProofSha256, ...core } = value;
  if (value.schema !== 'apc-application-security-lifecycle-phase-erasure-proof.v1'
    || value.status !== 'authority_erasure_reconciled'
    || !Number.isInteger(value.phaseIndex) || value.phaseIndex < 0
    || !['provision', 'mutate', 'compensate', 'cleanup'].includes(value.phaseRole)
    || !/^[A-Z]+$/u.test(value.method ?? '')
    || typeof value.operationId !== 'string' || value.operationId.length === 0
    || typeof value.graphNodeId !== 'string' || value.graphNodeId.length === 0
    || typeof value.targetOrigin !== 'string' || typeof value.targetPath !== 'string'
    || !value.targetPath.startsWith('/') || typeof value.queryPresent !== 'boolean'
    || value.credentialsMode !== 'include'
    || !sameJson(value.authorityHeaderNames, ['cookie'])
    || !Array.isArray(value.authoritySlots) || value.authoritySlots.length !== 1
    || !sameJson(value.authoritySlots.map(slot => slot?.headerName), ['cookie'])
    || !SHA256_HEX.test(value.authoritySlots[0]?.recipeSha256 ?? '')
    || !Number.isSafeInteger(value.bodyBytes) || value.bodyBytes < 0
    || value.bodyBytes > 64 * 1024
    || [
      value.adapterSha256, value.ambientTransportProofSha256,
      value.bodySha256, value.coldArtifactSetSha256, value.coldCandidateSha256,
      value.erasedRequestSha256, value.erasureProofSha256,
      value.fetchContractSha256, value.graphDigest,
      value.invocationArgumentsSha256, value.lifecycleDigest,
      value.operationProjectionSha256, value.protocolProgramSha256,
      value.publicHeaderTreeSha256, value.publicHeadersSha256,
      value.requestDigest, value.requestTemplateSha256,
      value.securityIntentSha256, value.targetUrlSha256,
    ].some(digest => !SHA256_HEX.test(digest ?? ''))
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || value.publicHeaderTreeSha256 !== sha256(
      `APC-APPLICATION-BROKER-PUBLIC-HEADER-TREE-V1\0${productJson(value.publicHeaderTree)}`,
    )
    || erasureProofSha256 !== lifecycleErasureDigest(core)) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_erasure_invalid',
      'lifecycle phase erasure proof is stale, malformed, or authoritative',
    );
  }
  return value;
}

export function validateApplicationSecurityLifecyclePhaseLineage(input, {
  trustedKeyIds,
} = {}) {
  const artifact = clone(input, 'lifecycle phase compiler lineage');
  exactKeys(artifact, [
    'compilerLineageSha256', 'dispatchAuthority', 'envelope', 'schema',
    'status', 'targetRequests',
  ], 'lifecycle phase compiler lineage');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: artifact.envelope,
      payloadType: LIFECYCLE_LINEAGE_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 16 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationBrokerOperationErasureError(
      error.code ?? 'application_broker_lifecycle_lineage_signature_invalid',
      `lifecycle phase compiler lineage signature is invalid: ${error.message}`,
    );
  }
  const core = verified.value;
  exactKeys(core, [
    'authority', 'coldArtifactSetSha256', 'coldCandidateSha256',
    'erasureProof', 'erasureProofSha256', 'fullColdOperationCompared',
    'graphDigest', 'graphNodeId', 'lifecycleDigest', 'lineageProjection',
    'lineageProjectionSha256', 'operationId', 'operationProjectionSha256',
    'phaseIndex', 'phaseRole', 'programSha256', 'rawPrivateValuesIncluded',
    'rawSourceIncluded', 'schema', 'status', 'targetRequests',
  ], 'lifecycle phase compiler lineage payload');
  const erasureProof = validateLifecycleErasureProof(core.erasureProof);
  const expected = lifecycleLineageCore({
    erasureProof,
    projection: core.lineageProjection,
  });
  if (artifact.schema
      !== 'apc-application-security-lifecycle-phase-lineage-envelope.v1'
    || artifact.status !== 'cold_operation_lifecycle_phase_bound'
    || artifact.compilerLineageSha256 !== verified.payloadSha256
    || artifact.targetRequests !== 0 || artifact.dispatchAuthority !== false
    || core.erasureProofSha256 !== erasureProof.erasureProofSha256
    || core.fullColdOperationCompared !== true
    || core.rawSourceIncluded !== false || core.rawPrivateValuesIncluded !== false
    || core.targetRequests !== 0 || !sameJson(core.authority, authorityBoundary())
    || !sameJson(core, expected)) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_lineage_invalid',
      'lifecycle phase compiler lineage is stale, detached, or authoritative',
    );
  }
  return {
    artifact,
    lineage: core,
    erasureProof,
    projection: core.lineageProjection,
    signerKeyId: verified.keyId,
  };
}

function checkedLifecycleOperationInputs({
  coldCandidate: coldInput,
  graph: graphInput,
  lifecycle: lifecycleInput = null,
  phaseIndex = null,
  operationId = null,
  arguments: runtimeArguments = null,
  compilerLineage: compilerLineageInput = null,
  erasureProof: erasureProofInput = null,
  trustedKeyIds,
  signer = null,
}) {
  let coldCandidate;
  let graph;
  try {
    coldCandidate = validateClientFlowAdapterCandidate(coldInput);
    graph = validateOperationGraph(graphInput);
  } catch (error) {
    throw new ApplicationBrokerOperationErasureError(
      error.code ?? 'application_broker_lifecycle_operation_input_invalid',
      `lifecycle broker operation input is invalid: ${error.message}`,
    );
  }
  if (compilerLineageInput !== null) {
    const lineage = validateApplicationSecurityLifecyclePhaseLineage(
      compilerLineageInput,
      { trustedKeyIds },
    );
    const erasureProof = lineage.erasureProof;
    if (erasureProofInput !== null
      && !sameJson(erasureProofInput, erasureProof)) {
      throw new ApplicationBrokerOperationErasureError(
        'application_broker_lifecycle_lineage_detached',
        'lifecycle erasure proof differs from its signed lineage',
      );
    }
    const { alias, program } = exactLifecycleColdOperation(
      coldCandidate,
      erasureProof.operationId,
    );
    const node = graph.nodes.find(item => item.id === erasureProof.graphNodeId);
    if (coldCandidate.candidateSha256 !== erasureProof.coldCandidateSha256
      || coldCandidate.adapterSha256 !== erasureProof.adapterSha256
      || coldCandidate.source.artifactSetSha256
        !== erasureProof.coldArtifactSetSha256
      || graph.graphDigest !== erasureProof.graphDigest
      || alias.operationProjectionSha256
        !== erasureProof.operationProjectionSha256
      || program.programSha256 !== erasureProof.protocolProgramSha256
      || !node || node.method !== erasureProof.method) {
      throw new ApplicationBrokerOperationErasureError(
        'application_broker_lifecycle_lineage_detached',
        'signed lifecycle operation differs from the current cold candidate or graph',
      );
    }
    return { coldCandidate, graph, lineage, erasureProof, alias, program, node };
  }
  let lifecycle;
  try {
    lifecycle = validateDeclaredPhaseLifecycle(graph, lifecycleInput);
  } catch (error) {
    throw new ApplicationBrokerOperationErasureError(
      error.code ?? 'application_broker_lifecycle_operation_input_invalid',
      `declared lifecycle is invalid: ${error.message}`,
    );
  }
  const phase = lifecycle.phases[phaseIndex];
  if (!phase || phase.index !== phaseIndex || phase.effectNodeId === undefined
    || typeof operationId !== 'string' || runtimeArguments === null || !signer) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_operation_input_invalid',
      'lifecycle operation compile requires one exact phase, operation, arguments, and signer',
    );
  }
  const { alias, program } = exactLifecycleColdOperation(coldCandidate, operationId);
  const node = graph.nodes.find(item => item.id === phase.effectNodeId);
  if (!node || node.role !== phase.role || program.effectClass !== 'mutation'
    || node.method !== program.requestSemantics.method
    || node.urlTemplate !== program.requestSemantics.urlTemplate) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_operation_detached',
      'cold mutation does not exactly identify the declared lifecycle effect',
    );
  }
  return { coldCandidate, graph, lifecycle, phase, alias, program, node };
}

function lifecycleSecurityProjection(program, node) {
  const semantics = program.requestSemantics;
  let intent;
  let fetchContract;
  let ambientProof;
  try {
    intent = validateApplicationHeaderSecurityIntent(semantics.headerSecurityIntent);
    fetchContract = validateApplicationFetchContract(semantics.fetchContract, {
      method: semantics.method,
    });
    ambientProof = validateApplicationAmbientSessionTransportProof(
      semantics.ambientSessionTransportProof,
    );
  } catch (error) {
    throw new ApplicationBrokerOperationErasureError(
      error.code ?? 'application_broker_lifecycle_operation_security_invalid',
      `lifecycle operation security evidence is invalid: ${error.message}`,
    );
  }
  const ambientIntents = intent.intents
    .filter(item => item.kind === 'ambient_session_cookie_transport');
  if (intent.schema !== 'apc-application-header-security-intent.v2'
    || intent.artifactMode !== 'session-bound'
    || ambientIntents.length !== 1 || intent.intents.length !== 1
    || ambientIntents[0].headerName !== 'cookie'
    || semantics.securityMode !== 'opaque-session'
    || fetchContract.credentialsMode !== 'include'
    || ambientProof.proofSha256 !== ambientIntents[0].transportProofSha256
    || ambientProof.fetchContract.credentialsMode !== fetchContract.credentialsMode
    || intent.operationId !== program.aliases[0]?.operationId
      && !program.aliases.some(alias => alias.operationId === intent.operationId)
    || intent.requestTemplateSha256
      !== semantics.requestTemplate.templateSha256) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_operation_security_detached',
      'ambient-session intent, Fetch contract, or transport proof is detached',
    );
  }
  const publicHeaders = publicHeaderProjection(program, ['cookie']);
  if (!sameJson(publicHeaders, graphHeaderProjection(node))) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_operation_public_headers_mismatch',
      'authority-erased lifecycle headers differ from shipped source',
    );
  }
  return { intent, fetchContract, ambientProof, publicHeaders };
}

function lifecycleReconciliationCore({ checked, security }) {
  return {
    schema: 'apc-application-broker-operation-erasure-reconciliation.v2',
    status: 'cold_operation_d1b_authority_erasure_reconciled',
    family: 'd1b_ambient_cookie_lifecycle_phase',
    coldCandidateSha256: checked.coldCandidate.candidateSha256,
    coldArtifactSetSha256: checked.coldCandidate.source.artifactSetSha256,
    compilerLineage: checked.lineage.artifact,
    compilerLineageSha256: checked.lineage.artifact.compilerLineageSha256,
    erasureProof: checked.erasureProof,
    erasureProofSha256: checked.erasureProof.erasureProofSha256,
    lineageProjectionSha256:
      checked.lineage.lineage.lineageProjectionSha256,
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.erasureProof.lifecycleDigest,
    phaseIndex: checked.erasureProof.phaseIndex,
    phaseRole: checked.erasureProof.phaseRole,
    graphNodeId: checked.node.id,
    operationId: checked.alias.operationId,
    operationProjectionSha256: checked.alias.operationProjectionSha256,
    programSha256: checked.program.programSha256,
    method: checked.program.requestSemantics.method,
    urlTemplate: checked.program.requestSemantics.urlTemplate,
    requestTemplateSha256:
      checked.program.requestSemantics.requestTemplate.templateSha256,
    securityIntentSha256: security.intent.intentSha256,
    ambientTransportProofSha256: security.ambientProof.proofSha256,
    fetchContractSha256: checked.erasureProof.fetchContractSha256,
    credentialsMode: security.fetchContract.credentialsMode,
    authorityHeaderNames: ['cookie'],
    publicHeaderTree: security.publicHeaders,
    publicHeaderTreeSha256: sha256(
      `APC-APPLICATION-BROKER-PUBLIC-HEADER-TREE-V1\0${productJson(security.publicHeaders)}`,
    ),
    securityErasureCompared: true,
    securityMaterializationCompared: false,
    implicitTransportAuthorityCompared: false,
    rawAuthorityValuesIncluded: false,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function compileApplicationBrokerLifecycleOperationErasureReconciliation({
  coldCandidate,
  graph,
  lifecycle,
  phaseIndex,
  operationId,
  arguments: runtimeArguments = {},
  signer,
} = {}) {
  const checked = checkedLifecycleOperationInputs({
    coldCandidate,
    graph,
    lifecycle,
    phaseIndex,
    operationId,
    arguments: runtimeArguments,
    signer,
  });
  const security = lifecycleSecurityProjection(checked.program, checked.node);
  const request = materializeOperationGraphActionRequest(checked.graph, {
    nodeId: checked.node.id,
    arguments: runtimeArguments,
  });
  const target = new URL(request.url);
  const publicHeaderTreeSha256 = sha256(
    `APC-APPLICATION-BROKER-PUBLIC-HEADER-TREE-V1\0${productJson(security.publicHeaders)}`,
  );
  const ambientRecipe = normalizeApplicationSecurityMaterializationRecipe(
    security.intent.intents[0],
  );
  const authoritySlots = [{
    headerName: ambientRecipe.headerName,
    recipeSha256: sha256(productJson(ambientRecipe)),
  }];
  const erasedRequest = compileApplicationSecurityErasedRequestProfile({
    method: request.method,
    url: request.url,
    headers: request.headers,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
    authoritySlots,
    mode: 'public',
  });
  const erasureCore = {
    schema: 'apc-application-security-lifecycle-phase-erasure-proof.v1',
    status: 'authority_erasure_reconciled',
    coldCandidateSha256: checked.coldCandidate.candidateSha256,
    coldArtifactSetSha256: checked.coldCandidate.source.artifactSetSha256,
    adapterSha256: checked.coldCandidate.adapterSha256,
    protocolProgramSha256: checked.program.programSha256,
    operationProjectionSha256: checked.alias.operationProjectionSha256,
    operationId: checked.alias.operationId,
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.lifecycle.lifecycleDigest,
    phaseIndex: checked.phase.index,
    phaseRole: checked.phase.role,
    graphNodeId: checked.node.id,
    method: checked.node.method,
    targetOrigin: checked.graph.origin,
    urlTemplate: checked.node.urlTemplate,
    requestTemplateSha256:
      checked.program.requestSemantics.requestTemplate.templateSha256,
    securityIntentSha256: security.intent.intentSha256,
    ambientTransportProofSha256: security.ambientProof.proofSha256,
    fetchContractSha256: sha256(productJson(security.fetchContract)),
    credentialsMode: security.fetchContract.credentialsMode,
    invocationArgumentsSha256: sha256(productJson(runtimeArguments)),
    authorityHeaderNames: ['cookie'],
    authoritySlots,
    publicHeaderTree: security.publicHeaders,
    publicHeaderTreeSha256,
    targetUrlSha256: sha256(request.url),
    targetPath: target.pathname,
    queryPresent: target.search !== '',
    publicHeadersSha256: erasedRequest.publicHeadersSha256,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
    requestDigest: request.requestDigest,
    erasedRequestSha256: erasedRequest.erasedRequestSha256,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const erasureProof = validateLifecycleErasureProof({
    ...erasureCore,
    erasureProofSha256: lifecycleErasureDigest(erasureCore),
  });
  const projection = {
    candidateSha256: checked.coldCandidate.candidateSha256,
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.lifecycle.lifecycleDigest,
    phaseIndex: checked.phase.index,
    phaseRole: checked.phase.role,
    graphNodeId: checked.node.id,
    operationId: checked.alias.operationId,
    operationProjectionSha256: checked.alias.operationProjectionSha256,
    programSha256: checked.program.programSha256,
    graphRequestSha256: sha256(productJson({
      method: checked.node.method,
      urlTemplate: checked.node.urlTemplate,
      bindings: checked.node.bindings,
      request: checked.node.request,
    })),
  };
  const compilerLineage = signedLifecycleLineage({ erasureProof, projection, signer });
  const lineage = validateApplicationSecurityLifecyclePhaseLineage(
    compilerLineage,
    { trustedKeyIds: [signer.keyId] },
  );
  const complete = {
    ...checked,
    lineage,
    erasureProof,
  };
  const core = lifecycleReconciliationCore({ checked: complete, security });
  const artifact = {
    ...core,
    reconciliationSha256: sha256(
      `APC-APPLICATION-BROKER-OPERATION-ERASURE-RECONCILIATION-V2\0${productJson(core)}`,
    ),
  };
  return validateApplicationBrokerLifecycleOperationErasureReconciliation(
    artifact,
    {
      coldCandidate: checked.coldCandidate,
      graph: checked.graph,
      lifecycle: checked.lifecycle,
      trustedKeyIds: [signer.keyId],
    },
  );
}

export function validateApplicationBrokerLifecycleOperationErasureReconciliation(
  input,
  { coldCandidate, graph, lifecycle = null, trustedKeyIds } = {},
) {
  const value = clone(input);
  exactKeys(value, [
    'ambientTransportProofSha256', 'authority', 'authorityHeaderNames',
    'coldArtifactSetSha256', 'coldCandidateSha256', 'compilerLineage',
    'compilerLineageSha256', 'credentialsMode', 'erasureProof',
    'erasureProofSha256', 'family', 'fetchContractSha256', 'graphDigest',
    'graphNodeId', 'implicitTransportAuthorityCompared', 'lifecycleDigest',
    'lineageProjectionSha256', 'method', 'operationId',
    'operationProjectionSha256', 'phaseIndex', 'phaseRole', 'programSha256',
    'publicHeaderTree', 'publicHeaderTreeSha256', 'rawAuthorityValuesIncluded',
    'reconciliationSha256', 'requestTemplateSha256', 'schema',
    'securityErasureCompared', 'securityIntentSha256',
    'securityMaterializationCompared', 'status', 'targetRequests',
    'urlTemplate',
  ], 'lifecycle broker operation erasure reconciliation');
  const checked = checkedLifecycleOperationInputs({
    coldCandidate,
    graph,
    compilerLineage: value.compilerLineage,
    erasureProof: value.erasureProof,
    trustedKeyIds,
  });
  if (lifecycle !== null) {
    const checkedLifecycle = validateDeclaredPhaseLifecycle(checked.graph, lifecycle);
    const phase = checkedLifecycle.phases[value.phaseIndex];
    if (checkedLifecycle.lifecycleDigest !== value.lifecycleDigest
      || phase?.role !== value.phaseRole
      || phase?.effectNodeId !== value.graphNodeId) {
      throw new ApplicationBrokerOperationErasureError(
        'application_broker_lifecycle_lineage_detached',
        'lifecycle reconciliation differs from the declared phase topology',
      );
    }
  }
  const security = lifecycleSecurityProjection(checked.program, checked.node);
  const expectedCore = lifecycleReconciliationCore({ checked, security });
  const expectedSha256 = sha256(
    `APC-APPLICATION-BROKER-OPERATION-ERASURE-RECONCILIATION-V2\0${productJson(expectedCore)}`,
  );
  const { reconciliationSha256, ...core } = value;
  if (value.schema
      !== 'apc-application-broker-operation-erasure-reconciliation.v2'
    || value.status !== 'cold_operation_d1b_authority_erasure_reconciled'
    || value.family !== 'd1b_ambient_cookie_lifecycle_phase'
    || value.targetRequests !== 0
    || value.securityErasureCompared !== true
    || value.securityMaterializationCompared !== false
    || value.implicitTransportAuthorityCompared !== false
    || value.rawAuthorityValuesIncluded !== false
    || !sameJson(value.authority, authorityBoundary())
    || !sameJson(core, expectedCore)
    || reconciliationSha256 !== expectedSha256) {
    throw new ApplicationBrokerOperationErasureError(
      'application_broker_lifecycle_operation_reconciliation_invalid',
      'lifecycle broker operation reconciliation is stale or authoritative',
    );
  }
  return value;
}

export const applicationBrokerOperationErasureConstants = Object.freeze({
  family: 'd1b_ambient_cookie',
  schema: 'apc-application-broker-operation-erasure-reconciliation.v1',
  lifecycleFamily: 'd1b_ambient_cookie_lifecycle_phase',
  lifecycleSchema: 'apc-application-broker-operation-erasure-reconciliation.v2',
});
