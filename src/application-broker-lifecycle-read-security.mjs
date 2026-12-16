import { createHash } from 'node:crypto';

import {
  validateApplicationAmbientSessionTransportProof,
  validateApplicationFetchContract,
} from './application-ambient-session-transport.mjs';
import {
  validateApplicationHeaderSecurityIntent,
} from './application-header-security-intent.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowAdapterCandidate,
} from './client-flow-adapter-forge.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { validateOperationGraph } from './operation-graph.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const AUTHORITY_HEADER = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf).*)$/iu;
const PAYLOAD_TYPE =
  'application/vnd.apc.application-broker-lifecycle-read-security.v1+json';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationBrokerLifecycleReadSecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationBrokerLifecycleReadSecurityError';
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

function clone(value, field = 'lifecycle read security attestation') {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function reconciliationDigest(value) {
  const core = clone(value, 'lifecycle read security reconciliation');
  delete core.reconciliationSha256;
  return sha256(
    `APC-APPLICATION-BROKER-LIFECYCLE-READ-SECURITY-RECONCILIATION-V1\0${productJson(core)}`,
  );
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_shape_invalid',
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

function exactColdOperation(candidate, operationId) {
  const matches = candidate.protocolPrograms.flatMap(program => (
    program.aliases
      .filter(alias => alias.operationId === operationId)
      .map(alias => ({ alias, program }))
  ));
  if (matches.length !== 1) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_alias_not_exact_one',
      'authenticated lifecycle read requires one exact cold operation alias',
    );
  }
  return matches[0];
}

function publicHeaderProjection(program) {
  const headers = program.requestSemantics?.requestTemplate?.headers;
  if (headers?.kind !== 'object' || !Array.isArray(headers.fields)) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_headers_invalid',
      'authenticated lifecycle read requires one closed source header object',
    );
  }
  const fields = [];
  const seen = new Set();
  for (const field of headers.fields) {
    const name = String(field?.key ?? '').toLowerCase();
    if (!HEADER_NAME.test(name) || seen.has(name) || AUTHORITY_HEADER.test(name)
      || field.value?.kind !== 'literal'
      || typeof field.value.value !== 'string'
      || /[\r\n]/u.test(field.value.value)) {
      throw new ApplicationBrokerLifecycleReadSecurityError(
        'application_broker_lifecycle_read_security_public_header_invalid',
        'authenticated lifecycle read has an explicit, dynamic, or ambiguous authority header',
      );
    }
    seen.add(name);
    fields.push({ key: name, value: clone(field.value, `header ${name}`) });
  }
  fields.sort((left, right) => left.key.localeCompare(right.key));
  return { kind: 'object', fields };
}

function graphHeaderProjection(node) {
  if (!node?.request?.headers || typeof node.request.headers !== 'object'
    || Array.isArray(node.request.headers)) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_graph_headers_invalid',
      'authenticated lifecycle read graph headers are not one exact object',
    );
  }
  return {
    kind: 'object',
    fields: Object.entries(node.request.headers)
      .map(([key, value]) => ({ key: key.toLowerCase(), value: clone(value) }))
      .sort((left, right) => left.key.localeCompare(right.key)),
  };
}

function checkedTopology({
  coldCandidate: coldInput,
  graph: graphInput,
  lifecycle: lifecycleInput,
  phaseIndex,
  mappingKind,
  operationId,
}) {
  let coldCandidate;
  let graph;
  let lifecycle;
  try {
    coldCandidate = validateClientFlowAdapterCandidate(coldInput);
    graph = validateOperationGraph(graphInput);
    lifecycle = validateDeclaredPhaseLifecycle(graph, lifecycleInput);
  } catch (error) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      error.code ?? 'application_broker_lifecycle_read_security_input_invalid',
      `authenticated lifecycle read topology is invalid: ${error.message}`,
    );
  }
  const phase = lifecycle.phases[phaseIndex];
  const graphNodeId = mappingKind === 'guard'
    ? phase?.guard?.nodeId
    : mappingKind === 'readback' ? phase?.readbackNodeId : null;
  if (!phase || phase.index !== phaseIndex || graphNodeId === null
    || typeof operationId !== 'string' || operationId.length < 1) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_input_invalid',
      'authenticated lifecycle read requires one exact guard or readback mapping',
    );
  }
  const { alias, program } = exactColdOperation(coldCandidate, operationId);
  const node = graph.nodes.find(item => item.id === graphNodeId);
  if (!node || node.effect?.class !== 'read' || program.effectClass !== 'read'
    || !['GET', 'HEAD'].includes(node.method)
    || node.method !== program.requestSemantics.method
    || node.urlTemplate !== program.requestSemantics.urlTemplate) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_operation_detached',
      'cold read does not exactly identify the declared lifecycle read node',
    );
  }
  return {
    coldCandidate,
    graph,
    lifecycle,
    phase,
    mappingKind,
    node,
    alias,
    program,
  };
}

function securityProjection(program, node, alias) {
  const semantics = program.requestSemantics;
  let intent;
  let fetchContract;
  let ambientProof;
  try {
    intent = validateApplicationHeaderSecurityIntent(
      semantics.headerSecurityIntent,
    );
    fetchContract = validateApplicationFetchContract(
      semantics.fetchContract,
      { method: semantics.method },
    );
    ambientProof = validateApplicationAmbientSessionTransportProof(
      semantics.ambientSessionTransportProof,
      { operation: {
        method: semantics.method,
        urlTemplate: semantics.urlTemplate,
        requestTemplate: semantics.requestTemplate,
        destinationProof: {
          ...program.destinationProof,
          status: 'proved',
        },
      } },
    );
  } catch (error) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      error.code ?? 'application_broker_lifecycle_read_security_source_invalid',
      `authenticated lifecycle read source security is invalid: ${error.message}`,
    );
  }
  const ambientIntents = intent.intents.filter(item => (
    item.kind === 'ambient_session_cookie_transport'
  ));
  if (intent.schema !== 'apc-application-header-security-intent.v2'
    || intent.artifactMode !== 'session-bound'
    || intent.intents.length !== 1 || ambientIntents.length !== 1
    || ambientIntents[0].headerName !== 'cookie'
    || semantics.securityMode !== 'opaque-session'
    || !['same-origin', 'include'].includes(fetchContract.credentialsMode)
    || ambientIntents[0].credentialsMode !== fetchContract.credentialsMode
    || ambientIntents[0].transportProofSha256 !== ambientProof.proofSha256
    || ambientProof.fetchContract.credentialsMode !== fetchContract.credentialsMode
    || intent.operationId !== alias.operationId
    || intent.requestTemplateSha256 !== semantics.requestTemplate.templateSha256) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_source_detached',
      'authenticated lifecycle read intent, Fetch contract, and ambient transport differ',
    );
  }
  const publicHeaderTree = publicHeaderProjection(program);
  if (!sameJson(publicHeaderTree, graphHeaderProjection(node))) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_graph_header_mismatch',
      'authenticated lifecycle read public headers differ from the declared graph',
    );
  }
  return { intent, fetchContract, ambientProof, publicHeaderTree };
}

function reconciliationCore({ checked, security, argumentDigest }) {
  const graphRequest = {
    nodeId: checked.node.id,
    method: checked.node.method,
    urlTemplate: checked.node.urlTemplate,
    bindings: checked.node.bindings,
    request: checked.node.request,
    destinationProof: checked.node.destinationProof,
  };
  const lineageCore = {
    candidateSha256: checked.coldCandidate.candidateSha256,
    artifactSetSha256: checked.coldCandidate.source.artifactSetSha256,
    operationProjectionSha256: checked.alias.operationProjectionSha256,
    programSha256: checked.program.programSha256,
    graphRequest,
  };
  const erasureCore = {
    schema: 'apc-application-broker-lifecycle-read-security-erasure.v1',
    coldCandidateSha256: checked.coldCandidate.candidateSha256,
    coldArtifactSetSha256:
      checked.coldCandidate.source.artifactSetSha256,
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.lifecycle.lifecycleDigest,
    phaseIndex: checked.phase.index,
    phaseRole: checked.phase.role,
    mappingKind: checked.mappingKind,
    graphNodeId: checked.node.id,
    operationId: checked.alias.operationId,
    operationProjectionSha256:
      checked.alias.operationProjectionSha256,
    programSha256: checked.program.programSha256,
    argumentDigest,
    method: checked.program.requestSemantics.method,
    urlTemplate: checked.program.requestSemantics.urlTemplate,
    requestTemplateSha256:
      checked.program.requestSemantics.requestTemplate.templateSha256,
    graphRequestProjectionSha256: sha256(
      `APC-APPLICATION-BROKER-LIFECYCLE-READ-GRAPH-REQUEST-V1\0${productJson(graphRequest)}`,
    ),
    securityIntentSha256: security.intent.intentSha256,
    ambientTransportProofSha256: security.ambientProof.proofSha256,
    fetchContractSha256: sha256(productJson(security.fetchContract)),
    credentialsMode: security.fetchContract.credentialsMode,
    authorityHeaderNames: ['cookie'],
    publicHeaderTree: security.publicHeaderTree,
    publicHeaderTreeSha256: sha256(
      `APC-APPLICATION-BROKER-PUBLIC-HEADER-TREE-V1\0${productJson(security.publicHeaderTree)}`,
    ),
    responseValuesIncluded: false,
    rawAuthorityValuesIncluded: false,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const erasureProofSha256 = sha256(
    `APC-APPLICATION-BROKER-LIFECYCLE-READ-SECURITY-ERASURE-V1\0${productJson(erasureCore)}`,
  );
  const core = {
    ...erasureCore,
    schema: 'apc-application-broker-lifecycle-read-security-reconciliation.v1',
    status: 'cold_read_ambient_authority_erasure_reconciled',
    family: 'd1r_ambient_cookie_lifecycle_read',
    erasureProofSha256,
    compilerLineageSha256: sha256(
      `APC-APPLICATION-BROKER-LIFECYCLE-READ-LINEAGE-V1\0${productJson(lineageCore)}`,
    ),
    securityErasureCompared: true,
    securityMaterializationCompared: false,
    implicitTransportAuthorityCompared: false,
  };
  return {
    ...core,
    reconciliationSha256: sha256(
      `APC-APPLICATION-BROKER-LIFECYCLE-READ-SECURITY-RECONCILIATION-V1\0${productJson(core)}`,
    ),
  };
}

function validateReconciliationShape(value) {
  exactKeys(value, [
    'ambientTransportProofSha256', 'argumentDigest', 'authority',
    'authorityHeaderNames', 'coldArtifactSetSha256', 'coldCandidateSha256',
    'compilerLineageSha256', 'credentialsMode', 'erasureProofSha256',
    'family', 'fetchContractSha256', 'graphDigest', 'graphNodeId',
    'graphRequestProjectionSha256', 'implicitTransportAuthorityCompared',
    'lifecycleDigest', 'mappingKind', 'method', 'operationId',
    'operationProjectionSha256', 'phaseIndex', 'phaseRole', 'programSha256',
    'publicHeaderTree', 'publicHeaderTreeSha256', 'rawAuthorityValuesIncluded',
    'reconciliationSha256', 'requestTemplateSha256', 'responseValuesIncluded', 'schema',
    'securityErasureCompared', 'securityIntentSha256',
    'securityMaterializationCompared', 'status', 'targetRequests',
    'urlTemplate',
  ], 'lifecycle read security reconciliation');
  if (value.schema
      !== 'apc-application-broker-lifecycle-read-security-reconciliation.v1'
    || value.status !== 'cold_read_ambient_authority_erasure_reconciled'
    || value.family !== 'd1r_ambient_cookie_lifecycle_read'
    || !['guard', 'readback'].includes(value.mappingKind)
    || !['GET', 'HEAD'].includes(value.method)
    || !['same-origin', 'include'].includes(value.credentialsMode)
    || !sameJson(value.authorityHeaderNames, ['cookie'])
    || !Number.isInteger(value.phaseIndex) || value.phaseIndex < 0
    || typeof value.phaseRole !== 'string' || value.phaseRole.length < 1
    || typeof value.graphNodeId !== 'string' || value.graphNodeId.length < 1
    || typeof value.operationId !== 'string' || value.operationId.length < 1
    || typeof value.urlTemplate !== 'string' || value.urlTemplate.length < 1
    || [
      value.ambientTransportProofSha256, value.argumentDigest,
      value.coldArtifactSetSha256, value.coldCandidateSha256,
      value.compilerLineageSha256, value.erasureProofSha256,
      value.fetchContractSha256, value.graphDigest,
      value.graphRequestProjectionSha256, value.lifecycleDigest,
      value.operationProjectionSha256, value.programSha256,
      value.publicHeaderTreeSha256, value.requestTemplateSha256,
      value.reconciliationSha256, value.securityIntentSha256,
    ].some(digest => !SHA256_HEX.test(digest ?? ''))
    || value.publicHeaderTreeSha256 !== sha256(
      `APC-APPLICATION-BROKER-PUBLIC-HEADER-TREE-V1\0${productJson(value.publicHeaderTree)}`,
    )
    || value.reconciliationSha256 !== reconciliationDigest(value)
    || value.responseValuesIncluded !== false
    || value.rawAuthorityValuesIncluded !== false
    || value.securityErasureCompared !== true
    || value.securityMaterializationCompared !== false
    || value.implicitTransportAuthorityCompared !== false
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_invalid',
      'authenticated lifecycle read reconciliation is malformed or authoritative',
    );
  }
  return value;
}

function statement({ reconciliation, createdAtMs, expiresAtMs }) {
  return {
    schema: 'apc-application-broker-lifecycle-read-security-statement.v1',
    status: 'signed_authenticated_lifecycle_read_security',
    reconciliation,
    reconciliationSha256: reconciliation.reconciliationSha256,
    createdAtMs,
    expiresAtMs,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function compileApplicationBrokerLifecycleReadSecurityAttestation({
  coldCandidate,
  graph,
  lifecycle,
  phaseIndex,
  mappingKind,
  operationId,
  argumentDigest,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs = createdAtMs + 15 * 60_000,
} = {}) {
  const checked = checkedTopology({
    coldCandidate,
    graph,
    lifecycle,
    phaseIndex,
    mappingKind,
    operationId,
  });
  if (!SHA256_HEX.test(argumentDigest ?? '') || !signer?.keyId
    || !Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_lifetime_invalid',
      'authenticated lifecycle read argument, signer, or lifetime is invalid',
    );
  }
  const security = securityProjection(checked.program, checked.node, checked.alias);
  const reconciliation = reconciliationCore({
    checked,
    security,
    argumentDigest,
  });
  const value = statement({ reconciliation, createdAtMs, expiresAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value,
    signer,
  });
  const artifact = {
    schema: 'apc-application-broker-lifecycle-read-security-attestation.v1',
    status: value.status,
    candidateSha256: checked.coldCandidate.candidateSha256,
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.lifecycle.lifecycleDigest,
    phaseIndex: checked.phase.index,
    mappingKind: checked.mappingKind,
    graphNodeId: checked.node.id,
    operationProjectionSha256: checked.alias.operationProjectionSha256,
    envelope,
    attestationSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  return validateApplicationBrokerLifecycleReadSecurityAttestation(artifact, {
    coldCandidate: checked.coldCandidate,
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    argumentDigest,
    trustedKeyIds: [signer.keyId],
    nowMs: createdAtMs,
  }).artifact;
}

export function validateApplicationBrokerLifecycleReadSecurityAttestation(input, {
  coldCandidate = null,
  graph = null,
  lifecycle = null,
  argumentDigest = null,
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const artifact = clone(input);
  exactKeys(artifact, [
    'attestationSha256', 'authority', 'candidateSha256', 'envelope',
    'graphDigest', 'graphNodeId', 'lifecycleDigest', 'mappingKind',
    'operationProjectionSha256', 'phaseIndex', 'schema', 'status',
    'targetRequests',
  ], 'lifecycle read security attestation');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: artifact.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 32 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      error.code ?? 'application_broker_lifecycle_read_security_signature_invalid',
      `authenticated lifecycle read signature is invalid: ${error.message}`,
    );
  }
  const value = verified.value;
  exactKeys(value, [
    'authority', 'createdAtMs', 'expiresAtMs', 'reconciliation',
    'reconciliationSha256', 'schema', 'status', 'targetRequests',
  ], 'lifecycle read security statement');
  const reconciliation = validateReconciliationShape(value.reconciliation);
  const expectedStatement = statement({
    reconciliation,
    createdAtMs: value.createdAtMs,
    expiresAtMs: value.expiresAtMs,
  });
  if (artifact.schema
      !== 'apc-application-broker-lifecycle-read-security-attestation.v1'
    || artifact.status !== 'signed_authenticated_lifecycle_read_security'
    || value.schema
      !== 'apc-application-broker-lifecycle-read-security-statement.v1'
    || value.status !== artifact.status
    || artifact.candidateSha256 !== reconciliation.coldCandidateSha256
    || artifact.graphDigest !== reconciliation.graphDigest
    || artifact.lifecycleDigest !== reconciliation.lifecycleDigest
    || artifact.phaseIndex !== reconciliation.phaseIndex
    || artifact.mappingKind !== reconciliation.mappingKind
    || artifact.graphNodeId !== reconciliation.graphNodeId
    || artifact.operationProjectionSha256
      !== reconciliation.operationProjectionSha256
    || artifact.attestationSha256 !== verified.payloadSha256
    || artifact.targetRequests !== 0 || value.targetRequests !== 0
    || !sameJson(artifact.authority, authorityBoundary())
    || !sameJson(value.authority, authorityBoundary())
    || !Number.isSafeInteger(value.createdAtMs) || value.createdAtMs < 0
    || !Number.isSafeInteger(value.expiresAtMs)
    || value.expiresAtMs <= value.createdAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < value.createdAtMs
    || (!allowExpired && nowMs > value.expiresAtMs)
    || !sameJson(value, expectedStatement)) {
    throw new ApplicationBrokerLifecycleReadSecurityError(
      'application_broker_lifecycle_read_security_invalid',
      'authenticated lifecycle read attestation is stale, detached, expired, or authoritative',
    );
  }
  if (coldCandidate !== null || graph !== null || lifecycle !== null) {
    if (coldCandidate === null || graph === null || lifecycle === null
      || !SHA256_HEX.test(argumentDigest ?? '')) {
      throw new ApplicationBrokerLifecycleReadSecurityError(
        'application_broker_lifecycle_read_security_revalidation_invalid',
        'full authenticated lifecycle read revalidation inputs are incomplete',
      );
    }
    const checked = checkedTopology({
      coldCandidate,
      graph,
      lifecycle,
      phaseIndex: reconciliation.phaseIndex,
      mappingKind: reconciliation.mappingKind,
      operationId: reconciliation.operationId,
    });
    const security = securityProjection(checked.program, checked.node, checked.alias);
    const expectedReconciliation = reconciliationCore({
      checked,
      security,
      argumentDigest,
    });
    if (!sameJson(reconciliation, expectedReconciliation)) {
      throw new ApplicationBrokerLifecycleReadSecurityError(
        'application_broker_lifecycle_read_security_current_mismatch',
        'authenticated lifecycle read differs from current source, topology, or arguments',
      );
    }
  }
  return {
    artifact,
    statement: value,
    reconciliation,
    signerKeyId: verified.keyId,
  };
}

export const applicationBrokerLifecycleReadSecurityConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  schema: 'apc-application-broker-lifecycle-read-security-attestation.v1',
});
