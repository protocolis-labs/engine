import { createHash } from 'node:crypto';

import { validateApplicationActionPreflight } from './application-action-launch.mjs';
import { validateApplicationActionSessionBinding } from './application-action-broker-session.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import { validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import {
  validateApplicationHypothesisLowering,
} from './application-hypothesis-lowering.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';
import { validateApplicationUrlBindings } from './application-url-bindings.mjs';
import {
  normalizeApplicationSecurityMaterializationRecipe,
  validateApplicationSecurityBindingReceipt,
  validateApplicationSecurityPreflight,
} from './application-security-materialization.mjs';
import {
  validateApplicationSecurityMaterialSetAttestation,
} from './application-security-lease.mjs';
import {
  compileApplicationSecurityErasedRequestProfile,
  applicationSecurityRequestProfileConstants,
  isApplicationD1aPublicHeaderName,
} from './application-security-request-profile.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';
import {
  compileClientFlowApplicationPreflightLineage,
  validateClientFlowApplicationPreflightLineageProjection,
} from './client-flow-evidence-bridge.mjs';
import {
  destinationTransportWitnessSha256,
  validateDestinationTransportWitness,
} from './destination-fault-adapter.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { materializeOperationGraphActionRequest } from './operation-graph-action-lowering.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const PAYLOAD_TYPE =
  'application/vnd.apc.application-security-split-materialization-join.v1+json';
const D1B_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-split-materialization-join.v2+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/application-security-split-materialization-join/v1';
const D1B_PREDICATE_TYPE =
  'https://apc.local/attestation/application-security-split-materialization-join/v2';
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const JOB_ATTESTATION_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-job-attestation.v1+json';
const D1B_JOB_ATTESTATION_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-job-attestation.v2+json';
const COMPILER_LINEAGE_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-compiler-lineage.v1+json';
const D1B_COMPILER_LINEAGE_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-compiler-lineage.v2+json';
const sha256 = value => createHash('sha256').update(value).digest('hex');
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class ApplicationSecuritySplitJoinError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecuritySplitJoinError';
    this.code = code;
  }
}

function clone(value) {
  return JSON.parse(canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  }));
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    liveShadowAuthority: false,
    realOriginQualificationAuthority: false,
  };
}

function recipeSlots(intent) {
  const checked = validateApplicationHeaderSecurityIntent(intent);
  if (checked.intents.some(item => item.kind === 'optional_authorization')) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_optional_authority_refused',
      'D1a refuses optional authority because it cannot describe one exact private request',
    );
  }
  const slots = checked.intents.map((item) => {
    let recipe;
    try {
      recipe = normalizeApplicationSecurityMaterializationRecipe(item);
    } catch (error) {
      throw new ApplicationSecuritySplitJoinError(
        'application_security_recipe_unsupported',
        `D1a security recipe is unsupported: ${error.message}`,
      );
    }
    return {
      headerName: recipe.headerName,
      recipeSha256: sha256(canonicalJson(recipe)),
    };
  }).sort((left, right) => compareAscii(left.headerName, right.headerName));
  if (slots.length < 1 || new Set(slots.map(slot => slot.headerName)).size !== slots.length
    || slots.some(slot => slot.headerName === 'proxy-authorization')
    || slots.some(slot => slot.headerName === 'cookie'
      && !checked.intents.some(item => item.kind === 'ambient_session_cookie_transport'
        && item.headerName === 'cookie'))) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_recipe_ambiguous',
      'D1a security recipes collide or claim ambient/proxy authority',
    );
  }
  return { intent: checked, slots };
}

function sourceHeaders(candidate, slots) {
  const source = candidate.template?.request?.headers;
  if (source?.kind !== 'object' || !Array.isArray(source.fields)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_source_headers_invalid',
      'D1a requires one closed shipped-source header object',
    );
  }
  const slotNames = new Set(slots.map(slot => slot.headerName));
  const seen = new Set();
  const publicHeaders = {};
  for (const field of source.fields) {
    const name = String(field?.key ?? '').toLowerCase();
    if (!HEADER_NAME.test(name) || seen.has(name)) {
      throw new ApplicationSecuritySplitJoinError(
        'application_security_source_header_collision',
        'shipped-source header names are invalid or collide case-insensitively',
      );
    }
    seen.add(name);
    if (slotNames.has(name)) {
      if (name === 'cookie' && candidate.template.headerSecurityIntent.intents
        .some(item => item.kind === 'ambient_session_cookie_transport')) {
        throw new ApplicationSecuritySplitJoinError(
          'application_security_explicit_cookie_header_refused',
          'ambient Cookie transport must be synthesized only by the authenticated session jar',
        );
      }
      continue;
    }
    if (applicationSecurityRequestProfileConstants.authorityHeaderPattern.test(name)) {
      throw new ApplicationSecuritySplitJoinError(
        'application_security_unclaimed_authority_header',
        'shipped source contains an authority-looking header without one exact recipe',
      );
    }
    if (!isApplicationD1aPublicHeaderName(name)) {
      throw new ApplicationSecuritySplitJoinError(
        'application_security_public_header_unclassified',
        'shipped source header lacks an explicit D1a public semantic classification',
      );
    }
    if (field.value?.kind !== 'literal' || typeof field.value.value !== 'string') {
      throw new ApplicationSecuritySplitJoinError(
        'application_security_public_header_value_unproved',
        'D1a public headers require exact shipped literal-string provenance',
      );
    }
    publicHeaders[name] = clone(field.value);
  }
  return { publicHeaders, sourceHeaderNames: seen };
}

function synthesizedSlotProved(candidate, slot, sourceHeaderNames) {
  if (sourceHeaderNames.has(slot.headerName)) return true;
  const intent = candidate.template.headerSecurityIntent.intents
    .find(item => String(item.headerName).toLowerCase() === slot.headerName);
  if (!intent) return false;
  if (intent.kind === 'ambient_session_cookie_transport') {
    const proof = candidate.template.ambientSessionTransportProof;
    return slot.headerName === 'cookie'
      && proof?.kind === 'ambient_session_cookie_transport'
      && proof.proofSha256 === intent.transportProofSha256
      && proof.targetOrigin === candidate.template.headerSecurityIntent.targetOrigin
      && proof.method === candidate.template.method
      && proof.requestTemplateSha256 === candidate.requestTemplateSha256;
  }
  if (candidate.template.headerFlowProof?.intents?.some((item) => {
    try {
      const recipe = normalizeApplicationSecurityMaterializationRecipe(item);
      return recipe.headerName === slot.headerName
        && sha256(canonicalJson(recipe)) === slot.recipeSha256;
    } catch {
      return false;
    }
  })) return true;
  return intent.sourceIdentity?.startsWith('publisher-sdk:') === true
    && candidate.graphSource?.publisherTransportProof?.authorizationMaterializer
      ?.status === 'structurally_closed'
    && slot.headerName === 'authorization';
}

function normalizedD1aUrlBindings(urlTemplate, bindings = []) {
  let normalized;
  try {
    normalized = validateApplicationUrlBindings(urlTemplate, bindings);
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_url_binding_invalid',
      `D1a URL binding evidence is invalid: ${error.message}`,
    );
  }
  if (normalized.some(binding => binding.kind !== 'uri-component-argument')) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_url_binding_unsupported',
      'D1a supports only exact URI-component argument URL bindings',
    );
  }
  return [...normalized].sort((left, right) => compareAscii(
    left.placeholder,
    right.placeholder,
  ));
}

function expectedGraphUrlBindings(candidate) {
  const explicit = new Map(normalizedD1aUrlBindings(
    candidate.template.urlTemplate,
    candidate.template.urlBindings ?? [],
  ).map(binding => [binding.placeholder, binding]));
  const placeholders = [...new Set([
    ...candidate.template.urlTemplate.matchAll(/\{([^}]+)\}/gu),
  ].map(match => match[1]))].sort(compareAscii);
  return placeholders.map((placeholder) => {
    const argumentName = explicit.get(placeholder)?.argumentName ?? placeholder;
    return {
      placeholder,
      value: {
        kind: 'encode',
        codec: 'uri_component',
        input: { kind: 'argument', name: argumentName },
      },
    };
  });
}

function exactColdOperation(coldCandidate, candidate) {
  const matches = coldCandidate.protocolPrograms.flatMap(program => program.aliases
    .filter(alias => alias.operationId === candidate.operationId)
    .map(alias => ({ alias, program })));
  if (matches.length !== 1) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_cold_operation_ambiguous',
      'D1a requires exactly one cold protocol alias for the selected operation',
    );
  }
  const { alias, program } = matches[0];
  const semantics = program.requestSemantics;
  const requestTemplate = semantics?.requestTemplate;
  const { templateSha256: requestTemplateSha256, ...requestWithoutDigest } = requestTemplate ?? {};
  const coldUrlBindings = normalizedD1aUrlBindings(
    semantics?.urlTemplate,
    semantics?.urlBindings ?? [],
  );
  const candidateUrlBindings = normalizedD1aUrlBindings(
    candidate.template.urlTemplate,
    candidate.template.urlBindings ?? [],
  );
  if (semantics?.method !== candidate.template.method
    || semantics?.urlTemplate !== candidate.template.urlTemplate
    || !sameJson(coldUrlBindings, candidateUrlBindings)
    || requestTemplateSha256 !== candidate.requestTemplateSha256
    || !sameJson(requestWithoutDigest, candidate.template.request)
    || !sameJson(semantics.headerFlowProof ?? null, candidate.template.headerFlowProof)
    || !sameJson(semantics.fetchContract ?? null, candidate.template.fetchContract ?? null)
    || !sameJson(
      semantics.ambientSessionTransportProof ?? null,
      candidate.template.ambientSessionTransportProof ?? null,
    )
    || !sameJson(semantics.headerSecurityIntent ?? null, candidate.template.headerSecurityIntent)
    || semantics.securityMode !== candidate.template.securityMode) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_cold_hypothesis_mismatch',
      'cold protocol semantics and selected application hypothesis differ',
    );
  }
  return { alias, program };
}

export function compileApplicationSecurityErasureProof({
  coldCandidate: coldInput,
  hypothesisSet: hypothesisInput,
  candidateId,
  lowering: loweringInput,
  nodeId,
  arguments: runtimeArguments = {},
  operationRelationshipSet = null,
  trustedIdempotencyKeyIds = null,
  nowMs = Date.now(),
} = {}) {
  const coldCandidate = validateClientFlowAdapterCandidate(coldInput);
  const hypothesisSet = validateApplicationProtocolHypothesisSet(hypothesisInput);
  const lowering = validateApplicationHypothesisLowering(loweringInput, {
    hypothesisSet,
    operationRelationshipSet,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  const candidate = hypothesisSet.candidates.find(item => item.id === candidateId);
  if (!candidate || candidate.selected !== true || lowering.status !== 'lowered'
    || lowering.candidateId !== candidate.id || coldCandidate.source.artifactSetSha256
      !== hypothesisSet.artifactSetSha256 || typeof nodeId !== 'string') {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_erasure_binding_invalid',
      'D1a source, hypothesis, lowering, or graph node is detached',
    );
  }
  const security = recipeSlots(candidate.template.headerSecurityIntent);
  const d1aBearer = security.intent.artifactMode === 'bearer'
    && security.slots.filter(slot => slot.headerName === 'authorization').length === 1
    && security.intent.intents.every(item => item.kind !== 'ambient_session_cookie_transport')
    && security.intent.intents.every(item => item.kind !== 'session_cookie_echo')
    && candidate.template.securityMode === 'bearer';
  const ambientIntents = security.intent.intents
    .filter(item => item.kind === 'ambient_session_cookie_transport');
  let fetchContract = null;
  if (candidate.template.fetchContract !== undefined
    && candidate.template.fetchContract !== null) {
    try {
      fetchContract = validateApplicationFetchContract(candidate.template.fetchContract, {
        method: candidate.template.method,
      });
    } catch (error) {
      throw new ApplicationSecuritySplitJoinError(
        'application_security_fetch_contract_invalid',
        `D1 shipped-source Fetch contract is invalid: ${error.message}`,
      );
    }
  }
  const d1bCookie = security.intent.artifactMode === 'session-bound'
    && ambientIntents.length === 1
    && security.slots.filter(slot => slot.headerName === 'cookie').length === 1
    && security.intent.intents.every(item => item.kind !== 'broker_bearer')
    && candidate.template.securityMode === 'opaque-session'
    && candidate.template.ambientSessionTransportProof?.proofSha256
      === ambientIntents[0].transportProofSha256
    && fetchContract !== null
    && sameJson(
      fetchContract,
      candidate.template.ambientSessionTransportProof?.fetchContract,
    )
    && fetchContract.credentialsMode === ambientIntents[0].credentialsMode;
  if (!(d1aBearer || d1bCookie)
    || security.intent.operationId !== candidate.operationId
    || security.intent.method !== candidate.template.method
    || security.intent.targetOrigin !== candidate.graphSource.destinationProof.targetOrigin
    || security.intent.requestTemplateSha256 !== candidate.requestTemplateSha256
    || security.intent.frameworkHeaderFlowProofSha256
      !== (candidate.template.headerFlowProof?.proofSha256 ?? null)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_d1a_mode_refused',
      'D1 requires either one exact Bearer intent or one shipped-source-proved ambient-cookie session',
    );
  }
  const source = sourceHeaders(candidate, security.slots);
  if (security.slots.some(slot => !synthesizedSlotProved(
    candidate,
    slot,
    source.sourceHeaderNames,
  ))) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_synthesized_header_unproved',
      'broker-owned header absent from the request template lacks exact framework or publisher proof',
    );
  }
  const cold = exactColdOperation(coldCandidate, candidate);
  const node = lowering.graph.nodes.find(item => item.id === nodeId);
  const graphUrlBindings = expectedGraphUrlBindings(candidate);
  const graphBodyEncoding = node?.request.body === null
    ? null : node?.request.bodyEncoding ?? 'json';
  if (!node || node.method !== candidate.template.method
    || node.urlTemplate !== candidate.template.urlTemplate
    || lowering.graph.origin !== security.intent.targetOrigin
    || !sameJson(node.bindings, graphUrlBindings)
    || !sameJson(node.request.headers, source.publicHeaders)
    || !sameJson(node.request.body, candidate.template.request.body)
    || graphBodyEncoding !== candidate.template.request.bodyEncoding) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_erased_graph_mismatch',
      'authority-erased graph request differs from its shipped-source operation',
    );
  }
  const request = materializeOperationGraphActionRequest(lowering.graph, {
    nodeId,
    arguments: runtimeArguments,
  });
  const profile = compileApplicationSecurityErasedRequestProfile({
    method: request.method,
    url: request.url,
    headers: request.headers,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
    authoritySlots: security.slots,
    mode: 'public',
  });
  const target = new URL(request.url);
  const erasedTemplate = {
    schema: d1bCookie
      ? 'apc-application-security-erased-request-template.v2'
      : 'apc-application-security-erased-request-template.v1',
    method: node.method,
    urlTemplate: node.urlTemplate,
    bindings: node.bindings,
    headers: node.request.headers,
    body: node.request.body,
    bodyEncoding: graphBodyEncoding,
    authoritySlots: security.slots,
    ...(d1bCookie ? { fetchContract } : {}),
  };
  const core = {
    schema: d1bCookie
      ? 'apc-application-security-erasure-proof.v2'
      : 'apc-application-security-erasure-proof.v1',
    status: 'authority_erasure_reconciled',
    ...(d1bCookie ? {
      securityTransportMode: 'ambient_cookie',
      ambientTransportProofSha256:
        candidate.template.ambientSessionTransportProof.proofSha256,
      credentialsMode: fetchContract.credentialsMode,
      fetchContractSha256: sha256(canonicalJson(fetchContract)),
    } : {}),
    coldCandidateSha256: coldCandidate.candidateSha256,
    coldArtifactSetSha256: coldCandidate.source.artifactSetSha256,
    protocolProgramSha256: cold.program.programSha256,
    operationProjectionSha256: cold.alias.operationProjectionSha256,
    hypothesisSetSha256: hypothesisSet.hypothesisSetSha256,
    candidateId: candidate.id,
    hypothesisSha256: candidate.hypothesisSha256,
    operationId: candidate.operationId,
    requestTemplateSha256: candidate.requestTemplateSha256,
    intentSha256: security.intent.intentSha256,
    method: node.method,
    targetOrigin: lowering.graph.origin,
    graphDigest: lowering.graph.graphDigest,
    settlementDigest: lowering.settlement?.settlementDigest ?? null,
    nodeId,
    invocationArgumentsSha256: sha256(canonicalJson(runtimeArguments)),
    authorityHeaderNames: security.slots.map(slot => slot.headerName),
    authoritySlots: security.slots,
    erasedRequestTemplateSha256: sha256(canonicalJson(erasedTemplate)),
    targetUrlSha256: profile.targetUrlSha256,
    targetPath: target.pathname,
    queryPresent: target.search !== '',
    publicHeadersSha256: profile.publicHeadersSha256,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
    requestDigest: request.requestDigest,
    erasedRequestSha256: profile.erasedRequestSha256,
    unclaimedAuthorityHeadersRefused: true,
    authorityValuesPresent: false,
    targetRequests: 0,
    materializationAuthority: false,
    dispatchAuthority: false,
  };
  return { ...core, erasureProofSha256: sha256(canonicalJson(core)) };
}

export function compileApplicationSecurityCompilerLineage({
  coldCandidate,
  artifacts,
  result,
  seed = null,
  applicationPackage,
  signer,
  trustedIdempotencyKeyIds = [signer?.keyId].filter(Boolean),
  nowMs = Date.now(),
} = {}) {
  const lineageProjection = compileClientFlowApplicationPreflightLineage({
    coldCandidate,
    artifacts,
    result,
    seed,
    applicationPackage,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  const packaged = clone(applicationPackage);
  const lowering = packaged.application?.lowering;
  const erasureProof = compileApplicationSecurityErasureProof({
    coldCandidate,
    hypothesisSet: packaged.application?.hypothesisSet,
    candidateId: lowering?.candidateId,
    lowering,
    nodeId: lowering?.settlement?.effectNodeId,
    arguments: packaged.invocation?.arguments,
    operationRelationshipSet: packaged.application?.operationRelationshipSet,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  const effectMapping = lineageProjection.mappings.find(mapping => mapping.role === 'effect');
  if (!effectMapping
    || effectMapping.hypothesisCandidateId !== erasureProof.candidateId
    || effectMapping.hypothesisSha256 !== erasureProof.hypothesisSha256
    || effectMapping.graphNodeId !== erasureProof.nodeId
    || effectMapping.operationId !== erasureProof.operationId
    || effectMapping.operationProjectionSha256 !== erasureProof.operationProjectionSha256
    || effectMapping.programSha256 !== erasureProof.protocolProgramSha256
    || lineageProjection.application.graphDigest !== erasureProof.graphDigest
    || lineageProjection.application.settlementDigest !== erasureProof.settlementDigest
    || lineageProjection.invocation.argumentDigest !== erasureProof.invocationArgumentsSha256
    || lineageProjection.cold.candidateSha256 !== erasureProof.coldCandidateSha256
    || lineageProjection.cold.artifactSetSha256 !== erasureProof.coldArtifactSetSha256) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_compiler_lineage_mismatch',
      'green cold replay, package lineage, and D1 erasure proof do not describe one effect',
    );
  }
  const d1b = erasureProof.schema === 'apc-application-security-erasure-proof.v2';
  const core = {
    schema: d1b
      ? 'apc-application-security-compiler-lineage.v2'
      : 'apc-application-security-compiler-lineage.v1',
    status: 'cold_oracle_package_bound',
    ...(d1b ? {
      securityTransportMode: erasureProof.securityTransportMode,
      ambientTransportProofSha256: erasureProof.ambientTransportProofSha256,
      credentialsMode: erasureProof.credentialsMode,
      fetchContractSha256: erasureProof.fetchContractSha256,
    } : {}),
    lineageProjection,
    erasureProofSha256: erasureProof.erasureProofSha256,
    fullColdOracleEquivalent: true,
    replayedBeforeBrokerPreflight: true,
    rawSourceIncluded: false,
    rawPrivateValuesIncluded: false,
    targetRequests: 0,
    dispatchAuthority: false,
  };
  const artifact = {
    schema: d1b
      ? 'apc-application-security-compiler-lineage-envelope.v2'
      : 'apc-application-security-compiler-lineage-envelope.v1',
    status: 'cold_oracle_package_bound',
    envelope: signCanonicalJsonDsse({
      payloadType: d1b
        ? D1B_COMPILER_LINEAGE_PAYLOAD_TYPE
        : COMPILER_LINEAGE_PAYLOAD_TYPE,
      value: core,
      signer,
    }),
    compilerLineageSha256: sha256(canonicalJson(core)),
    targetRequests: 0,
    dispatchAuthority: false,
  };
  return { artifact, erasureProof };
}

export function validateApplicationSecurityErasureProof(input) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_erasure_invalid',
      `D1a erasure proof is not bounded JSON: ${error.message}`,
    );
  }
  const d1a = value?.schema === 'apc-application-security-erasure-proof.v1';
  const d1b = value?.schema === 'apc-application-security-erasure-proof.v2';
  if (d1a && [
    'ambientTransportProofSha256', 'credentialsMode', 'fetchContractSha256',
    'securityTransportMode',
  ].some(field => Object.hasOwn(value, field))) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_erasure_invalid',
      'D1a erasure proof cannot retain D1b transport fields',
    );
  }
  exactKeys(value, [
    'authorityHeaderNames', 'authoritySlots', 'authorityValuesPresent', 'bodyBytes',
    'bodySha256', 'candidateId', 'coldArtifactSetSha256', 'coldCandidateSha256',
    'dispatchAuthority', 'erasedRequestSha256', 'erasedRequestTemplateSha256',
    'erasureProofSha256', 'graphDigest', 'hypothesisSetSha256', 'hypothesisSha256',
    'intentSha256', 'invocationArgumentsSha256', 'materializationAuthority', 'method',
    'nodeId', 'operationId', 'operationProjectionSha256', 'protocolProgramSha256',
    'publicHeadersSha256', 'queryPresent', 'requestDigest', 'requestTemplateSha256',
    'schema', 'settlementDigest', 'status', 'targetOrigin', 'targetPath',
    'targetRequests', 'targetUrlSha256', 'unclaimedAuthorityHeadersRefused',
    ...(d1b ? [
      'ambientTransportProofSha256', 'credentialsMode', 'fetchContractSha256',
      'securityTransportMode',
    ] : []),
  ], 'D1a erasure proof');
  if (!(d1a || d1b)
    || value.status !== 'authority_erasure_reconciled'
    || !/^application-protocol-[a-f0-9]{16}$/u.test(value.candidateId ?? '')
    || !/^[A-Z]+$/u.test(value.method ?? '') || typeof value.nodeId !== 'string'
    || typeof value.operationId !== 'string' || typeof value.targetOrigin !== 'string'
    || typeof value.targetPath !== 'string' || !value.targetPath.startsWith('/')
    || typeof value.queryPresent !== 'boolean' || !Array.isArray(value.authorityHeaderNames)
    || !Array.isArray(value.authoritySlots) || value.authoritySlots.length < 1
    || !sameJson(value.authorityHeaderNames, value.authoritySlots.map(slot => slot.headerName))
    || new Set(value.authorityHeaderNames).size !== value.authorityHeaderNames.length
    || d1a && value.authorityHeaderNames.includes('cookie')
    || d1b && (!value.authorityHeaderNames.includes('cookie')
      || value.securityTransportMode !== 'ambient_cookie'
      || !SHA256_HEX.test(value.ambientTransportProofSha256 ?? ''))
    || d1b && (!['same-origin', 'include'].includes(value.credentialsMode)
      || !SHA256_HEX.test(value.fetchContractSha256 ?? ''))
    || value.authoritySlots.some(slot => !HEADER_NAME.test(slot?.headerName ?? '')
      || !SHA256_HEX.test(slot?.recipeSha256 ?? ''))
    || !Number.isSafeInteger(value.bodyBytes) || value.bodyBytes < 0 || value.bodyBytes > 64 * 1024
    || [
      value.bodySha256, value.coldArtifactSetSha256, value.coldCandidateSha256,
      value.erasedRequestSha256, value.erasedRequestTemplateSha256,
      value.erasureProofSha256, value.graphDigest, value.hypothesisSetSha256,
      value.hypothesisSha256, value.intentSha256, value.invocationArgumentsSha256,
      value.operationProjectionSha256, value.protocolProgramSha256,
      value.publicHeadersSha256, value.requestDigest, value.requestTemplateSha256,
      value.targetUrlSha256,
      ...(value.settlementDigest === null ? [] : [value.settlementDigest]),
    ].some(digest => !SHA256_HEX.test(digest ?? ''))
    || value.unclaimedAuthorityHeadersRefused !== true
    || value.authorityValuesPresent !== false || value.targetRequests !== 0
    || value.materializationAuthority !== false || value.dispatchAuthority !== false) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_erasure_invalid',
      'D1a erasure proof envelope is invalid',
    );
  }
  const { erasureProofSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== erasureProofSha256) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_erasure_invalid',
      'D1a erasure proof digest is invalid',
    );
  }
  return value;
}

export function validateApplicationSecurityCompilerLineage(input, {
  trustedKeyIds,
  erasureProof = null,
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_compiler_lineage_invalid',
      `D1 compiler lineage is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'compilerLineageSha256', 'dispatchAuthority', 'envelope', 'schema', 'status',
    'targetRequests',
  ], 'D1 compiler lineage envelope');
  const d1a = value.schema === 'apc-application-security-compiler-lineage-envelope.v1';
  const d1b = value.schema === 'apc-application-security-compiler-lineage-envelope.v2';
  if (!(d1a || d1b)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage envelope version is unsupported',
    );
  }
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: d1b
        ? D1B_COMPILER_LINEAGE_PAYLOAD_TYPE
        : COMPILER_LINEAGE_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 4 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      error.code ?? 'application_security_compiler_lineage_signature_invalid',
      `D1 compiler lineage signature is invalid: ${error.message}`,
    );
  }
  const lineage = verified.value;
  if (d1a && [
    'ambientTransportProofSha256', 'credentialsMode', 'fetchContractSha256',
    'securityTransportMode',
  ].some(field => Object.hasOwn(lineage ?? {}, field))) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_compiler_lineage_invalid',
      'D1a compiler lineage cannot retain D1b transport fields',
    );
  }
  exactKeys(lineage, [
    'dispatchAuthority', 'erasureProofSha256', 'fullColdOracleEquivalent',
    'lineageProjection', 'rawPrivateValuesIncluded', 'rawSourceIncluded',
    'replayedBeforeBrokerPreflight', 'schema', 'status', 'targetRequests',
    ...(d1b ? [
      'ambientTransportProofSha256', 'credentialsMode', 'fetchContractSha256',
      'securityTransportMode',
    ] : []),
  ], 'D1 compiler lineage');
  let projection;
  try {
    projection = validateClientFlowApplicationPreflightLineageProjection(
      lineage.lineageProjection,
    );
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_compiler_lineage_invalid',
      `D1 compiler lineage projection is invalid: ${error.message}`,
    );
  }
  const erased = erasureProof === null
    ? null : validateApplicationSecurityErasureProof(erasureProof);
  const effectMapping = projection.mappings?.find(mapping => mapping?.role === 'effect');
  if (value.status !== 'cold_oracle_package_bound'
    || value.compilerLineageSha256 !== verified.payloadSha256
    || value.targetRequests !== 0 || value.dispatchAuthority !== false
    || lineage.schema !== (d1b
      ? 'apc-application-security-compiler-lineage.v2'
      : 'apc-application-security-compiler-lineage.v1')
    || lineage.status !== 'cold_oracle_package_bound'
    || lineage.fullColdOracleEquivalent !== true
    || lineage.replayedBeforeBrokerPreflight !== true
    || lineage.rawSourceIncluded !== false || lineage.rawPrivateValuesIncluded !== false
    || lineage.targetRequests !== 0 || lineage.dispatchAuthority !== false
    || !SHA256_HEX.test(lineage.erasureProofSha256 ?? '')
    || d1b && (lineage.securityTransportMode !== 'ambient_cookie'
      || !SHA256_HEX.test(lineage.ambientTransportProofSha256 ?? '')
      || !['same-origin', 'include'].includes(lineage.credentialsMode)
      || !SHA256_HEX.test(lineage.fetchContractSha256 ?? ''))
    || !effectMapping
    || (erased !== null && (
      erased.schema !== (d1b
        ? 'apc-application-security-erasure-proof.v2'
        : 'apc-application-security-erasure-proof.v1')
      || d1b && (lineage.securityTransportMode !== erased.securityTransportMode
        || lineage.ambientTransportProofSha256 !== erased.ambientTransportProofSha256
        || lineage.credentialsMode !== erased.credentialsMode
        || lineage.fetchContractSha256 !== erased.fetchContractSha256)
      || lineage.erasureProofSha256 !== erased.erasureProofSha256
      || projection.cold?.candidateSha256 !== erased.coldCandidateSha256
      || projection.cold?.artifactSetSha256 !== erased.coldArtifactSetSha256
      || projection.application?.hypothesisSetSha256 !== erased.hypothesisSetSha256
      || projection.application?.effectCandidateId !== erased.candidateId
      || projection.application?.effectHypothesisSha256 !== erased.hypothesisSha256
      || projection.application?.graphDigest !== erased.graphDigest
      || projection.application?.settlementDigest !== erased.settlementDigest
      || projection.application?.effectNodeId !== erased.nodeId
      || projection.invocation?.argumentDigest !== erased.invocationArgumentsSha256
      || effectMapping.graphNodeId !== erased.nodeId
      || effectMapping.hypothesisCandidateId !== erased.candidateId
      || effectMapping.hypothesisSha256 !== erased.hypothesisSha256
      || effectMapping.operationId !== erased.operationId
      || effectMapping.operationProjectionSha256 !== erased.operationProjectionSha256
      || effectMapping.programSha256 !== erased.protocolProgramSha256
      || d1b && (effectMapping.credentialsMode !== erased.credentialsMode
        || effectMapping.fetchContractSha256 !== erased.fetchContractSha256)
    ))) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage is detached from its replayed cold source or application package',
    );
  }
  return {
    artifact: value,
    lineage,
    projection,
    erasureProof: erased,
    signerKeyId: verified.keyId,
  };
}

export function validateApplicationSecurityJobAttestation(input, {
  trustedKeyIds,
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_job_attestation_invalid',
      `D1 job attestation is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'authorityValuesPresent', 'dispatchAuthority', 'envelope', 'jobAttestationSha256',
    'mutationDispatches', 'schema', 'status', 'targetRequests',
  ], 'D1 job attestation envelope');
  const d1a = value.schema === 'apc-application-security-job-attestation-envelope.v1';
  const d1b = value.schema === 'apc-application-security-job-attestation-envelope.v2';
  if (!(d1a || d1b)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_job_attestation_invalid',
      'D1 job attestation envelope version is unsupported',
    );
  }
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: d1b
        ? D1B_JOB_ATTESTATION_PAYLOAD_TYPE
        : JOB_ATTESTATION_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      error.code ?? 'application_security_job_attestation_signature_invalid',
      `D1 job attestation signature is invalid: ${error.message}`,
    );
  }
  const attestation = verified.value;
  exactKeys(attestation, [
    'accountBindingSha256', 'authorityValuesPresent', 'baseRequest',
    'bindingReceipt', 'brokerAttestationObtainedDirectly',
    'compilerLineageSha256', 'destinationTransportWitness', 'dispatchAuthority',
    'erasureProofSha256',
    'executionRequest', 'jobId', 'materializationAttestation', 'mutationDispatches',
    'publicAugmentation', 'schema', 'securityMaterializationCompared',
    'securityPreflight', 'sessionScopeId', 'status', 'targetRequests',
    ...(d1b ? ['ambientTransportProofSha256', 'securityTransportMode'] : []),
  ], 'D1 job attestation');
  exactKeys(attestation.baseRequest, [
    'bodyBytes', 'bodySha256', 'erasedRequestSha256', 'method', 'nodeId',
    'publicHeadersSha256', 'requestDigest', 'targetUrlSha256',
  ], 'D1 base request');
  exactKeys(attestation.executionRequest, [
    'bodyBytes', 'bodySha256', 'erasedRequestSha256', 'method', 'publicHeadersSha256',
    'queryPresent', 'requestDigest', 'targetOrigin', 'targetPath', 'targetUrlSha256',
  ], 'D1 execution request');
  exactKeys(attestation.publicAugmentation, [
    'headerName', 'headerValueSha256', 'idempotencyIdentityId', 'kind',
  ], 'D1 public request augmentation');
  const receipt = validateApplicationSecurityBindingReceipt(attestation.bindingReceipt);
  const security = validateApplicationSecurityPreflight(attestation.securityPreflight, {
    bindingReceipt: receipt,
  });
  const material = validateApplicationSecurityMaterialSetAttestation(
    attestation.materializationAttestation,
  );
  const witness = validateDestinationTransportWitness(
    attestation.destinationTransportWitness,
  );
  const base = attestation.baseRequest;
  const execution = attestation.executionRequest;
  const digests = [
    attestation.accountBindingSha256, attestation.compilerLineageSha256,
    attestation.erasureProofSha256,
    base.bodySha256, base.erasedRequestSha256, base.publicHeadersSha256,
    base.requestDigest, base.targetUrlSha256, execution.bodySha256,
    execution.erasedRequestSha256, execution.publicHeadersSha256,
    execution.requestDigest, execution.targetUrlSha256,
    attestation.publicAugmentation.headerValueSha256,
  ];
  let targetValid = false;
  try {
    const target = new URL(execution.targetOrigin);
    targetValid = target.origin === execution.targetOrigin
      && target.href === `${execution.targetOrigin}/`
      && !target.username && !target.password && !target.search && !target.hash;
  } catch {
    targetValid = false;
  }
  const ambientRecipe = receipt.recipes
    .filter(recipe => recipe.kind === 'ambient_session_cookie_transport');
  const bearerRecipe = receipt.recipes
    .filter(recipe => recipe.kind === 'broker_bearer');
  if (attestation.schema !== (d1b
    ? 'apc-application-security-job-attestation.v2'
    : 'apc-application-security-job-attestation.v1')
    || attestation.status !== 'approval_waiting_security_attested'
    || typeof attestation.jobId !== 'string' || attestation.jobId.length < 1
    || digests.some(digest => !SHA256_HEX.test(digest ?? ''))
    || !/^[A-Z]+$/u.test(base.method ?? '') || execution.method !== base.method
    || typeof base.nodeId !== 'string' || base.nodeId.length < 1
    || !Number.isSafeInteger(base.bodyBytes) || base.bodyBytes < 0
    || !Number.isSafeInteger(execution.bodyBytes) || execution.bodyBytes < 0
    || base.bodyBytes !== execution.bodyBytes || base.bodySha256 !== execution.bodySha256
    || targetValid !== true || typeof execution.targetPath !== 'string'
    || !execution.targetPath.startsWith('/') || typeof execution.queryPresent !== 'boolean'
    || attestation.publicAugmentation.kind !== 'provider_idempotency_header'
    || attestation.publicAugmentation.headerName !== 'idempotency-key'
    || !/^idem_identity_sha256:[a-f0-9]{64}$/u.test(
      attestation.publicAugmentation.idempotencyIdentityId ?? '',
    )
    || receipt.sessionScopeId !== attestation.sessionScopeId
    || receipt.accountBindingSha256 !== attestation.accountBindingSha256
    || receipt.schema !== (d1b
      ? 'apc-application-security-binding-receipt.v2'
      : 'apc-application-security-binding-receipt.v1')
    || security.schema !== (d1b
      ? 'apc-application-security-preflight.v2'
      : 'apc-application-security-preflight.v1')
    || security.candidateId !== receipt.candidateId
    || security.hypothesisSha256 !== receipt.hypothesisSha256
    || security.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || security.preflightNetworkRequests !== receipt.preflightNetworkRequests
    || security.requestStatus !== 'closed'
    || material.candidateId !== receipt.candidateId
    || material.hypothesisSha256 !== receipt.hypothesisSha256
    || material.intentSha256 !== receipt.intentSha256
    || material.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || material.sessionScopeId !== attestation.sessionScopeId
    || material.accountBindingSha256 !== attestation.accountBindingSha256
    || material.method !== execution.method
    || material.targetOrigin !== execution.targetOrigin
    || material.targetUrlSha256 !== execution.targetUrlSha256
    || material.publicHeadersSha256 !== execution.publicHeadersSha256
    || material.bodySha256 !== execution.bodySha256
    || material.bodyBytes !== execution.bodyBytes
    || material.requestDigest !== execution.requestDigest
    || material.erasedRequestSha256 !== execution.erasedRequestSha256
    || !sameJson(material.publicHeaderProofs, [{
      kind: attestation.publicAugmentation.kind,
      headerName: attestation.publicAugmentation.headerName,
      valueSha256: attestation.publicAugmentation.headerValueSha256,
    }])
    || material.destinationTransportWitnessSha256
      !== destinationTransportWitnessSha256(witness)
    || witness.targetOrigin !== execution.targetOrigin
    || d1a && ambientRecipe.length !== 0
    || d1b && (attestation.securityTransportMode !== 'ambient_cookie'
      || !SHA256_HEX.test(attestation.ambientTransportProofSha256 ?? '')
      || ambientRecipe.length !== 1
      || bearerRecipe.length !== 0
      || ambientRecipe[0].transportProofSha256
        !== attestation.ambientTransportProofSha256
      || receipt.securityTransportMode !== attestation.securityTransportMode
      || receipt.ambientTransportProofSha256
        !== attestation.ambientTransportProofSha256
      || security.securityTransportMode !== attestation.securityTransportMode
      || security.ambientTransportProofSha256
        !== attestation.ambientTransportProofSha256)
    || attestation.brokerAttestationObtainedDirectly !== true
    || attestation.securityMaterializationCompared !== true
    || attestation.targetRequests !== 0 || attestation.mutationDispatches !== 0
    || attestation.authorityValuesPresent !== false
    || attestation.dispatchAuthority !== false
    || value.status !== 'approval_waiting_security_attested'
    || value.jobAttestationSha256 !== verified.payloadSha256
    || value.targetRequests !== 0 || value.mutationDispatches !== 0
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_job_attestation_invalid',
      'D1 job attestation content, request binding, or authority boundary is invalid',
    );
  }
  return {
    artifact: value,
    attestation,
    receipt,
    security,
    material,
    witness,
    signerKeyId: verified.keyId,
  };
}

function joinedEvidence(input, {
  trustedActionPreflightKeyIds,
  trustedJobAttestationKeyIds,
  trustedCompilerLineageKeyIds,
  nowMs,
  allowExpired,
}) {
  const erasureProof = validateApplicationSecurityErasureProof(input.erasureProof);
  const compilerLineage = validateApplicationSecurityCompilerLineage(
    input.compilerLineage,
    {
      trustedKeyIds: trustedCompilerLineageKeyIds,
      erasureProof,
    },
  );
  const sessionBinding = validateApplicationActionSessionBinding(input.sessionBinding);
  const actionPreflight = validateApplicationActionPreflight(input.actionPreflight, {
    trustedKeyIds: trustedActionPreflightKeyIds,
    nowMs,
    allowExpiredForRecovery: allowExpired,
  });
  const job = validateApplicationSecurityJobAttestation(input.jobAttestation, {
    trustedKeyIds: trustedJobAttestationKeyIds,
  });
  return {
    publicEvidence: {
      compilerLineage: compilerLineage.artifact,
      erasureProof,
      sessionBinding,
      actionPreflight,
      jobAttestation: job.artifact,
    },
    erasureProof,
    compilerLineage,
    sessionBinding,
    actionPreflight,
    job,
  };
}

function assertExactJoins(evidence) {
  const {
    erasureProof: erased,
    sessionBinding: session,
    actionPreflight: action,
    compilerLineage,
    job,
  } = evidence;
  const {
    attestation: jobAttestation,
    receipt,
    security,
    material,
    witness,
  } = job;
  const base = jobAttestation.baseRequest;
  const execution = jobAttestation.executionRequest;
  const augmentation = jobAttestation.publicAugmentation;
  const effectBinding = session.bindings.find(item => item.effect === true);
  const readbackBinding = session.bindings.find(item => item.effect === false);
  const lineageApplication = compilerLineage.projection.application;
  const lineageInvocation = compilerLineage.projection.invocation;
  const lineageEffectMapping = compilerLineage.projection.mappings
    .find(item => item.role === 'effect');
  const lineageReadbackMapping = compilerLineage.projection.mappings
    .find(item => item.role === 'readback');
  const receiptAuthoritySlots = receipt.recipes.map(recipe => ({
    headerName: recipe.headerName,
    recipeSha256: sha256(canonicalJson(
      normalizeApplicationSecurityMaterializationRecipe(recipe),
    )),
  })).sort((left, right) => compareAscii(left.headerName, right.headerName));
  const d1b = erased.schema === 'apc-application-security-erasure-proof.v2';
  const ambientReceiptRecipes = receipt.recipes
    .filter(recipe => recipe.kind === 'ambient_session_cookie_transport');
  if (!effectBinding || !readbackBinding || !lineageEffectMapping
    || !lineageReadbackMapping || erased.settlementDigest === null
    || !sameJson(compilerLineage.erasureProof, erased)
    || jobAttestation.compilerLineageSha256
      !== compilerLineage.artifact.compilerLineageSha256
    || erased.queryPresent !== false || execution.queryPresent !== false
    || jobAttestation.erasureProofSha256 !== erased.erasureProofSha256
    || lineageApplication.packageDigest !== action.packageDigest
    || lineageApplication.packageDigest !== session.packageDigest
    || lineageApplication.hypothesisSetSha256 !== erased.hypothesisSetSha256
    || lineageApplication.effectCandidateId !== erased.candidateId
    || lineageApplication.effectHypothesisSha256 !== erased.hypothesisSha256
    || lineageApplication.graphDigest !== erased.graphDigest
    || lineageApplication.settlementDigest !== erased.settlementDigest
    || lineageApplication.effectNodeId !== erased.nodeId
    || lineageApplication.readbackNodeId !== action.action.readbackNodeId
    || lineageApplication.readbackNodeId !== readbackBinding.nodeId
    || lineageApplication.readbackCandidateId !== readbackBinding.candidateId
    || lineageInvocation.argumentDigest !== erased.invocationArgumentsSha256
    || lineageEffectMapping.graphNodeId !== erased.nodeId
    || lineageEffectMapping.hypothesisCandidateId !== erased.candidateId
    || lineageEffectMapping.hypothesisSha256 !== erased.hypothesisSha256
    || lineageReadbackMapping.graphNodeId !== readbackBinding.nodeId
    || lineageReadbackMapping.hypothesisCandidateId !== readbackBinding.candidateId
    || lineageReadbackMapping.hypothesisSha256
      !== lineageApplication.readbackHypothesisSha256
    || base.nodeId !== erased.nodeId || base.method !== erased.method
    || base.targetUrlSha256 !== erased.targetUrlSha256
    || base.publicHeadersSha256 !== erased.publicHeadersSha256
    || base.bodySha256 !== erased.bodySha256 || base.bodyBytes !== erased.bodyBytes
    || base.requestDigest !== erased.requestDigest
    || base.erasedRequestSha256 !== erased.erasedRequestSha256
    || execution.method !== erased.method || execution.targetOrigin !== erased.targetOrigin
    || execution.targetPath !== erased.targetPath
    || execution.targetUrlSha256 !== erased.targetUrlSha256
    || execution.bodySha256 !== erased.bodySha256 || execution.bodyBytes !== erased.bodyBytes
    || jobAttestation.jobId !== action.preflightJobId
    || erased.candidateId !== receipt.candidateId
    || erased.hypothesisSha256 !== receipt.hypothesisSha256
    || erased.intentSha256 !== receipt.intentSha256
    || erased.method !== receipt.method || erased.targetOrigin !== receipt.targetOrigin
    || erased.targetUrlSha256 !== receipt.targetUrlSha256
    || !sameJson(receiptAuthoritySlots, erased.authoritySlots)
    || !sameJson(receiptAuthoritySlots, material.authoritySlots)
    || security.candidateId !== erased.candidateId
    || security.hypothesisSetSha256 !== erased.hypothesisSetSha256
    || security.hypothesisSha256 !== erased.hypothesisSha256
    || security.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || !sameJson(session, action.sessionBinding)
    || session.bindingScope !== 'full' || session.graphDigest !== erased.graphDigest
    || session.settlementDigest !== erased.settlementDigest
    || session.sessionScopeId !== receipt.sessionScopeId
    || session.accountBindingSha256 !== receipt.accountBindingSha256
    || jobAttestation.sessionScopeId !== session.sessionScopeId
    || jobAttestation.accountBindingSha256 !== session.accountBindingSha256
    || effectBinding.candidateId !== erased.candidateId
    || effectBinding.nodeId !== erased.nodeId || effectBinding.method !== erased.method
    || effectBinding.targetUrlSha256 !== execution.targetUrlSha256
    || effectBinding.bodySha256 !== erased.bodySha256
    || effectBinding.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || effectBinding.securityPreflightSha256 !== security.preflightSha256
    || action.packageDigest !== session.packageDigest
    || action.action.graphDigest !== erased.graphDigest
    || action.action.settlementDigest !== erased.settlementDigest
    || action.action.effectNodeId !== erased.nodeId
    || action.action.method !== erased.method
    || action.action.destinationOrigin !== execution.targetOrigin
    || action.action.destinationPath !== execution.targetPath
    || action.action.bodySha256 !== execution.bodySha256
    || action.action.idempotencyIdentityId !== augmentation.idempotencyIdentityId
    || material.candidateId !== erased.candidateId
    || material.hypothesisSha256 !== erased.hypothesisSha256
    || material.intentSha256 !== erased.intentSha256
    || material.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || material.sessionScopeId !== session.sessionScopeId
    || material.accountBindingSha256 !== session.accountBindingSha256
    || material.method !== execution.method || material.targetOrigin !== execution.targetOrigin
    || material.targetUrlSha256 !== execution.targetUrlSha256
    || material.publicHeadersSha256 !== execution.publicHeadersSha256
    || material.bodySha256 !== execution.bodySha256
    || material.bodyBytes !== execution.bodyBytes
    || material.requestDigest !== execution.requestDigest
    || material.erasedRequestSha256 !== execution.erasedRequestSha256
    || !sameJson(material.authoritySlots, erased.authoritySlots)
    || !sameJson(material.publicHeaderProofs, [{
      kind: augmentation.kind,
      headerName: augmentation.headerName,
      valueSha256: augmentation.headerValueSha256,
    }])
    || material.destinationTransportWitnessSha256
      !== destinationTransportWitnessSha256(witness)
    || witness.targetOrigin !== execution.targetOrigin
    || d1b && (compilerLineage.lineage.securityTransportMode
        !== erased.securityTransportMode
      || compilerLineage.lineage.ambientTransportProofSha256
        !== erased.ambientTransportProofSha256
      || compilerLineage.lineage.credentialsMode !== erased.credentialsMode
      || compilerLineage.lineage.fetchContractSha256
        !== erased.fetchContractSha256
      || jobAttestation.securityTransportMode !== erased.securityTransportMode
      || jobAttestation.ambientTransportProofSha256
        !== erased.ambientTransportProofSha256
      || ambientReceiptRecipes.length !== 1
      || ambientReceiptRecipes[0].transportProofSha256
        !== erased.ambientTransportProofSha256
      || ambientReceiptRecipes[0].credentialsMode !== erased.credentialsMode
      || effectBinding.credentialsMode !== erased.credentialsMode
      || effectBinding.fetchContractSha256 !== erased.fetchContractSha256
      || lineageEffectMapping.credentialsMode !== effectBinding.credentialsMode
      || lineageEffectMapping.fetchContractSha256
        !== effectBinding.fetchContractSha256
      || !['omit', 'same-origin', 'include'].includes(readbackBinding.credentialsMode)
      || !SHA256_HEX.test(readbackBinding.fetchContractSha256 ?? '')
      || lineageReadbackMapping.credentialsMode !== readbackBinding.credentialsMode
      || lineageReadbackMapping.fetchContractSha256
        !== readbackBinding.fetchContractSha256)) {
    throw new ApplicationSecuritySplitJoinError(
      erased.queryPresent || execution.queryPresent
        ? 'application_security_action_preflight_query_unbound'
        : 'application_security_split_join_mismatch',
      erased.queryPresent || execution.queryPresent
        ? 'D1a refuses a query-bearing target because action preflight v1 omits the query'
        : 'D1a evidence products do not describe one exact security-split request',
    );
  }
  return effectBinding;
}

function statementFor(evidence, { createdAtMs, expiresAtMs }) {
  const effectBinding = assertExactJoins(evidence);
  const jobAttestation = evidence.job.attestation;
  const d1b = evidence.erasureProof.schema
    === 'apc-application-security-erasure-proof.v2';
  const predicate = {
    schema: d1b
      ? 'apc-application-security-split-materialization-predicate.v2'
      : 'apc-application-security-split-materialization-predicate.v1',
    status: 'semantic_security_materialization_reconciled',
    ...(d1b ? {
      securityTransportMode: evidence.erasureProof.securityTransportMode,
      ambientTransportProofSha256:
        evidence.erasureProof.ambientTransportProofSha256,
      effectCredentialsMode: effectBinding.credentialsMode,
      effectFetchContractSha256: effectBinding.fetchContractSha256,
      readbackCredentialsMode: evidence.sessionBinding.bindings
        .find(item => item.effect === false).credentialsMode,
      readbackFetchContractSha256: evidence.sessionBinding.bindings
        .find(item => item.effect === false).fetchContractSha256,
    } : {}),
    createdAtMs,
    expiresAtMs,
    evidence: evidence.publicEvidence,
    bindings: {
      coldCandidateSha256: evidence.erasureProof.coldCandidateSha256,
      compilerLineageSha256:
        evidence.compilerLineage.artifact.compilerLineageSha256,
      protocolProgramSha256: evidence.erasureProof.protocolProgramSha256,
      operationProjectionSha256: evidence.erasureProof.operationProjectionSha256,
      hypothesisSetSha256: evidence.erasureProof.hypothesisSetSha256,
      hypothesisSha256: evidence.erasureProof.hypothesisSha256,
      requestTemplateSha256: evidence.erasureProof.requestTemplateSha256,
      intentSha256: evidence.erasureProof.intentSha256,
      graphDigest: evidence.erasureProof.graphDigest,
      settlementDigest: evidence.erasureProof.settlementDigest,
      packageDigest: evidence.actionPreflight.packageDigest,
      sessionBindingDigest: evidence.sessionBinding.bindingDigest,
      actionPreflightDigest: evidence.actionPreflight.preflightDigest,
      jobAttestationSha256: evidence.job.artifact.jobAttestationSha256,
      bindingReceiptSha256: evidence.job.receipt.bindingReceiptSha256,
      securityPreflightSha256: evidence.job.security.preflightSha256,
      materialSetAttestationSha256: evidence.job.material.attestationSha256,
      destinationTransportWitnessSha256:
        destinationTransportWitnessSha256(evidence.job.witness),
      erasedRequestSha256: evidence.erasureProof.erasedRequestSha256,
      requestDigest: evidence.erasureProof.requestDigest,
      executionErasedRequestSha256: jobAttestation.executionRequest.erasedRequestSha256,
      executionRequestDigest: jobAttestation.executionRequest.requestDigest,
      effectBindingSha256: sha256(canonicalJson(effectBinding)),
      ...(d1b ? {
        ambientTransportProofSha256:
          evidence.erasureProof.ambientTransportProofSha256,
        effectCredentialsMode: effectBinding.credentialsMode,
        effectFetchContractSha256: effectBinding.fetchContractSha256,
        readbackCredentialsMode: evidence.sessionBinding.bindings
          .find(item => item.effect === false).credentialsMode,
        readbackFetchContractSha256: evidence.sessionBinding.bindings
          .find(item => item.effect === false).fetchContractSha256,
      } : {}),
    },
    securityMaterializationCompared: true,
    implicitTransportHeadersCompared: false,
    wireBytesCompared: false,
    providerAcceptanceProved: false,
    joinTargetRequests: 0,
    mutationDispatches: 0,
    authorityValuesPresent: false,
    authority: authorityBoundary(),
  };
  return {
    _type: STATEMENT_TYPE,
    subject: [
      {
        name: 'cold-client-flow-candidate',
        digest: { sha256: evidence.erasureProof.coldCandidateSha256 },
      },
      {
        name: 'compiler-lineage',
        digest: { sha256: evidence.compilerLineage.artifact.compilerLineageSha256 },
      },
      {
        name: 'operation-graph',
        digest: { sha256: evidence.erasureProof.graphDigest },
      },
      {
        name: 'action-preflight',
        digest: { sha256: evidence.actionPreflight.preflightDigest },
      },
      {
        name: 'engine-job-security-attestation',
        digest: { sha256: evidence.job.artifact.jobAttestationSha256 },
      },
    ],
    predicateType: d1b ? D1B_PREDICATE_TYPE : PREDICATE_TYPE,
    predicate,
  };
}

export function compileApplicationSecuritySplitMaterializationJoin({
  compilerLineage,
  erasureProof,
  sessionBinding,
  actionPreflight,
  jobAttestation,
  signer,
  trustedActionPreflightKeyIds,
  trustedJobAttestationKeyIds = trustedActionPreflightKeyIds,
  trustedCompilerLineageKeyIds = trustedActionPreflightKeyIds,
  createdAtMs = Date.now(),
  expiresAtMs = actionPreflight?.approval?.expiresMs,
} = {}) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > 10 * 60 * 1_000) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_lifetime_invalid',
      'D1a join lifetime is invalid or too broad',
    );
  }
  const evidence = joinedEvidence({
    compilerLineage,
    erasureProof,
    sessionBinding,
    actionPreflight,
    jobAttestation,
  }, {
    trustedActionPreflightKeyIds,
    trustedJobAttestationKeyIds,
    trustedCompilerLineageKeyIds,
    nowMs: createdAtMs,
    allowExpired: false,
  });
  const d1b = evidence.erasureProof.schema
    === 'apc-application-security-erasure-proof.v2';
  const preflightExpiresAtMs = evidence.actionPreflight.approval.expiresMs;
  if (d1b ? expiresAtMs > preflightExpiresAtMs : expiresAtMs !== preflightExpiresAtMs) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_lifetime_invalid',
      d1b
        ? 'D1b join cannot outlive its signed action preflight'
        : 'D1a join must expire with its signed action preflight',
    );
  }
  const statement = statementFor(evidence, { createdAtMs, expiresAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: d1b ? D1B_PAYLOAD_TYPE : PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const artifact = {
    schema: d1b
      ? 'apc-application-security-split-materialization-join.v2'
      : 'apc-application-security-split-materialization-join.v1',
    status: 'semantic_security_materialization_reconciled',
    envelope,
    joinSha256: sha256(canonicalJson(statement)),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  validateApplicationSecuritySplitMaterializationJoin(artifact, {
    trustedKeyIds: [signer?.keyId],
    trustedActionPreflightKeyIds,
    trustedJobAttestationKeyIds,
    trustedCompilerLineageKeyIds,
    nowMs: createdAtMs,
  });
  return artifact;
}

export function validateApplicationSecuritySplitMaterializationJoin(input, {
  trustedKeyIds,
  trustedActionPreflightKeyIds,
  trustedJobAttestationKeyIds = trustedActionPreflightKeyIds,
  trustedCompilerLineageKeyIds = trustedActionPreflightKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_invalid',
      `D1a join is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'authority', 'envelope', 'joinSha256', 'schema', 'status', 'targetRequests',
  ], 'D1a split/materialization join');
  const d1a = value.schema === 'apc-application-security-split-materialization-join.v1';
  const d1b = value.schema === 'apc-application-security-split-materialization-join.v2';
  if (!(d1a || d1b)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_invalid',
      'D1 split/materialization join version is unsupported',
    );
  }
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: d1b ? D1B_PAYLOAD_TYPE : PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 2 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecuritySplitJoinError(
      error.code ?? 'application_security_split_signature_invalid',
      `D1a join signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'], 'D1a in-toto statement');
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== (d1b ? D1B_PREDICATE_TYPE : PREDICATE_TYPE)
    || !Array.isArray(statement.subject) || statement.subject.length !== 5) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_statement_invalid',
      'D1a join in-toto statement is invalid',
    );
  }
  const subjectNames = [
    'action-preflight', 'cold-client-flow-candidate',
    'compiler-lineage',
    'engine-job-security-attestation',
    'operation-graph',
  ];
  for (const subject of statement.subject) {
    exactKeys(subject, ['digest', 'name'], 'D1a subject');
    exactKeys(subject.digest, ['sha256'], 'D1a subject digest');
  }
  if (!sameJson(statement.subject.map(item => item.name).sort(), subjectNames)
    || new Set(statement.subject.map(item => item.name)).size !== 5
    || statement.subject.some(item => !SHA256_HEX.test(item.digest.sha256 ?? ''))) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_subject_invalid',
      'D1a join subjects are invalid, missing, or duplicated',
    );
  }
  const predicate = statement.predicate;
  exactKeys(predicate, [
    'authority', 'authorityValuesPresent', 'bindings', 'createdAtMs', 'evidence',
    'expiresAtMs', 'implicitTransportHeadersCompared', 'joinTargetRequests',
    'mutationDispatches', 'providerAcceptanceProved', 'schema',
    'securityMaterializationCompared', 'status', 'wireBytesCompared',
    ...(d1b ? [
      'ambientTransportProofSha256', 'effectCredentialsMode',
      'effectFetchContractSha256', 'readbackCredentialsMode',
      'readbackFetchContractSha256', 'securityTransportMode',
    ] : []),
  ], 'D1a predicate');
  exactKeys(predicate.evidence, [
    'actionPreflight', 'compilerLineage', 'erasureProof', 'jobAttestation',
    'sessionBinding',
  ], 'D1a predicate evidence');
  exactKeys(predicate.bindings, [
    'actionPreflightDigest', 'bindingReceiptSha256', 'coldCandidateSha256',
    'compilerLineageSha256',
    'destinationTransportWitnessSha256', 'effectBindingSha256', 'erasedRequestSha256',
    'executionErasedRequestSha256', 'executionRequestDigest', 'graphDigest',
    'hypothesisSetSha256', 'hypothesisSha256', 'intentSha256', 'jobAttestationSha256',
    'materialSetAttestationSha256', 'operationProjectionSha256', 'packageDigest',
    'protocolProgramSha256', 'requestDigest', 'requestTemplateSha256',
    'securityPreflightSha256', 'sessionBindingDigest', 'settlementDigest',
    ...(d1b ? [
      'ambientTransportProofSha256', 'effectCredentialsMode',
      'effectFetchContractSha256', 'readbackCredentialsMode',
      'readbackFetchContractSha256',
    ] : []),
  ], 'D1a predicate bindings');
  if (!Number.isSafeInteger(nowMs) || nowMs < predicate.createdAtMs
    || !Number.isSafeInteger(predicate.createdAtMs) || predicate.createdAtMs < 0
    || !Number.isSafeInteger(predicate.expiresAtMs)
    || predicate.expiresAtMs <= predicate.createdAtMs
    || predicate.expiresAtMs - predicate.createdAtMs > 10 * 60 * 1_000
    || (!allowExpired && nowMs > predicate.expiresAtMs)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_not_current',
      'D1a join is not current',
    );
  }
  const evidence = joinedEvidence(predicate.evidence, {
    trustedActionPreflightKeyIds,
    trustedJobAttestationKeyIds,
    trustedCompilerLineageKeyIds,
    nowMs,
    allowExpired,
  });
  const preflightExpiresAtMs = evidence.actionPreflight.approval.expiresMs;
  if (d1b
    ? predicate.expiresAtMs > preflightExpiresAtMs
    : predicate.expiresAtMs !== preflightExpiresAtMs) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_lifetime_invalid',
      d1b
        ? 'D1b join cannot outlive its signed action preflight'
        : 'D1a join must expire with its signed action preflight',
    );
  }
  const expected = statementFor(evidence, {
    createdAtMs: predicate.createdAtMs,
    expiresAtMs: predicate.expiresAtMs,
  });
  const subjectByName = new Map(statement.subject.map(item => [item.name, item.digest.sha256]));
  if (predicate.schema !== (d1b
    ? 'apc-application-security-split-materialization-predicate.v2'
    : 'apc-application-security-split-materialization-predicate.v1')
    || predicate.status !== 'semantic_security_materialization_reconciled'
    || predicate.securityMaterializationCompared !== true
    || predicate.implicitTransportHeadersCompared !== false
    || predicate.wireBytesCompared !== false || predicate.providerAcceptanceProved !== false
    || predicate.joinTargetRequests !== 0 || predicate.mutationDispatches !== 0
    || predicate.authorityValuesPresent !== false
    || d1b && (predicate.securityTransportMode !== 'ambient_cookie'
      || predicate.ambientTransportProofSha256
        !== evidence.erasureProof.ambientTransportProofSha256
      || predicate.bindings.ambientTransportProofSha256
        !== evidence.erasureProof.ambientTransportProofSha256
      || predicate.effectCredentialsMode !== evidence.erasureProof.credentialsMode
      || predicate.effectFetchContractSha256
        !== evidence.erasureProof.fetchContractSha256
      || predicate.bindings.effectCredentialsMode
        !== predicate.effectCredentialsMode
      || predicate.bindings.effectFetchContractSha256
        !== predicate.effectFetchContractSha256
      || predicate.bindings.readbackCredentialsMode
        !== predicate.readbackCredentialsMode
      || predicate.bindings.readbackFetchContractSha256
        !== predicate.readbackFetchContractSha256)
    || !sameJson(predicate.authority, authorityBoundary())
    || !sameJson(predicate.bindings, expected.predicate.bindings)
    || subjectByName.get('cold-client-flow-candidate')
      !== evidence.erasureProof.coldCandidateSha256
    || subjectByName.get('compiler-lineage')
      !== evidence.compilerLineage.artifact.compilerLineageSha256
    || subjectByName.get('operation-graph') !== evidence.erasureProof.graphDigest
    || subjectByName.get('action-preflight') !== evidence.actionPreflight.preflightDigest
    || subjectByName.get('engine-job-security-attestation')
      !== evidence.job.artifact.jobAttestationSha256
    || value.status !== 'semantic_security_materialization_reconciled'
    || value.targetRequests !== 0 || !sameJson(value.authority, authorityBoundary())
    || value.joinSha256 !== sha256(verified.payload)) {
    throw new ApplicationSecuritySplitJoinError(
      'application_security_split_invalid',
      'D1a join content, boundary, or digest is invalid',
    );
  }
  return {
    ...value,
    predicate,
    signerKeyId: verified.keyId,
  };
}

export const applicationSecuritySplitJoinConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
  d1bPayloadType: D1B_PAYLOAD_TYPE,
  d1bPredicateType: D1B_PREDICATE_TYPE,
  d1bCompilerLineagePayloadType: D1B_COMPILER_LINEAGE_PAYLOAD_TYPE,
  d1bJobAttestationPayloadType: D1B_JOB_ATTESTATION_PAYLOAD_TYPE,
});
