import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationAmbientSessionTransportProof } from './application-ambient-session-transport.mjs';
import { validateFrameworkHeaderFlowProof } from './framework-header-flow-proof.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const AUTHORITY_HEADER = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf).*)$/iu;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function uniqueSorted(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))].sort();
}

function exactOperationMatch(operation, claim) {
  return operation?.method === claim?.method && operation?.urlTemplate === claim?.urlTemplate;
}

function valueContainsDynamic(value) {
  if (!value || typeof value !== 'object') return false;
  if (value.kind === 'argument') return true;
  if (value.kind === 'concat') return value.parts.some(valueContainsDynamic);
  return false;
}

function requestTemplateSecurityIntents(template) {
  if (template?.headers?.kind !== 'object') return { intents: [], unresolved: [] };
  const intents = [];
  const unresolved = [];
  for (const field of template.headers.fields ?? []) {
    const headerName = String(field.key ?? '').toLowerCase();
    if (!AUTHORITY_HEADER.test(headerName)) continue;
    if (headerName === 'authorization' && field.value?.kind === 'concat'
      && field.value.parts?.[0]?.kind === 'literal'
      && /^Bearer\s+$/iu.test(field.value.parts[0].value ?? '')
      && field.value.parts.slice(1).some(valueContainsDynamic)) {
      intents.push({
        kind: 'broker_bearer',
        headerName,
        scheme: 'bearer',
        sourceIdentity: `request-template:${template.templateSha256}`,
      });
    } else {
      unresolved.push(`request_authority_header_unresolved:${headerName}`);
    }
  }
  return { intents, unresolved };
}

function canonicalIntents(values) {
  const byValue = new Map();
  for (const intent of values) byValue.set(canonicalJson(intent), intent);
  return [...byValue.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, value]) => value);
}

function ambientSessionIntent(operation) {
  if (!operation.ambientSessionTransportProof || operation.securityMode !== 'opaque-session') return [];
  const proof = validateApplicationAmbientSessionTransportProof(
    operation.ambientSessionTransportProof,
    { operation },
  );
  return [{
    kind: 'ambient_session_cookie_transport',
    headerName: 'cookie',
    credentialsMode: proof.fetchContract.credentialsMode,
    sameOriginOnly: true,
    transportProofSha256: proof.proofSha256,
    sourceIdentity: `ambient-fetch:${proof.transportSemanticsSha256}`,
  }];
}

function publisherBearer(claim) {
  const alternatives = claim?.security?.alternatives;
  if (claim?.security?.mode !== 'bearer' || !Array.isArray(alternatives)
    || alternatives.filter(alternative => alternative?.length === 1
      && alternative[0]?.type === 'http'
      && String(alternative[0]?.scheme).toLowerCase() === 'bearer').length !== 1) return null;
  const scheme = alternatives.find(alternative => alternative?.length === 1
    && alternative[0]?.type === 'http'
    && String(alternative[0]?.scheme).toLowerCase() === 'bearer')[0];
  if (scheme?.type !== 'http' || String(scheme.scheme).toLowerCase() !== 'bearer') return null;
  return {
    schemeName: scheme.schemeName,
    type: 'http',
    scheme: 'bearer',
    scopes: uniqueSorted(scheme.scopes ?? []),
  };
}

function conflict(operation, claim, reasonCodes) {
  const core = {
    schema: 'apc-header-security-intent-conflict.v1',
    operationId: operation.id,
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    protocolClaimDigest: claim?.claimDigest ?? null,
    reasonCodes: uniqueSorted(reasonCodes),
  };
  return { ...core, reasonCode: core.reasonCodes[0], conflictDigest: sha256(canonicalJson(core)) };
}

function compileOne(operation, claim = null) {
  const frameworkProof = operation.headerFlowProof
    ? validateFrameworkHeaderFlowProof(operation.headerFlowProof) : null;
  const requestIntents = requestTemplateSecurityIntents(operation.requestTemplate);
  const publisherAuthorization = operation.publisherTransportProof?.authorizationMaterializer;
  const publisherSdkIntents = operation.requestTemplate
    && publisherAuthorization?.status === 'structurally_closed'
    && publisherAuthorization.authorityValuesPresent === false
    && publisherAuthorization.supportedSchemes?.includes('bearer')
    ? [{
        kind: 'broker_bearer',
        headerName: 'authorization',
        scheme: 'bearer',
        sourceIdentity: `publisher-sdk:${publisherAuthorization.evidence.map(item => item.sha256).sort().join(':')}`,
      }]
    : [];
  const nonAmbientIntents = [
    ...(frameworkProof?.intents ?? []).filter(intent => intent.kind !== 'public_literal'),
    ...requestIntents.intents,
    ...publisherSdkIntents,
  ];
  const intents = canonicalIntents([
    ...nonAmbientIntents,
    ...(nonAmbientIntents.some(intent => intent.kind === 'broker_bearer')
      ? [] : ambientSessionIntent(operation)),
  ]);
  const bearerIntents = intents.filter(intent => intent.kind === 'broker_bearer');
  const requiredIntents = intents.filter(intent => intent.kind !== 'optional_authorization');
  const artifactMode = bearerIntents.length > 0 ? 'bearer' : requiredIntents.length > 0 ? 'session-bound' : 'public';
  const publisherMode = claim?.security?.mode ?? 'undeclared';
  if (requestIntents.unresolved.length > 0) {
    return { status: 'partial', reasonCodes: requestIntents.unresolved };
  }
  if (artifactMode !== 'public' && publisherMode === 'public') {
    return { status: 'conflict', conflict: conflict(operation, claim, ['publisher_security_public_artifact_authority_present']) };
  }
  if (artifactMode === 'bearer' && claim && publisherMode !== 'bearer' && publisherMode !== 'undeclared') {
    return { status: 'conflict', conflict: conflict(operation, claim, ['publisher_security_scheme_conflict']) };
  }
  if (publisherMode === 'bearer' && bearerIntents.length !== 1) {
    return { status: 'partial', reasonCodes: ['publisher_bearer_artifact_intent_missing'] };
  }
  if (intents.length === 0) return { status: 'none' };
  const publisher = publisherBearer(claim);
  const matchedHeaderParameters = intents
    .filter(intent => ['session_cookie_echo', 'session_document_token_echo'].includes(intent.kind))
    .map(intent => intent.headerName)
    .filter(name => claim?.request?.parameters?.some(parameter => parameter.in === 'header'
      && String(parameter.name).toLowerCase() === name))
    .sort();
  const core = {
    schema: intents.some(intent => intent.kind === 'ambient_session_cookie_transport')
      ? 'apc-application-header-security-intent.v2'
      : 'apc-application-header-security-intent.v1',
    status: publisher && artifactMode === 'bearer' ? 'independently-corroborated' : 'artifact-proved',
    operationId: operation.id,
    method: operation.method,
    targetOrigin: operation.destinationProof.targetOrigin,
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    frameworkHeaderFlowProofSha256: frameworkProof?.proofSha256 ?? null,
    protocolClaimDigest: claim?.claimDigest ?? null,
    artifactMode,
    publisherMode,
    publisherBearer: publisher,
    matchedHeaderParameters,
    intents,
    brokerBindingProved: false,
    authorityValuesPresent: false,
    materializationAuthority: false,
    dispatchAuthority: false,
  };
  return { status: 'compiled', intent: { ...core, intentSha256: sha256(canonicalJson(core)) } };
}

export function validateApplicationHeaderSecurityIntent(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`application header security intent is not canonical JSON: ${error.message}`);
  }
  const d1a = value?.schema === 'apc-application-header-security-intent.v1';
  const d1b = value?.schema === 'apc-application-header-security-intent.v2';
  if (!(d1a || d1b)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([
      'artifactMode', 'authorityValuesPresent', 'brokerBindingProved',
      'dispatchAuthority', 'frameworkHeaderFlowProofSha256', 'intentSha256',
      'intents', 'matchedHeaderParameters', 'materializationAuthority', 'method',
      'operationId', 'protocolClaimDigest', 'publisherBearer', 'publisherMode',
      'requestTemplateSha256', 'schema', 'status', 'targetOrigin',
    ].sort())
    || !['artifact-proved', 'independently-corroborated'].includes(value.status)
    || typeof value.operationId !== 'string' || typeof value.method !== 'string'
    || typeof value.targetOrigin !== 'string' || !SHA256_HEX.test(value.requestTemplateSha256 ?? '')
    || value.frameworkHeaderFlowProofSha256 !== null && !SHA256_HEX.test(value.frameworkHeaderFlowProofSha256 ?? '')
    || value.protocolClaimDigest !== null && !SHA256_HEX.test(value.protocolClaimDigest ?? '')
    || !['public', 'bearer', 'session-bound'].includes(value.artifactMode)
    || !['undeclared', 'public', 'bearer', 'unresolved'].includes(value.publisherMode)
    || !Array.isArray(value.matchedHeaderParameters) || !Array.isArray(value.intents)
    || value.brokerBindingProved !== false || value.authorityValuesPresent !== false
    || value.materializationAuthority !== false || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.intentSha256 ?? '')) {
    throw new TypeError('application header security intent envelope is invalid');
  }
  if (canonicalJson(uniqueSorted(value.matchedHeaderParameters)) !== canonicalJson(value.matchedHeaderParameters)
    || value.intents.some(intent => Object.hasOwn(intent, 'value'))) {
    throw new TypeError('application header security intent contains non-canonical or authority-bearing material');
  }
  if (value.frameworkHeaderFlowProofSha256 !== null && value.intents.some(intent => typeof intent.sourceIdentity !== 'string')) {
    throw new TypeError('application header security intent provenance is invalid');
  }
  for (const intent of value.intents) {
    if (intent?.kind !== 'ambient_session_cookie_transport') continue;
    if (canonicalJson(Object.keys(intent).sort()) !== canonicalJson([
      'credentialsMode', 'headerName', 'kind', 'sameOriginOnly', 'sourceIdentity',
      'transportProofSha256',
    ].sort())
      || intent.headerName !== 'cookie'
      || !['same-origin', 'include'].includes(intent.credentialsMode)
      || intent.sameOriginOnly !== true
      || !SHA256_HEX.test(intent.transportProofSha256 ?? '')
      || !/^ambient-fetch:[a-f0-9]{64}$/u.test(intent.sourceIdentity ?? '')) {
      throw new TypeError('application ambient-session security intent is invalid');
    }
  }
  const ambientIntents = value.intents
    .filter(intent => intent.kind === 'ambient_session_cookie_transport');
  if (d1a && ambientIntents.length !== 0
    || d1b && (value.artifactMode !== 'session-bound'
      || value.publisherMode === 'bearer'
      || ambientIntents.length !== 1
      || value.intents.some(intent => intent.kind === 'broker_bearer'))) {
    throw new TypeError('application header security intent version or transport family is invalid');
  }
  const { intentSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== intentSha256) {
    throw new TypeError('application header security intent digest is invalid');
  }
  return value;
}

export function reconcileApplicationHeaderSecurityIntents({ operations = [], protocolClaims = [] } = {}) {
  if (!Array.isArray(operations) || !Array.isArray(protocolClaims)) {
    throw new TypeError('application header security reconciliation inputs are invalid');
  }
  const output = [];
  const compiled = [];
  const conflicts = [];
  const partial = [];
  for (const operation of operations) {
    const matches = protocolClaims.filter(claim => exactOperationMatch(operation, claim));
    if (matches.length > 1) {
      output.push(operation);
      partial.push({ operationId: operation.id, reasonCodes: ['publisher_security_claim_ambiguous'] });
      continue;
    }
    const result = compileOne(operation, matches[0] ?? null);
    if (result.status === 'conflict') {
      conflicts.push(result.conflict);
      output.push(operation);
      continue;
    }
    if (result.status === 'partial') {
      output.push(operation);
      partial.push({ operationId: operation.id, reasonCodes: uniqueSorted(result.reasonCodes) });
      continue;
    }
    if (result.status === 'none') {
      output.push(operation);
      continue;
    }
    const withIntent = {
    ...operation,
    ...(result.intent.artifactMode === 'bearer'
      ? { securityMode: 'bearer' }
      : result.intent.intents.some(intent => intent.kind === 'ambient_session_cookie_transport')
        ? { securityMode: 'opaque-session' }
        : {}),
    headerSecurityIntent: result.intent,
    };
    output.push(withIntent);
    compiled.push({ operationId: operation.id, intentSha256: result.intent.intentSha256, status: result.intent.status });
  }
  return {
    schema: 'apc-application-header-security-reconciliation-report.v1',
    operations: output,
    compiled,
    conflicts,
    partial,
  };
}
