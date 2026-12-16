import { createHash } from 'node:crypto';
import { validateDocumentReadContract, verifyDocumentReadResponse } from './application-document-read.mjs';

import { test as isArazzoRuntimeExpression } from '@swaggerexpert/arazzo-runtime-expression';

import { canonicalJson } from './canonical-json.mjs';
import { validateReadRequestHeaders } from './read-request-headers.mjs';
import {
  encodeAngularHttpParam,
  encodeUrlSearchParam,
  validateApplicationUrlBindings,
} from './application-url-bindings.mjs';
import { signCapability, verifyCapability } from './capability-artifact.mjs';
import {
  MAX_VERIFIED_READ_RESPONSE_BYTES,
  VERIFIED_READ_SECURITY_POLICY_VERSION,
} from './read-policy.mjs';
import { validateReadProofState, validateReadResponseAccessorBinding } from './read-proof-state.mjs';

const PLACEHOLDER = /\{([^}]+)\}/gu;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ReadCapabilityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ReadCapabilityError';
    this.code = code;
  }
}

function clonePublic(value) {
  return JSON.parse(canonicalJson(value));
}

export function lowerReadCapability({ proofState, signer } = {}) {
  validateReadProofState(proofState);
  if (!signer) throw new ReadCapabilityError('read_capability_signer_required', 'read capability requires a signer');
  const candidateCore = {
    proposalDigest: proofState.proposalDigest,
    argumentContract: proofState.argumentContract,
    operations: proofState.operations,
    transitions: proofState.transitions,
  };
  const hasV2OutputSelection = proofState.operations.some(operation => (
    operation.response?.sourceOutputProjection?.schema === 'apc-source-output-projection.v2'
      || Object.hasOwn(operation.response ?? {}, 'interactionOutputPlan')
      || Object.hasOwn(operation.response ?? {}, 'pageDataOutputPlan')
  ));
  const body = {
    schema: 'uwc-capability-body.v1',
    capabilityClass: 'read',
    compilerVersion: proofState.compilerVersion,
    securityPolicyVersion: proofState.securityPolicyVersion,
    origin: proofState.origin,
    sessionScopeId: proofState.sessionScopeId,
    artifactDigest: proofState.artifactDigest,
    candidateDigest: sha256(canonicalJson(candidateCore)),
    issuedAtGeneration: signer.generation,
    argumentContract: clonePublic(proofState.argumentContract),
    operationGraph: {
      schema: 'uwc-operation-graph.v1',
      operations: clonePublic(proofState.operations),
      transitions: clonePublic(proofState.transitions),
      mutationOperationId: null,
      readbackOperationId: null,
    },
    effectModel: {
      classification: 'read_only',
      permittedMethods: ['GET'],
      maximumOperations: 4,
      bodyAuthority: false,
    },
    verifierPlan: {
      status: 'response_evidence',
      requestDigestBound: true,
      bodyDigestVerified: true,
      redirectsRefused: true,
      transitionScalarsUnique: true,
      maximumResponseBytes: MAX_VERIFIED_READ_RESPONSE_BYTES,
    },
    provenance: {
      proofStateSchema: proofState.schema,
      proofStateDigest: sha256(canonicalJson(proofState)),
      proposalDigest: proofState.proposalDigest,
      exactOperationEvidenceDigests: proofState.operations.map(operation => operation.evidenceDigest),
      ...(hasV2OutputSelection ? { outputSelectionIntent: proofState.intent } : {}),
    },
    invalidationKeys: {
      artifactDigest: proofState.artifactDigest,
      candidateDigest: sha256(canonicalJson(candidateCore)),
      origin: proofState.origin,
      sessionScopeId: proofState.sessionScopeId,
      securityPolicyVersion: proofState.securityPolicyVersion,
    },
  };
  return signCapability(body, signer);
}

function validateReadCapabilityGraph(body) {
  const operations = body.operationGraph.operations;
  const ids = new Map(operations.map((operation, index) => [operation.id, index]));
  if (ids.size !== operations.length || body.operationGraph.mutationOperationId !== null
    || body.operationGraph.readbackOperationId !== null) {
    throw new ReadCapabilityError('read_capability_graph_invalid', 'read capability graph identities are invalid');
  }
  const argumentNames = new Set(body.argumentContract.names);
  const hasV2OutputSelection = operations.some(operation => (
    operation.response?.sourceOutputProjection?.schema === 'apc-source-output-projection.v2'
      || Object.hasOwn(operation.response ?? {}, 'interactionOutputPlan')
      || Object.hasOwn(operation.response ?? {}, 'pageDataOutputPlan')
  ));
  if (hasV2OutputSelection !== Object.hasOwn(body.provenance ?? {}, 'outputSelectionIntent')
    || (hasV2OutputSelection && (typeof body.provenance.outputSelectionIntent !== 'string'
      || !body.provenance.outputSelectionIntent
      || Buffer.byteLength(body.provenance.outputSelectionIntent, 'utf8') > 2_048))) {
    throw new ReadCapabilityError('read_capability_output_selection_invalid', 'v2 output selection intent provenance is invalid');
  }
  for (const operation of operations) {
    validateReadResponseAccessorBinding(operation, body.argumentContract.names, {
      intent: hasV2OutputSelection ? body.provenance.outputSelectionIntent : null,
      artifactSetSha256: hasV2OutputSelection ? body.artifactDigest : null,
    });
    const destinationPairs = new Map([
      ['document-url', ['native-fetch', 'browser-fetch']],
      ['absolute-url', ['native-fetch', 'browser-fetch']],
      ['transparent-fetch-wrapper', ['transparent-fetch-wrapper', 'browser-fetch']],
      ['closed-client-chain', ['closed-client-chain', 'framework-client']],
      ['client-call-site', ['client-call', 'client-call']],
      ['publisher-client-default', ['publisher-sdk-endpoint-table', 'https-client']],
      ['api-description', ['api-description', 'independent-description']],
      ['acquired-document', ['document-acquisition', 'http-document']],
    ]);
    const pair = destinationPairs.get(operation.baseResolution);
    if (operation.baseResolution === 'acquired-document' || operation.response?.documentReadContract) {
      validateDocumentReadContract(operation);
      if (body.operationGraph.operations.length !== 1 || body.argumentContract.names.length || body.operationGraph.transitions.length) {
        throw new ReadCapabilityError('read_document_plan_unbounded', 'document capability cannot carry other operations or arguments');
      }
    }
    if (!pair || operation.destinationProof?.schema !== 'apc-destination-proof.v1'
      || !(operation.destinationProof?.status === 'proved' && operation.baseResolution !== 'client-call-site'
        || operation.baseResolution === 'client-call-site' && operation.inferenceStatus === 'inferred_from_client_code'
          && operation.destinationProof?.status === 'inferred_from_client_code')
      || operation.destinationProof?.kind !== pair[0]
      || operation.destinationProof?.transport !== pair[1]
      || operation.destinationProof?.targetOrigin !== body.origin
      || operation.destinationProof?.evidenceDigest !== operation.evidenceDigest
      || !/^[a-f0-9]{64}$/u.test(operation.evidenceDigest ?? '')) {
      throw new ReadCapabilityError('read_capability_provenance_invalid', `operation ${operation.id} is not destination- and evidence-exact`);
    }
    try {
      validateReadRequestHeaders(operation.headers, { cachePolicy: operation.readCachePolicy });
    } catch (error) {
      throw new ReadCapabilityError('read_capability_headers_invalid', error.message);
    }
    const placeholders = [...new Set([...operation.urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]))].sort();
    const bindingNames = operation.bindings.map(binding => binding.placeholder).sort();
    if (canonicalJson(placeholders) !== canonicalJson(bindingNames)) {
      throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} URL bindings are incomplete`);
    }
    const queryBindings = operation.bindings
      .filter(binding => binding.kind === 'argument'
        && ['angular-http-url-encoding-codec', 'form-url-encoded', 'uri-component'].includes(binding.encoding))
      .map(binding => ({
        kind: binding.encoding === 'uri-component' ? 'uri-component-argument'
          : binding.encoding === 'form-url-encoded' ? 'url-search-param-value' : 'angular-query-value',
        placeholder: binding.placeholder,
        argumentName: binding.name,
        ...(binding.encoding === 'uri-component' ? {} : { queryKey: binding.queryKey }),
      }));
    try {
      validateApplicationUrlBindings(operation.urlTemplate, queryBindings);
    } catch (error) {
      throw new ReadCapabilityError(
        'read_capability_binding_invalid',
        `operation ${operation.id} query binding is invalid: ${error.message}`,
      );
    }
    for (const binding of operation.bindings) {
      if (binding.kind === 'argument') {
        if (!argumentNames.has(binding.name)) {
          throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} references an undeclared argument`);
        }
        if (binding.encoding === 'uri-component') {
          if (Object.hasOwn(binding, 'queryKey')) {
            throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} has URI-component query metadata`);
          }
        } else if (binding.encoding !== undefined && (!['angular-http-url-encoding-codec', 'form-url-encoded'].includes(binding.encoding)
          || typeof binding.queryKey !== 'string')) {
          throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} has an invalid argument encoding`);
        }
      } else if (binding.kind === 'argument-choice') {
        if (!argumentNames.has(binding.name) || !['===', '!=='].includes(binding.operator)
          || typeof binding.comparedValue !== 'string' || typeof binding.whenTrue !== 'string'
          || typeof binding.whenFalse !== 'string') {
          throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} has an invalid finite choice`);
        }
      } else if (binding.kind === 'response') {
        const dependencyIndex = ids.get(binding.operationId);
        if (!Number.isInteger(dependencyIndex) || dependencyIndex >= operation.index
          || !Array.isArray(binding.selectors) || binding.selectors.length < 1
          || binding.selectors.some(selector => !selector.startsWith('$response.body#') || !isArazzoRuntimeExpression(selector))) {
          throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} has an invalid response dependency`);
        }
      } else {
        throw new ReadCapabilityError('read_capability_binding_invalid', `operation ${operation.id} has an unknown binding kind`);
      }
    }
  }
  if (!Array.isArray(body.provenance?.exactOperationEvidenceDigests)
    || canonicalJson(body.provenance.exactOperationEvidenceDigests) !== canonicalJson(operations.map(operation => operation.evidenceDigest))
    || !/^[a-f0-9]{64}$/u.test(body.provenance?.proposalDigest ?? '')) {
    throw new ReadCapabilityError('read_capability_provenance_invalid', 'read capability evidence roots are incomplete');
  }
  if (body.verifierPlan?.maximumResponseBytes !== MAX_VERIFIED_READ_RESPONSE_BYTES) {
    throw new ReadCapabilityError('read_capability_policy_invalid', 'read capability response budget does not match policy');
  }
  const candidateCore = {
    proposalDigest: body.provenance.proposalDigest,
    argumentContract: body.argumentContract,
    operations,
    transitions: body.operationGraph.transitions,
  };
  if (body.candidateDigest !== sha256(canonicalJson(candidateCore))
    || body.invalidationKeys?.artifactDigest !== body.artifactDigest
    || body.invalidationKeys?.candidateDigest !== body.candidateDigest
    || body.invalidationKeys?.origin !== body.origin
    || body.invalidationKeys?.sessionScopeId !== body.sessionScopeId
    || body.invalidationKeys?.securityPolicyVersion !== body.securityPolicyVersion) {
    throw new ReadCapabilityError('read_capability_invalidation_invalid', 'read capability content or invalidation roots do not match');
  }
}

export function validateReadCapabilityForExecution(envelope, {
  trustedKeyIds,
  origin,
  sessionScopeId,
  artifactDigest,
  securityPolicyVersion = VERIFIED_READ_SECURITY_POLICY_VERSION,
} = {}) {
  const body = verifyCapability(envelope, { trustedKeyIds });
  if (body.capabilityClass !== 'read') throw new ReadCapabilityError('read_capability_class_invalid', 'capability is not a read capability');
  validateReadCapabilityGraph(body);
  if (body.origin !== origin) throw new ReadCapabilityError('read_capability_origin_stale', 'read capability origin is stale');
  if (body.sessionScopeId !== sessionScopeId) throw new ReadCapabilityError('read_capability_session_stale', 'read capability session is stale');
  if (body.artifactDigest !== artifactDigest) throw new ReadCapabilityError('read_capability_artifact_stale', 'read capability artifact set is stale');
  if (body.securityPolicyVersion !== securityPolicyVersion) throw new ReadCapabilityError('read_capability_policy_stale', 'read capability policy is stale');
  return body;
}

export function namedReadArguments(contract, values) {
  if (!contract || contract.schema !== 'apc-named-arguments.v1'
    || !values || typeof values !== 'object' || Array.isArray(values)) {
    throw new ReadCapabilityError('read_arguments_invalid', 'read arguments are invalid');
  }
  const supplied = Object.keys(values).sort();
  const expected = [...contract.names].sort();
  if (canonicalJson(supplied) !== canonicalJson(expected)) {
    throw new ReadCapabilityError('read_arguments_shape_mismatch', `expected exactly: ${contract.names.join(', ')}`);
  }
  const result = {};
  for (const name of contract.names) {
    const value = values[name];
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > contract.maximumUtf8BytesEach) {
      throw new ReadCapabilityError('read_argument_value_invalid', `argument ${name} must be a bounded string`);
    }
    result[name] = value;
  }
  return result;
}

function pointerValue(value, selector) {
  const marker = '$response.body#';
  if (!selector.startsWith(marker)) return undefined;
  const pointer = selector.slice(marker.length);
  if (!pointer || pointer === '/') return value;
  return pointer.split('/').slice(1).reduce((current, encoded) => {
    if (current === null || current === undefined) return undefined;
    const key = encoded.replaceAll('~1', '/').replaceAll('~0', '~');
    return current[key];
  }, value);
}

function responseBindingValue(binding, responses) {
  const response = responses.get(binding.operationId);
  if (response === undefined) {
    throw new ReadCapabilityError('read_response_dependency_missing', `response dependency ${binding.operationId} is unavailable`);
  }
  const resolved = binding.selectors
    .map(selector => pointerValue(response, selector))
    .filter(value => value !== undefined && (value === null || typeof value !== 'object'));
  const distinct = new Map(resolved.map(value => [canonicalJson(value), value]));
  if (distinct.size !== 1) {
    throw new ReadCapabilityError('read_response_binding_ambiguous', `response dependency ${binding.operationId} yielded ${distinct.size} distinct scalars`);
  }
  return [...distinct.values()][0];
}

export function materializeReadOperation(operation, capabilityBody, args, responses = new Map()) {
  const bindingMap = new Map(operation.bindings.map(binding => [binding.placeholder, binding]));
  let unresolved = false;
  const rawUrl = operation.urlTemplate.replace(PLACEHOLDER, (_match, placeholder) => {
    if (!bindingMap.has(placeholder)) {
      unresolved = true;
      return `{${placeholder}}`;
    }
    const binding = bindingMap.get(placeholder);
    if (binding.kind === 'response') return encodeURIComponent(String(responseBindingValue(binding, responses)));
    const value = String(args[binding.name]);
    if (binding.kind === 'argument-choice') {
      const equal = value === binding.comparedValue;
      const condition = binding.operator === '===' ? equal : !equal;
      return condition ? binding.whenTrue : binding.whenFalse;
    }
    if (binding.encoding === 'form-url-encoded') return encodeUrlSearchParam(value);
    return binding.encoding === 'angular-http-url-encoding-codec'
      ? encodeAngularHttpParam(value) : encodeURIComponent(value);
  });
  if (unresolved) throw new ReadCapabilityError('read_request_unresolved', `operation ${operation.id} URL is unresolved`);
  let url;
  try {
    url = new URL(rawUrl, capabilityBody.origin);
  } catch {
    throw new ReadCapabilityError('read_request_url_invalid', `operation ${operation.id} URL is invalid`);
  }
  if (url.origin !== capabilityBody.origin || url.username || url.password || url.hash) {
    throw new ReadCapabilityError('read_request_origin_escape', `operation ${operation.id} left its capability origin`);
  }
  const requestFact = {
    operationId: operation.id,
    method: 'GET',
    url: url.href,
    headers: validateReadRequestHeaders(operation.headers, { cachePolicy: operation.readCachePolicy }),
    ...(operation.readCachePolicy ? { readCachePolicy: clonePublic(operation.readCachePolicy) } : {}),
    bodySha256: sha256(Buffer.alloc(0)),
    bodyBytes: 0,
  };
  return { ...requestFact, body: null, requestDigest: sha256(canonicalJson(requestFact)) };
}

export function verifyReadResponse(response, operationId, operation = null) {
  if (!response || response.status < 200 || response.status >= 300 || !Buffer.isBuffer(response.body)) {
    throw new ReadCapabilityError('read_response_status_failed', `${operationId} did not return a successful bounded response`);
  }
  if (response.redirect || (Array.isArray(response.redirects) && response.redirects.length > 0)) {
    throw new ReadCapabilityError('read_response_redirect_refused', `${operationId} attempted a redirect outside its exact permit`);
  }
  if (response.body.length > MAX_VERIFIED_READ_RESPONSE_BYTES) {
    throw new ReadCapabilityError('read_response_budget_exceeded', `${operationId} exceeded the 2 MiB verified-response budget`);
  }
  const digest = sha256(response.body);
  if (response.bodySha256 !== digest) {
    throw new ReadCapabilityError('read_response_digest_mismatch', `${operationId} response body digest did not verify`);
  }
  let value;
  if (operation?.response?.documentReadContract) {
    value = verifyDocumentReadResponse(response, operation);
    return { value, bodySha256: digest, decodedBytes: response.body.length };
  }
  try {
    value = JSON.parse(response.body.toString('utf8'));
  } catch {
    throw new ReadCapabilityError('read_response_json_invalid', `${operationId} did not return JSON`);
  }
  return { value, bodySha256: digest, decodedBytes: response.body.length };
}
