import { createHash } from 'node:crypto';

import { test as isArazzoRuntimeExpression } from '@swaggerexpert/arazzo-runtime-expression';
import Ajv from 'ajv';

import { canonicalJson } from './canonical-json.mjs';
import { lowerReadCachePolicy, lowerReadRequestHeaders, validateReadRequestHeaders } from './read-request-headers.mjs';
import { validateAngularQueryFlowProof } from './angular-query-flow-proof.mjs';
import { validateApplicationUrlBindings } from './application-url-bindings.mjs';
import { analyzeApplicationFormRequestFlows } from './application-form-request-flow.mjs';
import { validateInteractionRequestSource } from './application-interaction-request-evidence.mjs';
import { validateApplicationPageDataReadSource } from './application-page-data-read-evidence.mjs';
import {
  compilePageDataOutputPlan, validatePageDataOutputPlan, validatePageDataOutputSelection,
} from './application-page-data-output.mjs';
import {
  compileInteractionOutputPlan, validateInteractionOutputPlan, validateInteractionOutputSelection,
} from './application-interaction-output.mjs';
import { validateDestinationProof } from './destination-proof.mjs';
import { validateDocumentReadContract, validateDocumentReadSource } from './application-document-read.mjs';
import { validateDirectResponseAccessor, validateDirectResponseAccessorSource } from './direct-response-accessor.mjs';
import {
  validateSourceOutputProjection, validateSourceOutputProjectionSource,
} from './source-output-projection.mjs';
import { validateApplicationIntentOutputSelection } from './application-intent-output.mjs';
import { VERIFIED_READ_SECURITY_POLICY_VERSION } from './read-policy.mjs';

const MAX_OPERATIONS = 4;
const SHA256_HEX = '^[a-f0-9]{64}$';
const PLACEHOLDER = /\{([^}]+)\}/gu;

const schema = {
  $id: 'https://apc.local/schemas/read-proof-state-v1.json',
  type: 'object',
  additionalProperties: false,
  required: [
    'schema',
    'status',
    'compilerVersion',
    'securityPolicyVersion',
    'intent',
    'origin',
    'sessionScopeId',
    'artifactDigest',
    'proposalDigest',
    'argumentContract',
    'operations',
    'transitions',
    'obligations',
  ],
  properties: {
    schema: { const: 'apc-read-proof-state.v1' },
    status: { const: 'proved' },
    compilerVersion: { const: '0.8.0' },
    securityPolicyVersion: { const: VERIFIED_READ_SECURITY_POLICY_VERSION },
    intent: { type: 'string', minLength: 1, maxLength: 2048 },
    origin: { type: 'string', minLength: 1, maxLength: 2048 },
    sessionScopeId: { type: 'string', minLength: 1, maxLength: 256 },
    artifactDigest: { type: 'string', pattern: SHA256_HEX },
    proposalDigest: { type: 'string', pattern: SHA256_HEX },
    argumentContract: {
      type: 'object',
      additionalProperties: false,
      required: ['schema', 'names', 'valueType', 'maximumUtf8BytesEach'],
      properties: {
        schema: { const: 'apc-named-arguments.v1' },
        names: { type: 'array', maxItems: 32, uniqueItems: true, items: { type: 'string', pattern: '^[A-Za-z_][A-Za-z0-9_.-]{0,63}$' } },
        valueType: { const: 'string' },
        maximumUtf8BytesEach: { const: 4096 },
      },
    },
    operations: {
      type: 'array',
      minItems: 1,
      maxItems: MAX_OPERATIONS,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'index', 'role', 'method', 'urlTemplate', 'baseResolution', 'destinationProof', 'bindings', 'representation', 'response', 'evidenceDigest'],
        properties: {
          id: { type: 'string', minLength: 1, maxLength: 128 },
          index: { type: 'integer', minimum: 0, maximum: MAX_OPERATIONS - 1 },
          role: { const: 'read' },
          method: { const: 'GET' },
          urlTemplate: { type: 'string', minLength: 1, maxLength: 8192 },
          headers: { type: 'object', maxProperties: 4, additionalProperties: { type: 'string', maxLength: 8192 } },
          readCachePolicy: { type: 'object' },
          baseResolution: { enum: ['document-url', 'absolute-url', 'transparent-fetch-wrapper', 'closed-client-chain', 'publisher-client-default', 'api-description', 'acquired-document'] },
          destinationProof: {
            type: 'object',
            additionalProperties: false,
            required: ['schema', 'status', 'kind', 'transport', 'targetOrigin', 'sourceClass', 'evidenceDigest'],
            properties: {
              schema: { const: 'apc-destination-proof.v1' },
              status: { const: 'proved' },
              kind: { enum: ['native-fetch', 'transparent-fetch-wrapper', 'closed-client-chain', 'publisher-sdk-endpoint-table', 'api-description', 'document-acquisition'] },
              transport: { enum: ['browser-fetch', 'framework-client', 'https-client', 'independent-description', 'http-document'] },
              targetOrigin: { type: 'string', minLength: 1, maxLength: 2048 },
              sourceClass: { type: 'string', minLength: 1, maxLength: 128 },
              evidenceDigest: { type: 'string', pattern: SHA256_HEX },
            },
          },
          bindings: {
            type: 'array',
            maxItems: 32,
            items: {
              oneOf: [
                {
                  type: 'object',
                  additionalProperties: false,
                  required: ['placeholder', 'kind', 'name'],
                  properties: {
                    placeholder: { type: 'string', minLength: 1, maxLength: 128 },
                    kind: { const: 'argument' },
                    name: { type: 'string', minLength: 1, maxLength: 64 },
                  },
                },
                {
                  type: 'object',
                  additionalProperties: false,
                  required: ['placeholder', 'kind', 'name', 'encoding', 'queryKey'],
                  properties: {
                    placeholder: { type: 'string', minLength: 1, maxLength: 128 },
                    kind: { const: 'argument' },
                    name: { type: 'string', minLength: 1, maxLength: 64 },
                    encoding: { const: 'angular-http-url-encoding-codec' },
                    queryKey: { type: 'string', pattern: '^[A-Za-z0-9_.~-]{1,128}$' },
                  },
                },
                {
                  type: 'object',
                  additionalProperties: false,
                  required: ['placeholder', 'kind', 'name', 'encoding', 'queryKey'],
                  properties: {
                    placeholder: { type: 'string', minLength: 1, maxLength: 128 },
                    kind: { const: 'argument' },
                    name: { type: 'string', minLength: 1, maxLength: 64 },
                    encoding: { const: 'form-url-encoded' },
                    queryKey: { type: 'string', maxLength: 512 },
                  },
                },
                {
                  type: 'object',
                  additionalProperties: false,
                  required: ['placeholder', 'kind', 'name', 'encoding'],
                  properties: {
                    placeholder: { type: 'string', minLength: 1, maxLength: 128 },
                    kind: { const: 'argument' },
                    name: { type: 'string', minLength: 1, maxLength: 64 },
                    encoding: { const: 'uri-component' },
                  },
                },
                {
                  type: 'object',
                  additionalProperties: false,
                  required: ['placeholder', 'kind', 'name', 'operator', 'comparedValue', 'whenTrue', 'whenFalse'],
                  properties: {
                    placeholder: { type: 'string', minLength: 1, maxLength: 128 },
                    kind: { const: 'argument-choice' },
                    name: { type: 'string', minLength: 1, maxLength: 64 },
                    operator: { enum: ['===', '!=='] },
                    comparedValue: { type: 'string', maxLength: 256 },
                    whenTrue: { type: 'string', maxLength: 2048 },
                    whenFalse: { type: 'string', maxLength: 2048 },
                  },
                },
                {
                  type: 'object',
                  additionalProperties: false,
                  required: ['placeholder', 'kind', 'operationId', 'selectors'],
                  properties: {
                    placeholder: { type: 'string', minLength: 1, maxLength: 128 },
                    kind: { const: 'response' },
                    operationId: { type: 'string', minLength: 1, maxLength: 128 },
                    selectors: { type: 'array', minItems: 1, maxItems: 8, uniqueItems: true, items: { type: 'string', minLength: 16, maxLength: 4096 } },
                  },
                },
              ],
            },
          },
          representation: { enum: ['source-map', 'bundle', 'api-description', 'html-document'] },
          response: { type: 'object' },
          evidenceDigest: { type: 'string', pattern: SHA256_HEX },
        },
      },
    },
    transitions: {
      type: 'array',
      maxItems: MAX_OPERATIONS - 1,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['fromOperationId', 'toOperationId', 'bindingName', 'selectorClass', 'selectors'],
        properties: {
          fromOperationId: { type: 'string', minLength: 1, maxLength: 128 },
          toOperationId: { type: 'string', minLength: 1, maxLength: 128 },
          bindingName: { type: 'string', minLength: 1, maxLength: 128 },
          selectorClass: { const: 'observed-projection' },
          selectors: { type: 'array', minItems: 1, maxItems: 8, uniqueItems: true, items: { type: 'string', minLength: 16, maxLength: 4096 } },
        },
      },
    },
    obligations: {
      type: 'array',
      minItems: 7,
      maxItems: 16,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'status', 'evidence'],
        properties: {
          id: { type: 'string', minLength: 1, maxLength: 128 },
          status: { const: 'satisfied' },
          evidence: { type: 'string', minLength: 1, maxLength: 4096 },
        },
      },
    },
  },
};

const ajv = new Ajv({ allErrors: true, strict: true });
const validateShape = ajv.compile(schema);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ReadProofStateError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'ReadProofStateError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function canonicalOrigin(input) {
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new ReadProofStateError('read_proof_origin_invalid', 'read proof requires a valid origin');
  }
  if (parsed.origin !== input || parsed.username || parsed.password || parsed.hash) {
    throw new ReadProofStateError('read_proof_origin_invalid', 'read proof origin must be canonical');
  }
  return parsed.origin;
}

function argumentNames(typedArguments) {
  if (!typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)) {
    throw new ReadProofStateError('read_proof_arguments_invalid', 'typed arguments must be an object');
  }
  const names = Object.keys(typedArguments).sort();
  for (const name of names) {
    if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(name)
      || typeof typedArguments[name] !== 'string'
      || Buffer.byteLength(typedArguments[name], 'utf8') > 4096) {
      throw new ReadProofStateError('read_proof_arguments_invalid', `argument ${name} is not a bounded named string`);
    }
  }
  return names;
}

function exactEvidence(operation) {
  if (operation.baseResolution === 'acquired-document') {
    try { validateDocumentReadContract(operation); return true; } catch { return false; }
  }
  if (!Array.isArray(operation.evidence) || operation.evidence.length === 0) return false;
  return operation.evidence.every(item => {
    if (!item || typeof item !== 'object') return false;
    if (item.provenance?.mode === 'source-map') {
      return item.provenance?.roundTripExact === true && item.provenance?.generatedAnchorValid === true;
    }
    if (item.provenance?.mode === 'api-description') {
      return item.provenance?.mode === 'api-description'
        && item.provenance?.validator === '@apidevtools/swagger-parser@12.1.0'
        && item.provenance?.externalReferencesResolved === false
        && item.provenance?.generatedAnchorValid === true
        && /^[a-f0-9]{64}$/u.test(item.provenance?.descriptionSha256 ?? '')
        && /^[a-f0-9]{64}$/u.test(item.provenance?.operationSha256 ?? '')
        && item.sha256 === item.provenance.operationSha256;
    }
    if (item.provenance?.mode === 'closed-client-flow') {
      const recognizedFramework = ['angular-functional-interceptors', 'angular-di-class-interceptors'].includes(item.provenance.framework)
        || item.provenance.framework === 'axios-webpack-default'
          && item.provenance.requestInterceptorChainClosed === true;
      return recognizedFramework
        && item.provenance.rootReceiverClosed === true
        && item.provenance.requestOptionsClosed === true
        && Array.isArray(item.provenance.barriers)
        && item.provenance.barriers.length === 0
        && item.provenance.generatedAnchorValid === true
        && /^[a-f0-9]{64}$/u.test(item.provenance?.chainDigest ?? '')
        && /^[a-f0-9]{64}$/u.test(item.provenance?.artifactSha256 ?? '')
        && /^[a-f0-9]{64}$/u.test(item.sha256 ?? '');
    }
    if (item.provenance?.mode === 'transparent-wrapper') {
      return typeof item.provenance.wrapperIdentity === 'string'
        && item.provenance.wrapperIdentity.length > 0
        && Array.isArray(item.provenance.parameterBindings)
        && Array.isArray(item.provenance.barriers)
        && item.provenance.barriers.length === 0
        && item.provenance.generatedAnchorValid === true
        && /^[a-f0-9]{64}$/u.test(item.provenance?.artifactSha256 ?? '')
        && /^[a-f0-9]{64}$/u.test(item.sha256 ?? '');
    }
    return item.provenance?.mode === 'direct'
      && item.provenance?.generatedAnchorValid === true
      && /^[a-f0-9]{64}$/u.test(item.provenance?.bundleSha256 ?? '')
      && /^[a-f0-9]{64}$/u.test(item.sha256 ?? '');
  });
}

function validSelector(selector) {
  return typeof selector === 'string'
    && selector.startsWith('$response.body#')
    && isArazzoRuntimeExpression(selector);
}

function transitionFor(proposal, index) {
  return proposal.transitions.find(item => item.fromStep === index - 1 && item.toStep === index) ?? null;
}

function unique(values) {
  return [...new Set(values)];
}

function lowerBindings(operation, index, proposal, names) {
  const placeholders = unique([...operation.urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]));
  let explicit;
  try {
    explicit = new Map(validateApplicationUrlBindings(operation.urlTemplate, operation.urlBindings ?? [])
      .map(binding => [binding.placeholder, binding]));
  } catch (error) {
    throw new ReadProofStateError('read_proof_url_binding_invalid', error.message);
  }
  const incoming = transitionFor(proposal, index);
  const bindings = [];
  const unresolved = [];
  let explicitUnresolved = false;
  for (const placeholder of placeholders) {
    const compiled = explicit.get(placeholder);
    if (compiled) {
      if (!names.includes(compiled.argumentName)) {
        unresolved.push(placeholder);
        explicitUnresolved = true;
      } else if (compiled.kind === 'uri-component-argument') {
        bindings.push({
          placeholder,
          kind: 'argument',
          name: compiled.argumentName,
          encoding: compiled.encoding,
        });
      } else if (compiled.kind === 'angular-query-value' || compiled.kind === 'url-search-param-value') {
        bindings.push({
          placeholder,
          kind: 'argument',
          name: compiled.argumentName,
          encoding: compiled.encoding,
          queryKey: compiled.queryKey,
        });
      } else {
        bindings.push({
          placeholder,
          kind: 'argument-choice',
          name: compiled.argumentName,
          operator: compiled.operator,
          comparedValue: compiled.comparedValue,
          whenTrue: compiled.whenTrue,
          whenFalse: compiled.whenFalse,
        });
      }
    } else if (incoming && placeholder === incoming.bindingName) {
      bindings.push({
        placeholder,
        kind: 'response',
        operationId: proposal.operations[incoming.fromStep].id,
        selectors: unique(incoming.selectorCandidates ?? [incoming.selector]),
      });
    } else if (names.includes(placeholder)) {
      bindings.push({ placeholder, kind: 'argument', name: placeholder });
    } else {
      unresolved.push(placeholder);
    }
  }
  const unconsumedArguments = names.filter(name => !bindings.some(binding => ['argument', 'argument-choice'].includes(binding.kind)
    && binding.name === name));
  if (!explicitUnresolved && unresolved.length === 1 && incoming && !bindings.some(binding => binding.kind === 'response')) {
    bindings.push({
      placeholder: unresolved.shift(),
      kind: 'response',
      operationId: proposal.operations[incoming.fromStep].id,
      selectors: unique(incoming.selectorCandidates ?? [incoming.selector]),
    });
  } else if (!explicitUnresolved && unresolved.length === 1 && unconsumedArguments.length === 1) {
    bindings.push({ placeholder: unresolved.shift(), kind: 'argument', name: unconsumedArguments[0] });
  }
  if (unresolved.length > 0) {
    throw new ReadProofStateError(
      'read_proof_binding_ambiguous',
      `operation ${operation.id} has unresolved placeholders: ${unresolved.join(', ')}`,
    );
  }
  return bindings.sort((left, right) => left.placeholder.localeCompare(right.placeholder));
}

function validateFormRequestSource(operation, sourceArtifacts) {
  const flow = operation.formRequestFlow;
  const document = operation.formRequestDocument;
  const entries = Array.isArray(sourceArtifacts) ? sourceArtifacts.filter(item => item.url === document?.url) : [];
  if (entries.length !== 1 || !Buffer.isBuffer(entries[0].body)
    || entries[0].bodySha256 !== document?.bodySha256 || sha256(entries[0].body) !== document?.bodySha256
    || operation.formRequestBaseUrl !== document.url) {
    throw new ReadProofStateError('read_proof_form_document_mismatch', 'form request base must match its exact current entry document');
  }
  const network = operation.evidence?.filter(item => item.role === 'network-call'
    && item.provenance?.mode === 'direct' && item.provenance.bundleSha256 === flow?.sourceSha256);
  const matches = network?.length === 1 && Array.isArray(sourceArtifacts)
    ? sourceArtifacts.filter(item => item.url === network[0].sourceUrl) : [];
  if (matches.length !== 1 || !Buffer.isBuffer(matches[0].body)
    || matches[0].body.length > 4 * 1024 * 1024 || matches[0].bodySha256 !== flow?.sourceSha256
    || sha256(matches[0].body) !== flow?.sourceSha256) {
    throw new ReadProofStateError('read_proof_form_source_missing', 'form request lowering requires exact current source bytes');
  }
  const source = matches[0].body.toString('utf8');
  const rederived = analyzeApplicationFormRequestFlows({ source }).flows.find(item => item.fetchStart === flow.fetchStart);
  let normalized = null;
  try {
    const base = new URL(operation.formRequestBaseUrl);
    if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password) throw new Error('invalid base');
    // Generated form placeholders occur only in query values. URL preserves
    // their braces; canonicalization still resolves the exact document base.
    normalized = new URL(flow.template, base).href;
  } catch {}
  const sourceNetwork = rederived?.anchors.find(item => item.role === 'network');
  if (!rederived || canonicalJson(rederived) !== canonicalJson(flow)
    || normalized !== operation.urlTemplate
    || canonicalJson(operation.urlBindings) !== canonicalJson(flow.urlBindings)
    || canonicalJson(operation.parameterNames) !== canonicalJson(flow.symbols)
    || !sourceNetwork || sourceNetwork.byteStart !== network[0].byteStart
    || sourceNetwork.byteEnd !== network[0].byteEnd || sourceNetwork.sha256 !== network[0].sha256) {
    throw new ReadProofStateError('read_proof_form_source_mismatch', 'form request differs from its freshly translated source flow');
  }
}

function sourceOutputValidationWitness(operation, projection) {
  return {
    schema: 'apc-read-source-validation.v1',
    sourceKind: 'source_output_projection',
    operationId: operation.id,
    projectionSchema: projection.schema,
    sourceUrl: projection.evidence.networkEvidence.sourceUrl,
    sourceSha256: projection.sourceSha256,
    projectionDigest: projection.projectionDigest,
    networkEvidenceDigest: projection.evidence.networkEvidenceDigest,
    ...(projection.schema === 'apc-source-output-projection.v2'
      ? { formRequestFlowDigest: projection.formRequestFlowDigest }
      : {}),
    qualification: 'source_retranslation_not_independent_semantic_or_native_proof',
  };
}

function directAccessorValidationWitness(operation, accessor) {
  return {
    schema: 'apc-read-source-validation.v1',
    sourceKind: 'direct_response_accessor',
    operationId: operation.id,
    accessorSchema: accessor.schema,
    sourceUrl: accessor.evidence.networkEvidence.sourceUrl,
    sourceSha256: accessor.sourceSha256,
    accessorDigest: accessor.accessorDigest,
    networkEvidenceDigest: accessor.evidence.networkEvidenceDigest,
    qualification: 'source_retranslation_not_independent_semantic_or_native_proof',
  };
}

export function readInteractionSourceValidationWitness(operation, plan) {
  return {
    schema: 'apc-read-source-validation.v1', sourceKind: 'interaction_output_plan',
    operationId: operation.id, planSchema: plan.schema,
    sourceUrl: plan.networkEvidence.sourceUrl, sourceSha256: plan.sourceSha256,
    planDigest: plan.planDigest, flowDigest: plan.flowDigest, presentationDigest: plan.presentationDigest,
    documentUrl: plan.entry.url, documentSha256: plan.entry.bodySha256,
    networkEvidenceDigest: sha256(canonicalJson(plan.networkEvidence)),
    qualification: 'source_retranslation_not_independent_semantic_or_native_proof',
  };
}

export function readPageDataSourceValidationWitness(operation, plan) {
  return {
    schema: 'apc-read-source-validation.v1', sourceKind: 'page_data_output_plan',
    operationId: operation.id, planSchema: plan.schema,
    sourceUrl: plan.networkEvidence.sourceUrl, sourceSha256: plan.sourceSha256,
    planDigest: plan.planDigest, flowDigest: plan.flowDigest,
    documentUrl: plan.entry.url, documentSha256: plan.entry.bodySha256,
    networkEvidenceDigest: sha256(canonicalJson(plan.networkEvidence)),
    qualification: 'source_retranslation_not_independent_semantic_or_native_proof',
  };
}

function assertProposal(proposal, origin, names, sourceArtifacts, sourceValidationObserver = null) {
  if (!proposal || proposal.schema !== 'uwc-app-capability-proposal.v1'
    || proposal.dispatchAuthority !== false
    || proposal.executionReadiness?.ready !== true
    || !Array.isArray(proposal.operations)
    || proposal.operations.length < 1
    || proposal.operations.length > MAX_OPERATIONS
    || proposal.destinationOrigin !== origin) {
    throw new ReadProofStateError('read_proof_proposal_incomplete', 'R18 proposal is not a complete bounded read plan');
  }
  if (!/^[a-f0-9]{64}$/u.test(proposal.artifactSetSha256 ?? '')) {
    throw new ReadProofStateError('read_proof_artifact_invalid', 'R18 proposal has no exact artifact-set digest');
  }
  const ids = new Set();
  const sourceValidation = [];
  for (const operation of proposal.operations) {
    let formRequestValidated = false;
    let destinationProved = false;
    try {
      validateDestinationProof(operation);
      destinationProved = operation.destinationProof.targetOrigin === origin;
    } catch {}
    if (!operation?.id || ids.has(operation.id) || operation.method !== 'GET'
      || operation.effectClass !== 'read' || !operation.urlTemplate
      || !['document-url', 'absolute-url', 'transparent-fetch-wrapper', 'closed-client-chain', 'publisher-client-default', 'api-description', 'acquired-document'].includes(operation.baseResolution)
      || !destinationProved
      || !exactEvidence(operation)) {
      throw new ReadProofStateError('read_proof_operation_unproved', 'every operation must be a unique evidenced GET');
    }
    ids.add(operation.id);
    if (operation.baseResolution === 'acquired-document' || operation.response?.documentReadContract) {
      if (proposal.operations.length !== 1 || names.length !== 0 || proposal.transitions.length !== 0) {
        throw new ReadProofStateError('read_document_plan_unbounded', 'document read is one explicit zero-argument operation');
      }
      sourceValidation.push(validateDocumentReadSource(operation, sourceArtifacts));
    }
    const hasInteraction = ['interactionRequestFlow', 'interactionRequestBaseUrl',
      'interactionRequestDocument', 'interactionPresentation'].some(key => Object.hasOwn(operation, key))
      || ['interactionOutputPlan', 'interactionOutputSelection', 'interactionOutputBinding']
        .some(key => Object.hasOwn(operation.response ?? {}, key));
    const hasPageData = ['pageDataReadFlow', 'pageDataReadBaseUrl', 'pageDataReadDocument']
      .some(key => Object.hasOwn(operation, key))
      || ['pageDataOutputPlan', 'pageDataOutputSelection', 'pageDataOutputBinding']
        .some(key => Object.hasOwn(operation.response ?? {}, key));
    if (hasPageData) {
      if (hasInteraction || ['formRequestFlow', 'formRequestBaseUrl', 'formRequestDocument']
        .some(key => Object.hasOwn(operation, key))
        || ['directAccessor', 'directAccessorBinding', 'sourceOutputProjection', 'sourceOutputSelection',
          'sourceOutputBinding', 'pageDataOutputBinding'].some(key => Object.hasOwn(operation.response ?? {}, key))) {
        throw new ReadProofStateError('read_proof_page_data_ambiguous', 'page-data output cannot carry another projection or a caller-supplied execution binding');
      }
      try {
        const { flow } = validateApplicationPageDataReadSource(operation, sourceArtifacts);
        const artifact = sourceArtifacts.find(item => item.url === flow.document.url);
        const entry = { url: artifact.url, body: artifact.body, bodySha256: artifact.bodySha256 };
        const currentPlan = compilePageDataOutputPlan({ operation, flow, entry });
        if (canonicalJson(currentPlan) !== canonicalJson(operation.response?.pageDataOutputPlan ?? null)) {
          throw new Error('page-data output plan differs from current source and document');
        }
        const selected = validatePageDataOutputSelection({ selection: operation.response.pageDataOutputSelection,
          plan: currentPlan, intent: proposal.intent, artifactSetSha256: proposal.artifactSetSha256 });
        if (!selected || operation.response.pageDataOutputSelection.status !== 'selected') {
          throw new Error('page-data output selection is unavailable');
        }
        sourceValidation.push(readPageDataSourceValidationWitness(operation, currentPlan));
      } catch (error) {
        throw new ReadProofStateError('read_proof_page_data_source_invalid', error.code ?? error.message);
      }
    }
    if (hasInteraction) {
      if (Object.hasOwn(operation, 'formRequestFlow')
        || ['directAccessor', 'directAccessorBinding', 'sourceOutputProjection', 'sourceOutputSelection',
          'sourceOutputBinding', 'interactionOutputBinding'].some(key => Object.hasOwn(operation.response ?? {}, key))) {
        throw new ReadProofStateError('read_proof_interaction_ambiguous', 'interaction output cannot carry another projection or a caller-supplied execution binding');
      }
      try {
        const { flow, presentation } = validateInteractionRequestSource(operation, sourceArtifacts);
        const currentPlan = compileInteractionOutputPlan({ operation, flow, presentation });
        if (canonicalJson(currentPlan) !== canonicalJson(operation.response?.interactionOutputPlan ?? null)) {
          throw new Error('interaction output plan differs from current source and document');
        }
        const selected = validateInteractionOutputSelection({ selection: operation.response.interactionOutputSelection,
          plan: currentPlan, intent: proposal.intent, artifactSetSha256: proposal.artifactSetSha256 });
        if (!selected || operation.response.interactionOutputSelection.status !== 'selected') {
          throw new Error('interaction output selection is unavailable');
        }
        sourceValidation.push(readInteractionSourceValidationWitness(operation, currentPlan));
      } catch (error) {
        throw new ReadProofStateError('read_proof_interaction_source_invalid', error.code ?? error.message);
      }
    }
    if (Object.hasOwn(operation, 'formRequestFlow') || Object.hasOwn(operation, 'formRequestBaseUrl')
      || Object.hasOwn(operation, 'formRequestDocument')) {
      validateFormRequestSource(operation, sourceArtifacts);
      formRequestValidated = true;
    }
    if (Object.hasOwn(operation, 'readCachePolicy')) {
      throw new ReadProofStateError('read_proof_cache_policy_injected', 'read cache policy is produced only by source-contract lowering');
    }
    try {
      lowerReadRequestHeaders(operation);
    } catch (error) {
      throw new ReadProofStateError('read_proof_headers_unproved', error.message);
    }
    if (Object.hasOwn(operation.response ?? {}, 'directAccessorBinding')) {
      throw new ReadProofStateError('read_proof_accessor_binding_invalid', 'accessor execution binding is produced only by read lowering');
    }
    if (Object.hasOwn(operation.response ?? {}, 'sourceOutputBinding')) {
      throw new ReadProofStateError('read_proof_output_binding_invalid', 'output execution binding is produced only by read lowering');
    }
    if (Object.hasOwn(operation.response ?? {}, 'sourceOutputProjection')) {
      if (Object.hasOwn(operation.response ?? {}, 'directAccessor')) {
        throw new ReadProofStateError('read_proof_output_ambiguous', 'read operation has competing source projections');
      }
      const projection = validateSourceOutputProjection(operation.response.sourceOutputProjection, {
        operationId: operation.id, operationEvidence: operation.evidence,
      });
      const matches = Array.isArray(sourceArtifacts) ? sourceArtifacts.filter(artifact => (
        artifact?.url === projection.evidence.networkEvidence.sourceUrl
      )) : [];
      if (matches.length !== 1 || !Buffer.isBuffer(matches[0].body)
        || matches[0].body.length > 4 * 1024 * 1024
        || matches[0].bodySha256 !== projection.sourceSha256) {
        throw new ReadProofStateError('read_proof_output_source_missing', 'output lowering requires one exact current source artifact');
      }
      const bytes = Buffer.from(matches[0].body);
      if (sha256(bytes) !== projection.sourceSha256) {
        throw new ReadProofStateError('read_proof_output_source_mismatch', 'output source artifact failed its byte digest');
      }
      validateSourceOutputProjectionSource(projection, {
        source: bytes.toString('utf8'), operation, artifactSha256: projection.sourceSha256,
      });
      const hasSelection = Object.hasOwn(operation.response ?? {}, 'sourceOutputSelection');
      if (projection.schema === 'apc-source-output-projection.v2') {
        if (!formRequestValidated || operation.formRequestFlow?.flowDigest !== projection.formRequestFlowDigest) {
          throw new ReadProofStateError(
            'read_proof_output_form_flow_unproved',
            'v2 output projection requires the exact freshly translated form request flow',
          );
        }
        if (!hasSelection) {
          throw new ReadProofStateError('read_proof_output_selection_unproved', 'v2 output projection requires a selected intent output');
        }
        let selected;
        try {
          selected = validateApplicationIntentOutputSelection(operation.response.sourceOutputSelection, {
            intent: proposal.intent,
            projection,
            operationId: operation.id,
            artifactSetSha256: proposal.artifactSetSha256,
          });
        } catch (error) {
          throw new ReadProofStateError('read_proof_output_selection_invalid', error.code ?? 'v2 output selection is invalid');
        }
        if (!selected || operation.response.sourceOutputSelection.status !== 'selected') {
          throw new ReadProofStateError('read_proof_output_selection_unproved', 'v2 output projection requires one selected candidate');
        }
      } else if (hasSelection) {
        throw new ReadProofStateError('read_proof_output_selection_invalid', 'legacy output projection cannot carry a v2 selection');
      }
      sourceValidation.push(sourceOutputValidationWitness(operation, projection));
    } else if (Object.hasOwn(operation.response ?? {}, 'sourceOutputSelection')) {
      throw new ReadProofStateError('read_proof_output_selection_invalid', 'output selection requires a source output projection');
    }
    if (Object.hasOwn(operation.response ?? {}, 'directAccessor')) {
      const accessor = validateDirectResponseAccessor(operation.response.directAccessor, {
        operationId: operation.id,
        argumentNames: names,
        operationEvidence: operation.evidence,
      });
      const matches = Array.isArray(sourceArtifacts) ? sourceArtifacts.filter(artifact => (
        artifact?.url === accessor.evidence.networkEvidence.sourceUrl
      )) : [];
      if (matches.length !== 1 || !Buffer.isBuffer(matches[0].body)
        || matches[0].body.length > 4 * 1024 * 1024
        || matches[0].bodySha256 !== accessor.sourceSha256) {
        throw new ReadProofStateError('read_proof_accessor_source_missing', 'accessor lowering requires one exact current source artifact');
      }
      const bytes = Buffer.from(matches[0].body);
      if (sha256(bytes) !== accessor.sourceSha256) {
        throw new ReadProofStateError('read_proof_accessor_source_mismatch', 'accessor source artifact failed its byte digest');
      }
      validateDirectResponseAccessorSource(accessor, {
        source: bytes.toString('utf8'),
        operation,
        artifactSha256: accessor.sourceSha256,
      });
      sourceValidation.push(directAccessorValidationWitness(operation, accessor));
    }
    if (operation.urlBindings) {
      try {
        validateApplicationUrlBindings(operation.urlTemplate, operation.urlBindings);
      } catch (error) {
        throw new ReadProofStateError('read_proof_url_binding_invalid', error.message);
      }
    }
    if (operation.queryFlowProof) {
      let queryProof;
      try {
        queryProof = validateAngularQueryFlowProof(operation.queryFlowProof);
      } catch (error) {
        throw new ReadProofStateError('read_proof_query_flow_invalid', error.message);
      }
      if (!operation.urlBindings?.some(binding => binding.kind === 'angular-query-value')
        || canonicalJson(operation.urlBindings.filter(binding => binding.kind === 'angular-query-value'))
          !== canonicalJson(queryProof.entries)
        || !operation.evidence.some(item => item.provenance?.queryFlowProofSha256 === queryProof.proofSha256)) {
        throw new ReadProofStateError('read_proof_query_flow_invalid', 'query proof is not bound to exact operation evidence');
      }
    }
    let target;
    try {
      target = new URL(operation.urlTemplate.replace(PLACEHOLDER, 'apc-proof-value'), origin);
    } catch {
      throw new ReadProofStateError('read_proof_url_invalid', `operation ${operation.id} URL template is invalid`);
    }
    if (target.origin !== origin || target.username || target.password || target.hash) {
      throw new ReadProofStateError('read_proof_origin_escape', `operation ${operation.id} leaves the capability origin`);
    }
  }
  for (const transition of proposal.transitions ?? []) {
    const selectors = unique(transition.selectorCandidates ?? [transition.selector]);
    if (transition.selectorClass !== 'observed-projection'
      || !Number.isInteger(transition.fromStep)
      || transition.toStep !== transition.fromStep + 1
      || !proposal.operations[transition.fromStep]
      || !proposal.operations[transition.toStep]
      || selectors.length < 1
      || selectors.some(selector => !validSelector(selector))) {
      throw new ReadProofStateError('read_proof_transition_unproved', 'response transitions require observed Arazzo-compatible projections');
    }
  }
  for (let index = 0; index < proposal.operations.length; index += 1) {
    lowerBindings(proposal.operations[index], index, proposal, names);
  }
  for (const witness of sourceValidation) sourceValidationObserver?.(JSON.parse(canonicalJson(witness)));
}

export function translateReadProofState({
  proposal,
  origin,
  sessionScopeId,
  arguments: typedArguments = {},
  sourceArtifacts = [],
  sourceValidationObserver = null,
  compilerVersion = '0.8.0',
  securityPolicyVersion = VERIFIED_READ_SECURITY_POLICY_VERSION,
} = {}) {
  const normalizedOrigin = canonicalOrigin(origin);
  if (typeof sessionScopeId !== 'string' || sessionScopeId.length === 0 || Buffer.byteLength(sessionScopeId, 'utf8') > 256) {
    throw new ReadProofStateError('read_proof_session_invalid', 'read proof requires a bounded opaque session scope');
  }
  if (sourceValidationObserver !== null && typeof sourceValidationObserver !== 'function') {
    throw new ReadProofStateError('read_proof_source_validation_observer_invalid', 'source validation observer must be a function');
  }
  const names = argumentNames(typedArguments);
  assertProposal(proposal, normalizedOrigin, names, sourceArtifacts, sourceValidationObserver);
  const operations = proposal.operations.map((operation, index) => ({
    id: operation.id,
    index,
    role: 'read',
    method: 'GET',
    urlTemplate: operation.urlTemplate,
    ...(lowerReadCachePolicy(operation) ? { readCachePolicy: lowerReadCachePolicy(operation) } : {}),
    ...(Object.keys(lowerReadRequestHeaders(operation)).length > 0
      ? { headers: lowerReadRequestHeaders(operation) } : {}),
    baseResolution: operation.baseResolution,
    destinationProof: JSON.parse(canonicalJson(operation.destinationProof)),
    bindings: lowerBindings(operation, index, proposal, names),
    representation: operation.representation,
    response: {
      ...JSON.parse(canonicalJson(operation.response ?? {})),
      ...(operation.response?.pageDataOutputPlan ? {
        pageDataOutputBinding: {
          schema: 'apc-read-page-data-output-binding.v1', operationId: operation.id,
          planDigest: operation.response.pageDataOutputPlan.planDigest,
          selectionDigest: operation.response.pageDataOutputSelection.selectionDigest,
          operationEvidenceDigest: sha256(canonicalJson(operation.evidence)),
        },
      } : {}),
      ...(operation.response?.interactionOutputPlan ? {
        interactionOutputBinding: {
          schema: 'apc-read-interaction-output-binding.v1', operationId: operation.id,
          planDigest: operation.response.interactionOutputPlan.planDigest,
          selectionDigest: operation.response.interactionOutputSelection.selectionDigest,
          operationEvidenceDigest: sha256(canonicalJson(operation.evidence)),
        },
      } : {}),
      ...(operation.response?.directAccessor ? {
        directAccessorBinding: {
          schema: 'apc-read-accessor-binding.v1',
          operationId: operation.id,
          accessorDigest: operation.response.directAccessor.accessorDigest,
          operationEvidenceDigest: sha256(canonicalJson(operation.evidence)),
        },
      } : {}),
      ...(operation.response?.sourceOutputProjection ? {
        sourceOutputBinding: {
          schema: 'apc-read-source-output-binding.v1',
          operationId: operation.id,
          projectionDigest: operation.response.sourceOutputProjection.projectionDigest,
          operationEvidenceDigest: sha256(canonicalJson(operation.evidence)),
          ...(operation.response.sourceOutputProjection.schema === 'apc-source-output-projection.v2' ? {
            selectionDigest: operation.response.sourceOutputSelection.selectionDigest,
          } : {}),
        },
      } : {}),
    },
    evidenceDigest: sha256(canonicalJson(operation.evidence)),
  }));
  const transitions = (proposal.transitions ?? []).map(transition => ({
    fromOperationId: proposal.operations[transition.fromStep].id,
    toOperationId: proposal.operations[transition.toStep].id,
    bindingName: transition.bindingName,
    selectorClass: transition.selectorClass,
    selectors: unique(transition.selectorCandidates ?? [transition.selector]),
  }));
  const proofState = {
    schema: 'apc-read-proof-state.v1',
    status: 'proved',
    compilerVersion,
    securityPolicyVersion,
    intent: proposal.intent,
    origin: normalizedOrigin,
    sessionScopeId,
    artifactDigest: proposal.artifactSetSha256,
    proposalDigest: sha256(canonicalJson(proposal)),
    argumentContract: {
      schema: 'apc-named-arguments.v1',
      names,
      valueType: 'string',
      maximumUtf8BytesEach: 4096,
    },
    operations,
    transitions,
    obligations: [
      { id: 'bounded-plan', status: 'satisfied', evidence: `${operations.length}/${MAX_OPERATIONS} operations` },
      { id: 'read-only-effects', status: 'satisfied', evidence: 'all operations are GET reads' },
      { id: 'single-destination-authority', status: 'satisfied', evidence: normalizedOrigin },
      { id: 'artifact-identity', status: 'satisfied', evidence: proposal.artifactSetSha256 },
      { id: 'exact-source-evidence', status: 'satisfied', evidence: `${operations.length} evidenced operations` },
      { id: 'typed-input-closure', status: 'satisfied', evidence: `${names.length} named arguments` },
      { id: 'response-transition-grammar', status: 'satisfied', evidence: `${transitions.length} Arazzo-compatible transitions` },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'proposal carried no dispatch authority' },
    ],
  };
  validateReadProofState(proofState);
  return proofState;
}

// The current-byte proof is established before lowering. This check preserves
// its evidence and intent bindings inside the signed operation.
function validateReadPageDataOutputBinding(operation, {
  intent = null,
  artifactSetSha256 = null,
} = {}) {
  const response = operation.response ?? {};
  if (['pageDataOutputPlan', 'pageDataOutputSelection', 'pageDataOutputBinding']
    .some(key => Object.hasOwn(response, key))) {
    if (['interactionOutputPlan', 'interactionOutputSelection', 'interactionOutputBinding',
      'sourceOutputProjection', 'sourceOutputBinding', 'sourceOutputSelection', 'directAccessor', 'directAccessorBinding']
      .some(key => Object.hasOwn(response, key))) {
      throw new ReadProofStateError('read_proof_page_data_ambiguous', 'lowered page-data read has competing output projections');
    }
    const plan = validatePageDataOutputPlan(response.pageDataOutputPlan, { operationId: operation.id });
    const selected = validatePageDataOutputSelection({ selection: response.pageDataOutputSelection, plan, intent, artifactSetSha256 });
    if (!selected || response.pageDataOutputSelection.status !== 'selected') {
      throw new ReadProofStateError('read_proof_page_data_selection_invalid', 'page-data read requires a selected output before dispatch');
    }
    const expected = { schema: 'apc-read-page-data-output-binding.v1', operationId: operation.id,
      planDigest: plan.planDigest, selectionDigest: response.pageDataOutputSelection.selectionDigest,
      operationEvidenceDigest: operation.evidenceDigest };
    if (canonicalJson(response.pageDataOutputBinding ?? null) !== canonicalJson(expected)
      || plan.operationEvidenceDigest !== operation.evidenceDigest) {
      throw new ReadProofStateError('read_proof_page_data_binding_invalid', 'page-data output is detached from signed operation evidence');
    }
  }
}

// Returns the exact selected expression only after it is rebound to the
// signed-proof intent, artifact set, operation, and source projection. This
// is still source-declared presentation, not a semantic verifier or authority.
export function validateReadSourceOutputSelectionBinding(operation, {
  intent = null,
  artifactSetSha256 = null,
} = {}) {
  const response = operation.response ?? {};
  const hasProjection = Object.hasOwn(response, 'sourceOutputProjection');
  const hasSelection = Object.hasOwn(response, 'sourceOutputSelection');
  if (!hasProjection) {
    if (hasSelection) {
      throw new ReadProofStateError('read_proof_output_selection_invalid', 'output selection requires a source output projection');
    }
    return null;
  }
  const projection = validateSourceOutputProjection(response.sourceOutputProjection, { operationId: operation.id });
  if (projection.schema !== 'apc-source-output-projection.v2') {
    if (hasSelection) {
      throw new ReadProofStateError('read_proof_output_selection_invalid', 'legacy output projection cannot carry a v2 selection');
    }
    return null;
  }
  if (typeof intent !== 'string' || !intent || !/^[a-f0-9]{64}$/u.test(artifactSetSha256 ?? '') || !hasSelection) {
    throw new ReadProofStateError('read_proof_output_selection_invalid', 'v2 output selection lacks proof intent or artifact identity');
  }
  const selection = validateApplicationIntentOutputSelection(response.sourceOutputSelection, {
    intent, projection, operationId: operation.id, artifactSetSha256,
  });
  if (!selection || response.sourceOutputSelection.status !== 'selected') {
    throw new ReadProofStateError('read_proof_output_selection_invalid', 'v2 output selection is not selected');
  }
  return selection;
}

// This binds an already source-checked accessor to the lowered operation. It
// preserves the existing compiler/signature trust boundary; it is neither an
// independent source witness nor a GoalContract success receipt.
export function validateReadResponseAccessorBinding(operation, argumentNames, {
  intent = null,
  artifactSetSha256 = null,
} = {}) {
  validateReadPageDataOutputBinding(operation, { intent, artifactSetSha256 });
  const response = operation.response ?? {};
  if (['interactionOutputPlan', 'interactionOutputSelection', 'interactionOutputBinding']
    .some(key => Object.hasOwn(response, key))) {
    if (['sourceOutputProjection', 'sourceOutputBinding', 'sourceOutputSelection', 'directAccessor', 'directAccessorBinding']
      .some(key => Object.hasOwn(response, key))) {
      throw new ReadProofStateError('read_proof_interaction_ambiguous', 'lowered interaction has competing output projections');
    }
    const plan = validateInteractionOutputPlan(response.interactionOutputPlan, { operationId: operation.id });
    const selected = validateInteractionOutputSelection({ selection: response.interactionOutputSelection, plan, intent, artifactSetSha256 });
    if (!selected || response.interactionOutputSelection.status !== 'selected') {
      throw new ReadProofStateError('read_proof_interaction_selection_invalid', 'interaction requires a selected output before dispatch');
    }
    const expected = { schema: 'apc-read-interaction-output-binding.v1', operationId: operation.id,
      planDigest: plan.planDigest, selectionDigest: response.interactionOutputSelection.selectionDigest,
      operationEvidenceDigest: operation.evidenceDigest };
    if (canonicalJson(response.interactionOutputBinding ?? null) !== canonicalJson(expected)
      || plan.operationEvidenceDigest !== operation.evidenceDigest) {
      throw new ReadProofStateError('read_proof_interaction_binding_invalid', 'interaction output is detached from signed operation evidence');
    }
  }
  if (Object.hasOwn(response, 'sourceOutputProjection') || Object.hasOwn(response, 'sourceOutputBinding')
    || Object.hasOwn(response, 'sourceOutputSelection')) {
    if (Object.hasOwn(response, 'directAccessor') || Object.hasOwn(response, 'directAccessorBinding')) {
      throw new ReadProofStateError('read_proof_output_ambiguous', 'lowered read has competing source projections');
    }
    const projection = validateSourceOutputProjection(response.sourceOutputProjection, { operationId: operation.id });
    const selection = validateReadSourceOutputSelectionBinding(operation, { intent, artifactSetSha256 });
    const expected = {
      schema: 'apc-read-source-output-binding.v1', operationId: operation.id,
      projectionDigest: projection.projectionDigest, operationEvidenceDigest: operation.evidenceDigest,
      ...(selection ? { selectionDigest: response.sourceOutputSelection.selectionDigest } : {}),
    };
    if (canonicalJson(response.sourceOutputBinding ?? null) !== canonicalJson(expected)) {
      throw new ReadProofStateError('read_proof_output_binding_invalid', 'output projection is detached from lowered operation evidence');
    }
  }
  if (!Object.hasOwn(response, 'directAccessor')
    && !Object.hasOwn(response, 'directAccessorBinding')) return;
  const accessor = validateDirectResponseAccessor(response.directAccessor, {
    operationId: operation.id,
    argumentNames,
  });
  const expected = {
    schema: 'apc-read-accessor-binding.v1',
    operationId: operation.id,
    accessorDigest: accessor.accessorDigest,
    operationEvidenceDigest: operation.evidenceDigest,
  };
  if (canonicalJson(response.directAccessorBinding ?? null) !== canonicalJson(expected)) {
    throw new ReadProofStateError('read_proof_accessor_binding_invalid', 'response accessor is detached from the lowered operation evidence');
  }
}

export function validateReadProofState(proofState) {
  if (!validateShape(proofState)) {
    throw new ReadProofStateError('read_proof_shape_invalid', 'read proof state failed its fixed schema', {
      errors: validateShape.errors?.map(error => ({ instancePath: error.instancePath, keyword: error.keyword, message: error.message })),
    });
  }
  const ids = new Set(proofState.operations.map(operation => operation.id));
  for (const operation of proofState.operations) {
    if (operation.baseResolution === 'acquired-document' || operation.response?.documentReadContract) {
      validateDocumentReadContract(operation);
      if (proofState.operations.length !== 1 || proofState.argumentContract.names.length || proofState.transitions.length) {
        throw new ReadProofStateError('read_document_plan_unbounded', 'document read cannot carry other operations or arguments');
      }
    }
  }
  if (ids.size !== proofState.operations.length
    || proofState.operations.some((operation, index) => operation.index !== index)
    || proofState.transitions.some(transition => !ids.has(transition.fromOperationId) || !ids.has(transition.toOperationId))) {
    throw new ReadProofStateError('read_proof_graph_invalid', 'read proof graph identities or order are invalid');
  }
  for (const operation of proofState.operations) {
    try {
      validateReadRequestHeaders(operation.headers, { cachePolicy: operation.readCachePolicy });
    } catch (error) {
      throw new ReadProofStateError('read_proof_headers_unproved', error.message);
    }
    validateReadResponseAccessorBinding(operation, proofState.argumentContract.names, {
      intent: proofState.intent,
      artifactSetSha256: proofState.artifactDigest,
    });
    if (operation.destinationProof.targetOrigin !== proofState.origin
      || operation.destinationProof.evidenceDigest !== operation.evidenceDigest) {
      throw new ReadProofStateError('read_proof_destination_invalid', `operation ${operation.id} destination proof is stale`);
    }
    const placeholders = unique([...operation.urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1])).sort();
    const bound = operation.bindings.map(binding => binding.placeholder).sort();
    if (canonicalJson(placeholders) !== canonicalJson(bound)) {
      throw new ReadProofStateError('read_proof_binding_incomplete', `operation ${operation.id} bindings do not close its URL template`);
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
      throw new ReadProofStateError(
        'read_proof_url_binding_invalid',
        `operation ${operation.id} query binding is invalid: ${error.message}`,
      );
    }
    for (const binding of operation.bindings.filter(item => item.kind === 'response')) {
      if (!ids.has(binding.operationId) || binding.selectors.some(selector => !validSelector(selector))) {
        throw new ReadProofStateError('read_proof_transition_invalid', `operation ${operation.id} has an invalid response binding`);
      }
    }
  }
  return proofState;
}

export const readProofStateSchema = Object.freeze(schema);
