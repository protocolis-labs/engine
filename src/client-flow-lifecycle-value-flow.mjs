import { createHash } from 'node:crypto';

import {
  validateApplicationBrokerLifecycleOperationErasureReconciliation,
  validateApplicationBrokerOperationErasureReconciliation,
} from './application-broker-operation-erasure.mjs';
import {
  validateApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  validateApplicationBrokerLifecycleReadSecurityAttestation,
} from './application-broker-lifecycle-read-security.mjs';
import { validateApplicationUrlBindings } from './application-url-bindings.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';
import {
  validateClientFlowLifecycleEvidenceBridge,
} from './client-flow-lifecycle-evidence-bridge.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import {
  compilePublicOmitFetchContractReconciliation,
} from './public-omit-fetch-reconciliation.mjs';

const PROOF_VERSION = 'r44g-e-b5i1b1-c3-request-value-flow-v1';
const SHA256_RE = /^[a-f0-9]{64}$/u;
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const URL_PLACEHOLDER = /\{([^}]+)\}/gu;
const AUTHORITY_HEADERS = new Set([
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-api-key',
]);
const PUBLIC_DECLARED_HEADERS = new Set(['accept', 'content-type']);
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;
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

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function codeUnitCompare(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function canonicalCompare(left, right) {
  return codeUnitCompare(productJson(left), productJson(right));
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function sortedUnique(values) {
  return Array.isArray(values) && values.length === new Set(values).size
    && sameJson(values, [...values].sort());
}

function scalar(value) {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

function publicHeaderValue(value) {
  return value?.kind === 'literal' && typeof value.value === 'string'
    && Buffer.byteLength(value.value, 'utf8') <= 8 * 1024
    && !/[\r\n]/u.test(value.value);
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

function dependencyPath(graph, fromId, targetId, seen = new Set()) {
  if (fromId === targetId) return true;
  if (seen.has(fromId)) return false;
  seen.add(fromId);
  const node = graph.nodes.find(item => item.id === fromId);
  return node?.dependencies.some(dependency => (
    dependencyPath(graph, dependency, targetId, seen)
  )) ?? false;
}

function graphOutputAtom(graph, nodeId, outputName, field) {
  const node = graph.nodes.find(item => item.id === nodeId);
  const outputs = node?.response?.outputs?.filter(item => item.name === outputName) ?? [];
  if (outputs.length !== 1 || outputs[0].valueType !== 'scalar') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_output_unproved',
      `${field} is not one exact declared scalar graph output`,
    );
  }
  return {
    kind: 'response',
    nodeId,
    output: outputName,
    selector: outputs[0].selector,
  };
}

function graphSelectorAtom(graph, nodeId, selector, field) {
  const node = graph.nodes.find(item => item.id === nodeId);
  const outputs = node?.response?.outputs?.filter(item => item.selector === selector) ?? [];
  if (outputs.length !== 1 || outputs[0].valueType !== 'scalar') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_output_unproved',
      `${field} is not one exact declared scalar graph selector`,
    );
  }
  return {
    kind: 'response',
    nodeId,
    output: outputs[0].name,
    selector,
  };
}

function expectedAtom(graph, expected, field) {
  if (expected?.kind === 'argument') {
    return { kind: 'argument', name: expected.name };
  }
  if (expected?.kind === 'literal') {
    if (!scalar(expected.value)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_literal_unsupported',
        `${field} literal equality anchor is not scalar`,
      );
    }
    return { kind: 'literal', value: clone(expected.value) };
  }
  if (expected?.kind === 'response') {
    return graphOutputAtom(graph, expected.nodeId, expected.output, field);
  }
  throw new ClientFlowLifecycleValueFlowError(
    'client_flow_lifecycle_value_flow_equality_invalid',
    `${field} has an unsupported equality target`,
  );
}

function settlementEdges(graph, lifecycle, phaseIndex, consumerId) {
  const edges = [];
  for (let index = 0; index < phaseIndex; index += 1) {
    const phase = lifecycle.phases[index];
    const settlement = lifecycle.settlements.find(item => (
      item.settlementDigest === phase.settlementDigest
    ));
    if (settlement?.schema !== 'apc-operation-graph-settlement.v1') continue;
    if (!dependencyPath(graph, consumerId, settlement.readbackNodeId)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_equality_timing_invalid',
        `settlement ${settlement.settlementDigest} is not available before ${consumerId}`,
      );
    }
    for (const [assertionClass, assertions] of [
      ['identity', settlement.identityAssertions],
      ['state', settlement.stateAssertions],
    ]) {
      for (const [assertionIndex, assertion] of assertions.entries()) {
        if (assertion.comparator !== 'strict_equal') continue;
        edges.push({
          left: graphOutputAtom(
            graph,
            assertion.observed.nodeId,
            assertion.observed.output,
            `settlement.${assertionClass}[${assertionIndex}].observed`,
          ),
          right: expectedAtom(
            graph,
            assertion.expected,
            `settlement.${assertionClass}[${assertionIndex}].expected`,
          ),
          proof: {
            kind: 'prior_phase_settlement_strict_equal',
            phaseIndex: index,
            effectNodeId: settlement.effectNodeId,
            readbackNodeId: settlement.readbackNodeId,
            settlementDigest: settlement.settlementDigest,
            assertionClass,
            assertionIndex,
          },
        });
      }
    }
  }
  return edges;
}

function guardEdges(graph, lifecycle, mapping, consumerId) {
  if (!['effect', 'readback'].includes(mapping.mappingKind)) return [];
  const phase = lifecycle.phases[mapping.phaseIndex];
  const guard = phase.guard;
  if (guard.kind !== 'owned_fresh_state_assertion') return [];
  if (!dependencyPath(graph, consumerId, guard.nodeId)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_equality_timing_invalid',
      `fresh guard ${guard.nodeId} is not available before ${consumerId}`,
    );
  }
  const assertions = [
    { assertionClass: 'identity', assertionIndex: 0, assertion: guard.identity },
    ...guard.state.map((assertion, assertionIndex) => ({
      assertionClass: 'state', assertionIndex, assertion,
    })),
  ];
  return assertions.map(({ assertionClass, assertionIndex, assertion }) => ({
    left: graphOutputAtom(
      graph,
      assertion.observed.nodeId,
      assertion.observed.output,
      `phase.${mapping.phaseIndex}.guard.${assertionClass}.observed`,
    ),
    right: expectedAtom(
      graph,
      assertion.expected,
      `phase.${mapping.phaseIndex}.guard.${assertionClass}.expected`,
    ),
    proof: {
      kind: 'current_phase_fresh_guard_strict_equal',
      phaseIndex: mapping.phaseIndex,
      effectNodeId: phase.effectNodeId,
      guardNodeId: guard.nodeId,
      assertionClass,
      assertionIndex,
    },
  }));
}

function availableEqualityEdges(graph, lifecycle, mapping) {
  const consumerId = mapping.graphNodeId;
  return [
    ...settlementEdges(graph, lifecycle, mapping.phaseIndex, consumerId),
    ...guardEdges(graph, lifecycle, mapping, consumerId),
  ].sort(canonicalCompare);
}

function atomKey(atom) {
  return productJson(atom);
}

function responseAnchor(start, edges, availableResponseNodeIds, location) {
  const adjacency = new Map();
  const add = (from, to, proof) => {
    const key = atomKey(from);
    const records = adjacency.get(key) ?? [];
    records.push({ from, to, proof });
    adjacency.set(key, records);
  };
  for (const edge of edges) {
    add(edge.left, edge.right, edge.proof);
    add(edge.right, edge.left, edge.proof);
  }
  for (const records of adjacency.values()) {
    records.sort((left, right) => canonicalCompare(
      { to: left.to, proof: left.proof },
      { to: right.to, proof: right.proof },
    ));
  }
  const queue = [{ atom: start, path: [] }];
  const seen = new Set([atomKey(start)]);
  const anchors = new Map();
  while (queue.length > 0) {
    const current = queue.shift();
    if (current.atom.kind === 'response'
      && !availableResponseNodeIds.has(current.atom.nodeId)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_response_unavailable',
        `${location} depends on response ${current.atom.nodeId} not retained before its lifecycle checkpoint`,
      );
    }
    if (['argument', 'literal'].includes(current.atom.kind)) {
      const key = atomKey(current.atom);
      if (!anchors.has(key)) anchors.set(key, current);
    }
    for (const edge of adjacency.get(atomKey(current.atom)) ?? []) {
      const key = atomKey(edge.to);
      if (seen.has(key)) continue;
      seen.add(key);
      queue.push({
        atom: edge.to,
        path: [...current.path, {
          from: clone(edge.from),
          to: clone(edge.to),
          proof: clone(edge.proof),
        }],
      });
    }
  }
  if (anchors.size === 0) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_response_unanchored',
      `${location} response value has no prior enforced argument or literal anchor`,
    );
  }
  if (anchors.size !== 1) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_anchor_conflict',
      `${location} response value reaches conflicting equality anchors`,
    );
  }
  const selected = [...anchors.values()][0];
  return {
    source: clone(start),
    anchor: clone(selected.atom),
    equalityPath: selected.path,
  };
}

function validateColdValue(value, field, formals) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_cold_value_invalid',
      `${field} is not one typed cold request value`,
    );
  }
  if (value.kind === 'literal') {
    exactKeys(value, ['kind', 'value'], field);
    canonicalJson(value.value, { maxBytes: 64 * 1024 });
    return { kind: 'literal', value: clone(value.value) };
  }
  if (value.kind === 'argument') {
    exactKeys(value, ['kind', 'name'], field);
    if (!NAME_RE.test(value.name ?? '')) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_formal_invalid',
        `${field} has an invalid formal name`,
      );
    }
    formals.add(value.name);
    return { kind: 'formal', name: value.name };
  }
  if (value.kind === 'object') {
    exactKeys(value, ['fields', 'kind'], field);
    if (!Array.isArray(value.fields)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_cold_value_invalid',
        `${field} object fields are invalid`,
      );
    }
    const fields = value.fields.map((item, index) => {
      exactKeys(item, ['key', 'value'], `${field}.fields[${index}]`);
      return {
        key: item.key,
        value: validateColdValue(item.value, `${field}.${item.key}`, formals),
      };
    }).sort((left, right) => codeUnitCompare(left.key, right.key));
    if (new Set(fields.map(item => item.key)).size !== fields.length) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_cold_value_invalid',
        `${field} has duplicate object keys`,
      );
    }
    return { kind: 'object', fields };
  }
  if (value.kind === 'array') {
    exactKeys(value, ['items', 'kind'], field);
    if (!Array.isArray(value.items)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_cold_value_invalid',
        `${field} array items are invalid`,
      );
    }
    return {
      kind: 'array',
      items: value.items.map((item, index) => (
        validateColdValue(item, `${field}[${index}]`, formals)
      )),
    };
  }
  throw new ClientFlowLifecycleValueFlowError(
    'client_flow_lifecycle_value_flow_transform_unsupported',
    `${field} uses unsupported cold transform ${String(value.kind)}`,
  );
}

function normalizedColdRequest(program, {
  brokerErasureReconciliation = null,
  allowPublicOmitSecurityMode = false,
} = {}) {
  const semantics = program.requestSemantics;
  const publicOmitFetchContractReconciliation =
    compilePublicOmitFetchContractReconciliation(program);
  const brokerErasure = brokerErasureReconciliation;
  const template = semantics.requestTemplate;
  exactKeys(template, [
    'body', 'bodyEncoding', 'boundArguments', 'headers', 'schema', 'templateSha256',
    'transportClosure', 'unresolvedProofObligations',
  ], 'cold request template');
  const templateCore = clone(template);
  delete templateCore.templateSha256;
  if (template.schema !== 'apc-application-request-template.v1'
    || template.templateSha256 !== sha256(canonicalJson(templateCore))
    || template.transportClosure !== 'proved'
    || !Array.isArray(template.unresolvedProofObligations)
    || template.unresolvedProofObligations.length !== 0
    || !Array.isArray(template.boundArguments)
    || !sortedUnique(template.boundArguments)
    || (template.body === null) !== (template.bodyEncoding === null)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_cold_request_open',
      'cold request template is stale or has unresolved obligations',
    );
  }
  for (const field of ['queryFlowProof', 'payloadFlowProof', 'headerFlowProof']) {
    if (semantics[field] !== undefined && semantics[field] !== null) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_semantics_unsupported',
        `cold request ${field} requires a separate proof plane`,
      );
    }
  }
  for (const field of ['headerSecurityIntent', 'securityMode']) {
    if (semantics[field] !== undefined && semantics[field] !== null
      && brokerErasure === null
      && !(field === 'securityMode'
        && allowPublicOmitSecurityMode
        && publicOmitFetchContractReconciliation !== null)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_semantics_unsupported',
        `cold request ${field} requires a separate proof plane`,
      );
    }
  }
  if (semantics.fetchContract !== undefined && semantics.fetchContract !== null
    && publicOmitFetchContractReconciliation === null && brokerErasure === null) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_semantics_unsupported',
      'cold request fetchContract requires a separate proof plane',
    );
  }
  const formals = new Set();
  const urlBindings = validateApplicationUrlBindings(
    semantics.urlTemplate,
    semantics.urlBindings ?? [],
  );
  if (urlBindings.some(binding => binding.kind !== 'uri-component-argument')) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_url_transform_unsupported',
      'C3 supports only direct URI-component URL argument bindings',
    );
  }
  const explicit = new Map(urlBindings.map(binding => [binding.placeholder, binding]));
  const placeholders = [...new Set([...semantics.urlTemplate.matchAll(URL_PLACEHOLDER)]
    .map(match => match[1]))].sort();
  const url = placeholders.map(placeholder => {
    const formal = explicit.get(placeholder)?.argumentName ?? placeholder;
    if (!NAME_RE.test(formal)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_formal_invalid',
        `URL slot ${placeholder} has an invalid formal`,
      );
    }
    formals.add(formal);
    return {
      placeholder,
      value: {
        kind: 'encode',
        codec: 'uri_component',
        input: { kind: 'formal', name: formal },
      },
    };
  });
  const body = template.body === null
    ? null : validateColdValue(template.body, 'cold.body', formals);
  const rawHeaders = validateColdValue(template.headers, 'cold.headers', formals);
  if (rawHeaders.kind !== 'object') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_header_invalid',
      'cold request headers are not one exact object',
    );
  }
  const headers = {
    kind: 'object',
    fields: rawHeaders.fields.map(item => ({
      key: item.key.toLowerCase(),
      value: item.value,
    })).sort((left, right) => codeUnitCompare(left.key, right.key)),
  };
  if (headers.fields.some(item => AUTHORITY_HEADERS.has(item.key)
    || !HEADER_NAME_RE.test(item.key)
    || !PUBLIC_DECLARED_HEADERS.has(item.key)
    || !publicHeaderValue(item.value))
    || new Set(headers.fields.map(item => item.key)).size !== headers.fields.length) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_authority_header_refused',
      'C3 accepts only unique public literal accept/content-type headers without CR/LF',
    );
  }
  if (brokerErasure !== null
    && (brokerErasure.programSha256 !== program.programSha256
      || brokerErasure.method !== semantics.method
      || brokerErasure.urlTemplate !== semantics.urlTemplate
      || brokerErasure.requestTemplateSha256 !== template.templateSha256
      || brokerErasure.securityIntentSha256
        !== semantics.headerSecurityIntent?.intentSha256
      || brokerErasure.ambientTransportProofSha256
        !== semantics.ambientSessionTransportProof?.proofSha256
      || brokerErasure.credentialsMode
        !== semantics.fetchContract?.credentialsMode
      || !sameJson(brokerErasure.publicHeaderTree, headers))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_security_erasure_detached',
      'broker authority-erasure evidence differs from the cold request semantics',
    );
  }
  const bodyEncoding = body === null ? null : template.bodyEncoding;
  if (body !== null && bodyEncoding !== 'json') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_body_encoding_unsupported',
      'C3 supports only closed JSON semantic bodies',
    );
  }
  const boundArguments = template.boundArguments;
  const bodyHeaderFormals = new Set();
  const collect = value => {
    if (!value || typeof value !== 'object') return;
    if (value.kind === 'formal') bodyHeaderFormals.add(value.name);
    if (value.kind === 'object') value.fields.forEach(item => collect(item.value));
    if (value.kind === 'array') value.items.forEach(collect);
  };
  collect(body);
  collect(headers);
  if (!sameJson(boundArguments, [...bodyHeaderFormals].sort())) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_bound_arguments_stale',
      'cold request boundArguments do not match its body/header value tree',
    );
  }
  const parameterNames = semantics.parameterNames ?? [];
  if (!Array.isArray(parameterNames) || !sortedUnique(parameterNames)
    || parameterNames.some(name => !NAME_RE.test(name))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_formal_invalid',
      'cold parameterNames are invalid or noncanonical',
    );
  }
  if (!sameJson(parameterNames, [...formals].sort())) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_formal_unbound',
      `cold parameterNames ${productJson(parameterNames)} do not exactly equal request value-tree formals ${productJson([...formals].sort())}`,
    );
  }
  return {
    method: semantics.method,
    urlTemplate: semantics.urlTemplate,
    url,
    bodyEncoding,
    body,
    headers,
    formalNames: [...formals].sort(),
    ...(publicOmitFetchContractReconciliation === null ? {} : {
      publicOmitFetchContractReconciliation,
    }),
    ...(brokerErasure === null ? {} : {
      brokerErasureReconciliationSha256: brokerErasure.reconciliationSha256,
      compilerLineageSha256: brokerErasure.compilerLineageSha256,
      erasureProofSha256: brokerErasure.erasureProofSha256,
    }),
  };
}

function normalizedGraphValue(graph, value, field) {
  if (value.kind === 'literal') return { kind: 'literal', value: clone(value.value) };
  if (value.kind === 'argument') return { kind: 'argument', name: value.name };
  if (value.kind === 'response') {
    return graphSelectorAtom(graph, value.nodeId, value.selector, field);
  }
  if (value.kind === 'encode') {
    return {
      kind: 'encode',
      codec: value.codec,
      input: normalizedGraphValue(graph, value.input, `${field}.input`),
    };
  }
  if (value.kind === 'object') {
    return {
      kind: 'object',
      fields: value.fields.map(item => ({
        key: item.key,
        value: normalizedGraphValue(graph, item.value, `${field}.${item.key}`),
      })).sort((left, right) => codeUnitCompare(left.key, right.key)),
    };
  }
  if (value.kind === 'array') {
    return {
      kind: 'array',
      items: value.items.map((item, index) => (
        normalizedGraphValue(graph, item, `${field}[${index}]`)
      )),
    };
  }
  throw new ClientFlowLifecycleValueFlowError(
    'client_flow_lifecycle_value_flow_transform_unsupported',
    `${field} uses unsupported graph transform ${String(value.kind)}`,
  );
}

function normalizedGraphRequest(graph, node) {
  const headers = {
    kind: 'object',
    fields: Object.entries(node.request.headers).map(([key, value]) => ({
      key,
      value: normalizedGraphValue(graph, value, `graph.headers.${key}`),
    })).sort((left, right) => codeUnitCompare(left.key, right.key)),
  };
  if (headers.fields.some(item => AUTHORITY_HEADERS.has(item.key.toLowerCase()))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_authority_header_refused',
      'C3 refuses authority-bearing graph headers',
    );
  }
  if (headers.fields.some(item => !PUBLIC_DECLARED_HEADERS.has(item.key)
    || !publicHeaderValue(item.value))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_header_unsupported',
      'C3 accepts only public literal accept/content-type graph headers',
    );
  }
  if (node.request.body !== null && node.request.bodyEncoding !== undefined) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_body_encoding_unsupported',
      'C3 supports only graph JSON semantic bodies',
    );
  }
  return {
    method: node.method,
    urlTemplate: node.urlTemplate,
    url: node.bindings.map(binding => ({
      placeholder: binding.placeholder,
      value: normalizedGraphValue(
        graph,
        binding.value,
        `graph.url.${binding.placeholder}`,
      ),
    })).sort((left, right) => codeUnitCompare(left.placeholder, right.placeholder)),
    bodyEncoding: node.request.body === null ? null : 'json',
    body: node.request.body === null
      ? null : normalizedGraphValue(graph, node.request.body, 'graph.body'),
    headers,
  };
}

function canonicalizeGraphTerm(
  term,
  location,
  edges,
  availableResponseNodeIds,
  adaptations,
) {
  if (term.kind === 'response') {
    const adaptation = responseAnchor(term, edges, availableResponseNodeIds, location);
    adaptations.push({ location, ...adaptation });
    return adaptation.anchor;
  }
  if (term.kind === 'encode') {
    return {
      kind: 'encode',
      codec: term.codec,
      input: canonicalizeGraphTerm(
        term.input,
        `${location}.input`,
        edges,
        availableResponseNodeIds,
        adaptations,
      ),
    };
  }
  if (term.kind === 'object') {
    return {
      kind: 'object',
      fields: term.fields.map(item => ({
        key: item.key,
        value: canonicalizeGraphTerm(
          item.value,
          `${location}.${item.key}`,
          edges,
          availableResponseNodeIds,
          adaptations,
        ),
      })),
    };
  }
  if (term.kind === 'array') {
    return {
      kind: 'array',
      items: term.items.map((item, index) => (
        canonicalizeGraphTerm(
          item,
          `${location}[${index}]`,
          edges,
          availableResponseNodeIds,
          adaptations,
        )
      )),
    };
  }
  return clone(term);
}

function compareTerms(cold, graph, location, occurrences) {
  if (cold?.kind === 'formal') {
    if (graph?.kind !== 'argument' || graph.name !== cold.name) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_formal_mismatch',
        `${location} formal ${cold.name} does not resolve to the same-name graph argument`,
      );
    }
    occurrences.push({ location, formal: cold.name, anchor: clone(graph) });
    return;
  }
  if (!cold || !graph || cold.kind !== graph.kind) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_request_mismatch',
      `${location} value kind changed`,
    );
  }
  if (cold.kind === 'literal') {
    if (!sameJson(cold.value, graph.value)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_request_mismatch',
        `${location} literal changed`,
      );
    }
    return;
  }
  if (cold.kind === 'encode') {
    if (cold.codec !== graph.codec) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_codec_mismatch',
        `${location} codec changed`,
      );
    }
    compareTerms(cold.input, graph.input, `${location}.input`, occurrences);
    return;
  }
  if (cold.kind === 'object') {
    if (!sameJson(cold.fields.map(item => item.key), graph.fields?.map(item => item.key))) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_request_mismatch',
        `${location} object keys changed`,
      );
    }
    cold.fields.forEach((item, index) => compareTerms(
      item.value,
      graph.fields[index].value,
      `${location}.${item.key}`,
      occurrences,
    ));
    return;
  }
  if (cold.kind === 'array') {
    if (!Array.isArray(graph.items) || cold.items.length !== graph.items.length) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_request_mismatch',
        `${location} array length changed`,
      );
    }
    cold.items.forEach((item, index) => compareTerms(
      item,
      graph.items[index],
      `${location}[${index}]`,
      occurrences,
    ));
    return;
  }
  throw new ClientFlowLifecycleValueFlowError(
    'client_flow_lifecycle_value_flow_transform_unsupported',
    `${location} contains unsupported term ${String(cold.kind)}`,
  );
}

function checkedHttpRequestTemplate(urlTemplate) {
  let url;
  try {
    url = new URL(urlTemplate);
  } catch {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_protocol_mismatch',
      'mapped HTTP request URL template is invalid',
    );
  }
  if (url.username !== '' || url.password !== '') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_security_materialization_unsupported',
      'URL userinfo is security materialization and is outside C3 authority',
    );
  }
  if (url.hash !== '') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_request_fragment_unsupported',
      'URL fragments are not part of the HTTP request target and are outside C3 equivalence',
    );
  }
  return url;
}

function comparisonFor({
  graph,
  lifecycle,
  mapping,
  program,
  brokerErasureReconciliation = null,
  brokerLifecycleSecurityPlane = false,
}) {
  const node = graph.nodes.find(item => item.id === mapping.graphNodeId);
  const phase = lifecycle.phases[mapping.phaseIndex];
  if (!node || !phase || phase.role !== mapping.phaseRole) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_mapping_detached',
      'value-flow mapping is detached from the declared lifecycle topology',
    );
  }
  const expectedNodeId = mapping.mappingKind === 'guard'
    ? phase.guard.nodeId
    : mapping.mappingKind === 'effect' ? phase.effectNodeId : phase.readbackNodeId;
  if (expectedNodeId !== node.id) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_mapping_detached',
      'value-flow mapping names the wrong lifecycle node',
    );
  }
  const expectedEffectClass = mapping.mappingKind === 'effect' ? 'mutation' : 'read';
  const requestUrl = checkedHttpRequestTemplate(program.requestSemantics.urlTemplate);
  if (program.protocol !== 'http' || program.effectClass !== expectedEffectClass
    || program.requestSemantics.method !== node.method
    || program.requestSemantics.urlTemplate !== node.urlTemplate
    || program.destinationProof.kind !== node.destinationProof.kind
    || program.destinationProof.transport !== node.destinationProof.transport
    || requestUrl.origin !== graph.origin) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_protocol_mismatch',
      `mapped operation ${mapping.operationId} changed protocol, destination, transport, or effect class`,
    );
  }
  const cold = normalizedColdRequest(program, {
    brokerErasureReconciliation,
    allowPublicOmitSecurityMode: brokerLifecycleSecurityPlane,
  });
  const originalGraph = normalizedGraphRequest(graph, node);
  if (cold.method !== originalGraph.method || cold.urlTemplate !== originalGraph.urlTemplate
    || cold.bodyEncoding !== originalGraph.bodyEncoding
    || !sameJson(cold.url.map(item => item.placeholder),
      originalGraph.url.map(item => item.placeholder))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_request_mismatch',
      `mapped operation ${mapping.operationId} changed request shape or encoding`,
    );
  }
  const edges = availableEqualityEdges(graph, lifecycle, mapping);
  const availableResponseNodeIds = new Set(lifecycle.phases
    .slice(0, mapping.phaseIndex)
    .map(item => item.readbackNodeId));
  if (['effect', 'readback'].includes(mapping.mappingKind)
    && phase.guard.kind === 'owned_fresh_state_assertion') {
    availableResponseNodeIds.add(phase.guard.nodeId);
  }
  const adaptations = [];
  const canonicalGraph = {
    ...originalGraph,
    url: originalGraph.url.map(item => ({
      placeholder: item.placeholder,
      value: canonicalizeGraphTerm(
        item.value,
        `url.${item.placeholder}`,
        edges,
        availableResponseNodeIds,
        adaptations,
      ),
    })),
    body: originalGraph.body === null ? null : canonicalizeGraphTerm(
      originalGraph.body,
      'body',
      edges,
      availableResponseNodeIds,
      adaptations,
    ),
    headers: canonicalizeGraphTerm(
      originalGraph.headers,
      'headers',
      edges,
      availableResponseNodeIds,
      adaptations,
    ),
  };
  const occurrences = [];
  cold.url.forEach((item, index) => compareTerms(
    item.value,
    canonicalGraph.url[index].value,
    `url.${item.placeholder}`,
    occurrences,
  ));
  if (cold.body === null !== (canonicalGraph.body === null)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_request_mismatch',
      'mapped request body presence changed',
    );
  }
  if (cold.body !== null) compareTerms(cold.body, canonicalGraph.body, 'body', occurrences);
  compareTerms(cold.headers, canonicalGraph.headers, 'headers', occurrences);
  const observedFormals = [...new Set(occurrences.map(item => item.formal))].sort();
  if (!sameJson(observedFormals, cold.formalNames)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_formal_unbound',
      'one or more cold formals are missing from the exact request comparison',
    );
  }
  const formalBindings = observedFormals.map(name => {
    const matched = occurrences.filter(item => item.formal === name);
    return {
      formal: name,
      anchor: { kind: 'argument', name },
      occurrenceCount: matched.length,
      locations: matched.map(item => item.location).sort(),
    };
  });
  const normalizedRequest = {
    method: cold.method,
    urlTemplate: cold.urlTemplate,
    url: cold.url,
    bodyEncoding: cold.bodyEncoding,
    body: cold.body,
    headers: cold.headers,
    ...(cold.publicOmitFetchContractReconciliation === undefined ? {} : {
      publicOmitFetchContractReconciliation:
        cold.publicOmitFetchContractReconciliation,
    }),
  };
  const graphProjectionCore = {
    nodeId: node.id,
    method: node.method,
    urlTemplate: node.urlTemplate,
    bindings: node.bindings,
    request: node.request,
    destinationProof: {
      kind: node.destinationProof.kind,
      transport: node.destinationProof.transport,
    },
  };
  const core = {
    schema: 'apc-client-flow-lifecycle-value-flow-comparison.v1',
    phaseIndex: mapping.phaseIndex,
    phaseRole: mapping.phaseRole,
    mappingKind: mapping.mappingKind,
    graphNodeId: mapping.graphNodeId,
    operationId: mapping.operationId,
    operationProjectionSha256: mapping.operationProjectionSha256,
    programSha256: mapping.programSha256,
    graphRequestProjectionSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-GRAPH-REQUEST-PROJECTION-V1',
      graphProjectionCore,
    ),
    normalizedRequestSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-NORMALIZED-REQUEST-V1',
      normalizedRequest,
    ),
    formalBindings,
    responseAdaptations: adaptations.sort((left, right) => (
      codeUnitCompare(left.location, right.location)
    )),
    protocolCompared: true,
    methodCompared: true,
    originCompared: true,
    transportCompared: true,
    urlTemplateCompared: true,
    urlSlotCodecCompared: true,
    urlBindingValueFlowCompared: true,
    bodyEncodingCompared: true,
    jsonSemanticTreeCompared: true,
    declaredHeaderTreeCompared: true,
    lifecycleEqualityTimingVerified: true,
    requestBodyBytesCompared: false,
    implicitTransportHeadersCompared: false,
    responseSourceCausalityCompared: false,
    securityMaterializationCompared: false,
    ...(brokerErasureReconciliation === null ? {} : {
      brokerErasureReconciliationSha256:
        brokerErasureReconciliation.reconciliationSha256,
      compilerLineageSha256:
        brokerErasureReconciliation.compilerLineageSha256,
      erasureProofSha256: brokerErasureReconciliation.erasureProofSha256,
      securityErasureCompared: true,
      implicitTransportAuthorityCompared: false,
    }),
    ...(cold.publicOmitFetchContractReconciliation === undefined ? {} : {
      publicOmitFetchContractReconciled: true,
      publicOmitFetchContractReconciliationSha256:
        cold.publicOmitFetchContractReconciliation.reconciliationSha256,
    }),
  };
  return {
    ...core,
    comparisonSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-VALUE-FLOW-COMPARISON-V1',
      core,
    ),
  };
}

function structuralProgram(program) {
  return {
    schema: program.schema,
    effectClass: program.effectClass,
    protocol: program.protocol,
    requestSemantics: clone(program.requestSemantics),
    destinationProof: clone(program.destinationProof),
  };
}

function embeddedPrograms(candidate, bridgeMappings) {
  const referenced = new Map();
  for (const mapping of bridgeMappings) {
    const matches = candidate.protocolPrograms.flatMap(program => (
      program.aliases
        .filter(alias => alias.operationProjectionSha256 === mapping.operationProjectionSha256)
        .map(alias => ({ program, alias }))
    ));
    if (matches.length !== 1) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_alias_not_exact_one',
        `cold alias ${mapping.operationProjectionSha256} is not exact-one`,
      );
    }
    const { program, alias } = matches[0];
    if (program.programSha256 !== mapping.programSha256
      || alias.operationId !== mapping.operationId
      || !sameJson(alias.closureSha256s, mapping.closureSha256s)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_alias_detached',
        'cold alias is detached from the C2 topology mapping',
      );
    }
    const current = referenced.get(program.programSha256) ?? {
      structural: structuralProgram(program),
      programSha256: program.programSha256,
      aliases: new Map(),
    };
    current.aliases.set(alias.operationProjectionSha256, clone(alias));
    referenced.set(program.programSha256, current);
  }
  return [...referenced.values()].map(item => ({
    structural: item.structural,
    programSha256: item.programSha256,
    aliases: [...item.aliases.values()].sort((left, right) => (
      codeUnitCompare(left.operationProjectionSha256, right.operationProjectionSha256)
    )),
  })).sort((left, right) => codeUnitCompare(left.programSha256, right.programSha256));
}

function validateEmbeddedPrograms(programs, bridgeMappings) {
  if (!Array.isArray(programs) || programs.length < 1) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_program_invalid',
      'value-flow proof contains no cold program',
    );
  }
  const aliases = new Map();
  for (const [index, program] of programs.entries()) {
    exactKeys(program, ['aliases', 'programSha256', 'structural'], `coldPrograms[${index}]`);
    exactKeys(program.structural, [
      'destinationProof', 'effectClass', 'protocol', 'requestSemantics', 'schema',
    ], `coldPrograms[${index}].structural`);
    exactKeys(program.structural.destinationProof, ['kind', 'sourceClass', 'transport'],
      `coldPrograms[${index}].destinationProof`);
    if (program.structural.schema !== 'apc-client-flow-adapter-protocol-program.v1'
      || program.programSha256 !== digestCore(
        'APC-CLIENT-FLOW-ADAPTER-PROTOCOL-PROGRAM-V1',
        program.structural,
      )
      || !Array.isArray(program.aliases) || program.aliases.length < 1) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_program_invalid',
        `cold program ${index} is invalid`,
      );
    }
    for (const alias of program.aliases) {
      exactKeys(alias, [
        'closureSha256s', 'operationId', 'operationProjectionSha256', 'programSha256',
      ], `coldPrograms[${index}].alias`);
    }
    if (!sortedUnique(program.aliases.map(alias => alias.operationProjectionSha256))) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_alias_invalid',
        `cold program ${index} aliases are not canonical`,
      );
    }
    for (const alias of program.aliases) {
      const core = {
        operationId: alias.operationId,
        programSha256: alias.programSha256,
        closureSha256s: alias.closureSha256s,
      };
      if (alias.programSha256 !== program.programSha256
        || alias.operationProjectionSha256 !== digestCore(
          'APC-CLIENT-FLOW-ADAPTER-OPERATION-PROJECTION-V1',
          core,
        )
        || aliases.has(alias.operationProjectionSha256)) {
        throw new ClientFlowLifecycleValueFlowError(
          'client_flow_lifecycle_value_flow_alias_invalid',
          'embedded cold alias is invalid or duplicated',
        );
      }
      aliases.set(alias.operationProjectionSha256, { program, alias });
    }
  }
  if (!sortedUnique(programs.map(item => item.programSha256))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_program_invalid',
      'embedded cold programs are not canonical',
    );
  }
  for (const mapping of bridgeMappings) {
    const record = aliases.get(mapping.operationProjectionSha256);
    if (!record || record.program.programSha256 !== mapping.programSha256
      || record.alias.operationId !== mapping.operationId
      || !sameJson(record.alias.closureSha256s, mapping.closureSha256s)) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_lifecycle_value_flow_alias_detached',
        'embedded cold programs do not exactly cover C2 mappings',
      );
    }
  }
  if (aliases.size !== new Set(bridgeMappings
    .map(item => item.operationProjectionSha256)).size) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_alias_detached',
      'embedded cold programs carry aliases outside the mapped C2 topology',
    );
  }
  return aliases;
}

function mappingRecord(mapping) {
  return {
    phaseIndex: mapping.phaseIndex,
    phaseRole: mapping.phaseRole,
    mappingKind: mapping.mappingKind,
    graphNodeId: mapping.graphNodeId,
    operationId: mapping.operationId,
    operationProjectionSha256: mapping.operationProjectionSha256,
    programSha256: mapping.programSha256,
  };
}

function proofCoreFromPrograms({
  candidateSha256,
  adapterSha256,
  bridge,
  graph,
  lifecycle,
  coldPrograms,
  brokerErasureByOperationProjection = null,
}) {
  const bridgeBody = bridge.body;
  const bridgeMappings = bridgeBody.predicate.mappings;
  const aliases = validateEmbeddedPrograms(coldPrograms, bridgeMappings);
  const usedBrokerErasure = new Set();
  const comparisons = bridgeMappings.map(mapping => {
    const structuralProgram = aliases
      .get(mapping.operationProjectionSha256).program.structural;
    const program = {
      ...structuralProgram,
      programSha256: mapping.programSha256,
    };
    const securityMappingKey = `${mapping.phaseIndex}\0${mapping.mappingKind}\0${mapping.operationProjectionSha256}`;
    const brokerErasure = brokerErasureByOperationProjection
      ?.get(securityMappingKey) ?? null;
    const publicOmit = compilePublicOmitFetchContractReconciliation(program);
    const needsBrokerErasure =
      program.requestSemantics.headerSecurityIntent !== undefined
        && program.requestSemantics.headerSecurityIntent !== null
      || program.requestSemantics.fetchContract !== undefined
        && program.requestSemantics.fetchContract !== null
        && publicOmit === null;
    if (brokerErasureByOperationProjection !== null
      && (brokerErasure !== null) !== needsBrokerErasure) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_broker_lifecycle_security_plane_mismatch',
        needsBrokerErasure
          ? `lifecycle mapping ${mapping.operationId} lacks its exact broker erasure plane`
          : `lifecycle mapping ${mapping.operationId} has unexpected broker erasure evidence`,
      );
    }
    if (brokerErasure !== null) {
      const isEffectErasure = [
        'd1b_ambient_cookie',
        'd1b_ambient_cookie_lifecycle_phase',
      ].includes(brokerErasure.family);
      const isReadErasure =
        brokerErasure.family === 'd1r_ambient_cookie_lifecycle_read';
      if ((!isEffectErasure && !isReadErasure)
        || isEffectErasure && mapping.mappingKind !== 'effect'
        || isReadErasure && (!['guard', 'readback'].includes(mapping.mappingKind)
          || brokerErasure.mappingKind !== mapping.mappingKind)
        || brokerErasure.coldCandidateSha256 !== candidateSha256
        || brokerErasure.phaseIndex !== mapping.phaseIndex
        || brokerErasure.graphNodeId !== mapping.graphNodeId
        || brokerErasure.operationProjectionSha256
          !== mapping.operationProjectionSha256
        || brokerErasure.operationId !== mapping.operationId
        || brokerErasure.programSha256 !== mapping.programSha256) {
        throw new ClientFlowLifecycleValueFlowError(
          'client_flow_broker_lifecycle_security_plane_detached',
          'broker security-erasure evidence differs from its exact lifecycle mapping',
        );
      }
      usedBrokerErasure.add(securityMappingKey);
    }
    return comparisonFor({
      graph,
      lifecycle,
      mapping: mappingRecord(mapping),
      program,
      brokerErasureReconciliation: brokerErasure,
      brokerLifecycleSecurityPlane:
        brokerErasureByOperationProjection !== null,
    });
  }).sort((left, right) => (
    left.phaseIndex - right.phaseIndex
      || codeUnitCompare(left.mappingKind, right.mappingKind)
  ));
  if (brokerErasureByOperationProjection !== null
    && (usedBrokerErasure.size !== brokerErasureByOperationProjection.size
      || [...brokerErasureByOperationProjection.keys()]
        .some(key => !usedBrokerErasure.has(key)))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_lifecycle_security_plane_detached',
      'broker erasure evidence contains an unmapped or duplicate lifecycle operation',
    );
  }
  const semanticsCore = {
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    mappings: comparisons.map(comparison => ({
      phaseIndex: comparison.phaseIndex,
      phaseRole: comparison.phaseRole,
      mappingKind: comparison.mappingKind,
      graphNodeId: comparison.graphNodeId,
      normalizedRequestSha256: comparison.normalizedRequestSha256,
      formalBindings: comparison.formalBindings,
      responseAdaptations: comparison.responseAdaptations,
    })),
  };
  return {
    schema: 'apc-client-flow-lifecycle-value-flow-proof.v1',
    status: 'typed_request_value_flow_reconciled',
    proofVersion: PROOF_VERSION,
    candidateSha256,
    adapterSha256,
    bridgeStatementSha256: bridgeBody.bridgeStatementSha256,
    topologyBindingSha256: bridgeBody.predicate.topologyBindingSha256,
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    coldPrograms: clone(coldPrograms),
    comparisons,
    valueFlowSemanticsSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-VALUE-FLOW-SEMANTICS-V1',
      semanticsCore,
    ),
    scope: {
      mappingAuthority: true,
      mappingAuthorityScope: 'typed_request_value_flow_only',
      coldRequestInterfaceCompared: true,
      graphRuntimeValueFlowCompared: true,
      lifecycleEnforcedEqualityAdaptation: true,
      uriComponentCodecSemantics: 'ecmascript_encodeURIComponent',
      requestBodyBytesCompared: false,
      implicitTransportHeadersCompared: false,
      responseSourceCausalityCompared: false,
      securityMaterializationCompared: false,
    },
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

function checkedInputs({ bridge, graph, lifecycle, trustedKeyIds }) {
  let checkedBridge;
  let checkedGraph;
  let checkedLifecycle;
  try {
    checkedBridge = validateClientFlowLifecycleEvidenceBridge(bridge, { trustedKeyIds });
    checkedGraph = validateOperationGraph(graph);
    checkedLifecycle = validateDeclaredPhaseLifecycle(checkedGraph, lifecycle);
  } catch (error) {
    if (error instanceof ClientFlowLifecycleValueFlowError) throw error;
    throw new ClientFlowLifecycleValueFlowError(
      error.code ?? 'client_flow_lifecycle_value_flow_input_invalid',
      `value-flow proof input is invalid: ${error.message}`,
    );
  }
  const topologySubject = checkedBridge.body.subject.mature
    ?? checkedBridge.body.subject.admission;
  if (topologySubject?.graphDigest !== checkedGraph.graphDigest
    || topologySubject?.lifecycleDigest !== checkedLifecycle.lifecycleDigest) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_topology_detached',
      'C2 bridge is detached from the current graph/lifecycle topology',
    );
  }
  return { bridge: checkedBridge, graph: checkedGraph, lifecycle: checkedLifecycle };
}

export class ClientFlowLifecycleValueFlowError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowLifecycleValueFlowError';
    this.code = code;
  }
}

export function compileClientFlowLifecycleValueFlowProof({
  coldCandidate,
  bridge,
  graph,
  lifecycle,
  trustedKeyIds,
} = {}) {
  let candidate;
  try {
    candidate = validateClientFlowAdapterCandidate(coldCandidate);
  } catch (error) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_candidate_invalid',
      `value-flow proof requires one valid cold candidate: ${error.message}`,
    );
  }
  const checked = checkedInputs({ bridge, graph, lifecycle, trustedKeyIds });
  if (candidate.candidateSha256 !== checked.bridge.body.subject.cold.candidateSha256
    || candidate.adapterSha256 !== checked.bridge.body.subject.cold.adapterSha256) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_candidate_detached',
      'cold candidate is detached from the C2 bridge subject',
    );
  }
  const coldPrograms = embeddedPrograms(
    candidate,
    checked.bridge.body.predicate.mappings,
  );
  const core = proofCoreFromPrograms({
    candidateSha256: candidate.candidateSha256,
    adapterSha256: candidate.adapterSha256,
    bridge: checked.bridge,
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    coldPrograms,
  });
  const proof = {
    ...core,
    proofSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-VALUE-FLOW-PROOF-V1',
      core,
    ),
  };
  return validateClientFlowLifecycleValueFlowProof(proof, {
    bridge: checked.bridge,
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    trustedKeyIds,
    candidateSha256: candidate.candidateSha256,
    adapterSha256: candidate.adapterSha256,
  });
}

export function validateClientFlowLifecycleValueFlowProof(input, {
  bridge,
  graph,
  lifecycle,
  trustedKeyIds,
  candidateSha256,
  adapterSha256,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'adapterSha256', 'authority', 'bridgeStatementSha256', 'candidateSha256',
    'coldPrograms', 'comparisons', 'graphDigest', 'lifecycleDigest', 'proofSha256',
    'proofVersion', 'schema', 'scope', 'status', 'targetRequests',
    'topologyBindingSha256', 'valueFlowSemanticsSha256',
  ], 'value-flow proof');
  exactKeys(value.scope, [
    'coldRequestInterfaceCompared', 'graphRuntimeValueFlowCompared',
    'implicitTransportHeadersCompared', 'lifecycleEnforcedEqualityAdaptation',
    'mappingAuthority', 'mappingAuthorityScope', 'requestBodyBytesCompared',
    'responseSourceCausalityCompared', 'securityMaterializationCompared',
    'uriComponentCodecSemantics',
  ], 'value-flow proof scope');
  const checked = checkedInputs({ bridge, graph, lifecycle, trustedKeyIds });
  if (value.schema !== 'apc-client-flow-lifecycle-value-flow-proof.v1'
    || value.status !== 'typed_request_value_flow_reconciled'
    || value.proofVersion !== PROOF_VERSION
    || value.targetRequests !== 0 || !sameJson(value.authority, authorityBoundary())
    || ![value.candidateSha256, value.adapterSha256, value.bridgeStatementSha256,
      value.topologyBindingSha256, value.graphDigest, value.lifecycleDigest,
      value.valueFlowSemanticsSha256, value.proofSha256]
      .every(item => SHA256_RE.test(item ?? ''))
    || value.candidateSha256 !== candidateSha256
    || value.adapterSha256 !== adapterSha256
    || value.candidateSha256 !== checked.bridge.body.subject.cold.candidateSha256
    || value.adapterSha256 !== checked.bridge.body.subject.cold.adapterSha256
    || value.bridgeStatementSha256 !== checked.bridge.body.bridgeStatementSha256
    || value.topologyBindingSha256 !== checked.bridge.body.predicate.topologyBindingSha256
    || value.graphDigest !== checked.graph.graphDigest
    || value.lifecycleDigest !== checked.lifecycle.lifecycleDigest
    || value.scope.mappingAuthority !== true
    || value.scope.mappingAuthorityScope !== 'typed_request_value_flow_only'
    || value.scope.coldRequestInterfaceCompared !== true
    || value.scope.graphRuntimeValueFlowCompared !== true
    || value.scope.lifecycleEnforcedEqualityAdaptation !== true
    || value.scope.uriComponentCodecSemantics !== 'ecmascript_encodeURIComponent'
    || value.scope.requestBodyBytesCompared !== false
    || value.scope.implicitTransportHeadersCompared !== false
    || value.scope.responseSourceCausalityCompared !== false
    || value.scope.securityMaterializationCompared !== false) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_proof_invalid',
      'value-flow proof header, scope, or subject is invalid',
    );
  }
  const expectedCore = proofCoreFromPrograms({
    candidateSha256: value.candidateSha256,
    adapterSha256: value.adapterSha256,
    bridge: checked.bridge,
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    coldPrograms: value.coldPrograms,
  });
  const core = clone(value);
  delete core.proofSha256;
  if (!sameJson(core, expectedCore)
    || value.proofSha256 !== digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-VALUE-FLOW-PROOF-V1',
      expectedCore,
    )) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_proof_stale',
      'value-flow proof does not recompute from its cold program, C2 bridge, and topology',
    );
  }
  return value;
}

function admissionEffectFromAttestation(attested) {
  const reconciliation = attested.proof.reconciliation;
  const erasure = reconciliation.erasureProof;
  return {
    phaseIndex: reconciliation.phaseIndex,
    phaseRole: reconciliation.phaseRole,
    graphNodeId: reconciliation.graphNodeId,
    operationId: reconciliation.operationId,
    operationProjectionSha256: reconciliation.operationProjectionSha256,
    programSha256: reconciliation.programSha256,
    attestationSha256: attested.artifact.attestationSha256,
    reconciliationSha256: reconciliation.reconciliationSha256,
    compilerLineageSha256: reconciliation.compilerLineageSha256,
    erasureProofSha256: reconciliation.erasureProofSha256,
    argumentDigest: erasure.invocationArgumentsSha256,
    method: erasure.method,
    targetUrlSha256: erasure.targetUrlSha256,
    bodySha256: erasure.bodySha256,
    bodyBytes: erasure.bodyBytes,
    requestDigest: erasure.requestDigest,
  };
}

function admissionReadFromAttestation(attested) {
  const reconciliation = attested.reconciliation;
  return {
    phaseIndex: reconciliation.phaseIndex,
    phaseRole: reconciliation.phaseRole,
    mappingKind: reconciliation.mappingKind,
    graphNodeId: reconciliation.graphNodeId,
    operationId: reconciliation.operationId,
    operationProjectionSha256: reconciliation.operationProjectionSha256,
    programSha256: reconciliation.programSha256,
    attestationSha256: attested.artifact.attestationSha256,
    reconciliationSha256: reconciliation.reconciliationSha256,
    compilerLineageSha256: reconciliation.compilerLineageSha256,
    erasureProofSha256: reconciliation.erasureProofSha256,
    argumentDigest: reconciliation.argumentDigest,
    method: reconciliation.method,
    credentialsMode: reconciliation.credentialsMode,
    fetchContractSha256: reconciliation.fetchContractSha256,
    securityIntentSha256: reconciliation.securityIntentSha256,
    ambientTransportProofSha256: reconciliation.ambientTransportProofSha256,
    publicHeaderTreeSha256: reconciliation.publicHeaderTreeSha256,
  };
}

function brokerLifecycleValueFlowCore({
  coldCandidate,
  bridge,
  graph,
  lifecycle,
  brokerOperationValueFlowAttestations,
  brokerReadSecurityAttestations = [],
  trustedKeyIds,
  nowMs = Date.now(),
}) {
  let candidate;
  try {
    candidate = validateClientFlowAdapterCandidate(coldCandidate);
  } catch (error) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_lifecycle_candidate_invalid',
      `broker lifecycle value flow requires one valid cold candidate: ${error.message}`,
    );
  }
  const checked = checkedInputs({ bridge, graph, lifecycle, trustedKeyIds });
  if (candidate.candidateSha256 !== checked.bridge.body.subject.cold.candidateSha256
    || candidate.adapterSha256 !== checked.bridge.body.subject.cold.adapterSha256
    || !Array.isArray(brokerOperationValueFlowAttestations)
    || brokerOperationValueFlowAttestations.length < 1
    || brokerOperationValueFlowAttestations.length > checked.lifecycle.phases.length
    || !Array.isArray(brokerReadSecurityAttestations)
    || brokerReadSecurityAttestations.length > checked.lifecycle.phases.length * 2
    || !Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_lifecycle_input_invalid',
      'broker lifecycle source, topology, or erasure-evidence cardinality is invalid',
    );
  }
  const brokerErasureByOperationProjection = new Map();
  const attestationByOperationProjection = new Map();
  const checkedOperationAttestations = [];
  let attestationSignerKeyId = null;
  for (const input of brokerOperationValueFlowAttestations) {
    let attested;
    try {
      attested = validateApplicationBrokerOperationValueFlowAttestation(input, {
        trustedKeyIds,
        nowMs,
      });
    } catch (error) {
      throw new ClientFlowLifecycleValueFlowError(
        error.code ?? 'client_flow_broker_lifecycle_attestation_invalid',
        `broker lifecycle operation attestation is invalid: ${error.message}`,
      );
    }
    const reconciliation = attested.proof.reconciliation;
    const securityMappingKey = `${reconciliation.phaseIndex}\0effect\0${reconciliation.operationProjectionSha256}`;
    if (![
      'apc-application-broker-operation-erasure-reconciliation.v1',
      'apc-application-broker-operation-erasure-reconciliation.v2',
    ].includes(reconciliation.schema)
      || reconciliation.status
        !== 'cold_operation_d1b_authority_erasure_reconciled'
      || ![
        'd1b_ambient_cookie',
        'd1b_ambient_cookie_lifecycle_phase',
      ].includes(reconciliation.family)
      || reconciliation.coldCandidateSha256 !== candidate.candidateSha256
      || reconciliation.targetRequests !== 0
      || reconciliation.securityErasureCompared !== true
      || reconciliation.securityMaterializationCompared !== false
      || reconciliation.implicitTransportAuthorityCompared !== false
      || reconciliation.rawAuthorityValuesIncluded !== false
      || reconciliation.authority?.dispatchAuthority !== false
      || !SHA256_RE.test(reconciliation.operationProjectionSha256 ?? '')
      || brokerErasureByOperationProjection.has(securityMappingKey)
      || attested.proof.candidateSha256 !== candidate.candidateSha256
      || attested.proof.operationProjectionSha256
        !== reconciliation.operationProjectionSha256
      || attested.proof.programSha256 !== reconciliation.programSha256
      || attested.proof.targetRequests !== 0
      || attested.proof.authority?.dispatchAuthority !== false
      || attestationSignerKeyId !== null
        && attestationSignerKeyId !== attested.signerKeyId) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_broker_lifecycle_erasure_invalid',
        'broker lifecycle erasure evidence is malformed, authoritative, or duplicated',
      );
    }
    brokerErasureByOperationProjection.set(
      securityMappingKey,
      reconciliation,
    );
    attestationByOperationProjection.set(
      securityMappingKey,
      attested.artifact,
    );
    checkedOperationAttestations.push(attested);
    attestationSignerKeyId = attested.signerKeyId;
  }
  const admission = checked.bridge.body.subject.admission ?? null;
  const checkedReadAttestations = [];
  for (const input of brokerReadSecurityAttestations) {
    let attested;
    try {
      attested = validateApplicationBrokerLifecycleReadSecurityAttestation(
        input,
        {
          coldCandidate: candidate,
          graph: checked.graph,
          lifecycle: checked.lifecycle,
          argumentDigest: admission?.argumentDigest ?? null,
          trustedKeyIds,
          nowMs,
        },
      );
    } catch (error) {
      throw new ClientFlowLifecycleValueFlowError(
        error.code ?? 'client_flow_broker_lifecycle_read_security_invalid',
        `broker lifecycle read security attestation is invalid: ${error.message}`,
      );
    }
    const reconciliation = attested.reconciliation;
    const securityMappingKey = `${reconciliation.phaseIndex}\0${reconciliation.mappingKind}\0${reconciliation.operationProjectionSha256}`;
    if (admission === null
      || brokerErasureByOperationProjection.has(securityMappingKey)
      || attestationSignerKeyId !== null
        && attestationSignerKeyId !== attested.signerKeyId) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_broker_lifecycle_read_security_invalid',
        'broker lifecycle read security evidence is detached, duplicated, or signed by another identity',
      );
    }
    brokerErasureByOperationProjection.set(
      securityMappingKey,
      reconciliation,
    );
    attestationByOperationProjection.set(
      securityMappingKey,
      attested.artifact,
    );
    checkedReadAttestations.push(attested);
    attestationSignerKeyId = attested.signerKeyId;
  }
  if (admission !== null) {
    const effects = checkedOperationAttestations
      .map(admissionEffectFromAttestation)
      .sort((left, right) => left.phaseIndex - right.phaseIndex);
    if (!sameJson(effects, admission.effectAdmissions)
      || effects.some(item => item.argumentDigest !== admission.argumentDigest)
      || admission.phaseCount !== checked.lifecycle.phases.length) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_broker_lifecycle_admission_detached',
        'zero-mutation admission bridge differs from its signed D1b effect set',
      );
    }
    const reads = checkedReadAttestations
      .map(admissionReadFromAttestation)
      .sort((left, right) => (
        left.phaseIndex - right.phaseIndex
          || codeUnitCompare(left.mappingKind, right.mappingKind)
      ));
    if (!sameJson(reads, admission.readSecurityAdmissions ?? [])) {
      throw new ClientFlowLifecycleValueFlowError(
        'client_flow_broker_lifecycle_admission_detached',
        'zero-mutation admission bridge differs from its signed D1r read security set',
      );
    }
  }
  const coldPrograms = embeddedPrograms(
    candidate,
    checked.bridge.body.predicate.mappings,
  );
  const base = proofCoreFromPrograms({
    candidateSha256: candidate.candidateSha256,
    adapterSha256: candidate.adapterSha256,
    bridge: checked.bridge,
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    coldPrograms,
    brokerErasureByOperationProjection,
  });
  const securityEffects = base.comparisons.filter(comparison => (
    comparison.mappingKind === 'effect'
      && comparison.securityErasureCompared === true
  ));
  const brokerOperationEvidence = securityEffects.map(comparison => ({
    phaseIndex: comparison.phaseIndex,
    phaseRole: comparison.phaseRole,
    graphNodeId: comparison.graphNodeId,
    operationId: comparison.operationId,
    operationProjectionSha256: comparison.operationProjectionSha256,
    programSha256: comparison.programSha256,
    brokerErasureReconciliationSha256:
      comparison.brokerErasureReconciliationSha256,
    compilerLineageSha256: comparison.compilerLineageSha256,
    erasureProofSha256: comparison.erasureProofSha256,
    attestationSha256: attestationByOperationProjection
      .get(`${comparison.phaseIndex}\0effect\0${comparison.operationProjectionSha256}`)
      .attestationSha256,
  }));
  if (brokerOperationEvidence.length
      !== brokerOperationValueFlowAttestations.length
    || brokerOperationEvidence.some((item, index) => (
      item.phaseIndex !== index
      || item.phaseRole !== checked.lifecycle.phases[index]?.role
      || item.graphNodeId !== checked.lifecycle.phases[index]?.effectNodeId
    ))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_lifecycle_phase_coverage_invalid',
      'every lifecycle effect phase must have exactly one broker erasure proof',
    );
  }
  const securityReads = base.comparisons.filter(comparison => (
    comparison.mappingKind !== 'effect'
      && comparison.securityErasureCompared === true
  ));
  const brokerReadSecurityEvidence = securityReads.map(comparison => {
    const key = `${comparison.phaseIndex}\0${comparison.mappingKind}\0${comparison.operationProjectionSha256}`;
    const reconciliation = brokerErasureByOperationProjection.get(key);
    const artifact = attestationByOperationProjection.get(key);
    return {
      phaseIndex: comparison.phaseIndex,
      phaseRole: comparison.phaseRole,
      mappingKind: comparison.mappingKind,
      graphNodeId: comparison.graphNodeId,
      operationId: comparison.operationId,
      operationProjectionSha256: comparison.operationProjectionSha256,
      programSha256: comparison.programSha256,
      brokerErasureReconciliationSha256:
        comparison.brokerErasureReconciliationSha256,
      compilerLineageSha256: comparison.compilerLineageSha256,
      erasureProofSha256: comparison.erasureProofSha256,
      credentialsMode: reconciliation.credentialsMode,
      fetchContractSha256: reconciliation.fetchContractSha256,
      securityIntentSha256: reconciliation.securityIntentSha256,
      ambientTransportProofSha256:
        reconciliation.ambientTransportProofSha256,
      publicHeaderTreeSha256: reconciliation.publicHeaderTreeSha256,
      argumentDigest: reconciliation.argumentDigest,
      attestationSha256: artifact.attestationSha256,
    };
  });
  if (brokerReadSecurityEvidence.length !== brokerReadSecurityAttestations.length) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_lifecycle_read_security_coverage_invalid',
      'every authenticated lifecycle read must have exactly one D1r erasure proof',
    );
  }
  const authenticatedReadsCompared = brokerReadSecurityEvidence.length > 0;
  return {
    ...base,
    schema: 'apc-client-flow-broker-materialized-lifecycle-value-flow-proof.v1',
    status: 'typed_lifecycle_value_flow_reconciled_after_d1b_erasure',
    proofVersion: authenticatedReadsCompared
      ? 'r44g-e-b5i1b1-d3b4-broker-lifecycle-read-security-v2'
      : 'r44g-e-b5i1b1-d3b2-broker-lifecycle-value-flow-v1',
    brokerOperationValueFlowAttestations:
      brokerOperationValueFlowAttestations.map(clone).sort((left, right) => (
        codeUnitCompare(left.attestationSha256, right.attestationSha256)
      )),
    brokerAttestationSignerKeyId: attestationSignerKeyId,
    brokerOperationEvidence,
    ...(authenticatedReadsCompared ? {
      brokerReadSecurityAttestations:
        brokerReadSecurityAttestations.map(clone).sort((left, right) => (
          codeUnitCompare(left.attestationSha256, right.attestationSha256)
        )),
      brokerReadSecurityEvidence,
    } : {}),
    scope: {
      ...base.scope,
      mappingAuthorityScope:
        'typed_lifecycle_value_flow_after_d1_authority_erasure',
      securityErasureCompared: true,
      brokerMaterializationValuesCompared: false,
    },
  };
}

export function compileClientFlowBrokerMaterializedLifecycleValueFlowProof(
  options = {},
) {
  const core = brokerLifecycleValueFlowCore(options);
  const artifact = {
    ...core,
    proofSha256: digestCore(
      'APC-CLIENT-FLOW-BROKER-MATERIALIZED-LIFECYCLE-VALUE-FLOW-PROOF-V1',
      core,
    ),
  };
  return validateClientFlowBrokerMaterializedLifecycleValueFlowProof(
    artifact,
    options,
  );
}

export function validateClientFlowBrokerMaterializedLifecycleValueFlowProof(
  input,
  options = {},
) {
  const value = clone(input);
  const expected = brokerLifecycleValueFlowCore(options);
  const { proofSha256, ...core } = value;
  const expectedSha256 = digestCore(
    'APC-CLIENT-FLOW-BROKER-MATERIALIZED-LIFECYCLE-VALUE-FLOW-PROOF-V1',
    expected,
  );
  if (value.schema
      !== 'apc-client-flow-broker-materialized-lifecycle-value-flow-proof.v1'
    || value.status
      !== 'typed_lifecycle_value_flow_reconciled_after_d1b_erasure'
    || value.proofVersion
      !== expected.proofVersion
    || value.scope?.mappingAuthority !== true
    || value.scope?.mappingAuthorityScope
      !== 'typed_lifecycle_value_flow_after_d1_authority_erasure'
    || value.scope?.securityErasureCompared !== true
    || value.scope?.brokerMaterializationValuesCompared !== false
    || value.scope?.securityMaterializationCompared !== false
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || !sameJson(core, expected)
    || proofSha256 !== expectedSha256) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_lifecycle_value_flow_proof_invalid',
      'broker lifecycle value-flow proof is stale, detached, or authoritative',
    );
  }
  return value;
}

function brokerErasedOperationCore({
  coldCandidate,
  graph,
  reconciliation,
  trustedKeyIds,
}) {
  let candidate;
  let checkedGraph;
  let checkedReconciliation;
  try {
    candidate = validateClientFlowAdapterCandidate(coldCandidate);
    checkedGraph = validateOperationGraph(graph);
    checkedReconciliation = reconciliation?.schema
        === 'apc-application-broker-operation-erasure-reconciliation.v2'
      ? validateApplicationBrokerLifecycleOperationErasureReconciliation(
          reconciliation,
          { coldCandidate: candidate, graph: checkedGraph, trustedKeyIds },
        )
      : validateApplicationBrokerOperationErasureReconciliation(
          reconciliation,
          { coldCandidate: candidate, graph: checkedGraph, trustedKeyIds },
        );
  } catch (error) {
    if (error instanceof ClientFlowLifecycleValueFlowError) throw error;
    throw new ClientFlowLifecycleValueFlowError(
      error.code ?? 'client_flow_broker_erased_value_flow_input_invalid',
      `broker-erased request value-flow input is invalid: ${error.message}`,
    );
  }
  const matches = candidate.protocolPrograms.flatMap(program => program.aliases
    .filter(alias => alias.operationProjectionSha256
      === checkedReconciliation.operationProjectionSha256)
    .map(alias => ({ alias, program })));
  const node = checkedGraph.nodes.find(item => (
    item.id === checkedReconciliation.graphNodeId
  ));
  if (matches.length !== 1 || !node) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_erased_value_flow_operation_detached',
      'broker-erased proof has no exact cold operation and graph node',
    );
  }
  const [{ alias, program }] = matches;
  if (alias.operationId !== checkedReconciliation.operationId
    || alias.programSha256 !== checkedReconciliation.programSha256
    || program.effectClass !== 'mutation'
    || node.role === 'read' || node.role === 'readback') {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_erased_value_flow_operation_detached',
      'broker-erased proof operation identity or effect class is detached',
    );
  }
  const cold = normalizedColdRequest(program, {
    brokerErasureReconciliation: checkedReconciliation,
  });
  const graphRequest = normalizedGraphRequest(checkedGraph, node);
  if (cold.method !== graphRequest.method
    || cold.urlTemplate !== graphRequest.urlTemplate
    || cold.bodyEncoding !== graphRequest.bodyEncoding
    || !sameJson(cold.url.map(item => item.placeholder),
      graphRequest.url.map(item => item.placeholder))) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_erased_value_flow_request_mismatch',
      'broker-erased cold and graph request shapes differ',
    );
  }
  const occurrences = [];
  cold.url.forEach((item, index) => compareTerms(
    item.value,
    graphRequest.url[index].value,
    `url.${item.placeholder}`,
    occurrences,
  ));
  if ((cold.body === null) !== (graphRequest.body === null)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_erased_value_flow_request_mismatch',
      'broker-erased request body presence changed',
    );
  }
  if (cold.body !== null) {
    compareTerms(cold.body, graphRequest.body, 'body', occurrences);
  }
  compareTerms(cold.headers, graphRequest.headers, 'headers', occurrences);
  const observedFormals = [...new Set(occurrences.map(item => item.formal))].sort();
  if (!sameJson(observedFormals, cold.formalNames)) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_erased_value_flow_formal_unbound',
      'broker-erased request does not bind every exact cold formal',
    );
  }
  const formalBindings = observedFormals.map(name => {
    const matched = occurrences.filter(item => item.formal === name);
    return {
      formal: name,
      anchor: { kind: 'argument', name },
      occurrenceCount: matched.length,
      locations: matched.map(item => item.location).sort(),
    };
  });
  const normalizedRequest = {
    method: cold.method,
    urlTemplate: cold.urlTemplate,
    url: cold.url,
    bodyEncoding: cold.bodyEncoding,
    body: cold.body,
    headers: cold.headers,
    brokerErasureReconciliationSha256:
      cold.brokerErasureReconciliationSha256,
    compilerLineageSha256: cold.compilerLineageSha256,
    erasureProofSha256: cold.erasureProofSha256,
  };
  const graphProjection = {
    nodeId: node.id,
    method: node.method,
    urlTemplate: node.urlTemplate,
    bindings: node.bindings,
    request: node.request,
    destinationProof: {
      kind: node.destinationProof.kind,
      transport: node.destinationProof.transport,
    },
  };
  return {
    schema: 'apc-client-flow-broker-erased-operation-value-flow-proof.v1',
    status: 'typed_request_value_flow_reconciled_after_d1b_erasure',
    candidateSha256: candidate.candidateSha256,
    adapterSha256: candidate.adapterSha256,
    graphDigest: checkedGraph.graphDigest,
    graphNodeId: node.id,
    operationId: alias.operationId,
    operationProjectionSha256: alias.operationProjectionSha256,
    programSha256: program.programSha256,
    reconciliation: checkedReconciliation,
    reconciliationSha256: checkedReconciliation.reconciliationSha256,
    compilerLineageSha256: checkedReconciliation.compilerLineageSha256,
    erasureProofSha256: checkedReconciliation.erasureProofSha256,
    normalizedRequestSha256: digestCore(
      'APC-CLIENT-FLOW-BROKER-ERASED-NORMALIZED-REQUEST-V1',
      normalizedRequest,
    ),
    graphRequestProjectionSha256: digestCore(
      'APC-CLIENT-FLOW-BROKER-ERASED-GRAPH-REQUEST-PROJECTION-V1',
      graphProjection,
    ),
    formalBindings,
    mappingAuthority: true,
    mappingAuthorityScope:
      'typed_request_value_flow_after_d1_authority_erasure',
    protocolCompared: true,
    methodCompared: true,
    originCompared: true,
    transportCompared: true,
    urlTemplateCompared: true,
    urlSlotCodecCompared: true,
    urlBindingValueFlowCompared: true,
    bodyEncodingCompared: true,
    jsonSemanticTreeCompared: true,
    declaredPublicHeaderTreeCompared: true,
    securityErasureCompared: true,
    securityMaterializationCompared: false,
    implicitTransportAuthorityCompared: false,
    requestBodyBytesCompared: false,
    responseSourceCausalityCompared: false,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function compileClientFlowBrokerErasedOperationValueFlowProof(options = {}) {
  const core = brokerErasedOperationCore(options);
  const artifact = {
    ...core,
    proofSha256: digestCore(
      'APC-CLIENT-FLOW-BROKER-ERASED-OPERATION-VALUE-FLOW-PROOF-V1',
      core,
    ),
  };
  return validateClientFlowBrokerErasedOperationValueFlowProof(artifact, options);
}

export function validateClientFlowBrokerErasedOperationValueFlowProof(input, {
  coldCandidate,
  graph,
  trustedKeyIds,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'adapterSha256', 'authority', 'bodyEncodingCompared', 'candidateSha256',
    'compilerLineageSha256', 'declaredPublicHeaderTreeCompared',
    'erasureProofSha256', 'formalBindings', 'graphDigest', 'graphNodeId',
    'graphRequestProjectionSha256', 'implicitTransportAuthorityCompared',
    'jsonSemanticTreeCompared', 'mappingAuthority', 'mappingAuthorityScope',
    'methodCompared', 'normalizedRequestSha256', 'operationId',
    'operationProjectionSha256', 'originCompared', 'programSha256',
    'proofSha256', 'protocolCompared', 'reconciliation',
    'reconciliationSha256', 'requestBodyBytesCompared',
    'responseSourceCausalityCompared', 'schema', 'securityErasureCompared',
    'securityMaterializationCompared', 'status', 'targetRequests',
    'transportCompared', 'urlBindingValueFlowCompared',
    'urlSlotCodecCompared', 'urlTemplateCompared',
  ], 'broker-erased operation value-flow proof');
  const expectedCore = brokerErasedOperationCore({
    coldCandidate,
    graph,
    reconciliation: value.reconciliation,
    trustedKeyIds,
  });
  const expectedSha256 = digestCore(
    'APC-CLIENT-FLOW-BROKER-ERASED-OPERATION-VALUE-FLOW-PROOF-V1',
    expectedCore,
  );
  const { proofSha256, ...core } = value;
  if (value.schema
      !== 'apc-client-flow-broker-erased-operation-value-flow-proof.v1'
    || value.status !== 'typed_request_value_flow_reconciled_after_d1b_erasure'
    || value.mappingAuthority !== true
    || value.mappingAuthorityScope
      !== 'typed_request_value_flow_after_d1_authority_erasure'
    || value.securityErasureCompared !== true
    || value.securityMaterializationCompared !== false
    || value.implicitTransportAuthorityCompared !== false
    || value.requestBodyBytesCompared !== false
    || value.responseSourceCausalityCompared !== false
    || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || [
      value.adapterSha256, value.candidateSha256, value.compilerLineageSha256,
      value.erasureProofSha256, value.graphDigest,
      value.graphRequestProjectionSha256, value.normalizedRequestSha256,
      value.operationProjectionSha256, value.programSha256,
      value.proofSha256, value.reconciliationSha256,
    ].some(digest => !SHA256_RE.test(digest ?? ''))
    || !sameJson(core, expectedCore)
    || proofSha256 !== expectedSha256) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_broker_erased_value_flow_proof_invalid',
      'broker-erased operation value-flow proof is stale, detached, or authoritative',
    );
  }
  return value;
}

export function clientFlowLifecycleValueFlowAlgebraSelfCheck() {
  const response = nodeId => ({
    kind: 'response',
    nodeId,
    output: 'identity',
    selector: '$response.body#/identity',
  });
  const argument = name => ({ kind: 'argument', name });
  const proof = index => ({ kind: 'algebra_self_check', index });
  const edge = (left, right, index) => ({ left, right, proof: proof(index) });
  const source = response('source');
  const bridge = response('bridge');
  const available = new Set(['bridge', 'source']);
  const valid = responseAnchor(
    source,
    [edge(source, argument('tag_name'), 0)],
    available,
    'algebra.valid',
  );
  let conflictingAnchorRefused = false;
  try {
    responseAnchor(source, [
      edge(source, argument('tag_name'), 0),
      edge(bridge, argument('tag_name'), 1),
      edge(bridge, argument('other_name'), 2),
    ], available, 'algebra.conflict_through_anchor');
  } catch (error) {
    conflictingAnchorRefused = error instanceof ClientFlowLifecycleValueFlowError
      && error.code === 'client_flow_lifecycle_value_flow_anchor_conflict';
  }
  let unanchoredResponseRefused = false;
  try {
    responseAnchor(source, [], available, 'algebra.unanchored');
  } catch (error) {
    unanchoredResponseRefused = error instanceof ClientFlowLifecycleValueFlowError
      && error.code === 'client_flow_lifecycle_value_flow_response_unanchored';
  }
  let unavailableResponseRefused = false;
  try {
    responseAnchor(source, [edge(source, argument('tag_name'), 0)], new Set(),
      'algebra.unavailable');
  } catch (error) {
    unavailableResponseRefused = error instanceof ClientFlowLifecycleValueFlowError
      && error.code === 'client_flow_lifecycle_value_flow_response_unavailable';
  }
  let userinfoUrlRefused = false;
  try {
    checkedHttpRequestTemplate('https://user:secret@example.test/resource');
  } catch (error) {
    userinfoUrlRefused = error instanceof ClientFlowLifecycleValueFlowError
      && error.code
        === 'client_flow_lifecycle_value_flow_security_materialization_unsupported';
  }
  let fragmentUrlRefused = false;
  try {
    checkedHttpRequestTemplate('https://example.test/resource#not-an-http-target');
  } catch (error) {
    fragmentUrlRefused = error instanceof ClientFlowLifecycleValueFlowError
      && error.code === 'client_flow_lifecycle_value_flow_request_fragment_unsupported';
  }
  if (valid.anchor.kind !== 'argument' || valid.anchor.name !== 'tag_name'
    || !conflictingAnchorRefused || !unanchoredResponseRefused
    || !unavailableResponseRefused || !userinfoUrlRefused || !fragmentUrlRefused) {
    throw new ClientFlowLifecycleValueFlowError(
      'client_flow_lifecycle_value_flow_algebra_self_check_failed',
      'value-flow equality algebra self-check failed',
    );
  }
  return {
    schema: 'apc-client-flow-lifecycle-value-flow-algebra-self-check.v1',
    status: 'passed',
    uniqueAnchorResolved: true,
    conflictingAnchorThroughAnchorTraversalRefused: true,
    unanchoredResponseRefused: true,
    unavailableResponseRefused: true,
    userinfoUrlRefused: true,
    fragmentUrlRefused: true,
    targetRequests: 0,
    authority: false,
  };
}

export const clientFlowLifecycleValueFlowVersion = () => PROOF_VERSION;
