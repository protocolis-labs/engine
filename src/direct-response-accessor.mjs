import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

import { canonicalJson } from './canonical-json.mjs';
import {
  ResponseCorrelationError,
  compileResponseCorrelation,
  evaluateResponseCorrelation,
  validateResponseCorrelation,
} from './response-correlation.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/u;
const MAXIMUM_ITEMS = 1_024;
const sha256 = value => createHash('sha256').update(value).digest('hex');
// This cache is intentionally tied to the caller-owned AST lifetime. It has no source registry:
// a different source string replaces the entry, and source retranslation always parses fresh bytes.
const AST_ANALYSES = new WeakMap();

export class DirectResponseAccessorError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'DirectResponseAccessorError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function clone(value) {
  return JSON.parse(canonicalJson(value));
}

function parseSource(source) {
  try {
    return parse(source, {
      sourceType: 'unambiguous',
      allowAwaitOutsideFunction: true,
      errorRecovery: false,
      plugins: [
        'typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties',
        'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes',
      ],
    });
  } catch {
    return null;
  }
}

function walk(node, parent, visitor) {
  if (!node || typeof node !== 'object') return;
  visitor(node, parent);
  for (const [key, child] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) {
      for (const item of child) walk(item, node, visitor);
    } else {
      walk(child, node, visitor);
    }
  }
}

function analysisFor(source, ast) {
  if (!ast || typeof ast !== 'object') return null;
  const cached = AST_ANALYSES.get(ast);
  if (cached?.source === source) return cached;
  const parents = new Map();
  const fetchByStart = new Map();
  walk(ast, null, (node, parent) => {
    if (parent) parents.set(node, parent);
    if (node?.type === 'CallExpression' && node.optional !== true && isIdentifier(node.callee, 'fetch')
      && Number.isInteger(node.start)) {
      const existing = fetchByStart.get(node.start);
      fetchByStart.set(node.start, existing ? null : node);
    }
  });
  const analysis = { source, sourceSha256: sha256(source), parents, fetchByStart };
  AST_ANALYSES.set(ast, analysis);
  return analysis;
}

function isFunction(node) {
  return ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod',
    'ClassMethod', 'ClassPrivateMethod'].includes(node?.type);
}

function isIdentifier(node, name = null) {
  return node?.type === 'Identifier' && (name === null || node.name === name);
}

function staticMember(node, objectName = null, propertyName = null) {
  return node?.type === 'MemberExpression' && node.optional !== true && node.computed === false
    && isIdentifier(node.object, objectName) && isIdentifier(node.property, propertyName);
}

function byteAnchor(source, node, role) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end) || node.end <= node.start) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_anchor_invalid',
      `${role} has no stable source range`,
    );
  }
  const prefix = Buffer.from(source.slice(0, node.start), 'utf8');
  const snippet = Buffer.from(source.slice(node.start, node.end), 'utf8');
  return {
    role,
    byteStart: prefix.length,
    byteEnd: prefix.length + snippet.length,
    sha256: sha256(snippet),
  };
}

function normalizedOperation(operation) {
  if (!operation || typeof operation !== 'object' || Array.isArray(operation)
    || typeof operation.id !== 'string' || operation.id.length < 1
    || !Number.isInteger(operation.nodeStart) || operation.nodeStart < 0
    || !Array.isArray(operation.evidence) || operation.evidence.length < 1
    || operation.representation !== 'bundle'
    || operation.effectClass !== 'read' || operation.method !== 'GET') {
    return null;
  }
  const networkEvidence = operation.evidence.filter(item => item && typeof item === 'object'
    && item.role === 'network-call' && Number.isInteger(item.byteStart)
    && Number.isInteger(item.byteEnd) && item.byteEnd > item.byteStart
    && SHA256_HEX.test(item.sha256 ?? ''));
  if (networkEvidence.length !== 1) return null;
  return {
    id: operation.id,
    nodeStart: operation.nodeStart,
    parameterNames: Array.isArray(operation.parameterNames) ? [...operation.parameterNames] : [],
    evidence: clone(operation.evidence),
    networkEvidence: clone(networkEvidence[0]),
  };
}

function functionFor(node, parents) {
  let current = node;
  while (parents.has(current)) {
    current = parents.get(current);
    if (isFunction(current)) return current;
  }
  return null;
}

function constAwaitCall(statement, variableName, predicate) {
  if (statement?.type !== 'VariableDeclaration' || statement.kind !== 'const'
    || statement.declarations?.length !== 1 || !isIdentifier(statement.declarations[0]?.id, variableName)) {
    return null;
  }
  const init = statement.declarations[0].init;
  if (init?.type !== 'AwaitExpression' || init.argument?.type !== 'CallExpression'
    || init.argument.optional === true || !predicate(init.argument)) {
    return null;
  }
  return init.argument;
}

function terminalCompletenessGuard(statement, bodyName) {
  if (statement?.type !== 'IfStatement' || statement.alternate !== null
    || statement.test?.type !== 'BinaryExpression' || statement.test.operator !== '!=='
    || !staticMember(statement.test.left, bodyName) || statement.test.right?.type !== 'BooleanLiteral'
    || statement.test.right.value !== true || statement.consequent?.type !== 'ThrowStatement'
    || statement.consequent.argument?.type !== 'NewExpression'
    || !isIdentifier(statement.consequent.argument.callee, 'Error')) {
    return null;
  }
  return { completeMember: statement.test.left.property.name, anchor: statement.test };
}

function returnAccessor(statement, bodyName, functionParameters) {
  const output = statement?.type === 'ReturnStatement' ? statement.argument : null;
  if (output?.type !== 'MemberExpression' || output.optional === true || output.computed === true
    || !isIdentifier(output.property) || output.object?.type !== 'CallExpression' || output.object.optional === true) return null;
  const findCall = output.object;
  if (findCall.callee?.type !== 'MemberExpression' || findCall.callee.optional === true
    || findCall.callee.computed === true || !isIdentifier(findCall.callee.property, 'find')
    || findCall.arguments?.length !== 1 || findCall.arguments[0]?.type !== 'ArrowFunctionExpression'
    || findCall.arguments[0].async === true || findCall.arguments[0].body?.type === 'BlockStatement'
    || findCall.arguments[0].params?.length !== 1 || !isIdentifier(findCall.arguments[0].params[0])) {
    return null;
  }
  const collection = findCall.callee.object;
  if (!staticMember(collection, bodyName)) return null;
  const rowName = findCall.arguments[0].params[0].name;
  const predicate = findCall.arguments[0].body;
  if (predicate?.type !== 'BinaryExpression' || predicate.operator !== '===' || !staticMember(predicate.left, rowName)
    || !isIdentifier(predicate.right) || !functionParameters.has(predicate.right.name)) {
    return null;
  }
  const keyName = predicate.left.property.name;
  const outputName = output.property.name;
  if (keyName === outputName || ![bodyName, collection.property.name, rowName, keyName, outputName, predicate.right.name]
    .every(name => IDENTIFIER.test(name))) return null;
  return {
    collectionName: collection.property.name,
    rowName,
    identityName: keyName,
    argumentName: predicate.right.name,
    outputName,
    findCall,
    predicate,
    output,
  };
}

function sourceShape(functionNode, fetchNode) {
  if (functionNode?.type !== 'FunctionDeclaration' || functionNode.async !== true
    || functionNode.generator === true || functionNode.body?.type !== 'BlockStatement'
    || functionNode.body.body?.length !== 4) return null;
  const [responseDeclaration, bodyDeclaration, completeness, returnStatement] = functionNode.body.body;
  const responseName = responseDeclaration?.declarations?.[0]?.id?.name;
  if (!isIdentifier(responseDeclaration?.declarations?.[0]?.id) || !constAwaitCall(
    responseDeclaration,
    responseName,
    call => call === fetchNode,
  )) return null;
  const bodyName = bodyDeclaration?.declarations?.[0]?.id?.name;
  if (!isIdentifier(bodyDeclaration?.declarations?.[0]?.id) || !constAwaitCall(
    bodyDeclaration,
    bodyName,
    call => staticMember(call.callee, responseName, 'json') && call.arguments.length === 0,
  )) return null;
  const guard = terminalCompletenessGuard(completeness, bodyName);
  if (!functionNode.params.every(item => isIdentifier(item) && IDENTIFIER.test(item.name))) return null;
  const parameters = new Set(functionNode.params.map(item => item.name));
  if (parameters.size !== functionNode.params.length || !IDENTIFIER.test(responseName ?? '')
    || !IDENTIFIER.test(bodyName ?? '') || responseName === bodyName
    || parameters.has(responseName) || parameters.has(bodyName)) return null;
  const accessor = guard ? returnAccessor(returnStatement, bodyName, parameters) : null;
  if (!guard || !IDENTIFIER.test(guard.completeMember) || !accessor || accessor.rowName === accessor.argumentName
    || accessor.rowName === responseName || accessor.rowName === bodyName) return null;
  return { responseDeclaration, bodyDeclaration, guard, ...accessor };
}

function candidateFor({ source, operation, analysis }) {
  const normalized = normalizedOperation(operation);
  if (!normalized || typeof source !== 'string' || !analysis || analysis.source !== source) return null;
  const provenance = normalized.networkEvidence.provenance;
  if (normalized.networkEvidence.representation !== 'bundle' || !provenance
    || provenance.mode !== 'direct' || provenance.bundleUrl !== normalized.networkEvidence.sourceUrl) return null;
  const fetchNode = analysis.fetchByStart.get(normalized.nodeStart) ?? null;
  if (!fetchNode) return null;
  const networkAnchor = byteAnchor(source, fetchNode, 'network-call');
  if (canonicalJson(networkAnchor) !== canonicalJson({
    role: normalized.networkEvidence.role,
    byteStart: normalized.networkEvidence.byteStart,
    byteEnd: normalized.networkEvidence.byteEnd,
    sha256: normalized.networkEvidence.sha256,
  })) return null;
  const functionNode = functionFor(fetchNode, analysis.parents);
  const shape = sourceShape(functionNode, fetchNode);
  if (!shape || !normalized.parameterNames.includes(shape.argumentName)) return null;
  return {
    normalized,
    shape,
    anchors: [
      byteAnchor(source, functionNode, 'function'),
      networkAnchor,
      byteAnchor(source, shape.bodyDeclaration.declarations[0].init.argument, 'response-json'),
      byteAnchor(source, shape.guard.anchor, 'completeness-guard'),
      byteAnchor(source, shape.findCall, 'collection-find'),
      byteAnchor(source, shape.predicate, 'identity-comparison'),
      byteAnchor(source, shape.output, 'selected-output'),
    ],
  };
}

export function extractDirectResponseAccessor({ source, operation, artifactSha256, ast = null } = {}) {
  if (typeof source !== 'string' || !SHA256_HEX.test(artifactSha256 ?? '')) return null;
  const parsed = ast ?? parseSource(source);
  if (!parsed || typeof parsed !== 'object') return null;
  const analysis = analysisFor(source, parsed);
  if (!analysis || analysis.sourceSha256 !== artifactSha256) return null;
  const candidate = candidateFor({ source, operation, analysis });
  if (!candidate) return null;
  if (candidate.normalized.networkEvidence.provenance.bundleSha256 !== artifactSha256) return null;
  const correlation = compileResponseCorrelation({
    candidate: {
      schema: 'apc-response-correlation-candidate.v1',
      cardinality: 'exactly_one',
      collection: {
        context: '$response.body',
        selector: `$.${candidate.shape.collectionName}[*]`,
        type: { type: 'jsonpath', version: 'rfc9535' },
        maximumItems: MAXIMUM_ITEMS,
        completeness: {
          kind: 'boolean_terminal',
          pointer: `/${candidate.shape.guard.completeMember}`,
          value: true,
        },
      },
      predicates: [{
        itemPointer: `/${candidate.shape.identityName}`,
        expected: { kind: 'argument', name: candidate.shape.argumentName },
      }],
      projections: [{
        name: candidate.shape.outputName,
        itemPointer: `/${candidate.shape.outputName}`,
        valueType: 'scalar',
      }],
    },
    argumentNames: [candidate.shape.argumentName],
    responseFields: null,
  });
  const core = {
    schema: 'apc-direct-response-accessor.v1',
    status: 'compiled',
    dispatchAuthority: false,
    semanticAuthority: false,
    operationId: candidate.normalized.id,
    argumentName: candidate.shape.argumentName,
    outputName: candidate.shape.outputName,
    sourceSha256: artifactSha256,
    evidence: {
      networkEvidence: candidate.normalized.networkEvidence,
      networkEvidenceDigest: sha256(canonicalJson(candidate.normalized.networkEvidence)),
      anchors: candidate.anchors,
    },
    correlation,
  };
  return { ...core, accessorDigest: sha256(canonicalJson(core)) };
}

export function validateDirectResponseAccessor(accessor, {
  operationId,
  argumentNames = [],
  operationEvidence = null,
} = {}) {
  exactKeys(accessor, [
    'accessorDigest', 'argumentName', 'correlation', 'dispatchAuthority', 'evidence', 'operationId',
    'outputName', 'schema', 'semanticAuthority', 'sourceSha256', 'status',
  ], 'accessor');
  if (accessor.schema !== 'apc-direct-response-accessor.v1' || accessor.status !== 'compiled'
    || accessor.dispatchAuthority !== false || accessor.semanticAuthority !== false
    || typeof accessor.operationId !== 'string' || accessor.operationId !== operationId
    || typeof accessor.argumentName !== 'string' || typeof accessor.outputName !== 'string'
    || !SHA256_HEX.test(accessor.sourceSha256 ?? '') || !SHA256_HEX.test(accessor.accessorDigest ?? '')
    || !Array.isArray(argumentNames) || !argumentNames.includes(accessor.argumentName)) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_invalid',
      'direct response accessor header is invalid or is not bound to this operation and argument contract',
    );
  }
  exactKeys(accessor.evidence, ['anchors', 'networkEvidence', 'networkEvidenceDigest'], 'accessor.evidence');
  if (!accessor.evidence.networkEvidence || typeof accessor.evidence.networkEvidence !== 'object'
    || Array.isArray(accessor.evidence.anchors) === false || accessor.evidence.anchors.length !== 7
    || !SHA256_HEX.test(accessor.evidence.networkEvidenceDigest ?? '')
    || sha256(canonicalJson(accessor.evidence.networkEvidence)) !== accessor.evidence.networkEvidenceDigest
    || accessor.evidence.networkEvidence.role !== 'network-call'
    || accessor.evidence.networkEvidence.representation !== 'bundle'
    || accessor.evidence.networkEvidence.provenance?.mode !== 'direct'
    || accessor.evidence.networkEvidence.provenance?.bundleSha256 !== accessor.sourceSha256
    || (operationEvidence !== null && (!Array.isArray(operationEvidence)
      || !operationEvidence.some(item => canonicalJson(item) === canonicalJson(accessor.evidence.networkEvidence))))) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_evidence_mismatch',
      'direct response accessor is not bound to direct source evidence in the current operation',
    );
  }
  const expectedRoles = ['function', 'network-call', 'response-json', 'completeness-guard', 'collection-find',
    'identity-comparison', 'selected-output'];
  if (canonicalJson(accessor.evidence.anchors.map(item => item?.role)) !== canonicalJson(expectedRoles)
    || accessor.evidence.anchors.some(item => !item || !Number.isInteger(item.byteStart)
      || !Number.isInteger(item.byteEnd) || item.byteEnd <= item.byteStart || !SHA256_HEX.test(item.sha256 ?? ''))) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_evidence_invalid',
      'direct response accessor anchors are invalid',
    );
  }
  try {
    validateResponseCorrelation(accessor.correlation, { argumentNames: [accessor.argumentName] });
  } catch (error) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_correlation_invalid',
      'direct response accessor does not carry one valid response correlation',
      { cause: error.code ?? String(error.message ?? error) },
    );
  }
  const projection = accessor.correlation.projections;
  if (projection.length !== 1 || projection[0].name !== accessor.outputName
    || accessor.correlation.predicates.length !== 1
    || accessor.correlation.predicates[0].expected?.kind !== 'argument'
    || accessor.correlation.predicates[0].expected.name !== accessor.argumentName) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_correlation_invalid',
      'direct response accessor correlation does not match its source-declared input and output',
    );
  }
  const core = {
    schema: accessor.schema,
    status: accessor.status,
    dispatchAuthority: accessor.dispatchAuthority,
    semanticAuthority: accessor.semanticAuthority,
    operationId: accessor.operationId,
    argumentName: accessor.argumentName,
    outputName: accessor.outputName,
    sourceSha256: accessor.sourceSha256,
    evidence: accessor.evidence,
    correlation: accessor.correlation,
  };
  if (sha256(canonicalJson(core)) !== accessor.accessorDigest) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_digest_mismatch',
      'direct response accessor does not match its source-bound evidence and correlation',
    );
  }
  return accessor;
}

function characterOffsetForByte(source, byteOffset) {
  if (!Number.isInteger(byteOffset) || byteOffset < 0) return null;
  const bytes = Buffer.from(source, 'utf8');
  if (byteOffset > bytes.length) return null;
  const prefix = bytes.subarray(0, byteOffset).toString('utf8');
  return Buffer.byteLength(prefix, 'utf8') === byteOffset ? prefix.length : null;
}

function offsetAstRanges(node, offset) {
  if (!node || typeof node !== 'object') return;
  if (Number.isInteger(node.start)) node.start += offset;
  if (Number.isInteger(node.end)) node.end += offset;
  for (const [key, child] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) {
      for (const item of child) offsetAstRanges(item, offset);
    } else {
      offsetAstRanges(child, offset);
    }
  }
}

export function validateDirectResponseAccessorSource(accessor, {
  source,
  operation,
  artifactSha256,
} = {}) {
  if (typeof source !== 'string' || !SHA256_HEX.test(artifactSha256 ?? '')
    || sha256(source) !== artifactSha256 || accessor?.sourceSha256 !== artifactSha256) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_source_unproved',
      'current acquired artifact bytes do not match this direct response accessor source digest',
    );
  }
  const functionAnchor = accessor?.evidence?.anchors?.find(item => item?.role === 'function');
  const fetchEvidence = accessor?.evidence?.networkEvidence;
  const functionStart = characterOffsetForByte(source, functionAnchor?.byteStart);
  const functionEnd = characterOffsetForByte(source, functionAnchor?.byteEnd);
  const fetchStart = characterOffsetForByte(source, fetchEvidence?.byteStart);
  if (functionStart === null || functionEnd === null || functionEnd <= functionStart || fetchStart === null
    || sha256(Buffer.from(source.slice(functionStart, functionEnd), 'utf8')) !== functionAnchor?.sha256) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_source_unproved',
      'current acquired artifact bytes do not prove the recorded direct accessor function span',
    );
  }
  const functionSource = source.slice(functionStart, functionEnd);
  const ast = parseSource(functionSource);
  const functionNode = ast?.program?.body?.length === 1 ? ast.program.body[0] : null;
  if (functionNode?.type !== 'FunctionDeclaration' || functionNode.start !== 0 || functionNode.end !== functionSource.length) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_source_unproved',
      'recorded direct accessor function span is not one supported source function',
    );
  }
  offsetAstRanges(ast, functionStart);
  const translated = extractDirectResponseAccessor({
    source,
    operation: { ...operation, nodeStart: fetchStart },
    artifactSha256,
    ast,
  });
  if (!translated) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_source_unproved',
      'current acquired artifact bytes do not prove this direct response accessor',
    );
  }
  validateDirectResponseAccessor(accessor, {
    operationId: operation?.id,
    argumentNames: operation?.parameterNames,
    operationEvidence: operation?.evidence,
  });
  if (canonicalJson(accessor) !== canonicalJson(translated)) {
    throw new DirectResponseAccessorError(
      'direct_response_accessor_source_mismatch',
      'direct response accessor is not the deterministic translation of current acquired artifact bytes',
    );
  }
  return accessor;
}

export function evaluateDirectResponseAccessor({ accessor, arguments: values = {}, responseBody, operationId, operationEvidence } = {}) {
  validateDirectResponseAccessor(accessor, {
    operationId,
    argumentNames: [accessor?.argumentName],
    operationEvidence,
  });
  try {
    const evaluation = evaluateResponseCorrelation({
      correlation: accessor.correlation,
      arguments: values,
      responseBody,
    });
    return {
      schema: 'apc-direct-response-accessor-evaluation.v1',
      accessorDigest: accessor.accessorDigest,
      operationId: accessor.operationId,
      candidateCount: evaluation.candidateCount,
      matchCount: evaluation.matchCount,
      outputName: accessor.outputName,
      value: evaluation.virtualBody.__apc_correlation[accessor.outputName],
    };
  } catch (error) {
    if (error instanceof ResponseCorrelationError) {
      throw new DirectResponseAccessorError(
        'direct_response_accessor_evaluation_refused',
        'source-bound response accessor could not qualify the decoded response',
        { cause: error.code, ...(error.diagnostic ?? {}) },
      );
    }
    throw error;
  }
}
