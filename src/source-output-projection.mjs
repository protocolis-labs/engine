import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { lowerLocalUrlSearchParamsFetch } from './application-url-construction.mjs';
import { analyzeApplicationFormRequestFlows } from './application-form-request-flow.mjs';

const traverse = traverseModule.default;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_STATIC_TEXT_BYTES = 256;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class SourceOutputProjectionError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'SourceOutputProjectionError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function clone(value) {
  return JSON.parse(canonicalJson(value));
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    throw new SourceOutputProjectionError('source_output_projection_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function parseSource(source) {
  try {
    return parse(source, {
      sourceType: 'unambiguous', allowAwaitOutsideFunction: true, errorRecovery: false,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
    });
  } catch {
    return null;
  }
}

function isIdentifier(node, name = null) {
  return node?.type === 'Identifier' && (name === null || node.name === name);
}

function staticProperty(node) {
  if (node?.type !== 'MemberExpression' || node.optional === true) return null;
  const value = node.computed ? (node.property?.type === 'StringLiteral' ? node.property.value : null)
    : (node.property?.type === 'Identifier' ? node.property.name : null);
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= MAX_STATIC_TEXT_BYTES
    ? value : null;
}

function byteAnchor(source, node, role) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end) || node.end <= node.start) return null;
  const prefix = Buffer.byteLength(source.slice(0, node.start), 'utf8');
  const snippet = Buffer.from(source.slice(node.start, node.end), 'utf8');
  return { role, byteStart: prefix, byteEnd: prefix + snippet.length, sha256: sha256(snippet) };
}

function exactNetworkEvidence(operation) {
  if (!operation || typeof operation.id !== 'string' || operation.id.length === 0
    || operation.method !== 'GET' || operation.effectClass !== 'read'
    || operation.representation !== 'bundle' || !Number.isInteger(operation.nodeStart)
    || !Array.isArray(operation.evidence)) return null;
  const matches = operation.evidence.filter(item => item?.role === 'network-call'
    && item.representation === 'bundle' && Number.isInteger(item.byteStart)
    && Number.isInteger(item.byteEnd) && item.byteEnd > item.byteStart
    && SHA256_HEX.test(item.sha256 ?? '') && item.provenance?.mode === 'direct'
    && typeof item.provenance?.bundleUrl === 'string' && item.sourceUrl === item.provenance.bundleUrl
    && SHA256_HEX.test(item.provenance?.bundleSha256 ?? ''));
  return matches.length === 1 ? clone(matches[0]) : null;
}

function functionPathForFetch(ast, nodeStart) {
  let found = null;
  traverse(ast, {
    CallExpression(path) {
      if (found || path.node.start !== nodeStart || !isIdentifier(path.node.callee, 'fetch')) return;
      const functionPath = path.getFunctionParent();
      if (functionPath?.isFunctionDeclaration?.()) found = { fetchPath: path, functionPath };
    },
  });
  return found;
}

function constDeclaration(statement, name, initPredicate) {
  if (statement?.type !== 'VariableDeclaration' || statement.kind !== 'const'
    || statement.declarations?.length !== 1 || !isIdentifier(statement.declarations[0]?.id, name)
    || !initPredicate(statement.declarations[0].init)) return null;
  return statement.declarations[0];
}

function directDocumentGetElementById(init) {
  return init?.type === 'CallExpression' && init.optional !== true && init.arguments?.length === 1
    && init.arguments[0]?.type === 'StringLiteral'
    && init.callee?.type === 'MemberExpression' && init.callee.optional !== true && init.callee.computed === false
    && isIdentifier(init.callee.object, 'document') && isIdentifier(init.callee.property, 'getElementById')
    && Buffer.byteLength(init.arguments[0].value, 'utf8') <= MAX_STATIC_TEXT_BYTES
    ? init.arguments[0].value : null;
}

function responseOkGuard(statement, responseName) {
  return statement?.type === 'IfStatement' && statement.alternate === null
    && statement.test?.type === 'UnaryExpression' && statement.test.operator === '!'
    && statement.test.argument?.type === 'MemberExpression' && statement.test.argument.computed === false
    && isIdentifier(statement.test.argument.object, responseName) && isIdentifier(statement.test.argument.property, 'ok')
    && statement.consequent?.type === 'ThrowStatement' ? statement : null;
}

function directBodyProperty(node, bodyName) {
  return node?.type === 'MemberExpression' && node.optional !== true && isIdentifier(node.object, bodyName)
    ? staticProperty(node) : null;
}

function textAssignment(statement, targetName, bodyName) {
  const assignment = statement?.type === 'ExpressionStatement' ? statement.expression : null;
  if (assignment?.type !== 'AssignmentExpression' || assignment.operator !== '='
    || assignment.left?.type !== 'MemberExpression' || assignment.left.optional === true
    || assignment.left.computed === true || !isIdentifier(assignment.left.object)
    || (targetName !== null && !isIdentifier(assignment.left.object, targetName))
    || !isIdentifier(assignment.left.property, 'textContent')) return null;
  const bodyKey = directBodyProperty(assignment.right, bodyName);
  return bodyKey === null ? null : { statement, assignment, targetName: assignment.left.object.name, bodyKey };
}

function datasetAssignment(statement, targetName, bodyName) {
  const assignment = statement?.type === 'ExpressionStatement' ? statement.expression : null;
  const left = assignment?.left;
  if (assignment?.type !== 'AssignmentExpression' || assignment.operator !== '='
    || left?.type !== 'MemberExpression' || left.optional === true || left.computed === true
    || left.object?.type !== 'MemberExpression' || left.object.optional === true || left.object.computed === true
    || !isIdentifier(left.object.object, targetName) || !isIdentifier(left.object.property, 'dataset')
    || !isIdentifier(left.property)) return null;
  const bodyKey = directBodyProperty(assignment.right, bodyName);
  return bodyKey === null ? null : { statement, assignment, name: left.property.name, bodyKey };
}

function directTargetBinding(binding) {
  const declaration = binding?.path;
  if (!declaration?.isVariableDeclarator?.() || declaration.parentPath?.node?.kind !== 'const'
    || binding.constant !== true || binding.constantViolations.length !== 0) return null;
  const targetId = directDocumentGetElementById(declaration.node.init);
  if (!targetId || declaration.scope.getBinding('document')) return null;
  return { declaration: declaration.node, statement: declaration.parentPath.node, targetId };
}

function exactReferences(binding, allowed) {
  return binding?.constant === true && binding.constantViolations.length === 0
    && binding.referencePaths.length === allowed.size
    && binding.referencePaths.every(path => allowed.has(path.node));
}

function isDirectStringTextStatusReference(path, functionNode) {
  if (path.getFunctionParent()?.node === functionNode) return false;
  const member = path.parentPath;
  const assignment = member?.parentPath;
  return member?.isMemberExpression?.() && member.node.computed === false
    && isIdentifier(member.node.property, 'textContent') && assignment?.isAssignmentExpression?.()
    && assignment.node.operator === '=' && assignment.node.left === member.node
    && assignment.node.right?.type === 'StringLiteral';
}

function urlPrefixClosed(functionNode, fetchPath, responseIndex, targetStatement) {
  const statements = functionNode.body.body;
  const fetchArgument = fetchPath.node.arguments?.[0];
  if (fetchArgument?.type === 'StringLiteral') {
    return statements.slice(0, responseIndex).every(statement => statement === targetStatement);
  }
  if (fetchArgument?.type !== 'Identifier') return false;
  const shadowedGlobals = ['URL', 'window', 'fetch'].filter(name => fetchPath.scope.getBinding(name));
  const proven = lowerLocalUrlSearchParamsFetch({
    functionNode, fetchNode: fetchPath.node, shadowedGlobals,
  });
  if (proven.status !== 'supported') return false;
  const urlIndex = statements.findIndex(statement => (
    statement?.type === 'VariableDeclaration' && statement.declarations?.some(declaration => (
      isIdentifier(declaration.id, fetchArgument.name)
    ))
  ));
  return urlIndex >= 0 && urlIndex < responseIndex
    && statements.slice(0, urlIndex).every(statement => statement === targetStatement);
}

function sourceShape({ source, operation, ast }) {
  const networkEvidence = exactNetworkEvidence(operation);
  if (!networkEvidence || networkEvidence.provenance.bundleSha256 !== sha256(source)) return null;
  const found = functionPathForFetch(ast, operation.nodeStart);
  if (!found) return null;
  const { fetchPath, functionPath } = found;
  if (fetchPath.scope.getBinding('fetch')) return null;
  const functionNode = functionPath.node;
  const networkAnchor = byteAnchor(source, fetchPath.node, 'network-call');
  if (!networkAnchor || canonicalJson(networkAnchor) !== canonicalJson({
    role: networkEvidence.role, byteStart: networkEvidence.byteStart,
    byteEnd: networkEvidence.byteEnd, sha256: networkEvidence.sha256,
  })) return null;
  if (functionNode.async !== true || functionNode.generator === true || functionNode.body?.type !== 'BlockStatement') return null;
  const statements = functionNode.body.body;
  if (statements.length < 3 || statements.length > 20) return null;
  const responseIndex = statements.findIndex(statement => (
    statement?.type === 'VariableDeclaration' && statement.kind === 'const'
      && statement.declarations?.length === 1 && statement.declarations[0]?.init?.type === 'AwaitExpression'
      && statement.declarations[0].init.argument === fetchPath.node
  ));
  if (responseIndex < 0) return null;
  const responseDeclaration = statements[responseIndex]?.declarations?.[0];
  const responseName = responseDeclaration?.id?.name;
  if (!constDeclaration(statements[responseIndex], responseName, init => (
    init?.type === 'AwaitExpression' && init.argument === fetchPath.node
  )) || !responseName) return null;
  let index = responseIndex + 1;
  const guard = responseOkGuard(statements[index], responseName);
  if (guard) index += 1;
  const bodyDeclaration = statements[index]?.declarations?.[0];
  const bodyName = bodyDeclaration?.id?.name;
  if (!constDeclaration(statements[index], bodyName, init => (
    init?.type === 'AwaitExpression' && init.argument?.type === 'CallExpression'
      && init.argument.optional !== true && init.argument.arguments?.length === 0
      && init.argument.callee?.type === 'MemberExpression' && init.argument.callee.computed === false
      && isIdentifier(init.argument.callee.object, responseName) && isIdentifier(init.argument.callee.property, 'json')
  )) || !bodyName || bodyName === responseName) return null;
  index += 1;
  const text = textAssignment(statements[index], null, bodyName);
  if (!text) return null;
  const targetBinding = functionPath.scope.getBinding(text.targetName);
  const target = directTargetBinding(targetBinding);
  if (!target || bodyName === text.targetName || responseName === text.targetName) return null;
  if (!urlPrefixClosed(functionNode, fetchPath, responseIndex, target.statement)) return null;
  index += 1;
  const metadata = [];
  while (index < statements.length) {
    const item = datasetAssignment(statements[index], text.targetName, bodyName);
    if (!item || metadata.some(existing => existing.name === item.name)) return null;
    metadata.push(item);
    index += 1;
  }
  const allowedTargetReferences = new Set([
    text.assignment.left.object,
    ...metadata.map(item => item.assignment.left.object.object),
  ]);
  const targetReferencesClosed = targetBinding.referencePaths.every(path => (
    allowedTargetReferences.has(path.node) || isDirectStringTextStatusReference(path, functionNode)
  ));
  if (!targetReferencesClosed || targetBinding.referencePaths.filter(path => allowedTargetReferences.has(path.node)).length
    !== allowedTargetReferences.size) return null;
  const responseBinding = functionPath.scope.getBinding(responseName);
  const bodyBinding = functionPath.scope.getBinding(bodyName);
  const allowedResponseReferences = new Set([
    ...(guard ? [guard.test.argument.object] : []),
    bodyDeclaration.init.argument.callee.object,
  ]);
  const allowedBodyReferences = new Set([
    text.assignment.right.object,
    ...metadata.map(item => item.assignment.right.object),
  ]);
  if (!exactReferences(responseBinding, allowedResponseReferences)
    || !exactReferences(bodyBinding, allowedBodyReferences)) return null;
  return {
    networkEvidence, functionNode, targetDeclaration: target.declaration, targetId: target.targetId, responseDeclaration, bodyDeclaration,
    guard, text, metadata: metadata.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0), networkAnchor,
  };
}

function coreDescriptor(shape, operation, artifactSha256, source) {
  const anchors = [
    byteAnchor(source, shape.functionNode, 'function'),
    byteAnchor(source, shape.targetDeclaration.init, 'get-element-by-id'),
    shape.networkAnchor,
    ...(shape.guard ? [byteAnchor(source, shape.guard, 'response-ok-guard')] : []),
    byteAnchor(source, shape.bodyDeclaration.init.argument, 'response-json'),
    byteAnchor(source, shape.text.assignment, 'text-content'),
    ...shape.metadata.map(item => byteAnchor(source, item.assignment, `dataset:${item.name}`)),
  ];
  if (anchors.some(item => item === null)) return null;
  return {
    schema: 'apc-source-output-projection.v1',
    status: 'compiled',
    candidateOnly: true,
    dispatchAuthority: false,
    semanticAuthority: false,
    operationId: operation.id,
    sourceSha256: artifactSha256,
    target: { kind: 'document_get_element_by_id', id: shape.targetId },
    output: { kind: 'text_content', bodyKey: shape.text.bodyKey },
    metadata: shape.metadata.map(item => ({ kind: 'dataset', propertyKey: item.name, bodyKey: item.bodyKey })),
    evidence: {
      networkEvidence: shape.networkEvidence,
      networkEvidenceDigest: sha256(canonicalJson(shape.networkEvidence)),
      anchors,
    },
  };
}

function fetchStartForEvidence(source, ast, evidence) {
  let start = null;
  traverse(ast, {
    CallExpression(path) {
      if (!isIdentifier(path.node.callee, 'fetch')) return;
      const candidate = byteAnchor(source, path.node, 'network-call');
      if (!candidate || candidate.byteStart !== evidence?.byteStart || candidate.byteEnd !== evidence?.byteEnd
        || candidate.sha256 !== evidence?.sha256) return;
      start = start === null ? path.node.start : -1;
    },
  });
  return Number.isInteger(start) && start >= 0 ? start : null;
}

export function extractSourceOutputProjection({ source, operation, artifactSha256, ast = null } = {}) {
  if (typeof source !== 'string' || !SHA256_HEX.test(artifactSha256 ?? '') || sha256(source) !== artifactSha256) return null;
  const parsed = ast ?? parseSource(source);
  if (!parsed || typeof parsed !== 'object') return null;
  if (operation?.formRequestFlow) {
    const network = exactNetworkEvidence(operation);
    const flows = analyzeApplicationFormRequestFlows({ source, ast: parsed }).flows;
    const flow = flows.find(item => item.fetchStart === operation.nodeStart);
    if (!network || network.provenance.bundleSha256 !== artifactSha256 || !flow?.renderedOutput
      || canonicalJson(flow) !== canonicalJson(operation.formRequestFlow)) return null;
    const fetchAnchor = flow.anchors.find(item => item.role === 'network');
    if (fetchAnchor?.byteStart !== network.byteStart || fetchAnchor?.byteEnd !== network.byteEnd
      || fetchAnchor?.sha256 !== network.sha256) return null;
    const rendered = flow.renderedOutput;
    const core = {
      schema: 'apc-source-output-projection.v2', status: 'compiled', candidateOnly: true,
      dispatchAuthority: false, semanticAuthority: false, operationId: operation.id,
      sourceSha256: artifactSha256, formRequestFlowDigest: flow.flowDigest,
      target: rendered.target, output: { kind: 'text_expression', expression: rendered.expression },
      metadata: rendered.metadata,
      evidence: { networkEvidence: network, networkEvidenceDigest: sha256(canonicalJson(network)), anchors: rendered.anchors },
    };
    const projectionDigest = sha256(canonicalJson(core));
    const descriptor = { ...core, projectionId: `source-output:${projectionDigest.slice(0, 32)}`, projectionDigest };
    try { return validateSourceOutputProjection(descriptor, { operationId: operation.id }); } catch { return null; }
  }
  const shape = sourceShape({ source, operation, ast: parsed });
  if (!shape) return null;
  const core = coreDescriptor(shape, operation, artifactSha256, source);
  if (!core) return null;
  const projectionDigest = sha256(canonicalJson(core));
  return { ...core, projectionId: `source-output:${projectionDigest.slice(0, 32)}`, projectionDigest };
}

export function validateSourceOutputProjection(descriptor, { operationId, operationEvidence = null } = {}) {
  const expressionOutput = descriptor?.schema === 'apc-source-output-projection.v2';
  exactKeys(descriptor, [
    'candidateOnly', 'dispatchAuthority', 'evidence', 'metadata', 'operationId', 'output', 'projectionDigest',
    'projectionId', 'schema', 'semanticAuthority', 'sourceSha256', 'status', 'target',
    ...(expressionOutput ? ['formRequestFlowDigest'] : []),
  ], 'projection');
  if ((!expressionOutput && descriptor.schema !== 'apc-source-output-projection.v1') || descriptor.status !== 'compiled'
    || (expressionOutput && !SHA256_HEX.test(descriptor.formRequestFlowDigest ?? ''))
    || descriptor.candidateOnly !== true || descriptor.dispatchAuthority !== false || descriptor.semanticAuthority !== false
    || descriptor.operationId !== operationId || typeof descriptor.operationId !== 'string'
    || !SHA256_HEX.test(descriptor.sourceSha256 ?? '') || !SHA256_HEX.test(descriptor.projectionDigest ?? '')
    || descriptor.projectionId !== `source-output:${descriptor.projectionDigest.slice(0, 32)}`) {
    throw new SourceOutputProjectionError('source_output_projection_invalid', 'projection header is invalid or unbound');
  }
  exactKeys(descriptor.target, ['id', 'kind'], 'projection.target');
  exactKeys(descriptor.output, [expressionOutput ? 'expression' : 'bodyKey', 'kind'], 'projection.output');
  if (expressionOutput) validateExpression(descriptor.output.expression);
  if (descriptor.target.kind !== 'document_get_element_by_id'
    || descriptor.output.kind !== (expressionOutput ? 'text_expression' : 'text_content')
    || ![descriptor.target.id, ...(expressionOutput ? [] : [descriptor.output.bodyKey])].every(value => typeof value === 'string'
      && value.length > 0 && Buffer.byteLength(value, 'utf8') <= MAX_STATIC_TEXT_BYTES)
    || !Array.isArray(descriptor.metadata) || descriptor.metadata.length > 16) {
    throw new SourceOutputProjectionError('source_output_projection_invalid', 'projection target/output is invalid');
  }
  const metadataNames = [];
  for (const item of descriptor.metadata) {
    exactKeys(item, [expressionOutput ? 'expression' : 'bodyKey', 'kind', 'propertyKey'], 'projection.metadata');
    if (expressionOutput) validateExpression(item.expression);
    if (item.kind !== (expressionOutput ? 'attribute' : 'dataset') || typeof item.propertyKey !== 'string'
      || !item.propertyKey || Buffer.byteLength(item.propertyKey, 'utf8') > MAX_STATIC_TEXT_BYTES
      || (expressionOutput ? !/^data-.+/u.test(item.propertyKey) : (typeof item.bodyKey !== 'string'
        || !item.bodyKey || Buffer.byteLength(item.bodyKey, 'utf8') > MAX_STATIC_TEXT_BYTES))) {
      throw new SourceOutputProjectionError('source_output_projection_invalid', 'projection metadata is invalid');
    }
    metadataNames.push(item.propertyKey);
  }
  if (new Set(metadataNames).size !== metadataNames.length
    || (!expressionOutput && canonicalJson([...metadataNames].sort()) !== canonicalJson(metadataNames))) {
    throw new SourceOutputProjectionError('source_output_projection_invalid', 'projection metadata is not uniquely sorted');
  }
  exactKeys(descriptor.evidence, ['anchors', 'networkEvidence', 'networkEvidenceDigest'], 'projection.evidence');
  const network = descriptor.evidence.networkEvidence;
  if (!network || network.role !== 'network-call' || network.representation !== 'bundle'
    || network.provenance?.mode !== 'direct' || network.provenance?.bundleSha256 !== descriptor.sourceSha256
    || typeof network.sourceUrl !== 'string' || network.sourceUrl !== network.provenance.bundleUrl
    || sha256(canonicalJson(network)) !== descriptor.evidence.networkEvidenceDigest
    || !Array.isArray(descriptor.evidence.anchors)
    || descriptor.evidence.anchors.some(item => !item || typeof item.role !== 'string'
      || !Number.isInteger(item.byteStart) || !Number.isInteger(item.byteEnd) || item.byteEnd <= item.byteStart
      || !SHA256_HEX.test(item.sha256 ?? ''))
    || (operationEvidence !== null && (!Array.isArray(operationEvidence)
      || !operationEvidence.some(item => canonicalJson(item) === canonicalJson(network))))) {
    throw new SourceOutputProjectionError('source_output_projection_evidence_mismatch', 'projection source evidence is invalid');
  }
  const expectedRoles = expressionOutput ? [
    'get-element-by-id', 'rendered-output-text-content', ...descriptor.metadata.map(() => 'rendered-output-metadata'),
  ] : [
    'function', 'get-element-by-id', 'network-call',
    ...(descriptor.evidence.anchors.some(item => item.role === 'response-ok-guard') ? ['response-ok-guard'] : []),
    'response-json', 'text-content', ...descriptor.metadata.map(item => `dataset:${item.propertyKey}`),
  ];
  if (canonicalJson(descriptor.evidence.anchors.map(item => item.role)) !== canonicalJson(expectedRoles)) {
    throw new SourceOutputProjectionError('source_output_projection_evidence_mismatch', 'projection anchor roles are invalid');
  }
  const core = {
    schema: descriptor.schema, status: descriptor.status, candidateOnly: descriptor.candidateOnly,
    dispatchAuthority: descriptor.dispatchAuthority, semanticAuthority: descriptor.semanticAuthority,
    operationId: descriptor.operationId, sourceSha256: descriptor.sourceSha256, target: descriptor.target,
    output: descriptor.output, metadata: descriptor.metadata, evidence: descriptor.evidence,
    ...(expressionOutput ? { formRequestFlowDigest: descriptor.formRequestFlowDigest } : {}),
  };
  if (sha256(canonicalJson(core)) !== descriptor.projectionDigest) {
    throw new SourceOutputProjectionError('source_output_projection_digest_mismatch', 'projection digest does not bind its source facts');
  }
  return descriptor;
}

export function validateSourceOutputProjectionSource(descriptor, { source, operation, artifactSha256 } = {}) {
  if (typeof source !== 'string' || !SHA256_HEX.test(artifactSha256 ?? '') || sha256(source) !== artifactSha256
    || descriptor?.sourceSha256 !== artifactSha256) {
    throw new SourceOutputProjectionError('source_output_projection_source_unproved', 'current source bytes do not match projection source digest');
  }
  const ast = parseSource(source);
  const nodeStart = ast ? fetchStartForEvidence(source, ast, descriptor?.evidence?.networkEvidence) : null;
  const translated = nodeStart === null ? null : extractSourceOutputProjection({
    source,
    operation: { ...operation, nodeStart, evidence: [descriptor.evidence.networkEvidence] },
    artifactSha256,
    ast,
  });
  if (!translated) {
    throw new SourceOutputProjectionError('source_output_projection_source_unproved', 'current source cannot reproduce this output projection');
  }
  validateSourceOutputProjection(descriptor, { operationId: operation?.id, operationEvidence: operation?.evidence });
  if (canonicalJson(descriptor) !== canonicalJson(translated)) {
    throw new SourceOutputProjectionError('source_output_projection_source_mismatch', 'projection is not the deterministic translation of current source bytes');
  }
  return descriptor;
}

function validateExpression(expression, depth = 0, budget = { leaves: 0, bytes: 0 }) {
  if (!expression || depth > 8) throw new SourceOutputProjectionError('source_output_expression_invalid', 'expression exceeds supported bounds');
  if (expression.kind === 'concat') {
    exactKeys(expression, ['kind', 'left', 'right'], 'expression');
    validateExpression(expression.left, depth + 1, budget);
    validateExpression(expression.right, depth + 1, budget);
  } else {
    exactKeys(expression, ['kind', expression.kind === 'literal' ? 'value' : 'bodyKey'], 'expression');
    const value = expression.kind === 'literal' ? expression.value : expression.bodyKey;
    if (!['literal', 'body_property'].includes(expression.kind) || typeof value !== 'string'
      || (expression.kind === 'body_property' && (!value || Buffer.byteLength(value) > 256
        || ['__proto__', 'prototype', 'constructor'].includes(value)))) {
      throw new SourceOutputProjectionError('source_output_expression_invalid', 'expression leaf is invalid');
    }
    budget.leaves += 1;
    if (expression.kind === 'literal') budget.bytes += Buffer.byteLength(value);
    if (budget.leaves > 16 || budget.bytes > 4096) throw new SourceOutputProjectionError('source_output_expression_invalid', 'expression exceeds supported bounds');
  }
}

function expressionValue(expression, body) {
  if (expression.kind === 'literal') return expression.value;
  if (expression.kind === 'concat') return expressionValue(expression.left, body) + expressionValue(expression.right, body);
  if (!Object.hasOwn(body, expression.bodyKey) || typeof body[expression.bodyKey] !== 'string') {
    throw new SourceOutputProjectionError('source_output_projection_evaluation_refused', 'source-declared output is not a string');
  }
  return body[expression.bodyKey];
}

function selectableExpression(output, selected) {
  if (canonicalJson(output) === canonicalJson(selected)) return true;
  if (selected?.kind !== 'body_property') return false;
  return output.kind === 'concat'
    && (selectableExpression(output.left, selected) || selectableExpression(output.right, selected));
}

export function evaluateSourceOutputProjection({ projection, responseBody, operationId, selectedExpression = null } = {}) {
  validateSourceOutputProjection(projection, { operationId });
  if (projection.schema === 'apc-source-output-projection.v2') {
    if (!responseBody || typeof responseBody !== 'object' || Array.isArray(responseBody)
      || !selectedExpression || !selectableExpression(projection.output.expression, selectedExpression)) {
      throw new SourceOutputProjectionError('source_output_projection_evaluation_refused', 'a source-bound output selection and object response are required');
    }
    const renderedText = expressionValue(projection.output.expression, responseBody);
    const metadata = projection.metadata.map(item => ({
      kind: item.kind, propertyKey: item.propertyKey, value: expressionValue(item.expression, responseBody),
    }));
    return { value: expressionValue(selectedExpression, responseBody), metadata, renderedText };
  }
  if (selectedExpression !== null) throw new SourceOutputProjectionError('source_output_projection_evaluation_refused', 'legacy output cannot receive an expression selection');
  if (!responseBody || typeof responseBody !== 'object' || Array.isArray(responseBody)
    || !Object.hasOwn(responseBody, projection.output.bodyKey)
    || typeof responseBody[projection.output.bodyKey] !== 'string') {
    throw new SourceOutputProjectionError('source_output_projection_evaluation_refused', 'response does not contain a source-declared string text output');
  }
  const metadata = [];
  for (const item of projection.metadata) {
    if (!Object.hasOwn(responseBody, item.bodyKey) || typeof responseBody[item.bodyKey] !== 'string') {
      throw new SourceOutputProjectionError('source_output_projection_evaluation_refused', 'response does not contain a source-declared string metadata output');
    }
    metadata.push({ kind: 'dataset', propertyKey: item.propertyKey, value: responseBody[item.bodyKey] });
  }
  return { value: responseBody[projection.output.bodyKey], metadata };
}
