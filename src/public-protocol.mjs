import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { Parser } from 'htmlparser2';

import { canonicalJson } from './canonical-json.mjs';
import {
  choosePublicForm,
  classifyPublicInteractionSemantics,
  extractPublicForms,
  PublicHttpsClient,
  PublicInteractionError,
} from './public-interaction.mjs';

const traverse = traverseModule.default;
const MAX_EXTERNAL_SCRIPTS = 8;
const MAX_INLINE_SCRIPTS = 16;
const MAX_SCRIPT_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_SCRIPT_BYTES = 6 * 1024 * 1024;
const MAX_AST_NODES = 150_000;
const MAX_EVALUATION_DEPTH = 48;
const MAX_PROTOCOL_HYPOTHESES = 32;
const MIN_EXTERNAL_SCRIPT_SCORE = 6;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PROTOCOL_CANDIDATE_ID = /^protocol-[a-f0-9]{16}$/u;
const IGNORED_WORDS = new Set(['block', 'com', 'content', 'form', 'get', 'http', 'https', 'index', 'js', 'one', 'script', 'www']);

export class PublicProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PublicProtocolError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function words(value) {
  return String(value ?? '')
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/u)
    .filter(word => word.length > 1 && !IGNORED_WORDS.has(word));
}

function overlap(left, right) {
  const wanted = new Set(words(left));
  return new Set(words(right).filter(word => wanted.has(word))).size;
}

function staticPropertyName(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return String(node.value);
  return null;
}

function memberPropertyName(node) {
  if (!node || !['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) return null;
  if (!node.computed) return staticPropertyName(node.property);
  return ['StringLiteral', 'NumericLiteral'].includes(node.property.type) ? String(node.property.value) : null;
}

function walkAst(node, visit, state = { count: 0 }, seen = new Set()) {
  if (!node || typeof node !== 'object' || seen.has(node)) return;
  seen.add(node);
  if (typeof node.type === 'string') {
    state.count += 1;
    if (state.count > MAX_AST_NODES) throw new PublicProtocolError('public_protocol_ast_budget_exceeded', 'JavaScript AST exceeded its node budget');
    visit(node);
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === 'extra' || key === 'errors' || key === 'tokens' || key === 'comments') continue;
    if (Array.isArray(value)) for (const child of value) walkAst(child, visit, state, seen);
    else if (value && typeof value === 'object') walkAst(value, visit, state, seen);
  }
}

function parseArtifact(artifact) {
  try {
    const ast = parse(artifact.source, {
      sourceType: 'unambiguous',
      allowAwaitOutsideFunction: true,
      plugins: ['jsx', 'typescript', 'dynamicImport', 'topLevelAwait'],
    });
    walkAst(ast, () => {});
    return { ...artifact, ast, parseStatus: 'parsed', parseError: null };
  } catch (error) {
    return { ...artifact, ast: null, parseStatus: 'unsupported', parseError: error.message.slice(0, 400) };
  }
}

function anchor(artifact, node, role) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end) || node.end <= node.start) return null;
  const source = artifact.source.slice(node.start, node.end);
  const byteStart = Buffer.byteLength(artifact.source.slice(0, node.start), 'utf8');
  const byteEnd = byteStart + Buffer.byteLength(source, 'utf8');
  return {
    artifactUrl: artifact.url,
    artifactSha256: artifact.bodySha256,
    role,
    byteStart,
    byteEnd,
    sourceSha256: sha256(source),
    sourcePreview: source.replace(/\s+/gu, ' ').slice(0, 160),
  };
}

function extractScriptReferences(html, baseUrl) {
  const scripts = [];
  let active = null;
  let index = 0;
  const parser = new Parser({
    onopentag(name, attributes) {
      if (name.toLowerCase() !== 'script') return;
      const type = String(attributes.type ?? '').toLowerCase();
      const javascript = !type || type === 'module' || type.includes('javascript') || type === 'text/ecmascript';
      if (!javascript) {
        active = { skip: true, body: [] };
        return;
      }
      index += 1;
      let url = null;
      if (attributes.src) {
        try {
          url = new URL(attributes.src, baseUrl).href;
        } catch {}
      }
      active = {
        skip: false,
        index,
        id: attributes.id ?? null,
        type: type || 'classic',
        url,
        external: Boolean(url),
        attributes,
        body: [],
      };
    },
    ontext(value) {
      if (active) active.body.push(value);
    },
    onclosetag(name) {
      if (name.toLowerCase() !== 'script' || !active) return;
      if (!active.skip) {
        const source = active.body.join('');
        scripts.push({
          ...active,
          url: active.url ?? `${new URL(baseUrl).href}#uwc-inline-protocol-${active.index}`,
          source: active.external ? null : source,
        });
      }
      active = null;
    },
  }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
  parser.write(html);
  parser.end();
  return scripts;
}

function formLexicalEvidence(candidate) {
  return [
    candidate.form.attributes.id,
    candidate.form.attributes.name,
    candidate.form.attributes['aria-label'],
    candidate.form.action,
    candidate.form.buttonText,
    candidate.form.text,
    ...candidate.form.controls.flatMap(control => [
      control.name,
      control.id,
      control.label,
      control.placeholder,
      control.ariaLabel,
    ]),
  ].filter(Boolean).join(' ');
}

const HTML_EMAIL = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/u;
const HTML_FLOAT = /^-?(?:(?:[0-9]+(?:\.[0-9]+)?)|(?:\.[0-9]+))(?:[eE][+-]?[0-9]+)?$/u;
const TEXT_CONSTRAINT_TYPES = new Set(['email', 'search', 'tel', 'text', 'url']);

function boundedConstraintInteger(value, field) {
  if (value === null) return null;
  if (!/^(?:0|[1-9][0-9]{0,6})$/u.test(value)) {
    throw new PublicProtocolError('public_protocol_constraint_unsupported', `${field} is not a bounded non-negative integer`);
  }
  return Number(value);
}

function boundedConstraintNumber(value, field) {
  if (value === null) return null;
  if (!HTML_FLOAT.test(String(value))) {
    throw new PublicProtocolError('public_protocol_constraint_unsupported', `${field} is not a finite number`);
  }
  const number = Number(value);
  if (!Number.isFinite(number)) {
    throw new PublicProtocolError('public_protocol_constraint_unsupported', `${field} is not a finite number`);
  }
  return number;
}

export function compileBindingConstraint(binding) {
  const control = binding.control;
  const value = String(binding.value);
  if (!(TEXT_CONSTRAINT_TYPES.has(control.type) || control.type === 'number' || control.type === 'select')) {
    throw new PublicProtocolError(
      'public_protocol_constraint_unsupported',
      `argument-bound control type is not modeled: ${control.type}`,
    );
  }
  const textConstraint = TEXT_CONSTRAINT_TYPES.has(control.type);
  const numberConstraint = control.type === 'number';
  const minimum = numberConstraint ? boundedConstraintNumber(control.min, 'min') : null;
  const initialNumber = numberConstraint && HTML_FLOAT.test(String(control.value))
    && Number.isFinite(Number(control.value)) ? Number(control.value) : null;
  const constraint = {
    schema: 'apc-public-control-constraint.v1',
    controlName: control.name,
    controlType: control.type,
    required: control.required === true,
    minLength: textConstraint ? boundedConstraintInteger(control.minLength, 'minlength') : null,
    maxLength: textConstraint ? boundedConstraintInteger(control.maxLength, 'maxlength') : null,
    min: minimum,
    max: numberConstraint ? boundedConstraintNumber(control.max, 'max') : null,
    step: numberConstraint
      ? (control.step === 'any' ? 'any' : (boundedConstraintNumber(control.step, 'step') ?? 1))
      : null,
    stepBase: numberConstraint ? (minimum ?? initialNumber ?? 0) : null,
    pattern: textConstraint ? control.pattern : null,
    enabledValues: control.type === 'select'
      ? [...new Set(control.options.filter(option => !option.disabled).map(option => String(option.value)))].sort()
      : null,
    status: 'satisfied',
  };
  if (constraint.required && value.length === 0) {
    throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is required`);
  }
  if (constraint.minLength !== null && value.length < constraint.minLength) {
    throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is shorter than minlength`);
  }
  if (constraint.maxLength !== null && value.length > constraint.maxLength) {
    throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} exceeds maxlength`);
  }
  if (constraint.pattern !== null) {
    if (Buffer.byteLength(constraint.pattern, 'utf8') > 4096) {
      throw new PublicProtocolError('public_protocol_constraint_unsupported', `${control.name} pattern is too large`);
    }
    let matcher;
    try {
      matcher = new RegExp(`^(?:${constraint.pattern})$`, 'v');
    } catch {
      throw new PublicProtocolError('public_protocol_constraint_unsupported', `${control.name} pattern is invalid`);
    }
    if (value && !matcher.test(value)) {
      throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} does not match pattern`);
    }
  }
  if (control.type === 'email' && value && !HTML_EMAIL.test(value)) {
    throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is not a valid email address`);
  }
  if (control.type === 'url' && value) {
    try {
      new URL(value);
    } catch {
      throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is not a valid absolute URL`);
    }
  }
  if (control.type === 'number' && value) {
    if (!HTML_FLOAT.test(value)) {
      throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is not a finite number`);
    }
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) {
      throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is not a finite number`);
    }
    if (constraint.min !== null && numeric < constraint.min) {
      throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is below min`);
    }
    if (constraint.max !== null && numeric > constraint.max) {
      throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is above max`);
    }
    if (typeof constraint.step === 'number') {
      if (constraint.step <= 0) {
        throw new PublicProtocolError('public_protocol_constraint_unsupported', `${control.name} step is not positive`);
      }
      const quotient = (numeric - constraint.stepBase) / constraint.step;
      if (Math.abs(quotient - Math.round(quotient)) > 1e-9) {
        throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} does not satisfy step`);
      }
    }
  }
  if (control.type === 'select' && !constraint.enabledValues.includes(value)) {
    throw new PublicProtocolError('public_protocol_argument_constraint_failed', `${control.name} is not an enabled option`);
  }
  return constraint;
}

function scriptScore(script, intent, formEvidence) {
  const descriptor = [
    script.id,
    script.external ? script.url : null,
    script.attributes.class,
    script.attributes['data-handle'],
  ].filter(Boolean).join(' ');
  let score = overlap(intent, descriptor) * 5 + overlap(formEvidence, descriptor) * 3;
  if (!script.external && /\bfetch\s*\(/u.test(script.source)) score += 8;
  if (!script.external && /\b(?:var|let|const)\s+[A-Za-z_$][\w$]*\s*=\s*\{/u.test(script.source)) score += 3;
  return score;
}

async function acquireRelevantScripts(entry, html, candidate, intent, client) {
  const references = extractScriptReferences(html, entry.finalUrl);
  const entryOrigin = new URL(entry.finalUrl).origin;
  const formEvidence = formLexicalEvidence(candidate);
  const ranked = references.map(reference => ({
    ...reference,
    selectionScore: scriptScore(reference, intent, formEvidence),
  }));
  const inline = ranked.filter(reference => !reference.external && reference.source.trim()
    && (reference.selectionScore > 0 || /\b(?:var|let|const)\s+[A-Za-z_$][\w$]*\s*=\s*\{/u.test(reference.source)))
    .sort((left, right) => right.selectionScore - left.selectionScore || left.index - right.index)
    .slice(0, MAX_INLINE_SCRIPTS);
  const external = ranked.filter(reference => reference.external
    && new URL(reference.url).origin === entryOrigin
    && reference.selectionScore >= MIN_EXTERNAL_SCRIPT_SCORE)
    .sort((left, right) => right.selectionScore - left.selectionScore || left.index - right.index)
    .slice(0, MAX_EXTERNAL_SCRIPTS);
  const artifacts = inline.map(reference => {
    const body = Buffer.from(reference.source, 'utf8');
    return {
      url: reference.url,
      htmlScriptId: reference.id,
      edgeKind: 'html-inline-script',
      selectionScore: reference.selectionScore,
      bodySha256: sha256(body),
      decodedBytes: body.length,
      source: reference.source,
      requestCount: 0,
    };
  });
  let totalBytes = artifacts.reduce((sum, artifact) => sum + artifact.decodedBytes, 0);
  const acquisitionFailures = [];
  for (const reference of external) {
    try {
      const acquired = await client.get(reference.url);
      if (acquired.status !== 200) {
        acquisitionFailures.push({ url: reference.url, reasonCode: 'script_status_unsupported', status: acquired.status });
        continue;
      }
      if (acquired.decodedBytes > MAX_SCRIPT_BYTES || totalBytes + acquired.decodedBytes > MAX_TOTAL_SCRIPT_BYTES) {
        acquisitionFailures.push({ url: reference.url, reasonCode: 'script_budget_exceeded', status: acquired.status });
        continue;
      }
      totalBytes += acquired.decodedBytes;
      artifacts.push({
        url: acquired.finalUrl,
        htmlScriptId: reference.id,
        edgeKind: 'html-script',
        selectionScore: reference.selectionScore,
        bodySha256: acquired.bodySha256,
        decodedBytes: acquired.decodedBytes,
        source: acquired.body.toString('utf8'),
        requestCount: acquired.requestCount,
        redirects: acquired.redirects,
      });
    } catch (error) {
      acquisitionFailures.push({ url: reference.url, reasonCode: error.code ?? 'script_acquisition_failed', status: null });
    }
  }
  return { references, artifacts, acquisitionFailures, totalBytes };
}

const literal = (value, evidence = []) => ({ kind: 'literal', value, evidence });
const opaque = (reason, evidence = []) => ({ kind: 'opaque', reason, evidence });

function mergeEvidence(...values) {
  const result = [];
  const seen = new Set();
  for (const value of values.flat(Infinity)) {
    const evidence = value?.evidence ?? (value?.artifactUrl ? [value] : []);
    for (const item of evidence) {
      if (!item) continue;
      const key = `${item.artifactUrl}:${item.byteStart}:${item.byteEnd}:${item.role}`;
      if (!seen.has(key)) {
        seen.add(key);
        result.push(item);
      }
    }
  }
  return result;
}

function literalNodeValue(artifact, node, globals, depth = 0) {
  if (!node || depth > MAX_EVALUATION_DEPTH) return null;
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral' || node.type === 'BooleanLiteral' || node.type === 'NullLiteral') {
    return literal(node.type === 'NullLiteral' ? null : node.value, [anchor(artifact, node, 'global-literal')]);
  }
  if (node.type === 'ObjectExpression') {
    const fields = new Map();
    for (const property of node.properties) {
      if (property.type !== 'ObjectProperty' || property.computed) return null;
      const name = staticPropertyName(property.key);
      const value = literalNodeValue(artifact, property.value, globals, depth + 1);
      if (!name || !value) return null;
      fields.set(name, value);
    }
    return { kind: 'object', fields, evidence: mergeEvidence([...fields.values()], anchor(artifact, node, 'global-object')) };
  }
  if (node.type === 'ArrayExpression') {
    const items = node.elements.map(item => literalNodeValue(artifact, item, globals, depth + 1));
    if (items.some(item => !item)) return null;
    return { kind: 'array', items, evidence: mergeEvidence(items, anchor(artifact, node, 'global-array')) };
  }
  if (node.type === 'Identifier') return globals.get(node.name) ?? null;
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument.type === 'NumericLiteral') {
    return literal(-node.argument.value, [anchor(artifact, node, 'global-literal')]);
  }
  return null;
}

function collectGlobalValues(artifacts) {
  const globals = new Map();
  for (let pass = 0; pass < 3; pass += 1) {
    for (const artifact of artifacts) {
      if (!artifact.ast) continue;
      for (const statement of artifact.ast.program.body) {
        if (statement.type === 'VariableDeclaration') {
          for (const declaration of statement.declarations) {
            if (declaration.id.type !== 'Identifier' || !declaration.init) continue;
            const value = literalNodeValue(artifact, declaration.init, globals);
            if (value) globals.set(declaration.id.name, value);
          }
        }
        if (statement.type === 'ExpressionStatement' && statement.expression.type === 'AssignmentExpression') {
          const assignment = statement.expression;
          const property = memberPropertyName(assignment.left);
          const object = assignment.left.object;
          if (property && object?.type === 'Identifier' && ['globalThis', 'window'].includes(object.name)) {
            const value = literalNodeValue(artifact, assignment.right, globals);
            if (value) globals.set(property, value);
          }
        }
      }
    }
  }
  return globals;
}

function defaultControlValue(control) {
  if (control.type === 'select') {
    const selected = control.options.find(option => option.selected && !option.disabled)
      ?? control.options.find(option => !option.disabled);
    return selected?.value ?? '';
  }
  if ((control.type === 'checkbox' || control.type === 'radio') && !control.checked) return null;
  return control.value ?? '';
}

function typedControlValue(binding) {
  if (binding.control.type === 'number') {
    const parsed = Number(binding.value);
    return Number.isFinite(parsed) ? parsed : binding.value;
  }
  return binding.value;
}

function makeEvaluationContext(candidate, globals) {
  const controls = new Map(candidate.form.controls.filter(control => control.name).map(control => [control.name, control]));
  const bindings = new Map(candidate.bindings.map(binding => [binding.control.name, binding]));
  return { controls, bindings, globals };
}

function rootedMemberPath(node, rootName) {
  if (node?.type === 'Identifier' && node.name === rootName) return [];
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return null;
  const base = rootedMemberPath(node.object, rootName);
  const property = memberPropertyName(node);
  return base && property ? [...base, property] : null;
}

function setObjectFieldPath(object, parts, value) {
  if (object.kind !== 'object' || parts.length === 0) return false;
  let current = object;
  for (const part of parts.slice(0, -1)) {
    let nested = current.fields.get(part);
    if (!nested) {
      nested = { kind: 'object', fields: new Map(), evidence: [] };
      current.fields.set(part, nested);
    }
    if (nested.kind !== 'object') return false;
    current = nested;
  }
  current.fields.set(parts.at(-1), value);
  return true;
}

function guardedExecutionStatus(assignmentPath, usePath, artifact, context, seen, depth) {
  const guards = [];
  let child = assignmentPath;
  for (let parent = assignmentPath.parentPath; parent && parent !== usePath && !parent.isFunction(); parent = parent.parentPath) {
    let required = null;
    let testPath = null;
    if (parent.isIfStatement()) {
      if (containsNode(parent.node.consequent, child.node)) required = 'truthy';
      else if (parent.node.alternate && containsNode(parent.node.alternate, child.node)) required = 'falsy';
      testPath = parent.get('test');
    } else if (parent.isLogicalExpression() && containsNode(parent.node.right, child.node)) {
      required = parent.node.operator === '&&'
        ? 'truthy'
        : parent.node.operator === '||'
          ? 'falsy'
          : 'nullish';
      testPath = parent.get('left');
    } else if (parent.isConditionalExpression()) {
      if (containsNode(parent.node.consequent, child.node)) required = 'truthy';
      else if (containsNode(parent.node.alternate, child.node)) required = 'falsy';
      testPath = parent.get('test');
    } else if (parent.isLoop() || parent.isSwitchCase() || parent.isTryStatement()) {
      guards.push({ status: 'unknown', evidence: [anchor(artifact, parent.node, 'conditional-control-flow')] });
    }
    if (required && testPath?.node) {
      const test = evaluatePath(testPath, artifact, context, seen, depth + 1);
      const known = !containsOpaque(test);
      const materialized = known ? materialize(test) : null;
      const passes = !known
        ? null
        : required === 'truthy'
          ? Boolean(materialized)
          : required === 'falsy'
            ? !Boolean(materialized)
            : materialized === null || materialized === undefined;
      guards.push({
        status: passes === null ? 'unknown' : passes ? 'taken' : 'not_taken',
        evidence: mergeEvidence(test, anchor(artifact, testPath.node, 'conditional-guard')),
      });
    }
    child = parent;
  }
  if (guards.some(guard => guard.status === 'not_taken')) {
    return { status: 'not_taken', evidence: mergeEvidence(guards.flatMap(guard => guard.evidence)) };
  }
  if (guards.some(guard => guard.status === 'unknown')) {
    return { status: 'unknown', evidence: mergeEvidence(guards.flatMap(guard => guard.evidence)) };
  }
  return {
    status: guards.length ? 'taken' : 'unconditional',
    evidence: mergeEvidence(guards.flatMap(guard => guard.evidence)),
  };
}

function applyObjectAssignments(name, binding, base, usePath, artifact, context, seen, depth) {
  if (base.kind !== 'object') return base;
  const functionPath = usePath.getFunctionParent();
  if (!functionPath) return base;
  const result = {
    ...base,
    fields: new Map(base.fields),
    conditionalAssignments: [...(base.conditionalAssignments ?? [])],
  };
  functionPath.traverse({
    AssignmentExpression(assignmentPath) {
      if (assignmentPath.node.start >= usePath.node.start || assignmentPath.node.operator !== '=') return;
      if (assignmentPath.scope.getBinding(name) !== binding) return;
      const parts = rootedMemberPath(assignmentPath.node.left, name);
      if (!parts?.length) return;
      const execution = guardedExecutionStatus(assignmentPath, usePath, artifact, context, seen, depth + 1);
      if (execution.status !== 'unconditional') {
        result.conditionalAssignments.push({
          path: parts.join('.'),
          guardStatus: execution.status,
          guardEvidence: execution.evidence,
        });
        result.evidence = mergeEvidence(result, execution.evidence, anchor(artifact, assignmentPath.node, 'conditional-assignment'));
      }
      if (execution.status === 'unknown') {
        setObjectFieldPath(result, parts, opaque('conditional_assignment_unresolved', execution.evidence));
        return;
      }
      if (execution.status === 'taken' || execution.status === 'unconditional') {
        const value = evaluatePath(assignmentPath.get('right'), artifact, context, seen, depth + 1);
        setObjectFieldPath(result, parts, value);
        result.evidence = mergeEvidence(result, value, anchor(artifact, assignmentPath.node, 'object-assignment'));
      }
    },
  });
  return result;
}

function controlValue(context, name, evidence) {
  const control = context.controls.get(name);
  if (!control) return opaque('form_control_missing', evidence);
  const binding = context.bindings.get(name);
  if (binding) {
    return {
      kind: 'argument',
      argument: binding.argument,
      controlName: name,
      controlType: control.type,
      value: typedControlValue(binding),
      evidence,
    };
  }
  return {
    kind: 'form_default',
    controlName: name,
    controlType: control.type,
    value: defaultControlValue(control),
    evidence,
  };
}

function evaluatePath(path, artifact, context, seen = new Set(), depth = 0) {
  const node = path?.node;
  if (!node || depth > MAX_EVALUATION_DEPTH) return opaque('evaluation_depth_exceeded');
  if (seen.has(node)) return opaque('evaluation_cycle');
  const nextSeen = new Set(seen).add(node);
  const nodeAnchor = role => anchor(artifact, node, role);
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral' || node.type === 'BooleanLiteral' || node.type === 'NullLiteral') {
    return literal(node.type === 'NullLiteral' ? null : node.value, [nodeAnchor('literal')]);
  }
  if (node.type === 'Identifier') {
    const binding = path.scope.getBinding(node.name);
    if (binding?.path?.isVariableDeclarator()) {
      const init = binding.path.get('init');
      const base = evaluatePath(init, artifact, context, nextSeen, depth + 1);
      return applyObjectAssignments(node.name, binding, base, path, artifact, context, nextSeen, depth + 1);
    }
    const global = context.globals.get(node.name);
    return global ?? opaque('identifier_unresolved', [nodeAnchor('identifier')]);
  }
  if (node.type === 'ObjectExpression') {
    const fields = new Map();
    for (const propertyPath of path.get('properties')) {
      if (!propertyPath.isObjectProperty() || propertyPath.node.computed) return opaque('object_property_unsupported', [nodeAnchor('object')]);
      const name = staticPropertyName(propertyPath.node.key);
      if (!name) return opaque('object_key_unresolved', [nodeAnchor('object')]);
      fields.set(name, evaluatePath(propertyPath.get('value'), artifact, context, nextSeen, depth + 1));
    }
    return { kind: 'object', fields, evidence: mergeEvidence([...fields.values()], nodeAnchor('object')) };
  }
  if (node.type === 'ArrayExpression') {
    const items = path.get('elements').map(item => evaluatePath(item, artifact, context, nextSeen, depth + 1));
    return { kind: 'array', items, evidence: mergeEvidence(items, nodeAnchor('array')) };
  }
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const property = memberPropertyName(node);
    if (!property) return opaque('computed_member_unresolved', [nodeAnchor('member')]);
    const object = evaluatePath(path.get('object'), artifact, context, nextSeen, depth + 1);
    const evidence = mergeEvidence(object, nodeAnchor('member'));
    if (object.kind === 'form_reference') return { kind: 'control_reference', name: property, evidence };
    if (object.kind === 'control_reference' && property === 'value') return controlValue(context, object.name, evidence);
    if (object.kind === 'object') return object.fields.get(property) ?? opaque('object_property_missing', evidence);
    return opaque('member_base_unresolved', evidence);
  }
  if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
    const argumentPaths = path.get('arguments');
    if (node.callee.type === 'Identifier') {
      const name = node.callee.name;
      const input = argumentPaths[0] ? evaluatePath(argumentPaths[0], artifact, context, nextSeen, depth + 1) : opaque('call_argument_missing');
      if (['parseFloat', 'parseInt', 'Number'].includes(name)) {
        return { kind: 'coerce', coercion: name, input, evidence: mergeEvidence(input, anchor(artifact, node.callee, 'coercion')) };
      }
    }
    if (['MemberExpression', 'OptionalMemberExpression'].includes(node.callee.type)) {
      const property = memberPropertyName(node.callee);
      const calleeObject = node.callee.object;
      if (calleeObject.type === 'Identifier' && calleeObject.name === 'JSON' && property === 'stringify') {
        const value = argumentPaths[0] ? evaluatePath(argumentPaths[0], artifact, context, nextSeen, depth + 1) : opaque('json_argument_missing');
        return { kind: 'json', value, evidence: mergeEvidence(value, anchor(artifact, node.callee, 'json-stringify')) };
      }
      if (calleeObject.type === 'Identifier' && calleeObject.name === 'document' && property === 'getElementById') {
        const id = argumentPaths[0] ? evaluatePath(argumentPaths[0], artifact, context, nextSeen, depth + 1) : opaque('form_id_missing');
        if (id.kind === 'literal' && typeof id.value === 'string') {
          return { kind: 'form_reference', id: id.value, evidence: mergeEvidence(id, anchor(artifact, node.callee, 'form-reference')) };
        }
      }
    }
    return opaque('call_unresolved', [nodeAnchor('call')]);
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluatePath(path.get('left'), artifact, context, nextSeen, depth + 1);
    const right = evaluatePath(path.get('right'), artifact, context, nextSeen, depth + 1);
    const parts = [left, right].flatMap(value => value.kind === 'concat' ? value.parts : [value]);
    return { kind: 'concat', parts, evidence: mergeEvidence(parts, nodeAnchor('concat')) };
  }
  if (node.type === 'LogicalExpression') {
    const left = evaluatePath(path.get('left'), artifact, context, nextSeen, depth + 1);
    const right = evaluatePath(path.get('right'), artifact, context, nextSeen, depth + 1);
    return { kind: 'logical', operator: node.operator, left, right, evidence: mergeEvidence(left, right, nodeAnchor('logical')) };
  }
  if (node.type === 'TemplateLiteral') {
    const parts = [];
    const expressions = path.get('expressions');
    for (let index = 0; index < node.quasis.length; index += 1) {
      const cooked = node.quasis[index].value.cooked ?? '';
      if (cooked) parts.push(literal(cooked, [anchor(artifact, node.quasis[index], 'template-literal')]));
      if (expressions[index]) parts.push(evaluatePath(expressions[index], artifact, context, nextSeen, depth + 1));
    }
    return { kind: 'concat', parts, evidence: mergeEvidence(parts, nodeAnchor('template')) };
  }
  if (node.type === 'TSAsExpression' || node.type === 'TSTypeAssertion' || node.type === 'ParenthesizedExpression') {
    return evaluatePath(path.get('expression'), artifact, context, nextSeen, depth + 1);
  }
  return opaque(`unsupported_${node.type}`, [nodeAnchor('unsupported')]);
}

function materialize(value) {
  if (!value) return null;
  if (value.kind === 'literal' || value.kind === 'argument' || value.kind === 'form_default') return value.value;
  if (value.kind === 'object') return Object.fromEntries([...value.fields.entries()].map(([name, nested]) => [name, materialize(nested)]));
  if (value.kind === 'array') return value.items.map(materialize);
  if (value.kind === 'concat') {
    const values = value.parts.map(materialize);
    return values.some(item => item === null || item === undefined) ? null : values.join('');
  }
  if (value.kind === 'coerce') {
    const input = materialize(value.input);
    if (value.coercion === 'parseFloat') return Number.parseFloat(input);
    if (value.coercion === 'parseInt') return Number.parseInt(input, 10);
    if (value.coercion === 'Number') return Number(input);
  }
  if (value.kind === 'logical') {
    const left = materialize(value.left);
    if (value.operator === '&&') return left ? materialize(value.right) : left;
    if (value.operator === '||') return left ? left : materialize(value.right);
    if (value.operator === '??') return left === null || left === undefined ? materialize(value.right) : left;
  }
  if (value.kind === 'json') return materialize(value.value);
  return null;
}

function serializeTemplate(value) {
  if (!value) return null;
  if (value.kind === 'literal') return { kind: 'literal', value: value.value };
  if (value.kind === 'argument') return {
    kind: 'argument',
    argument: value.argument,
    controlName: value.controlName,
    controlType: value.controlType,
  };
  if (value.kind === 'form_default') return {
    kind: 'form_default',
    controlName: value.controlName,
    controlType: value.controlType,
    value: value.value,
  };
  if (value.kind === 'object') return {
    kind: 'object',
    fields: [...value.fields.entries()].map(([name, nested]) => ({ name, value: serializeTemplate(nested) })),
    ...(value.conditionalAssignments?.length ? {
      conditionalAssignments: value.conditionalAssignments.map(item => ({ path: item.path, guardStatus: item.guardStatus })),
    } : {}),
  };
  if (value.kind === 'array') return { kind: 'array', items: value.items.map(serializeTemplate) };
  if (value.kind === 'concat') return { kind: 'concat', parts: value.parts.map(serializeTemplate) };
  if (value.kind === 'coerce') return { kind: 'coerce', coercion: value.coercion, input: serializeTemplate(value.input) };
  if (value.kind === 'logical') return {
    kind: 'logical',
    operator: value.operator,
    left: serializeTemplate(value.left),
    right: serializeTemplate(value.right),
  };
  if (value.kind === 'json') return { kind: 'json', value: serializeTemplate(value.value) };
  return { kind: 'opaque', reason: value.reason ?? 'unknown' };
}

function containsOpaque(value, seen = new Set()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return false;
  seen.add(value);
  if (value.kind === 'opaque') return true;
  if (value.kind === 'object') return [...value.fields.values()].some(nested => containsOpaque(nested, seen));
  if (value.kind === 'array') return value.items.some(nested => containsOpaque(nested, seen));
  if (value.kind === 'concat') return value.parts.some(nested => containsOpaque(nested, seen));
  if (value.kind === 'coerce' || value.kind === 'json') return containsOpaque(value.input ?? value.value, seen);
  if (value.kind === 'logical') return containsOpaque(value.left, seen) || containsOpaque(value.right, seen);
  return false;
}

function argumentNames(value, output = new Set(), seen = new Set()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return output;
  seen.add(value);
  if (value.kind === 'argument') output.add(value.argument);
  if (value.kind === 'object') for (const nested of value.fields.values()) argumentNames(nested, output, seen);
  if (value.kind === 'array') for (const nested of value.items) argumentNames(nested, output, seen);
  if (value.kind === 'concat') for (const nested of value.parts) argumentNames(nested, output, seen);
  if (value.kind === 'coerce' || value.kind === 'json') argumentNames(value.input ?? value.value, output, seen);
  if (value.kind === 'logical') {
    argumentNames(value.left, output, seen);
    argumentNames(value.right, output, seen);
  }
  return output;
}

function containsNode(root, target, seen = new Set()) {
  if (!root || typeof root !== 'object' || seen.has(root)) return false;
  if (root === target) return true;
  seen.add(root);
  for (const [key, value] of Object.entries(root)) {
    if (key === 'loc' || key === 'extra') continue;
    if (Array.isArray(value) && value.some(item => containsNode(item, target, seen))) return true;
    if (value && typeof value === 'object' && containsNode(value, target, seen)) return true;
  }
  return false;
}

function memberPathFrom(node, rootName) {
  if (node?.type === 'Identifier' && node.name === rootName) return [];
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return null;
  const base = memberPathFrom(node.object, rootName);
  const property = memberPropertyName(node);
  return base && property ? [...base, property] : null;
}

function responseSemantics(functionNode, fetchNode) {
  const callbacks = [];
  walkAst(functionNode.body ?? functionNode, node => {
    if (node.type !== 'CallExpression' || !['MemberExpression', 'OptionalMemberExpression'].includes(node.callee.type)) return;
    if (memberPropertyName(node.callee) !== 'then' || !containsNode(node.callee.object, fetchNode)) return;
    const callback = node.arguments[0];
    if (!callback || !['ArrowFunctionExpression', 'FunctionExpression'].includes(callback.type)) return;
    callbacks.push(callback);
  });
  callbacks.sort((left, right) => left.start - right.start);
  let decoder = null;
  const projections = new Set();
  for (const callback of callbacks) {
    const parameter = callback.params[0];
    if (parameter?.type !== 'Identifier') continue;
    walkAst(callback.body, node => {
      if (!['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) return;
      const path = memberPathFrom(node, parameter.name);
      if (!path?.length) return;
      if (path.length === 1 && path[0] === 'json') decoder = 'json';
      else projections.add(path.join('.'));
    });
  }
  return { decoder, projections: [...projections].sort() };
}

function requestCandidate(fetchPath, artifact, context) {
  const argumentPaths = fetchPath.get('arguments');
  const urlValue = argumentPaths[0] ? evaluatePath(argumentPaths[0], artifact, context) : opaque('fetch_url_missing');
  const optionsValue = argumentPaths[1] ? evaluatePath(argumentPaths[1], artifact, context) : { kind: 'object', fields: new Map(), evidence: [] };
  const options = optionsValue.kind === 'object' ? optionsValue.fields : new Map();
  const methodValue = options.get('method') ?? literal('GET');
  const headersValue = options.get('headers') ?? { kind: 'object', fields: new Map(), evidence: [] };
  const bodyValue = options.get('body') ?? null;
  const credentialsValue = options.get('credentials') ?? literal('same-origin');
  const modeValue = options.get('mode') ?? literal('cors');
  const referrerValue = options.get('referrer') ?? literal('client');
  const referrerPolicyValue = options.get('referrerPolicy') ?? literal('inherit');
  const materializedUrl = materialize(urlValue);
  const materializedMethod = materialize(methodValue);
  const materializedHeaders = materialize(headersValue);
  const materializedBody = materialize(bodyValue?.kind === 'json' ? bodyValue.value : bodyValue);
  const supportedInitKeys = new Set(['method', 'headers', 'body', 'credentials', 'mode', 'referrer', 'referrerPolicy']);
  const unsupportedInitKeys = [...options.keys()].filter(key => !supportedInitKeys.has(key)).sort();
  const functionPath = fetchPath.getFunctionParent();
  const response = functionPath ? responseSemantics(functionPath.node, fetchPath.node) : { decoder: null, projections: [] };
  const bodyArguments = [...argumentNames(bodyValue)].sort();
  const complete = typeof materializedUrl === 'string'
    && materializedUrl.startsWith('https://')
    && typeof materializedMethod === 'string'
    && !containsOpaque(urlValue)
    && !containsOpaque(optionsValue)
    && bodyValue?.kind === 'json'
    && response.decoder === 'json'
    && response.projections.length > 0;
  const intentText = `${materializedUrl} ${Object.keys(materializedBody ?? {}).join(' ')} ${response.projections.join(' ')}`;
  return {
    artifactUrl: artifact.url,
    artifactSha256: artifact.bodySha256,
    selectionScore: artifact.selectionScore,
    complete,
    intentText,
    request: {
      method: typeof materializedMethod === 'string' ? materializedMethod.toUpperCase() : null,
      url: materializedUrl,
      headers: materializedHeaders,
      bodyEncoding: bodyValue?.kind === 'json' ? 'json' : bodyValue ? 'unknown' : null,
      body: materializedBody,
      bodyTemplate: serializeTemplate(bodyValue?.kind === 'json' ? bodyValue.value : bodyValue),
      boundArguments: bodyArguments,
      fetchContract: {
        schema: 'apc-source-fetch-contract.v1',
        credentialsMode: materialize(credentialsValue),
        requestMode: materialize(modeValue),
        referrer: materialize(referrerValue),
        referrerPolicy: materialize(referrerPolicyValue),
        unsupportedInitKeys,
      },
    },
    response,
    evidence: mergeEvidence(
      anchor(artifact, fetchPath.node, 'fetch-call'),
      urlValue,
      methodValue,
      headersValue,
      bodyValue,
    ),
  };
}

function deriveCandidates(artifacts, candidate, globals, intent, typedArguments) {
  const context = makeEvaluationContext(candidate, globals);
  const raw = [];
  for (const artifact of artifacts) {
    if (!artifact.ast) continue;
    traverse(artifact.ast, {
      CallExpression(path) {
        if (path.node.callee.type !== 'Identifier' || path.node.callee.name !== 'fetch') return;
        raw.push(requestCandidate(path, artifact, context));
      },
    });
  }
  const deduplicated = new Map();
  for (const item of raw) {
    const key = sha256(JSON.stringify(item.request));
    const existing = deduplicated.get(key);
    if (existing) {
      existing.derivations.push({ artifactUrl: item.artifactUrl, artifactSha256: item.artifactSha256 });
      existing.evidence = mergeEvidence(existing.evidence, item.evidence);
      existing.selectionScore = Math.max(existing.selectionScore, item.selectionScore);
    } else {
      deduplicated.set(key, {
        ...item,
        id: `protocol-${key.slice(0, 16)}`,
        derivations: [{ artifactUrl: item.artifactUrl, artifactSha256: item.artifactSha256 }],
      });
    }
  }
  const argumentCount = Object.keys(typedArguments).length;
  const ranked = [...deduplicated.values()].map(item => ({
    ...item,
    intentScore: overlap(intent, item.intentText) * 4 + item.selectionScore
      + (item.request.boundArguments.length === argumentCount ? 8 : 0),
  })).sort((left, right) => right.intentScore - left.intentScore || left.id.localeCompare(right.id));
  return { rawCount: raw.length, candidates: ranked };
}

function valueFreeProtocolTemplate(candidate) {
  return {
    method: candidate.request.method,
    url: candidate.request.url,
    headers: candidate.request.headers,
    bodyEncoding: candidate.request.bodyEncoding,
    bodyTemplate: candidate.request.bodyTemplate,
    boundArguments: candidate.request.boundArguments,
    fetchContract: candidate.request.fetchContract,
    response: candidate.response,
  };
}

function compileProtocolHypothesisSet(complete, selected, entrySha256, formFingerprint) {
  if (complete.length > MAX_PROTOCOL_HYPOTHESES) {
    throw new PublicProtocolError(
      'public_protocol_hypothesis_budget_exceeded',
      `complete protocol hypotheses exceed the ${MAX_PROTOCOL_HYPOTHESES}-candidate budget`,
    );
  }
  const candidates = complete.map((candidate, rank) => {
    const template = valueFreeProtocolTemplate(candidate);
    const value = {
      id: candidate.id,
      rank,
      selected: candidate.id === selected.id,
      intentScore: candidate.intentScore,
      template,
      templateSha256: sha256(canonicalJson(template)),
      requestInstanceSha256: sha256(canonicalJson({ request: candidate.request, response: candidate.response })),
      artifactDerivations: candidate.derivations.map(item => ({
        artifactUrl: item.artifactUrl,
        artifactSha256: item.artifactSha256,
      })).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl)
        || left.artifactSha256.localeCompare(right.artifactSha256)),
      evidenceSha256: sha256(canonicalJson(candidate.evidence)),
    };
    return { ...value, hypothesisSha256: sha256(canonicalJson(value)) };
  });
  const value = {
    schema: 'apc-public-protocol-hypothesis-set.v1',
    entrySha256,
    formFingerprint,
    selectedCandidateId: selected.id,
    candidates,
  };
  return { ...value, hypothesisSetSha256: sha256(canonicalJson(value)) };
}

export function validatePublicProtocolHypothesisSet(input) {
  let hypothesisSet;
  try {
    hypothesisSet = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new PublicProtocolError(
      'public_protocol_hypothesis_set_invalid',
      `protocol hypothesis set is not canonical JSON: ${error.message}`,
    );
  }
  if (hypothesisSet?.schema !== 'apc-public-protocol-hypothesis-set.v1'
    || !SHA256_HEX.test(hypothesisSet.entrySha256 ?? '')
    || !SHA256_HEX.test(hypothesisSet.formFingerprint ?? '')
    || !PROTOCOL_CANDIDATE_ID.test(hypothesisSet.selectedCandidateId ?? '')
    || !SHA256_HEX.test(hypothesisSet.hypothesisSetSha256 ?? '')
    || !Array.isArray(hypothesisSet.candidates)
    || hypothesisSet.candidates.length === 0
    || hypothesisSet.candidates.length > MAX_PROTOCOL_HYPOTHESES) {
    throw new PublicProtocolError('public_protocol_hypothesis_set_invalid', 'protocol hypothesis set envelope is invalid');
  }
  const ids = new Set();
  let selectedCount = 0;
  for (const [rank, hypothesis] of hypothesisSet.candidates.entries()) {
    if (!PROTOCOL_CANDIDATE_ID.test(hypothesis?.id ?? '') || ids.has(hypothesis.id)
      || hypothesis.rank !== rank || typeof hypothesis.selected !== 'boolean'
      || !Number.isFinite(hypothesis.intentScore)
      || !SHA256_HEX.test(hypothesis.templateSha256 ?? '')
      || !SHA256_HEX.test(hypothesis.requestInstanceSha256 ?? '')
      || !SHA256_HEX.test(hypothesis.evidenceSha256 ?? '')
      || !SHA256_HEX.test(hypothesis.hypothesisSha256 ?? '')
      || !hypothesis.template || typeof hypothesis.template !== 'object'
      || !Array.isArray(hypothesis.template.boundArguments)
      || hypothesis.template.boundArguments.some(name => typeof name !== 'string' || name.length === 0)
      || !Array.isArray(hypothesis.artifactDerivations)
      || hypothesis.artifactDerivations.length === 0
      || hypothesis.artifactDerivations.some(item => {
        try {
          return new URL(item?.artifactUrl).protocol !== 'https:' || !SHA256_HEX.test(item?.artifactSha256 ?? '');
        } catch {
          return true;
        }
      })) {
      throw new PublicProtocolError('public_protocol_hypothesis_set_invalid', `protocol hypothesis ${rank} is invalid`);
    }
    const { hypothesisSha256, ...value } = hypothesis;
    if (sha256(canonicalJson(hypothesis.template)) !== hypothesis.templateSha256
      || sha256(canonicalJson(value)) !== hypothesisSha256) {
      throw new PublicProtocolError('public_protocol_hypothesis_set_invalid', `protocol hypothesis ${rank} digest is invalid`);
    }
    ids.add(hypothesis.id);
    if (hypothesis.selected) {
      selectedCount += 1;
      if (hypothesis.id !== hypothesisSet.selectedCandidateId) {
        throw new PublicProtocolError('public_protocol_hypothesis_set_invalid', 'selected protocol hypothesis is inconsistent');
      }
    }
  }
  const { hypothesisSetSha256, ...value } = hypothesisSet;
  if (selectedCount !== 1 || sha256(canonicalJson(value)) !== hypothesisSetSha256) {
    throw new PublicProtocolError('public_protocol_hypothesis_set_invalid', 'protocol hypothesis set digest is invalid');
  }
  return hypothesisSet;
}

function publicArtifacts(artifacts) {
  return artifacts.map(({ ast, source, ...artifact }) => ({
    ...artifact,
    parseStatus: ast ? 'parsed' : artifact.parseStatus,
  }));
}

export async function runPublicProtocolDerivation({ url, intent, arguments: typedArguments = {}, client = null } = {}) {
  if (!url || !intent || !typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)) {
    throw new PublicProtocolError('public_protocol_input_invalid', 'protocol derivation requires URL, intent, and typed arguments');
  }
  const activeClient = client ?? new PublicHttpsClient();
  const started = performance.now();
  let entry;
  try {
    entry = await activeClient.get(url);
  } catch (error) {
    if (error instanceof PublicInteractionError) throw error;
    throw new PublicProtocolError('public_protocol_entry_failed', error.message);
  }
  if (entry.status !== 200 || !(entry.headers['content-type'] ?? '').toLowerCase().includes('text/html')) {
    throw new PublicProtocolError('public_protocol_entry_invalid', 'protocol derivation entry must be HTTP 200 HTML');
  }
  const html = entry.body.toString('utf8');
  const forms = extractPublicForms(html, entry.finalUrl);
  let formCandidate;
  try {
    formCandidate = choosePublicForm(forms, typedArguments, intent);
  } catch (error) {
    if (error instanceof PublicInteractionError) throw error;
    throw new PublicProtocolError('public_protocol_form_failed', error.message);
  }
  const acquisition = await acquireRelevantScripts(entry, html, formCandidate, intent, activeClient);
  const artifacts = acquisition.artifacts.map(parseArtifact);
  const globals = collectGlobalValues(artifacts);
  const derived = deriveCandidates(artifacts, formCandidate, globals, intent, typedArguments);
  const complete = derived.candidates.filter(item => item.complete
    && item.request.boundArguments.length === Object.keys(typedArguments).length);
  const selected = complete[0] ?? null;
  const second = complete[1] ?? null;
  const margin = selected ? selected.intentScore - (second?.intentScore ?? 0) : 0;
  const uniquelySelected = selected && (!second || margin >= 2);
  if (!uniquelySelected) {
    throw new PublicProtocolError(
      complete.length === 0 ? 'public_protocol_not_derived' : 'public_protocol_ambiguous',
      complete.length === 0 ? 'no complete JavaScript-built protocol operation was derived' : 'multiple JavaScript-built operations remain equally evidenced',
    );
  }
  const hypothesisSet = compileProtocolHypothesisSet(
    complete,
    selected,
    entry.bodySha256,
    formCandidate.form.fingerprint,
  );
  const capabilityInput = {
    entrySha256: entry.bodySha256,
    formFingerprint: formCandidate.form.fingerprint,
    request: selected.request,
    response: selected.response,
    derivations: selected.derivations,
    hypothesisSetSha256: hypothesisSet.hypothesisSetSha256,
  };
  const constraintEvidence = formCandidate.bindings.map(compileBindingConstraint);
  const intentSemantics = classifyPublicInteractionSemantics(intent);
  const publisherDescriptor = formLexicalEvidence(formCandidate);
  const publisherSemantics = classifyPublicInteractionSemantics(publisherDescriptor);
  return {
    schema: 'uwc-public-protocol-derivation.v1',
    product: 'Application Protocol Compiler',
    cli: 'apc',
    maturity: 'research-preview',
    status: 'derived',
    durationMs: Number((performance.now() - started).toFixed(3)),
    input: { url, intent, arguments: typedArguments },
    acquisition: {
      entry: {
        url: entry.finalUrl,
        bodySha256: entry.bodySha256,
        decodedBytes: entry.decodedBytes,
        referrerPolicy: entry.headers['referrer-policy'] ?? null,
      },
      discoveredScriptReferences: acquisition.references.length,
      selectedArtifacts: publicArtifacts(artifacts),
      acquisitionFailures: acquisition.acquisitionFailures,
      decodedScriptBytes: acquisition.totalBytes,
      requestCount: entry.requestCount + artifacts.reduce((sum, artifact) => sum + artifact.requestCount, 0),
    },
    formEvidence: {
      discoveredForms: forms.length,
      selectedFormFingerprint: formCandidate.form.fingerprint,
      argumentBindings: formCandidate.bindings.map((binding, index) => ({
        argument: binding.argument,
        controlName: binding.control.name,
        controlType: binding.control.type,
        constraint: constraintEvidence[index],
      })),
      semanticEvidence: {
        schema: 'apc-public-form-semantic-evidence.v1',
        publisherDescriptorSha256: sha256(publisherDescriptor),
        intentQuerySignals: intentSemantics.querySignals,
        intentConsequenceSignals: intentSemantics.consequenceSignals,
        publisherQuerySignals: publisherSemantics.querySignals,
        publisherConsequenceSignals: publisherSemantics.consequenceSignals,
      },
    },
    derivation: {
      rawFetchCandidates: derived.rawCount,
      deduplicatedCandidates: derived.candidates.length,
      completeCandidates: complete.length,
      selectedCandidateId: selected.id,
      intentScore: selected.intentScore,
      selectionMargin: second ? margin : null,
      equivalentArtifactDerivations: selected.derivations,
      evidence: selected.evidence,
      hypothesisSet,
    },
    capability: {
      schema: 'uwc-static-public-protocol.v1',
      capabilitySha256: sha256(JSON.stringify(capabilityInput)),
      operation: selected.request,
      response: selected.response,
      effectClass: 'unknown_post_requires_policy',
      dispatchAuthority: false,
      targetSpecificAdapter: false,
    },
    dispatched: false,
    targetCodeExecuted: false,
    credentialAccess: false,
    browserUsed: false,
    domUsed: false,
    productionEffectAuthority: false,
    claimBoundary: 'Static derivation from bounded public HTML/JavaScript bytes only. The JavaScript-built operation was not executed or dispatched; POST effect safety and independent live response verification remain unresolved.',
  };
}
