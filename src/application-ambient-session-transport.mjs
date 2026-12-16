import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { compileApplicationRequestTemplate } from './application-request-template.mjs';

const traverse = traverseModule.default;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HTTP_METHOD = /^[A-Z]+$/u;
const FETCH_FORBIDDEN_METHODS = new Set(['CONNECT', 'TRACE', 'TRACK']);
const SUPPORTED_INIT_KEYS = new Set([
  'body',
  'cache',
  'credentials',
  'headers',
  'method',
  'mode',
  'referrer',
  'referrerPolicy',
]);
const BASE_FETCH_CONTRACT_KEYS = [
  'credentialsDerivation', 'credentialsMode', 'referrer', 'referrerDerivation',
  'referrerPolicy', 'referrerPolicyDerivation', 'requestInitKeys', 'methodDerivation',
  'requestMode', 'requestModeDerivation',
];
const AMBIENT_FETCH_CACHE_REFUSAL_CODES = new Set([
  'ambient_fetch_cache_dynamic',
  'ambient_fetch_cache_unsupported',
]);
const NO_STORE_FETCH_CONTRACT_KEYS = [
  ...BASE_FETCH_CONTRACT_KEYS,
  'cacheDerivation', 'cacheMode',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class ApplicationAmbientSessionTransportError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationAmbientSessionTransportError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function staticPropertyName(property) {
  if (!property || property.computed) return null;
  if (property.key?.type === 'Identifier') return property.key.name;
  if (property.key?.type === 'StringLiteral') return property.key.value;
  return null;
}

function literalString(node) {
  return node?.type === 'StringLiteral' ? node.value : null;
}

function directDynamicName(path, node, argumentNames) {
  // Rooted source-formal members are distinct inputs (payload.id, not id).
  // Only an immutable, direct parameter in this function can supply the root.
  if (node?.type === 'MemberExpression' && !node.computed) {
    const parts = [];
    let root = node;
    while (root?.type === 'MemberExpression' && !root.computed && root.property?.type === 'Identifier') {
      parts.unshift(root.property.name);
      root = root.object;
    }
    if (root?.type !== 'Identifier' || parts.length === 0) return null;
    const name = [root.name, ...parts].join('.');
    const binding = path.scope.getBinding(root.name);
    const functionPath = path.getFunctionParent();
    if (!argumentNames.has(name) || binding?.kind !== 'param' || !binding.constant
      || binding.path.node.type !== 'Identifier' || binding.scope.path !== functionPath
      || !functionPath.node.params.includes(binding.path.node)) return null;
    return name;
  }
  if (node?.type !== 'Identifier' || !argumentNames.has(node.name)) return null;
  const binding = path.scope.getBinding(node.name);
  return !binding || binding.kind === 'param' ? node.name : null;
}

function directUrlParts(path, node, argumentNames) {
  if (node?.type === 'StringLiteral') return [{ kind: 'literal', value: node.value }];
  const dynamic = directDynamicName(path, node, argumentNames);
  if (dynamic) return [{ kind: 'argument', name: dynamic }];
  if (node?.type === 'TemplateLiteral') {
    const parts = [];
    for (let index = 0; index < node.quasis.length; index += 1) {
      const literal = node.quasis[index]?.value?.cooked;
      if (typeof literal !== 'string') return null;
      parts.push({ kind: 'literal', value: literal });
      if (index < node.expressions.length) {
        const name = directDynamicName(path, node.expressions[index], argumentNames);
        if (!name) return null;
        parts.push({ kind: 'argument', name });
      }
    }
    return parts;
  }
  if (node?.type === 'BinaryExpression' && node.operator === '+') {
    const left = directUrlParts(path, node.left, argumentNames);
    const right = directUrlParts(path, node.right, argumentNames);
    return left && right ? [...left, ...right] : null;
  }
  return null;
}

function directAbsoluteUrlTemplate(path, node, argumentNames) {
  const parts = directUrlParts(path, node, argumentNames);
  if (!parts || parts.length === 0 || parts[0].kind !== 'literal'
    || !/^https?:\/\/[^/?#]+[/?#]/iu.test(parts[0].value)) return null;
  const template = parts.map(part => part.kind === 'literal' ? part.value : `{${part.name}}`).join('');
  try {
    const placeholders = [];
    const protectedTemplate = template.replace(/\{([^}]+)\}/gu, (_match, name) => {
      const token = `apcambientplaceholder${placeholders.length}x`;
      placeholders.push({ token, name });
      return token;
    });
    const parsed = new URL(protectedTemplate);
    const numericLoopback = parsed.protocol === 'http:'
      && ['127.0.0.1', '[::1]'].includes(parsed.hostname);
    if (parsed.protocol !== 'https:' && !numericLoopback) return null;
    let normalized = parsed.href;
    for (const { token, name } of placeholders) normalized = normalized.replaceAll(token, `{${name}}`);
    return normalized;
  } catch {
    return null;
  }
}

function enclosingParameterNames(path) {
  const functionPath = path.getFunctionParent();
  if (!functionPath) return [];
  const names = [];
  for (const parameter of functionPath.node.params ?? []) {
    if (parameter.type !== 'Identifier') return [];
    // Unsupported source identifiers must stay unresolved, not crash discovery
    // while validating the symbolic template's more restrictive name grammar.
    if (/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u.test(parameter.name)) names.push(parameter.name);
  }
  return names;
}

function callAnchor(source, node) {
  const byteStart = Buffer.byteLength(source.slice(0, node.start), 'utf8');
  const bytes = Buffer.from(source.slice(node.start, node.end), 'utf8');
  return {
    role: 'network-call',
    byteStart,
    byteEnd: byteStart + bytes.length,
    sha256: sha256(bytes),
  };
}

function refusal(source, node, reasonCode) {
  return {
    status: 'refused',
    reasonCode,
    sourceCall: callAnchor(source, node),
  };
}

function inspectInit(source, node, path, argumentNames) {
  if (node.arguments.length > 2 || node.arguments.some(argument => argument?.type === 'SpreadElement')) {
    return refusal(source, node, 'ambient_fetch_argument_shape_unsupported');
  }
  const input = node.arguments[0];
  if (!input || input.type === 'NewExpression' && input.callee?.type === 'Identifier'
    && input.callee.name === 'Request') {
    return refusal(source, node, 'ambient_fetch_request_input_unsupported');
  }
  const init = node.arguments[1];
  if (init && init.type !== 'ObjectExpression') {
    return refusal(source, node, 'ambient_fetch_init_nonliteral');
  }
  const properties = new Map();
  for (const property of init?.properties ?? []) {
    if (property.type === 'SpreadElement') {
      return refusal(source, node, 'ambient_fetch_init_spread');
    }
    if (property.type !== 'ObjectProperty') {
      return refusal(source, node, 'ambient_fetch_init_accessor_or_method');
    }
    if (property.computed) {
      return refusal(source, node, 'ambient_fetch_init_computed_key');
    }
    const name = staticPropertyName(property);
    if (!name || name === '__proto__') {
      return refusal(source, node, 'ambient_fetch_init_key_unsupported');
    }
    if (properties.has(name)) {
      return refusal(source, node, 'ambient_fetch_init_duplicate_key');
    }
    properties.set(name, property.value);
  }
  const methodNode = properties.get('method') ?? null;
  if (methodNode && methodNode.type !== 'StringLiteral') {
    return refusal(source, node, 'ambient_fetch_method_dynamic');
  }
  const method = (methodNode?.value ?? 'GET').toUpperCase();
  if (!HTTP_METHOD.test(method) || FETCH_FORBIDDEN_METHODS.has(method)) {
    return refusal(source, node, FETCH_FORBIDDEN_METHODS.has(method)
      ? 'ambient_fetch_method_forbidden' : 'ambient_fetch_method_invalid');
  }

  const proofBarriers = [];
  const methodDerivation = methodNode ? 'explicit_literal' : 'default';
  const rawUrlTemplate = directAbsoluteUrlTemplate(
    path,
    input,
    new Set(argumentNames),
  );
  if (!rawUrlTemplate) proofBarriers.push('ambient_fetch_url_not_direct_absolute');
  const unknownKeys = [...properties.keys()].filter(key => !SUPPORTED_INIT_KEYS.has(key)).sort(compareAscii);
  if (unknownKeys.length > 0) proofBarriers.push('ambient_fetch_init_unknown_key');
  const cacheNode = properties.get('cache') ?? null;
  const credentialsNode = properties.get('credentials') ?? null;
  let credentialsMode = 'same-origin';
  let credentialsDerivation = 'default';
  if (credentialsNode) {
    const value = literalString(credentialsNode);
    if (value === null) proofBarriers.push('ambient_fetch_credentials_dynamic');
    else if (!['omit', 'same-origin', 'include'].includes(value)) {
      proofBarriers.push('ambient_fetch_credentials_unsupported');
    } else {
      credentialsMode = value;
      credentialsDerivation = 'explicit_literal';
      if (value === 'omit') proofBarriers.push('ambient_fetch_credentials_omit');
    }
  }
  const modeNode = properties.get('mode') ?? null;
  const requestMode = modeNode ? literalString(modeNode) : 'cors';
  const requestModeDerivation = modeNode ? 'explicit_literal' : 'default';
  if (requestMode !== 'cors') proofBarriers.push('ambient_fetch_mode_unsupported');
  const referrerNode = properties.get('referrer') ?? null;
  const referrer = 'client';
  const referrerDerivation = 'default';
  if (referrerNode) proofBarriers.push('ambient_fetch_referrer_unsupported');
  const referrerPolicyNode = properties.get('referrerPolicy') ?? null;
  const referrerPolicy = 'inherit';
  const referrerPolicyDerivation = 'default';
  if (referrerPolicyNode) proofBarriers.push('ambient_fetch_referrer_policy_unsupported');
  if (['GET', 'HEAD'].includes(method) && properties.has('body')) {
    proofBarriers.push('ambient_fetch_body_forbidden_for_method');
  }
  const headersNode = properties.get('headers') ?? null;
  if (headersNode) {
    if (headersNode.type !== 'ObjectExpression') {
      proofBarriers.push('ambient_fetch_headers_unclosed');
    } else {
      const names = new Set();
      for (const property of headersNode.properties) {
        const name = property.type === 'ObjectProperty' ? staticPropertyName(property) : null;
        if (!name || names.has(name.toLowerCase())) {
          proofBarriers.push('ambient_fetch_headers_unclosed');
          break;
        }
        names.add(name.toLowerCase());
        if (name.toLowerCase() === 'cookie') {
          proofBarriers.push('ambient_fetch_explicit_cookie_header_refused');
          break;
        }
      }
    }
  }
  const parameterNames = enclosingParameterNames(path);
  // Minified enclosures carry inadmissible formals (for example "1"); the
  // typed name contract cannot admit them, so they are excluded here and
  // surface downstream as unresolved obligations instead of a raw TypeError.
  const ADMISSIBLE_AMBIENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
  const rawRequestTemplate = compileApplicationRequestTemplate({
    bodyNode: properties.get('body') ?? null,
    headersNode,
    definitions: new Map(),
    parameterNames: parameterNames.filter(name => ADMISSIBLE_AMBIENT_NAME.test(name)),
    argumentNames: argumentNames.filter(name => ADMISSIBLE_AMBIENT_NAME.test(name)),
    implicitBodyEncoding: null,
    transportClosure: 'proved',
  });
  if (rawRequestTemplate.unresolvedProofObligations.length > 0) {
    proofBarriers.push('ambient_fetch_request_template_unclosed');
  }
  // A fetch contract is emitted only when the shipped init shape itself
  // satisfies the fixed Fetch-contract invariants. Barrier-carrying shapes
  // (unknown init keys, non-cors modes, explicit referrer fields, GET bodies,
  // unsupported cache/credentials literals) are routed through the structured
  // contractRefusalCode path instead of producing a record that
  // validateApplicationFetchContract would reject as internally inconsistent.
  const cacheLiteral = cacheNode ? literalString(cacheNode) : null;
  const credentialsLiteral = credentialsNode ? literalString(credentialsNode) : null;
  const modeLiteral = modeNode ? literalString(modeNode) : null;
  const contractInconsistentBecause = unknownKeys.length > 0
    ? 'ambient_fetch_init_unknown_key'
    : properties.has('referrer') || properties.has('referrerPolicy')
      ? 'ambient_fetch_init_key_unsupported'
      : cacheNode && cacheLiteral !== 'no-store'
        ? (cacheLiteral === null ? 'ambient_fetch_cache_dynamic' : 'ambient_fetch_cache_unsupported')
        : credentialsNode && !['omit', 'same-origin', 'include'].includes(credentialsLiteral ?? '')
          ? (credentialsLiteral === null ? 'ambient_fetch_credentials_dynamic' : 'ambient_fetch_credentials_unsupported')
          : modeNode && modeLiteral !== 'cors'
            ? 'ambient_fetch_mode_unsupported'
            : ['GET', 'HEAD'].includes(method) && properties.has('body')
              ? 'ambient_fetch_body_forbidden_for_method'
              : null;
  let contractRefusalCode = null;
  let cacheContract = null;
  if (cacheNode && cacheLiteral === 'no-store') {
    // This records the exact shipped Fetch semantics, but the existing
    // ambient-cookie transport cannot materialize cache directives.
    cacheContract = {
      cacheMode: 'no-store',
      cacheDerivation: 'explicit_literal',
    };
    proofBarriers.push('ambient_fetch_cache_transport_unclosed');
  }
  if (contractInconsistentBecause !== null) {
    contractRefusalCode = contractInconsistentBecause;
    proofBarriers.push(contractInconsistentBecause);
  }
  return {
    status: 'analyzed',
    method,
    methodNode,
    bodyNode: properties.get('body') ?? null,
    headersNode,
    requestInitShape: init ? 'closed_object' : 'omitted',
    requestInitKeys: [...properties.keys()].sort(compareAscii),
    rawUrlTemplate,
    rawRequestTemplate,
    ...(contractRefusalCode ? {
      contractRefusalCode,
    } : {
      fetchContract: {
        methodDerivation,
        credentialsMode,
        credentialsDerivation,
        requestMode,
        requestModeDerivation,
        referrer,
        referrerDerivation,
        referrerPolicy,
        referrerPolicyDerivation,
        requestInitKeys: [...properties.keys()].sort(compareAscii),
        ...(cacheContract ?? {}),
      },
    }),
    proofBarrierCodes: [...new Set(proofBarriers)].sort(compareAscii),
    sourceCall: callAnchor(source, node),
  };
}

export function analyzeAmbientFetchCalls({ ast, source, argumentNames = [] } = {}) {
  if (!ast || typeof source !== 'string' || !Array.isArray(argumentNames)
    || argumentNames.some(name => typeof name !== 'string')) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_analysis_input_invalid',
      'ambient Fetch analysis requires one parsed current source artifact',
    );
  }
  const calls = new Map();
  const refusals = [];
  traverse(ast, {
    OptionalCallExpression(path) {
      if (path.node.callee?.type !== 'Identifier' || path.node.callee.name !== 'fetch') return;
      const value = refusal(source, path.node, 'ambient_fetch_optional_call_unsupported');
      calls.set(path.node.start, value);
      refusals.push(value);
    },
    CallExpression(path) {
      if (path.node.callee?.type !== 'Identifier' || path.node.callee.name !== 'fetch') return;
      if (path.scope.hasBinding('fetch', true)) {
        const value = refusal(source, path.node, 'ambient_fetch_shadowed');
        calls.set(path.node.start, value);
        refusals.push(value);
        return;
      }
      const value = inspectInit(source, path.node, path, argumentNames);
      calls.set(path.node.start, value);
      if (value.status === 'refused') refusals.push(value);
    },
  });
  return { calls, refusals };
}

export function validateApplicationFetchContract(input, { method = null } = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_contract_invalid',
      `ambient Fetch contract is not bounded canonical JSON: ${error.message}`,
    );
  }
  try {
    const hasCacheMode = Object.hasOwn(value ?? {}, 'cacheMode');
    const hasCacheDerivation = Object.hasOwn(value ?? {}, 'cacheDerivation');
    exactKeys(value, hasCacheMode || hasCacheDerivation
      ? NO_STORE_FETCH_CONTRACT_KEYS : BASE_FETCH_CONTRACT_KEYS,
    'ambient Fetch contract');
  } catch {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_contract_invalid',
      'ambient Fetch contract has an invalid fixed shape',
    );
  }
  const initKeys = Array.isArray(value.requestInitKeys)
    ? [...value.requestInitKeys].sort(compareAscii) : [];
  const credentialsValid = value.credentialsDerivation === 'default'
    ? value.credentialsMode === 'same-origin'
    : value.credentialsDerivation === 'explicit_literal'
      && ['omit', 'same-origin', 'include'].includes(value.credentialsMode);
  const cachePresent = Array.isArray(value.requestInitKeys)
    && value.requestInitKeys.includes('cache');
  const cacheValid = cachePresent
    ? value.cacheMode === 'no-store' && value.cacheDerivation === 'explicit_literal'
    : !Object.hasOwn(value, 'cacheMode') && !Object.hasOwn(value, 'cacheDerivation');
  if (!credentialsValid || !cacheValid
    || !['default', 'explicit_literal'].includes(value.methodDerivation)
    || !['default', 'explicit_literal'].includes(value.requestModeDerivation)
    || value.requestMode !== 'cors'
    || value.referrer !== 'client' || value.referrerDerivation !== 'default'
    || value.referrerPolicy !== 'inherit' || value.referrerPolicyDerivation !== 'default'
    || !Array.isArray(value.requestInitKeys)
    || canonicalJson(initKeys) !== canonicalJson(value.requestInitKeys)
    || new Set(value.requestInitKeys).size !== value.requestInitKeys.length
    || value.requestInitKeys.some(key => !SUPPORTED_INIT_KEYS.has(key))
    || value.requestInitKeys.some(key => ['referrer', 'referrerPolicy'].includes(key))
    || value.requestInitKeys.includes('method') !== (value.methodDerivation === 'explicit_literal')
    || value.requestInitKeys.includes('credentials')
      !== (value.credentialsDerivation === 'explicit_literal')
    || value.requestInitKeys.includes('mode')
      !== (value.requestModeDerivation === 'explicit_literal')
    || method !== null && (!HTTP_METHOD.test(method) || FETCH_FORBIDDEN_METHODS.has(method)
      || value.methodDerivation === 'default' && method !== 'GET'
      || ['GET', 'HEAD'].includes(method) && value.requestInitKeys.includes('body'))) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_contract_invalid',
      'ambient Fetch contract is internally inconsistent',
    );
  }
  return value;
}

function parserOptions() {
  return {
    sourceType: 'unambiguous',
    allowAwaitOutsideFunction: true,
    errorRecovery: false,
    plugins: [
      'typescript', 'jsx', 'decorators-legacy', 'classProperties',
      'classPrivateProperties', 'classPrivateMethods', 'dynamicImport',
      'topLevelAwait', 'importAttributes',
    ],
  };
}

function memberPropertyName(node) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return null;
  if (!node.computed && node.property?.type === 'Identifier') return node.property.name;
  if (node.computed && node.property?.type === 'StringLiteral') return node.property.value;
  return null;
}

function constantBindingInitializer(path, node, seen = new Set()) {
  if (node?.type !== 'Identifier' || seen.has(node.name)) return null;
  if (seen.size >= 64) throw new ApplicationAmbientSessionTransportError(
    'ambient_source_alias_budget_exceeded', 'source intrinsic alias analysis exceeded its depth budget',
  );
  const binding = path.scope.getBinding(node.name);
  if (!binding?.constant || binding.constantViolations.length > 0
    || binding.path?.node?.type !== 'VariableDeclarator' || !binding.path.node.init) return null;
  seen.add(node.name);
  return { path: binding.path, node: binding.path.node.init, seen };
}

function staticStringFrom(path, node, seen = new Set()) {
  if (node?.type === 'StringLiteral') return node.value;
  if (node?.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis[0]?.value?.cooked ?? null;
  }
  const initializer = constantBindingInitializer(path, node, seen);
  return initializer
    ? staticStringFrom(initializer.path, initializer.node, initializer.seen) : null;
}

function isGlobalObjectReference(path, node, seen = new Set()) {
  if (node?.type === 'Identifier' && ['globalThis', 'window', 'self'].includes(node.name)
    && !path.scope.hasBinding(node.name, true)) return true;
  const initializer = constantBindingInitializer(path, node, seen);
  return initializer
    ? isGlobalObjectReference(initializer.path, initializer.node, initializer.seen) : false;
}

function memberStaticPropertyName(path, node) {
  return memberPropertyName(node)
    ?? (node?.computed ? staticStringFrom(path, node.property) : null);
}

function isGlobalNamedReference(path, node, name, seen = new Set()) {
  if (isUnboundIdentifier(path, node, name)) return true;
  if (['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    && memberStaticPropertyName(path, node) === name
    && isGlobalObjectReference(path, node.object, seen)) return true;
  const initializer = constantBindingInitializer(path, node, seen);
  return initializer
    ? isGlobalNamedReference(initializer.path, initializer.node, name, initializer.seen) : false;
}

function isGlobalJsonReference(path, node, seen = new Set()) {
  return isGlobalNamedReference(path, node, 'JSON', seen);
}

function isClosedGlobalObjectUse(path) {
  const parent = path.parentPath;
  if (['MemberExpression', 'OptionalMemberExpression'].includes(parent?.node?.type)
    && parent.node.object === path.node) {
    return memberStaticPropertyName(parent, parent.node) !== null;
  }
  // Constant identifier aliases are followed by the existing bounded resolver.
  // Destructuring, argument passing, returns and aggregate storage are escapes:
  // they can hide a reference to JSON (or Fetch) from that resolver.
  if (parent?.node?.type === 'VariableDeclarator' && parent.node.init === path.node
    && parent.node.id?.type === 'Identifier') {
    const binding = parent.scope.getBinding(parent.node.id.name);
    return binding?.constant === true && binding.constantViolations.length === 0;
  }
  return false;
}

function isSerializationPrototypeReference(path, node, seen = new Set()) {
  const initializer = constantBindingInitializer(path, node, seen);
  if (initializer) return isSerializationPrototypeReference(initializer.path, initializer.node, initializer.seen);
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    || memberStaticPropertyName(path, node) !== 'prototype') return false;
  return ['Object', 'Array'].some(name => isGlobalNamedReference(path, node.object, name, new Set(seen)));
}

function isDirectJsonIntrinsicCall(path, node) {
  const member = path.parentPath?.node;
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(member?.type)
    || member.object !== node
    || !['parse', 'stringify'].includes(memberStaticPropertyName(path.parentPath, member))) return false;
  const call = path.parentPath.parentPath?.node;
  return ['CallExpression', 'OptionalCallExpression'].includes(call?.type)
    && call.callee === member;
}

function memberMayWriteJsonIntrinsic(path, node) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return false;
  const property = memberStaticPropertyName(path, node);
  if (isGlobalJsonReference(path, node.object)) return true;
  if (isSerializationPrototypeReference(path, node.object)) {
    return property === 'toJSON' || property === '__proto__' || property === null;
  }
  return isGlobalObjectReference(path, node.object) && (property === 'JSON' || property === null);
}

function writeTargetMayAffectJsonIntrinsic(path, node) {
  if (!node) return false;
  if (isGlobalJsonReference(path, node) || memberMayWriteJsonIntrinsic(path, node)) return true;
  if (node.type === 'AssignmentPattern') return writeTargetMayAffectJsonIntrinsic(path, node.left);
  if (node.type === 'RestElement') return writeTargetMayAffectJsonIntrinsic(path, node.argument);
  if (node.type === 'ArrayPattern') {
    return node.elements.some(element => writeTargetMayAffectJsonIntrinsic(path, element));
  }
  if (node.type === 'ObjectPattern') {
    return node.properties.some(property => property.type === 'RestElement'
      ? writeTargetMayAffectJsonIntrinsic(path, property.argument)
      : writeTargetMayAffectJsonIntrinsic(path, property.value));
  }
  return false;
}

function reflectiveTargetMayAffectJsonIntrinsic(path, target, key) {
  if (isGlobalJsonReference(path, target)) return true;
  if (isSerializationPrototypeReference(path, target)) return key === 'toJSON' || key === '__proto__' || key === null;
  return isGlobalObjectReference(path, target) && (key === 'JSON' || key === null);
}

function isUnboundMutationApi(path, node, objectName, propertyName) {
  return isMutationApi(node, objectName, propertyName)
    && isUnboundIdentifier(path, node.object, objectName);
}

function objectContainsProperty(node, propertyName) {
  return node?.type === 'ObjectExpression' && node.properties.some(property =>
    property.type !== 'ObjectProperty' || staticPropertyName(property) === propertyName);
}

function memberMayWriteFetch(path, node) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return false;
  const property = memberPropertyName(node)
    ?? (node.computed ? staticStringFrom(path, node.property) : null);
  if (property === 'fetch') return true;
  return isGlobalObjectReference(path, node.object) && node.computed && property === null;
}

function writeTargetMayAffectFetch(path, node) {
  if (!node) return false;
  if (isUnboundIdentifier(path, node, 'fetch') || memberMayWriteFetch(path, node)) return true;
  if (node.type === 'AssignmentPattern') return writeTargetMayAffectFetch(path, node.left);
  if (node.type === 'RestElement') return writeTargetMayAffectFetch(path, node.argument);
  if (node.type === 'ArrayPattern') {
    return node.elements.some(element => writeTargetMayAffectFetch(path, element));
  }
  if (node.type === 'ObjectPattern') {
    return node.properties.some(property => property.type === 'RestElement'
      ? writeTargetMayAffectFetch(path, property.argument)
      : writeTargetMayAffectFetch(path, property.value));
  }
  return false;
}

function mutationObservation(artifact, node, kind) {
  const anchor = callAnchor(artifact.source, node);
  return {
    artifactUrl: artifact.url,
    byteStart: anchor.byteStart,
    byteEnd: anchor.byteEnd,
    kind,
    sha256: anchor.sha256,
  };
}

function dynamicImportSource(node) {
  if (node?.type === 'ImportExpression') return node.source ?? null;
  if (node?.type === 'CallExpression' && node.callee?.type === 'Import') {
    return node.arguments?.length === 1 ? node.arguments[0] : null;
  }
  return undefined;
}

function closedDynamicImportUrl(source, baseUrl) {
  if (source?.type !== 'StringLiteral'
    || !/^(?:https?:\/\/|\/|\.\.?\/)/u.test(source.value)) return null;
  try {
    const url = new URL(source.value, baseUrl);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) return null;
    return url.href;
  } catch {
    return null;
  }
}

function isUnboundIdentifier(path, node, name) {
  return node?.type === 'Identifier' && node.name === name && !path.scope.hasBinding(name, true);
}

function isMutationApi(node, objectName, propertyName) {
  return node?.type === 'MemberExpression'
    && node.object?.type === 'Identifier' && node.object.name === objectName
    && (node.computed === false && node.property?.type === 'Identifier'
      ? node.property.name : node.property?.type === 'StringLiteral' ? node.property.value : null)
      === propertyName;
}

function literalFetchKey(node) {
  return node?.type === 'StringLiteral' && node.value === 'fetch';
}

function objectContainsFetchProperty(node) {
  return node?.type === 'ObjectExpression' && node.properties.some(property =>
    property.type !== 'ObjectProperty' || staticPropertyName(property) === 'fetch');
}

function checkedAcquisitionClosure(input, artifactCount) {
  exactKeys(input, [
    'artifactCount', 'closed', 'failureCount', 'frontierDropped', 'schema', 'truncated',
  ], 'ambient Fetch acquisition closure');
  if (input.schema !== 'apc-application-artifact-acquisition-closure.v1'
    || !Number.isSafeInteger(input.artifactCount) || input.artifactCount < 1
    || input.artifactCount !== artifactCount
    || !Number.isSafeInteger(input.failureCount) || input.failureCount < 0
    || !Number.isSafeInteger(input.frontierDropped) || input.frontierDropped < 0
    || typeof input.truncated !== 'boolean' || typeof input.closed !== 'boolean'
    || input.closed !== (input.truncated === false
      && input.failureCount === 0 && input.frontierDropped === 0)) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_acquisition_closure_invalid',
      'ambient Fetch acquisition closure is malformed or detached from its artifact set',
    );
  }
  return JSON.parse(canonicalJson(input));
}

export function compileAmbientFetchMutationScan({
  artifacts = [],
  acquisitionClosure,
  argumentNames = [],
} = {}) {
  if (!Array.isArray(artifacts) || artifacts.length < 1) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_mutation_scan_input_invalid',
      'ambient Fetch mutation scan requires the complete acquired artifact set',
    );
  }
  const closure = checkedAcquisitionClosure(acquisitionClosure, artifacts.length);
  const acquisitionClosureSha256 = sha256(canonicalJson(closure));
  const sources = artifacts.map(artifact => {
    if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
      || !SHA256_HEX.test(artifact.bodySha256 ?? '')) {
      throw new ApplicationAmbientSessionTransportError(
        'ambient_fetch_mutation_scan_input_invalid',
        'ambient Fetch mutation scan received an invalid acquired artifact',
      );
    }
    if (sha256(Buffer.from(artifact.source, 'utf8')) !== artifact.bodySha256) {
      throw new ApplicationAmbientSessionTransportError(
        'ambient_fetch_mutation_scan_input_invalid',
        'ambient Fetch mutation scan received stale artifact bytes',
      );
    }
    return artifact;
  }).sort((left, right) => compareAscii(left.url, right.url));
  const sourceSet = sources.map(artifact => ({
    artifactUrl: artifact.url,
    artifactBodySha256: artifact.bodySha256,
  }));
  const sourceSetSha256 = sha256(canonicalJson({
    schema: 'apc-application-ambient-fetch-source-set.v1',
    artifacts: sourceSet,
  }));
  const sourceUrls = new Set(sourceSet.map(item => item.artifactUrl));
  const observations = [];
  const analyses = new Map();
  for (const artifact of sources) {
    let ast;
    try {
      ast = parse(artifact.source, parserOptions());
    } catch {
      observations.push({
        artifactUrl: artifact.url,
        byteStart: 0,
        byteEnd: 0,
        kind: 'artifact_parse_unclosed',
        sha256: artifact.bodySha256,
      });
      continue;
    }
    analyses.set(artifact.url, analyzeAmbientFetchCalls({
      ast,
      source: artifact.source,
      argumentNames,
    }));
    try {
      traverse(ast, {
      Program(path) {
        if (path.scope.hasOwnBinding('fetch')) {
          observations.push(mutationObservation(artifact, path.scope.getBinding('fetch').path.node,
            'top_level_fetch_binding'));
        }
        // Acquisition does not prove that every source executes as an ES
        // module. A classic sibling script can replace/shadow the realm JSON
        // binding through a declaration, without an AssignmentExpression.
        if (path.scope.hasOwnBinding('JSON')) {
          observations.push(mutationObservation(artifact, path.scope.getBinding('JSON').path.node,
            'top_level_json_binding'));
        }
      },
      WithStatement(path) {
        observations.push(mutationObservation(artifact, path.node, 'with_statement'));
      },
      AssignmentExpression(path) {
        const left = path.node.left;
        if (writeTargetMayAffectFetch(path, left)) {
          observations.push(mutationObservation(artifact, path.node, 'fetch_write'));
        }
        if (writeTargetMayAffectJsonIntrinsic(path, left)) {
          observations.push(mutationObservation(artifact, path.node, 'json_serialization_write'));
        }
      },
      ForInStatement(path) {
        if (writeTargetMayAffectFetch(path, path.node.left)) {
          observations.push(mutationObservation(artifact, path.node, 'fetch_iteration_write'));
        }
        if (writeTargetMayAffectJsonIntrinsic(path, path.node.left)) {
          observations.push(mutationObservation(artifact, path.node, 'json_serialization_iteration_write'));
        }
      },
      ForOfStatement(path) {
        if (writeTargetMayAffectFetch(path, path.node.left)) {
          observations.push(mutationObservation(artifact, path.node, 'fetch_iteration_write'));
        }
        if (writeTargetMayAffectJsonIntrinsic(path, path.node.left)) {
          observations.push(mutationObservation(artifact, path.node, 'json_serialization_iteration_write'));
        }
      },
      UpdateExpression(path) {
        const target = path.node.argument;
        if (writeTargetMayAffectFetch(path, target)) {
          observations.push(mutationObservation(artifact, path.node, 'fetch_update'));
        }
        if (writeTargetMayAffectJsonIntrinsic(path, target)) {
          observations.push(mutationObservation(artifact, path.node, 'json_serialization_update'));
        }
      },
      UnaryExpression(path) {
        if (path.node.operator !== 'delete') return;
        const target = path.node.argument;
        if (writeTargetMayAffectFetch(path, target)) {
          observations.push(mutationObservation(artifact, path.node, 'fetch_delete'));
        }
        if (writeTargetMayAffectJsonIntrinsic(path, target)) {
          observations.push(mutationObservation(artifact, path.node, 'json_serialization_delete'));
        }
      },
      ReferencedIdentifier(path) {
        if (['eval', 'Function'].includes(path.node.name)
          && !path.scope.hasBinding(path.node.name, true)) {
          observations.push(mutationObservation(artifact, path.node, 'dynamic_code_reference'));
        }
        if (isGlobalJsonReference(path, path.node)
          && !isDirectJsonIntrinsicCall(path, path.node)) {
          observations.push(mutationObservation(artifact, path.node, 'json_intrinsic_escape'));
        }
        if (isGlobalObjectReference(path, path.node) && !isClosedGlobalObjectUse(path)) {
          observations.push(mutationObservation(artifact, path.node, 'global_object_escape'));
        }
        if (isSerializationPrototypeReference(path, path.node)
          && path.parentPath?.node?.object !== path.node) {
          observations.push(mutationObservation(artifact, path.node, 'json_prototype_escape'));
        }
      },
      MemberExpression(path) {
        if (isGlobalJsonReference(path, path.node)
          && !isDirectJsonIntrinsicCall(path, path.node)) {
          observations.push(mutationObservation(artifact, path.node, 'json_intrinsic_escape'));
        }
        if (isSerializationPrototypeReference(path, path.node)
          && path.parentPath?.node?.object !== path.node) {
          observations.push(mutationObservation(artifact, path.node, 'json_prototype_escape'));
        }
      },
      OptionalMemberExpression(path) {
        if (isGlobalJsonReference(path, path.node)
          || isSerializationPrototypeReference(path, path.node)) {
          observations.push(mutationObservation(artifact, path.node, 'json_intrinsic_escape'));
        }
      },
      CallExpression(path) {
        const { node } = path;
        const importSource = dynamicImportSource(node);
        if (importSource !== undefined) {
          const importedUrl = closedDynamicImportUrl(importSource, artifact.url);
          observations.push(...(importedUrl && sourceUrls.has(importedUrl) ? [] : [
            mutationObservation(
              artifact,
              node,
              importSource?.type === 'StringLiteral'
                ? 'literal_dynamic_import_unacquired' : 'computed_dynamic_import',
            ),
          ]));
          return;
        }
        const globalTarget = isGlobalObjectReference(path, node.arguments[0]);
        const key = staticStringFrom(path, node.arguments[1]);
        if ((isMutationApi(node.callee, 'Object', 'defineProperty')
          || isMutationApi(node.callee, 'Reflect', 'set'))
          && (literalFetchKey(node.arguments[1]) || globalTarget && key === null)) {
          observations.push(mutationObservation(artifact, node, 'reflective_fetch_write'));
        }
        if (isMutationApi(node.callee, 'Object', 'defineProperties')
          && (objectContainsFetchProperty(node.arguments[1])
            || globalTarget && node.arguments[1]?.type !== 'ObjectExpression')) {
          observations.push(mutationObservation(artifact, node, 'reflective_fetch_write'));
        }
        if (isMutationApi(node.callee, 'Object', 'assign')
          && (node.arguments.slice(1).some(objectContainsFetchProperty) || globalTarget)) {
          observations.push(mutationObservation(artifact, node, 'reflective_fetch_write'));
        }
        const reflectiveTarget = node.arguments[0];
        const jsonTarget = reflectiveTargetMayAffectJsonIntrinsic(path, reflectiveTarget, key);
        const jsonMutation = (
          isUnboundMutationApi(path, node.callee, 'Object', 'defineProperty')
          || isUnboundMutationApi(path, node.callee, 'Reflect', 'defineProperty')
          || isUnboundMutationApi(path, node.callee, 'Reflect', 'set')
          || isUnboundMutationApi(path, node.callee, 'Reflect', 'deleteProperty')
        ) && jsonTarget;
        const jsonBatchMutation = isUnboundMutationApi(path, node.callee, 'Object', 'defineProperties')
          && (isGlobalJsonReference(path, reflectiveTarget)
            || isSerializationPrototypeReference(path, reflectiveTarget)
              && (node.arguments[1]?.type !== 'ObjectExpression'
                || objectContainsProperty(node.arguments[1], 'toJSON'))
            || isGlobalObjectReference(path, reflectiveTarget)
              && (node.arguments[1]?.type !== 'ObjectExpression'
                || objectContainsProperty(node.arguments[1], 'JSON')));
        const jsonAssignMutation = isUnboundMutationApi(path, node.callee, 'Object', 'assign')
          && (isGlobalJsonReference(path, reflectiveTarget)
            || isSerializationPrototypeReference(path, reflectiveTarget)
            || isGlobalObjectReference(path, reflectiveTarget));
        const jsonPrototypeMutation = (
          isUnboundMutationApi(path, node.callee, 'Object', 'setPrototypeOf')
          || isUnboundMutationApi(path, node.callee, 'Reflect', 'setPrototypeOf')
        ) && (isGlobalJsonReference(path, reflectiveTarget)
          || isSerializationPrototypeReference(path, reflectiveTarget));
        const legacyPrototypeMutation = ['__defineGetter__', '__defineSetter__'].includes(memberPropertyName(node.callee))
          && (isGlobalJsonReference(path, node.callee.object)
            || isSerializationPrototypeReference(path, node.callee.object));
        if (jsonMutation || jsonBatchMutation || jsonAssignMutation || jsonPrototypeMutation || legacyPrototypeMutation) {
          observations.push(mutationObservation(artifact, node, 'reflective_json_serialization_write'));
        }
        if (node.arguments.some(argument => isGlobalJsonReference(path, argument))) {
          observations.push(mutationObservation(artifact, node, 'json_intrinsic_escape'));
        }
        if (['setTimeout', 'setInterval'].some(name => isUnboundIdentifier(path, node.callee, name))
          && node.arguments[0]?.type === 'StringLiteral') {
          observations.push(mutationObservation(artifact, node, 'string_code_evaluator'));
        }
        if (memberPropertyName(node.callee) === 'eval'
          && isGlobalObjectReference(path, node.callee.object)) {
          observations.push(mutationObservation(artifact, node, 'dynamic_code_reference'));
        }
        if (memberPropertyName(node.callee) === 'createElement'
          && staticStringFrom(path, node.arguments[0])?.toLowerCase() === 'script') {
          observations.push(mutationObservation(artifact, node, 'dynamic_script_loader'));
        }
        if (isUnboundIdentifier(path, node.callee, 'importScripts')) {
          observations.push(mutationObservation(artifact, node, 'dynamic_script_loader'));
        }
      },
      ImportExpression(path) {
        const importedUrl = closedDynamicImportUrl(path.node.source, artifact.url);
        if (!importedUrl || !sourceUrls.has(importedUrl)) {
          observations.push(mutationObservation(
            artifact,
            path.node,
            path.node.source?.type === 'StringLiteral'
              ? 'literal_dynamic_import_unacquired' : 'computed_dynamic_import',
          ));
        }
      },
      NewExpression(path) {
        if (['Function', 'Worker', 'SharedWorker']
          .some(name => isUnboundIdentifier(path, path.node.callee, name))) {
          observations.push(mutationObservation(artifact, path.node, 'dynamic_function_constructor'));
        }
      },
      });
    } catch (error) {
      if (error?.code !== 'ambient_source_alias_budget_exceeded') throw error;
      observations.push({ artifactUrl: artifact.url, byteStart: 0, byteEnd: 0,
        kind: 'artifact_alias_analysis_unclosed', sha256: artifact.bodySha256 });
    }
  }
  const uniqueObservations = [...new Map(observations.map(item => [canonicalJson(item), item])).values()];
  uniqueObservations.sort((left, right) => compareAscii(left.artifactUrl, right.artifactUrl)
    || left.byteStart - right.byteStart || compareAscii(left.kind, right.kind));
  const core = {
    schema: 'apc-application-ambient-fetch-mutation-scan.v1',
    acquisitionClosure: closure,
    acquisitionClosureSha256,
    sourceSet,
    sourceSetSha256,
    scannedArtifactCount: sources.length,
    barriers: uniqueObservations,
    globalFetchMutationAbsent: closure.closed && uniqueObservations.length === 0,
    authority: false,
  };
  return {
    scan: { ...core, mutationScanSha256: sha256(canonicalJson(core)) },
    analyses,
  };
}

function canonicalOrigin(input, field) {
  let value;
  try {
    value = new URL(input);
  } catch {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      `${field} is not a canonical application origin`,
    );
  }
  const numericLoopback = value.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(value.hostname);
  if ((value.protocol !== 'https:' && !numericLoopback) || value.origin !== input
    || value.href !== `${input}/` || value.username || value.password || value.search || value.hash) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      `${field} is not a canonical HTTPS or numeric-loopback origin`,
    );
  }
  return value.origin;
}

function targetOrigin(urlTemplate) {
  if (typeof urlTemplate !== 'string') return null;
  const authorityEnd = urlTemplate.indexOf('/', urlTemplate.indexOf('//') + 2);
  const authority = authorityEnd === -1 ? urlTemplate : urlTemplate.slice(0, authorityEnd);
  if (authority.includes('{') || authority.includes('}')) return null;
  try {
    return new URL(urlTemplate.replaceAll(/\{[^}]+\}/gu, 'apcplaceholder')).origin;
  } catch {
    return null;
  }
}

export function compileApplicationAmbientSessionTransportProof({
  analysis,
  operation,
  runtimeBaseUrl,
  sourceArtifact,
  sourceSetSha256,
  mutationScan,
} = {}) {
  if (analysis?.status !== 'analyzed' || !operation || typeof runtimeBaseUrl !== 'string'
    || !SHA256_HEX.test(sourceSetSha256 ?? '')
    || mutationScan?.schema !== 'apc-application-ambient-fetch-mutation-scan.v1'
    || mutationScan.sourceSetSha256 !== sourceSetSha256
    || !SHA256_HEX.test(mutationScan.acquisitionClosureSha256 ?? '')
    || mutationScan.acquisitionClosure?.closed !== true
    || mutationScan.globalFetchMutationAbsent !== true
    || mutationScan.barriers?.length !== 0
    || analysis.proofBarrierCodes.length > 0
    || analysis.method !== operation.method
    || analysis.rawUrlTemplate !== operation.urlTemplate
    || canonicalJson(analysis.rawRequestTemplate) !== canonicalJson(operation.requestTemplate)
    || operation.destinationProof?.status !== 'proved'
    || operation.destinationProof.kind !== 'native-fetch'
    || operation.destinationProof.transport !== 'browser-fetch'
    || operation.destinationProof.sourceClass !== 'artifact-native-network-sink'
    || operation.baseResolution !== 'absolute-url'
    || !sourceArtifact || sourceArtifact.url !== operation.sourceUrl
    || sourceArtifact.bodySha256 !== mutationScan.sourceSet
      ?.find(item => item.artifactUrl === sourceArtifact.url)?.artifactBodySha256
    || !SHA256_HEX.test(operation.requestTemplate?.templateSha256 ?? '')) {
    return null;
  }
  const applicationOrigin = new URL(runtimeBaseUrl).origin;
  const resolvedTargetOrigin = targetOrigin(operation.urlTemplate);
  if (!resolvedTargetOrigin || resolvedTargetOrigin !== applicationOrigin) return null;
  canonicalOrigin(applicationOrigin, 'applicationOrigin');
  canonicalOrigin(resolvedTargetOrigin, 'targetOrigin');
  const fetchContract = JSON.parse(canonicalJson(analysis.fetchContract));
  const materializationContract = {
    owner: 'authenticated_session_cookie_jar',
    lookupTarget: 'exact_materialized_request_url',
    http: true,
    sameSiteContext: 'strict',
    sort: true,
    snapshotReads: 1,
    partitionedCookies: 'refused',
  };
  const semantics = {
    method: operation.method,
    urlTemplate: operation.urlTemplate,
    applicationOrigin,
    targetOrigin: resolvedTargetOrigin,
    originRelation: 'same-origin',
    fetchContract,
    materializationContract,
  };
  const core = {
    schema: 'apc-application-ambient-session-transport-proof.v1',
    status: 'proved',
    kind: 'ambient_session_cookie_transport',
    sink: 'unshadowed_ambient_global_fetch',
    method: operation.method,
    urlTemplate: operation.urlTemplate,
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    applicationOrigin,
    targetOrigin: resolvedTargetOrigin,
    originRelation: 'same-origin',
    fetchContract,
    materializationContract,
    sourceCall: analysis.sourceCall,
    sourceArtifactUrl: sourceArtifact.url,
    sourceArtifactBodySha256: sourceArtifact.bodySha256,
    acquisitionClosure: mutationScan.acquisitionClosure,
    sourceSetSha256,
    sourceSet: mutationScan.sourceSet,
    acquisitionClosureSha256: mutationScan.acquisitionClosureSha256,
    mutationScanSha256: mutationScan.mutationScanSha256,
    transportSemanticsSha256: sha256(canonicalJson(semantics)),
    brokerBindingProved: false,
    authorityValuesPresent: false,
    materializationAuthority: false,
    dispatchAuthority: false,
  };
  return { ...core, proofSha256: sha256(canonicalJson(core)) };
}

export function validateApplicationAmbientSessionTransportProof(input, {
  operation = null,
  evidence = null,
} = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      `ambient Fetch proof is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'acquisitionClosure', 'acquisitionClosureSha256', 'applicationOrigin',
    'authorityValuesPresent', 'brokerBindingProved',
    'dispatchAuthority', 'fetchContract', 'kind', 'materializationAuthority',
    'materializationContract', 'method', 'mutationScanSha256', 'originRelation',
    'proofSha256', 'requestTemplateSha256', 'schema', 'sink', 'sourceArtifactBodySha256',
    'sourceArtifactUrl', 'sourceCall', 'sourceSet', 'sourceSetSha256', 'status',
    'targetOrigin', 'transportSemanticsSha256', 'urlTemplate',
  ], 'ambient Fetch proof');
  const proofHasCacheMode = Object.hasOwn(value.fetchContract ?? {}, 'cacheMode');
  const proofHasCacheDerivation = Object.hasOwn(value.fetchContract ?? {}, 'cacheDerivation');
  exactKeys(value.fetchContract, proofHasCacheMode || proofHasCacheDerivation
    ? NO_STORE_FETCH_CONTRACT_KEYS : BASE_FETCH_CONTRACT_KEYS,
  'ambient Fetch contract');
  exactKeys(value.materializationContract, [
    'http', 'lookupTarget', 'owner', 'partitionedCookies', 'sameSiteContext',
    'snapshotReads', 'sort',
  ], 'ambient Fetch materialization contract');
  exactKeys(value.sourceCall, ['byteEnd', 'byteStart', 'role', 'sha256'],
    'ambient Fetch source call');
  const applicationOrigin = canonicalOrigin(value.applicationOrigin, 'applicationOrigin');
  const resolvedTargetOrigin = canonicalOrigin(value.targetOrigin, 'targetOrigin');
  const derivedTargetOrigin = targetOrigin(value.urlTemplate);
  let contract;
  try {
    contract = validateApplicationFetchContract(value.fetchContract, { method: value.method });
  } catch (error) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      `ambient Fetch proof contract is invalid: ${error.message}`,
    );
  }
  const initKeys = [...contract.requestInitKeys].sort(compareAscii);
  const sourceSet = Array.isArray(value.sourceSet) ? value.sourceSet : [];
  for (const item of sourceSet) {
    exactKeys(item, ['artifactBodySha256', 'artifactUrl'], 'ambient Fetch source-set artifact');
  }
  const canonicalSourceSet = [...sourceSet].sort((left, right) => compareAscii(
    left?.artifactUrl ?? '', right?.artifactUrl ?? '',
  ));
  const sourceSetCore = {
    schema: 'apc-application-ambient-fetch-source-set.v1',
    artifacts: sourceSet,
  };
  let acquisitionClosure;
  try {
    acquisitionClosure = checkedAcquisitionClosure(value.acquisitionClosure, sourceSet.length);
  } catch {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      'ambient Fetch proof acquisition closure is invalid',
    );
  }
  const derivationValid = contract.credentialsDerivation === 'default'
    ? contract.credentialsMode === 'same-origin'
    : contract.credentialsDerivation === 'explicit_literal'
      && ['same-origin', 'include'].includes(contract.credentialsMode);
  const materialization = value.materializationContract;
  const semantics = {
    method: value.method,
    urlTemplate: value.urlTemplate,
    applicationOrigin,
    targetOrigin: resolvedTargetOrigin,
    originRelation: value.originRelation,
    fetchContract: contract,
    materializationContract: materialization,
  };
  if (value.schema !== 'apc-application-ambient-session-transport-proof.v1'
    || value.status !== 'proved' || value.kind !== 'ambient_session_cookie_transport'
    || value.sink !== 'unshadowed_ambient_global_fetch'
    || !HTTP_METHOD.test(value.method ?? '') || typeof value.urlTemplate !== 'string'
    || FETCH_FORBIDDEN_METHODS.has(value.method)
    || !SHA256_HEX.test(value.requestTemplateSha256 ?? '')
    || applicationOrigin !== resolvedTargetOrigin
    || derivedTargetOrigin !== resolvedTargetOrigin
    || value.originRelation !== 'same-origin'
    || derivationValid !== true || contract.requestMode !== 'cors'
    || Object.hasOwn(contract, 'cacheMode')
    || contract.methodDerivation === 'default' && value.method !== 'GET'
    || !['default', 'explicit_literal'].includes(contract.methodDerivation)
    || contract.requestInitKeys.includes('method') !== (contract.methodDerivation === 'explicit_literal')
    || contract.requestInitKeys.includes('credentials')
      !== (contract.credentialsDerivation === 'explicit_literal')
    || contract.requestInitKeys.includes('mode')
      !== (contract.requestModeDerivation === 'explicit_literal')
    || !['default', 'explicit_literal'].includes(contract.requestModeDerivation)
    || contract.referrer !== 'client'
    || contract.referrerDerivation !== 'default'
    || contract.referrerPolicy !== 'inherit'
    || contract.referrerPolicyDerivation !== 'default'
    || !Array.isArray(contract.requestInitKeys)
    || canonicalJson(initKeys) !== canonicalJson(contract.requestInitKeys)
    || new Set(contract.requestInitKeys).size !== contract.requestInitKeys.length
    || contract.requestInitKeys.some(key => !SUPPORTED_INIT_KEYS.has(key))
    || contract.requestInitKeys.some(key => ['referrer', 'referrerPolicy'].includes(key))
    || ['GET', 'HEAD'].includes(value.method) && contract.requestInitKeys.includes('body')
    || materialization.owner !== 'authenticated_session_cookie_jar'
    || materialization.lookupTarget !== 'exact_materialized_request_url'
    || materialization.http !== true || materialization.sameSiteContext !== 'strict'
    || materialization.sort !== true || materialization.snapshotReads !== 1
    || materialization.partitionedCookies !== 'refused'
    || value.sourceCall.role !== 'network-call'
    || !Number.isSafeInteger(value.sourceCall.byteStart) || value.sourceCall.byteStart < 0
    || !Number.isSafeInteger(value.sourceCall.byteEnd)
    || value.sourceCall.byteEnd <= value.sourceCall.byteStart
    || !SHA256_HEX.test(value.sourceCall.sha256 ?? '')
    || typeof value.sourceArtifactUrl !== 'string'
    || !SHA256_HEX.test(value.sourceArtifactBodySha256 ?? '')
    || !Array.isArray(value.sourceSet) || value.sourceSet.length < 1
    || sourceSet.some(item => !item || typeof item.artifactUrl !== 'string'
      || !SHA256_HEX.test(item.artifactBodySha256 ?? ''))
    || canonicalJson(canonicalSourceSet) !== canonicalJson(sourceSet)
    || new Set(sourceSet.map(item => item.artifactUrl)).size !== sourceSet.length
    || !sourceSet.some(item => item.artifactUrl === value.sourceArtifactUrl
      && item.artifactBodySha256 === value.sourceArtifactBodySha256)
    || !SHA256_HEX.test(value.sourceSetSha256 ?? '')
    || value.sourceSetSha256 !== sha256(canonicalJson(sourceSetCore))
    || !SHA256_HEX.test(value.acquisitionClosureSha256 ?? '')
    || value.acquisitionClosureSha256 !== sha256(canonicalJson(acquisitionClosure))
    || acquisitionClosure.closed !== true
    || !SHA256_HEX.test(value.mutationScanSha256 ?? '')
    || !SHA256_HEX.test(value.transportSemanticsSha256 ?? '')
    || value.transportSemanticsSha256 !== sha256(canonicalJson(semantics))
    || value.brokerBindingProved !== false || value.authorityValuesPresent !== false
    || value.materializationAuthority !== false || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.proofSha256 ?? '')) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      'ambient Fetch proof envelope or semantic contract is invalid',
    );
  }
  if (operation && (operation.method !== value.method
    || operation.urlTemplate !== value.urlTemplate
    || operation.requestTemplate?.templateSha256 !== value.requestTemplateSha256
    || operation.destinationProof?.status !== 'proved'
    || operation.destinationProof?.kind !== 'native-fetch'
    || operation.destinationProof?.transport !== 'browser-fetch'
    || operation.destinationProof?.sourceClass !== 'artifact-native-network-sink'
    || operation.destinationProof?.targetOrigin !== undefined
      && operation.destinationProof.targetOrigin !== value.targetOrigin)) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_operation_mismatch',
      'ambient Fetch proof differs from its exact application operation',
    );
  }
  const proofEvidence = evidence ?? operation?.evidence;
  if (Array.isArray(proofEvidence) && !proofEvidence.some(item => item?.role === 'network-call'
    && item.sourceUrl === value.sourceArtifactUrl
    && [item.provenance?.artifactSha256, item.provenance?.bundleSha256]
      .includes(value.sourceArtifactBodySha256)
    && item.byteStart === value.sourceCall.byteStart
    && item.byteEnd === value.sourceCall.byteEnd
    && item.sha256 === value.sourceCall.sha256)) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_evidence_mismatch',
      'ambient Fetch source-call proof is absent from operation evidence',
    );
  }
  const { proofSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== proofSha256) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_proof_invalid',
      'ambient Fetch proof digest is invalid',
    );
  }
  return value;
}

export function verifyApplicationAmbientSessionTransportProofSource({
  proof,
  operation,
  artifacts,
} = {}) {
  const checked = validateApplicationAmbientSessionTransportProof(proof, { operation });
  if (!Array.isArray(artifacts) || !operation) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_source_verification_invalid',
      'ambient Fetch source verification requires current operation and artifact bytes',
    );
  }
  const argumentNames = [...new Set([
    ...(operation.parameterNames ?? []),
    ...(operation.requestTemplate?.boundArguments ?? []),
  ])].sort(compareAscii);
  const { scan, analyses } = compileAmbientFetchMutationScan({
    artifacts,
    acquisitionClosure: checked.acquisitionClosure,
    argumentNames,
  });
  const analysis = [...(analyses.get(checked.sourceArtifactUrl)?.calls.values() ?? [])]
    .find(item => item.status === 'analyzed'
      && canonicalJson(item.sourceCall) === canonicalJson(checked.sourceCall));
  const sourceArtifact = artifacts.find(artifact => artifact.url === checked.sourceArtifactUrl);
  const expected = compileApplicationAmbientSessionTransportProof({
    analysis,
    operation,
    runtimeBaseUrl: `${checked.applicationOrigin}/`,
    sourceArtifact,
    sourceSetSha256: scan.sourceSetSha256,
    mutationScan: scan,
  });
  if (!expected || canonicalJson(expected) !== canonicalJson(checked)) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_source_verification_mismatch',
      'ambient Fetch proof does not replay from its current exact artifact bytes',
    );
  }
  return checked;
}

export function reconcileApplicationAmbientSessionTransports({
  operations = [],
  artifacts = [],
  acquisitionClosure,
  argumentNames = [],
  runtimeBaseUrl,
  operationScope = false,
} = {}) {
  if (!Array.isArray(operations) || typeof runtimeBaseUrl !== 'string') {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_reconciliation_input_invalid',
      'ambient Fetch reconciliation inputs are invalid',
    );
  }
  if (operations.some(operation => Object.hasOwn(operation, 'ambientSessionTransportProof')
    || Object.hasOwn(operation, 'fetchContract'))) {
    throw new ApplicationAmbientSessionTransportError(
      'ambient_fetch_premature_proof_refused',
      'ambient Fetch contract and proof must be recomputed only after the complete artifact-set scan',
    );
  }
  const { scan, analyses } = compileAmbientFetchMutationScan({
    artifacts,
    acquisitionClosure,
    argumentNames,
  });
  const compiled = [];
  const artifactsByUrl = new Map(artifacts.map(artifact => [artifact.url, artifact]));
  const output = operations.map((operation) => {
    const analysis = analyses.get(operation.sourceUrl)?.calls.get(operation.nodeStart);
    if (analysis?.status === 'analyzed' && analysis.contractRefusalCode) {
      // Cache-class refusals remain a whole-compiler fail-closed condition: the
      // ambient-cookie transport cannot honor shipped cache directives, so no
      // operation of this application may be proposed or dispatched. Other
      // unsupported Fetch shapes refuse only this operation's transport
      // closure; the artifact-set scan and site discovery continue.
      // REQUEST33: on the operation route one call's cache option costs that call's ambient proof.
      if (AMBIENT_FETCH_CACHE_REFUSAL_CODES.has(analysis.contractRefusalCode) && !operationScope) {
        throw new ApplicationAmbientSessionTransportError(
          analysis.contractRefusalCode,
          `ambient Fetch ${analysis.contractRefusalCode} aborts compilation: the shipped cache option cannot be materialized by the current transport`,
        );
      }
      return operation;
    }
    const fetchContract = analysis?.status === 'analyzed'
      ? validateApplicationFetchContract(analysis.fetchContract, { method: analysis.method })
      : null;
    const proof = compileApplicationAmbientSessionTransportProof({
      analysis,
      operation,
      runtimeBaseUrl,
      sourceArtifact: artifactsByUrl.get(operation.sourceUrl),
      sourceSetSha256: scan.sourceSetSha256,
      mutationScan: scan,
    });
    if (!proof) return fetchContract ? { ...operation, fetchContract } : operation;
    const checked = validateApplicationAmbientSessionTransportProof(proof, { operation });
    compiled.push({ operationId: operation.id, proofSha256: checked.proofSha256 });
    return { ...operation, fetchContract, ambientSessionTransportProof: checked };
  });
  return {
    schema: 'apc-application-ambient-session-transport-reconciliation.v1',
    operations: output,
    mutationScan: scan,
    compiled,
    authority: false,
  };
}
