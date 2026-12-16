import { applicationOperationId, publicApplicationOperation, selectExplicitApplicationOperation } from './application-operation-selection.mjs';
import { createHash, randomUUID } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import {
  GREATEST_LOWER_BOUND,
  LEAST_UPPER_BOUND,
  TraceMap,
  generatedPositionFor,
  originalPositionFor,
} from '@jridgewell/trace-mapping';
import { Parser } from 'htmlparser2';

import { canonicalJson } from './canonical-json.mjs';
import { extractDirectResponseAccessor } from './direct-response-accessor.mjs';
import { extractSourceOutputProjection } from './source-output-projection.mjs';
import { compileDocumentReadCandidate } from './application-document-read.mjs';
import { APPLICATION_CHALLENGE_RECOVERY, isApplicationMitigationChallenge } from './application-response-challenge.mjs';
import { isStealthPublicClient } from './public-stealth-interaction.mjs';
import {
  reconcileClosedClientFlows,
  validateClosedClientFlowResult,
} from './client-flow-proof.mjs';
import { compileClientFlowProofReachedSeedCandidate } from './client-flow-proof-reached-seed.mjs';
import { materializeApplicationUrl } from './application-url-bindings.mjs';
import { lowerLocalUrlSearchParamsFetch } from './application-url-construction.mjs';
import { analyzeApplicationFormRequestFlows } from './application-form-request-flow.mjs';
import { analyzeApplicationInteractionRequestFlows } from './application-interaction-request-flow.mjs';
import { compileApplicationPageDataReadFlows } from './application-page-data-read-flow.mjs';
import { sourceTextExpressionAccessPaths } from './source-text-expression.mjs';
import { deriveApplicationInteractionPresentation } from './application-form-presentation.mjs';
import { lowerReadRequestHeaders } from './read-request-headers.mjs';
import { compileApplicationRequestTemplate, addApplicationRequestTemplateObligations } from './application-request-template.mjs';
import { compileApplicationCallSiteOperations, mergeCallSiteOperations } from './application-call-site-operations.mjs';
import { requestEntryScriptContext, requestImportedScriptReferences } from './application-request-artifact-context.mjs';
import { analyzeApplicationSourceFormals, ApplicationSourceFormalsBudgetError } from './application-source-formals.mjs';
import {
  analyzeAmbientFetchCalls,
  reconcileApplicationAmbientSessionTransports,
} from './application-ambient-session-transport.mjs';
import { compileApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';
import { compileApplicationOperationRelationshipSet } from './application-operation-relationship.mjs';
import { reconcileApplicationProtocolContracts } from './application-protocol-contract-reconciliation.mjs';
import { reconcileApplicationResponseContracts } from './application-response-contract-reconciliation.mjs';
import { reconcileApplicationHeaderSecurityIntents } from './application-header-security-intent.mjs';
import {
  createDestinationProof,
  createUnprovedDestination,
  acquireApiDescriptionOperations,
  discoverApiDescriptionOperations,
} from './destination-proof.mjs';
import {
  detectOperationEvidenceConflicts,
  reconcileOperationEvidence,
} from './operation-evidence-reconciliation.mjs';
import { createDefaultApplicationPublicClient } from './public-interaction.mjs';
import { discoverPublisherEndpointTable } from './publisher-endpoint-table.mjs';
import { discoverPublisherSdkTransport } from './publisher-sdk-transport.mjs';
import { reconcilePublisherSdkRequests } from './publisher-sdk-request-reconciliation.mjs';
import { reconcilePublisherSdkDestinations } from './publisher-sdk-destination-reconciliation.mjs';
import { compilePublisherSdkLifecycleByproduct } from './publisher-sdk-lifecycle.mjs';
import { compilePublisherProtocolDialectByproduct } from './publisher-protocol-dialect.mjs';
import {
  compileContractEvidencePolicy,
  validateProvisionalContractRead,
} from './contract-evidence-policy.mjs';
import {
  discoverModuleFederationEntryReferences,
  discoverWebpackFederationArtifacts,
} from './webpack-federation-artifact-discovery.mjs';

const MAX_ARTIFACTS = 24;
const MAX_ARTIFACT_FRONTIER = MAX_ARTIFACTS * 3;
const MAX_MAPS = 12;
const MAX_TOTAL_ARTIFACT_BYTES = 32 * 1024 * 1024;
const MAX_TOTAL_MAP_BYTES = 48 * 1024 * 1024;
const MAX_LIFTED_SOURCES = 2_000;
const MAX_LIFTED_SOURCE_BYTES = 48 * 1024 * 1024;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_AST_NODES = 1_200_000;
const MAX_EXECUTION_STEPS = 4;
const RELEVANT_SOURCE = /(?:fetch\s*\(|XMLHttpRequest|HttpClient|\.http\.|\.(?:get|post|put|patch|delete)\s*\(|URLSearchParams|gql\s*`|graphql|client\.execute\s*\()/u;
const SCRIPT_CONTENT = /(?:javascript|ecmascript|typescript|text\/plain|application\/json)/iu;
const SCRIPT_REFERENCE = /(?:\.m?js|\/\+esm)(?:$|[?#])/iu;
const HTTP_METHODS = new Map([
  ['get', 'GET'],
  ['head', 'HEAD'],
  ['post', 'POST'],
  ['put', 'PUT'],
  ['patch', 'PATCH'],
  ['delete', 'DELETE'],
]);
const traverse = traverseModule.default;

export class ApplicationCompilerError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'ApplicationCompilerError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');
const ACQUISITION_EXPOSURES = new Set(['caller_input', 'public_static', 'session_private']);

function normalizedAcquisitionLocatorExposure(acquired, requestedExposure, stage) {
  const acquiredExposure = acquired?.locatorExposure;
  if (!ACQUISITION_EXPOSURES.has(requestedExposure)
    || !ACQUISITION_EXPOSURES.has(acquiredExposure)) {
    throw new ApplicationCompilerError(
      'app_authority_provenance_unknown',
      `${stage} did not provide complete locator provenance`,
    );
  }
  if (requestedExposure === 'session_private'
    || acquiredExposure === 'session_private') return 'session_private';
  return acquiredExposure;
}

function normalizedAcquisitionBodyExposure(acquired, locatorExposure, stage) {
  if (!ACQUISITION_EXPOSURES.has(locatorExposure)
    || !acquired || typeof acquired !== 'object'
    || ![true, false].includes(acquired.credentialAccess)
    || !['public_static', 'session_private'].includes(acquired.bodyExposure)) {
    throw new ApplicationCompilerError(
      'app_authority_provenance_unknown',
      `${stage} did not provide a complete acquisition provenance contract`,
    );
  }
  if (locatorExposure === 'session_private'
    || acquired.credentialAccess === true
    || acquired.bodyExposure === 'session_private') return 'session_private';
  return 'public_static';
}

function emitCompilerStage(stageObserver, event) {
  if (!stageObserver) return;
  try {
    const result = stageObserver(Object.freeze(JSON.parse(canonicalJson(event))));
    if (result && typeof result.catch === 'function') result.catch(() => {});
  } catch {
    // Attribution is deliberately non-semantic and may never change compilation.
  }
}

async function runCompilerStage(stageObserver, stage, sequence, task) {
  const started = performance.now();
  try {
    const value = await task();
    emitCompilerStage(stageObserver, {
      schema: 'apc-compiler-stage-observation.v1',
      sequence,
      stage,
      status: 'completed',
      durationMs: Number((performance.now() - started).toFixed(3)),
      semanticAuthority: false,
    });
    return value;
  } catch (error) {
    emitCompilerStage(stageObserver, {
      schema: 'apc-compiler-stage-observation.v1',
      sequence,
      stage,
      status: 'threw',
      durationMs: Number((performance.now() - started).toFixed(3)),
      semanticAuthority: false,
    });
    throw error;
  }
}

function words(value) {
  return String(value ?? '')
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/u)
    .filter(Boolean)
    .map(word => word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y`
      : word.length > 3 && word.endsWith('s') && !word.endsWith('ss') ? word.slice(0, -1) : word);
}

function unique(values) {
  return [...new Set(values.filter(value => value !== null && value !== undefined && value !== ''))].sort();
}

function validateInput(url, intent, typedArguments, experimentalTaskPlanning) {
  let entry;
  try {
    entry = new URL(url);
  } catch {
    throw new ApplicationCompilerError('app_url_invalid', 'app requires a valid URL');
  }
  if (!['https:', 'http:'].includes(entry.protocol) || entry.username || entry.password || entry.hash) {
    throw new ApplicationCompilerError('app_url_invalid', 'app URL must use HTTP(S) without userinfo or a fragment');
  }
  if (experimentalTaskPlanning && (!intent || typeof intent !== 'string' || Buffer.byteLength(intent, 'utf8') > 2_048)) {
    throw new ApplicationCompilerError('app_intent_invalid', 'intent must be 1-2048 UTF-8 bytes');
  }
  if (!typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)) {
    throw new ApplicationCompilerError('app_arguments_invalid', 'typed arguments must be an object');
  }
  if (!experimentalTaskPlanning) {
    const descriptors = Object.getOwnPropertyDescriptors(typedArguments);
    if (![Object.prototype, null].includes(Object.getPrototypeOf(typedArguments))
      || Reflect.ownKeys(descriptors).length > 32
      || Reflect.ownKeys(descriptors).some(name => typeof name !== 'string'
        || !/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(name)
        || !Object.hasOwn(descriptors[name], 'value') || descriptors[name].enumerable !== true
        || typeof descriptors[name].value !== 'string'
        || Buffer.byteLength(descriptors[name].value, 'utf8') > 4096)) {
      throw new ApplicationCompilerError('app_arguments_invalid', 'structured arguments must be an inert record of at most 32 exact named strings, each at most 4096 UTF-8 bytes');
    }
  }
  return entry;
}

function scriptReferences(html, baseUrl) {
  const references = [];
  let active = null;
  let inlineIndex = 0;
  const add = (value, edgeKind, body = null) => {
    if (!value && body === null) return;
    try {
      const url = value ? new URL(value, baseUrl).href : `${baseUrl}#uwc-inline-${++inlineIndex}`;
      references.push({ url, edgeKind, body });
    } catch {}
  };
  const parser = new Parser({
    onopentag(name, attributes) {
      const tag = name.toLowerCase();
      if (tag === 'script') {
        const type = String(attributes.type ?? '').toLowerCase();
        if (type && type !== 'module' && !type.includes('javascript') && !type.includes('ecmascript')) {
          active = { skip: true, body: [] };
        } else if (attributes.src) {
          add(attributes.src, 'html-script');
          active = { skip: true, body: [] };
        } else {
          active = { skip: false, body: [] };
        }
      } else if (tag === 'link' && attributes.href) {
        const rel = new Set(String(attributes.rel ?? '').toLowerCase().split(/\s+/u).filter(Boolean));
        const as = String(attributes.as ?? '').toLowerCase();
        if (rel.has('modulepreload') || (rel.has('preload') && as === 'script')) {
          add(attributes.href, rel.has('modulepreload') ? 'html-modulepreload' : 'html-preload');
        }
      }
    },
    ontext(value) {
      if (active) active.body.push(value);
    },
    onclosetag(name) {
      if (name.toLowerCase() !== 'script' || !active) return;
      const source = active.body.join('');
      if (!active.skip && source.trim()) add(null, 'html-inline-script', Buffer.from(source));
      active = null;
    },
  }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
  parser.write(html);
  parser.end();
  return [...new Map(references.map(reference => [reference.url, reference])).values()];
}

export function compileApplicationEntrySurface(html, baseUrl) {
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new ApplicationCompilerError('app_entry_surface_invalid', 'entry surface base URL is invalid');
  }
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) {
    throw new ApplicationCompilerError('app_entry_surface_invalid', 'entry surface base URL is invalid');
  }
  const source = Buffer.isBuffer(html) ? html.toString('utf8') : String(html ?? '');
  const references = scriptReferences(source, parsed.href).map(reference => ({
    url: reference.url,
    edgeKind: reference.edgeKind,
    inlineBodySha256: reference.body ? sha256(reference.body) : null,
  }));
  const core = {
    schema: 'apc-application-entry-surface.v1',
    baseUrl: parsed.href,
    references,
  };
  return { ...core, surfaceSha256: sha256(canonicalJson(core)) };
}

// Ephemeral carrier for exact accessor translation validation. Source bodies
// are never added to the public planning product, even for private compilation.
// Warm callers supply only snapshots from the existing transcript revalidation.
export function applicationAccessorSourceArtifacts(proposal, { artifacts = [], snapshots = [] } = {}) {
  const urls = (proposal?.operations ?? []).flatMap(operation => {
    const projection = operation.response?.directAccessor ?? operation.response?.sourceOutputProjection;
    return [projection?.evidence.networkEvidence.sourceUrl,
      operation.formRequestFlow ? operation.evidence?.find(item => item.role === 'network-call')?.sourceUrl : null,
      operation.formRequestDocument?.url,
      operation.interactionRequestFlow ? operation.evidence?.find(item => item.role === 'network-call'
        && item.provenance?.mode === 'direct'
        && item.provenance.bundleSha256 === operation.interactionRequestFlow.sourceSha256)?.sourceUrl : null,
      operation.interactionRequestDocument?.url,
      operation.pageDataReadFlow?.source?.url,
      operation.pageDataReadDocument?.url];
  });
  return applicationCurrentSourceArtifacts(unique(urls.filter(Boolean)), { artifacts, snapshots });
}

// Shared byte restoration for deterministic retranslation, not a read proposal
// or execution permit. Inline sources are extracted from the current entry.
export function applicationCurrentSourceArtifacts(urls, { artifacts = [], snapshots = [] } = {}) {
  const add = (map, artifact) => {
    const prior = map.get(artifact.url);
    if (prior && (prior.bodySha256 !== artifact.bodySha256
      || !Buffer.isBuffer(prior.body) || !Buffer.isBuffer(artifact.body)
      || !prior.body.equals(artifact.body))) {
      throw new ApplicationCompilerError('app_accessor_source_ambiguous', 'current accessor source URL has conflicting artifact bytes');
    }
    map.set(artifact.url, artifact);
  };
  const sources = new Map();
  for (const artifact of artifacts) add(sources, artifact);
  const result = new Map();
  for (const url of urls) {
    if (sources.has(url)) {
      add(result, sources.get(url));
      continue;
    }
    for (const { response } of snapshots) {
      if (response.finalUrl === url) {
        add(result, { url, body: response.body, bodySha256: response.bodySha256,
          headers: response.headers, bodyExposure: response.bodyExposure, credentialAccess: response.credentialAccess });
      }
      if (url.startsWith(`${response.finalUrl}#uwc-inline-`)) {
        const inline = scriptReferences(response.body.toString('utf8'), response.finalUrl)
          .find(reference => reference.url === url && reference.body);
        if (inline) {
          add(result, { url, body: inline.body, bodySha256: sha256(inline.body),
            bodyExposure: response.bodyExposure, credentialAccess: response.credentialAccess });
        }
      }
    }
  }
  return [...result.values()];
}

function importedScriptReferences(source, baseUrl) {
  const references = [];
  const patterns = [
    /\b(?:import|export)\s*(?:[^;'"()]*?\bfrom\s*)?["']([^"']+)["']/gu,
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/gu,
    /\bnew\s+URL\s*\(\s*["']([^"']+(?:\.m?js|\/\+esm)(?:\?[^"']*)?)["']\s*,\s*import\.meta\.url\s*\)/gu,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) {
      if (!SCRIPT_REFERENCE.test(match[1])) continue;
      try {
        references.push({ url: new URL(match[1], baseUrl).href, edgeKind: 'module-import' });
      } catch {}
    }
  }
  return [...new Map(references.map(reference => [reference.url, reference])).values()];
}

function sourceMapReference(source, bundleUrl) {
  const matches = [...source.matchAll(/(?:\/\/[#@]|\/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)(?:\s*\*\/)?/gu)];
  const value = matches.at(-1)?.[1]?.trim() ?? null;
  if (!value) return null;
  if (value.startsWith('data:')) return { kind: 'inline', url: `${bundleUrl}#uwc-inline-source-map`, value };
  try {
    return { kind: 'external', url: new URL(value, bundleUrl).href, value: null };
  } catch {
    return null;
  }
}

function decodeInlineMap(value) {
  const match = /^data:application\/json(?:;charset=[^;,]+)?(;base64)?,(.*)$/isu.exec(value);
  if (!match) throw new ApplicationCompilerError('app_source_map_data_invalid', 'inline source map data URL is unsupported');
  try {
    return match[1] ? Buffer.from(match[2], 'base64') : Buffer.from(decodeURIComponent(match[2]), 'utf8');
  } catch {
    throw new ApplicationCompilerError('app_source_map_data_invalid', 'inline source map could not be decoded');
  }
}

function parseSource(source) {
  try {
    const ast = parse(source, {
      sourceType: 'unambiguous',
      allowAwaitOutsideFunction: true,
      errorRecovery: false,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
    });
    let nodes = 0;
    walkAst(ast, null, { name: 'module', params: new Set(), start: 0, end: source.length }, () => {
      nodes += 1;
      if (nodes > MAX_AST_NODES) throw new ApplicationCompilerError('app_ast_budget_exceeded', `artifact AST exceeded ${MAX_AST_NODES} nodes`);
    });
    return { ast, nodes, error: null };
  } catch (error) {
    return { ast: null, nodes: 0, error: String(error.message ?? error).slice(0, 400) };
  }
}

function staticName(node) {
  if (node?.type === 'Identifier' || node?.type === 'PrivateName') return node.name ?? node.id?.name ?? null;
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function memberName(node) {
  return ['MemberExpression', 'OptionalMemberExpression'].includes(node?.type) ? staticName(node.property) : null;
}

function functionName(node, parent) {
  if (node.type === 'FunctionDeclaration') return node.id?.name ?? 'anonymous';
  if (['ObjectMethod', 'ClassMethod', 'ClassPrivateMethod'].includes(node.type)) return staticName(node.key) ?? 'anonymous';
  if (parent?.type === 'VariableDeclarator') return staticName(parent.id) ?? 'anonymous';
  if (parent?.type === 'ObjectProperty' || parent?.type === 'ClassProperty') return staticName(parent.key) ?? 'anonymous';
  if (parent?.type === 'AssignmentExpression') return memberName(parent.left) ?? staticName(parent.left) ?? 'anonymous';
  return 'anonymous';
}

function isFunction(node) {
  return ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod'].includes(node?.type);
}

function walkAst(node, parent, context, visitor) {
  if (!node || typeof node !== 'object') return;
  let nextContext = context;
  if (typeof node.type === 'string') {
    if (['ClassDeclaration', 'ClassExpression'].includes(node.type)) {
      const classDefinitions = new Map(context.classDefinitions ?? []);
      for (const item of node.body?.body ?? []) {
        if (['ClassProperty', 'PropertyDefinition'].includes(item.type) && !item.computed && item.value) {
          const name = staticName(item.key);
          if (name) classDefinitions.set(name, item.value);
        }
      }
      nextContext = { ...context, classDefinitions };
    }
    if (isFunction(node)) {
      nextContext = {
        ...nextContext,
        name: functionName(node, parent),
        params: new Set((node.params ?? []).map(staticName).filter(Boolean)),
        functionNode: node,
        start: node.start ?? context.start,
        end: node.end ?? context.end,
      };
    }
    visitor(node, parent, nextContext);
  }
  for (const [key, child] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) for (const item of child) walkAst(item, node, nextContext, visitor);
    else if (child && typeof child === 'object') walkAst(child, node, nextContext, visitor);
  }
}

function definitionsFrom(ast) {
  const definitions = new Map();
  walkAst(ast, null, { name: 'module', params: new Set(), start: 0, end: 0 }, (node) => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) definitions.set(node.id.name, node.init);
    if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier') definitions.set(node.left.name, node.right);
  });
  return definitions;
}

function topLevelDefinitionsFrom(ast) {
  const definitions = new Map();
  for (const statement of ast?.program?.body ?? []) {
    if (statement.type === 'VariableDeclaration') {
      for (const declaration of statement.declarations ?? []) {
        if (declaration.id?.type === 'Identifier' && declaration.init) {
          definitions.set(declaration.id.name, declaration.init);
        }
      }
    }
    if (statement.type === 'ExpressionStatement'
      && statement.expression?.type === 'AssignmentExpression'
      && statement.expression.left?.type === 'Identifier') {
      definitions.set(statement.expression.left.name, statement.expression.right);
    }
  }
  return definitions;
}

function expression(node, source, definitions, params, seen = new Set(), depth = 0) {
  if (!node || depth > 24) return { template: null, symbols: [], literals: [] };
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') {
    return { template: String(node.value), symbols: [], literals: [String(node.value)] };
  }
  if (node.type === 'Identifier') {
    if (params.has(node.name)) return { template: `{${node.name}}`, symbols: [node.name], literals: [] };
    if (definitions.has(node.name) && !seen.has(node.name)) {
      return expression(definitions.get(node.name), source, definitions, params, new Set([...seen, node.name]), depth + 1);
    }
    return { template: null, symbols: [node.name], literals: [] };
  }
  if (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression'].includes(node.type)) {
    return expression(node.expression, source, definitions, params, seen, depth + 1);
  }
  if (node.type === 'TemplateLiteral') {
    let template = '';
    const symbols = [];
    const literals = [];
    let mutableUrlConstruction = false;
    for (let index = 0; index < node.quasis.length; index += 1) {
      const literal = node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '';
      template += literal;
      if (literal) literals.push(literal);
      if (node.expressions[index]) {
        const part = expression(node.expressions[index], source, definitions, params, seen, depth + 1);
        template += part.template ?? `{${part.symbols[0] ?? 'unknown'}}`;
        symbols.push(...part.symbols);
        literals.push(...part.literals);
        mutableUrlConstruction ||= part.mutableUrlConstruction === true;
      }
    }
    return { template, symbols: unique(symbols), literals, mutableUrlConstruction };
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = expression(node.left, source, definitions, params, seen, depth + 1);
    const right = expression(node.right, source, definitions, params, seen, depth + 1);
    return {
      template: left.template !== null && right.template !== null ? `${left.template}${right.template}` : null,
      symbols: unique([...left.symbols, ...right.symbols]),
      literals: [...left.literals, ...right.literals],
      mutableUrlConstruction: left.mutableUrlConstruction === true || right.mutableUrlConstruction === true,
    };
  }
  if (['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) {
    // Source-formal contracts use rooted paths, never the legacy short-name
    // alias. A path is available only when the lexical source pass proved it.
    const path = [];
    let root = node;
    while (root?.type === 'MemberExpression' && !root.computed && root.property?.type === 'Identifier') {
      path.unshift(root.property.name);
      root = root.object;
    }
    if (root?.type === 'Identifier' && path.length > 0) {
      const name = [root.name, ...path].join('.');
      if (params.has(name)) return { template: `{${name}}`, symbols: [name], literals: [] };
    }
    const property = memberName(node);
    if (node.object?.type === 'ThisExpression' && property && definitions.has(property)) {
      return expression(definitions.get(property), source, definitions, params, seen, depth + 1);
    }
    if (node.object?.type === 'Identifier' && property && definitions.has(node.object.name)) {
      const object = definitions.get(node.object.name);
      if (object.type === 'ObjectExpression') {
        const field = object.properties.find(item => item.type === 'ObjectProperty' && staticName(item.key) === property);
        if (field) return expression(field.value, source, definitions, params, seen, depth + 1);
      }
    }
    const object = expression(node.object, source, definitions, params, seen, depth + 1);
    return {
      template: null,
      symbols: unique([...object.symbols, property]),
      literals: object.literals,
      mutableUrlConstruction: object.mutableUrlConstruction === true,
    };
  }
  if (['CallExpression', 'OptionalCallExpression', 'NewExpression'].includes(node.type)) {
    if (node.callee?.type === 'Identifier' && node.callee.name === 'URL' && node.arguments?.[0]) {
      return {
        ...expression(node.arguments[0], source, definitions, params, seen, depth + 1),
        mutableUrlConstruction: true,
      };
    }
    const parts = (node.arguments ?? []).filter(item => item?.type !== 'SpreadElement')
      .map(item => expression(item, source, definitions, params, seen, depth + 1));
    return {
      template: null,
      symbols: unique([staticName(node.callee), memberName(node.callee), ...parts.flatMap(part => part.symbols)]),
      literals: parts.flatMap(part => part.literals),
      mutableUrlConstruction: parts.some(part => part.mutableUrlConstruction === true),
    };
  }
  return {
    template: null,
    symbols: [],
    literals: [],
    text: Number.isInteger(node.start) && Number.isInteger(node.end) ? source.slice(node.start, node.end).slice(0, 512) : null,
  };
}

function objectProperty(object, name) {
  if (object?.type !== 'ObjectExpression') return null;
  return object.properties.find(property => property.type === 'ObjectProperty' && staticName(property.key)?.toLowerCase() === name.toLowerCase())?.value ?? null;
}

function responseProjections(functionText) {
  const projections = new Set();
  for (const match of functionText.matchAll(/\b(?:response|result|res)\.(?:data|body)(?:\?\.)?(?:\[\s*(\d+)\s*\])?(?:\?\.)?\.?(?:([A-Za-z_$][\w$]*))?/gu)) {
    let projection = 'data';
    if (match[1] !== undefined) projection += `/${match[1]}`;
    if (match[2]) projection += `/${match[2]}`;
    projections.add(projection);
  }
  for (const match of functionText.matchAll(/\b(?:response|result|res)\.(?:data|body)\.([A-Za-z_$][\w$]*)/gu)) projections.add(`data/${match[1]}`);
  for (const match of functionText.matchAll(/=>\s*[A-Za-z_$][\w$]*\.(data|body)\b/gu)) projections.add(match[1]);
  return [...projections].sort();
}

function responseDecoder(functionText) {
  const decoders = [
    [/\.json\s*\(/u, 'json'],
    [/\.text\s*\(/u, 'text'],
  ].filter(([pattern]) => pattern.test(functionText)).map(([, decoder]) => decoder);
  return decoders.length === 1 ? decoders[0] : 'unknown';
}

function byteAnchor(source, node, role) {
  const start = Number.isInteger(node?.start) ? node.start : 0;
  const end = Number.isInteger(node?.end) && node.end > start ? node.end : start + 1;
  const prefix = Buffer.from(source.slice(0, start), 'utf8');
  const snippet = Buffer.from(source.slice(start, end), 'utf8');
  return { role, byteStart: prefix.length, byteEnd: prefix.length + snippet.length, sha256: sha256(snippet) };
}

function normalizeTemplate(template, baseUrl) {
  if (!template || !/[/?]/u.test(template)) return null;
  try {
    const placeholders = [];
    const protectedTemplate = template.replace(/\{([^}]+)\}/gu, (_match, name) => {
      const token = `uwcplaceholder${placeholders.length}x`;
      placeholders.push({ token, name });
      return token;
    });
    let normalized = new URL(protectedTemplate, baseUrl).href;
    for (const { token, name } of placeholders) normalized = normalized.replaceAll(token, `{${name}}`);
    return normalized;
  } catch {
    return null;
  }
}

function lexicalGlobalBindingFacts(ast) {
  const facts = new WeakMap();
  traverse(ast, {
    CallExpression(path) {
      const bindings = ['URL', 'window', 'fetch']
        .filter(name => path.scope.getBinding(name));
      if (path.findParent(parent => parent.isWithStatement())) bindings.push('dynamic_with_scope');
      if (bindings.length > 0) facts.set(path.node, bindings);
    },
    OptionalCallExpression(path) {
      const bindings = ['URL', 'window', 'fetch']
        .filter(name => path.scope.getBinding(name));
      if (path.findParent(parent => parent.isWithStatement())) bindings.push('dynamic_with_scope');
      if (bindings.length > 0) facts.set(path.node, bindings);
    },
  });
  return facts;
}

function extractOperations({
  source,
  sourceUrl,
  runtimeBaseUrl = sourceUrl,
  representation,
  provenance,
  argumentNames = [],
  sourceFormalArguments = false,
}) {
  const parsed = parseSource(source);
  if (!parsed.ast) return { operations: [], astNodes: 0, parseError: parsed.error };
  let sourceFormals = null;
  try {
    if (sourceFormalArguments) sourceFormals = analyzeApplicationSourceFormals({ ast: parsed.ast });
  } catch (error) {
    if (!(error instanceof ApplicationSourceFormalsBudgetError)) throw error;
    return { operations: [], astNodes: parsed.nodes, parseError: error.message, parseReasonCode: error.code };
  }
  // Minified bundles ship formals like `$e` that the typed argument-name
  // contract cannot admit. The lifting mechanism stays intact; inadmissible
  // names are excluded here so they surface as unresolved obligations
  // instead of a raw TypeError.
  const ADMISSIBLE_ARGUMENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
  const sourceArgumentNames = (sourceFormals
    ? unique([...sourceFormals.values()].flatMap(item => item.argumentNames)) : argumentNames)
    .filter(name => ADMISSIBLE_ARGUMENT_NAME.test(name));
  const ambientFetchCalls = analyzeAmbientFetchCalls({
    ast: parsed.ast,
    source,
    argumentNames: sourceArgumentNames,
  });
  const lexicalBindings = lexicalGlobalBindingFacts(parsed.ast);
  const formAnalysis = analyzeApplicationFormRequestFlows({ source, ast: parsed.ast });
  const formFlows = new Map(formAnalysis.flows.map(flow => [flow.fetchStart, flow]));
  const unclosedFormFlows = new Set(formAnalysis.failures.map(failure => failure.fetchStart));
  // A recognized click/input/URI chain is source-level request construction.
  // If it is incomplete, it must not silently reappear as a literal GET below.
  // The analyzer intentionally reports no failure for unrelated ordinary fetches.
  const interactionAnalysis = analyzeApplicationInteractionRequestFlows({ source, ast: parsed.ast });
  const interactionFlows = new Map(interactionAnalysis.flows.map(flow => [flow.fetchStart, flow]));
  const unclosedInteractionFlows = new Set(interactionAnalysis.failures.map(failure => failure.fetchStart));
  const definitions = definitionsFrom(parsed.ast);
  const requestDefinitions = topLevelDefinitionsFrom(parsed.ast);
  const operations = [];
  walkAst(parsed.ast, null, { name: 'module', params: new Set(), start: 0, end: source.length }, (node, _parent, context) => {
    if (!['CallExpression', 'OptionalCallExpression'].includes(node.type)) return;
    let method = null;
    let urlNode = null;
    let bodyNode = null;
    let headersNode = null;
    let protocol = 'http';
    let baseResolution = 'client-policy-unproved';
    let nativeFetch = false;
    if (node.callee?.type === 'Identifier' && node.callee.name === 'fetch') {
      const fetchAnalysis = ambientFetchCalls.calls.get(node.start);
      if (fetchAnalysis?.status !== 'analyzed') return;
      urlNode = node.arguments?.[0];
      method = fetchAnalysis.method;
      bodyNode = fetchAnalysis.bodyNode;
      headersNode = fetchAnalysis.headersNode;
      baseResolution = 'document-url';
      nativeFetch = true;
    } else if (['MemberExpression', 'OptionalMemberExpression'].includes(node.callee?.type)) {
      const verb = memberName(node.callee)?.toLowerCase();
      method = HTTP_METHODS.get(verb) ?? null;
      if (!method) return;
      urlNode = node.arguments?.[0];
      bodyNode = ['POST', 'PUT', 'PATCH'].includes(method) ? node.arguments?.[1] : null;
      const optionIndex = ['POST', 'PUT', 'PATCH'].includes(method) ? 2 : 1;
      headersNode = objectProperty(node.arguments?.[optionIndex], 'headers');
    }
    if (!method || !urlNode || urlNode.type === 'SpreadElement') return;
    const scopedDefinitions = new Map([...definitions, ...(context.classDefinitions ?? [])]);
    const formRequestFlow = nativeFetch ? formFlows.get(node.start) : null;
    const interactionRequestFlow = nativeFetch ? interactionFlows.get(node.start) : null;
    // Form and interaction flows already carry their own source-derived input
    // proofs. The new lexical contract governs ordinary native Fetch only.
    let formalContract = nativeFetch && !formRequestFlow && !interactionRequestFlow
      ? sourceFormals?.get(node.start) : null;
    let urlExpression = expression(urlNode, source, scopedDefinitions,
      formalContract ? new Set(formalContract.argumentNames) : context.params);
    if (formRequestFlow) {
      urlExpression = {
        template: formRequestFlow.template, symbols: formRequestFlow.symbols,
        literals: formRequestFlow.literals, urlBindings: formRequestFlow.urlBindings,
      };
    } else if (interactionRequestFlow) {
      urlExpression = {
        template: interactionRequestFlow.request.template,
        symbols: interactionRequestFlow.request.symbols,
        literals: interactionRequestFlow.request.literals,
        urlBindings: interactionRequestFlow.request.urlBindings,
      };
    } else if (nativeFetch && unclosedFormFlows.has(node.start)) {
      // A recognized but unclosed form/query chain cannot become a different
      // request by falling back to its literal path and silently losing input.
      return;
    } else if (nativeFetch && unclosedInteractionFlows.has(node.start)) {
      return;
    } else if (nativeFetch) {
      const constructed = lowerLocalUrlSearchParamsFetch({
        functionNode: context.functionNode,
        fetchNode: node,
        shadowedGlobals: lexicalBindings.get(node) ?? [],
      });
      if (constructed.status === 'supported') {
        formalContract = null; // This source-derived URL flow has its own proof.
        urlExpression = {
          template: constructed.template,
          symbols: constructed.symbols,
          literals: constructed.literals,
          urlBindings: constructed.urlBindings,
        };
      } else if (constructed.status === 'unresolved' || urlExpression.mutableUrlConstruction === true) {
        // Do not fall back to the URL constructor's path when a source-declared
        // pre-fetch mutation could alter the destination.
        urlExpression = {
          template: null,
          symbols: constructed.symbols,
          literals: [],
        };
      }
    }
    const urlTemplate = normalizeTemplate(urlExpression.template, runtimeBaseUrl);
    if (nativeFetch && /^https?:\/\//iu.test(urlExpression.template ?? '')) baseResolution = 'absolute-url';
    const rawUrl = Number.isInteger(urlNode.start) && Number.isInteger(urlNode.end)
      ? source.slice(urlNode.start, urlNode.end).slice(0, 1_024) : '';
    if (!urlTemplate && !urlExpression.literals.some(value => /[/?]/u.test(value))) return;
    const functionText = source.slice(context.start ?? 0, context.end ?? source.length);
    const bodyExpression = bodyNode ? expression(bodyNode, source, scopedDefinitions, context.params) : null;
    let requestTemplate = compileApplicationRequestTemplate({
      bodyNode,
      headersNode,
      definitions: new Map([...requestDefinitions, ...(context.classDefinitions ?? [])]),
      parameterNames: formalContract
        ? unique(formalContract.argumentNames.map(name => name.split('.')[0])) : context.params,
      argumentNames: formalContract?.argumentNames ?? argumentNames,
      implicitBodyEncoding: null,
      transportClosure: nativeFetch ? 'proved' : 'destination_only',
    });
    if (formalContract?.unresolvedProofObligations.length > 0) {
      requestTemplate = addApplicationRequestTemplateObligations({
        template: requestTemplate, obligations: formalContract.unresolvedProofObligations,
      });
    }
    const evidence = [{ ...byteAnchor(source, node, 'network-call'), sourceUrl, representation, provenance }];
    const sourceFormalsClosed = !formalContract || formalContract.unresolvedProofObligations.length === 0;
    const destinationProof = nativeFetch && urlTemplate && sourceFormalsClosed
      ? createDestinationProof({
          kind: 'native-fetch',
          transport: 'browser-fetch',
          urlTemplate,
          evidence,
          sourceClass: 'artifact-native-network-sink',
        })
      : createUnprovedDestination({
          urlTemplate,
          sourceClass: nativeFetch ? 'native-fetch-unresolved' : 'framework-client-call',
          reasonCode: nativeFetch ? sourceFormalsClosed ? 'native_fetch_url_unresolved'
            : 'native_fetch_source_formals_unclosed' : 'client_interceptor_chain_unclosed',
        });
    const operation = {
      id: `${sha256(sourceUrl).slice(0, 12)}:${node.start}`,
      protocol,
      method,
      effectClass: ['GET', 'HEAD'].includes(method) ? 'read' : 'mutation',
      functionHint: context.name,
      sourceUrl,
      representation,
      nodeStart: node.start,
      sourceUrlTemplate: urlExpression.template,
      clientUrlTemplate: nativeFetch ? null : urlExpression.template,
      urlTemplate,
      baseResolution,
      destinationProof,
      urlText: rawUrl,
      urlLiterals: unique(urlExpression.literals),
      parameterNames: formRequestFlow ? [...formRequestFlow.symbols]
        : interactionRequestFlow ? [...interactionRequestFlow.request.symbols]
        : formalContract ? unique([
          ...formalContract.argumentNames,
          ...(formalContract.predicateArgumentNames ?? []),
        ])
        : unique([...context.params, ...urlExpression.symbols]),
      ...(formalContract?.requestArgumentNames ? {
        requestArgumentNames: [...formalContract.requestArgumentNames],
        predicateArgumentNames: [...formalContract.predicateArgumentNames],
      } : {}),
      bodySymbols: unique(bodyExpression?.symbols ?? []),
      requestTemplate,
      ...(urlExpression.urlBindings ? { urlBindings: urlExpression.urlBindings } : {}),
      ...(formRequestFlow ? { formRequestFlow, formRequestBaseUrl: runtimeBaseUrl } : {}),
      ...(interactionRequestFlow ? {
        interactionRequestFlow,
        interactionRequestBaseUrl: runtimeBaseUrl,
      } : {}),
      response: {
        decoder: responseDecoder(functionText),
        projections: responseProjections(functionText),
      },
      semanticTokens: unique([
        ...words(context.name), ...words(urlTemplate ?? rawUrl), ...urlExpression.symbols.flatMap(words),
        ...(bodyExpression?.symbols ?? []).flatMap(words), ...responseProjections(functionText).flatMap(words),
      ]),
      evidence,
    };
    if (nativeFetch && method === 'GET' && representation === 'bundle'
      && provenance?.mode === 'direct') {
      const accessor = extractDirectResponseAccessor({
        source,
        operation,
        artifactSha256: provenance.bundleSha256,
        ast: parsed.ast,
      });
      if (accessor) operation.response.directAccessor = accessor;
      const sourceOutput = extractSourceOutputProjection({
        source, operation, artifactSha256: provenance.bundleSha256, ast: parsed.ast,
      });
      if (sourceOutput) operation.response.sourceOutputProjection = sourceOutput;
    }
    operations.push(operation);
  });

  for (const match of source.matchAll(/(?:gql|graphql)\s*`([\s\S]*?\b(query|mutation)\s+([A-Z][A-Za-z0-9_]*)[\s\S]*?)`/gu)) {
    const document = match[1];
    const kind = match[2];
    const operationName = match[3];
    const start = match.index;
    const end = start + match[0].length;
    operations.push({
      id: `${sha256(sourceUrl).slice(0, 12)}:${start}:graphql`,
      protocol: 'graphql',
      method: kind === 'query' ? 'GRAPHQL' : 'POST',
      effectClass: kind === 'query' ? 'read' : 'mutation',
      operationName,
      functionHint: operationName,
      sourceUrl,
      representation,
      urlTemplate: null,
      baseResolution: 'client-policy-unproved',
      destinationProof: createUnprovedDestination({
        urlTemplate: null,
        sourceClass: 'graphql-client-call',
        reasonCode: 'graphql_transport_unresolved',
      }),
      urlText: operationName,
      urlLiterals: [],
      parameterNames: unique([...document.matchAll(/\$([A-Za-z_][A-Za-z0-9_]*)/gu)].map(item => item[1])),
      bodySymbols: [],
      response: { decoder: 'json', projections: unique([...document.matchAll(/\b([a-z][A-Za-z0-9_]*)\s*(?:\{|\()/gu)].map(item => item[1])) },
      semanticTokens: unique(words(`${operationName} ${document}`)),
      evidence: [{ ...byteAnchor(source, { start, end }, 'graphql-document'), sourceUrl, representation, provenance }],
    });
  }
  return { operations, astNodes: parsed.nodes, parseError: null };
}

function characterPosition(source, characterOffset) {
  const prefix = source.slice(0, characterOffset);
  const lastLine = prefix.lastIndexOf('\n');
  return { line: prefix.split('\n').length, column: characterOffset - lastLine - 1 };
}

function byteOffsetToCharacter(source, byteOffset) {
  return Buffer.from(source, 'utf8').subarray(0, byteOffset).toString('utf8').length;
}

function generatedByteOffset(source, line, column) {
  const lines = source.split('\n');
  if (line < 1 || line > lines.length) return null;
  const characterOffset = lines.slice(0, line - 1).reduce((total, value) => total + value.length + 1, 0) + column;
  return Buffer.byteLength(source.slice(0, characterOffset), 'utf8');
}

function proveMappedOperation(operation, originalSource, sourceNames, trace, bundle, mapDigest) {
  const evidence = operation.evidence[0];
  const startCharacter = byteOffsetToCharacter(originalSource, evidence.byteStart);
  const endCharacter = Math.min(originalSource.length, startCharacter + 1_024);
  let match = null;
  for (let character = startCharacter; character <= endCharacter && !match; character += 1) {
    const original = characterPosition(originalSource, character);
    for (const sourceName of sourceNames) {
      for (const bias of [LEAST_UPPER_BOUND, GREATEST_LOWER_BOUND]) {
        const generated = generatedPositionFor(trace, { source: sourceName, ...original, bias });
        if (generated.line === null) continue;
        const roundTrip = originalPositionFor(trace, generated);
        if (roundTrip.line === original.line && roundTrip.column === original.column
          && sourceNames.includes(roundTrip.source)) {
          match = { original, generated, roundTrip };
          break;
        }
      }
      if (match) break;
    }
  }
  const generatedStart = match ? generatedByteOffset(bundle.source, match.generated.line, match.generated.column) : null;
  const generatedEnd = generatedStart === null ? null : Math.min(bundle.body.length, generatedStart + 16);
  const generatedSnippet = generatedStart === null ? null : bundle.body.subarray(generatedStart, generatedEnd);
  const provenance = {
    ...evidence.provenance,
    originalEvidenceSha256: evidence.sha256,
    originalPosition: match?.original ?? null,
    generatedPosition: match?.generated ?? null,
    roundTripPosition: match?.roundTrip ?? null,
    generatedByteStart: generatedStart,
    generatedByteEnd: generatedEnd,
    generatedSnippetSha256: generatedSnippet ? sha256(generatedSnippet) : null,
    generatedAnchorValid: Boolean(generatedSnippet) && sha256(bundle.body) === evidence.provenance.bundleSha256
      && mapDigest === evidence.provenance.mapSha256,
    roundTripExact: Boolean(match),
  };
  const provedEvidence = [{ ...evidence, provenance }];
  const destinationProof = operation.destinationProof?.status === 'proved'
    ? createDestinationProof({
        kind: operation.destinationProof.kind,
        transport: operation.destinationProof.transport,
        urlTemplate: operation.urlTemplate,
        evidence: provedEvidence,
        sourceClass: operation.destinationProof.sourceClass,
      })
    : operation.destinationProof;
  return {
    ...operation,
    evidence: provedEvidence,
    destinationProof,
    proofValid: provenance.generatedAnchorValid && provenance.roundTripExact,
  };
}

function operationKey(operation) {
  const identity = [
    operation.protocol,
    operation.method,
    operation.operationName ?? null,
    operation.urlTemplate,
    operation.functionHint,
  ];
  if (operation.ambientSessionTransportProof) {
    identity.push(operation.ambientSessionTransportProof.transportSemanticsSha256);
  }
  if (operation.fetchContract) identity.push(sha256(canonicalJson(operation.fetchContract)));
  return JSON.stringify(identity);
}

function materializeUrl(operation, typedArguments, responseBindings = {}) {
  if (!operation.urlTemplate) return null;
  const bindings = { ...typedArguments, ...responseBindings };
  if (Array.isArray(operation.urlBindings) && operation.urlBindings.length > 0) {
    try {
      return materializeApplicationUrl({
        urlTemplate: operation.urlTemplate,
        urlBindings: operation.urlBindings,
        arguments: bindings,
      });
    } catch {
      return null;
    }
  }
  const placeholders = unique([...operation.urlTemplate.matchAll(/\{([^}]+)\}/gu)].map(match => match[1]));
  const unbound = placeholders.filter(name => !Object.hasOwn(bindings, name));
  const availableArguments = Object.entries(typedArguments).filter(([name]) => !placeholders.includes(name));
  if (unbound.length === 1 && availableArguments.length === 1 && !Object.hasOwn(responseBindings, unbound[0])) {
    bindings[unbound[0]] = availableArguments[0][1];
  }
  let unresolved = false;
  const value = operation.urlTemplate.replace(/\{([^}]+)\}/gu, (_match, name) => {
    if (!Object.hasOwn(bindings, name)) {
      unresolved = true;
      return `{${name}}`;
    }
    return encodeURIComponent(String(bindings[name]));
  });
  return unresolved ? null : value;
}

function readExecutionReadiness(operations, transitions, typedArguments) {
  const responseBindings = {};
  const steps = operations.map((operation, index) => {
    const transitionIntoStep = transitions.find(item => item.toStep === index);
    if (transitionIntoStep) responseBindings[transitionIntoStep.bindingName] = 'uwc-observed-scalar';
    const requestUrl = materializeUrl(operation, typedArguments, responseBindings);
    const reasons = [];
    if (operation.method !== 'GET') reasons.push('method_not_get');
    if (!operation.urlTemplate) reasons.push('url_template_missing');
    else if (!requestUrl) reasons.push('inputs_unresolved');
    if (operation.response?.sourceOutputProjection?.schema === 'apc-source-output-projection.v2'
      && operation.response.sourceOutputSelection?.status !== 'selected') reasons.push('output_selection_unresolved');
    if (operation.interactionRequestFlow
      && (operation.response?.interactionOutputPlan?.schema !== 'apc-application-interaction-output-plan.v1'
        || operation.response?.interactionOutputSelection?.status !== 'selected')) {
      reasons.push('interaction_output_selection_unresolved');
    }
    if (operation.pageDataReadFlow
      && (!['apc-application-page-data-output-plan.v1', 'apc-application-page-data-output-plan.v2', 'apc-application-page-data-output-plan.v3']
        .includes(operation.response?.pageDataOutputPlan?.schema)
        || operation.response?.pageDataOutputSelection?.status !== 'selected')) {
      reasons.push('page_data_output_selection_unresolved');
    }
    if (operation.method === 'GET') {
      try { lowerReadRequestHeaders(operation); }
      catch { reasons.push('read_request_headers_unproved'); }
    }
    return { index, operationId: operation.id, ready: reasons.length === 0, reasons };
  });
  return { ready: steps.length > 0 && steps.every(step => step.ready), steps };
}

async function acquireArtifacts(entry, client, intent, requestedEntryLocatorExposure, stealthClient = null, operationScope = false) {
  let entryAcquisition;
  let challengeMeasured = false;
  try {
    entryAcquisition = { ...await client.get(entry.href, {
      locatorExposure: requestedEntryLocatorExposure,
    }), requestedUrl: entry.href };
    challengeMeasured = isApplicationMitigationChallenge(entryAcquisition.headers);
  } catch (error) {
    if (stealthClient !== null && error instanceof ApplicationCompilerError
      && error.code === 'app_entry_challenge_recovery_unavailable') {
      challengeMeasured = true;
      entryAcquisition = null;
    } else {
      throw error;
    }
  }
  // Anonymous challenge recovery (2026-09-20): a measured cf-mitigated
  // challenge is a transport measurement, not an application verdict. When
  // the caller supplies the stealth Browser Kernel public client, retry the
  // entry acquisition exactly once through it. The stealth lane executes the
  // page JavaScript in an isolated fresh context and returns the real
  // document. Exactly one recovery per compilation; a second challenge is
  // returned as an honest structured refusal.
  if (challengeMeasured && stealthClient !== null) {
    entryAcquisition = { ...await stealthClient.get(entry.href, {
      locatorExposure: requestedEntryLocatorExposure,
    }), requestedUrl: entry.href };
    challengeMeasured = isApplicationMitigationChallenge(entryAcquisition.headers);
  }
  if (entryAcquisition.status !== 200 || challengeMeasured) {
    // Preserve bounded structural evidence before failing. In particular, an
    // access refusal is not evidence that the application's HTML/JS failed to
    // compile. Do not leak response text, headers, cookies or private locators
    // into the calling agent's diagnostic, and do not retry an access decision.
    const status = entryAcquisition.status;
    const accessRefused = status === 401 || status === 403;
    const bytes = Buffer.isBuffer(entryAcquisition.body) ? entryAcquisition.body : null;
    const mediaType = String(entryAcquisition.headers?.['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase();
    const diagnostic = Object.freeze({
      schema: 'apc-application-entry-failure.v1', stage: 'entry_acquisition',
      status: Number.isInteger(status) && status >= 100 && status <= 599 ? status : null,
      disposition: challengeMeasured ? 'challenge' : status === 401 ? 'authentication_required' : status === 403 ? 'access_refused' : 'unsupported_status',
      entryUrlSha256: sha256(entry.href),
      finalUrlSha256: typeof entryAcquisition.finalUrl === 'string' ? sha256(entryAcquisition.finalUrl) : null,
      mediaType: /^[a-z0-9!#$&^_.+-]{1,64}\/[a-z0-9!#$&^_.+-]{1,64}$/u.test(mediaType) ? mediaType : null,
      bodySha256: bytes === null ? null : sha256(bytes), decodedBytes: bytes?.length ?? null,
      credentialAccess: entryAcquisition.credentialAccess === true,
      automaticRetry: false, applicationCompilationStarted: false,
      ...(challengeMeasured ? APPLICATION_CHALLENGE_RECOVERY : {}),
    });
    throw new ApplicationCompilerError(challengeMeasured ? 'app_entry_challenge_recovery_unavailable'
      : accessRefused ? 'app_entry_access_refused' : 'app_entry_status_unsupported',
    challengeMeasured ? 'entry is challenge content; application recovery is required but unavailable'
      : `entry returned HTTP ${status}`, diagnostic);
  }
  const contentType = entryAcquisition.headers['content-type']?.toLowerCase() ?? '';
  const htmlEntry = contentType.includes('html');
  const scriptEntry = !htmlEntry && (SCRIPT_CONTENT.test(contentType) || SCRIPT_REFERENCE.test(entryAcquisition.finalUrl));
  if (!htmlEntry && !scriptEntry) {
    throw new ApplicationCompilerError('app_entry_content_type_invalid', 'entry response is neither HTML nor JavaScript');
  }
  const queue = [];
  const seen = new Set();
  const artifacts = [];
  const failures = [];
  const staticClosures = [];
  let queueSequence = 0;
  let frontierDropped = 0;
  let requestCrossOriginExcluded = 0;
  let requestScriptsClosed = true;
  const requestScriptKinds = new Map();
  const intentTokens = new Set(words(intent).filter(token => token.length > 2));
  const priority = edgeKind => edgeKind === 'entry-script' || edgeKind === 'html-script'
    ? 0
    : edgeKind === 'federation-active-remote-entry'
      ? 1
      : edgeKind === 'federation-exposed-chunk'
        ? 2
        : edgeKind === 'module-import' || edgeKind === 'webpack-demanded-chunk'
          ? 3
          : edgeKind === 'html-inline-script'
            ? 4
            : 5;
  const enqueue = reference => {
    // Excluded origins leave the set open; they never consume an acquisition slot.
    if (operationScope && new URL(reference.url).origin !== entry.origin) {
      requestCrossOriginExcluded += 1;
      frontierDropped += 1;
      return;
    }
    if (operationScope && reference.scriptKind) {
      const previousKind = requestScriptKinds.get(reference.url);
      if (previousKind && previousKind !== reference.scriptKind) requestScriptsClosed = false;
      requestScriptKinds.set(reference.url, reference.scriptKind);
    }
    if (seen.has(reference.url)) return;
    const existing = queue.find(item => item.url === reference.url);
    const candidate = {
      ...reference,
      queuePriority: priority(reference.edgeKind),
      semanticPriority: reference.edgeKind === 'module-import'
        ? -new Set(words(new URL(reference.url).pathname)
          .filter(token => intentTokens.has(token))).size
        : 0,
      queueSequence: existing?.queueSequence ?? queueSequence++,
    };
    if (existing) {
      if (candidate.queuePriority >= existing.queuePriority) return;
      queue.splice(queue.indexOf(existing), 1, candidate);
    } else {
      queue.push(candidate);
    }
    queue.sort((left, right) => left.queuePriority - right.queuePriority
      || left.semanticPriority - right.semanticPriority
      || left.queueSequence - right.queueSequence
      || left.url.localeCompare(right.url));
    if (queue.length > MAX_ARTIFACT_FRONTIER) {
      queue.pop();
      frontierDropped += 1;
    }
  };
  const entryLocatorExposure = normalizedAcquisitionLocatorExposure(
    entryAcquisition,
    requestedEntryLocatorExposure,
    'application entry',
  );
  const entryBodyExposure = normalizedAcquisitionBodyExposure(
    entryAcquisition,
    entryLocatorExposure,
    'application entry',
  );
  const requestEntry = operationScope ? requestEntryScriptContext({ entry: entryAcquisition, htmlEntry }) : null;
  requestScriptsClosed = requestEntry?.closed ?? true;
  const entryReferences = requestEntry ? requestEntry.references.map(reference => ({ ...reference, locatorExposure: entryBodyExposure })) : htmlEntry
    ? scriptReferences(entryAcquisition.body.toString('utf8'), entryAcquisition.finalUrl)
      .map(reference => ({ ...reference, locatorExposure: entryBodyExposure }))
    : [{
        url: entryAcquisition.finalUrl,
        edgeKind: 'entry-script',
        acquisition: entryAcquisition,
        locatorExposure: entryLocatorExposure,
      }];
  for (const reference of entryReferences) {
    enqueue(reference);
  }
  const entryFederationClosure = htmlEntry
    ? discoverModuleFederationEntryReferences({
        references: entryReferences,
        entryUrl: entryAcquisition.finalUrl,
        entrySha256: entryAcquisition.bodySha256,
      })
    : {
        schema: 'apc-static-federation-entry-closure.v1',
        status: 'not_applicable',
        references: [],
      };
  if (entryFederationClosure.status !== 'not_applicable') staticClosures.push(entryFederationClosure);
  for (const reference of entryFederationClosure.references) {
    enqueue({ ...reference, locatorExposure: entryBodyExposure });
  }
  let totalBytes = 0;
  let credentialAccess = entryAcquisition.credentialAccess === true;
  // REQUEST33: choose from the bounded frontier before any script acquisition. Keep
  // both shared head scripts and late view scripts without raising the I/O budget.
  const pruneRequestFrontier = remaining => {
    if (!operationScope) return;
    const eligible = queue.filter(reference => reference.edgeKind !== 'html-inline-script'
      && new URL(reference.url).origin === entry.origin);
    const head = Math.ceil(remaining / 2);
    const tail = remaining - head;
    const kept = eligible.length <= remaining ? eligible
      : [...eligible.slice(0, head), ...(tail ? eligible.slice(-tail) : [])];
    frontierDropped += queue.length - kept.length;
    queue.splice(0, queue.length, ...kept);
  };
  let acquisitionAttempts = 0;
  pruneRequestFrontier(MAX_ARTIFACTS);
  while (queue.length > 0 && artifacts.length < MAX_ARTIFACTS
    && (!operationScope || acquisitionAttempts < MAX_ARTIFACTS)) {
    const reference = queue.shift();
    if (seen.has(reference.url)) continue;
    seen.add(reference.url);
    // An inline script of a private page is private and has no public address: it never enters the signed set.
    if (operationScope && reference.edgeKind === 'html-inline-script') continue;
    try {
      let acquired;
      acquisitionAttempts += 1;
      if (reference.acquisition) {
        acquired = reference.acquisition;
      } else if (reference.body) {
        acquired = {
          status: 200,
          finalUrl: reference.url,
          requestCount: 0,
          headers: { 'content-type': 'application/javascript; source=inline' },
          body: reference.body,
          bodySha256: sha256(reference.body),
          compressedBytes: 0,
          decodedBytes: reference.body.length,
          credentialAccess: reference.locatorExposure === 'session_private',
          locatorExposure: reference.locatorExposure ?? 'session_private',
          bodyExposure: reference.locatorExposure ?? 'session_private',
        };
      } else {
        acquired = await client.get(reference.url, {
          locatorExposure: reference.locatorExposure ?? 'session_private',
          requestKind: 'script', referrer: entryAcquisition.finalUrl,
        });
      }
      const locatorExposure = normalizedAcquisitionLocatorExposure(
        acquired,
        reference.locatorExposure ?? 'session_private',
        'application artifact',
      );
      const bodyExposure = normalizedAcquisitionBodyExposure(
        acquired,
        locatorExposure,
        'application artifact',
      );
      credentialAccess ||= acquired.credentialAccess === true;
      if (acquired.status !== 200) {
        failures.push({ url: reference.url, edgeKind: reference.edgeKind, reasonCode: 'artifact_status_unsupported', status: acquired.status });
        continue;
      }
      const artifactContentType = acquired.headers['content-type'] ?? '';
      if (artifactContentType && !SCRIPT_CONTENT.test(artifactContentType) && !/\.m?js(?:$|[?#])/iu.test(acquired.finalUrl)) {
        failures.push({ url: reference.url, edgeKind: reference.edgeKind, reasonCode: 'artifact_content_type_invalid', status: acquired.status });
        continue;
      }
      if (operationScope && totalBytes + acquired.decodedBytes > MAX_TOTAL_ARTIFACT_BYTES) {
        failures.push({ url: reference.url, edgeKind: reference.edgeKind, reasonCode: 'artifact_budget_exceeded', status: acquired.status });
        continue;
      }
      totalBytes += acquired.decodedBytes;
      if (totalBytes > MAX_TOTAL_ARTIFACT_BYTES) throw new ApplicationCompilerError('app_artifact_budget_exceeded', 'artifact graph exceeded its aggregate decoded-byte budget');
      const source = acquired.body.toString('utf8');
      const artifact = {
        index: artifacts.length,
        url: acquired.finalUrl,
        edgeKind: reference.edgeKind,
        ...(operationScope ? { scriptKind: reference.scriptKind ?? 'classic' } : {}),
        contentType: artifactContentType,
        body: acquired.body,
        source,
        bodySha256: acquired.bodySha256,
        decodedBytes: acquired.decodedBytes,
        requestCount: acquired.requestCount,
        locatorExposure,
        bodyExposure,
        publisherStorage: {
          noStore: /(?:^|,)\s*no-store\s*(?:,|$)/iu.test(
            acquired.headers['cache-control'] ?? '',
          ),
          varyStar: (acquired.headers.vary ?? '').split(',')
            .some(value => value.trim() === '*'),
          credentialAccess: acquired.credentialAccess === true,
        },
        sourceMap: sourceMapReference(source, acquired.finalUrl),
      };
      artifacts.push(artifact);
      const requestImports = operationScope ? requestImportedScriptReferences(source, acquired.finalUrl, requestEntry) : null;
      if (requestImports?.closed === false) requestScriptsClosed = false;
      if (requestImports?.baseStable === false) requestEntry.documentBase.readable = false;
      for (const imported of requestImports?.references ?? importedScriptReferences(source, acquired.finalUrl)) {
        enqueue({ ...imported, locatorExposure: bodyExposure });
      }
      const staticClosure = discoverWebpackFederationArtifacts({
        source,
        artifactUrl: acquired.finalUrl,
        bodySha256: acquired.bodySha256,
      });
      if (staticClosure.status !== 'not_applicable') staticClosures.push(staticClosure);
      for (const discovered of staticClosure.references) {
        enqueue({ ...discovered, locatorExposure: bodyExposure });
      }
      if (acquisitionAttempts < MAX_ARTIFACTS) pruneRequestFrontier(MAX_ARTIFACTS - acquisitionAttempts);
    } catch (error) {
      if (error instanceof ApplicationCompilerError) throw error;
      // The locator stays refused. On the operation route the artifact goes unread, not the application.
      if (operationScope && error?.code === 'application_session_private_locator_cross_origin_refused') {
        failures.push({ url: reference.url, edgeKind: reference.edgeKind, reasonCode: error.code, status: null });
        continue;
      }
      if (error?.code === 'application_session_private_locator_cross_origin_refused'
        || error?.code === 'application_session_locator_provenance_unknown'
        || error?.code === 'application_session_capability_url_refused'
          && reference.locatorExposure === 'session_private') {
        throw new ApplicationCompilerError(
          'app_authority_provenance_unclosed',
          'application artifact authority provenance is not closed',
        );
      }
      failures.push({ url: reference.url, edgeKind: reference.edgeKind, reasonCode: error.code ?? 'artifact_acquisition_failed', status: null });
    }
  }
  if (artifacts.length === 0 && !htmlEntry) throw new ApplicationCompilerError('app_artifact_graph_empty', 'entry exposed no acquirable JavaScript artifacts');
  return {
    entry: entryAcquisition,
    ...(operationScope ? { requestScriptsClosed, requestCrossOriginExcluded,
      // APC_REQUEST_OPEN_ARTIFACTS=off is the rollback: an unacquired cross-origin script refuses the set again.
      requestInferenceAllowed: requestScriptsClosed && queue.length === 0
        && frontierDropped === requestCrossOriginExcluded && failures.length === 0
        && (requestCrossOriginExcluded === 0 || process.env.APC_REQUEST_OPEN_ARTIFACTS !== 'off'),
      documentBase: requestEntry.documentBase } : {}),
    artifacts,
    failures,
    totalBytes,
    truncated: queue.length > 0 || frontierDropped > 0,
    credentialAccess,
    authorityProvenance: {
      schema: 'apc-application-authority-provenance.v1',
      entryBodyExposure,
      sessionPrivateArtifactCount: artifacts
        .filter(artifact => artifact.bodyExposure === 'session_private').length,
      publicStaticArtifactCount: artifacts
        .filter(artifact => artifact.bodyExposure === 'public_static').length,
      status: entryBodyExposure === 'session_private'
        || artifacts.some(artifact => artifact.bodyExposure === 'session_private')
        ? 'session_private_unclosed' : 'public_static_closed',
      reusableProtocolAuthority: entryBodyExposure !== 'session_private'
        && artifacts.every(artifact => artifact.bodyExposure === 'public_static'),
    },
    staticClosures,
    frontierDropped,
  };
}

function clientFlowForgeStorageDisposition(graph) {
  const entryNoStore = /(?:^|,)\s*no-store\s*(?:,|$)/iu.test(
    graph.entry.headers['cache-control'] ?? '',
  );
  const entryVaryStar = (graph.entry.headers.vary ?? '').split(',')
    .some(value => value.trim() === '*');
  const credentialAccess = graph.credentialAccess === true
    || graph.entry.credentialAccess === true
    || graph.artifacts.some(artifact => artifact.publisherStorage?.credentialAccess === true);
  const publisherNoStore = entryNoStore
    || graph.artifacts.some(artifact => artifact.publisherStorage?.noStore === true);
  const publisherVaryStar = entryVaryStar
    || graph.artifacts.some(artifact => artifact.publisherStorage?.varyStar === true);
  const reasonCode = credentialAccess
    ? 'credential_access_transcript_private'
    : publisherNoStore
      ? 'response_no_store'
      : publisherVaryStar
        ? 'response_vary_star'
        : null;
  return {
    schema: 'apc-client-flow-forge-storage-disposition.v1',
    sourceClass: 'public_cold_application_compiler',
    storageAllowed: reasonCode === null,
    reasonCode,
    credentialAccess,
    publisherNoStore,
    publisherVaryStar,
  };
}

async function liftSourceMaps(artifacts, client, runtimeBaseUrl, argumentNames, sourceFormalArguments = false) {
  const operations = [];
  const maps = [];
  const failures = [];
  const rejectedClaims = [];
  const dedupe = new Set();
  let totalMapBytes = 0;
  let liftedSourceBytes = 0;
  let liftedSources = 0;
  let rejectedOperations = 0;
  let credentialAccess = false;
  for (const bundle of artifacts.filter(artifact => artifact.sourceMap).slice(0, MAX_MAPS)) {
    const reference = bundle.sourceMap;
    try {
      let raw;
      let mapBodyExposure = bundle.bodyExposure ?? 'session_private';
      if (reference.kind === 'inline') {
        raw = decodeInlineMap(reference.value);
      } else {
        const acquired = await client.get(reference.url, {
          locatorExposure: bundle.bodyExposure ?? 'session_private',
          requestKind: 'asset', referrer: bundle.url,
        });
        credentialAccess ||= acquired.credentialAccess === true;
        mapBodyExposure = normalizedAcquisitionBodyExposure(
          acquired,
          bundle.bodyExposure ?? 'session_private',
          'application source map',
        );
        raw = acquired.body;
      }
      totalMapBytes += raw.length;
      if (totalMapBytes > MAX_TOTAL_MAP_BYTES) throw new ApplicationCompilerError('app_source_map_budget_exceeded', 'source maps exceeded their aggregate decoded-byte budget');
      let decoded;
      try {
        decoded = JSON.parse(raw.toString('utf8'));
      } catch {
        failures.push({ bundleUrl: bundle.url, mapUrl: reference.url, reasonCode: 'source_map_json_invalid' });
        continue;
      }
      if (!Array.isArray(decoded.sources) || !Array.isArray(decoded.sourcesContent)) {
        failures.push({ bundleUrl: bundle.url, mapUrl: reference.url, reasonCode: 'source_map_sources_content_missing' });
        continue;
      }
      const mapDigest = sha256(raw);
      const trace = new TraceMap(decoded, reference.url);
      let relevantSources = 0;
      let accepted = 0;
      let rejected = 0;
      for (let index = 0; index < decoded.sources.length; index += 1) {
        const source = decoded.sourcesContent[index];
        if (typeof source !== 'string' || !RELEVANT_SOURCE.test(source)) continue;
        const bytes = Buffer.byteLength(source);
        if (bytes > MAX_SOURCE_BYTES || liftedSources >= MAX_LIFTED_SOURCES || liftedSourceBytes + bytes > MAX_LIFTED_SOURCE_BYTES) continue;
        const sourceKey = `${decoded.sources[index]}\0${sha256(source)}`;
        if (dedupe.has(sourceKey)) continue;
        dedupe.add(sourceKey);
        relevantSources += 1;
        liftedSources += 1;
        liftedSourceBytes += bytes;
        const provenance = {
          mode: 'source-map',
          bundleUrl: bundle.url,
          bundleSha256: bundle.bodySha256,
          mapUrl: reference.url,
          mapSha256: mapDigest,
          originalSource: decoded.sources[index],
          resolvedSource: trace.resolvedSources[index],
          sourceIndex: index,
          embeddedSourceSha256: sha256(source),
          bodyExposure: mapBodyExposure,
        };
        const extracted = extractOperations({
          source,
          sourceUrl: trace.resolvedSources[index] ?? decoded.sources[index],
          runtimeBaseUrl,
          representation: 'source-map',
          provenance,
          argumentNames,
          sourceFormalArguments,
        });
        if (extracted.parseError) failures.push({
          bundleUrl: bundle.url, mapUrl: reference.url,
          sourceUrl: trace.resolvedSources[index] ?? decoded.sources[index],
          reasonCode: extracted.parseReasonCode ?? 'artifact_parse_unsupported',
          message: extracted.parseError,
        });
        for (const operation of extracted.operations) {
          const proved = proveMappedOperation(
            operation,
            source,
            unique([decoded.sources[index], trace.resolvedSources[index]]),
            trace,
            bundle,
            mapDigest,
          );
          if (proved.proofValid) {
            operations.push({ ...proved, authorityExposure: mapBodyExposure });
            accepted += 1;
          } else {
            rejectedClaims.push({ ...proved, authorityExposure: mapBodyExposure });
            rejected += 1;
            rejectedOperations += 1;
          }
        }
      }
      maps.push({
        bundleUrl: bundle.url,
        mapUrl: reference.url,
        mapSha256: mapDigest,
        decodedBytes: raw.length,
        sourceCount: decoded.sources.length,
        relevantSources,
        acceptedOperations: accepted,
        rejectedOperations: rejected,
        bodyExposure: mapBodyExposure,
      });
    } catch (error) {
      if (error instanceof ApplicationCompilerError && error.code === 'app_source_map_budget_exceeded') throw error;
      if (error?.code === 'application_session_private_locator_cross_origin_refused'
        || error?.code === 'application_session_capability_url_refused'
          && bundle.bodyExposure === 'session_private') {
        throw new ApplicationCompilerError(
          'app_authority_provenance_unclosed',
          'application source-map authority provenance is not closed',
        );
      }
      failures.push({ bundleUrl: bundle.url, mapUrl: reference.url, reasonCode: error.code ?? 'source_map_acquisition_failed' });
    }
  }
  return {
    operations,
    rejectedClaims,
    maps,
    failures,
    totalMapBytes,
    liftedSources,
    liftedSourceBytes,
    rejectedOperations,
    credentialAccess,
  };
}

export function compileApplicationArtifactFact({ artifact, runtimeBaseUrl, argumentNames = [], sourceFormalArguments = false } = {}) {
  if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
    || !/^[a-f0-9]{64}$/u.test(artifact.bodySha256 ?? '')
    || typeof runtimeBaseUrl !== 'string' || !Array.isArray(argumentNames)
    || argumentNames.some(name => typeof name !== 'string')
    || typeof sourceFormalArguments !== 'boolean') {
    throw new ApplicationCompilerError(
      'app_artifact_fact_input_invalid',
      'artifact fact compilation requires exact current artifact bytes and context',
    );
  }
  const normalizedArgumentNames = sourceFormalArguments ? [] : unique(argumentNames);
  const moduleImports = importedScriptReferences(artifact.source, artifact.url);
  const mapReference = artifact.sourceMap ?? sourceMapReference(artifact.source, artifact.url);
  const publisherEndpointTable = discoverPublisherEndpointTable({
    source: artifact.source,
    artifactUrl: artifact.url,
    bodySha256: artifact.bodySha256,
  });
  const publisherSdkTransport = discoverPublisherSdkTransport({
    source: artifact.source,
    artifactUrl: artifact.url,
    bodySha256: artifact.bodySha256,
  });
  const applicable = RELEVANT_SOURCE.test(artifact.source)
    || publisherEndpointTable.endpoints.length > 0;
  let operations = [];
  let parseFailures = [];
  let astNodes = 0;
  if (RELEVANT_SOURCE.test(artifact.source)) {
    const provenance = {
      mode: 'direct',
      bundleUrl: artifact.url,
      bundleSha256: artifact.bodySha256,
      mapUrl: null,
      mapSha256: null,
      generatedAnchorValid: true,
      roundTripExact: null,
    };
    const extracted = extractOperations({
      source: artifact.source,
      sourceUrl: artifact.url,
      runtimeBaseUrl,
      representation: 'bundle',
      provenance,
      argumentNames: normalizedArgumentNames,
      sourceFormalArguments,
    });
    astNodes = extracted.astNodes;
    if (extracted.parseError) {
      parseFailures = [{
        artifactUrl: artifact.url,
        reasonCode: extracted.parseReasonCode ?? 'artifact_parse_unsupported',
        message: extracted.parseError,
      }];
    }
    operations = extracted.operations.map(operation => ({ ...operation, proofValid: true }));
  }
  for (const endpoint of publisherEndpointTable.endpoints) {
    const evidence = [{
      ...endpoint.evidence,
      sourceUrl: endpoint.sourceArtifactUrl,
      representation: 'bundle',
      provenance: {
        mode: 'direct',
        bundleUrl: artifact.url,
        bundleSha256: artifact.bodySha256,
        mapUrl: null,
        mapSha256: null,
        generatedAnchorValid: true,
        roundTripExact: null,
      },
    }];
    if (endpoint.baseUrlOverride) {
      evidence.push({
        ...endpoint.baseUrlOverride.evidence,
        sourceUrl: endpoint.sourceArtifactUrl,
        representation: 'bundle',
        provenance: {
          mode: 'direct',
          bundleUrl: artifact.url,
          bundleSha256: artifact.bodySha256,
          mapUrl: null,
          mapSha256: null,
          generatedAnchorValid: true,
          roundTripExact: null,
        },
      });
    }
    operations.push({
      id: `${sha256(artifact.url).slice(0, 12)}:${endpoint.evidence.byteStart}:publisher-endpoint`,
      protocol: 'http',
      method: endpoint.method,
      effectClass: ['GET', 'HEAD'].includes(endpoint.method) ? 'read' : 'mutation',
      functionHint: `${endpoint.namespace}.${endpoint.operationName}`,
      operationName: endpoint.operationName,
      sourceUrl: artifact.url,
      representation: 'bundle',
      nodeStart: endpoint.evidence.byteStart,
      sourceUrlTemplate: endpoint.pathTemplate,
      clientUrlTemplate: endpoint.pathTemplate,
      urlTemplate: null,
      baseResolution: 'publisher-client-base-unresolved',
      destinationProof: createUnprovedDestination({
        urlTemplate: null,
        sourceClass: 'publisher-endpoint-table',
        reasonCode: 'publisher_client_base_unresolved',
      }),
      urlText: endpoint.pathTemplate,
      urlLiterals: [endpoint.pathTemplate],
      parameterNames: endpoint.parameterNames,
      bodySymbols: [],
      requestTemplate: null,
      response: { decoder: 'unknown', projections: [] },
      semanticTokens: unique(words(`${endpoint.namespace} ${endpoint.operationName} ${endpoint.pathTemplate}`)),
      evidence,
      publisherEndpoint: {
        schema: 'apc-publisher-endpoint-reference.v1',
        namespace: endpoint.namespace,
        operationName: endpoint.operationName,
        pathTemplate: endpoint.pathTemplate,
        baseUrlOverride: endpoint.baseUrlOverride?.url ?? null,
      },
      proofValid: true,
    });
  }
  return JSON.parse(canonicalJson({
    schema: 'apc-application-artifact-fact.v1',
    artifact: {
      url: artifact.url,
      bodySha256: artifact.bodySha256,
    },
    context: {
      runtimeBaseUrl,
      argumentNames: normalizedArgumentNames,
      ...(sourceFormalArguments ? { sourceFormalArguments: true } : {}),
    },
    dependencies: {
      moduleImports,
      sourceMap: mapReference ? {
        kind: mapReference.kind,
        url: mapReference.url,
      } : null,
    },
    direct: {
      applicable,
      operations,
      parseFailures,
      astNodes,
      publisherClientBaseUrls: publisherEndpointTable.baseUrls,
      publisherEndpointRefusals: publisherEndpointTable.refusals,
      publisherRequestMaterializer: publisherSdkTransport.requestMaterializer,
      publisherResponseDecoder: publisherSdkTransport.responseDecoder,
      publisherAuthorizationMaterializer: publisherSdkTransport.authorizationMaterializer,
      publisherIdempotencyMaterializer: publisherSdkTransport.idempotencyMaterializer,
      publisherTransportRefusals: publisherSdkTransport.refusals,
    },
    influence: {
      directExtraction: !applicable && operations.length === 0 && parseFailures.length === 0
        ? 'proved_negative'
        : 'positive_or_unresolved',
      acquisitionTopology: moduleImports.length > 0 ? 'positive' : 'proved_negative',
      sourceMapLifting: mapReference ? 'positive' : 'proved_negative',
      clientFlow: 'not_claimed',
      apiDescriptionDiscovery: 'not_claimed',
      globalReconciliation: 'not_claimed',
      rankingAndTransitions: 'not_claimed',
      responseVerification: 'not_claimed',
      materialization: 'not_claimed',
    },
    authority: false,
    dispatchAuthority: false,
    executionCapability: null,
  }));
}

export function validateApplicationArtifactFact(fact, { artifact, runtimeBaseUrl, argumentNames = [], sourceFormalArguments = false } = {}) {
  let serialized;
  try {
    serialized = canonicalJson(fact, { maxBytes: 8 * 1024 * 1024 });
  } catch {
    throw new ApplicationCompilerError('app_artifact_fact_invalid', 'artifact fact is not bounded canonical data');
  }
  const value = JSON.parse(serialized);
  const expectedNames = sourceFormalArguments ? [] : unique(argumentNames);
  if (value?.schema !== 'apc-application-artifact-fact.v1'
    || value.artifact?.url !== artifact?.url
    || value.artifact?.bodySha256 !== artifact?.bodySha256
    || value.context?.runtimeBaseUrl !== runtimeBaseUrl
    || typeof sourceFormalArguments !== 'boolean'
    || (sourceFormalArguments ? value.context?.sourceFormalArguments !== true
      : Object.hasOwn(value.context ?? {}, 'sourceFormalArguments'))
    || canonicalJson(value.context?.argumentNames) !== canonicalJson(expectedNames)
    || !Array.isArray(value.dependencies?.moduleImports)
    || !value.direct || typeof value.direct.applicable !== 'boolean'
    || !Array.isArray(value.direct.operations) || !Array.isArray(value.direct.parseFailures)
    || !Array.isArray(value.direct.publisherClientBaseUrls)
    || !Array.isArray(value.direct.publisherEndpointRefusals)
    || !Array.isArray(value.direct.publisherTransportRefusals)
    || value.direct.publisherRequestMaterializer !== null
      && value.direct.publisherRequestMaterializer?.schema !== 'apc-publisher-request-materializer-proof.v1'
    || value.direct.publisherResponseDecoder !== null
      && value.direct.publisherResponseDecoder?.schema !== 'apc-publisher-response-decoder-proof.v1'
    || value.direct.publisherAuthorizationMaterializer !== null
      && value.direct.publisherAuthorizationMaterializer?.schema !== 'apc-publisher-authorization-materializer-proof.v1'
    || value.direct.publisherIdempotencyMaterializer !== null
      && value.direct.publisherIdempotencyMaterializer?.schema !== 'apc-publisher-idempotency-materializer-proof.v1'
    || !Number.isInteger(value.direct.astNodes) || value.direct.astNodes < 0
    || value.authority !== false || value.dispatchAuthority !== false
    || value.executionCapability !== null
    || /"(?:authorization|cookie|credential|permit|privateKey)"\s*:/iu.test(serialized)) {
    throw new ApplicationCompilerError('app_artifact_fact_invalid', 'artifact fact identity or boundary is invalid');
  }
  return value;
}

async function directOperations(artifacts, runtimeBaseUrl, argumentNames, artifactFactResolver = null, sourceFormalArguments = false) {
  const operations = [];
  const publisherClientBaseUrls = [];
  const publisherRequestMaterializers = [];
  const publisherResponseDecoders = [];
  const publisherAuthorizationMaterializers = [];
  const publisherIdempotencyMaterializers = [];
  const parseFailures = [];
  let astNodes = 0;
  for (const artifact of artifacts) {
    const compile = () => compileApplicationArtifactFact({ artifact, runtimeBaseUrl, argumentNames, sourceFormalArguments });
    const candidate = artifactFactResolver
      ? await artifactFactResolver({ artifact, runtimeBaseUrl, argumentNames, sourceFormalArguments, compile })
      : compile();
    const fact = validateApplicationArtifactFact(candidate, { artifact, runtimeBaseUrl, argumentNames, sourceFormalArguments });
    astNodes += fact.direct.astNodes;
    parseFailures.push(...fact.direct.parseFailures);
    operations.push(...fact.direct.operations);
    publisherClientBaseUrls.push(...fact.direct.publisherClientBaseUrls);
    if (fact.direct.publisherRequestMaterializer) {
      publisherRequestMaterializers.push({
        ...fact.direct.publisherRequestMaterializer,
        sourceArtifactUrl: fact.artifact.url,
        sourceArtifactSha256: fact.artifact.bodySha256,
      });
    }
    if (fact.direct.publisherResponseDecoder) {
      publisherResponseDecoders.push({
        ...fact.direct.publisherResponseDecoder,
        sourceArtifactUrl: fact.artifact.url,
        sourceArtifactSha256: fact.artifact.bodySha256,
      });
    }
    if (fact.direct.publisherAuthorizationMaterializer) {
      publisherAuthorizationMaterializers.push({
        ...fact.direct.publisherAuthorizationMaterializer,
        sourceArtifactUrl: fact.artifact.url,
        sourceArtifactSha256: fact.artifact.bodySha256,
      });
    }
    if (fact.direct.publisherIdempotencyMaterializer) {
      publisherIdempotencyMaterializers.push({
        ...fact.direct.publisherIdempotencyMaterializer,
        sourceArtifactUrl: fact.artifact.url,
        sourceArtifactSha256: fact.artifact.bodySha256,
      });
    }
  }
  const baseUrls = [...new Map(publisherClientBaseUrls.map(baseUrl => [baseUrl.url, baseUrl])).values()];
  const proofEvidenceDigests = proof => (Array.isArray(proof.evidence)
    ? proof.evidence : [proof.evidence]).map(item => item?.sha256).filter(Boolean).sort();
  const requestMaterializers = [...new Map(publisherRequestMaterializers
    .map(proof => [`${proof.sourceArtifactSha256}:${proofEvidenceDigests(proof).join(':')}`, proof])).values()];
  const responseDecoders = [...new Map(publisherResponseDecoders
    .map(proof => [`${proof.sourceArtifactSha256}:${proof.evidence.map(item => item.sha256).join(':')}`, proof])).values()];
  const authorizationMaterializers = [...new Map(publisherAuthorizationMaterializers
    .map(proof => [`${proof.sourceArtifactSha256}:${proof.evidence.map(item => item.sha256).join(':')}`, proof])).values()];
  const idempotencyMaterializers = [...new Map(publisherIdempotencyMaterializers
    .map(proof => [`${proof.sourceArtifactSha256}:${proof.evidence.map(item => item.sha256).join(':')}`, proof])).values()];
  const requiredMaterializerParts = [
    'body-routing', 'content-type', 'path-expansion', 'payload-encoding', 'query-routing',
  ];
  const completeMaterializers = requestMaterializers.filter(proof => requiredMaterializerParts
    .every(part => proof.closureParts?.includes(part)));
  const routers = requestMaterializers.filter(proof => proof.chainEntry === '_makeRequest'
    && proof.chainTarget === '_request');
  const encoders = requestMaterializers.filter(proof => proof.chainEntry === '_request'
    && proof.chainTarget === 'http_client.makeRequest');
  let requestMaterializerProof = completeMaterializers.length === 1
    ? completeMaterializers[0] : null;
  if (!requestMaterializerProof && routers.length === 1 && encoders.length === 1) {
    const router = routers[0];
    const encoder = encoders[0];
    requestMaterializerProof = {
      schema: 'apc-publisher-request-materializer-proof.v1',
      status: 'structurally_closed',
      pathExpansion: router.pathExpansion,
      baseResolution: encoder.baseResolution,
      queryMaterialization: router.queryMaterialization,
      bodyMaterialization: router.bodyMaterialization,
      bodyEncoding: encoder.bodyEncoding,
      defaultContentType: encoder.defaultContentType,
      mediaTypes: encoder.mediaTypes,
      closureParts: requiredMaterializerParts,
      chainEntry: router.chainEntry,
      chainTarget: encoder.chainTarget,
      evidence: [
        ...proofEvidenceDigests(router).map(digest => ({
          ...((Array.isArray(router.evidence) ? router.evidence : [router.evidence])
            .find(item => item.sha256 === digest)),
          sourceArtifactUrl: router.sourceArtifactUrl,
          sourceArtifactSha256: router.sourceArtifactSha256,
        })),
        ...proofEvidenceDigests(encoder).map(digest => ({
          ...((Array.isArray(encoder.evidence) ? encoder.evidence : [encoder.evidence])
            .find(item => item.sha256 === digest)),
          sourceArtifactUrl: encoder.sourceArtifactUrl,
          sourceArtifactSha256: encoder.sourceArtifactSha256,
        })),
      ].sort((left, right) => left.sourceArtifactUrl.localeCompare(right.sourceArtifactUrl)
        || left.byteStart - right.byteStart),
      targetCodeExecuted: false,
    };
  }
  const normalizedTransportEvidence = proof => {
    const normalize = evidence => ({
      ...evidence,
      sourceUrl: evidence.sourceArtifactUrl ?? proof.sourceArtifactUrl,
      representation: 'bundle',
      provenance: {
        mode: 'direct',
        bundleUrl: evidence.sourceArtifactUrl ?? proof.sourceArtifactUrl,
        bundleSha256: evidence.sourceArtifactSha256 ?? proof.sourceArtifactSha256,
        mapUrl: null,
        mapSha256: null,
        generatedAnchorValid: true,
        roundTripExact: null,
      },
    });
    return Array.isArray(proof.evidence) ? proof.evidence.map(normalize) : [normalize(proof.evidence)];
  };
  const transportProof = requestMaterializerProof && responseDecoders.length === 1
    ? {
        schema: 'apc-publisher-sdk-transport-proof.v1',
        requestMaterializer: requestMaterializerProof,
        responseDecoder: responseDecoders[0],
        authorizationMaterializer: authorizationMaterializers.length === 1
          ? authorizationMaterializers[0] : null,
        idempotencyMaterializer: idempotencyMaterializers.length === 1
          ? idempotencyMaterializers[0] : null,
        evidence: [
          ...normalizedTransportEvidence(requestMaterializerProof),
          ...normalizedTransportEvidence(responseDecoders[0]),
          ...(authorizationMaterializers.length === 1
            ? normalizedTransportEvidence(authorizationMaterializers[0]) : []),
          ...(idempotencyMaterializers.length === 1
            ? normalizedTransportEvidence(idempotencyMaterializers[0]) : []),
        ],
        targetCodeExecuted: false,
        dispatchAuthority: false,
      }
    : null;
  const closedOperations = operations.map(operation => {
    if (!operation.publisherEndpoint || operation.urlTemplate) return operation;
    const selectedBase = operation.publisherEndpoint.baseUrlOverride
      ? { url: operation.publisherEndpoint.baseUrlOverride, sourceArtifactUrl: operation.sourceUrl, evidence: null }
      : baseUrls.length === 1 ? baseUrls[0] : null;
    if (!selectedBase) return transportProof ? { ...operation, publisherTransportProof: transportProof } : operation;
    const urlTemplate = normalizeTemplate(operation.publisherEndpoint.pathTemplate, `${selectedBase.url}/`);
    if (!urlTemplate) return operation;
    const baseEvidence = selectedBase.evidence ? {
      ...selectedBase.evidence,
      sourceUrl: selectedBase.sourceArtifactUrl,
      representation: 'bundle',
      provenance: {
        mode: 'direct',
        bundleUrl: selectedBase.sourceArtifactUrl,
        bundleSha256: artifacts.find(artifact => artifact.url === selectedBase.sourceArtifactUrl)?.bodySha256 ?? null,
        mapUrl: null,
        mapSha256: null,
        generatedAnchorValid: true,
        roundTripExact: null,
      },
    } : null;
    const evidence = [
      ...operation.evidence,
      ...(baseEvidence ? [baseEvidence] : []),
      ...(transportProof ? transportProof.evidence : []),
    ];
    return {
      ...operation,
      urlTemplate,
      baseResolution: 'publisher-client-default',
      destinationProof: createDestinationProof({
        kind: 'publisher-sdk-endpoint-table',
        transport: 'https-client',
        urlTemplate,
        evidence,
        sourceClass: 'publisher-endpoint-table-with-client-base',
      }),
      evidence,
      publisherTransportProof: transportProof,
    };
  });
  return { operations: closedOperations, parseFailures, astNodes };
}

// Page-data flows depend on the current entry bytes, so they deliberately sit
// outside the reusable artifact-only fact cache. A flow can replace only its
// exact direct network sink; unclosed or unrelated candidates leave every
// existing compiler lane untouched.
function attachCurrentPageDataReadFlows(operations, artifacts, entry) {
  // This cue is current-entry-dependent and is therefore never accepted from
  // reusable artifact facts. A fresh exact flow may derive it below.
  const currentOperations = operations.map(({ sourceRepresentationLexicalCue, ...operation }) => operation);
  const replacements = new Map();
  for (const artifact of artifacts) {
    if (!Buffer.isBuffer(artifact.body)) continue;
    const analysis = compileApplicationPageDataReadFlows({
      source: artifact.body.toString('utf8'), sourceUrl: artifact.url,
      entry: { url: entry.finalUrl, body: entry.body, bodySha256: entry.bodySha256 },
    });
    for (const flow of analysis.flows) {
      const anchor = flow.anchors?.filter(item => item?.role === 'network-call') ?? [];
      if (anchor.length !== 1) continue;
      const matches = currentOperations.filter(operation => {
        if (operation.method !== 'GET' || operation.representation !== 'bundle' || operation.sourceUrl !== flow.source.url
          || operation.nodeStart !== flow.fetchStart || operation.formRequestFlow || operation.interactionRequestFlow) return false;
        if (operation.evidence?.filter(item => item?.role === 'network-call').length !== 1) return false;
        const evidence = operation.evidence?.filter(item => item?.role === 'network-call'
          && item.sourceUrl === flow.source.url && item.provenance?.mode === 'direct'
          && item.provenance?.bundleUrl === flow.source.url && item.provenance?.bundleSha256 === flow.source.bodySha256
          && item.byteStart === anchor[0].byteStart && item.byteEnd === anchor[0].byteEnd && item.sha256 === anchor[0].sha256) ?? [];
        return evidence.length === 1;
      });
      if (matches.length !== 1 || replacements.has(matches[0])) continue;
      const operation = matches[0];
      let bodyAccessPaths = [];
      try {
        bodyAccessPaths = flow.renderedOutputs.flatMap(output => sourceTextExpressionAccessPaths(output.expression));
      } catch { /* Unsupported hint metadata cannot remove an otherwise current overlay. */ }
      // Lexical ranking alone uses segment words. Typed paths remain intact in
      // the source flow/output plan; flattening here never identifies a leaf.
      const sourceRepresentationWords = unique(bodyAccessPaths.flat().flatMap(words));
      const sourceRepresentationLexicalCue = operation.effectClass === 'read'
        && sourceRepresentationWords.length > 0
        ? {
          kind: bodyAccessPaths.some(path => path.length > 1)
            ? 'current_page_data_body_access_paths' : 'current_page_data_body_property_names',
          words: sourceRepresentationWords,
          qualification: 'source_derived_lexical_hint_not_semantic_truth',
        } : null;
      const response = {
        decoder: operation.response?.decoder ?? null,
        projections: operation.response?.projections ?? [],
      };
      replacements.set(operation, {
        ...operation,
        urlTemplate: flow.request.url,
        baseResolution: 'document-url',
        destinationProof: createDestinationProof({
          kind: 'native-fetch', transport: 'browser-fetch', urlTemplate: flow.request.url,
          evidence: operation.evidence, sourceClass: 'application-page-data-current-document-get',
        }),
        parameterNames: [],
        urlBindings: [],
        requestTemplate: JSON.parse(canonicalJson(flow.request.requestTemplate)),
        pageDataReadFlow: flow,
        pageDataReadBaseUrl: flow.document.url,
        pageDataReadDocument: { url: flow.document.url, bodySha256: flow.document.bodySha256 },
        ...(sourceRepresentationLexicalCue ? { sourceRepresentationLexicalCue } : {}),
        response,
      });
    }
  }
  return currentOperations.map(operation => replacements.get(operation) ?? operation);
}

function dedupeOperations(...groups) {
  const result = [];
  const seen = new Set();
  for (const operation of groups.flat()) {
    const key = operationKey(operation);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(operation);
  }
  return result;
}


export async function compileApplication({
  url,
  entryLocatorExposure = 'caller_input',
  intent,
  operationId = null,
  experimentalTaskPlanning = false,
  arguments: typedArguments = {},
  executeRead = false,
  client = null,
  stealthClient = null,
  readEngine = null,
  sessionScopeId = null,
  artifactFactResolver = null,
  clientFlowResolver = null,
  operationCatalogObserver = null,
  operationScope = false,
  stageObserver = null,
  entryArtifactObserver = null,
  apiDescriptionResolution = null,
  inputProposer = null,
  outputProposer = null,
} = {}) {
  if (experimentalTaskPlanning !== false && experimentalTaskPlanning !== true) {
    throw new ApplicationCompilerError('app_task_planning_opt_in_required', 'experimentalTaskPlanning must be an explicit boolean');
  }
  if (!experimentalTaskPlanning && (intent !== undefined || inputProposer !== null || outputProposer !== null)) {
    throw new ApplicationCompilerError('app_task_planning_opt_in_required', 'task language and task proposers require explicit per-call experimentalTaskPlanning: true');
  }
  if (operationId !== null && (typeof operationId !== 'string' || !/^apc-operation:[a-f0-9]{64}$/u.test(operationId))) {
    throw new ApplicationCompilerError('app_operation_id_invalid', 'operationId must be a current discovered operation identifier');
  }
  if (experimentalTaskPlanning && operationId !== null) {
    throw new ApplicationCompilerError('app_operation_mode_conflict', 'explicit operation selection cannot be combined with experimental task planning');
  }
  if (!experimentalTaskPlanning && executeRead && operationId === null) {
    throw new ApplicationCompilerError('app_operation_required', 'execution requires an explicit discovered operationId');
  }
  const entry = validateInput(url, intent, typedArguments, experimentalTaskPlanning);
  // This legacy proof field is a machine binding in core mode, never task text
  // and never input to a task planner. Retain the existing signed proof schema.
  intent = experimentalTaskPlanning ? intent.trim() : (operationId ?? 'apc-discovery');
  typedArguments = { ...typedArguments };
  if (inputProposer !== null && typeof inputProposer !== 'function') {
    throw new ApplicationCompilerError('app_intent_input_proposer_invalid', 'input proposer must be a function');
  }
  if (outputProposer !== null && typeof outputProposer !== 'function') {
    throw new ApplicationCompilerError('app_intent_output_proposer_invalid', 'output proposer must be a function');
  }
  if (!ACQUISITION_EXPOSURES.has(entryLocatorExposure)) {
    throw new ApplicationCompilerError(
      'app_entry_locator_provenance_invalid',
      'application entry locator provenance is invalid',
    );
  }
  if (stageObserver !== null && typeof stageObserver !== 'function') {
    throw new ApplicationCompilerError(
      'app_stage_observer_invalid',
      'compiler stage observer must be a function',
    );
  }
  if (entryArtifactObserver !== null && typeof entryArtifactObserver !== 'function') {
    throw new ApplicationCompilerError('app_entry_observer_invalid', 'entry artifact observer must be a function');
  }
  if (clientFlowResolver !== null && typeof clientFlowResolver !== 'function') {
    throw new ApplicationCompilerError(
      'app_client_flow_resolver_invalid',
      'client-flow resolver must be a function',
    );
  }
  if (operationCatalogObserver !== null && typeof operationCatalogObserver !== 'function') {
    throw new ApplicationCompilerError('app_operation_catalog_observer_invalid',
      'operation catalog observer must be a function');
  }
  const activeClient = client ?? createDefaultApplicationPublicClient();
  // The stealth recovery lane is opt-in per call: a caller supplies the
  // isolated Browser Kernel public client, and challenge recovery uses it
  // for exactly one bounded retry. A non-stealth client value is ignored.
  const activeStealthClient = stealthClient !== null && stealthClient !== undefined
    && isStealthPublicClient(stealthClient) ? stealthClient : null;
  const endAcquisitionSession = typeof activeClient.beginCompilerAcquisitionSession === 'function'
    ? await activeClient.beginCompilerAcquisitionSession()
    : null;
  if (endAcquisitionSession !== null && typeof endAcquisitionSession !== 'function') {
    throw new ApplicationCompilerError(
      'app_acquisition_session_invalid',
      'compiler acquisition session must return a cleanup function or null',
    );
  }
  // The stealth recovery lane runs inside the same single compiler acquisition
  // session; open it only when recovery is armed, and close both together.
  const endStealthAcquisitionSession = activeStealthClient !== null
    && typeof activeStealthClient.beginCompilerAcquisitionSession === 'function'
    ? await activeStealthClient.beginCompilerAcquisitionSession()
    : null;
  if (endStealthAcquisitionSession !== null && typeof endStealthAcquisitionSession !== 'function') {
    await endAcquisitionSession?.();
    throw new ApplicationCompilerError(
      'app_acquisition_session_invalid',
      'compiler acquisition session must return a cleanup function or null',
    );
  }
  try {
  const started = performance.now();
  let stageSequence = 0;
  const stage = (name, task) => {
    const sequence = stageSequence;
    stageSequence += 1;
    return runCompilerStage(stageObserver, name, sequence, task);
  };
  const operationLevel = operationScope === true && activeClient.credentialAccess === true
    && process.env.APC_REQUEST_CALL_SITES !== 'off';
  const graph = await stage('artifact_acquisition', () => acquireArtifacts(
    entry, activeClient, experimentalTaskPlanning ? intent : '', entryLocatorExposure,
    activeStealthClient, operationLevel,
  ));
  const callSites = operationLevel ? await stage('call_site_operations', () => {
    const acquisitionClosure = { closed: graph.requestScriptsClosed && !graph.truncated && graph.failures.length === 0,
      inferenceAllowed: graph.requestInferenceAllowed, reasonCode: 'artifact_set_unclosed' };
    const requestContext = { entryUrl: graph.entry.finalUrl, entryBodySha256: graph.entry.bodySha256,
      documentBaseUrl: graph.documentBase.url, documentBaseReadable: graph.documentBase.readable,
      scriptKinds: graph.artifacts.map(artifact => ({ url: artifact.url, kind: artifact.scriptKind })),
      closed: acquisitionClosure.closed, artifactSet: acquisitionClosure.closed ? 'closed' : 'open' };
    const compiled = compileApplicationCallSiteOperations({ artifacts: graph.artifacts, runtimeBaseUrl: graph.entry.finalUrl,
      acquisitionClosure, documentBase: graph.documentBase, requestContext });
    // Every acquired script remains in the signed set, including siblings without request sites.
    return { ...compiled, acquisitionClosure, requestContext };
  }) : null;
  // In-process, execution-local translation input, never a public planning
  // artifact or model input. Copy bytes so an observer cannot change acquisition.
  if (entryArtifactObserver) await entryArtifactObserver({ url: graph.entry.finalUrl,
    body: Buffer.from(graph.entry.body), bodySha256: graph.entry.bodySha256,
    headers: { ...graph.entry.headers }, bodyExposure: graph.entry.bodyExposure,
    credentialAccess: graph.entry.credentialAccess });
  const sourceFormalArguments = !experimentalTaskPlanning;
  let argumentNames = sourceFormalArguments ? [] : Object.keys(typedArguments).sort();
  const lifted = await stage('source_map_lifting', () => liftSourceMaps(
    graph.artifacts,
    activeClient,
    graph.entry.finalUrl,
    argumentNames,
    sourceFormalArguments,
  ));
  const sessionPrivateSourceMapCount = lifted.maps
    .filter(map => map.bodyExposure === 'session_private').length;
  const publicStaticSourceMapCount = lifted.maps
    .filter(map => map.bodyExposure === 'public_static').length;
  graph.authorityProvenance = {
    ...graph.authorityProvenance,
    sessionPrivateSourceMapCount,
    publicStaticSourceMapCount,
    status: graph.authorityProvenance.status === 'session_private_unclosed'
      || sessionPrivateSourceMapCount > 0
      ? 'session_private_unclosed' : 'public_static_closed',
    reusableProtocolAuthority: graph.authorityProvenance.reusableProtocolAuthority
      && sessionPrivateSourceMapCount === 0,
  };
  if (artifactFactResolver !== null && typeof artifactFactResolver !== 'function') {
    throw new ApplicationCompilerError(
      'app_artifact_fact_resolver_invalid',
      'artifact fact resolver must be a function',
    );
  }
  const direct = await stage('direct_artifact_facts', () => directOperations(
    graph.artifacts,
    graph.entry.finalUrl,
    argumentNames,
    artifactFactResolver,
    sourceFormalArguments,
  ));
  const currentPageDataOperations = await stage('page_data_current_entry_overlay', () => attachCurrentPageDataReadFlows(
    direct.operations,
    graph.artifacts,
    graph.entry,
  ));
  const staticOperations = dedupeOperations(lifted.operations, currentPageDataOperations);
  if (sourceFormalArguments) argumentNames = unique(staticOperations.flatMap(operation => [
    ...(operation.parameterNames ?? []), ...(operation.requestTemplate?.boundArguments ?? []),
  ]));
  const ambientSessionTransport = await stage(
    'ambient_session_transport_reconciliation',
    () => graph.artifacts.length === 0 && staticOperations.length === 0 ? {
      schema: 'apc-application-ambient-session-transport-reconciliation.v1',
      operations: [], mutationScan: null, compiled: [], authority: false,
    } : reconcileApplicationAmbientSessionTransports({
      operations: staticOperations,
      artifacts: graph.artifacts,
      acquisitionClosure: {
        schema: 'apc-application-artifact-acquisition-closure.v1',
        artifactCount: graph.artifacts.length,
        failureCount: graph.failures.length,
        frontierDropped: graph.frontierDropped,
        truncated: graph.truncated,
        closed: graph.truncated === false
          && graph.frontierDropped === 0 && graph.failures.length === 0,
      },
      argumentNames,
      runtimeBaseUrl: graph.entry.finalUrl,
      operationScope: operationLevel,
    }),
  );
  // Scoped client-code mappings supersede proof-bearing records of the same sink.
  const reconciledOperations = callSites?.setRefusal || callSites?.acquisitionClosure.inferenceAllowed === false ? [] : callSites ? mergeCallSiteOperations({ operations: ambientSessionTransport.operations,
    callSites: callSites.operations, refusedSites: callSites.refusedSites, artifacts: graph.artifacts, barriers: ambientSessionTransport.mutationScan?.barriers ?? [] })
    : ambientSessionTransport.operations;
  const clientFlow = await stage('client_flow_reconciliation', async () => {
    const request = {
      operations: reconciledOperations,
      artifacts: graph.artifacts,
      runtimeBaseUrl: graph.entry.finalUrl,
      argumentNames,
      storageDisposition: clientFlowForgeStorageDisposition(graph),
    };
    const compile = () => reconcileClosedClientFlows(request);
    const candidate = clientFlowResolver
      ? await clientFlowResolver({ ...request, compile })
      : compile();
    return validateClosedClientFlowResult(candidate);
  });
  let credentialAccess = activeClient.credentialAccess === true
    || graph.credentialAccess === true
    || lifted.credentialAccess === true;
  const sourceMapConflicts = await stage('source_map_conflict_precheck', () => detectOperationEvidenceConflicts({
    trustedOperations: clientFlow.operations,
    candidateOperations: lifted.rejectedClaims,
    candidateClass: 'rejected-source-map',
  }));
  const description = await stage('api_description_discovery', async () => {
    const discovered = await discoverApiDescriptionOperations({
      entry: graph.entry,
      artifacts: graph.artifacts,
      client: activeClient,
      arguments: typedArguments,
      sourceFormalArguments,
    });
    if (apiDescriptionResolution === null) return discovered;
    if (!apiDescriptionResolution || typeof apiDescriptionResolution !== 'object'
      || Array.isArray(apiDescriptionResolution)
      || typeof apiDescriptionResolution.url !== 'string') {
      throw new ApplicationCompilerError(
        'app_api_description_resolution_invalid',
        'explicit API-description resolution requires one URL and pinned selector policy',
      );
    }
    const inventory = await acquireApiDescriptionOperations({
      url: apiDescriptionResolution.url,
      client: activeClient,
      arguments: typedArguments,
      sourceFormalArguments,
      referenceResolution: {
        schema: 'apc-pinned-api-description-resolution.v1',
        rootSha256: apiDescriptionResolution.rootSha256,
        selectors: apiDescriptionResolution.selectors,
      },
    });
    const mergeUnique = (values, key) => [...new Map(values.map(item => [key(item), item])).values()];
    return {
      attempted: true,
      candidates: unique([...discovered.candidates, apiDescriptionResolution.url]),
      observations: mergeUnique([...discovered.observations, {
        url: apiDescriptionResolution.url,
        finalUrl: inventory.source.finalUrl,
        status: 200,
        bodySha256: inventory.source.bodySha256,
        decodedBytes: inventory.source.decodedBytes,
        operationCount: inventory.operations.length,
        reconciliationClaimCount: inventory.claims.length,
        protocolClaimCount: inventory.protocolClaims.length,
        operationRelationshipCount: inventory.operationRelationships.length,
        validator: inventory.source.validator,
        validationMode: inventory.source.validationMode,
        repairDigest: inventory.source.repairDigest,
      }], item => `${item.finalUrl}:${item.bodySha256}`),
      failures: discovered.failures,
      operations: mergeUnique([...discovered.operations, ...inventory.operations], operationKey),
      claims: mergeUnique([...discovered.claims, ...inventory.claims], operationKey),
      protocolClaims: mergeUnique(
        [...discovered.protocolClaims, ...inventory.protocolClaims],
        claim => claim.claimDigest,
      ),
      operationRelationships: mergeUnique(
        [...discovered.operationRelationships, ...inventory.operationRelationships],
        relationship => relationship.relationshipDigest,
      ),
    };
  });
  const contextualSecurityMode = description.operations.length + description.claims.length > 0
    ? credentialAccess ? 'opaque-session' : 'anonymous'
    : null;
  const publisherSdkDestinationReconciliation = await stage(
    'publisher_sdk_destination_reconciliation',
    () => reconcilePublisherSdkDestinations({
      operations: clientFlow.operations,
      protocolClaims: description.protocolClaims,
    }),
  );
  const publisherSdkRequestReconciliation = await stage(
    'publisher_sdk_request_reconciliation',
    () => reconcilePublisherSdkRequests({
      operations: publisherSdkDestinationReconciliation.operations,
      protocolClaims: description.protocolClaims,
      argumentNames,
    }),
  );
  const preliminaryHeaderSecurityReconciliation = await stage(
    'header_security_precheck',
    () => reconcileApplicationHeaderSecurityIntents({
    operations: publisherSdkRequestReconciliation.operations.map(operation => (
      credentialAccess && operation.ambientSessionTransportProof
        ? { ...operation, securityMode: operation.securityMode ?? 'opaque-session' }
        : operation
    )),
    protocolClaims: description.protocolClaims,
    }),
  );
  const contextualArtifactOperations = preliminaryHeaderSecurityReconciliation.operations.map(operation => ({
    ...operation,
    securityMode: operation.securityMode ?? contextualSecurityMode,
  }));
  const descriptionClaimConflicts = await stage('description_conflict_precheck', () => detectOperationEvidenceConflicts({
    trustedOperations: contextualArtifactOperations,
    candidateOperations: description.claims,
    candidateClass: 'non-executable-api-description-claim',
  }));
  const blockedIds = new Set([
    ...sourceMapConflicts,
  ].map(conflict => conflict.operationId));
  const reconciliation = await stage('operation_evidence_reconciliation', () => reconcileOperationEvidence({
    artifactOperations: contextualArtifactOperations.filter(operation => !blockedIds.has(operation.id)),
    descriptionOperations: description.operations,
  }));
  const protocolContractReconciliation = await stage(
    'protocol_contract_reconciliation',
    () => reconcileApplicationProtocolContracts({
    operations: reconciliation.operations,
    protocolClaims: description.protocolClaims,
    }),
  );
  const headerSecurityReconciliation = await stage(
    'header_security_reconciliation',
    () => reconcileApplicationHeaderSecurityIntents({
    operations: protocolContractReconciliation.operations,
    protocolClaims: description.protocolClaims,
    }),
  );
  const responseContractReconciliation = await stage(
    'response_contract_reconciliation',
    () => reconcileApplicationResponseContracts({
    operations: headerSecurityReconciliation.operations,
    protocolClaims: description.protocolClaims,
    }),
  );
  const operations = dedupeOperations(responseContractReconciliation.operations).map((operation) => {
    const document = { url: graph.entry.finalUrl, bodySha256: graph.entry.bodySha256 };
    if (operation.formRequestFlow) return { ...operation, formRequestDocument: document };
    if (!operation.interactionRequestFlow) return operation;
    const interactionPresentation = deriveApplicationInteractionPresentation({
      entry: { url: document.url, body: graph.entry.body, bodySha256: document.bodySha256 },
      flow: operation.interactionRequestFlow,
      sourceUrl: operation.sourceUrl,
    });
    return {
      ...operation,
      interactionRequestDocument: document,
      interactionPresentation,
    };
  });
  // A document read does not assert a JavaScript fetch call or API contract.
  // Its stable catalog handle is not authority; current bytes are signed later.
  let documentReadCompilation = null;
  if (!experimentalTaskPlanning) {
    const candidate = await stage('document_read_compilation', () => compileDocumentReadCandidate({
      entry: graph.entry, client: activeClient,
    }));
    documentReadCompilation = candidate.report;
    if (candidate.operation) operations.push(candidate.operation);
  }
  let finalClientFlow = clientFlow;
  if (operations.some(operation => operation.ambientSessionTransportProof
    && operation.headerSecurityIntent?.intents?.some(
      item => item.kind === 'ambient_session_cookie_transport',
    ))) {
    finalClientFlow = await stage('client_flow_security_refinement', async () => {
      const request = {
        operations,
        artifacts: graph.artifacts,
        runtimeBaseUrl: graph.entry.finalUrl,
        argumentNames,
        storageDisposition: clientFlowForgeStorageDisposition(graph),
        phase: 'post-security-reconciliation',
      };
      const compile = () => reconcileClosedClientFlows(request);
      const candidate = clientFlowResolver
        ? await clientFlowResolver({ ...request, compile })
        : compile();
      return validateClosedClientFlowResult(candidate);
    });
  }
  const clientFlowProofReachedSeed = await stage(
    'client_flow_candidate_seed',
    () => {
      try {
        return {
          schema: 'apc-client-flow-proof-reached-seed-byproduct.v1',
          status: 'candidate_emitted',
          reasonCode: null,
          candidate: compileClientFlowProofReachedSeedCandidate({
            artifacts: graph.artifacts,
            result: finalClientFlow,
          }),
          authority: false,
        };
      } catch (error) {
        if (!(error instanceof TypeError)) throw error;
        return {
          schema: 'apc-client-flow-proof-reached-seed-byproduct.v1',
          status: 'unavailable',
          reasonCode: 'client_flow_seed_evidence_set_unclosed',
          candidate: null,
          authority: false,
        };
      }
    },
  );
  const catalogOperations = operations.map(operation => {
    const compiled = publicApplicationOperation(operation);
    return { ...compiled, operationId: applicationOperationId(compiled), dispatchAuthority: false };
  });
  // Source-owned consumers bind the exact post-reconciliation operations to
  // their separate closed-client-flow proof. This snapshot cannot mutate the
  // catalog, select an operation, or confer dispatch authority.
  if (operationCatalogObserver) await stage('operation_catalog_snapshot', () =>
    operationCatalogObserver({
      operations: JSON.parse(canonicalJson(operations)),
      sourceSeed: clientFlowProofReachedSeed.candidate,
      closedClientFlowResultSha256: sha256(canonicalJson(finalClientFlow, {
        maxBytes: 64 * 1024 * 1024, maxNodes: 2_000_000,
      })),
    }));
  const taskSelection = experimentalTaskPlanning
    ? await import('./experimental/task-planning/application-task-selection.mjs') : null;
  let selection = await stage(
    experimentalTaskPlanning ? 'operation_selection' : 'explicit_operation_selection',
    () => experimentalTaskPlanning
      ? taskSelection.selectOperations(operations, intent, typedArguments, { experimentalTaskPlanning })
      : selectExplicitApplicationOperation(operations, operationId, typedArguments),
  );
  const evidenceConflicts = [
    ...sourceMapConflicts,
    ...preliminaryHeaderSecurityReconciliation.conflicts,
    ...descriptionClaimConflicts,
    ...reconciliation.conflicts,
    ...protocolContractReconciliation.conflicts,
    ...headerSecurityReconciliation.conflicts,
    ...responseContractReconciliation.conflicts,
  ];
  if (!selection.complete && evidenceConflicts.length > 0) {
    selection = {
      ...selection,
      refusals: [
        ...evidenceConflicts.map(conflict => ({
          intent: intent.trim(),
          reasonCode: conflict.reasonCode,
          conflictDigest: conflict.conflictDigest,
          reasonCodes: conflict.reasonCodes,
        })),
        ...selection.refusals,
      ],
    };
  }
  const artifactSetSha256 = sha256(canonicalJson({
    schema: 'apc-artifact-set.v1',
    entry: {
      url: graph.entry.finalUrl,
      bodySha256: graph.entry.bodySha256,
      contentType: graph.entry.headers['content-type'] ?? null,
    },
    artifacts: graph.artifacts
      .map(artifact => ({
        url: artifact.url,
        edgeKind: artifact.edgeKind,
        bodySha256: artifact.bodySha256,
        contentType: artifact.contentType || null,
      }))
      .sort((left, right) => left.url.localeCompare(right.url) || left.edgeKind.localeCompare(right.edgeKind)),
    maps: lifted.maps
      .map(map => ({ bundleUrl: map.bundleUrl, mapUrl: map.mapUrl, mapSha256: map.mapSha256 }))
      .sort((left, right) => left.bundleUrl.localeCompare(right.bundleUrl) || left.mapUrl.localeCompare(right.mapUrl)),
    descriptions: description.observations
      .map(observation => ({
        url: observation.finalUrl,
        bodySha256: observation.bodySha256,
        validator: observation.validator,
        validationMode: observation.validationMode,
        repairDigest: observation.repairDigest,
      }))
      .sort((left, right) => left.url.localeCompare(right.url)),
  }));
  const protocolHypothesisSet = await stage('protocol_hypothesis_compilation', () => compileApplicationProtocolHypothesisSet({
    operations,
    selectedOperationIds: selection.selected.map(operation => operation.id),
    artifactSetSha256,
  }));
  const publisherLifecycleOperationIds = operations
    .filter(operation => operation.destinationProof?.kind === 'publisher-sdk-endpoint-table')
    .map(operation => operation.id);
  const publisherLifecycleHypothesisSet = await stage(
    'publisher_lifecycle_hypothesis_compilation',
    () => compileApplicationProtocolHypothesisSet({
      operations,
      selectedOperationIds: publisherLifecycleOperationIds,
      artifactSetSha256,
    }),
  );
  const publisherSdkLifecycle = await stage(
    'publisher_sdk_lifecycle_synthesis',
    () => compilePublisherSdkLifecycleByproduct({
      hypothesisSet: publisherLifecycleHypothesisSet,
      protocolClaims: description.protocolClaims,
      routeClaims: [...description.operations, ...description.claims],
    }),
  );
  const publisherProtocolDialect = await stage(
    'publisher_protocol_dialect_synthesis',
    () => compilePublisherProtocolDialectByproduct({ operations }),
  );
  const operationRelationshipSet = await stage(
    'operation_relationship_compilation',
    () => compileApplicationOperationRelationshipSet({
    hypothesisSet: protocolHypothesisSet,
    relationships: description.operationRelationships,
    }),
  );
  credentialAccess ||= activeClient.credentialAccess === true;
  let inputBinding = null;
  let outputBindings = [];
  if (experimentalTaskPlanning) {
    const { bindTaskInputsAndOutputs } = await import('./experimental/task-planning/application-task-bindings.mjs');
    ({ inputBinding, outputBindings, typedArguments } = await bindTaskInputsAndOutputs({
      stage, selection, typedArguments, credentialAccess, graph, intent, artifactSetSha256,
      inputProposer, outputProposer, materializeUrl,
    }, { experimentalTaskPlanning }));
  }
  const transitions = [];
  for (let index = 0; experimentalTaskPlanning && index < selection.selected.length - 1; index += 1) {
    const inferred = taskSelection.inferTransition(selection.selected[index], selection.selected[index + 1], typedArguments, { experimentalTaskPlanning });
    if (inferred) transitions.push({ ...inferred, fromStep: index, toStep: index + 1 });
  }
  const destinationOrigins = unique(selection.selected.map(operation => operation.destinationProof?.targetOrigin));
  if (selection.complete && destinationOrigins.length !== 1) {
    selection = {
      ...selection,
      complete: false,
      refusals: [...selection.refusals, {
        intent: intent.trim(),
        reasonCode: 'destination_origin_set_unclosed',
        destinationOrigins,
      }],
    };
  }
  const proposal = selection.complete && selection.selected.length > 0 ? {
    schema: 'uwc-app-capability-proposal.v1',
    selectionMode: experimentalTaskPlanning ? 'experimental-task-planning' : 'explicit-operation',
    ...(experimentalTaskPlanning ? {} : { operationId }),
    capabilityId: `uwc-app:${sha256(JSON.stringify(selection.selected.map(operationKey))).slice(0, 32)}`,
    intent: intent.trim(),
    operations: selection.selected.map(publicApplicationOperation),
    transitions,
    destinationOrigin: destinationOrigins[0],
    executionReadiness: readExecutionReadiness(selection.selected, transitions, typedArguments),
    artifactSetSha256,
    dispatchAuthority: false,
    reusableProtocolAuthority: graph.authorityProvenance.reusableProtocolAuthority,
  } : null;
  // POST source translation is a separate planning product, never a GET/read
  // proposal. Compilation grants no dispatch permission or semantic truth.
  const publicQueryCompilation = experimentalTaskPlanning && !proposal && !credentialAccess
    && graph.authorityProvenance.status === 'public_static_closed'
    ? await stage('application_public_query_planning', async () => (await import('./application-public-query-plan.mjs')).compileApplicationPublicQueryPlan({
        entry: graph.entry, artifacts: graph.artifacts, artifactSetSha256, intent,
        acquisitionClosure: {
          schema: 'apc-application-artifact-acquisition-closure.v1',
          artifactCount: graph.artifacts.length,
          failureCount: graph.failures.length + graph.staticClosures.reduce((sum, item) => sum + item.refusals.length, 0),
          frontierDropped: graph.frontierDropped, truncated: graph.truncated,
          closed: graph.truncated === false && graph.frontierDropped === 0 && graph.failures.length === 0
            && graph.staticClosures.every(item => item.refusals.length === 0),
        },
        inputProposer, outputProposer,
      }, { experimentalTaskPlanning })) : null;
  const publicQueryPlan = publicQueryCompilation?.plan ?? null;
  let execution = null;
  let contractEvidenceValidation = null;
  const executionRefusal = executeRead && !experimentalTaskPlanning && proposal
    && !proposal.executionReadiness.ready ? 'app_operation_read_execution_unproved' : null;
  if (executeRead && !executionRefusal && (experimentalTaskPlanning || selection.complete)) {
    if (!readEngine) {
      throw new ApplicationCompilerError(
        'app_verified_read_engine_required',
        'application reads require the signed one-use permit, journal, verification, and replay engine',
      );
    }
    if (!proposal && experimentalTaskPlanning) throw new ApplicationCompilerError('app_capability_not_compiled', 'no read capability satisfied the current proof obligations');
    const currentSessionBoundProtocolAuthority = credentialAccess
      && graph.entry.credentialAccess === true
      && graph.artifacts.every(artifact => (
        artifact.publisherStorage.credentialAccess === true
      ))
      && typeof sessionScopeId === 'string'
      && sessionScopeId.length >= 16;
    if (!graph.authorityProvenance.reusableProtocolAuthority
      && !currentSessionBoundProtocolAuthority) {
      throw new ApplicationCompilerError(
        'app_authority_provenance_unclosed',
        'read dispatch requires reusable public provenance or one exact current-session private closure',
      );
    }
    if (credentialAccess && activeClient.targetOrigin && proposal.destinationOrigin !== activeClient.targetOrigin) {
      throw new ApplicationCompilerError(
        'app_authenticated_destination_origin_unavailable',
        'authenticated read destination is outside the opaque session origin',
      );
    }
    const executionSessionScopeId = sessionScopeId ?? (credentialAccess ? null : `public:${proposal.destinationOrigin}`);
    if (!executionSessionScopeId) {
      throw new ApplicationCompilerError('app_read_session_scope_required', 'authenticated verified-read execution requires an opaque session scope');
    }
    execution = await stage('verified_read_execution', () => readEngine.execute({
      proposal,
      origin: proposal.destinationOrigin,
      sessionScopeId: executionSessionScopeId,
      arguments: typedArguments,
      client: activeClient,
      sourceArtifacts: [...graph.artifacts, { url: graph.entry.finalUrl,
        body: graph.entry.body, bodySha256: graph.entry.bodySha256, headers: graph.entry.headers,
        requestedUrl: graph.entry.requestedUrl, redirects: graph.entry.redirects }],
    }));
    contractEvidenceValidation = await stage(
      'contract_evidence_live_validation',
      () => validateProvisionalContractRead({ operations: selection.selected, execution }),
    );
  }
  const status = execution
    ? contractEvidenceValidation?.status === 'refused'
      ? 'contract_validation_failed'
      : execution.status
    : executionRefusal ? 'unsupported'
      : !experimentalTaskPlanning && operationId === null ? 'discovered'
      : proposal || publicQueryPlan ? 'compiled' : 'unsupported';
  return {
    schema: 'uwc-app-compilation.v1',
    product: 'Application Protocol Compiler',
    cli: 'apc',
    version: '0.8.0',
    attemptId: randomUUID(),
    status,
    reasonCode: status === 'contract_validation_failed'
      ? contractEvidenceValidation.checks.find(check => !check.pass)?.reasonCode
        ?? 'contract_evidence_live_validation_failed'
      : executionRefusal ?? (status === 'discovered' || proposal || publicQueryPlan ? null
        : selection.refusals[0]?.reasonCode ?? 'app_proof_obligations_unresolved'),
    selectionMode: experimentalTaskPlanning ? 'experimental-task-planning' : 'explicit-operation',
    catalog: { schema: 'apc-application-operation-catalog.v1', operations: catalogOperations,
      artifactSetSha256, dispatchAuthority: false },
    documentReadCompilation,
    acquisition: {
      entry: {
        url: graph.entry.finalUrl,
        status: graph.entry.status,
        bodySha256: graph.entry.bodySha256,
        decodedBytes: graph.entry.decodedBytes,
        requestCount: graph.entry.requestCount,
        locatorExposure: graph.entry.locatorExposure ?? 'unknown',
        bodyExposure: graph.entry.bodyExposure
          ?? graph.authorityProvenance.entryBodyExposure,
      },
      artifacts: graph.artifacts.map(artifact => ({
        index: artifact.index,
        url: artifact.url,
        edgeKind: artifact.edgeKind,
        contentType: artifact.contentType,
        bodySha256: artifact.bodySha256,
        decodedBytes: artifact.decodedBytes,
        sourceMapUrl: artifact.sourceMap?.url ?? null,
        locatorExposure: artifact.locatorExposure,
        bodyExposure: artifact.bodyExposure,
      })),
      failures: graph.failures,
      staticArtifactClosure: {
        schema: 'apc-static-artifact-closure-report.v1',
        frontierLimit: MAX_ARTIFACT_FRONTIER,
        observations: graph.staticClosures,
        discoveredReferenceCount: graph.staticClosures
          .reduce((total, closure) => total + closure.references.length, 0),
        refusalCount: graph.staticClosures
          .reduce((total, closure) => total + closure.refusals.length, 0),
        frontierDropped: graph.frontierDropped,
        targetCodeExecuted: false,
      },
      descriptions: {
        attempted: description.attempted,
        candidates: description.candidates,
        observations: description.observations,
        failures: description.failures,
        protocolClaimCount: description.protocolClaims.length,
        operationRelationshipCount: description.operationRelationships.length,
      },
      evidenceReconciliation: {
        schema: reconciliation.schema,
        corroborated: reconciliation.corroborated,
        quarantined: reconciliation.quarantined,
        conflicts: evidenceConflicts,
        artifactOperationCount: reconciliation.artifactOperationCount,
        descriptionOperationCount: reconciliation.descriptionOperationCount,
        executorOperationCount: operations.length,
        publisherRequestContracts: protocolContractReconciliation.corroborated,
        publisherRequestContractPartials: protocolContractReconciliation.partial,
        publisherResponseContracts: responseContractReconciliation.corroborated,
        publisherResponseContractPartials: responseContractReconciliation.partial,
        headerSecurityIntents: headerSecurityReconciliation.compiled,
        headerSecurityIntentPartials: headerSecurityReconciliation.partial,
      },
      totalArtifactBytes: graph.totalBytes,
      truncated: graph.truncated,
      artifactSetSha256,
      authorityProvenance: graph.authorityProvenance,
    },
    lifting: {
      mode: lifted.operations.length > 0 ? 'source-map-plus-bundle-fallback' : 'bundle-fallback',
      maps: lifted.maps,
      failures: lifted.failures,
      totalMapBytes: lifted.totalMapBytes,
      liftedSources: lifted.liftedSources,
      liftedSourceBytes: lifted.liftedSourceBytes,
      acceptedMappedOperations: lifted.operations.length,
      rejectedMappedOperations: lifted.rejectedOperations,
      directOperations: direct.operations.length,
      descriptionOperations: description.operations.length,
      descriptionReconciliationClaims: description.claims.length,
      descriptionProtocolClaims: description.protocolClaims.length,
      descriptionOperationRelationships: description.operationRelationships.length,
      corroboratedOperations: reconciliation.corroborated.length,
      publisherRequestContractCount: protocolContractReconciliation.corroborated.length,
      publisherSdkRequestMaterializationCount: publisherSdkRequestReconciliation.reconciled.length,
      publisherSdkDestinationReconciliationCount: publisherSdkDestinationReconciliation.reconciled.length,
      publisherResponseContractCount: responseContractReconciliation.corroborated.length,
      headerSecurityIntentCount: headerSecurityReconciliation.compiled.length,
      ...(callSites ? { callSiteGrammar: { schema: callSites.schema,
        status: 'inferred_from_client_code', artifactSet: callSites.requestContext.artifactSet,
        filterStatus: callSites.acquisitionClosure.inferenceAllowed && !callSites.setRefusal ? 'passed' : 'refused', refusals: callSites.refusals } } : {}),
      ambientSessionTransport: {
        schema: ambientSessionTransport.schema,
        compiled: operationLevel ? [] : ambientSessionTransport.compiled,
        ...(operationLevel ? { status: 'inferred_from_client_code' } : {}),
        mutationScan: ambientSessionTransport.mutationScan,
        authority: false,
      },
      evidenceConflicts: evidenceConflicts.length,
      clientFlow: finalClientFlow.report,
      parseFailures: direct.parseFailures,
    },
    index: {
      operationCount: operations.length,
      destinationProvedCount: operations.filter(operation => operation.destinationProof?.status === 'proved').length,
      destinationUnprovedCount: operations.filter(operation => operation.destinationProof?.status !== 'proved').length,
      ...(operationLevel ? { inferredFromClientCodeCount: operations.filter(operation => operation.clientCall).length } : {}),
      readCount: operations.filter(operation => operation.effectClass === 'read').length,
      mutationCount: operations.filter(operation => operation.effectClass === 'mutation').length,
      rankings: selection.rankings,
      refusals: selection.refusals,
      expectedSteps: selection.expectedSteps,
      protocolHypothesisCount: protocolHypothesisSet.candidates.length,
      closedRequestHypothesisCount: protocolHypothesisSet.candidates
        .filter(candidate => candidate.requestStatus === 'closed').length,
      operationRelationshipCandidateCount: operationRelationshipSet.candidates.length,
    },
    protocolHypothesisSet,
    operationRelationshipSet,
    contractEvidence: {
      schema: 'apc-contract-evidence-report.v1',
      policies: selection.selected.map(compileContractEvidencePolicy),
      liveValidation: contractEvidenceValidation,
      mutationAuthority: false,
      authenticationAuthority: false,
      lifecycleAuthority: false,
    },
    compilerByproducts: {
      clientFlowProofReachedSeed: operationLevel ? { ...clientFlowProofReachedSeed,
        status: 'private_source_retained', candidate: null, reasonCode: 'source_values_private' } : clientFlowProofReachedSeed,
      publisherProtocolDialect,
      publisherSdkLifecycle,
    },
    ...(inputBinding ? { inputBinding } : {}),
    ...(outputBindings.length ? { outputBindings } : {}),
    proposal,
    ...(publicQueryCompilation ? { publicQueryPlan, publicQueryCompilation: {
      status: publicQueryCompilation.status,
      reasonCode: publicQueryCompilation.reasonCode ?? null,
      failures: publicQueryCompilation.failures ?? [],
    } } : {}),
    execution,
    credentialAccess: credentialAccess || execution?.credentialAccess === true,
    authorityProvenance: graph.authorityProvenance,
    reusableProtocolAuthority: graph.authorityProvenance.reusableProtocolAuthority,
    browserUsed: false,
    domUsed: false,
    targetCodeExecuted: false,
    mutationAuthority: false,
    durationMs: Number((performance.now() - started).toFixed(3)),
    claimBoundary: execution
      ? credentialAccess
        ? 'Authenticated R18 artifact compilation followed by explicitly mediated GET execution. No page code, browser, credential export, POST, or mutation authority.'
        : 'Cold artifact compilation followed by mediated credential-free GET execution. No page code, browser, credentials, POST, or mutation authority.'
      : credentialAccess
        ? 'Authenticated R18 artifact compilation with source-map lifting and direct-bundle fallback. Credentials and cookies remained inside the session client; no operation dispatch or mutation authority.'
        : 'Cold artifact compilation with optional source-map lifting and direct-bundle fallback. No page code, browser, credentials, operation dispatch, or mutation authority.',
  };
  } finally {
    if (endStealthAcquisitionSession) await endStealthAcquisitionSession();
    if (endAcquisitionSession) await endAcquisitionSession();
  }
}

export const applicationCompilerLimits = Object.freeze({
  maxArtifacts: MAX_ARTIFACTS,
  maxArtifactFrontier: MAX_ARTIFACT_FRONTIER,
  maxMaps: MAX_MAPS,
  maxTotalArtifactBytes: MAX_TOTAL_ARTIFACT_BYTES,
  maxTotalMapBytes: MAX_TOTAL_MAP_BYTES,
  maxLiftedSources: MAX_LIFTED_SOURCES,
  maxLiftedSourceBytes: MAX_LIFTED_SOURCE_BYTES,
});
