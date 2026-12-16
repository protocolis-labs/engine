import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { Parser } from 'htmlparser2';

import { canonicalJson } from './canonical-json.mjs';
import { compileAmbientFetchMutationScan } from './application-ambient-session-transport.mjs';
import { analyzeApplicationFormJsonPostFlows } from './application-form-request-flow.mjs';

const traverse = traverseModule.default;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_ARTIFACTS = 128;
const MAX_BYTES = 4 * 1024 * 1024;
const syntax = { sourceType: 'unambiguous', allowAwaitOutsideFunction: true,
  plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'dynamicImport', 'topLevelAwait', 'importAttributes'] };

const refused = reasonCode => ({ status: 'refused', reasonCode, authority: false, dispatchAuthority: false });
const isId = (node, name = null) => node?.type === 'Identifier' && (name === null || node.name === name);
const string = node => node?.type === 'StringLiteral' ? node.value : null;
const member = node => node?.type === 'MemberExpression' && !node.optional
  ? node.computed ? string(node.property) : isId(node.property) ? node.property.name : null : null;
const simpleHashId = value => typeof value === 'string' && /^#[A-Za-z_][A-Za-z0-9_-]*$/u.test(value)
  ? value.slice(1) : null;

function sourceItem(item, { entry = false } = {}) {
  if (!item || !Buffer.isBuffer(item.body) || item.body.length > MAX_BYTES
    || !SHA256.test(item.bodySha256 ?? '') || sha256(item.body) !== item.bodySha256
    || item.credentialAccess !== false || item.bodyExposure !== 'public_static') return null;
  let url;
  try { url = new URL(item.url ?? item.finalUrl); } catch { return null; }
  const inline = !entry && /^#uwc-inline-[1-9][0-9]*$/u.test(url.hash);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash && !inline) return null;
  const source = item.body.toString('utf8');
  if (!Buffer.from(source).equals(item.body)) return null;
  return { url: url.href, bodySha256: item.bodySha256, source, ...(entry ? { entry: true } : {}) };
}

function entrySurface(entry, artifacts) {
  const scripts = new Set(artifacts.map(item => item.url));
  const flowByUrl = new Map(artifacts.map(item => [item.url, item.flows ?? []]));
  const inline = new Map(artifacts.filter(item => /#uwc-inline-[1-9][0-9]*$/u.test(item.url))
    .map(item => [item.url, item]));
  const direct = new Set();
  const directCounts = new Map();
  const referenced = new Set();
  let refusedCode = null;
  let activeScript = null;
  let inlineIndex = 0;
  const elementStack = [];
  const availableIds = new Set();
  let availableForms = 0;
  const voidTags = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const executableScript = attributes => {
    const type = String(attributes.type ?? '').toLowerCase();
    return !type || type === 'module' || type.includes('javascript') || type.includes('ecmascript');
  };
  const activeContainer = () => !elementStack.some(tag => ['template', 'noscript'].includes(tag));
  const flowAvailable = flows => flows.every(flow => {
    const ids = [
      ...(flow.form?.kind === 'element_id' ? [flow.form.id] : []),
      ...(flow.inputs ?? []).flatMap(input => input.control?.kind === 'element_id' ? [input.control.id] : []),
      ...(flow.renderedOutputs ?? []).map(output => output.target?.id),
    ];
    const formReady = flow.form?.kind === 'document_query_selector' ? availableForms > 0 : true;
    return formReady && ids.every(id => typeof id === 'string' && availableIds.has(id));
  });
  const activate = (url, attributes, executable, containerActive, sourceIsExternal) => {
    const flows = flowByUrl.get(url) ?? [];
    if (!flows.length) return;
    if (!containerActive || Object.hasOwn(attributes, 'async') || Object.hasOwn(attributes, 'nomodule')) {
      refusedCode ??= 'application_query_entry_script_activation_unclosed';
      return;
    }
    const deferred = String(attributes.type ?? '').toLowerCase() === 'module'
      || sourceIsExternal && Object.hasOwn(attributes, 'defer');
    if (!deferred && !flowAvailable(flows)) refusedCode ??= 'application_query_entry_script_activation_unclosed';
  };
  try {
    const parser = new Parser({
      onopentag(name, attributes) {
        const tag = String(name).toLowerCase();
        for (const [key, value] of Object.entries(attributes)) {
          if (/^on/iu.test(key) || key.toLowerCase() === 'srcdoc' || /^\s*javascript:/iu.test(String(value))) {
            refusedCode ??= 'application_query_entry_active_markup_unclosed';
          }
        }
        if (['base', 'iframe', 'object', 'embed'].includes(tag)) refusedCode ??= 'application_query_entry_active_markup_unclosed';
        if (tag === 'meta' && (String(attributes.name ?? '').toLowerCase() === 'referrer'
          || ['referrer', 'refresh'].includes(String(attributes['http-equiv'] ?? '').toLowerCase()))) {
          refusedCode ??= 'application_query_entry_referrer_unclosed';
        }
        if (typeof attributes.id === 'string' && attributes.id) availableIds.add(attributes.id);
        if (tag === 'form') availableForms += 1;
        const containerActive = activeContainer();
        if (tag !== 'script') {
          if (!voidTags.has(tag)) elementStack.push(tag);
          return;
        }
        const executable = executableScript(attributes);
        if (attributes.src && executable) {
          try {
            const url = new URL(attributes.src, entry.url).href;
            direct.add(url); referenced.add(url);
            directCounts.set(url, (directCounts.get(url) ?? 0) + 1);
            activate(url, attributes, executable, containerActive, true);
          } catch { refusedCode ??= 'application_query_entry_script_reference_unclosed'; }
        }
        activeScript = { executable, src: Boolean(attributes.src), attributes, containerActive, parts: [] };
      },
      ontext(value) { if (activeScript) activeScript.parts.push(value); },
      onclosetag(name) {
        const tag = String(name).toLowerCase();
        if (tag === 'script') {
          if (!activeScript) return;
          const source = activeScript.parts.join('');
          if (activeScript.executable && !activeScript.src && source.trim()) {
            const url = `${entry.url}#uwc-inline-${++inlineIndex}`;
            const artifact = inline.get(url);
            if (!artifact || artifact.bodySha256 !== sha256(Buffer.from(source))) {
              refusedCode ??= 'application_query_entry_inline_script_unclosed';
            } else {
              referenced.add(url);
              activate(url, activeScript.attributes, activeScript.executable, activeScript.containerActive, false);
            }
          }
          activeScript = null;
          return;
        }
        for (let index = elementStack.length - 1; index >= 0; index -= 1) {
          const current = elementStack.pop();
          if (current === tag) break;
        }
      },
    }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
    parser.write(entry.source); parser.end();
  } catch { return { ok: false, reasonCode: 'application_query_entry_parse_unclosed' }; }
  if (activeScript !== null) return { ok: false, reasonCode: 'application_query_entry_parse_unclosed' };
  if (refusedCode) return { ok: false, reasonCode: refusedCode };
  if ([...direct].some(url => !scripts.has(url)) || [...directCounts.values()].some(count => count !== 1)
    || scripts.size !== referenced.size
    || [...scripts].some(url => !referenced.has(url))) {
    return { ok: false, reasonCode: 'application_query_entry_script_reference_unclosed' };
  }
  return { ok: true };
}

function staticPrimitive(node) {
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral'
    || node?.type === 'BooleanLiteral' || node?.type === 'NullLiteral') return true;
  return node?.type === 'UnaryExpression' && node.operator === '-'
    && node.argument?.type === 'NumericLiteral';
}

function directLookup(node) {
  if (node?.type !== 'CallExpression' || node.optional || node.arguments.length !== 1
    || !isId(node.callee?.object, 'document')) return false;
  if (member(node.callee) === 'getElementById') return typeof string(node.arguments[0]) === 'string';
  return member(node.callee) === 'querySelector'
    && (string(node.arguments[0]) === 'form' || simpleHashId(string(node.arguments[0])) !== null);
}

function recognizedRegistration(statement, flows) {
  const expression = statement?.expression;
  if (statement?.type !== 'ExpressionStatement' || expression?.type !== 'CallExpression'
    || expression.optional || expression.arguments.length !== 2 || member(expression.callee) !== 'addEventListener'
    || string(expression.arguments[0]) !== 'submit'
    || !['ArrowFunctionExpression', 'FunctionExpression'].includes(expression.arguments[1]?.type)) return false;
  return flows.some(flow => flow.handlerStart === expression.arguments[1].start);
}

// The source closure does not execute page code.  It accepts only the small
// declaration vocabulary used by the direct-form extractor, plus the exact
// handler it already translated.  This protects the meaning of ambient names
// without turning arbitrary application code into a site-specific rule set.
function inertProgram(source) {
  let ast;
  try { ast = parse(source, syntax); } catch { return { ok: false, reasonCode: 'application_query_source_parse_unclosed' }; }
  let statements = ast.program.body;
  if (statements.length === 1 && statements[0].type === 'ExpressionStatement') {
    const expression = statements[0].expression;
    const callee = expression?.type === 'CallExpression' && !expression.optional && expression.arguments.length === 0
      ? expression.callee : null;
    if (callee?.type === 'ArrowFunctionExpression' || callee?.type === 'FunctionExpression') {
      if (callee.async || callee.generator || callee.params.length !== 0 || callee.body?.type !== 'BlockStatement') {
        return { ok: false, reasonCode: 'application_query_source_top_level_unclosed' };
      }
      statements = callee.body.body;
    } else if (expression?.type === 'CallExpression') {
      return { ok: false, reasonCode: 'application_query_source_top_level_unclosed' };
    }
  }
  const analysis = analyzeApplicationFormJsonPostFlows({ source, ast });
  if (analysis.failures.length > 0 || analysis.flows.length > 1) {
    return { ok: false, reasonCode: 'application_query_source_form_flow_unclosed' };
  }
  const declarations = new Map();
  for (const statement of statements) {
    if (statement.type !== 'VariableDeclaration' || statement.kind !== 'const') continue;
    for (const declaration of statement.declarations) {
      if (!isId(declaration.id) || !declaration.init || declarations.has(declaration.id.name)
        || ['fetch', 'JSON', 'Error', 'document'].includes(declaration.id.name)) {
        return { ok: false, reasonCode: 'application_query_source_top_level_unclosed' };
      }
      declarations.set(declaration.id.name, declaration);
    }
  }
  const resolving = new Set();
  function inertValue(node, referenceStart) {
    if (staticPrimitive(node) || directLookup(node)) return true;
    if (node?.type === 'MemberExpression' && node.computed && typeof string(node.property) === 'string'
      && node.object?.type === 'MemberExpression' && !node.object.computed && member(node.object) === 'elements'
      && isId(node.object.object)) {
      const name = string(node.property);
      if (!name || Buffer.byteLength(name, 'utf8') > 256
        || ['__proto__', 'prototype', 'constructor', 'length', 'item', 'namedItem'].includes(name)) return false;
      return directFormElement(node.object.object, node.object.object.start);
    }
    if (!isId(node)) return false;
    const declaration = declarations.get(node.name);
    if (!declaration || declaration.start >= referenceStart || resolving.has(node.name)) return false;
    resolving.add(node.name);
    try { return inertValue(declaration.init, declaration.start); } finally { resolving.delete(node.name); }
  }
  function directFormElement(node, referenceStart, seen = new Set()) {
    if (!isId(node) || seen.has(node.name)) return false;
    const declaration = declarations.get(node.name);
    if (!declaration || declaration.start >= referenceStart) return false;
    seen.add(node.name);
    const init = declaration.init;
    if (init?.type === 'CallExpression' && !init.optional && init.arguments.length === 1
      && member(init.callee) === 'getElementById' && isId(init.callee.object, 'document')
      && typeof string(init.arguments[0]) === 'string') return true;
    return isId(init) && directFormElement(init, declaration.start, seen);
  }
  let registrations = 0;
  for (const statement of statements) {
    if (statement.type === 'VariableDeclaration') {
      if (statement.kind !== 'const') return { ok: false, reasonCode: 'application_query_source_top_level_unclosed' };
      for (const declaration of statement.declarations) {
        if (!isId(declaration.id) || !inertValue(declaration.init, declaration.start)) {
          return { ok: false, reasonCode: 'application_query_source_top_level_unclosed' };
        }
      }
      continue;
    }
    if (recognizedRegistration(statement, analysis.flows)) { registrations += 1; continue; }
    if (statement.type !== 'EmptyStatement') return { ok: false, reasonCode: 'application_query_source_top_level_unclosed' };
  }
  if (registrations !== analysis.flows.length) return { ok: false, reasonCode: 'application_query_source_registration_unclosed' };
  // Static parsing keeps future syntax additions fail-closed. The traverse is
  // intentionally retained here to make unknown top-level wrappers explicit.
  let wrapped = false;
  traverse(ast, { Program(path) {
    if (path.node.sourceType === 'module' && path.node.body.some(node => node.type.startsWith('Import') || node.type.startsWith('Export'))) wrapped = true;
  } });
  return wrapped ? { ok: false, reasonCode: 'application_query_source_top_level_unclosed' }
    : { ok: true, flowCount: analysis.flows.length, flows: analysis.flows };
}

function canonicalAcquisitionClosure(value, artifactCount) {
  const expected = ['artifactCount', 'closed', 'failureCount', 'frontierDropped', 'schema', 'truncated'];
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson(expected)
    || value.schema !== 'apc-application-artifact-acquisition-closure.v1'
    || value.artifactCount !== artifactCount || !Number.isSafeInteger(value.failureCount) || value.failureCount < 0
    || !Number.isSafeInteger(value.frontierDropped) || value.frontierDropped < 0
    || typeof value.truncated !== 'boolean' || typeof value.closed !== 'boolean'
    || value.closed !== (value.truncated === false && value.failureCount === 0 && value.frontierDropped === 0)) return null;
  return JSON.parse(canonicalJson(value));
}

export function deriveApplicationQuerySourceClosure({ entry, artifacts, acquisitionClosure } = {}) {
  try {
    if (!Array.isArray(artifacts) || artifacts.length < 1 || artifacts.length > MAX_ARTIFACTS) {
      return refused('application_query_source_artifacts_invalid');
    }
    const currentEntry = sourceItem(entry, { entry: true });
    const currentArtifacts = artifacts.map(item => sourceItem(item));
    if (!currentEntry || currentArtifacts.some(item => item === null)
      || new Set(currentArtifacts.map(item => item.url)).size !== currentArtifacts.length) {
      return refused('application_query_source_provenance_unclosed');
    }
    const closure = canonicalAcquisitionClosure(acquisitionClosure, currentArtifacts.length);
    if (!closure || closure.closed !== true) return refused('application_query_source_acquisition_unclosed');
    const scan = compileAmbientFetchMutationScan({
      artifacts: currentArtifacts.map(item => ({ url: item.url, source: item.source, bodySha256: item.bodySha256 })),
      acquisitionClosure: closure,
    }).scan;
    if (scan.globalFetchMutationAbsent !== true || scan.barriers.length !== 0) {
      return refused('application_query_source_ambient_unclosed');
    }
    const inert = currentArtifacts.map(item => inertProgram(item.source));
    const refusal = inert.find(item => !item.ok);
    if (refusal) return refused(refusal.reasonCode);
    const artifactsWithFlows = currentArtifacts.map((item, index) => ({ ...item, flows: inert[index].flows }));
    const entryCheck = entrySurface(currentEntry, artifactsWithFlows);
    if (!entryCheck.ok) return refused(entryCheck.reasonCode);
    const sourceRecords = currentArtifacts.map((item, index) => ({
      url: item.url, bodySha256: item.bodySha256, flowCount: inert[index].flowCount,
    })).sort((left, right) => left.url.localeCompare(right.url));
    const sourceSet = sourceRecords.map(({ url, bodySha256 }) => ({ url, bodySha256 }));
    const core = {
      schema: 'apc-application-public-query-source-closure.v1', status: 'closed',
      entry: { url: currentEntry.url, bodySha256: currentEntry.bodySha256 }, sourceSet,
      sourceSetSha256: sha256(canonicalJson({ schema: 'apc-application-public-query-source-set.v1', artifacts: sourceSet })),
      acquisitionClosure: closure, acquisitionClosureSha256: sha256(canonicalJson(closure)),
      mutationScanSha256: scan.mutationScanSha256,
      inertSourceSetSha256: sha256(canonicalJson(sourceRecords)),
      authority: false, dispatchAuthority: false,
    };
    return { ...core, sourceClosureSha256: sha256(canonicalJson(core)) };
  } catch {
    return refused('application_query_source_closure_invalid');
  }
}
