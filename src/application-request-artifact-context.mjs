// REQUEST33: the request grammar closes over the entry's executable scripts and base.
import { createHash } from 'node:crypto';
import { Parser } from 'htmlparser2';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
const traverse = traverseModule.default;
const sha = value => createHash('sha256').update(value).digest('hex');
const executableType = value => !value || value === 'module' || /javascript|ecmascript/u.test(value) || ['text/jscript', 'text/livescript'].includes(value);

export function requestEntryScriptContext({ entry, htmlEntry }) {
  const entryUrl = entry.finalUrl;
  const source = entry.body.toString('utf8');
  const readable = typeof entry.bodySha256 === 'string' && sha(entry.body) === entry.bodySha256;
  let baseUrl = entryUrl, baseReadable = readable, firstBase = false, active = null, inlineIndex = 0, inert = 0;
  const references = [], baseIds = [], baseClasses = [];
  let closed = readable;
  const add = (attributes, body = null) => {
    const scriptKind = String(attributes.type ?? '').toLowerCase() === 'module' ? 'module' : 'classic';
    if (Object.hasOwn(attributes, 'src')) {
      try {
        const url = new URL(attributes.src, baseUrl);
        if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.hash) { closed = false; return; }
        references.push({ url: url.href, edgeKind: 'html-script', body: null, scriptKind });
      } catch { closed = false; }
    } else if (body?.length) {
      references.push({ url: `${entryUrl}#uwc-inline-${++inlineIndex}`, edgeKind: 'html-inline-script', body, scriptKind });
      // Inline sources have no anonymously refetchable JS locator in the signed set.
      closed = false;
    }
  };
  if (htmlEntry) {
    const parser = new Parser({
      onopentag(name, attributes) {
        if (name === 'template' || name === 'noscript') { inert++; return; }
        if (inert) return;
        if (Object.entries(attributes).some(([key, value]) => /^on[a-z]+$/u.test(key)
          || ['href', 'src', 'action', 'formaction'].includes(key) && /^\s*javascript:/iu.test(value))) closed = false;
        if (name === 'script' && String(attributes.type ?? '').trim().toLowerCase() === 'importmap') closed = false;
        if (name === 'base') {
          if (attributes.id) baseIds.push(attributes.id);
          if (attributes.class) baseClasses.push(...attributes.class.split(/\s+/u).filter(Boolean));
        }
        if (name === 'base' && !firstBase && Object.hasOwn(attributes, 'href')) {
          firstBase = true;
          try {
            const parsed = new URL(attributes.href, entryUrl);
            if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password) baseReadable = false;
            else baseUrl = parsed.href;
          } catch { baseReadable = false; }
        }
        if (name === 'script' && executableType(String(attributes.type ?? '').trim().toLowerCase())) active = { attributes, parts: [] };
      },
      ontext(value) { if (active) active.parts.push(value); },
      onclosetag(name) {
        if (name === 'template' || name === 'noscript') { inert = Math.max(0, inert - 1); return; }
        if (name === 'script' && active) {
          const source = active.parts.join('');
          add(active.attributes, source.trim() ? Buffer.from(source) : null);
          active = null;
        }
      },
    }, { decodeEntities: true, lowerCaseTags: true, lowerCaseAttributeNames: true });
    parser.write(source); parser.end();
  } else {
    references.push({ url: entryUrl, edgeKind: 'entry-script', acquisition: entry,
      scriptKind: new URL(entryUrl).pathname.endsWith('.mjs') ? 'module' : 'classic' });
    // A JS entry has no document from which to establish a relative destination base.
    baseReadable = false;
  }
  const loaded = new Map();
  for (const reference of references) {
    if (loaded.has(reference.url) && (loaded.get(reference.url) !== reference.scriptKind || reference.scriptKind === 'classic')) closed = false;
    loaded.set(reference.url, reference.scriptKind);
  }
  return { references, closed, baseIds, baseClasses, documentBase: { url: baseUrl, readable: baseReadable, entryUrl, entryBodySha256: entry.bodySha256 } };
}

export function requestImportedScriptReferences(source, artifactUrl, { baseIds = [], baseClasses = [] } = {}) {
  const references = [];
  let closed = true, baseStable = true;
  try {
    const ast = parse(source, { sourceType: 'unambiguous', allowAwaitOutsideFunction: true });
    const literal = (node, scope, seen = new Set()) => {
      if (node?.type === 'StringLiteral') return node.value;
      if (node?.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0].value.cooked;
      if (node?.type === 'BinaryExpression' && node.operator === '+') {
        const left = literal(node.left, scope, seen), right = literal(node.right, scope, seen);
        return typeof left === 'string' && typeof right === 'string' ? left + right : null;
      }
      if (node?.type === 'Identifier') {
        const binding = scope.getBinding(node.name);
        if (binding?.kind === 'const' && binding.path.isVariableDeclarator() && !binding.constantViolations.length && !seen.has(binding)) {
          seen.add(binding); return literal(binding.path.node.init, binding.path.scope, seen);
        }
      }
      return null;
    };
    const isBaseSelector = value => typeof value === 'string' && (/(?:^|[\s>+~,])base(?=$|[\s>+~,.#[:])/iu.test(value)
      || baseIds.some(id => value.includes(`#${id}`)) || baseClasses.some(name => value.includes(`.${name}`)));
    const add = node => {
      if (node?.type !== 'StringLiteral') { closed = false; return; }
      if (!/^(?:[./]|https?:\/\/)/u.test(node.value)) { closed = false; return; }
      try {
        const url = new URL(node.value, artifactUrl);
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) { closed = false; return; }
        references.push({ url: url.href, edgeKind: 'module-import', scriptKind: 'module' });
      } catch { closed = false; }
    };
    traverse(ast, {
      StringLiteral(path) {
        if (/<base(?:[\s/>])/iu.test(path.node.value)) baseStable = false;
        if (/<script(?:[\s/>]|$)/iu.test(path.node.value)) closed = false;
      },
      TemplateElement(path) {
        if (/<base(?:[\s/>])/iu.test(path.node.value.cooked ?? '')) baseStable = false;
        if (/<script(?:[\s/>]|$)/iu.test(path.node.value.cooked ?? '')) closed = false;
      },
      ReferencedIdentifier(path) { if (!path.scope.getBinding(path.node.name) && baseIds.includes(path.node.name)) baseStable = false; },
      'MemberExpression|OptionalMemberExpression'(path) {
        const node = path.node;
        const key = node.computed ? literal(node.property, path.scope) : node.property.name;
        if (['document', 'window', 'globalThis', 'self'].includes(node.object.name) && baseIds.includes(key)) baseStable = false;
      },
      ImportDeclaration(path) { add(path.node.source); },
      ExportNamedDeclaration(path) { if (path.node.source) add(path.node.source); },
      ExportAllDeclaration(path) { add(path.node.source); },
      'CallExpression|OptionalCallExpression'(path) {
        if (path.node.callee.type === 'Import') add(path.node.arguments[0]);
        const callee = path.node.callee;
        if (['MemberExpression', 'OptionalMemberExpression'].includes(callee.type)) {
          const method = callee.computed ? literal(callee.property, path.scope) : callee.property.name;
          const argument = literal(path.node.arguments[0], path.scope);
          if (['write', 'writeln'].includes(method) && callee.object.name === 'document'
            || method === 'createElement' && argument?.toLowerCase() === 'script'
            || method === 'createElementNS' && literal(path.node.arguments[1], path.scope)?.toLowerCase() === 'script') closed = false;
          if (['querySelector', 'querySelectorAll', 'matches', 'closest'].includes(method) && isBaseSelector(argument)
            || ['getElementsByTagName', 'createElement'].includes(method) && argument?.toLowerCase() === 'base'
            || ['getElementsByTagNameNS', 'createElementNS'].includes(method) && literal(path.node.arguments[1], path.scope)?.toLowerCase() === 'base'
            || method === 'getElementById' && baseIds.includes(argument)) baseStable = false;
        }
      },
    });
  } catch { closed = false; }
  return { references, closed, baseStable };
}

// The entry is read once under the session and its digest is signed by the witness.
export function requestContextMatchesWitness(operation, witness) {
  if (!operation?.sourceBinding) return true;
  const context = operation.sourceBinding.requestContext;
  const statement = witness?.statement;
  const entry = statement?.predicate?.authenticatedEntry;
  const admittedOpenInference = context?.closed === false && context.artifactSet === 'open'
    && operation.inferenceStatus === 'inferred_from_client_code'
    && operation.artifactSet === 'open' && operation.clientCall?.artifactSet === 'open'
    && operation.sourceBinding.artifactSetStatus === 'open';
  if (!context || context.closed !== true && !admittedOpenInference || !entry || context.entryUrl !== entry.url
    || context.entryBodySha256 !== entry.bodySha256 || !Array.isArray(context.scriptKinds)
    || !Array.isArray(statement.subject)) return false;
  const kinds = context.scriptKinds;
  if (kinds.some(item => !item || !['classic', 'module'].includes(item.kind) || typeof item.url !== 'string')
    || new Set(kinds.map(item => item.url)).size !== kinds.length) return false;
  return JSON.stringify(kinds.map(item => item.url).sort()) === JSON.stringify(statement.subject.map(item => item.name).sort());
}
