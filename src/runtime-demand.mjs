import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';

import { parse } from '@babel/parser';
import traverseImport from '@babel/traverse';
import webrefIdl from '@webref/idl';

const require = createRequire(import.meta.url);
const traverse = traverseImport.default ?? traverseImport;
const webrefMetadata = require('@webref/idl/package.json');

const WEBREF_SOURCE_REVISION = '474dca3334bae342b85d511b506d0a152273e179';
const MAX_AST_NODES_PER_MODULE = 100_000;
const MAX_AST_NODES_TOTAL = 500_000;
const MAX_OCCURRENCES = 2_048;
const MAX_PATH_DEPTH = 8;
const MAX_REFERENCE_CANDIDATES = 16;

const ecmascriptGlobals = new Set([
  'AggregateError', 'Array', 'ArrayBuffer', 'Atomics', 'BigInt', 'BigInt64Array',
  'BigUint64Array', 'Boolean', 'DataView', 'Date', 'decodeURI',
  'decodeURIComponent', 'encodeURI', 'encodeURIComponent', 'Error', 'escape',
  'eval', 'EvalError', 'FinalizationRegistry', 'Float16Array', 'Float32Array',
  'Float64Array', 'Function', 'globalThis', 'Infinity', 'Int8Array', 'Int16Array',
  'Int32Array', 'Intl', 'isFinite', 'isNaN', 'Iterator', 'JSON', 'Map', 'Math',
  'NaN', 'Number', 'Object', 'parseFloat', 'parseInt', 'Promise', 'Proxy',
  'RangeError', 'ReferenceError', 'Reflect', 'RegExp', 'Set', 'SharedArrayBuffer',
  'String', 'SuppressedError', 'Symbol', 'SyntaxError', 'Temporal', 'TypeError',
  'Uint8Array', 'Uint8ClampedArray', 'Uint16Array', 'Uint32Array', 'undefined',
  'unescape', 'URIError', 'WeakMap', 'WeakRef', 'WeakSet', 'WebAssembly',
]);

const normalizedModuleBindings = new Set(['exports', 'module', 'require']);

const forbiddenAmbientNames = new Set([
  'Bun', 'Buffer', 'Deno', 'process', '__dirname', '__filename',
]);

const hostModes = new Map([
  ['fetch', 'capture_only'],
  ['XMLHttpRequest', 'capture_only'],
  ['sendBeacon', 'capture_only'],
  ['importScripts', 'artifact_broker_only'],
  ['WebSocket', 'unsupported_network'],
  ['EventSource', 'unsupported_network'],
  ['Worker', 'unsupported_process'],
  ['SharedWorker', 'unsupported_process'],
]);

let webrefIndexPromise = null;

export class RuntimeDemandError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'RuntimeDemandError';
    this.code = code;
  }
}

function addIndex(map, key, value) {
  if (!key) return;
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(value);
}

async function loadWebrefIndex() {
  if (!webrefIndexPromise) {
    webrefIndexPromise = (async () => {
      const parsed = await webrefIdl.parseAll();
      const definitions = new Map();
      const members = new Map();
      let definitionCount = 0;
      let memberCount = 0;
      for (const [specification, ast] of Object.entries(parsed)) {
        for (const definition of ast) {
          definitionCount += 1;
          if (definition.name) {
            addIndex(definitions, definition.name, JSON.stringify({
              specification,
              kind: definition.type,
              name: definition.name,
            }));
          }
          for (const member of definition.members ?? []) {
            if (!member.name) continue;
            memberCount += 1;
            addIndex(members, member.name, JSON.stringify({
              specification,
              ownerKind: definition.type,
              owner: definition.name ?? null,
              memberKind: member.type,
              member: member.name,
            }));
          }
        }
      }
      return {
        definitions,
        members,
        specificationCount: Object.keys(parsed).length,
        definitionCount,
        memberCount,
      };
    })();
  }
  return webrefIndexPromise;
}

function staticMemberName(node) {
  if (!node) return null;
  if (!node.computed && node.property?.type === 'Identifier') return node.property.name;
  if (node.computed && ['StringLiteral', 'NumericLiteral'].includes(node.property?.type)) return String(node.property.value);
  return null;
}

function referencePath(identifierPath) {
  const parts = [identifierPath.node.name];
  let current = identifierPath;
  while (
    ['MemberExpression', 'OptionalMemberExpression'].includes(current.parentPath?.node?.type)
    && current.parentPath.node.object === current.node
    && parts.length < MAX_PATH_DEPTH
  ) {
    const name = staticMemberName(current.parentPath.node);
    if (!name) break;
    parts.push(name);
    current = current.parentPath;
  }
  return parts;
}

function compactReferences(values) {
  const all = [...(values ?? [])].sort().map(value => JSON.parse(value));
  return {
    items: all.slice(0, MAX_REFERENCE_CANDIDATES),
    omitted: Math.max(0, all.length - MAX_REFERENCE_CANDIDATES),
  };
}

function demandRecord(name, occurrences, extra = {}) {
  const paths = [...new Set(occurrences.map(item => item.path))].sort();
  return {
    name,
    paths,
    occurrences: occurrences
      .map(({ file, start, end, path: occurrencePath, originalRanges }) => ({
        file,
        start,
        end,
        path: occurrencePath,
        originalRanges,
      }))
      .sort((left, right) => left.file.localeCompare(right.file) || left.start - right.start || left.path.localeCompare(right.path)),
    ...extra,
  };
}

function groupedRecords(map, decorate = () => ({})) {
  return [...map.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, occurrences]) => demandRecord(name, occurrences, decorate(name, occurrences)));
}

function pushOccurrence(map, name, occurrence) {
  if (!map.has(name)) map.set(name, []);
  map.get(name).push(occurrence);
}

function webrefName(parts) {
  if (parts[0] === 'globalThis' && parts.length > 1) return parts[1];
  return parts[0];
}

function pathHostDemand(parts) {
  for (const part of parts) {
    if (hostModes.has(part)) return { name: part, mode: hostModes.get(part) };
  }
  return null;
}

export async function classifyRuntimeDemandSources(modules) {
  if (!Array.isArray(modules) || modules.length === 0) {
    throw new RuntimeDemandError('runtime_demand_input_invalid', 'runtime demand requires at least one normalized module');
  }
  const index = await loadWebrefIndex();
  const ecmascript = new Map();
  const web = new Map();
  const host = new Map();
  const forbiddenAmbient = new Map();
  const unresolved = new Map();
  let astNodes = 0;
  let occurrenceCount = 0;

  for (const module of modules) {
    if (!module || typeof module.file !== 'string' || typeof module.source !== 'string') {
      throw new RuntimeDemandError('runtime_demand_module_invalid', 'runtime demand module is invalid');
    }
    let ast;
    try {
      ast = parse(module.source, {
        sourceType: 'unambiguous',
        allowAwaitOutsideFunction: false,
        plugins: ['jsx', 'typescript', 'dynamicImport', 'topLevelAwait'],
      });
    } catch (error) {
      throw new RuntimeDemandError('runtime_demand_parse_failed', `could not parse ${module.file}: ${error.message}`);
    }
    let moduleNodes = 0;
    traverse(ast, {
      enter() {
        moduleNodes += 1;
        astNodes += 1;
        if (moduleNodes > MAX_AST_NODES_PER_MODULE || astNodes > MAX_AST_NODES_TOTAL) {
          throw new RuntimeDemandError('runtime_demand_ast_limit', 'runtime-demand AST node limit exceeded');
        }
      },
      ReferencedIdentifier(identifierPath) {
        const name = identifierPath.node.name;
        if (identifierPath.scope.hasBinding(name, true) || normalizedModuleBindings.has(name)) return;
        occurrenceCount += 1;
        if (occurrenceCount > MAX_OCCURRENCES) {
          throw new RuntimeDemandError('runtime_demand_occurrence_limit', 'runtime-demand occurrence limit exceeded');
        }
        const parts = referencePath(identifierPath);
        const occurrence = {
          file: module.file,
          start: identifierPath.node.start ?? null,
          end: identifierPath.node.end ?? null,
          path: parts.join('.'),
          originalRanges: Array.isArray(module.originalRanges) ? module.originalRanges : [],
        };
        const hostDemand = pathHostDemand(parts);
        if (hostDemand) pushOccurrence(host, hostDemand.name, { ...occurrence, mode: hostDemand.mode });
        if (forbiddenAmbientNames.has(name)) {
          pushOccurrence(forbiddenAmbient, name, occurrence);
          return;
        }
        if (ecmascriptGlobals.has(name)) {
          pushOccurrence(ecmascript, name, occurrence);
          if (name !== 'globalThis' || parts.length === 1) return;
        }
        const lookupName = webrefName(parts);
        if (index.definitions.has(lookupName) || index.members.has(lookupName)) {
          pushOccurrence(web, lookupName, occurrence);
          return;
        }
        if (name === 'globalThis' && parts.length > 1) {
          pushOccurrence(unresolved, lookupName, occurrence);
          return;
        }
        if (!ecmascriptGlobals.has(name)) pushOccurrence(unresolved, name, occurrence);
      },
    });
  }

  const hostRecords = groupedRecords(host, (name, occurrences) => ({
    mode: hostModes.get(name) ?? occurrences[0]?.mode ?? 'unsupported',
    ambientAuthorityGranted: false,
  }));
  return {
    schema: 'uwc-runtime-demand.v1',
    source: {
      modules: modules.length,
      astNodes,
      referenceOccurrences: occurrenceCount,
      webref: {
        package: '@webref/idl',
        version: webrefMetadata.version,
        sourceRevision: WEBREF_SOURCE_REVISION,
        specifications: index.specificationCount,
        definitions: index.definitionCount,
        members: index.memberCount,
      },
    },
    demands: {
      ecmascript: groupedRecords(ecmascript),
      web: groupedRecords(web, name => ({
        definitionCandidates: compactReferences(index.definitions.get(name)),
        memberCandidates: compactReferences(index.members.get(name)),
      })),
      host: hostRecords,
      forbiddenAmbient: groupedRecords(forbiddenAmbient),
      unresolved: groupedRecords(unresolved),
    },
    summary: {
      ecmascript: ecmascript.size,
      web: web.size,
      host: host.size,
      forbiddenAmbient: forbiddenAmbient.size,
      unresolved: unresolved.size,
      classificationComplete: unresolved.size === 0,
      runtimeReady: false,
    },
    limits: {
      astNodesPerModule: MAX_AST_NODES_PER_MODULE,
      astNodesTotal: MAX_AST_NODES_TOTAL,
      occurrences: MAX_OCCURRENCES,
      pathDepth: MAX_PATH_DEPTH,
      referenceCandidatesPerName: MAX_REFERENCE_CANDIDATES,
    },
    targetCodeExecuted: false,
    dispatched: false,
    ambientAuthorityGranted: false,
    claimBoundary: 'Static Webref-backed demand classification only. It does not implement a Web API, prove reachability, authorize ambient capabilities, or make the bundle executable.',
  };
}

export async function recoverRuntimeDemand({ unpackedRoot, moduleFiles, provenance }) {
  const modules = await Promise.all(moduleFiles.map(async file => ({
    file,
    source: await readFile(path.join(unpackedRoot, file), 'utf8'),
    originalRanges: provenance?.modules?.[file]?.ranges ?? [],
  })));
  return classifyRuntimeDemandSources(modules);
}
