// REQUEST33: the grammar filters plausible mappings; acquired client code cannot prove page behavior.
import { createHash } from 'node:crypto';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { canonicalJson } from './canonical-json.mjs';
import { authorityQueryEntry } from './request-query-authority.mjs';
import { unsafeDotSegment, publicCallSiteAddress } from './request-address-segments.mjs';
import { createDestinationProof } from './destination-proof.mjs';
import { compileApplicationRequestTemplate } from './application-request-template.mjs';
import { closedCallSiteGrammar } from './application-call-site-grammar.mjs';
const traverse = traverseModule.default;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const AUTHORITY_HEADER = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf|token|auth|session|secret).*)$/iu;
const CLOSED_NAME = /^[A-Za-z0-9_$-]{1,64}$/u;
const PUBLIC_HEADER = /^(?:accept|content-type|x-requested-with)$/iu;
export const CALL_SITE_OPERATION_SCHEMA = 'apc-application-call-site-operation.v1';
export const CALL_SITE_BINDING_SCHEMA = 'apc-application-call-site-source-binding.v1';
export const CALL_SITE_INFERENCE_STATUS = 'inferred_from_client_code';
export const CALL_SITE_REASONS = Object.freeze(['url_unresolved', 'url_dynamic_root', 'url_cross_origin',
  'authority_header', 'header_unsupported', 'authority_query', 'credentials_omit', 'body_on_read', 'body_encoding_unknown',
  'method_unresolved', 'init_unresolved', 'name_dropped', 'artifact_unreadable', 'formal_unsupported', 'formal_assigned',
  'control_unsupported', 'xhr_binding_unsupported', 'xhr_send_missing', 'body_argument_unsupported', 'sink_unresolved', 'sink_configuration', 'wrapper_call_required', 'native_sink_unproved', 'dynamic_code', 'wrapper_identity_unproved', 'artifact_set_unclosed', 'document_base_unreadable']);
function template(parts, baseUrl, documentBase) {
  const list = parts.flatMap(part => part.lit === '' ? [] : [part]);
  const assumedRoot = false;
  if (list.some(part => part.dynamic)) return { reason: 'url_unresolved' };
  if (typeof list[0]?.lit !== 'string') return { reason: list[0]?.opaque || list[0]?.dynamic || list[0]?.param !== undefined ? 'url_dynamic_root' : 'url_unresolved' };
  if (list.some(part => typeof part.lit === 'string' && /[{}#]|apcidplaceholder/u.test(part.lit))) return { reason: 'url_unresolved' };
  let dynamic = 0;
  const argumentsByBinding = new Map();
  const text = list.map(part => {
    if (typeof part.lit === 'string') return part.lit;
    if (!part.binding) return null;
    if (!argumentsByBinding.has(part.binding)) argumentsByBinding.set(part.binding, ++dynamic);
    return `{id${argumentsByBinding.get(part.binding)}}`;
  }).join('');
  if (unsafeDotSegment(text)) return { reason: 'url_unresolved' };
  if (/^\/\//u.test(text)) return { reason: 'url_cross_origin' };
  const relative = !/^https?:/iu.test(text);
  if(relative && documentBase?.readable===false)return {reason:'document_base_unreadable'};
  const protectedText = text.replace(/\{(id\d+)\}/gu, 'apcidplaceholder$1x');
  let url;
  try { url = new URL(protectedText, documentBase?.url ?? baseUrl); } catch { return { reason: 'url_unresolved' }; }
  if (url.username || url.password) return { reason: 'url_unresolved' };
  if (url.origin !== new URL(baseUrl).origin) return { reason: 'url_cross_origin' };
  const urlTemplate = `${url.origin}${url.pathname}${url.search}`.replace(/apcidplaceholder(id\d+)x/gu, '{$1}');
  return { urlTemplate, publicUrlTemplate: publicCallSiteAddress(list, documentBase?.url ?? baseUrl), assumedRoot, relative: !text.startsWith('/') && !/^https?:/iu.test(text), dynamic };
}
function anchor(entry, node) {
  const prefix = Buffer.byteLength(entry.source.slice(0, node.start), 'utf8');
  const bytes = Buffer.from(entry.source.slice(node.start, node.end), 'utf8');
  return { role: 'network-call', byteStart: prefix, byteEnd: prefix + bytes.length, sha256: sha256(bytes) };
}
const hintOf = path => {
  const fn = path.getFunctionParent();
  const node = fn?.node;
  return node?.id?.name ?? (fn?.parent?.type === 'VariableDeclarator' ? fn.parent.id?.name : null) ?? 'module';
};

function lower(entry, path, lowered, closure, index, baseUrl, siblingBarriers, documentBase, proofContext) {
  const method = lowered.method?.lit ?? null;
  if (!method || !/^(?:GET|POST|PUT|PATCH|DELETE)$/u.test(method)) return { reason: 'method_unresolved' };
  const address = template(lowered.url, baseUrl, documentBase);
  if (address.reason) return address;
  if (lowered.credentials === 'omit') return { reason: 'credentials_omit' };
  const sourceHeaders = lowered.headerNames ?? [];
  const allHeaders = sourceHeaders.filter(name => !PUBLIC_HEADER.test(name));
  const headers = allHeaders.filter(name => CLOSED_NAME.test(name)).slice(0, 32);
  if (allHeaders.some(name => AUTHORITY_HEADER.test(name))) return { reason: 'authority_header' };
  const query = new URL(address.urlTemplate.replace(/\{id\d+\}/gu, 'placeholder')).searchParams;
  if ([...query.entries()].some(([name, value]) => authorityQueryEntry(name, value))) return { reason: 'authority_query' };
  const read = method === 'GET';
  const body = lowered.body ?? null;
  const encoding = body?.encoding ?? null;
  if (read && body) return { reason: 'body_on_read' };
  if (!read && body && !['json', 'raw'].includes(encoding)) return { reason: 'body_encoding_unknown' };
  const urlArguments = Array.from({ length: address.dynamic }, (_item, i) => `id${i + 1}`);
  const parameterNames = [...urlArguments, ...(encoding && body.literal===undefined ? ['body'] : [])];
  const evidence = [{ ...anchor(entry, path.node), sourceUrl: entry.url, representation: 'bundle',
    provenance: { mode: 'direct', bundleSha256: entry.bodySha256 } }];
  const requestTemplate = compileApplicationRequestTemplate({ bodyNode: null, headersNode: null, definitions: new Map(),
    parameterNames: [], argumentNames: [], implicitBodyEncoding: null, transportClosure: 'destination_only' });
  const clientCall = {
    schema: CALL_SITE_OPERATION_SCHEMA, status: CALL_SITE_INFERENCE_STATUS, artifactSet: proofContext.artifactSetStatus, mappingKind: closure, sink: lowered.sink ?? 'unresolved', bodyEncoding: encoding,
    bodyFields: (body?.fields ?? []).filter(name => CLOSED_NAME.test(name)).slice(0, 32), assumedRoot: address.assumedRoot === true, relative: address.relative === true,
    credentialsMode: 'same-origin', extraHeaders: headers, headers: lowered.headers,
    authorityValuesPresent: lowered.authorityValuesPresent, grammar: 'closed-request-v1',
    dependencies: lowered.dependencies,
    ...(body?.literal!==undefined?{literalBody:body.literal}:{}),
  };
  const op = {
    id: `${sha256(entry.url).slice(0, 12)}:${path.node.start}`, protocol: 'http', method,
    effectClass: read ? 'read' : 'mutation', functionHint: hintOf(path), sourceUrl: entry.url, representation: 'bundle',
    nodeStart: path.node.start, sourceUrlTemplate: address.urlTemplate, clientUrlTemplate: null, urlTemplate: address.urlTemplate,
    publicUrlTemplate: address.publicUrlTemplate,
    baseResolution: 'client-call-site', inferenceStatus: CALL_SITE_INFERENCE_STATUS, artifactSet: proofContext.artifactSetStatus,
    destinationProof: { ...createDestinationProof({ kind: 'client-call', transport: 'client-call', urlTemplate: address.urlTemplate,
      evidence, sourceClass: 'artifact-client-call-site' }), status: CALL_SITE_INFERENCE_STATUS },
    urlText: null, urlLiterals: [], parameterNames, bodySymbols: [],
    requestTemplate, response: { decoder: 'unknown', projections: [] }, semanticTokens: [], evidence,
    securityMode: 'opaque-session', clientCall,
  };
  op.sourceBinding = callSiteSourceBinding(op, entry, siblingBarriers, proofContext);
  return { operation: op, namesDropped: allHeaders.length - headers.length + (body?.fields ?? []).length - clientCall.bodyFields.length };
}
export function callSiteSourceBinding(operation, artifact, siblingBarriers = [], proofContext = operation.sourceBinding) {
  const [evidence] = operation.evidence;
  if (operation.clientCall.grammar !== 'closed-request-v1' || operation.clientCall.authorityValuesPresent !== false) throw new TypeError('call_site_grammar_refused');
  const core = { schema: CALL_SITE_BINDING_SCHEMA, kind: 'acquired_client_code_binding', status: CALL_SITE_INFERENCE_STATUS, mappingKind: operation.clientCall.mappingKind,
    method: operation.method, urlTemplate: operation.urlTemplate, applicationOrigin: new URL(operation.urlTemplate.replace(/\{[^}]+\}/gu, 'x')).origin,
    credentialsMode: operation.clientCall.credentialsMode, sourceCall: { role: evidence.role, byteStart: evidence.byteStart, byteEnd: evidence.byteEnd, sha256: evidence.sha256 },
    sourceArtifactUrl: artifact.url, sourceArtifactBodySha256: artifact.bodySha256, siblingBarriers: [...siblingBarriers].sort(),
    grammar: operation.clientCall.grammar, headers: operation.clientCall.headers, bodyEncoding: operation.clientCall.bodyEncoding,
    dependencies: operation.clientCall.dependencies, authorityValuesPresent: operation.clientCall.authorityValuesPresent,
    artifactSetStatus: operation.artifactSet, artifactSet: proofContext?.artifactSet ?? null, requestContext: proofContext?.requestContext ?? null,
    literalBody: operation.clientCall.literalBody ?? null,
    materializationAuthority: false, dispatchAuthority: false };
  return { ...core, bindingSha256: sha256(canonicalJson(core)) };
}
/** Verify only the acquired byte anchors and mapped request. This says nothing about runtime transport. */
export function verifyCallSiteSourceBinding({ operation, artifacts }) {
  const proof = operation?.sourceBinding;
  if (proof?.schema !== CALL_SITE_BINDING_SCHEMA || proof.method !== operation.method || proof.urlTemplate !== operation.urlTemplate
    || proof.status !== CALL_SITE_INFERENCE_STATUS || operation.inferenceStatus !== CALL_SITE_INFERENCE_STATUS
    || !['open', 'closed'].includes(proof.artifactSetStatus) || proof.artifactSetStatus !== operation.artifactSet
    || proof.artifactSetStatus !== operation.clientCall?.artifactSet
    || proof.mappingKind !== operation.clientCall?.mappingKind || proof.credentialsMode !== operation.clientCall?.credentialsMode
    || proof.grammar !== 'closed-request-v1' || operation.clientCall?.grammar !== proof.grammar
    || proof.authorityValuesPresent !== false || operation.clientCall?.authorityValuesPresent !== false
    || !Array.isArray(proof.headers) || !Array.isArray(operation.clientCall?.headers)
    || !Array.isArray(proof.dependencies) || !Array.isArray(operation.clientCall?.dependencies)
    || proof.literalBody !== (operation.clientCall?.literalBody ?? null)
    || proof.bodyEncoding !== operation.clientCall?.bodyEncoding || canonicalJson(proof.headers) !== canonicalJson(operation.clientCall?.headers)
    || canonicalJson(proof.dependencies) !== canonicalJson(operation.clientCall?.dependencies)) return null;
  if (!Array.isArray(proof.artifactSet) || proof.artifactSet.length !== artifacts?.length
    || canonicalJson(proof.artifactSet) !== canonicalJson(artifacts.map(item=>({url:item.url,bodySha256:item.bodySha256,scriptKind:item.scriptKind ?? proof.requestContext?.scriptKinds?.find(s=>s.url===item.url)?.kind ?? null})).sort((a,b)=>a.url.localeCompare(b.url)))
    || artifacts.some(item=>sha256(item.source)!==item.bodySha256))return null;
  const { bindingSha256, ...core } = proof;
  if (bindingSha256 !== sha256(canonicalJson(core))) return null;
  const artifact = (artifacts ?? []).find(item => item.url === proof.sourceArtifactUrl);
  if (!artifact || artifact.bodySha256 !== proof.sourceArtifactBodySha256 || sha256(artifact.source) !== artifact.bodySha256) return null;
  for (const dependency of proof.dependencies ?? []) {
    const source = artifacts.find(item => item.url === dependency.url);
    if (!source || source.bodySha256 !== dependency.bodySha256 || sha256(source.source) !== dependency.bodySha256) return null;
  }
  const bytes = Buffer.from(artifact.source, 'utf8').subarray(proof.sourceCall.byteStart, proof.sourceCall.byteEnd);
  return sha256(bytes) === proof.sourceCall.sha256 ? proof : null;
}

/** One closed-grammar pass over the acquired artifacts, with explicit refusal sites for the merger. */
export function compileApplicationCallSiteOperations({ artifacts = [], runtimeBaseUrl, siblingBarriers = [], existing = [], acquisitionClosure, documentBase = {readable:false}, requestContext = null } = {}) {
  const refusals = Object.fromEntries(CALL_SITE_REASONS.map(reason => [reason, 0]));
  const entries = [];
  for (const artifact of artifacts) {
    try {
      if (sha256(artifact.source) !== artifact.bodySha256) throw new Error('artifact');
      const ast = parse(artifact.source, { sourceType: artifact.scriptKind==='classic'?'script':artifact.scriptKind==='module'?'module':'unambiguous', allowAwaitOutsideFunction: artifact.scriptKind!=='classic' });
      const entry = { ...artifact, ast, exports: new Map(), program: null };
      let nodes = 0;
      traverse(ast, {
        enter() { if (++nodes > 1_200_000) throw new RangeError('artifact'); },
        Program(path) { entry.program = path; },
        ExportNamedDeclaration(path) {
          for (const s of path.node.specifiers ?? []) if (s.type === 'ExportSpecifier' && !path.node.source) entry.exports.set(s.exported.name, s.local.name);
          const d = path.node.declaration;
          if (d?.id?.name) entry.exports.set(d.id.name, d.id.name);
          for (const item of d?.declarations ?? []) if (item.id?.name) entry.exports.set(item.id.name, item.id.name);
        },
      });
      entries.push(entry);
    } catch { refusals.artifact_unreadable += 1; }
  }
  const found = new Map(), refusedSites = [];
  const setUnclosed = refusals.artifact_unreadable>0 || acquisitionClosure?.closed===false && acquisitionClosure?.inferenceAllowed!==true
    || new Set(artifacts.map(item=>item.url)).size!==artifacts.length;
  const proofContext={artifactSetStatus: acquisitionClosure?.closed === false ? 'open' : 'closed', artifactSet:artifacts.map(item=>({url:item.url,bodySha256:item.bodySha256,scriptKind:item.scriptKind ?? null})).sort((a,b)=>a.url.localeCompare(b.url)),requestContext};
  const sites=closedCallSiteGrammar(entries);
  const setRefusal=setUnclosed?'artifact_set_unclosed':sites.setRefusal;
  for (const { entry, path, lowered, closure } of sites) {
    const result = setUnclosed ? {reason:'artifact_set_unclosed'} : lowered.reason ? lowered : lower(entry, path, lowered, closure, null, runtimeBaseUrl, siblingBarriers, documentBase, proofContext);
    if (result.reason) {
      refusals[result.reason] = (refusals[result.reason] ?? 0) + 1;
      refusedSites.push({ sourceUrl: entry.url, nodeStart: path.node.start, reason: result.reason });
      continue;
    }
    refusals.name_dropped += result.namesDropped ?? 0;
    const key = `${result.operation.method} ${result.operation.urlTemplate}`;
    const previous = found.get(key);
    if (found.size < 512 && (!previous || rank(result.operation) > rank(previous))) found.set(key, result.operation);
  }
  return { schema: 'apc-application-call-site-compilation.v1', operations: [...found.values()], refusals, refusedSites, setRefusal };
}
const rank = operation => ({ wrapper: 3, native_fetch: 2, verb_call: 1 }[operation.clientCall.mappingKind] ?? 0);

/** The signed set holds at most `limit` artifacts: the ones that carry operations, in page order. */
export function selectCallSiteArtifacts({ artifacts, operations, limit }) {
  if (artifacts.length <= limit) return artifacts;
  const counts = new Map();
  for (const operation of operations) {
    for (const url of new Set([operation.sourceUrl, ...(operation.clientCall?.dependencies ?? []).map(d => d.url)])) counts.set(url, (counts.get(url) ?? 0) + 1);
  }
  const ranked = artifacts.map((artifact, index) => ({ artifact, index, count: counts.get(artifact.url) ?? 0 }))
    .sort((left, right) => right.count - left.count || left.index - right.index).slice(0, limit);
  return ranked.sort((left, right) => left.index - right.index).map(item => item.artifact);
}
/** Prefer the scoped inferred mapping over older proof-bearing views of the same sink. */
export function mergeCallSiteOperations({ operations, callSites, artifacts, barriers = [], refusedSites = [] }) {
  const detached = callSites.filter(operation => !verifyCallSiteSourceBinding({ operation, artifacts }));
  refusedSites = [...refusedSites, ...detached.map(operation => ({ sourceUrl: operation.sourceUrl, nodeStart: operation.nodeStart }))];
  callSites = callSites.filter(operation => !detached.includes(operation));
  const refused = new Set(refusedSites.map(site => `${site.sourceUrl}\0${site.nodeStart}`));
  const taken = new Set(callSites.map(item => item.id));
  const addresses = new Set(callSites.map(item => `${item.method} ${item.urlTemplate}`));
  const kept = operations.filter(item => !refused.has(`${item.sourceUrl}\0${item.nodeStart}`)
    && !taken.has(item.id) && !addresses.has(`${item.method} ${item.urlTemplate}`));
  const kinds = [...new Set(barriers.map(item => item.kind))].sort();
  const byUrl = new Map(artifacts.map(artifact => [artifact.url, artifact]));
  return [...kept, ...callSites.map(item => ({ ...item,
    sourceBinding: callSiteSourceBinding(item, byUrl.get(item.sourceUrl), kinds) }))];
}
