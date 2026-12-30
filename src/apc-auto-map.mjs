// S3 automatic read mapper. This module accepts the session program's transient,
// in-memory observations and emits only value-free mapped-site drafts. It never
// persists request or response bodies, cookie values, credentials, or input values.
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, statSync, unlinkSync, writeSync } from 'node:fs';
import path from 'node:path';
import { custodyKeyFor, listRecords, readRecord, writeRecord } from './apc-auto-map-store.mjs';
import { usefulShape } from './apc-auto-map-proof.mjs';

const SCHEMA = 'apc-auto-map.v1';
const OPERATION_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u; // as the site map names an operation (the drafter's rule)
const MAP_SCHEMA = 'apc-mapped-site.v1';
const SITE_RE = /^[a-z0-9][a-z0-9-]{0,62}$/u;
const SECRET_NAME = /(?:pass(word)?|secret|token|cookie|authorization|credential|otp|csrf|bearer|session|api[-_]?key|private|typed)/iu;
const SAFE_HEADER_NAMES = new Set(['accept', 'accept-encoding', 'content-type', 'origin', 'referer', 'user-agent', 'x-requested-with']);
const READ_METHODS = new Set(['GET', 'HEAD']);
const CAUSES = new Set(['page_load', 'page_read', 'act']);
const MAX_REQUESTS = 48;
const MAX_BYTES = 2_000_000;

export class AutoMapError extends Error {
  constructor(code, message) { super(message); this.name = 'AutoMapError'; this.code = code; }
}
const fail = (code, message) => { throw new AutoMapError(code, message); };
const hash = value => createHash('sha256').update(String(value)).digest('hex');
const loginKey = login => hash(login).slice(0, 16);
const siteOf = value => typeof value === 'string' && SITE_RE.test(value) ? value : null;
const jsonClone = value => JSON.parse(JSON.stringify(value));
const primitive = value => value === null || ['string', 'number', 'boolean'].includes(typeof value);
const stable = value => {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
};

function secretish(value, key = '') {
  if (typeof value === 'string' && /^\{\{(?:secret|vars)\.[^}]+\}\}$/u.test(value)) return false;
  if (SECRET_NAME.test(key)) return true;
  if (typeof value !== 'string') return false;
  if (value.length > 120 && /^[A-Za-z0-9+/_=-]+$/u.test(value)) return true;
  if (/^Bearer\s+\S+$/iu.test(value) || /^[A-F0-9]{24,}$/iu.test(value)) return true;
  return false;
}
function containsSecret(value, key = '', seen = new Set()) {
  if (secretish(value, key)) return true;
  if (!value || typeof value !== 'object' || seen.has(value)) return false;
  seen.add(value);
  return Object.entries(value).some(([name, child]) => containsSecret(child, name, seen));
}
function draftHasRawSecret(value, key = '', inExtract = false, seen = new Set()) {
  if (inExtract) return false;
  if (['name', 'path', 'description', 'schema'].includes(key)) return false;
  if (typeof value === 'string' && /^\{\{(?:secret|vars)\.[^}]+\}\}$/u.test(value)) return false;
  if (typeof value !== 'object' && secretish(value, key)) return true;
  if (!value || typeof value !== 'object' || seen.has(value)) return false;
  seen.add(value);
  const nextExtract = inExtract || key === 'extract';
  return Object.entries(value).some(([name, child]) => draftHasRawSecret(child, name, nextExtract, seen));
}
function safeUrl(input) {
  let url;
  try { url = new URL(input); } catch { fail('invalid_url', 'a captured request had an invalid URL'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) fail('unsafe_url', 'a captured request URL is not a safe HTTP URL');
  url.hash = '';
  return url;
}
function requestKey(request) {
  const url = safeUrl(request.url);
  return `${request.method}:${url.origin}${url.pathname}`;
}
function pathSegments(url) { return url.pathname.split('/').filter(Boolean); }
// A word of a route: letters, joined by - or _, with no digit in it (late-shipments, notifications). Only for the path, and
// never when it is a value the session has seen in an answer: that is somebody's name, not the site's word.
function routeWord(value, seen = new Set()) { return /^[A-Za-z]+(?:[-_][A-Za-z]+)*$/u.test(value) && value.length <= 40 && !seen.has(`${value}`.toLowerCase()) && !secretish(value); }
function safeConstant(value, privateValues = new Set()) {
  return !privateValues.has(String(value)) && !secretish(value) && !(typeof value === 'string' && /^(?:\d{6,}|[A-Za-z0-9_-]{12,})$/u.test(value));
}
function matchesOperationRequest(request, operation) {
  if (!operation?.request || `${request.method}`.toUpperCase() !== `${operation.request.method}`.toUpperCase()) return false;
  const actual = safeUrl(request.url), expected = safeUrl(operation.request.url);
  const expectedSegments = pathSegments(expected), actualSegments = pathSegments(actual);
  if (actual.origin !== expected.origin || actualSegments.length !== expectedSegments.length) return false;
  for (let index = 0; index < expectedSegments.length; index += 1) {
    if (/^\{\{input\.[^}]+\}\}$/u.test(expectedSegments[index])) continue;
    if (expectedSegments[index] !== actualSegments[index]) return false;
  }
  for (const [name, value] of Object.entries(operation.request.query ?? {})) {
    const actualValue = actual.searchParams.get(name);
    if (/^\{\{input\.[^}]+\}\}$/u.test(String(value))) { if (actualValue === null) return false; }
    else if (/^\{\{(?:binding|browser|secret)\.[^}]+\}\}$/u.test(String(value))) { if (actualValue === null) return false; }
    else if (actualValue !== String(value)) return false;
  }
  return true;
}
function pathTemplate(firstUrl, secondUrl, firstInput, secondInput, key, privateValues = new Set()) {
  const left = pathSegments(firstUrl), right = pathSegments(secondUrl);
  if (left.length !== right.length) return { reason: 'route_drift' };
  const parts = [];
  for (let i = 0; i < left.length; i += 1) {
    if (key && keyedDigest(key, left[i]) === keyedDigest(key, right[i])) {
      if (!safeConstant(right[i])) return { reason: 'private_constant' };
      parts.push(right[i]);
    } else {
      const found = templateScalar(left[i], right[i], firstInput, secondInput);
      if (found.kind === 'constant') { if (!safeConstant(found.value, privateValues)) return { reason: 'private_constant' }; parts.push(found.value); }
      else if (found.kind === 'input') parts.push(`{{input.${found.name}}}`);
      else return { reason: 'unexplained_variation' };
    }
  }
  return { path: `/${parts.join('/')}` };
}
function isBackground(request) {
  return request.background === true || ['timer', 'analytics', 'keepalive', 'feature_flag', 'poll'].includes(`${request.initiator ?? ''}`.toLowerCase());
}
function classifyCause(request) {
  return CAUSES.has(request.cause) ? request.cause : 'other';
}
function inputValues(input = {}) {
  const out = new Map();
  for (const [key, value] of Object.entries(input ?? {})) if (primitive(value)) out.set(String(value), key);
  return out;
}
function capturedSource(request, kind, name) {
  const sources = kind === 'header' ? request.headerSources : request.valueSources;
  const source = sources?.[name] ?? sources?.[`${name}`.toLowerCase()];
  return source && typeof source === 'object' && source.kind === 'captured'
    && typeof source.name === 'string' && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u.test(source.name) ? source.name : null;
}
function headerValue(request, name) {
  const actual = Object.keys(request.headers ?? {}).find(key => key.toLowerCase() === name);
  const value = actual === undefined ? null : request.headers[actual];
  if (value && typeof value === 'object' && Object.hasOwn(value, 'value')) return { value: value.value, source: value.source ?? null };
  return { value, source: request.headerSources?.[name] ?? request.headerSources?.[actual] ?? null };
}
function templateScalar(a, b, firstInput, secondInput) {
  if (a === b) return { kind: 'constant', value: a };
  const ai = firstInput.get(String(a));
  const bi = secondInput.get(String(b));
  if (ai && ai === bi) return { kind: 'input', name: ai };
  return { kind: 'unexplained' };
}
function queryTemplate(first, second, inputA, inputB, privateValues = new Set()) {
  const names = [...new Set([...first.searchParams.keys(), ...second.searchParams.keys()])].sort();
  const query = {};
  for (const name of names) {
    const a = first.searchParams.getAll(name);
    const b = second.searchParams.getAll(name);
    if (a.length !== b.length) return { reason: 'unexplained_variation' };
    const values = [];
    for (let i = 0; i < a.length; i += 1) {
      const found = templateScalar(a[i], b[i], inputA, inputB);
      if (found.kind === 'unexplained') return { reason: 'unexplained_variation' };
      if (found.kind === 'constant' && !safeConstant(found.value, privateValues)) values.push('{{binding.account}}');
      else values.push(found.kind === 'constant' ? found.value : `{{input.${found.name}}}`);
    }
    query[name] = values.length === 1 ? values[0] : values;
  }
  return { query };
}
function headerTemplate(first, second, inputA, inputB, privateValues = new Set()) {
  const names = [...new Set([...Object.keys(first.headers ?? {}), ...Object.keys(second.headers ?? {})])]
    .map(name => name.toLowerCase()).sort();
  const headers = {};
  for (const name of names) {
    if (/^(?:sec-|user-agent$|accept-language$|accept-encoding$|host$|proxy-connection$|referer$|cookie$|upgrade-insecure-requests$)/u.test(name)) continue;
    const left = headerValue(first, name), right = headerValue(second, name);
    const capturedA = left.source?.kind === 'captured' ? left.source.name : capturedSource(first, 'header', name);
    const capturedB = right.source?.kind === 'captured' ? right.source.name : capturedSource(second, 'header', name);
    if (capturedA && capturedA === capturedB) { headers[name] = `{{secret.${capturedA}}}`; continue; }
    if (!SAFE_HEADER_NAMES.has(name) && !/^x-[a-z0-9-]+$/u.test(name)) return { reason: 'header_not_reconstructable' };
    if (`${left.value ?? ''}` === '{{browser.header}}' || `${right.value ?? ''}` === '{{browser.header}}') continue;
    const found = templateScalar(left.value ?? null, right.value ?? null, inputA, inputB);
    if (found.kind === 'unexplained') return { reason: 'unexplained_header_variation' };
    if (found.kind === 'constant' && !safeConstant(found.value, privateValues)) headers[name] = '{{binding.account}}';
    else headers[name] = found.kind === 'constant' ? found.value : `{{input.${found.name}}}`;
  }
  return { headers };
}
function cookieTemplate() { return {}; }
function resultProjection(request) {
  if (typeof request.resultPath === 'string' && request.resultPath.length > 0) return request.resultPath;
  if (request.response?.jsonShape !== undefined) return { shape: jsonClone(request.response.jsonShape) };
  const type = `${request.response?.contentType ?? ''}`.toLowerCase();
  return type.includes('json') ? '$' : null;
}
function admitted(request) {
  if (!request || !READ_METHODS.has(`${request.method ?? ''}`.toUpperCase())) return { ok: false, reason: 'not_a_read' };
  if (`${request.cause ?? ''}`.toLowerCase() === 'send') return { ok: false, reason: 'read_after_send' };
  if (!CAUSES.has(classifyCause(request))) return { ok: false, reason: 'read_cause_unknown' };
  if (typeof request.url !== 'string') return { ok: false, reason: 'invalid_url' };
  if (isBackground(request)) return { ok: false, reason: 'background_call' };
  if (request.shown === false) return { ok: false, reason: 'answer_not_shown' };
  const url = safeUrl(request.url);
  if (containsSecret(request.headers ?? {}) && !Object.values(request.headerSources ?? {}).some(source => source?.kind === 'captured')) return { ok: false, reason: 'secret_in_capture' };
  if (request.requestBody !== undefined || request.postData !== undefined) return { ok: false, reason: 'request_body_present' };
  return { ok: true, url };
}
function normalizeRun(run) {
  if (!run || typeof run !== 'object') fail('invalid_run', 'a browser run is required');
  const site = siteOf(run.site);
  if (!site) fail('invalid_site', 'site must be lower-case');
  if (typeof run.login !== 'string' || run.login.length < 1) fail('login_unknown', 'the browser login must be bound before mapping');
  if (!Array.isArray(run.requests) || run.requests.length > MAX_REQUESTS) fail('request_budget', 'too many captured requests');
  const requests = [];
  const rejected = [];
  const input = run.input && typeof run.input === 'object' ? { ...run.input } : {};
  for (const request of run.requests) {
    if (Array.isArray(request?.inputs)) for (const item of request.inputs) if (item && typeof item.name === 'string' && primitive(item.value)) input[item.name] = item.value;
    const check = admitted(request);
    if (!check.ok) { rejected.push(check.reason); continue; }
    requests.push({ ...request, method: `${request.method}`.toUpperCase(), url: check.url, cause: classifyCause(request) });
  }
  return { site, login: run.login, sessionId: typeof run.sessionId === 'string' ? run.sessionId : null, input, requests, rejected,
    result: run.result, htmlDocuments: Number.isInteger(run.htmlDocuments) ? Math.max(0, run.htmlDocuments) : 0,
    sessionCheck: run.sessionCheck && typeof run.sessionCheck === 'object' ? run.sessionCheck : null,
    secretSources: Array.isArray(run.secretSources) ? run.secretSources : [], signedIn: run.signedIn === true || run.authenticated === true,
    accountKey: typeof run.accountKey === 'string' ? hash(run.accountKey).slice(0, 16) : null, accountValue: typeof run.accountKey === 'string' ? run.accountKey : null };
}
function supportRequest(run, request) {
  if (!request?.url) return false;
  const support = [run?.sessionCheck?.operation?.request, ...(run?.secretSources ?? []).map(source => source?.request)].filter(item => item?.url);
  try {
    const actual = safeUrl(request.url);
    return support.some(item => { const expected = safeUrl(item.url); return expected.origin === actual.origin && expected.pathname === actual.pathname && `${request.method}`.toUpperCase() === `${item.method ?? 'GET'}`.toUpperCase(); });
  } catch { return false; }
}
function pairRequests(first, second) {
  const right = new Map();
  for (const request of second.requests) { const key = requestKey(request); const rows = right.get(key) ?? []; rows.push(request); right.set(key, rows); }
  const used = new Map(), pairs = [];
  for (const left of first.requests) {
    const key = requestKey(left), rows = right.get(key) ?? [], index = used.get(key) ?? 0;
    const other = rows[index];
    if (other) { pairs.push([left, other]); used.set(key, index + 1); }
  }
  return pairs;
}
function operationNameFor(operation) {
  const base = routeName(safeUrl(operation.request.url).pathname);
  const headers = Object.entries(operation.request.headers ?? {}).filter(([name]) => !/^(?:sec-|user-agent$|accept-language$|accept$|accept-encoding$|host$|proxy-connection$|referer$|cookie$|upgrade-insecure-requests$)/u.test(name)).sort().map(([name, value]) => `${name}_${value}`).join('_');
  return headers ? `${base}_${headers.replace(/[^A-Za-z0-9]+/gu, '_').slice(0, 60)}` : base;
}
function routeName(url) {
  const parsed = typeof url === 'string' ? safeUrl(`https://route.invalid${url.startsWith('/') ? url : `/${url}`}`) : url;
  const fixed = pathSegments(parsed).filter(segment => !/^\{\{input\.[^}]+\}\}$/u.test(segment)).map(segment => segment.replace(/[^A-Za-z0-9]+/gu, '_')).filter(Boolean);
  const name = ['read', ...fixed].join('_').replace(/_+/gu, '_').replace(/^_+|_+$/gu, '');
  return /^[A-Za-z]/u.test(name) ? name.slice(0, 120) : `read_${name}`;
}
function valueKind(value) { return value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value; }
function answerShape(value) {
  const kind = valueKind(value);
  if (kind === 'array') return { kind, item: value.length ? value.map(answerShape).reduce(mergeShapes) : null };
  if (kind === 'object') return { kind, fields: Object.fromEntries(Object.entries(value).map(([key, child]) => [key, { required: true, shape: answerShape(child) }])) };
  return { kind: 'scalar', types: [kind] };
}
function mergeShapes(left, right) {
  if (!left) return right;
  if (!right) return left;
  if (left.kind !== right.kind) {
    if (left.kind === 'scalar' && left.types?.length === 1 && left.types[0] === 'null') return { ...right, nullable: true };
    if (right.kind === 'scalar' && right.types?.length === 1 && right.types[0] === 'null') return { ...left, nullable: true };
    return { kind: 'scalar', types: [...new Set([...(left.types ?? [left.kind]), ...(right.types ?? [right.kind])])] };
  }
  if (left.kind === 'array') return { kind: 'array', item: left.item && right.item ? mergeShapes(left.item, right.item) : left.item ?? right.item };
  if (left.kind === 'object') {
    const fields = {};
    for (const key of new Set([...Object.keys(left.fields ?? {}), ...Object.keys(right.fields ?? {})])) {
      const a = left.fields?.[key], b = right.fields?.[key];
      fields[key] = { required: Boolean(a?.required && b?.required), shape: a && b ? mergeShapes(a.shape, b.shape) : (a?.shape ?? b?.shape) };
    }
    return { kind: 'object', fields };
  }
  return { kind: 'scalar', types: [...new Set([...(left.types ?? [left.kind]), ...(right.types ?? [right.kind])])] };
}
export function answerMatchesShape(shape, value, at = '$') {
  if (!shape) return { ok: true, reason: null };
  const kind = valueKind(value);
  if (kind === 'null' && shape.nullable === true) return { ok: true, reason: null };
  const allowed = shape.kind === 'scalar' ? shape.types : [shape.kind];
  if (!allowed.includes(kind)) return { ok: false, reason: `answer_shape_changed:${at}:expected_${allowed.join('_')}:got_${kind}` };
  if (kind === 'array') {
    if (shape.item === null) return { ok: true, reason: null };
    for (let index = 0; index < value.length; index += 1) { const check = answerMatchesShape(shape.item, value[index], `${at}.${index}`); if (!check.ok) return check; }
  } else if (kind === 'object') {
    for (const [key, field] of Object.entries(shape.fields ?? {})) {
      if (!Object.hasOwn(value, key)) { if (field.required) return { ok: false, reason: `answer_shape_changed:${at}.${key}:missing` }; continue; }
      const check = answerMatchesShape(field.shape, value[key], `${at}.${key}`); if (!check.ok) return check;
    }
  }
  return { ok: true, reason: null };
}
function answerFields(request) {
  const shape = request.response?.jsonShape;
  if (!shape || typeof shape !== 'object') return [];
  const fields = [];
  const visit = (value, prefix = '') => {
    if (fields.length >= 16 || value === null || typeof value !== 'object') return;
    for (const [key, child] of Object.entries(value)) {
      const path = prefix ? `${prefix}.${key}` : key;
      if (child && typeof child === 'object') visit(child, path); else fields.push(path);
      if (fields.length >= 16) break;
    }
  };
  visit(shape); return fields;
}
function draftOperation(pairs, first, second, privateValues = new Set()) {
  const operations = [], rejected = [];
  for (const pair of pairs) {
    const candidate = draftOne([pair], first, second, privateValues);
    if (candidate.reason) { rejected.push({ reason: candidate.reason }); continue; }
    operations.push(candidate.operation);
  }
  const firstOperation = operations[0];
  return { origins: [...new Set(pairs.flatMap(([left]) => [left.url.origin]))].sort(), operation: firstOperation, operations, rejected,
    ...(operations.length === 0 ? { reason: rejected[0]?.reason ?? 'no_draftable_reads' } : {}) };
}
function draftOne(pairs, first, second, privateValues = new Set()) {
  const [a, b] = pairs[0];
  const q = queryTemplate(a.url, b.url, inputValues(first.input), inputValues(second.input), privateValues);
  if (q.reason) return { reason: q.reason };
  const h = headerTemplate(a, b, inputValues(first.input), inputValues(second.input), privateValues);
  if (h.reason) return { reason: h.reason };
  const projection = resultProjection(a);
  if (projection === null) return { reason: 'result_not_projectable' };
  const route = pathTemplate(a.url, b.url, inputValues(first.input), inputValues(second.input), null, privateValues);
  if (route.reason) return route;
  const origins = [...new Set(pairs.flatMap(([left]) => [left.url.origin]))].sort();
  const request = { method: a.method, url: `${a.url.origin}${route.path}`, ...(Object.keys(q.query).length ? { query: q.query } : {}), ...(Object.keys(h.headers).length ? { headers: h.headers } : {}), ...cookieTemplate(a, b) };
  const fields = answerFields(a);
  const usedInputs = Object.keys(first.input).filter(name => JSON.stringify(request).includes(`{{input.${name}}}`));
  const inputNames = usedInputs;
  const operation = { description: `Read ${a.method} ${route.path}; inputs: ${inputNames.length ? inputNames.join(', ') : 'none'}; answer fields: ${fields.length ? fields.join(', ') : 'bytes'}`,
    input: Object.fromEntries(Object.entries(first.input).filter(([name]) => usedInputs.includes(name)).map(([name, value]) => [name, { type: typeof value === 'number' ? 'number' : 'string' }])), request,
    expect: { status: a.response?.status ?? 200, ...(a.response?.contentType ? { contentType: a.response.contentType.split(';')[0] } : {}) }, result: { as: `${a.response?.contentType ?? ''}`.includes('json') ? 'json' : 'bytes', ...(typeof projection === 'string' && projection !== '$' ? { select: projection } : {}) } };
  return { origins, operation };
}
function operationFromTrace(run, trace, key, target = null) {
  const normalized = normalizeRun(run);
  const inputs = inputValues(normalized.input);
  const compatible = (candidate, request) => {
    const url = safeUrl(request.url), segments = pathSegments(url);
    if (candidate.method !== request.method || candidate.origin !== url.origin || candidate.pathSegments?.length !== segments.length) return false;
    if (!segments.every((value, index) => candidate.pathSegments[index]?.digest === keyedDigest(key, value) || inputs.has(String(value)))) return false;
    const headers = request.headers ?? {}, priorHeaders = candidate.headers ?? [];
    return priorHeaders.every(field => {
      if (field.name.startsWith('sec-') || ['user-agent', 'referer', 'accept', 'accept-encoding', 'accept-language', 'host', 'proxy-connection', 'cookie', 'upgrade-insecure-requests'].includes(field.name)) return true;
      const current = headers[field.name], currentSource = current && typeof current === 'object' ? current.source : request.headerSources?.[field.name];
      const currentCaptured = currentSource?.kind === 'captured' && currentSource.name === field.sourceName;
      return (field.source === 'captured' && currentCaptured) || (Object.hasOwn(headers, field.name) && keyedDigest(key, current?.value ?? current) === field.digest);
    });
  };
  const prior = target ?? (trace.requests ?? []).find(candidate => normalized.requests.some(request => compatible(candidate, request)));
  const pair = prior && normalized.requests.filter(request => compatible(prior, request)).sort((left, right) => {
    const leftUrl = safeUrl(left.url), rightUrl = safeUrl(right.url), targetNames = (prior.query ?? []).map(field => field.name).filter((name, index, all) => all.indexOf(name) === index).join(','),
      leftNames = [...new Set(leftUrl.searchParams.keys())].join(','), rightNames = [...new Set(rightUrl.searchParams.keys())].join(','),
      inputScore = url => [...url.searchParams.values()].filter(value => inputs.has(String(value))).length;
    return (Number(rightNames === targetNames) - Number(leftNames === targetNames)) * 100 + inputScore(rightUrl) - inputScore(leftUrl);
  })[0];
  if (!pair || !prior) return { reason: 'no_common_reads' };
  const query = {};
  // The prior path values are intentionally unavailable; compare keyed path
  // digests below and only materialize constants from the current run.
  const priorPath = prior.pathSegments ?? [];
  const currentPath = pathSegments(pair.url);
  const routeParts = [];
  for (let index = 0; index < currentPath.length; index += 1) {
    const oldDigest = priorPath[index]?.digest;
    if (inputs.has(String(currentPath[index]))) routeParts.push(`{{input.${inputs.get(String(currentPath[index]))}}}`);
    else if (oldDigest === keyedDigest(key, currentPath[index])) {
      if (!safeConstant(currentPath[index]) && !routeWord(currentPath[index], answerWords(normalized))) return { reason: 'private_constant' };
      routeParts.push(currentPath[index]);
    }
    else return { reason: 'unexplained_variation' };
  }
  const priorNames = [...new Set((prior.query ?? []).map(field => field.name))].sort();
  for (const name of [...new Set([...pair.url.searchParams.keys(), ...priorNames])].sort()) {
    const values = [];
    for (const [index, value] of pair.url.searchParams.getAll(name).entries()) {
      const old = (prior.query ?? []).find(field => field.name === name && field.index === index);
      if (!old) { if (inputs.has(String(value))) values.push(`{{input.${inputs.get(String(value))}}}`); else return { reason: 'unexplained_variation' }; continue; }
      if (inputs.has(String(value))) values.push(`{{input.${inputs.get(String(value))}}}`);
      else if (old.digest === keyedDigest(key, value)) {
        if (!safeConstant(value)) { if (String(value) === normalized.accountValue) values.push('{{binding.account}}'); else return { reason: 'private_constant' }; }
        else values.push(value);
      }
      else return { reason: 'unexplained_variation' };
    }
    if (values.length === 0) {
      const priorField = (prior.query ?? []).find(field => field.name === name);
      const inputName = trace.inputs?.find(input => priorField && input.digest === priorField.digest)?.name ?? Object.keys(normalized.input).find(input => input.toLowerCase() === name.toLowerCase());
      if (!inputName) return { reason: 'unexplained_variation' };
      query[name] = `{{input.${inputName}}}`;
    } else query[name] = values.length === 1 ? values[0] : values;
  }
  const headers = {};
  for (const [name, raw] of Object.entries(pair.headers ?? {})) {
    const value = raw && typeof raw === 'object' && Object.hasOwn(raw, 'value') ? raw.value : raw;
    const source = raw && typeof raw === 'object' ? raw.source : pair.headerSources?.[name];
    const captured = source?.kind === 'captured' || source === 'captured';
    const capturedName = typeof source?.name === 'string' ? source.name : raw?.name;
    if (/^(?:sec-|user-agent$|accept$|accept-encoding$|accept-language$|host$|proxy-connection$|referer$|cookie$|upgrade-insecure-requests$)/u.test(name.toLowerCase())) continue;
    const old = (prior.headers ?? []).find(field => field.name === name.toLowerCase());
    if (!old) return { reason: 'header_not_reconstructable' };
    if (captured && typeof capturedName === 'string' && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u.test(capturedName)) headers[name.toLowerCase()] = `{{secret.${capturedName}}}`;
    else if (inputs.has(String(value))) headers[name.toLowerCase()] = `{{input.${inputs.get(String(value))}}}`;
    else if (old.digest === keyedDigest(key, value)) {
      if (!safeConstant(value)) { if (String(value) === normalized.accountValue) headers[name.toLowerCase()] = '{{binding.account}}'; else return { reason: 'private_constant' }; }
      else headers[name.toLowerCase()] = value;
    }
    else return { reason: 'unexplained_header_variation' };
  }
  const projection = resultProjection(pair);
  if (projection === null) return { reason: 'result_not_projectable' };
  const routePath = `/${routeParts.join('/')}`;
  const fields = answerFields(pair);
  const request = { method: pair.method, url: `${pair.url.origin}${routePath}`, ...(Object.keys(query).length ? { query } : {}), ...(Object.keys(headers).length ? { headers } : {}), ...cookieTemplate(pair, pair) };
  const usedNames = Object.keys(normalized.input).filter(name => JSON.stringify(request).includes(`{{input.${name}}}`));
  const inputNames = usedNames;
  const optionalNames = new Set(Object.values(query).filter(value => typeof value === 'string' && /^\{\{input\./u.test(value)).map(value => value.slice(8, -2)));
  const operation = { description: `Read ${pair.method} ${routePath}; inputs: ${inputNames.length ? inputNames.join(', ') : 'none'}; answer fields: ${fields.length ? fields.join(', ') : 'bytes'}`, input: Object.fromEntries(Object.entries(normalized.input).filter(([name]) => usedNames.includes(name)).map(([name, value]) => [name, { type: typeof value === 'number' ? 'number' : 'string', ...(optionalNames.has(name) ? { optional: true } : {}) }])), request, expect: { status: pair.response?.status ?? 200, ...(pair.response?.contentType ? { contentType: pair.response.contentType.split(';')[0] } : {}) }, result: { as: `${pair.response?.contentType ?? ''}`.includes('json') ? 'json' : 'bytes', ...(typeof projection === 'string' && projection !== '$' ? { select: projection } : {}) } };
  const renderableAnswer = value => Array.isArray(value) ? value.length > 0 : value && typeof value === 'object' ? Object.values(value).some(child => renderableAnswer(child)) : typeof value === 'string' && value.length >= 3;
  if (pair.seen === false && prior.seen === false && !renderableAnswer(pair.response?.jsonShape)) return { reason: 'never_on_a_page' };
  return { site: normalized.site, loginKey: loginKey(normalized.login), origins: [pair.url.origin], operation, answerShape: pair.response?.jsonShape === undefined ? null : answerShape(pair.response.jsonShape), readsSeen: 1, htmlDocuments: normalized.htmlDocuments };
}
function shapeForOperation(run, operation, ...others) {
  const shapes = [run, ...others].map(source => {
    const request = Array.isArray(source?.requests) ? source.requests.find(item => matchesOperationRequest(item, operation)) : null;
    return request?.response?.jsonShape === undefined ? null : answerShape(request.response.jsonShape);
  }).filter(Boolean);
  return shapes.reduce(mergeShapes, null);
}
function learnedMap(compared) {
  const operations = Object.fromEntries((compared.operations ?? [compared.operation]).map(operation => [`read_${hash(`${operation.request.method}:${operation.request.url}`).slice(0, 10)}`, operation]));
  return { schema: MAP_SCHEMA, site: compared.site, origins: compared.origins, limits: { timeoutMs: 30_000 }, operations };
}
function keyedDigest(key, value) {
  return createHmac('sha256', key).update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');
}
function valueType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}
function traceOf(run, key, now) {
  const normalized = normalizeRun(run);
  const support = {
    ...(normalized.sessionCheck?.operation?.request?.url ? { sessionCheck: { bindingName: normalized.sessionCheck.bindingName, accountPath: normalized.sessionCheck.accountPath, operation: normalized.sessionCheck.operation } } : {}),
    ...(normalized.secretSources.length ? { secretSources: normalized.secretSources.map(source => ({ name: source.name, path: source.path, request: source.request, expect: source.expect })) } : {}),
  };
  const describe = (value, source = null) => ({ type: valueType(value), digest: keyedDigest(key, value), ...(source?.kind === 'captured' && typeof source.name === 'string' ? { source: 'captured', name: source.name } : {}) });
  const requests = normalized.requests.map(request => {
    const url = request.url;
    const query = [];
    for (const name of [...new Set(url.searchParams.keys())].sort()) for (const [index, value] of url.searchParams.getAll(name).entries()) query.push({ name, index, ...describe(value) });
    const headers = Object.entries(request.headers ?? {}).map(([name, value]) => {
      const actual = value && typeof value === 'object' && Object.hasOwn(value, 'value') ? value.value : value;
      const source = value && typeof value === 'object' ? value.source : request.headerSources?.[name];
      const described = describe(actual, source), sourceName = described.name;
      delete described.name;
      return { name: name.toLowerCase(), ...described, ...(sourceName ? { sourceName } : {}) };
    }).sort((a, b) => a.name.localeCompare(b.name));
    const response = request.response ?? {};
    return { method: request.method, ...(typeof request.seen === 'boolean' ? { seen: request.seen } : {}), origin: url.origin, pathSegments: pathSegments(url).map(value => ({ type: 'string', digest: keyedDigest(key, value) })), query, headers,
      cookies: (Array.isArray(request.cookies) ? request.cookies : Object.keys(request.cookies ?? {})).map(String).sort(),
      response: { status: response.status ?? null, type: response.contentType ?? null, shapeDigest: response.jsonShape === undefined ? null : keyedDigest(key, response.jsonShape), shape: response.jsonShape === undefined ? null : answerShape(response.jsonShape) } };
  });
  const safeSupport = draftHasRawSecret(support) ? {} : support;
  return { schema: `${SCHEMA}.trace`, site: normalized.site, loginKey: loginKey(normalized.login), ...(normalized.sessionId ? { sessionId: normalized.sessionId } : {}), ...(normalized.accountKey ? { accountKey: normalized.accountKey } : {}), signedIn: normalized.signedIn, createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 30 * 24 * 60 * 60 * 1000).toISOString(),
    inputs: Object.entries(normalized.input).filter(([, value]) => primitive(value)).map(([name, value]) => ({ name, ...describe(value) })), requests, rejected: normalized.rejected, ...(Object.keys(safeSupport).length ? { support: safeSupport } : {}) };
}

export function compareRuns(firstRun, secondRun) {
  const first = normalizeRun(firstRun), second = normalizeRun(secondRun);
  if ((first.signedIn || second.signedIn) && (!first.sessionCheck || !second.sessionCheck)) return { ok: false, reason: 'no_session_proof' };
  if (first.site !== second.site) return { ok: false, reason: 'different_site' };
  if (loginKey(first.login) !== loginKey(second.login)) return { ok: false, reason: 'different_login' };
  const pairs = pairRequests(first, second).filter(([left]) => !supportRequest(first, left));
  if (pairs.length === 0) return { ok: false, reason: 'no_common_reads', readsSeen: first.requests.length + second.requests.length };
  const privateValues = new Set([firstRun?.accountKey, secondRun?.accountKey].filter(value => typeof value === 'string'));
  const draft = draftOperation(pairs, first, second, privateValues);
  if (draft.reason) return { ok: false, reason: draft.reason, readsSeen: pairs.length };
  const unsafe = pairs.some(([a, b]) => containsSecret(a.response?.jsonShape) || containsSecret(b.response?.jsonShape));
  if (unsafe) return { ok: false, reason: 'secret_in_response_shape', readsSeen: pairs.length };
  return { ok: true, site: first.site, loginKey: loginKey(first.login), readsSeen: pairs.length, origins: draft.origins, operation: draft.operation, operations: draft.operations,
    htmlDocuments: first.htmlDocuments + second.htmlDocuments, rejected: [...first.rejected, ...second.rejected, ...(draft.rejected ?? [])] };
}

export function measureRun(run, { secondRun = null } = {}) {
  let normalized;
  try { normalized = normalizeRun(run); } catch (error) { return { readsSeen: 0, wouldDraft: false, reasons: [error.code ?? 'invalid_run'] }; }
  const reasons = [...new Set(normalized.rejected)];
  let wouldDraft = false;
  if (secondRun !== null) {
    const compared = compareRuns(run, secondRun);
    wouldDraft = compared.ok === true;
    if (!wouldDraft) reasons.push(compared.reason);
  } else reasons.push('insufficient_runs');
  return { readsSeen: normalized.requests.length, wouldDraft, reasons: [...new Set(reasons)].sort() };
}

export function measureRuns(runs) {
  if (!Array.isArray(runs)) return { readsSeen: 0, wouldDraft: 0, wouldNotDraft: 0, reasons: { invalid_runs: 1 }, sites: {} };
  const groups = new Map(), sites = {};
  for (const run of runs) {
    let normalized;
    try { normalized = normalizeRun(run); } catch (error) { sites.invalid ??= { readsSeen: 0, wouldDraft: 0, wouldNotDraft: 0, reasons: {} }; sites.invalid.wouldNotDraft += 1; sites.invalid.reasons[error.code ?? 'invalid_run'] = (sites.invalid.reasons[error.code ?? 'invalid_run'] ?? 0) + 1; continue; }
    const key = `${normalized.site}:${loginKey(normalized.login)}`;
    const row = sites[normalized.site] ??= { readsSeen: 0, wouldDraft: 0, wouldNotDraft: 0, reasons: {} };
    row.readsSeen += normalized.requests.length;
    for (const reason of normalized.rejected) row.reasons[reason] = (row.reasons[reason] ?? 0) + 1;
    const prior = groups.get(key);
    if (prior) {
      const result = measureRun(prior, { secondRun: run });
      if (result.wouldDraft) row.wouldDraft += 1; else row.wouldNotDraft += 1;
      for (const reason of result.reasons) row.reasons[reason] = (row.reasons[reason] ?? 0) + 1;
    }
    groups.set(key, run);
  }
  const total = Object.values(sites).reduce((sum, row) => ({ readsSeen: sum.readsSeen + row.readsSeen, wouldDraft: sum.wouldDraft + row.wouldDraft, wouldNotDraft: sum.wouldNotDraft + row.wouldNotDraft, reasons: Object.fromEntries(Object.entries({ ...sum.reasons, ...Object.fromEntries(Object.entries(row.reasons).map(([key, value]) => [key, (sum.reasons[key] ?? 0) + value])) })) }), { readsSeen: 0, wouldDraft: 0, wouldNotDraft: 0, reasons: {} });
  return { ...total, sites };
}

export function createAutoMapper({ stateDir = null, now = () => Date.now() } = {}) {
  const draftDir = stateDir ? path.join(stateDir, 'drafts') : null;
  const traceDir = stateDir ? path.join(stateDir, 'traces') : null;
  const getTraceKey = () => {
    if (!stateDir) fail('state_required', 'a state directory is required to retain an observation');
    return custodyKeyFor(stateDir);
  };
  const draftPath = (site, login) => {
    if (!draftDir) fail('state_required', 'a state directory is required to persist a draft');
    return path.join(draftDir, site, loginKey(login), `${hash(`${site}:${login}:${now()}:${randomUUID()}`).slice(0, 24)}.json`);
  };
  function withDraftLock(site, loginKeyValue, action) {
    const dir = path.join(draftDir, site, loginKeyValue), lock = path.join(dir, '.learn.lock');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + 10_000;
    let fd = null;
    while (fd === null) {
      try { fd = openSync(lock, 'wx', 0o600); writeSync(fd, `${process.pid} ${Date.now()}`); }
      catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        try { if (Date.now() - statSync(lock).mtimeMs > 30_000) unlinkSync(lock); } catch { /* another writer owns or removed it */ }
        if (Date.now() >= deadline) fail('draft_lock_timeout', 'another learning session held the draft lock too long');
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
    try { return action(); } finally { try { closeSync(fd); } catch { /* already closed */ } try { unlinkSync(lock); } catch { /* another recovery removed it */ } }
  }
  function recordRun(run) {
    const normalized = normalizeRun(run);
    if (!traceDir) return { ok: false, site: normalized.site, reason: 'measurement_only' };
    const trace = traceOf(run, getTraceKey(), now());
    const file = path.join(traceDir, normalized.site, trace.loginKey, `${Date.now()}-${randomUUID().slice(0, 8)}.json`);
    writeRecord(file, trace);
    return { ok: true, file, site: trace.site, loginKey: trace.loginKey, readsSeen: trace.requests.length, reasons: trace.rejected };
  }
  function pending(site = null, login = null) {
    if (!traceDir) return [];
    return listRecords(traceDir).filter(({ record }) => (!site || (record.site === site && record.loginKey === loginKey(login))) && Date.parse(record.expiresAt) > now())
      .map(({ file, record }) => ({ file, trace: record }));
  }
  function bindingPathFromExpectation(expect, fallback = 'account.slug') {
  const json = expect?.json;
  if (!json || typeof json !== 'object' || Array.isArray(json)) return fallback;
  const found = Object.entries(json).find(([, value]) => typeof value === 'string' && /\{\{\s*binding\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}/u.test(value));
  return found?.[0] ?? fallback;
}
function writeDraft(site, login, loginKeyValue, operation, evidence, accountKey = null, support = null) {
    const operationName = operationNameFor(operation);
    const operations = { [operationName]: operation };
    const origin = safeUrl(operation.request.url).origin;
    const map = { schema: MAP_SCHEMA, site, origins: [origin], limits: { timeoutMs: 30_000 }, operations, ...(JSON.stringify(operation).includes('{{binding.account}}') ? { binding: { account: { type: 'string' } } } : {}) };
    let accountPath = null;
    if (support?.sessionCheck?.operation?.request) {
      const check = support.sessionCheck.operation;
      const checkName = routeName(safeUrl(check.request.url).pathname);
      const bindingName = support.sessionCheck.bindingName;
      accountPath = support.sessionCheck.accountPath ?? bindingPathFromExpectation(check.expect);
      operations[checkName] = { ...check, input: {}, ...(support.signedIn === true ? { expect: { ...(check.expect ?? {}), json: { ...(check.expect?.json ?? {}), [accountPath]: `{{binding.${bindingName}}}` } } } : {}) };
      if (support.signedIn === true) {
        map.signIn = { browser: { start: `${origin}/` } };
        map.session = { check: checkName };
      }
      if (support.signedIn === true && typeof bindingName === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,47}$/u.test(bindingName)) map.binding = { [bindingName]: { type: 'string' } };
    }
    if (support?.signedIn === true && Array.isArray(support?.secretSources) && support.secretSources.length > 0) {
      const steps = support.secretSources.filter(source => source?.request?.url && typeof source.name === 'string').slice(0, 8).map((source, index) => ({ name: `capture_${source.name}_${index + 1}`, request: source.request, expect: source.expect ?? { status: 200 }, extract: { [source.name]: { from: 'json', path: source.path ?? source.name, secret: true } } }));
      if (steps.length > 0) map.signIn = { ...(map.signIn ?? {}), steps };
    }
    if (draftHasRawSecret(map)) return { ok: false, site, reason: 'secret_in_draft' };
    const mapSha256 = hash(JSON.stringify(map));
    return withDraftLock(site, loginKeyValue, () => {
      const known = knownDraft(site, login, mapSha256);
      if (known) {
        const shapes = known.record.evidence?.answerShapes ?? {};
        if (known.record.state === 'candidate' && evidence.answerShape && shapes[operationName]) {
          known.record.evidence.answerShapes = { ...shapes, [operationName]: mergeShapes(shapes[operationName], evidence.answerShape) };
          writeRecord(known.file, known.record);
        }
        return { ok: true, state: known.record.state, site, loginKey: loginKeyValue, file: known.file, operation: operationName };
      }
      const file = draftPath(site, login);
      const record = { schema: SCHEMA, state: 'candidate', site, loginKey: loginKeyValue, ...(accountKey ? { accountKey } : {}), createdAt: new Date(now()).toISOString(), mapSha256, source: map,
        evidence: { ...evidence, ...(evidence.answerShape ? { answerShapes: { [operationName]: evidence.answerShape }, answerShape: undefined } : {}), operation: operationName,
          ...(accountKey ? { accountKey } : {}), ...(support?.signedIn === true && accountPath ? { accountPath } : {}) } };
      if (record.evidence.answerShape === undefined) delete record.evidence.answerShape;
      writeRecord(file, record);
      return { ok: true, state: record.state, site, loginKey: loginKeyValue, file, operation: operationName };
    });
  }
  function draft(firstRun, secondRun) {
    const compared = compareRuns(firstRun, secondRun);
    if (!compared.ok) return { ok: false, ...compared };
    const files = [];
    for (const operation of compared.operations ?? [compared.operation]) {
      const written = writeDraft(compared.site, firstRun.login, compared.loginKey, operation, { runCount: 2, readsSeen: 1, htmlDocuments: compared.htmlDocuments, answerShape: shapeForOperation(firstRun, operation, secondRun) }, typeof firstRun.accountKey === 'string' ? hash(firstRun.accountKey).slice(0, 16) : null, { sessionCheck: firstRun.sessionCheck, secretSources: firstRun.secretSources, signedIn: firstRun.signedIn });
      if (written.ok) files.push(written);
    }
    if (files.length === 0) return { ok: false, site: compared.site, reason: 'secret_in_draft' };
    return { ...files[0], files: files.map(item => item.file), rejected: compared.rejected };
  }
  function candidates(site, login) {
    if (!draftDir || !siteOf(site) || typeof login !== 'string') return [];
    const dir = path.join(draftDir, site, loginKey(login));
    if (!existsSync(dir)) return [];
    return listRecords(dir).flatMap(({ file, record: draft }) => {
      if (draft.state === 'proving' && draft.source?.schema === MAP_SCHEMA) {
        draft.state = 'candidate'; draft.updatedAt = new Date(now()).toISOString(); draft.proof = { ...(draft.proof ?? {}), ok: false, reason: 'proof_interrupted' };
        writeRecord(file, draft);
      }
      return draft.state === 'candidate' && draft.source?.schema === MAP_SCHEMA ? [{ file, draft }] : [];
    });
  }
  function offer(site, login) {
    const key = loginKey(login);
    if (!draftDir || !siteOf(site) || !existsSync(path.join(draftDir, site))) return [];
    const rows = [];
    for (const account of readdirSync(path.join(draftDir, site))) {
      if (account !== key) continue;
      const dir = path.join(draftDir, site, account);
      for (const { file, record: row } of listRecords(dir)) {
        if (row.state === 'runnable') rows.push({ site, loginKey: key, file, state: row.state, operations: Object.keys(row.source?.operations ?? {}) });
      }
    }
    return rows;
  }
  // The same read as learned before, whatever its state: a stale one stays stale and is not learned anew.
  function knownDraft(site, login, mapSha256) {
    const dir = path.join(draftDir, site, loginKey(login));
    return existsSync(dir) ? listRecords(dir).find(({ record }) => record?.mapSha256 === mapSha256) ?? null : null;
  }
  function transition(file, state, { proof = null } = {}) {
    if (!['candidate', 'proving', 'runnable', 'stale'].includes(state)) fail('invalid_state', 'unknown draft state');
    const record = readRecord(file);
    if (!record) return { ok: false, reason: 'record_unreadable', file };
    record.state = state; record.updatedAt = new Date(now()).toISOString();
    if (proof) record.proof = { ...(record.proof ?? {}), ...proof };
    writeRecord(file, record);
    return { ok: true, state, file };
  }
  function checkVisit(record, run) {
    const supportName = record.source?.session?.check ?? null;
    const operationEntries = Object.entries(record.source?.operations ?? {}).filter(([name]) => name !== supportName);
    const normalized = normalizeRun(run);
    const matching = operationEntries.map(([, operation]) => ({ operation, request: normalized.requests.find(item => matchesOperationRequest(item, operation)) }));
    const answerChecks = operationEntries.map(([name]) => {
      const browserResult = run.browserResults?.[name] ?? (operationEntries.length === 1 ? run.browserResult : undefined);
      const plainResult = run.plainResults?.[name] ?? (operationEntries.length === 1 ? run.plainResult : undefined);
      const hasAnswers = browserResult !== undefined && plainResult !== undefined;
      const sameAnswer = hasAnswers && stable(browserResult) === stable(plainResult);
      const shapeCheck = answerMatchesShape(record.evidence?.answerShapes?.[name] ?? record.evidence?.answerShape, browserResult);
      return { sameAnswer, shapeCheck };
    });
    const answerChanged = answerChecks.find(check => !check.sameAnswer);
    const shapeChanged = answerChecks.find(check => !check.shapeCheck.ok);
    const accountOk = !record.accountKey || (typeof run.accountKey === 'string' && hash(run.accountKey).slice(0, 16) === record.accountKey);
    const allRequests = matching.every(({ operation, request }) => request && request.response?.status === operation.expect?.status);
    const answersOk = answerChecks.length > 0 && !answerChanged && !shapeChanged;
    const ok = normalized.site === record.site && loginKey(normalized.login) === record.loginKey && allRequests && answersOk && accountOk;
    return { site: normalized.site, loginKey: loginKey(normalized.login), readsSeen: normalized.requests.length, ok, reason: ok ? null : (shapeChanged?.shapeCheck.reason ?? (answerChanged ? 'answer_changed' : (!accountOk ? 'account_changed' : 'proof_mismatch'))) };
  }
  function check(file, run) { const record = readRecord(file); return record ? checkVisit(record, run) : { ok: false, reason: 'record_unreadable' }; }
  function prove(file, browserRuns) {
    const record = readRecord(file);
    if (!record) return { ok: false, reason: 'record_unreadable', file };
    if (!Array.isArray(browserRuns) || browserRuns.length < 2) return transition(file, 'candidate', { proof: { ok: false, reason: 'insufficient_proofs' } });
    const checks = browserRuns.slice(0, 2).map(run => checkVisit(record, run));
    const ok = checks.every(check => check.ok);
    return transition(file, ok ? 'runnable' : 'stale', { proof: { ok, checks: checks.map(({ site, loginKey: key, readsSeen, ok: passed, reason }) => ({ site, loginKey: key, readsSeen, ok: passed, ...(reason ? { reason } : {}) })) } });
  }
  function learn(run) {
    const normalized = normalizeRun(run);
    const traces = pending(normalized.site, normalized.login).map(row => row.trace).filter(trace => trace && (!normalized.sessionId || trace.sessionId !== normalized.sessionId));
    if (traces.length === 0) return { ok: false, site: normalized.site, reason: 'insufficient_runs', readsSeen: normalized.requests.length };
    const key = getTraceKey(), byRoute = new Map(), rejected = [];
    for (const prior of traces) {
      for (const candidate of prior.requests ?? []) {
        const operation = operationFromTrace(run, prior, key, candidate);
        if (!operation.reason) {
          if (supportRequest(normalized, operation.operation.request)) continue;
          const supportName = normalized.sessionCheck?.operation?.request?.url ? routeName(safeUrl(normalized.sessionCheck.operation.request.url).pathname) : null;
          const name = routeName(safeUrl(operation.operation.request.url).pathname), opKey = `${name}:${operationNameFor(operation.operation)}`, previous = byRoute.get(opKey);
          if (name === supportName) continue;
          if (previous) operation.answerShape = mergeShapes(previous.answerShape, operation.answerShape);
          byRoute.set(opKey, operation);
        }
        else rejected.push(operation.reason);
      }
    }
    const candidates = [...byRoute.values()].filter(candidate => {
      if (usefulShape(candidate.answerShape) === false) { rejected.push('effect_like_answer'); return false; }
      return true;
    });
    if (candidates.length === 0) return { ok: false, site: normalized.site, reason: rejected[0] ?? 'no_common_reads', readsSeen: normalized.requests.length, rejected };
    const files = [];
    const priorTrace = traces.find(trace => trace.support);
    const support = run.sessionCheck || run.secretSources?.length ? { sessionCheck: run.sessionCheck, secretSources: run.secretSources, signedIn: run.signedIn } : (priorTrace?.support ? { ...priorTrace.support, signedIn: priorTrace.signedIn } : null);
    for (const operation of candidates.map(candidate => candidate.operation)) {
      const candidate = candidates.find(item => item.operation === operation) ?? null;
      const written = writeDraft(normalized.site, normalized.login, loginKey(normalized.login), operation, { runCount: 2, readsSeen: 1, htmlDocuments: normalized.htmlDocuments, answerShape: candidate?.answerShape ?? null }, typeof run.accountKey === 'string' ? hash(run.accountKey).slice(0, 16) : null, support);
      if (written.ok) files.push(written); else rejected.push(written.reason ?? 'draft_write_rejected');
    }
    if (files.length === 0) return { ok: false, site: normalized.site, reason: rejected.at(-1) ?? 'secret_in_draft', rejected };
    return { ...files[0], files: files.map(item => item.file), rejected };
  }
  // A task the recorder saw done, kept for the person. State 'task', and no source map: the site runtime takes a
  // record for a learned read only by its state and its source, so a task draft is never offered or run by itself.
  // One file per site, login and operation: a draft seen again replaces the one before it.
  function keepTaskDraft(task, { site = null, login = null } = {}) {
    const siteName = siteOf(site);
    if (!draftDir) return { ok: false, reason: 'state_required' };
    if (!siteName || typeof login !== 'string' || !login || !task || typeof task !== 'object') return { ok: false, reason: 'task_draft_invalid' };
    const key = loginKey(login), operation = typeof task.operation === 'string' && OPERATION_RE.test(task.operation) ? task.operation : 'action'; // an operation's name, not a site's
    const dir = path.join(draftDir, siteName, key);
    for (const { file, record } of listRecords(dir)) if (record.state === 'task' && record.operation === operation) { try { unlinkSync(file); } catch { /* replaced below */ } }
    const record = { schema: SCHEMA, state: 'task', site: siteName, loginKey: key, login, operation, createdAt: new Date(now()).toISOString(), task };
    try { const file = path.join(dir, `task-${hash(`${siteName}:${key}:${operation}`).slice(0, 16)}.json`); writeRecord(file, record); return { ok: true, file, site: siteName, loginKey: key, operation, state: task.state ?? null }; }
    catch { return { ok: false, reason: 'task_draft_write_failed' }; }
  }
  function taskDrafts(site = null, login = null) {
    if (!draftDir) return [];
    return listRecords(draftDir).filter(({ record }) => record.schema === SCHEMA && record.state === 'task' && (!site || record.site === site) && (!login || record.loginKey === loginKey(login)))
      .map(({ file, record }) => ({ file, record })).sort((a, b) => a.record.createdAt.localeCompare(b.record.createdAt));
  }
  function dropTaskDraft(file) { if (typeof file !== 'string' || !file.startsWith(`${draftDir}${path.sep}`)) return false; try { unlinkSync(file); return true; } catch { return false; } }
  return Object.freeze({ draft, learn, recordRun, pending, candidates, offer, transition, check, prove, compareRuns, measureRun, keepTaskDraft, taskDrafts, dropTaskDraft });
}

export const autoMapSchema = MAP_SCHEMA;
export const autoMapLoginKey = loginKey;
// Every text value of the answers this visit saw, in lower case; in memory, for the check above only.
function answerWords(run) {
  const out = new Set(run.accountValue ? [String(run.accountValue).toLowerCase()] : []);
  const walk = value => { if (typeof value === 'string') out.add(value.toLowerCase()); else if (Array.isArray(value)) value.forEach(walk); else if (value && typeof value === 'object') Object.values(value).forEach(walk); };
  for (const request of run.requests ?? []) walk(request.response?.jsonShape);
  return out;
}
