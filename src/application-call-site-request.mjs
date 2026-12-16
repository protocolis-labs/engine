// REQUEST33: the request of a call-site operation, in the generated program algebra the native lane already evaluates.
// Pure over its inputs: no source is executed and nothing is sent. Argument values are private and stay execution-local.
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { unsafeDotSegment } from './request-address-segments.mjs';
import { materializeSourceFetchRequestProgram, validateSourceFetchRequestProgram } from './source-fetch-request-program.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, { maxDepth: 128, maxNodes: 250_000, maxBytes: 1024 * 1024 });
const PATH_SEGMENT = /^[^/\\;?#\s]{1,256}$/u;
const QUERY_VALUE = /^[^#&\s]{0,512}$/u;

export const CALL_SITE_FETCH_CONTRACT = Object.freeze({ schema: 'apc-call-site-security.v1', transport: 'ambient_session_cookie', authorityHeaders: 'none' });

export class ApplicationCallSiteRequestError extends Error {
  constructor(code, message) { super(message); this.name = 'ApplicationCallSiteRequestError'; this.code = code; }
}
const fail = (code, message) => { throw new ApplicationCallSiteRequestError(code, message); };

function urlExpression(urlTemplate) {
  const quasis = [];
  const expressions = [];
  let last = 0;
  for (const match of urlTemplate.matchAll(/\{(id\d+)\}/gu)) {
    quasis.push(urlTemplate.slice(last, match.index));
    expressions.push({ kind: 'argument', name: match[1] });
    last = match.index + match[0].length;
  }
  quasis.push(urlTemplate.slice(last));
  return { kind: 'template', quasis, expressions };
}

/** The generated program for one call-site operation. Carries no argument value. */
export function compileCallSiteRequestProgram({ operation, runtimeBaseUrl }) {
  const call = operation?.clientCall;
  if (!call || call.grammar !== 'closed-request-v1' || !['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(operation.method)) fail('call_site_program_invalid', 'operation has no call-site request');
  const [evidence] = operation.evidence;
  const encoding = call.bodyEncoding;
  const include = call.credentialsMode === 'include';
  const initKeys = [...new Set([...(operation.method === 'GET' ? [] : ['method']), ...(encoding ? ['body'] : []), ...(call.headers?.length ? ['headers'] : []), ...(include ? ['credentials'] : [])])].sort();
  const core = {
    schema: 'apc-source-fetch-request-program.v1', compilerVersion: 'source-fetch-expression-v1',
    origin: new URL(runtimeBaseUrl).origin, baseUrl: runtimeBaseUrl, method: operation.method,
    argumentNames: [...operation.parameterNames].sort(),
    fetchContract: { methodDerivation: operation.method === 'GET' ? 'default' : 'explicit_literal',
      credentialsMode: call.credentialsMode, credentialsDerivation: include ? 'explicit_literal' : 'default',
      requestMode: 'cors', requestModeDerivation: 'default', referrer: 'client', referrerDerivation: 'default',
      referrerPolicy: 'inherit', referrerPolicyDerivation: 'default', requestInitKeys: initKeys },
    source: { artifactSha256: evidence.provenance.bundleSha256, sourceUrl: evidence.sourceUrl,
      fetchByteStart: evidence.byteStart, fetchByteEnd: evidence.byteEnd, fetchSha256: evidence.sha256 },
    request: { url: urlExpression(operation.urlTemplate), method: operation.method,
      headers: (call.headers ?? []).map(header => ({ name: header.name, value: { kind: 'literal', value: header.value } })),
      body: call.literalBody !== undefined ? {kind:'literal',value:call.literalBody} : encoding ? { kind: 'argument', name: 'body' } : null, init: include ? { credentials: 'include' } : {} },
  };
  return validateSourceFetchRequestProgram({ ...core, programSha256: sha256(`APC-SOURCE-FETCH-REQUEST-PROGRAM-V1\0${encode(core)}`) });
}

/** Check and normalise argument values for this operation: an address value stays one segment; a body is JSON. */
export function callSiteArguments(operation, argumentsValue = {}) {
  const output = {};
  const queryStart = operation.urlTemplate.indexOf('?');
  for (const name of operation.parameterNames) {
    const value = argumentsValue[name];
    if (typeof value !== 'string') fail('call_site_argument_missing', `argument ${name} is required`);
    if (name === 'body') continue;
    const inQuery = queryStart >= 0 && operation.urlTemplate.indexOf(`{${name}}`) > queryStart;
    if (['.', '..'].includes(value) || (!inQuery && value.includes('%')) || /%2e|%2f|%5c/iu.test(value) || !(inQuery ? QUERY_VALUE : PATH_SEGMENT).test(value)) {
      fail('call_site_argument_address_refused', `argument ${name} would change the address`);
    }
    output[name] = value;
  }
  const assembled = operation.urlTemplate.replace(/\{(id\d+)\}/gu, (_match, name) => output[name] ?? '');
  if (unsafeDotSegment(assembled)) fail('call_site_argument_address_refused', 'argument would change the address');
  if (operation.clientCall.literalBody !== undefined) return output;
  if (operation.clientCall.bodyEncoding === 'json') {
    let parsed;
    try { parsed = JSON.parse(argumentsValue.body); } catch { fail('call_site_body_invalid', 'body must be JSON'); }
    output.body = JSON.stringify(parsed);
  } else if (operation.clientCall.bodyEncoding === 'raw') output.body = argumentsValue.body;
  return output;
}

export function materializeCallSiteRequest({ operation, runtimeBaseUrl, arguments: argumentsValue }) {
  const program = compileCallSiteRequestProgram({ operation, runtimeBaseUrl });
  const request = materializeSourceFetchRequestProgram(program, { arguments: callSiteArguments(operation, argumentsValue) });
  if (new URL(request.url).origin !== new URL(runtimeBaseUrl).origin) fail('call_site_origin_refused', 'request left the application origin');
  return request;
}
