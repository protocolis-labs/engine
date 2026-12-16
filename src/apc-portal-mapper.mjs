// Map a read from independent examples. No browser, network, storage, or execution authority.
// Only reviewed vocabulary may become part of a public draft. Never emit an example value,
// raw request, guessed authentication scheme, or a validator message containing the input.
import Ajv from 'ajv';
import { canonicalJson } from './canonical-json.mjs';
// 1.0.0 (a reviewer's boundary, 16 Dec 2026): the pure name rule the reviewed runtime applies to version 1 outputs.
import { isSensitivePortalOutputName } from './apc-portal-output-name.mjs';

const ajv = new Ajv({ strict: true, ownProperties: true });
const name = { type: 'string', pattern: '^[a-zA-Z][a-zA-Z0-9_]{0,47}$', not: { enum: ['constructor', 'prototype'] } };
const publicNames = items => ({ type: 'array', minItems: 1, maxItems: 16, uniqueItems: true, items });
const closed = properties => ({ type: 'object', properties, required: Object.keys(properties), additionalProperties: false });
const validIntent = ajv.compile(closed({
  operationId: name, input: name, outputs: publicNames(name),
  origin: { type: 'string' },
  pathWords: publicNames({ type: 'string', pattern: '^[a-zA-Z][a-zA-Z0-9_-]{0,47}$' }),
}));
const fixtureOrigin = origin => /^https:\/\/[a-z][a-z0-9-]{0,48}\.invalid$/u.test(origin);
const validEnrollment = ajv.compile(closed({
  enrolledOrigins: publicNames({ type: 'string', maxLength: 261 }),
}));

// Syntax only. DNS, peer binding and request permission belong to the transport and reviewer.
function canonicalPublicOrigin(origin) {
  if (!URL.canParse(origin)) return false;
  const url = new URL(origin);
  if (url.protocol !== 'https:' || url.origin !== origin || url.port) return false;
  const labels = url.hostname.split('.');
  const suffix = labels.at(-1);
  return labels.length > 1 && /^[a-z]{2,63}$/u.test(suffix)
    && !['invalid', 'localhost', 'local', 'internal', 'home', 'lan', 'test', 'example', 'onion', 'arpa'].includes(suffix)
    && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label));
}
const validExamples = ajv.compile({
  type: 'array', minItems: 2, maxItems: 16,
  items: closed({
    inputValue: { type: 'string', pattern: '^[a-zA-Z0-9_-]{1,96}$' },
    // Expected fields are supplied by the task's independent record, NOT learned from the call.
    expected: { type: 'object', minProperties: 1, maxProperties: 16 },
    calls: { type: 'array', minItems: 1, maxItems: 48, items: closed({
      method: { type: 'string' }, url: { type: 'string', maxLength: 2048 },
      status: { type: 'integer' }, contentType: { type: 'string' }, complete: { type: 'boolean' },
      body: {},
    }) },
  }),
});
const snapshot = data => JSON.parse(canonicalJson(data, { maxBytes: 512_000, maxNodes: 20_000, maxDepth: 16 }));
const refuse = reason => ({ ok: false, reason });

// Match the actual bytes of simple paths, not a URL parser's normalized spelling.
// A second plausible read is ambiguous even when only one response looks successful.
function candidatePath(intent, sample, { url }) {
  if (!url.startsWith(`${intent.origin}/`)) return null;
  const segments = url.slice(intent.origin.length + 1).split('/');
  if (segments.length < 2 || segments.length > 12) return null;
  const slot = segments.indexOf(sample.inputValue);
  if (slot < 0 || slot !== segments.lastIndexOf(sample.inputValue)) return null;
  segments[slot] = `{${intent.input}}`;
  if (!segments.every((word, i) => i === slot || intent.pathWords.includes(word))) return null;
  return `/${segments.join('/')}`;
}

function openApiDraft({ operationId, origin, pathTemplate, input, fields }) {
  const response = {
    type: 'object', required: Object.keys(fields),
    properties: Object.fromEntries(Object.entries(fields).map(([key, type]) => [key, { type }])),
  };
  return {
    openapi: '3.0.3', info: { title: 'APC observed read (draft)', version: '1.0.0' },
    'x-apc-stage': 'draft', servers: [{ url: origin }],
    paths: { [pathTemplate]: { get: {
      operationId, parameters: [{ in: 'path', name: input, required: true, schema: { type: 'string' } }],
      responses: { 200: { description: 'Required observed fields', content: { 'application/json': { schema: response } } } },
    } } },
  };
}

/** intent is a reviewed public vocabulary, not a permission. examples are bounded private
 * observations from a trusted local collector after parsing. No HAR or raw headers accepted.
 * Require one stable route, one varying path input, and independently corroborated outputs. */
export function draftPortalRead(publicIntent, examples) {
  return draftRead(publicIntent, examples, fixtureOrigin);
}

/** Construct on the trusted side, separately from the observed data. The returned
 * mapper can only make drafts for these exact origins. It cannot issue requests. */
export function createPublicPortalReadMapper(configuration) {
  let config;
  try { config = snapshot(configuration); } catch { /* Reject without echoing untrusted input. */ }
  if (!validEnrollment(config) || !config.enrolledOrigins.every(canonicalPublicOrigin)) {
    throw new TypeError('invalid_origin_enrollment');
  }
  const enrolled = new Set(config.enrolledOrigins);
  return (intent, examples) => draftRead(intent, examples, origin => enrolled.has(origin));
}

function draftRead(publicIntent, examples, allowedOrigin) {
  let intent, samples;
  try {
    intent = snapshot(publicIntent);
    samples = snapshot(examples);
  } catch {
    return refuse('invalid_observation');
  }
  if (!validIntent(intent) || !allowedOrigin(intent.origin) || intent.outputs.includes(intent.input)) return refuse('invalid_intent');
  // A reviewed output named like a secret is refused. A net for a reviewer's slip, not a privacy classifier.
  if (intent.outputs.some(isSensitivePortalOutputName)) return refuse('sensitive_output');
  if (!validExamples(samples)) return refuse('invalid_observation');
  const { origin, input, operationId, outputs } = intent;
  const values = new Set(samples.map(sample => sample.inputValue));
  if (values.size < 2 || intent.pathWords.some(word => values.has(word))) return refuse('unproven_input');
  const fields = { [input]: 'string' };
  let pathTemplate;
  for (const sample of samples) {
    const matches = sample.calls.map(call => ({ call, path: candidatePath(intent, sample, call) })).filter(m => m.path);
    if (matches.length !== 1) return refuse(matches.length ? 'ambiguous_read' : 'missing_read');
    const [{ call, path }] = matches;
    pathTemplate ??= path;
    if (pathTemplate !== path) return refuse('route_drift');
    if (call.method !== 'GET' || call.status !== 200 || !call.complete ||
        !/^application\/json(?:;\s*charset=utf-8)?$/iu.test(call.contentType)) return refuse('invalid_read');
    const { body } = call;
    if (!body || typeof body !== 'object' || Array.isArray(body) || !Object.hasOwn(body, input) ||
        body[input] !== sample.inputValue) return refuse('record_mismatch');
    if (Object.keys(sample.expected).length !== outputs.length) return refuse('unverified_output');
    for (const key of outputs) {
      const type = typeof body[key];
      if (!Object.hasOwn(sample.expected, key) || !Object.hasOwn(body, key) ||
          !['string', 'number', 'boolean'].includes(type) || body[key] !== sample.expected[key]) return refuse('unverified_output');
      if (Object.hasOwn(fields, key) && fields[key] !== type) return refuse('schema_drift');
      fields[key] = type;
    }
  }
  const operation = { operationId, method: 'GET', origin, pathTemplate, input, fields };
  const varyingFields = [input, ...outputs.filter(key => new Set(samples.map(s => s.expected[key])).size > 1)];
  return { ok: true, operation, openapi: openApiDraft(operation),
    evidence: { stage: 'draft', observations: samples.length, distinctInputs: values.size, varyingFields } };
}
