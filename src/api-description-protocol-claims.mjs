import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const HTTP_METHODS = new Set(['delete', 'get', 'head', 'patch', 'post', 'put']);
const JSON_MEDIA = /^(?:application|text)\/(?:[^;]+\+)?json(?:;|$)/iu;
const FORM_MEDIA = /^application\/x-www-form-urlencoded(?:;|$)/iu;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_SCHEMA_DEPTH = 24;
const MAX_RESPONSE_FIELDS = 256;
const MAX_EXAMPLE_SCALARS = 64;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApiDescriptionProtocolClaimError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApiDescriptionProtocolClaimError';
    this.code = code;
  }
}

function pointerParts(reference) {
  if (typeof reference !== 'string' || !reference.startsWith('#/')) return null;
  try {
    return reference.slice(2).split('/').map(part => decodeURIComponent(part)
      .replace(/~1/gu, '/').replace(/~0/gu, '~'));
  } catch {
    return null;
  }
}

function resolveInternalReference(document, reference) {
  const parts = pointerParts(reference);
  if (!parts) return null;
  let current = document;
  for (const part of parts) {
    if (!current || typeof current !== 'object' || !Object.hasOwn(current, part)) return null;
    current = current[part];
  }
  return current;
}

function resolvedObject(document, value, gaps, stack = new Set(), depth = 0) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  if (depth > MAX_SCHEMA_DEPTH) {
    gaps.add('schema_depth_exceeded');
    return {};
  }
  if (typeof value.$ref !== 'string') return value;
  if (!value.$ref.startsWith('#/')) {
    gaps.add('external_reference_unbundled');
    return {};
  }
  if (stack.has(value.$ref)) {
    gaps.add('schema_reference_cycle');
    return {};
  }
  const target = resolveInternalReference(document, value.$ref);
  if (!target || typeof target !== 'object') {
    gaps.add('internal_reference_missing');
    return {};
  }
  const next = new Set(stack);
  next.add(value.$ref);
  return resolvedObject(document, target, gaps, next, depth + 1);
}

function safePatternClaim(pattern) {
  if (typeof pattern !== 'string' || Buffer.byteLength(pattern, 'utf8') > 512) return null;
  const match = /^\^\[((?:\\.|[^\]\\])+)\](\+|\*|\?|\{\d{1,4}(?:,\d{0,4})?\})\$$/u.exec(pattern);
  if (!match || /\\[1-9]|\(\?|\|/u.test(pattern)) return null;
  return { source: pattern, safeClass: 'anchored_character_class' };
}

function scalarConstraint(document, raw, gaps, depth = 0) {
  const schema = resolvedObject(document, raw, gaps, new Set(), depth);
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) {
    gaps.add('schema_shape_invalid');
    return { types: [] };
  }
  const supported = new Set([
    '$ref', 'anyOf', 'default', 'description', 'enum', 'example', 'exclusiveMaximum',
    'exclusiveMinimum', 'items', 'maxItems', 'maxLength', 'maximum', 'minItems',
    'minLength', 'minimum', 'nullable', 'pattern', 'readOnly', 'title', 'type', 'writeOnly',
  ]);
  for (const key of Object.keys(schema)) {
    if (!supported.has(key)) gaps.add(`unsupported_schema_keyword:${key}`);
  }
  const types = typeof schema.type === 'string' ? [schema.type] : [];
  if (schema.anyOf !== undefined) {
    if (!Array.isArray(schema.anyOf) || schema.anyOf.length < 1 || schema.anyOf.length > 8) {
      gaps.add('schema_anyof_invalid');
    } else {
      for (const branch of schema.anyOf) {
        const branchConstraint = scalarConstraint(document, branch, gaps, depth + 1);
        types.push(...branchConstraint.types);
      }
    }
  }
  if (schema.nullable === true) types.push('null');
  const constraint = { types: [...new Set(types)].sort() };
  if (schema.type === 'array') {
    if (!schema.items || typeof schema.items !== 'object' || Array.isArray(schema.items)) {
      gaps.add('schema_array_items_invalid');
    } else {
      const itemGaps = new Set();
      const items = scalarConstraint(document, schema.items, itemGaps, depth + 1);
      if (items.types.length !== 1 || items.types[0] === 'array') {
        itemGaps.add('schema_array_item_scalar_unproved');
      }
      for (const gap of itemGaps) gaps.add(`array_item:${gap}`);
      constraint.items = items;
    }
    for (const key of ['minItems', 'maxItems']) {
      if (schema[key] === undefined) continue;
      if (Number.isInteger(schema[key]) && schema[key] >= 0 && schema[key] <= 1_024) {
        constraint[key] = schema[key];
      } else gaps.add(`schema_${key}_invalid`);
    }
  }
  if (Number.isInteger(schema.minLength) && schema.minLength >= 0) constraint.minLength = schema.minLength;
  if (Number.isInteger(schema.maxLength) && schema.maxLength >= 0) constraint.maxLength = schema.maxLength;
  if (Array.isArray(schema.enum) && schema.enum.length > 0 && schema.enum.length <= 64) {
    constraint.enum = JSON.parse(canonicalJson(schema.enum));
  } else if (schema.enum !== undefined) gaps.add('schema_enum_invalid');
  if (schema.pattern !== undefined) {
    const pattern = safePatternClaim(schema.pattern);
    if (pattern) constraint.pattern = pattern;
    else gaps.add('unsafe_or_unsupported_pattern');
  }
  if (schema.default !== undefined) {
    if (schema.default === null || ['string', 'number', 'boolean'].includes(typeof schema.default)) {
      constraint.default = JSON.parse(canonicalJson(schema.default));
    } else gaps.add('schema_default_invalid');
  }
  for (const key of ['minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum']) {
    if (schema[key] === undefined) continue;
    if (typeof schema[key] === 'number' && Number.isFinite(schema[key])) {
      constraint[key] = schema[key];
    } else if (!['exclusiveMinimum', 'exclusiveMaximum'].includes(key)
      || typeof schema[key] !== 'boolean') {
      gaps.add(`schema_${key}_invalid`);
    } else if (schema[key] === true) {
      const paired = key === 'exclusiveMinimum' ? 'minimum' : 'maximum';
      if (typeof schema[paired] !== 'number' || !Number.isFinite(schema[paired])) {
        gaps.add(`schema_${key}_invalid`);
      } else constraint[key] = schema[paired];
    }
  }
  return constraint;
}

function mergedObjectSchema(document, raw, gaps, stack = new Set(), depth = 0) {
  const schema = resolvedObject(document, raw, gaps, stack, depth);
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) {
    gaps.add('schema_shape_invalid');
    return { properties: {}, required: [] };
  }
  const merged = { properties: {}, required: [] };
  if (schema.type !== undefined && schema.type !== 'object') gaps.add(`unsupported_object_type:${schema.type}`);
  if (schema.properties !== undefined) {
    if (!schema.properties || typeof schema.properties !== 'object' || Array.isArray(schema.properties)) {
      gaps.add('schema_properties_invalid');
    } else {
      Object.assign(merged.properties, schema.properties);
    }
  }
  if (schema.required !== undefined) {
    if (Array.isArray(schema.required) && schema.required.every(item => typeof item === 'string')) {
      merged.required.push(...schema.required);
    } else gaps.add('schema_required_invalid');
  }
  if (schema.allOf !== undefined) {
    if (!Array.isArray(schema.allOf) || schema.allOf.length > 16) gaps.add('schema_allof_invalid');
    else {
      for (const child of schema.allOf) {
        const part = mergedObjectSchema(document, child, gaps, stack, depth + 1);
        Object.assign(merged.properties, part.properties);
        merged.required.push(...part.required);
      }
    }
  }
  for (const key of ['anyOf', 'oneOf', 'not', 'if', 'then', 'else', 'patternProperties']) {
    if (schema[key] !== undefined) gaps.add(`unsupported_schema_keyword:${key}`);
  }
  return { properties: merged.properties, required: [...new Set(merged.required)].sort() };
}

function requestShape(document, raw, gaps) {
  const schema = mergedObjectSchema(document, raw, gaps);
  const fields = Object.entries(schema.properties).map(([name, field]) => {
    const fieldGaps = new Set();
    const resolved = resolvedObject(document, field, fieldGaps);
    const readOnly = resolved?.readOnly === true;
    const constraint = readOnly ? null : scalarConstraint(document, field, fieldGaps);
    if (schema.required.includes(name) && fieldGaps.size > 0) {
      for (const gap of fieldGaps) gaps.add(`required_field:${name}:${gap}`);
    }
    return {
      name,
      required: schema.required.includes(name),
      readOnly,
      writeOnly: resolved?.writeOnly === true,
      constraint,
      projectionComplete: fieldGaps.size === 0,
      gaps: [...fieldGaps].sort(),
    };
  }).sort((left, right) => left.name.localeCompare(right.name));
  return { kind: 'object', declaredRequiredFields: schema.required, fields };
}

function escapedPointerPart(value) {
  return String(value).replace(/~/gu, '~0').replace(/\//gu, '~1');
}

function responseFieldInventory(document, raw, gaps) {
  const fields = [];
  const seen = new Set();
  const visit = (value, pointer, depth, inheritedReadOnly = false) => {
    if (fields.length >= MAX_RESPONSE_FIELDS) {
      gaps.add('response_field_budget_exceeded');
      return;
    }
    const schema = resolvedObject(document, value, gaps, new Set(), depth);
    if (!schema || typeof schema !== 'object' || Array.isArray(schema) || depth > MAX_SCHEMA_DEPTH) return;
    const marker = typeof value?.$ref === 'string' ? `${value.$ref}|${pointer}` : null;
    if (marker && seen.has(marker)) return;
    if (marker) seen.add(marker);
    if (schema.type === 'array' || schema.items !== undefined) {
      if (!schema.items || typeof schema.items !== 'object' || Array.isArray(schema.items)) {
        gaps.add('schema_array_items_invalid');
        return;
      }
      visit(schema.items, `${pointer}/*`, depth + 1, inheritedReadOnly || schema.readOnly === true);
      return;
    }
    const merged = mergedObjectSchema(document, schema, gaps, new Set(), depth);
    for (const [name, child] of Object.entries(merged.properties).sort(([left], [right]) => left.localeCompare(right))) {
      const childPointer = `${pointer}/${escapedPointerPart(name)}`;
      const resolved = resolvedObject(document, child, gaps, new Set(), depth + 1);
      const types = typeof resolved?.type === 'string' ? [resolved.type] : [];
      fields.push({
        pointer: childPointer,
        types,
        required: merged.required.includes(name),
        readOnly: inheritedReadOnly || resolved?.readOnly === true,
        projectionComplete: types.length === 1,
      });
      if (resolved?.type === 'array' || resolved?.items !== undefined) {
        if (!resolved.items || typeof resolved.items !== 'object' || Array.isArray(resolved.items)) {
          gaps.add('schema_array_items_invalid');
        } else {
          visit(
            resolved.items,
            `${childPointer}/*`,
            depth + 1,
            inheritedReadOnly || resolved?.readOnly === true,
          );
        }
      } else if (resolved?.properties || resolved?.allOf || resolved?.$ref) {
        visit(child, childPointer, depth + 1, inheritedReadOnly || resolved?.readOnly === true);
      }
    }
  };
  visit(raw, '', 0);
  return fields.sort((left, right) => left.pointer.localeCompare(right.pointer));
}

function exampleScalars(value, pointer = '', output = []) {
  if (output.length >= MAX_EXAMPLE_SCALARS) return output;
  if (value === null || ['string', 'number', 'boolean'].includes(typeof value)) {
    output.push({ pointer: pointer || '/', value });
    return output;
  }
  if (Array.isArray(value)) {
    value.slice(0, 16).forEach((item, index) => exampleScalars(item, `${pointer}/${index}`, output));
  } else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value).sort(([left], [right]) => left.localeCompare(right))) {
      exampleScalars(child, `${pointer}/${escapedPointerPart(key)}`, output);
      if (output.length >= MAX_EXAMPLE_SCALARS) break;
    }
  }
  return output;
}

function responseClaim(document, status, rawResponse) {
  const gaps = new Set();
  const response = resolvedObject(document, rawResponse, gaps);
  const content = response?.content && typeof response.content === 'object' ? response.content : {};
  const mediaTypes = Object.keys(content).sort();
  if (mediaTypes.length === 0) {
    return {
      status,
      representation: 'empty',
      mediaType: null,
      fields: [],
      exampleScalars: [],
      gaps: [...gaps].sort(),
      projectionComplete: gaps.size === 0,
    };
  }
  const jsonMedia = mediaTypes.filter(media => JSON_MEDIA.test(media));
  if (jsonMedia.length !== 1 || mediaTypes.length !== 1) gaps.add('response_media_type_ambiguous');
  if (jsonMedia.length === 0) {
    return {
      status,
      representation: 'unsupported',
      mediaType: null,
      fields: [],
      exampleScalars: [],
      gaps: [...gaps].sort(),
      projectionComplete: false,
    };
  }
  const mediaType = jsonMedia[0];
  const media = content[mediaType] ?? {};
  return {
    status,
    representation: 'json',
    mediaType,
    fields: media.schema ? responseFieldInventory(document, media.schema, gaps) : [],
    exampleScalars: media.example === undefined ? [] : exampleScalars(media.example)
      .map(item => ({ ...item, sourceClass: 'description_example' })),
    gaps: [...gaps].sort(),
    projectionComplete: gaps.size === 0,
  };
}

function parameterClaims(document, pathItem, operation, gaps) {
  const combined = [...(Array.isArray(pathItem.parameters) ? pathItem.parameters : []),
    ...(Array.isArray(operation.parameters) ? operation.parameters : [])];
  const byIdentity = new Map();
  for (const raw of combined) {
    const parameter = resolvedObject(document, raw, gaps);
    if (!parameter || typeof parameter.name !== 'string' || typeof parameter.in !== 'string') {
      gaps.add('parameter_shape_invalid');
      continue;
    }
    const identity = `${parameter.in}:${parameter.name}`;
    const parameterGaps = new Set();
    const constraint = scalarConstraint(document, parameter.schema ?? {}, parameterGaps);
    if (parameter.required === true && parameterGaps.size > 0) {
      for (const gap of parameterGaps) gaps.add(`required_parameter:${parameter.in}:${parameter.name}:${gap}`);
    }
    byIdentity.set(identity, {
      name: parameter.name,
      in: parameter.in,
      required: parameter.required === true,
      constraint,
      projectionComplete: parameterGaps.size === 0,
      gaps: [...parameterGaps].sort(),
    });
  }
  return [...byIdentity.values()].sort((left, right) => left.in.localeCompare(right.in)
    || left.name.localeCompare(right.name));
}

function requestBodyClaim(document, operation, gaps) {
  if (operation.requestBody === undefined) return null;
  const requestBody = resolvedObject(document, operation.requestBody, gaps);
  const content = requestBody?.content && typeof requestBody.content === 'object' ? requestBody.content : {};
  const mediaTypes = Object.keys(content).sort();
  const supportedMedia = mediaTypes.filter(media => JSON_MEDIA.test(media) || FORM_MEDIA.test(media));
  if (supportedMedia.length !== 1 || mediaTypes.length !== 1) gaps.add('request_media_type_ambiguous');
  if (supportedMedia.length === 0) return {
    required: requestBody?.required === true,
    mediaType: null,
    shape: null,
    projectionComplete: false,
  };
  const mediaType = supportedMedia[0];
  const bodyGaps = new Set();
  const shape = requestShape(document, content[mediaType]?.schema ?? {}, bodyGaps);
  for (const gap of bodyGaps) gaps.add(`request_body:${gap}`);
  return {
    required: requestBody?.required === true,
    mediaType,
    shape,
    projectionComplete: bodyGaps.size === 0,
  };
}

function securityClaim(document, operation, rootSecurity, gaps) {
  const security = operation.security === undefined ? rootSecurity : operation.security;
  if (!Array.isArray(security) || security.length === 0) {
    return { mode: security === undefined ? 'undeclared' : 'public', alternatives: [] };
  }
  const alternatives = security.map(requirement => Object.entries(requirement ?? {})
    .map(([schemeName, scopes]) => {
      const rawScheme = document.components?.securitySchemes?.[schemeName];
      const scheme = resolvedObject(document, rawScheme, gaps);
      if (!scheme || typeof scheme !== 'object') gaps.add(`security_scheme_missing:${schemeName}`);
      return {
        schemeName,
        type: scheme?.type ?? 'unknown',
        scheme: scheme?.scheme ?? null,
        bearerFormat: scheme?.bearerFormat ?? null,
        name: scheme?.name ?? null,
        in: scheme?.in ?? null,
        scopes: Array.isArray(scopes) ? [...scopes].sort() : [],
      };
    }).sort((left, right) => left.schemeName.localeCompare(right.schemeName)));
  const bearerAlternatives = alternatives.filter(alternative => alternative.length === 1
    && alternative[0].type === 'http' && String(alternative[0].scheme).toLowerCase() === 'bearer');
  const mode = alternatives.some(alternative => alternative.length === 0)
    ? 'public'
    : bearerAlternatives.length === 1 ? 'bearer' : 'unresolved';
  return { mode, alternatives };
}

function operationOrigin(document, gaps) {
  if (!Array.isArray(document.servers) || document.servers.length !== 1
    || typeof document.servers[0]?.url !== 'string' || document.servers[0].variables !== undefined) {
    gaps.add('server_origin_ambiguous');
    return null;
  }
  try {
    const server = new URL(document.servers[0].url);
    if (!['http:', 'https:'].includes(server.protocol) || server.username || server.password || server.hash) {
      gaps.add('server_origin_invalid');
      return null;
    }
    return server.href.replace(/\/$/u, '');
  } catch {
    gaps.add('server_origin_invalid');
    return null;
  }
}

export function projectApiDescriptionProtocolClaims({ document, source } = {}) {
  if (!document || typeof document !== 'object' || !source || !SHA256_HEX.test(source.bodySha256 ?? '')) {
    throw new ApiDescriptionProtocolClaimError(
      'api_protocol_claim_input_invalid',
      'protocol-claim projection requires one validated pinned description',
    );
  }
  const claims = [];
  for (const [route, rawPathItem] of Object.entries(document.paths ?? {}).sort(([left], [right]) => left.localeCompare(right))) {
    const pathGaps = new Set();
    const pathItem = resolvedObject(document, rawPathItem, pathGaps);
    for (const method of [...HTTP_METHODS].sort()) {
      if (!pathItem?.[method]) continue;
      const gaps = new Set(pathGaps);
      const operation = resolvedObject(document, pathItem[method], gaps);
      const origin = operationOrigin(document, gaps);
      const request = {
        parameters: parameterClaims(document, pathItem, operation, gaps),
        body: requestBodyClaim(document, operation, gaps),
      };
      const security = securityClaim(document, operation, document.security, gaps);
      const responses = Object.entries(operation.responses ?? {})
        .map(([status, response]) => responseClaim(document, status, response))
        .sort((left, right) => left.status.localeCompare(right.status));
      if (responses.length === 0 || !responses.some(response => /^2\d\d$/u.test(response.status)
        && ['empty', 'json'].includes(response.representation)
        && !response.gaps.includes('response_media_type_ambiguous'))) {
        gaps.add('successful_response_missing');
      }
      const core = {
        schema: 'apc-api-operation-protocol-claim.v1',
        operationId: typeof operation.operationId === 'string' ? operation.operationId : null,
        method: method.toUpperCase(),
        route,
        origin,
        urlTemplate: origin ? `${origin}${route}` : null,
        request,
        security,
        responses,
        source: {
          descriptionUrl: source.finalUrl,
          descriptionSha256: source.bodySha256,
          referenceSetSha256: source.referenceSet?.referenceSetDigest ?? null,
        },
        gaps: [...gaps].sort(),
        projectionComplete: gaps.size === 0,
        dispatchAuthority: false,
      };
      claims.push({ ...core, claimDigest: sha256(canonicalJson(core)) });
    }
  }
  return claims;
}
