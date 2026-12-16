import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const VALIDATED_PRODUCTS = new WeakMap();
const sha256 = value => createHash('sha256').update(value).digest('hex');
const productJson = value => canonicalJson(value, {
  maxDepth: 256,
  maxNodes: 2_000_000,
  maxBytes: 64 * 1024 * 1024,
});

const UPSTREAM_SEMANTICS = Object.freeze({
  framework: 'Angular HttpClient',
  observedPackageVersion: '21.2.12',
  functionalInterceptorOrder: 'registered-order-via-reduce-right',
  legacyInterceptorOrder: 'registered-order-via-reduce-right',
  paramsModel: 'immutable-update-log-materialized-at-request-construction',
  defaultParamCodec: 'HttpUrlEncodingCodec-standardEncoding',
});

const IMPLEMENTATION_SHA256 = sha256([
  'APC-ANGULAR-DOWNSTREAM-COMPOSITION-V1',
  productJson(UPSTREAM_SEMANTICS),
  'ordered-interceptor-effects',
  'closed-destination-expression',
  'closed-request-options-and-query-lowering',
  'non-authoritative-intermediate-facts-only',
].join('\0'));

function artifactCoverage(artifacts) {
  if (!Array.isArray(artifacts) || artifacts.length === 0) {
    throw new TypeError('Angular downstream composition requires artifacts');
  }
  const coverage = artifacts.map(artifact => {
    if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string') {
      throw new TypeError('Angular downstream composition artifact is invalid');
    }
    const artifactUrl = new URL(artifact.url).href;
    const artifactBodySha256 = sha256(Buffer.from(artifact.source, 'utf8'));
    if (artifact.bodySha256 !== undefined && artifact.bodySha256 !== artifactBodySha256) {
      throw new TypeError('Angular downstream composition artifact digest does not match source');
    }
    return { artifactUrl, artifactBodySha256 };
  }).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  if (new Set(coverage.map(item => item.artifactUrl)).size !== coverage.length) {
    throw new TypeError('Angular downstream composition artifact URLs must be unique');
  }
  return coverage;
}

function normalizedCoverage(value) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError('Angular downstream composition artifact coverage is invalid');
  }
  const coverage = value.map(item => {
    if (typeof item?.artifactUrl !== 'string' || !SHA256_RE.test(item.artifactBodySha256 ?? '')) {
      throw new TypeError('Angular downstream composition artifact coverage is invalid');
    }
    return { artifactUrl: new URL(item.artifactUrl).href, artifactBodySha256: item.artifactBodySha256 };
  });
  if (new Set(coverage.map(item => item.artifactUrl)).size !== coverage.length
    || productJson(coverage) !== productJson([...coverage]
      .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl)))) {
    throw new TypeError('Angular downstream composition artifact coverage is invalid');
  }
  return coverage;
}

function normalizedRuntimeBaseUrl(value) {
  const parsed = new URL(value);
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) {
    throw new TypeError('Angular downstream composition runtime base URL is invalid');
  }
  return parsed.href;
}

function normalizedArgumentNames(values) {
  if (!Array.isArray(values) || values.some(value => typeof value !== 'string' || value.length === 0)) {
    throw new TypeError('Angular downstream composition argument names are invalid');
  }
  return [...new Set(values)].sort();
}

function operationSet(operations) {
  if (!Array.isArray(operations)) throw new TypeError('Angular downstream composition operations are invalid');
  const serialized = JSON.parse(productJson(operations));
  return {
    operationCount: serialized.length,
    operationSetSha256: sha256(`APC-ANGULAR-DOWNSTREAM-OPERATIONS-V1\0${productJson(serialized)}`),
  };
}

function inputCore({
  artifacts,
  verifiedArtifactCoverage = null,
  candidateResolutionProductSha256,
  runtimeBaseUrl,
  argumentNames = [],
  operations = [],
}) {
  if (!SHA256_RE.test(candidateResolutionProductSha256 ?? '')) {
    throw new TypeError('Angular downstream composition candidate-resolution root is invalid');
  }
  return {
    schema: 'apc-angular-downstream-composition-input.v1',
    artifactCoverage: verifiedArtifactCoverage === null
      ? artifactCoverage(artifacts)
      : normalizedCoverage(verifiedArtifactCoverage),
    candidateResolutionProductSha256,
    runtimeBaseUrl: normalizedRuntimeBaseUrl(runtimeBaseUrl),
    argumentNames: normalizedArgumentNames(argumentNames),
    ...operationSet(operations),
  };
}

function normalizeStoredInput(value) {
  if (!value || value.schema !== 'apc-angular-downstream-composition-input.v1'
    || !Array.isArray(value.artifactCoverage)
    || !Number.isInteger(value.operationCount) || value.operationCount < 0
    || !SHA256_RE.test(value.operationSetSha256 ?? '')
    || !SHA256_RE.test(value.candidateResolutionProductSha256 ?? '')) {
    throw new TypeError('Angular downstream composition input is invalid');
  }
  const coverage = normalizedCoverage(value.artifactCoverage);
  if (productJson(coverage) !== productJson(value.artifactCoverage)) {
    throw new TypeError('Angular downstream composition artifact coverage is invalid');
  }
  const runtimeBaseUrl = normalizedRuntimeBaseUrl(value.runtimeBaseUrl);
  const argumentNames = normalizedArgumentNames(value.argumentNames);
  if (runtimeBaseUrl !== value.runtimeBaseUrl
    || productJson(argumentNames) !== productJson(value.argumentNames)) {
    throw new TypeError('Angular downstream composition canonical inputs are invalid');
  }
  return JSON.parse(productJson(value));
}

function normalizeResult(result) {
  const copy = JSON.parse(productJson(result));
  if (copy?.schema !== 'apc-angular-downstream-composition-result.v1'
    || !copy.chain || !['closed', 'unclosed', 'absent'].includes(copy.chain.status)
    || !Array.isArray(copy.flows) || !Array.isArray(copy.diagnostics)
    || copy.authority !== false) {
    throw new TypeError('Angular downstream composition result is invalid');
  }
  copy.flows.sort((left, right) => String(left.operationKey).localeCompare(String(right.operationKey)));
  if (copy.flows.some(flow => !SHA256_RE.test(flow.operationKey ?? ''))
    || new Set(copy.flows.map(flow => flow.operationKey)).size !== copy.flows.length) {
    throw new TypeError('Angular downstream composition flow identities are invalid');
  }
  return copy;
}

function assemble(input, result) {
  const resultSha256 = sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-RESULT-V1\0${productJson(result)}`);
  const core = {
    schema: 'apc-angular-downstream-composition-product.v1',
    implementationSha256: IMPLEMENTATION_SHA256,
    upstreamSemantics: UPSTREAM_SEMANTICS,
    input,
    inputSha256: sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-INPUT-V1\0${productJson(input)}`),
    result,
    resultSha256,
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-PRODUCT-V1\0${productJson(core)}`),
  };
}

export function compileAngularDownstreamCompositionProduct({ result, ...input } = {}) {
  return assemble(inputCore(input), normalizeResult(result));
}

export function validateAngularDownstreamCompositionProduct(product) {
  if (product && typeof product === 'object' && VALIDATED_PRODUCTS.has(product)) {
    return JSON.parse(VALIDATED_PRODUCTS.get(product));
  }
  const fail = () => { throw new TypeError('Angular downstream composition product is invalid'); };
  if (!product || product.schema !== 'apc-angular-downstream-composition-product.v1'
    || product.implementationSha256 !== IMPLEMENTATION_SHA256
    || product.authority !== false
    || !SHA256_RE.test(product.inputSha256 ?? '')
    || !SHA256_RE.test(product.resultSha256 ?? '')
    || !SHA256_RE.test(product.productSha256 ?? '')
    || productJson(product.upstreamSemantics) !== productJson(UPSTREAM_SEMANTICS)) fail();
  let input;
  let result;
  try {
    input = normalizeStoredInput(product.input);
    result = normalizeResult(product.result);
  } catch {
    fail();
  }
  const core = {
    schema: product.schema,
    implementationSha256: product.implementationSha256,
    upstreamSemantics: product.upstreamSemantics,
    input,
    inputSha256: product.inputSha256,
    result,
    resultSha256: product.resultSha256,
    authority: false,
  };
  if (sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-INPUT-V1\0${productJson(input)}`) !== product.inputSha256
    || sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-RESULT-V1\0${productJson(result)}`) !== product.resultSha256
    || sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-PRODUCT-V1\0${productJson(core)}`) !== product.productSha256) fail();
  const validatedJson = productJson({ ...core, productSha256: product.productSha256 });
  if (product && typeof product === 'object') VALIDATED_PRODUCTS.set(product, validatedJson);
  return JSON.parse(validatedJson);
}

export function replayAngularDownstreamCompositionProduct({ product, ...current } = {}) {
  let validated;
  let input;
  try {
    validated = validateAngularDownstreamCompositionProduct(product);
    input = inputCore(current);
  } catch {
    return { status: 'refused', reasonCode: 'angular_downstream_composition_replay_input_invalid' };
  }
  const inputSha256 = sha256(`APC-ANGULAR-DOWNSTREAM-COMPOSITION-INPUT-V1\0${productJson(input)}`);
  if (inputSha256 !== validated.inputSha256) {
    const reasonCode = productJson(input.artifactCoverage) !== productJson(validated.input.artifactCoverage)
      ? 'angular_downstream_composition_current_bytes_changed'
      : input.candidateResolutionProductSha256 !== validated.input.candidateResolutionProductSha256
        ? 'angular_downstream_composition_candidate_resolution_changed'
        : 'angular_downstream_composition_inputs_changed';
    return { status: 'red', reasonCode };
  }
  return {
    schema: 'apc-angular-downstream-composition-replay.v1',
    status: 'green',
    reasonCode: null,
    productSha256: validated.productSha256,
    result: validated.result,
    flowCount: validated.result.flows.length,
    authority: false,
  };
}

export const angularDownstreamCompositionProductVersions = Object.freeze({
  implementationSha256: IMPLEMENTATION_SHA256,
  upstreamSemantics: UPSTREAM_SEMANTICS,
});
