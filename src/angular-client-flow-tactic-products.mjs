import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  canonicalizeTacticQueryInput,
  replayTacticQueryProduct,
  traceTacticQuery,
  validateTacticQueryProduct,
} from './tactic-query-trace.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const REGISTRATION_TACTIC_ID = 'angular-registration-adjudication-v1';
const SINK_TACTIC_ID = 'angular-injected-sink-admission-v1';

function registrationQuery(input) {
  const registrationCount = input.registrations.length;
  if (registrationCount === 0) {
    return {
      status: 'absent',
      registrationCount,
      selectedIndex: null,
      selected: null,
    };
  }
  if (registrationCount !== 1) {
    return {
      status: 'ambiguous',
      registrationCount,
      selectedIndex: null,
      selected: null,
    };
  }
  const registration = input.registrations[0];
  const barriers = registration.barriers.map(value => value);
  const selected = {
    projectionSha256: registration.projectionSha256,
    framework: registration.framework,
    tokenIdentity: registration.tokenIdentity,
    interceptorCount: registration.interceptorCount,
    barriers,
  };
  return {
    status: barriers.length === 0 ? 'selected' : 'unclosed',
    registrationCount,
    selectedIndex: 0,
    selected,
  };
}

function sinkQuery(input) {
  const matches = [];
  for (const operation of input.operations) {
    if (!operation.reconciliationEligible) continue;
    const sink = input.sinksByLookupKey[operation.lookupKey];
    if (!sink) continue;
    matches.push({
      operationId: operation.operationId,
      lookupKey: operation.lookupKey,
      projectionSha256: sink.projectionSha256,
    });
  }
  return {
    sinkCandidateCount: input.sinkCandidateCount,
    operationCount: input.operations.length,
    matchCount: matches.length,
    matches,
  };
}

const REGISTRATION_IMPLEMENTATION_SHA256 = sha256([
  'APC-ANGULAR-REGISTRATION-ADJUDICATION-V1',
  registrationQuery.toString(),
].join('\0'));
const SINK_IMPLEMENTATION_SHA256 = sha256([
  'APC-ANGULAR-INJECTED-SINK-ADMISSION-V1',
  sinkQuery.toString(),
].join('\0'));

function evaluate(input, query) {
  return query(canonicalizeTacticQueryInput(input));
}

export function evaluateAngularRegistrationTactic(input) {
  return evaluate(input, registrationQuery);
}

export function evaluateAngularInjectedSinkTactic(input) {
  return evaluate(input, sinkQuery);
}

export function compileAngularRegistrationTacticProduct(input) {
  return traceTacticQuery({
    tacticId: REGISTRATION_TACTIC_ID,
    implementationSha256: REGISTRATION_IMPLEMENTATION_SHA256,
    input,
    query: registrationQuery,
  });
}

export function compileAngularInjectedSinkTacticProduct(input) {
  return traceTacticQuery({
    tacticId: SINK_TACTIC_ID,
    implementationSha256: SINK_IMPLEMENTATION_SHA256,
    input,
    query: sinkQuery,
  });
}

function validateRegistrationProduct(product) {
  return validateTacticQueryProduct(product, {
    tacticId: REGISTRATION_TACTIC_ID,
    implementationSha256: REGISTRATION_IMPLEMENTATION_SHA256,
  });
}

function validateSinkProduct(product) {
  return validateTacticQueryProduct(product, {
    tacticId: SINK_TACTIC_ID,
    implementationSha256: SINK_IMPLEMENTATION_SHA256,
  });
}

export function compileAngularClientFlowTacticProducts({ registrationInput, sinkInput } = {}) {
  const registration = compileAngularRegistrationTacticProduct(registrationInput);
  const injectedSink = compileAngularInjectedSinkTacticProduct(sinkInput);
  const core = {
    schema: 'apc-angular-client-flow-tactic-products.v1',
    registration,
    injectedSink,
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`APC-ANGULAR-CLIENT-FLOW-TACTIC-PRODUCTS-V1\0${canonicalJson(core, {
      maxDepth: 256,
      maxNodes: 1_000_000,
      maxBytes: 32 * 1024 * 1024,
    })}`),
  };
}

export function validateAngularClientFlowTacticProducts(bundle) {
  const fail = () => { throw new TypeError('Angular client-flow tactic products are invalid'); };
  if (!bundle || bundle.schema !== 'apc-angular-client-flow-tactic-products.v1'
    || bundle.authority !== false || !/^[a-f0-9]{64}$/u.test(bundle.productSha256 ?? '')) fail();
  const registration = validateRegistrationProduct(bundle.registration);
  const injectedSink = validateSinkProduct(bundle.injectedSink);
  const core = {
    schema: bundle.schema,
    registration,
    injectedSink,
    authority: false,
  };
  if (sha256(`APC-ANGULAR-CLIENT-FLOW-TACTIC-PRODUCTS-V1\0${canonicalJson(core, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  })}`) !== bundle.productSha256) fail();
  return { ...core, productSha256: bundle.productSha256 };
}

export function replayAngularRegistrationTacticProduct({ product, input } = {}) {
  try {
    validateRegistrationProduct(product);
  } catch {
    return { status: 'refused', reasonCode: 'angular_registration_tactic_product_invalid' };
  }
  return replayTacticQueryProduct({ product, input });
}

export function replayAngularInjectedSinkTacticProduct({ product, input } = {}) {
  try {
    validateSinkProduct(product);
  } catch {
    return { status: 'refused', reasonCode: 'angular_sink_tactic_product_invalid' };
  }
  return replayTacticQueryProduct({ product, input });
}

export const angularClientFlowTacticVersions = Object.freeze({
  registrationImplementationSha256: REGISTRATION_IMPLEMENTATION_SHA256,
  sinkImplementationSha256: SINK_IMPLEMENTATION_SHA256,
});
