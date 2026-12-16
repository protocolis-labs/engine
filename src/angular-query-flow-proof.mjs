import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { normalizeApplicationUrlBindings } from './application-url-bindings.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const IDENTITY = /^[^\u0000]{1,2048}$/u;
const MEMBER_PATH = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/u;
const MAX_ENTRIES = 32;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export function compileAngularQueryFlowProof({
  framework,
  frameworkVersion = null,
  chainDigest,
  constructorIdentity,
  loopIdentity,
  mapPath,
  bindings,
} = {}) {
  if (!['angular-functional-interceptors', 'angular-di-class-interceptors'].includes(framework)
    || frameworkVersion !== null && (typeof frameworkVersion !== 'string' || frameworkVersion.length > 64)
    || !SHA256_HEX.test(chainDigest ?? '')
    || !IDENTITY.test(constructorIdentity ?? '')
    || !IDENTITY.test(loopIdentity ?? '')
    || !MEMBER_PATH.test(mapPath ?? '')) {
    throw new TypeError('Angular query-flow proof identity is invalid');
  }
  const entries = normalizeApplicationUrlBindings(bindings)
    .filter(binding => binding.kind === 'angular-query-value');
  if (entries.length < 1 || entries.length > MAX_ENTRIES
    || entries.length !== bindings.length
    || new Set(entries.map(entry => entry.queryKey)).size !== entries.length) {
    throw new TypeError('Angular query-flow proof entries are invalid');
  }
  const ordered = [...entries].sort((left, right) => left.queryKey.localeCompare(right.queryKey)
    || left.argumentName.localeCompare(right.argumentName));
  if (canonicalJson(entries) !== canonicalJson(ordered)) {
    throw new TypeError('Angular query-flow proof entries are not canonical');
  }
  const core = {
    schema: 'apc-angular-query-flow-proof.v1',
    status: 'proved',
    framework,
    frameworkVersion,
    chainDigest,
    constructorIdentity,
    loopIdentity,
    mapPath,
    codec: 'angular-http-url-encoding-codec',
    updateSemantics: 'immutable-self-rebinding-set',
    keyOrder: 'canonical-lexicographic-distinct',
    entries,
    customCodecPresent: false,
    targetCodeExecuted: false,
    materializationAuthority: false,
  };
  return { ...core, proofSha256: sha256(canonicalJson(core)) };
}

export function validateAngularQueryFlowProof(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`Angular query-flow proof is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-angular-query-flow-proof.v1' || value.status !== 'proved'
    || value.codec !== 'angular-http-url-encoding-codec'
    || value.updateSemantics !== 'immutable-self-rebinding-set'
    || value.keyOrder !== 'canonical-lexicographic-distinct'
    || value.customCodecPresent !== false || value.targetCodeExecuted !== false
    || value.materializationAuthority !== false || !SHA256_HEX.test(value.proofSha256 ?? '')) {
    throw new TypeError('Angular query-flow proof envelope is invalid');
  }
  const rebuilt = compileAngularQueryFlowProof({
    framework: value.framework,
    frameworkVersion: value.frameworkVersion,
    chainDigest: value.chainDigest,
    constructorIdentity: value.constructorIdentity,
    loopIdentity: value.loopIdentity,
    mapPath: value.mapPath,
    bindings: value.entries,
  });
  if (canonicalJson(rebuilt) !== canonicalJson(value)) {
    throw new TypeError('Angular query-flow proof digest or content is invalid');
  }
  return value;
}

export const angularQueryFlowProofLimits = Object.freeze({ maxEntries: MAX_ENTRIES });
