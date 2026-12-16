import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const DOMAIN = 'APC-WARM-REUSE-BINDING-V1\0';
const SHA256_HEX = /^[a-f0-9]{64}$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');

const ADAPTER_FIELDS = [
  'exactOrigin',
  'compilerBuildDigest',
  'tacticCatalogDigest',
  'adapterDigest',
  'verifierDigest',
  'artifactSetRoot',
];
const PLANNING_FIELDS = [
  ...ADAPTER_FIELDS,
  'intentSchemaDigest',
  'policyRoot',
  'accountBindingDigest',
];
const RECIPE_FIELDS = [
  ...PLANNING_FIELDS,
  'sessionScopeDigest',
  'proofRoot',
];

export class WarmReuseContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmReuseContractError';
    this.code = code;
  }
}

function checkedOrigin(value) {
  let parsed;
  try {
    parsed = new URL(`${value}/`);
  } catch {
    throw new WarmReuseContractError('warm_reuse_binding_invalid', 'exactOrigin is invalid');
  }
  if (parsed.protocol !== 'https:' || parsed.origin !== value || parsed.pathname !== '/') {
    throw new WarmReuseContractError('warm_reuse_binding_invalid', 'exactOrigin must be one canonical HTTPS origin');
  }
  return value;
}

export function createWarmReuseBinding(value = {}) {
  const core = {
    schema: 'apc-warm-reuse-binding.v1',
    exactOrigin: checkedOrigin(value.exactOrigin),
    compilerBuildDigest: value.compilerBuildDigest,
    tacticCatalogDigest: value.tacticCatalogDigest,
    adapterDigest: value.adapterDigest,
    verifierDigest: value.verifierDigest,
    artifactSetRoot: value.artifactSetRoot,
    intentSchemaDigest: value.intentSchemaDigest,
    policyRoot: value.policyRoot,
    accountBindingDigest: value.accountBindingDigest,
    sessionScopeDigest: value.sessionScopeDigest,
    proofRoot: value.proofRoot,
  };
  for (const [name, digest] of Object.entries(core)) {
    if (name === 'schema' || name === 'exactOrigin') continue;
    if (!SHA256_HEX.test(digest ?? '')) {
      throw new WarmReuseContractError('warm_reuse_binding_invalid', `${name} must be a SHA-256 digest`);
    }
  }
  return { ...core, bindingDigest: sha256(`${DOMAIN}${canonicalJson(core)}`) };
}

function validateBinding(value) {
  if (!value || value.schema !== 'apc-warm-reuse-binding.v1') {
    throw new WarmReuseContractError('warm_reuse_binding_invalid', 'warm reuse binding schema is invalid');
  }
  const { bindingDigest, ...core } = value;
  const checked = createWarmReuseBinding(core);
  if (checked.bindingDigest !== bindingDigest) {
    throw new WarmReuseContractError('warm_reuse_binding_invalid', 'warm reuse binding digest is invalid');
  }
  return checked;
}

function mismatches(stored, current, fields) {
  return fields.filter(field => stored[field] !== current[field]);
}

export function evaluateWarmReuse({ layer, stored, current } = {}) {
  const prior = validateBinding(stored);
  const active = validateBinding(current);
  if (layer === 'execution_capability') {
    return {
      schema: 'apc-warm-reuse-decision.v1',
      layer,
      status: 'refused',
      reasonCode: 'fresh_one_use_capability_required',
      reusable: false,
      reusableAuthority: false,
      mintFreshCapability: true,
    };
  }
  const fields = layer === 'adapter_facts' ? ADAPTER_FIELDS
    : layer === 'planning_product' ? PLANNING_FIELDS
      : layer === 'execution_recipe' ? RECIPE_FIELDS : null;
  if (!fields) {
    throw new WarmReuseContractError('warm_reuse_layer_invalid', 'warm reuse layer is invalid');
  }
  const changed = mismatches(prior, active, fields);
  if (changed.length > 0) {
    const artifactOnly = layer === 'adapter_facts'
      && changed.length === 1 && changed[0] === 'artifactSetRoot';
    return {
      schema: 'apc-warm-reuse-decision.v1',
      layer,
      status: artifactOnly ? 'current_compatibility_proof_required' : 'invalidated',
      reasonCode: artifactOnly ? 'adapter_artifact_drift' : 'warm_binding_drift',
      changedFields: changed,
      reusable: false,
      reusableAuthority: false,
      mintFreshCapability: layer === 'execution_recipe',
    };
  }
  return {
    schema: 'apc-warm-reuse-decision.v1',
    layer,
    status: 'eligible',
    reasonCode: null,
    changedFields: [],
    reusable: true,
    reusableAuthority: false,
    mintFreshCapability: layer === 'execution_recipe',
  };
}
