import { createHash, createPublicKey, verify } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const DOMAIN_ENVELOPE = 'APC-APPROVAL-ENVELOPE-V1\0';
const DOMAIN_LEASE = 'APC-DISCOVERY-LEASE-V1\0';
const DOMAIN_TOKEN = 'APC-APPROVAL-TOKEN-V1\0';
const PROFILE = /^[A-Z][A-Z0-9_-]{1,127}$/u;
const EFFECT_CLASS = /^[a-z][a-z0-9_:-]{0,127}$/u;
const HTTP_METHOD = /^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}$/u;
const ADDRESS_CLASSES = new Set(['documentation', 'ipv4_mapped_private', 'link_local', 'loopback', 'multicast', 'private', 'reserved', 'unspecified']);

export const ScopePolicySchema = Object.freeze({
  schema: 'apc-approval-scope-policy.v1',
  required: Object.freeze(['schema', 'approvedOrigins', 'forbiddenOrigins', 'forbiddenAddressClasses', 'allowedMethods', 'redirectPolicy', 'framePolicy', 'popupPolicy']),
});
export const ComponentPolicySchema = Object.freeze({
  schema: 'apc-approval-component-policy.v1',
  required: Object.freeze(['schema', 'components', 'apcBuildSha256']),
});
export const BudgetPolicySchema = Object.freeze({
  schema: 'apc-approval-budget-policy.v1',
  required: Object.freeze(['schema', 'maxRequests', 'maxRequestsPerMinute', 'maxConcurrentRequests', 'maxEncodedBytes', 'maxDecodedBytes', 'maxCpuMs', 'maxWallMs', 'maxRssBytes', 'cancelOnBudgetExceeded', 'teardownOnCompletion', 'teardownOnBudgetExceeded']),
});
export const ResetPolicySchema = Object.freeze({
  schema: 'apc-approval-reset-policy.v1',
  required: Object.freeze(['schema', 'ownedTargetSha256', 'resetWitnessSha256', 'allowedEffectClasses', 'resetIntervalMs', 'cleanupRequired', 'readbackRequired']),
});
export const ApprovalEnvelopeSchema = Object.freeze({
  schema: 'apc-approval-envelope.v1',
  required: Object.freeze(['schema', 'envelopeId', 'issuerKeyId', 'issuerPublicKeySpkiSha256', 'issuerBinarySha256', 'approvalRecordSha256', 'approvalProfile', 'goalContractDigest', 'accountScopeSha256', 'controllerRunAdmissionSha256', 'scopePolicySha256', 'componentPolicySha256', 'budgetPolicySha256', 'resetPolicySha256', 'issuedAtMs', 'expiresAtMs', 'parentEnvelopeSha256', 'signature']),
});
export const DiscoveryLeaseSchema = Object.freeze({
  schema: 'apc-discovery-lease.v1',
  required: Object.freeze(['schema', 'leaseId', 'issuerKeyId', 'issuerPublicKeySpkiSha256', 'issuerBinarySha256', 'envelopeSha256', 'parentTokenSha256', 'holderBindingSha256', 'issuedAtMs', 'expiresAtMs', 'maxUses', 'discoveryRunId', 'sidecarIdentitySha256', 'scopePolicySha256', 'componentPolicySha256', 'budgetPolicySha256', 'approvedOrigin', 'approvedOriginSha256', 'allowedMethods', 'candidateSchema', 'resultAuthority', 'credentialCustody', 'networkRoute', 'candidateOnly', 'grantsAuthority', 'browserAuthority', 'signature']),
});

export class ApprovalEnvelopeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApprovalEnvelopeError';
    this.code = code;
  }
}

const digest = (domain, value) => createHash('sha256')
  .update(domain, 'utf8').update(canonicalJson(value), 'utf8').digest('hex');
const sha256 = value => createHash('sha256').update(value).digest('hex');

const matches = (expression, value) => typeof value === 'string' && expression.test(value);

function fail(code, message) {
  throw new ApprovalEnvelopeError(code, message);
}

function snapshot(value, field) {
  let serialized;
  try {
    serialized = canonicalJson(value, { maxDepth: 64, maxNodes: 20_000, maxBytes: 1024 * 1024 });
  } catch {
    fail('approval_wire_invalid', `${field} is not plain canonical JSON`);
  }
  try {
    return deepFreeze(JSON.parse(serialized));
  } catch {
    fail('approval_wire_invalid', `${field} is not JSON`);
  }
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== keys.length
    || keys.some(key => !Object.hasOwn(value, key))) {
    fail('approval_shape_invalid', `${field} does not have its exact shape`);
  }
}

function sha(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail('approval_field_invalid', `${field} is not a SHA-256 digest`);
  return value;
}

function positive(value, field, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) fail('approval_field_invalid', `${field} is not a positive bounded integer`);
  return value;
}

function sortedUnique(values, field, predicate, minimum = 1) {
  if (!Array.isArray(values) || values.length < minimum || values.length > 512
    || values.some(item => !predicate(item)) || [...values].sort().some((item, index) => item !== values[index])
    || new Set(values).size !== values.length) {
    fail('approval_policy_invalid', `${field} must be sorted, unique, and valid`);
  }
  return values;
}

function origin(value, field) {
  if (typeof value !== 'string' || value.length > 2048) fail('approval_policy_invalid', `${field} is not an origin`);
  try {
    const parsed = new URL(value);
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.origin !== value) throw new Error('not normalized');
  } catch {
    fail('approval_policy_invalid', `${field} is not a normalized HTTP(S) origin`);
  }
  return value;
}

function signature(value, field) {
  exact(value, ['algorithm', 'value'], field);
  if (value.algorithm !== 'Ed25519' || typeof value.value !== 'string' || value.value.length !== 88) {
    fail('approval_signature_invalid', `${field} is invalid`);
  }
  const bytes = Buffer.from(value.value, 'base64');
  if (bytes.length !== 64 || bytes.toString('base64') !== value.value) fail('approval_signature_invalid', `${field} is not canonical`);
  return bytes;
}

function signatureRecord(record) {
  const { signature: ignored, ...unsigned } = record;
  return unsigned;
}

function checkedScopePolicy(value) {
  const policy = snapshot(value, 'scopePolicy');
  exact(policy, ScopePolicySchema.required, 'scope policy');
  if (policy.schema !== ScopePolicySchema.schema) fail('approval_policy_invalid', 'scope policy schema is invalid');
  sortedUnique(policy.approvedOrigins, 'scopePolicy.approvedOrigins', item => { origin(item, 'scopePolicy.approvedOrigins'); return true; });
  sortedUnique(policy.forbiddenOrigins, 'scopePolicy.forbiddenOrigins', item => { origin(item, 'scopePolicy.forbiddenOrigins'); return true; }, 0);
  sortedUnique(policy.forbiddenAddressClasses, 'scopePolicy.forbiddenAddressClasses', item => ADDRESS_CLASSES.has(item), 0);
  sortedUnique(policy.allowedMethods, 'scopePolicy.allowedMethods', item => matches(HTTP_METHOD, item));
  if (policy.approvedOrigins.some(item => policy.forbiddenOrigins.includes(item))) {
    fail('approval_policy_invalid', 'scope policy cannot approve and forbid the same origin');
  }
  if (!['same_approved_origin_only', 'approved_origin_only'].includes(policy.redirectPolicy)
    || !['deny', 'same_approved_origin_only', 'approved_origin_only'].includes(policy.framePolicy)
    || !['deny', 'same_approved_origin_only', 'approved_origin_only'].includes(policy.popupPolicy)) {
    fail('approval_policy_invalid', 'scope policy transition policy is invalid');
  }
  return policy;
}

function checkedComponentPolicy(value) {
  const policy = snapshot(value, 'componentPolicy');
  exact(policy, ComponentPolicySchema.required, 'component policy');
  if (policy.schema !== ComponentPolicySchema.schema) fail('approval_policy_invalid', 'component policy schema is invalid');
  sha(policy.apcBuildSha256, 'componentPolicy.apcBuildSha256');
  if (!Array.isArray(policy.components) || policy.components.length < 1 || policy.components.length > 256) fail('approval_policy_invalid', 'componentPolicy.components is invalid');
  let previous = '';
  const ids = new Set();
  for (const [index, item] of policy.components.entries()) {
    exact(item, ['componentId', 'componentSha256', 'componentVersion'], `componentPolicy.components[${index}]`);
    if (typeof item.componentId !== 'string' || !/^[a-z0-9][a-z0-9._:-]{0,127}$/u.test(item.componentId)
      || typeof item.componentVersion !== 'string' || item.componentVersion.length < 1 || item.componentVersion.length > 128
      || item.componentId <= previous || ids.has(item.componentId)) fail('approval_policy_invalid', 'component policy components are not strictly sorted');
    sha(item.componentSha256, `componentPolicy.components[${index}].componentSha256`);
    previous = item.componentId;
    ids.add(item.componentId);
  }
  return policy;
}

function checkedBudgetPolicy(value) {
  const policy = snapshot(value, 'budgetPolicy');
  exact(policy, BudgetPolicySchema.required, 'budget policy');
  if (policy.schema !== BudgetPolicySchema.schema) fail('approval_policy_invalid', 'budget policy schema is invalid');
  for (const key of ['maxRequests', 'maxRequestsPerMinute', 'maxConcurrentRequests', 'maxEncodedBytes', 'maxDecodedBytes', 'maxCpuMs', 'maxWallMs', 'maxRssBytes']) positive(policy[key], `budgetPolicy.${key}`);
  if (policy.maxConcurrentRequests > policy.maxRequests || policy.maxDecodedBytes < policy.maxEncodedBytes
    || ![policy.cancelOnBudgetExceeded, policy.teardownOnCompletion, policy.teardownOnBudgetExceeded].every(item => typeof item === 'boolean')
    || policy.cancelOnBudgetExceeded !== true || policy.teardownOnCompletion !== true || policy.teardownOnBudgetExceeded !== true) {
    fail('approval_policy_invalid', 'budget policy must require cancellation and teardown');
  }
  return policy;
}

function checkedResetPolicy(value) {
  const policy = snapshot(value, 'resetPolicy');
  exact(policy, ResetPolicySchema.required, 'reset policy');
  if (policy.schema !== ResetPolicySchema.schema) fail('approval_policy_invalid', 'reset policy schema is invalid');
  sha(policy.ownedTargetSha256, 'resetPolicy.ownedTargetSha256');
  sha(policy.resetWitnessSha256, 'resetPolicy.resetWitnessSha256');
  sortedUnique(policy.allowedEffectClasses, 'resetPolicy.allowedEffectClasses', item => matches(EFFECT_CLASS, item));
  positive(policy.resetIntervalMs, 'resetPolicy.resetIntervalMs');
  if (policy.cleanupRequired !== true || policy.readbackRequired !== true) fail('approval_policy_invalid', 'reset policy must require cleanup and readback');
  return policy;
}

function decodeRoot(root, index) {
  exact(root, ['issuerKeyId', 'publicKeySpkiDerBase64', 'publicKeySpkiSha256', 'issuerBinarySha256'], `pinnedRoots[${index}]`);
  if (typeof root.issuerKeyId !== 'string' || !/^[a-z0-9][a-z0-9._:-]{0,127}$/u.test(root.issuerKeyId)) fail('approval_root_invalid', 'pinned root key id is invalid');
  sha(root.publicKeySpkiSha256, 'pinned root public key digest');
  sha(root.issuerBinarySha256, 'pinned root binary digest');
  if (typeof root.publicKeySpkiDerBase64 !== 'string' || root.publicKeySpkiDerBase64.length > 1024) fail('approval_root_invalid', 'pinned root SPKI is invalid');
  const der = Buffer.from(root.publicKeySpkiDerBase64, 'base64');
  let publicKey;
  try {
    if (der.length < 1 || der.toString('base64') !== root.publicKeySpkiDerBase64 || sha256(der) !== root.publicKeySpkiSha256) throw new Error('encoding');
    publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (publicKey.asymmetricKeyType !== 'ed25519' || !publicKey.export({ format: 'der', type: 'spki' }).equals(der)) throw new Error('key');
  } catch {
    fail('approval_root_invalid', 'pinned root is not a canonical Ed25519 SPKI');
  }
  return { ...root, publicKey };
}

function checkedRoots(value) {
  const roots = snapshot(value, 'pinnedRoots');
  if (!Array.isArray(roots) || roots.length < 1 || roots.length > 32) fail('approval_root_invalid', 'pinned roots must be a nonempty bounded array');
  const result = roots.map(decodeRoot);
  const ids = new Set();
  for (const root of result) {
    if (ids.has(root.issuerKeyId)) fail('approval_root_invalid', 'pinned root IDs must be unique');
    ids.add(root.issuerKeyId);
  }
  return Object.freeze(result.map(item => Object.freeze(item)));
}

function checkedClock(clock) {
  if (typeof clock !== 'function') fail('approval_clock_invalid', 'trusted clock must be a function');
  return () => {
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 0) fail('approval_clock_invalid', 'trusted clock did not return a safe millisecond timestamp');
    return now;
  };
}

function verifyRootSignature(record, roots, domain) {
  const root = roots.find(item => item.issuerKeyId === record.issuerKeyId);
  if (!root) fail('approval_root_untrusted', 'issuer is not pinned');
  if (record.issuerPublicKeySpkiSha256 !== root.publicKeySpkiSha256 || record.issuerBinarySha256 !== root.issuerBinarySha256) {
    fail('approval_root_binding_invalid', 'issuer pin does not match its pinned root');
  }
  const bytes = signature(record.signature, 'signature');
  if (!verify(null, Buffer.from(`${domain}${canonicalJson(signatureRecord(record))}`, 'utf8'), root.publicKey, bytes)) {
    fail('approval_signature_invalid', 'signature did not verify');
  }
  return root;
}

function checkedEnvelope(value, roots, now, expected) {
  const envelope = snapshot(value, 'approval envelope');
  exact(envelope, ApprovalEnvelopeSchema.required, 'approval envelope');
  if (envelope.schema !== ApprovalEnvelopeSchema.schema || !matches(UUID, envelope.envelopeId)
    || !matches(PROFILE, envelope.approvalProfile) || ![envelope.goalContractDigest, envelope.accountScopeSha256,
      envelope.controllerRunAdmissionSha256, envelope.scopePolicySha256, envelope.componentPolicySha256,
      envelope.budgetPolicySha256, envelope.approvalRecordSha256].every((item, index) => sha(item, `approval envelope digest ${index}`))
    || (envelope.resetPolicySha256 !== null && !matches(SHA256, envelope.resetPolicySha256))
    || envelope.parentEnvelopeSha256 !== null
    || !Number.isSafeInteger(envelope.issuedAtMs) || !Number.isSafeInteger(envelope.expiresAtMs)
    || envelope.issuedAtMs < 0 || envelope.issuedAtMs > now
    || envelope.expiresAtMs <= now || envelope.expiresAtMs <= envelope.issuedAtMs) {
    fail('approval_envelope_invalid', 'approval envelope is malformed, expired, or not yet valid');
  }
  if (envelope.approvalProfile === 'AD-P3_OWNED_RESETTABLE' && envelope.resetPolicySha256 === null) {
    fail('approval_reset_profile_invalid', 'AD-P3 requires a reset policy');
  }
  if (envelope.goalContractDigest !== expected.goalContractDigest || envelope.accountScopeSha256 !== expected.accountScopeSha256
    || envelope.controllerRunAdmissionSha256 !== expected.controllerRunAdmissionSha256) fail('approval_binding_invalid', 'approval envelope does not bind this private admission');
  verifyRootSignature(envelope, roots, DOMAIN_ENVELOPE);
  return envelope;
}

function policyDigest(policy) {
  return sha256(canonicalJson(policy));
}

function checkedExpectedDigest(value, field) {
  const checked = snapshot(value, field);
  if (typeof checked !== 'string') fail('approval_binding_invalid', `${field} must be a digest`);
  return sha(checked, field);
}

export function approvalEnvelopeDigest(record) {
  return digest(DOMAIN_ENVELOPE, snapshot(record, 'approval envelope digest input'));
}

export function approvalTokenDigest(record) {
  return digest(DOMAIN_TOKEN, snapshot(record, 'approval token digest input'));
}

export function createApprovalVerifier({ pinnedRoots, trustedClock } = {}) {
  const roots = checkedRoots(pinnedRoots);
  const clock = checkedClock(trustedClock);
  const admitted = new WeakSet();
  const admissions = new WeakMap();

  function admitEnvelope(record, {
    scopePolicy,
    componentPolicy,
    budgetPolicy,
    resetPolicy,
    expectedGoalContractDigest,
    expectedAccountScopeSha256,
    expectedControllerRunAdmissionSha256,
  } = {}) {
    const expected = {
      goalContractDigest: checkedExpectedDigest(expectedGoalContractDigest, 'expectedGoalContractDigest'),
      accountScopeSha256: checkedExpectedDigest(expectedAccountScopeSha256, 'expectedAccountScopeSha256'),
      controllerRunAdmissionSha256: checkedExpectedDigest(expectedControllerRunAdmissionSha256, 'expectedControllerRunAdmissionSha256'),
    };
    const scope = checkedScopePolicy(scopePolicy);
    const component = checkedComponentPolicy(componentPolicy);
    const budget = checkedBudgetPolicy(budgetPolicy);
    const reset = resetPolicy === null || resetPolicy === undefined ? null : checkedResetPolicy(resetPolicy);
    const envelope = checkedEnvelope(record, roots, clock(), expected);
    if (envelope.scopePolicySha256 !== policyDigest(scope) || envelope.componentPolicySha256 !== policyDigest(component)
      || envelope.budgetPolicySha256 !== policyDigest(budget) || envelope.resetPolicySha256 !== (reset === null ? null : policyDigest(reset))) {
      fail('approval_policy_digest_invalid', 'actual policies do not match the signed envelope');
    }
    if ((envelope.resetPolicySha256 === null) !== (reset === null)) fail('approval_policy_digest_invalid', 'reset policy presence does not match the signed envelope');
    const result = deepFreeze({
      schema: 'apc-admitted-approval-envelope.v1',
      envelope,
      approvalEnvelopeDigest: approvalEnvelopeDigest(envelope),
      approvalTokenDigest: approvalTokenDigest({ envelopeSha256: approvalEnvelopeDigest(envelope), envelopeId: envelope.envelopeId }),
    });
    admitted.add(result);
    admissions.set(result, { envelope, scope, component, budget, reset });
    return result;
  }

  function admitDiscoveryLease(record, { envelope, holderBindingSha256 } = {}) {
    if (!admitted.has(envelope)) fail('approval_envelope_admission_required', 'discovery lease requires this verifier\'s admitted envelope');
    const holder = checkedExpectedDigest(holderBindingSha256, 'holderBindingSha256');
    const admission = admissions.get(envelope);
    const lease = snapshot(record, 'discovery lease');
    exact(lease, DiscoveryLeaseSchema.required, 'discovery lease');
    const now = clock();
    if (lease.schema !== DiscoveryLeaseSchema.schema || !matches(UUID, lease.leaseId)
      || !matches(UUID, lease.discoveryRunId) || ![lease.envelopeSha256, lease.holderBindingSha256, lease.sidecarIdentitySha256,
        lease.scopePolicySha256, lease.componentPolicySha256, lease.budgetPolicySha256].every((item, index) => sha(item, `discovery lease digest ${index}`))
      || lease.parentTokenSha256 !== null || !Number.isSafeInteger(lease.issuedAtMs) || !Number.isSafeInteger(lease.expiresAtMs)
      || lease.issuedAtMs < admission.envelope.issuedAtMs || lease.expiresAtMs > admission.envelope.expiresAtMs
      || lease.expiresAtMs <= lease.issuedAtMs || lease.issuedAtMs > now || lease.expiresAtMs <= now || !Number.isSafeInteger(lease.maxUses) || lease.maxUses < 1 || lease.maxUses > 10_000
      || lease.maxUses > admission.budget.maxRequests
      || lease.resultAuthority !== 'candidate_only' || lease.credentialCustody !== 'forbidden' || lease.networkRoute !== 'apc_held_egress_only'
      || lease.candidateOnly !== true || lease.grantsAuthority !== false || lease.browserAuthority !== false
      || typeof lease.candidateSchema !== 'string' || lease.candidateSchema !== 'apc-discovery-candidate.v1') {
      fail('discovery_lease_invalid', 'discovery lease is malformed or widens authority');
    }
    if (lease.envelopeSha256 !== envelope.approvalEnvelopeDigest || lease.holderBindingSha256 !== holder
      || lease.scopePolicySha256 !== admission.envelope.scopePolicySha256 || lease.componentPolicySha256 !== admission.envelope.componentPolicySha256
      || lease.budgetPolicySha256 !== admission.envelope.budgetPolicySha256 || lease.scopePolicySha256 !== policyDigest(admission.scope)
      || lease.componentPolicySha256 !== policyDigest(admission.component) || lease.budgetPolicySha256 !== policyDigest(admission.budget)) {
      fail('discovery_lease_binding_invalid', 'discovery lease does not bind the admitted envelope');
    }
    if ((lease.approvedOrigin === null) === (lease.approvedOriginSha256 === null)) fail('discovery_lease_scope_invalid', 'lease must bind exactly one approved origin form');
    let approved = false;
    if (lease.approvedOrigin !== null) {
      origin(lease.approvedOrigin, 'discovery lease approvedOrigin');
      approved = admission.scope.approvedOrigins.includes(lease.approvedOrigin);
    } else {
      sha(lease.approvedOriginSha256, 'discovery lease approvedOriginSha256');
      approved = admission.scope.approvedOrigins.some(item => sha256(item) === lease.approvedOriginSha256);
    }
    if (!approved) fail('discovery_lease_scope_invalid', 'lease origin is not within approved scope');
    sortedUnique(lease.allowedMethods, 'discovery lease allowedMethods', item => matches(HTTP_METHOD, item));
    if (lease.allowedMethods.length > admission.scope.allowedMethods.length || lease.allowedMethods.some(item => !admission.scope.allowedMethods.includes(item))) {
      fail('discovery_lease_scope_invalid', 'lease methods are not within approved scope');
    }
    if (!admission.component.components.some(item => item.componentSha256 === lease.sidecarIdentitySha256)) {
      fail('discovery_lease_component_invalid', 'lease sidecar is not an exact approved component');
    }
    verifyRootSignature(lease, roots, DOMAIN_LEASE);
    return deepFreeze({
      schema: 'apc-admitted-discovery-lease.v1',
      lease,
      approvalTokenDigest: approvalTokenDigest(lease),
    });
  }

  return Object.freeze({ admitEnvelope, admitDiscoveryLease });
}
