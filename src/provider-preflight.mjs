import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileColdLifecyclePlan } from './cold-lifecycle-plan.mjs';
import { validateDeclaredInvocationArguments } from './declared-invocation-contract.mjs';
import { OperationGraphLifecycleRunEngine } from './operation-graph-lifecycle-run.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PROFILE_ID = /^[a-z][a-z0-9_-]{0,63}$/u;
const SCOPE = /^[a-z][a-z0-9_-]{0,63}:[a-z][a-z0-9_-]{0,63}$/u;
const NODE_ID = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const POINTER = /^(?:\/(?:[^~/]|~[01])*)+$/u;
const EVIDENCE = new Set(['qualification_read', 'precondition_read', 'effect_response']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ProviderPreflightError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProviderPreflightError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ProviderPreflightError('provider_profile_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function canonicalOrigin(input) {
  let target;
  try {
    target = new URL(input);
  } catch {
    throw new ProviderPreflightError('provider_profile_origin_invalid', 'provider profile target origin is invalid');
  }
  if (target.protocol !== 'https:' || target.origin !== input
    || target.username || target.password || target.search || target.hash) {
    throw new ProviderPreflightError(
      'provider_profile_origin_invalid',
      'provider profile requires one canonical public HTTPS origin',
    );
  }
  return target.origin;
}

function exactRequestUrl(origin, requestPath) {
  if (typeof requestPath !== 'string' || !requestPath.startsWith('/')
    || requestPath.startsWith('//') || /[?#]/u.test(requestPath)
    || Buffer.byteLength(requestPath, 'utf8') > 1_024) {
    throw new ProviderPreflightError(
      'provider_profile_qualification_invalid',
      'provider account qualification path is invalid',
    );
  }
  const target = new URL(requestPath, origin);
  if (target.origin !== origin || target.pathname !== requestPath) {
    throw new ProviderPreflightError(
      'provider_profile_qualification_invalid',
      'provider account qualification path escapes its exact origin',
    );
  }
  return target.href;
}

function pointerValue(value, pointer) {
  if (!POINTER.test(pointer ?? '')) return undefined;
  return pointer.slice(1).split('/').reduce((current, encoded) => {
    if (current === null || typeof current !== 'object') return undefined;
    const key = encoded.replace(/~1/gu, '/').replace(/~0/gu, '~');
    return Object.hasOwn(current, key) ? current[key] : undefined;
  }, value);
}

function operationScopes(protocolClaim) {
  if (protocolClaim?.security?.mode !== 'bearer'
    || !Array.isArray(protocolClaim.security.alternatives)
    || protocolClaim.security.alternatives.length !== 1
    || protocolClaim.security.alternatives[0].length !== 1) {
    throw new ProviderPreflightError(
      'provider_profile_scope_claim_invalid',
      `operation ${protocolClaim?.operationId ?? 'unknown'} lacks one exact bearer scope alternative`,
    );
  }
  const scopes = protocolClaim.security.alternatives[0][0]?.scopes;
  if (!Array.isArray(scopes) || scopes.length !== 1 || !SCOPE.test(scopes[0] ?? '')) {
    throw new ProviderPreflightError(
      'provider_profile_scope_claim_invalid',
      `operation ${protocolClaim.operationId} lacks one exact declared scope`,
    );
  }
  return scopes;
}

export function validateProviderPreflightProfile(profile, {
  expectedProfileFileSha256,
  profileFileSha256,
  inventoryFileSha256,
  planFileSha256,
  inventory,
  plan,
} = {}) {
  exactKeys(profile, [
    'accountQualification', 'authScheme', 'budgets', 'descriptionRootSha256',
    'firstEffectNodeId', 'inventoryFileSha256', 'planFileSha256', 'preconditionNodeId',
    'profileId', 'schema', 'scopeClaims', 'targetOrigin',
  ], 'profile');
  if (profile.schema !== 'apc-provider-preflight-profile.v1'
    || !PROFILE_ID.test(profile.profileId ?? '') || profile.authScheme !== 'bearer'
    || !SHA256_HEX.test(profile.descriptionRootSha256 ?? '')
    || !SHA256_HEX.test(profile.inventoryFileSha256 ?? '')
    || !SHA256_HEX.test(profile.planFileSha256 ?? '')
    || !NODE_ID.test(profile.preconditionNodeId ?? '')
    || !NODE_ID.test(profile.firstEffectNodeId ?? '')) {
    throw new ProviderPreflightError('provider_profile_invalid', 'provider preflight profile header is invalid');
  }
  const targetOrigin = canonicalOrigin(profile.targetOrigin);
  if (![expectedProfileFileSha256, profileFileSha256, inventoryFileSha256, planFileSha256]
    .every(value => SHA256_HEX.test(value ?? ''))
    || expectedProfileFileSha256 !== profileFileSha256
    || profile.inventoryFileSha256 !== inventoryFileSha256
    || profile.planFileSha256 !== planFileSha256) {
    throw new ProviderPreflightError(
      'provider_profile_file_digest_mismatch',
      'provider profile, inventory, or plan bytes differ from their broker-pinned digests',
    );
  }
  if (inventory?.source?.bodySha256 !== profile.descriptionRootSha256
    || plan?.descriptionRootSha256 !== profile.descriptionRootSha256) {
    throw new ProviderPreflightError(
      'provider_profile_description_mismatch',
      'provider profile is detached from the pinned description root',
    );
  }

  exactKeys(profile.accountQualification, [
    'identityPointer', 'maximumResponseBytes', 'method', 'path', 'requiredScope', 'successStatus',
  ], 'accountQualification');
  const account = profile.accountQualification;
  if (account.method !== 'GET' || account.successStatus !== 200
    || !POINTER.test(account.identityPointer ?? '') || !SCOPE.test(account.requiredScope ?? '')
    || !Number.isInteger(account.maximumResponseBytes) || account.maximumResponseBytes < 1
    || account.maximumResponseBytes > 2 * 1024 * 1024) {
    throw new ProviderPreflightError(
      'provider_profile_qualification_invalid',
      'provider account qualification contract is invalid',
    );
  }
  exactRequestUrl(targetOrigin, account.path);

  exactKeys(profile.budgets, ['maximumMutationRequests', 'maximumReadRequests'], 'budgets');
  if (profile.budgets.maximumReadRequests !== 2 || profile.budgets.maximumMutationRequests !== 0) {
    throw new ProviderPreflightError(
      'provider_profile_budget_invalid',
      'stopped-before-effect preflight requires exactly two reads and zero mutation requests',
    );
  }
  if (!Array.isArray(profile.scopeClaims) || profile.scopeClaims.length < 2
    || profile.scopeClaims.length > 32) {
    throw new ProviderPreflightError('provider_profile_scope_claim_invalid', 'provider scope claims are invalid');
  }
  const scopeClaims = profile.scopeClaims.map((claim, index) => {
    exactKeys(claim, ['evidence', 'nodeId', 'scope'], `scopeClaims[${index}]`);
    if (!SCOPE.test(claim.scope ?? '') || !EVIDENCE.has(claim.evidence)
      || (claim.nodeId !== null && !NODE_ID.test(claim.nodeId ?? ''))) {
      throw new ProviderPreflightError(
        'provider_profile_scope_claim_invalid',
        `scopeClaims[${index}] is invalid`,
      );
    }
    return { ...claim };
  });
  if (new Set(scopeClaims.map(claim => claim.scope)).size !== scopeClaims.length
    || !scopeClaims.some(claim => claim.scope === account.requiredScope
      && claim.nodeId === null && claim.evidence === 'qualification_read')) {
    throw new ProviderPreflightError(
      'provider_profile_scope_claim_invalid',
      'provider scope claims are duplicated or omit the account qualification scope',
    );
  }

  const protocolById = new Map((inventory?.protocolClaims ?? []).map(claim => [claim.operationId, claim]));
  const planNodes = new Map((plan?.nodes ?? []).map(node => [node.id, node]));
  if (planNodes.get(profile.preconditionNodeId)?.role !== 'read'
    || !['provision', 'mutate'].includes(planNodes.get(profile.firstEffectNodeId)?.role)) {
    throw new ProviderPreflightError(
      'provider_profile_plan_binding_invalid',
      'provider profile precondition or first effect does not match the cold plan',
    );
  }
  const planScopeBindings = [];
  for (const node of planNodes.values()) {
    const protocol = protocolById.get(node.operationId);
    if (!protocol) {
      throw new ProviderPreflightError(
        'provider_profile_plan_binding_invalid',
        `plan node ${node.id} lacks a pinned protocol claim`,
      );
    }
    for (const scope of operationScopes(protocol)) planScopeBindings.push({ node, scope });
  }
  const expectedScopes = [...new Set(planScopeBindings.map(item => item.scope))].sort();
  const declaredPlanScopes = scopeClaims
    .filter(claim => claim.nodeId !== null).map(claim => claim.scope).sort();
  if (canonicalJson(expectedScopes) !== canonicalJson(declaredPlanScopes)) {
    throw new ProviderPreflightError(
      'provider_profile_scope_claim_invalid',
      'provider profile scope claims do not exactly cover the selected protocol operations',
    );
  }
  for (const claim of scopeClaims.filter(item => item.nodeId !== null)) {
    const node = planNodes.get(claim.nodeId);
    const binding = planScopeBindings.find(item => item.node.id === node?.id && item.scope === claim.scope);
    const expectedEvidence = node?.id === profile.preconditionNodeId
      ? 'precondition_read' : ['provision', 'mutate', 'cleanup', 'compensate'].includes(node?.role)
        ? 'effect_response' : null;
    if (!binding || claim.evidence !== expectedEvidence) {
      throw new ProviderPreflightError(
        'provider_profile_scope_claim_invalid',
        `scope ${claim.scope} is detached from its exact plan node and evidence class`,
      );
    }
  }
  return JSON.parse(canonicalJson(profile));
}

export function buildProviderEffectManifest({
  graph,
  lifecycle,
  effectNodeId,
  values,
  intent,
  nowMs,
  expiresMs = nowMs + 5 * 60_000,
} = {}) {
  const selectedEffectNodeId = effectNodeId;
  const phase = lifecycle.phases.find(item => item.effectNodeId === selectedEffectNodeId);
  const settlement = lifecycle.settlements.find(item => item.effectNodeId === selectedEffectNodeId);
  const effectNode = graph.nodes.find(node => node.id === selectedEffectNodeId);
  if (!phase || !settlement || !effectNode) {
    throw new ProviderPreflightError(
      'provider_effect_manifest_invalid',
      'compiled lifecycle does not contain the selected provider effect',
    );
  }
  return {
    schema: 'apc-dev-action-manifest.v3',
    target: {
      entryUrl: `${graph.origin}/`,
      allowedOrigins: [graph.origin],
      account: graph.accountBinding,
    },
    action: {
      tier: 'D3',
      intent,
      arguments: values,
      resource: { class: lifecycle.resourceClass, maximumCardinality: 1 },
      semantics: {
        mode: effectNode.effect.class,
        externalConsequence: true,
        financialValue: false,
        finality: 'temporary',
        declarationEvidenceSha256: lifecycle.lifecycleDigest,
      },
    },
    limits: { maximumMutationDispatches: 1, maximumEffects: 1 },
    evidence: {
      beforeReadback: true,
      afterReadback: true,
      independentReadback: true,
      exactStateEquality: false,
    },
    approval: { required: true, mode: 'exact_challenge' },
    expiresMs,
    lifecycle: {
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      effectNodeId: phase.effectNodeId,
      settlementDigest: settlement.settlementDigest,
    },
  };
}

export async function qualifyProviderAccount({ profile, session, accountBinding } = {}) {
  if (!profile?.accountQualification || !session || session.origin !== profile.targetOrigin
    || canonicalJson(session.accountBinding) !== canonicalJson(accountBinding)) {
    throw new ProviderPreflightError(
      'provider_preflight_session_mismatch',
      'provider account qualification is detached from its broker account or exact origin',
    );
  }
  const qualification = profile.accountQualification;
  const accountUrl = exactRequestUrl(profile.targetOrigin, qualification.path);
  const accountRequest = {
    method: 'GET',
    url: accountUrl,
    headers: { accept: 'application/json' },
    body: null,
    maxResponseBytes: qualification.maximumResponseBytes,
  };
  const accountRequestDigest = sha256(canonicalJson({
    method: accountRequest.method,
    url: accountRequest.url,
    headers: accountRequest.headers,
    bodySha256: null,
  }));
  const response = await session.dispatch(accountRequest);
  if (response.redirect || response.status !== qualification.successStatus
    || !/^application\/json(?:\s*;|$)/iu.test(response.headers?.['content-type'] ?? '')) {
    throw new ProviderPreflightError(
      response.status === 401 ? 'provider_preflight_credential_rejected'
        : response.status === 403 ? 'provider_preflight_account_scope_missing'
          : 'provider_preflight_account_unproved',
      `provider account qualification returned HTTP ${response.status}`,
    );
  }
  let accountIdentity;
  try {
    const decoded = JSON.parse(Buffer.from(response.body).toString('utf8'));
    accountIdentity = pointerValue(decoded, qualification.identityPointer);
  } catch {
    throw new ProviderPreflightError(
      'provider_preflight_account_unproved',
      'provider account qualification did not return valid bounded JSON',
    );
  } finally {
    if (Buffer.isBuffer(response.body)) response.body.fill(0);
  }
  if (typeof accountIdentity !== 'string' || accountIdentity.length < 8
    || Buffer.byteLength(accountIdentity, 'utf8') > 512) {
    throw new ProviderPreflightError(
      'provider_preflight_account_unproved',
      'provider account qualification omitted its stable identity field',
    );
  }
  const accountIdentityDigest = sha256(canonicalJson({
    accountBinding,
    identityPointer: qualification.identityPointer,
    accountIdentity,
  }));
  accountIdentity = null;
  return {
    method: accountRequest.method,
    url: accountUrl,
    status: response.status,
    requestDigest: accountRequestDigest,
    responseSha256: response.bodySha256,
    identityDigest: accountIdentityDigest,
    requiredScope: qualification.requiredScope,
  };
}

export async function prepareProviderPreflight({
  profile,
  inventory,
  plan,
  accountBinding,
  session,
  signer,
  journal,
  arguments: values,
  intent,
  fileEvidence,
  now = () => Date.now(),
  preflightId = randomUUID(),
} = {}) {
  const checkedProfile = validateProviderPreflightProfile(profile, {
    ...fileEvidence,
    inventory,
    plan,
  });
  if (!session || session.origin !== checkedProfile.targetOrigin
    || canonicalJson(session.accountBinding) !== canonicalJson(accountBinding)) {
    throw new ProviderPreflightError(
      'provider_preflight_session_mismatch',
      'provider preflight session is detached from the broker account or exact origin',
    );
  }
  if (typeof intent !== 'string' || intent.length < 1 || Buffer.byteLength(intent, 'utf8') > 4_096) {
    throw new ProviderPreflightError('provider_preflight_intent_invalid', 'provider preflight intent is invalid');
  }
  const compiled = compileColdLifecyclePlan({
    inventory,
    plan: { ...JSON.parse(canonicalJson(plan)), accountBinding: { ...accountBinding } },
  });
  if (compiled.graph.origin !== checkedProfile.targetOrigin
    || compiled.lifecycle.phases[0]?.effectNodeId !== checkedProfile.firstEffectNodeId
    || compiled.lifecycle.phases[0]?.guard?.nodeId !== checkedProfile.preconditionNodeId) {
    throw new ProviderPreflightError(
      'provider_preflight_compilation_mismatch',
      'cold compilation does not match the broker-pinned origin and first phase',
    );
  }
  validateDeclaredInvocationArguments(compiled.graph, compiled.invocationContract, values);

  const accountRead = await qualifyProviderAccount({
    profile: checkedProfile,
    session,
    accountBinding,
  });

  const parent = new OperationGraphLifecycleRunEngine({ journal, signer, now });
  parent.registerSession(session);
  try {
    const started = parent.startRun({
      graph: compiled.graph,
      lifecycle: compiled.lifecycle,
      url: `${compiled.graph.origin}/`,
      sessionScopeId: session.sessionScopeId,
      intent,
      arguments: values,
    });
    const prepared = await parent.prepareNextEdge({
      runId: started.runId,
      manifest: buildProviderEffectManifest({
        graph: compiled.graph,
        lifecycle: compiled.lifecycle,
        effectNodeId: checkedProfile.firstEffectNodeId,
        values,
        intent,
        nowMs: now(),
      }),
    });
    const childRecovery = journal.readGraphJobRecovery(prepared.childJobId);
    const precondition = childRecovery?.payload?.beforeReadback;
    if (!precondition || precondition.operationId !== checkedProfile.preconditionNodeId
      || !SHA256_HEX.test(precondition.requestDigest ?? '')
      || !SHA256_HEX.test(precondition.responseSha256 ?? '')
      || ![404, 410].includes(precondition.status) || precondition.absenceProved !== true) {
      throw new ProviderPreflightError(
        'provider_preflight_precondition_unproved',
        'prepared first effect lacks its exact durable absence evidence',
      );
    }
    const core = {
      schema: 'apc-provider-preflight.v1',
      status: 'approval_required',
      preflightId,
      profileId: checkedProfile.profileId,
      profileFileSha256: fileEvidence.profileFileSha256,
      targetOrigin: checkedProfile.targetOrigin,
      accountBindingDigest: sha256(canonicalJson(accountBinding)),
      providerAccountIdentityDigest: accountRead.identityDigest,
      sessionScopeDigest: sha256(session.sessionScopeId),
      sessionRefDigest: sha256(session.sessionRef),
      descriptionRootSha256: compiled.descriptionRootSha256,
      referenceSetSha256: compiled.referenceSetSha256,
      graphDigest: compiled.graph.graphDigest,
      lifecycleDigest: compiled.lifecycle.lifecycleDigest,
      invocationContractDigest: compiled.invocationContract.contractDigest,
      qualification: {
        reads: [
          {
            id: 'account',
            requiredScope: accountRead.requiredScope,
            method: accountRead.method,
            url: accountRead.url,
            status: accountRead.status,
            requestDigest: accountRead.requestDigest,
            responseSha256: accountRead.responseSha256,
            identityDigest: accountRead.identityDigest,
          },
          {
            id: checkedProfile.preconditionNodeId,
            requiredScope: checkedProfile.scopeClaims.find(claim => (
              claim.nodeId === checkedProfile.preconditionNodeId
            )).scope,
            method: 'GET',
            url: null,
            status: precondition.status,
            requestDigest: precondition.requestDigest,
            responseSha256: precondition.responseSha256,
            identityDigest: null,
          },
        ],
        observedScopes: checkedProfile.scopeClaims
          .filter(claim => ['qualification_read', 'precondition_read'].includes(claim.evidence))
          .map(claim => claim.scope).sort(),
        deferredEffectScopes: checkedProfile.scopeClaims
          .filter(claim => claim.evidence === 'effect_response')
          .map(claim => ({ scope: claim.scope, nodeId: claim.nodeId, status: 'unverified_until_approved_effect' })),
      },
      run: {
        runId: prepared.runId,
        childJobId: prepared.childJobId,
        firstEffectNodeId: prepared.nextEffectNodeId,
        firstEffectRole: prepared.nextEffectRole,
        approval: prepared.approval,
      },
      boundaries: {
        readRequests: checkedProfile.budgets.maximumReadRequests,
        mutationRequests: 0,
        approvalConsumed: false,
        effectDispatchAuthority: false,
        automaticAdvance: false,
        automaticMutationRedispatch: false,
        credentialsReturned: false,
        sessionHandleReturned: false,
      },
    };
    return { ...core, preflightDigest: sha256(canonicalJson(core)) };
  } finally {
    await parent.close();
  }
}
