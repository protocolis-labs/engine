import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';
import { normalizeSessionDocumentTokenRecipe } from './application-security-lease.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CANDIDATE_ID = /^application-protocol-[a-f0-9]{16}$/u;
const SESSION_SCOPE_ID = /^[a-f0-9]{24}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationSecurityMaterializationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecurityMaterializationError';
    this.code = code;
  }
}

function uniqueSorted(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))].sort();
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...expected].sort());
}

function canonicalOrigin(input) {
  let target;
  try {
    target = new URL(input);
  } catch {
    throw new ApplicationSecurityMaterializationError(
      'application_security_origin_invalid',
      'application security binding origin is invalid',
    );
  }
  const numericLoopback = target.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(target.hostname);
  if ((target.protocol !== 'https:' && !numericLoopback) || target.origin !== input
    || target.username || target.password || target.search || target.hash) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_origin_invalid',
      'application security binding requires one canonical public HTTPS origin',
    );
  }
  return target.origin;
}

function publicRecipe(intent) {
  if (intent.kind === 'broker_bearer'
    && intent.headerName === 'authorization' && intent.scheme === 'bearer') {
    return { kind: 'broker_bearer', headerName: 'authorization', scheme: 'bearer' };
  }
  if (intent.kind === 'ambient_session_cookie_transport'
    && intent.headerName === 'cookie'
    && ['same-origin', 'include'].includes(intent.credentialsMode)
    && intent.sameOriginOnly === true
    && SHA256_HEX.test(intent.transportProofSha256 ?? '')) {
    return {
      kind: 'ambient_session_cookie_transport',
      headerName: 'cookie',
      credentialsMode: intent.credentialsMode,
      sameOriginOnly: true,
      transportProofSha256: intent.transportProofSha256,
      snapshotProfile: 'tough_cookie_http_true_strict_sorted_v1',
    };
  }
  if (intent.kind === 'session_cookie_echo'
    && HEADER_NAME.test(intent.headerName ?? '') && COOKIE_NAME.test(intent.cookieName ?? '')
    && intent.sameOriginOnly === true && Array.isArray(intent.methods)
    && canonicalJson(uniqueSorted(intent.methods)) === canonicalJson(intent.methods)
    && intent.methods.every(method => ['DELETE', 'PATCH', 'POST', 'PUT'].includes(method))) {
    return {
      kind: 'session_cookie_echo',
      headerName: intent.headerName,
      cookieName: intent.cookieName,
      sameOriginOnly: true,
      methods: intent.methods,
    };
  }
  if (intent.kind === 'session_document_token_echo') {
    return normalizeSessionDocumentTokenRecipe(intent);
  }
  throw new ApplicationSecurityMaterializationError(
    'application_security_recipe_unsupported',
    'application security intent contains an unsupported materialization recipe',
  );
}

export function normalizeApplicationSecurityMaterializationRecipe(input) {
  return publicRecipe(input);
}

export function compileApplicationSecurityBindingReceipt({
  intent,
  candidateId,
  hypothesisSha256,
  sessionScopeId,
  accountBinding,
  targetUrlSha256,
  readableCookieNames = [],
  materialEpochs = [],
  materialSourceReads = 0,
} = {}) {
  const validatedIntent = validateApplicationHeaderSecurityIntent(intent);
  if (!CANDIDATE_ID.test(candidateId ?? '') || !SHA256_HEX.test(hypothesisSha256 ?? '')
    || !SESSION_SCOPE_ID.test(sessionScopeId ?? '') || !SHA256_HEX.test(targetUrlSha256 ?? '')
    || !accountBinding || !['opaque_account', 'opaque_test_account'].includes(accountBinding.kind)
    || typeof accountBinding.opaqueId !== 'string' || accountBinding.opaqueId.length < 1
    || !Array.isArray(readableCookieNames) || !Array.isArray(materialEpochs)
    || !Number.isSafeInteger(materialSourceReads) || materialSourceReads < 0
    || materialSourceReads > 8) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_binding_input_invalid',
      'application security binding inputs are invalid',
    );
  }
  const targetOrigin = canonicalOrigin(validatedIntent.targetOrigin);
  const recipes = validatedIntent.intents.map(publicRecipe);
  const d1b = validatedIntent.schema === 'apc-application-header-security-intent.v2';
  const ambientRecipes = recipes
    .filter(recipe => recipe.kind === 'ambient_session_cookie_transport');
  const bearerRecipeCount = recipes.filter(recipe => recipe.kind === 'broker_bearer').length;
  const sessionRecipeCount = recipes.filter(recipe => [
    'ambient_session_cookie_transport', 'session_cookie_echo', 'session_document_token_echo',
  ].includes(recipe.kind)).length;
  if (!((bearerRecipeCount === 1) || (bearerRecipeCount === 0 && sessionRecipeCount >= 1))
    || new Set(recipes.map(recipe => recipe.headerName)).size !== recipes.length
    || d1b && (ambientRecipes.length !== 1
      || ambientRecipes[0].headerName !== 'cookie' || bearerRecipeCount !== 0)
    || !d1b && ambientRecipes.length !== 0
    || recipes.some(recipe => ['session_cookie_echo', 'session_document_token_echo'].includes(recipe.kind)
      && !recipe.methods.includes(validatedIntent.method))) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_authority_recipe_required',
      'application binding requires one broker Bearer or authenticated-session authority recipe',
    );
  }
  const cookieNames = uniqueSorted(readableCookieNames);
  const requiredCookieNames = uniqueSorted(recipes
    .filter(recipe => recipe.kind === 'session_cookie_echo').map(recipe => recipe.cookieName));
  if (canonicalJson(cookieNames) !== canonicalJson(readableCookieNames)
    || canonicalJson(cookieNames) !== canonicalJson(requiredCookieNames)) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_cookie_recipe_unproved',
      'the private session did not prove every required script-visible cookie name',
    );
  }
  const requiredDocumentRecipeDigests = uniqueSorted(recipes
    .filter(recipe => recipe.kind === 'session_document_token_echo')
    .map(recipe => sha256(canonicalJson(recipe))));
  const epochs = materialEpochs.map(epoch => ({
    recipeSha256: epoch?.recipeSha256,
    sourceUrlSha256: epoch?.sourceUrlSha256,
    materialEpochId: epoch?.materialEpochId,
  })).sort((left, right) => left.recipeSha256.localeCompare(right.recipeSha256));
  if (epochs.some(epoch => !SHA256_HEX.test(epoch.recipeSha256 ?? '')
      || !SHA256_HEX.test(epoch.sourceUrlSha256 ?? '')
      || !SHA256_HEX.test(epoch.materialEpochId ?? ''))
    || !(epochs.length === 0
      || epochs.length === requiredDocumentRecipeDigests.length
        && canonicalJson(uniqueSorted(epochs.map(epoch => epoch.recipeSha256)))
          === canonicalJson(requiredDocumentRecipeDigests))
    || materialSourceReads !== (epochs.length > 0 ? 1 : 0)) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_material_epoch_unproved',
      'the private session did not prove every required session-derived material epoch',
    );
  }
  const core = {
    schema: d1b
      ? 'apc-application-security-binding-receipt.v2'
      : 'apc-application-security-binding-receipt.v1',
    status: 'ready',
    ...(d1b ? {
      securityTransportMode: 'ambient_cookie',
      ambientTransportProofSha256: ambientRecipes[0].transportProofSha256,
    } : {}),
    candidateId,
    hypothesisSha256,
    intentSha256: validatedIntent.intentSha256,
    method: validatedIntent.method,
    targetOrigin,
    targetUrlSha256,
    sessionScopeId,
    accountBindingSha256: sha256(canonicalJson(accountBinding)),
    recipes,
    readableCookieNames: cookieNames,
    materialEpochs: epochs,
    materialSourceReads,
    brokerBindingProved: true,
    authorityValuesPresent: false,
    preflightNetworkRequests: materialSourceReads,
    materializationAuthority: false,
    dispatchAuthority: false,
  };
  return { ...core, bindingReceiptSha256: sha256(canonicalJson(core)) };
}

export function validateApplicationSecurityBindingReceipt(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`application security binding receipt is not canonical JSON: ${error.message}`);
  }
  const d1a = value?.schema === 'apc-application-security-binding-receipt.v1';
  const d1b = value?.schema === 'apc-application-security-binding-receipt.v2';
  if (!(d1a || d1b) || value.status !== 'ready'
    || !exactKeys(value, [
      'accountBindingSha256', 'authorityValuesPresent', 'bindingReceiptSha256',
      'brokerBindingProved', 'candidateId', 'dispatchAuthority', 'hypothesisSha256',
      'intentSha256', 'materializationAuthority', 'method', 'preflightNetworkRequests',
      'materialEpochs', 'materialSourceReads', 'readableCookieNames', 'recipes', 'schema', 'sessionScopeId', 'status',
      'targetOrigin', 'targetUrlSha256',
      ...(d1b ? ['ambientTransportProofSha256', 'securityTransportMode'] : []),
    ])
    || !CANDIDATE_ID.test(value.candidateId ?? '') || !SHA256_HEX.test(value.hypothesisSha256 ?? '')
    || !SHA256_HEX.test(value.intentSha256 ?? '') || typeof value.method !== 'string'
    || !SHA256_HEX.test(value.targetUrlSha256 ?? '') || !SESSION_SCOPE_ID.test(value.sessionScopeId ?? '')
    || !SHA256_HEX.test(value.accountBindingSha256 ?? '') || !Array.isArray(value.recipes)
    || !Array.isArray(value.readableCookieNames) || !Array.isArray(value.materialEpochs)
    || !Number.isSafeInteger(value.materialSourceReads) || value.materialSourceReads < 0
    || value.materialSourceReads > 8 || value.brokerBindingProved !== true
    || value.authorityValuesPresent !== false
    || value.preflightNetworkRequests !== value.materialSourceReads
    || value.materializationAuthority !== false || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.bindingReceiptSha256 ?? '')) {
    throw new TypeError('application security binding receipt envelope is invalid');
  }
  canonicalOrigin(value.targetOrigin);
  const recipes = value.recipes.map(publicRecipe);
  const ambientRecipes = recipes
    .filter(recipe => recipe.kind === 'ambient_session_cookie_transport');
  const requiredCookieNames = uniqueSorted(recipes
    .filter(recipe => recipe.kind === 'session_cookie_echo').map(recipe => recipe.cookieName));
  const requiredDocumentRecipeDigests = uniqueSorted(recipes
    .filter(recipe => recipe.kind === 'session_document_token_echo')
    .map(recipe => sha256(canonicalJson(recipe))));
  const epochRecipeDigests = uniqueSorted(value.materialEpochs.map(epoch => epoch?.recipeSha256));
  const bearerRecipeCount = recipes.filter(recipe => recipe.kind === 'broker_bearer').length;
  const sessionRecipeCount = recipes.filter(recipe => [
    'ambient_session_cookie_transport', 'session_cookie_echo', 'session_document_token_echo',
  ].includes(recipe.kind)).length;
  if (!((bearerRecipeCount === 1) || (bearerRecipeCount === 0 && sessionRecipeCount >= 1))
    || new Set(recipes.map(recipe => recipe.headerName)).size !== recipes.length
    || d1a && ambientRecipes.length !== 0
    || d1b && (ambientRecipes.length !== 1
      || ambientRecipes[0].headerName !== 'cookie' || bearerRecipeCount !== 0
      || value.securityTransportMode !== 'ambient_cookie'
      || value.ambientTransportProofSha256
        !== ambientRecipes[0].transportProofSha256)
    || recipes.some(recipe => ['session_cookie_echo', 'session_document_token_echo'].includes(recipe.kind)
      && !recipe.methods.includes(value.method))
    || canonicalJson(recipes) !== canonicalJson(value.recipes)
    || canonicalJson(requiredCookieNames) !== canonicalJson(value.readableCookieNames)
    || !(epochRecipeDigests.length === 0
      || value.materialEpochs.length === requiredDocumentRecipeDigests.length
        && canonicalJson(requiredDocumentRecipeDigests) === canonicalJson(epochRecipeDigests))
    || value.materialEpochs.some(epoch => !epoch || !exactKeys(epoch, [
      'materialEpochId', 'recipeSha256', 'sourceUrlSha256',
    ]) || !SHA256_HEX.test(epoch.materialEpochId ?? '')
      || !SHA256_HEX.test(epoch.recipeSha256 ?? '')
      || !SHA256_HEX.test(epoch.sourceUrlSha256 ?? ''))
    || value.materialSourceReads !== (value.materialEpochs.length > 0 ? 1 : 0)
    || JSON.stringify(value).toLowerCase().includes('bearer ')
    || value.recipes.some(recipe => Object.hasOwn(recipe, 'value'))) {
    throw new TypeError('application security binding receipt recipes are invalid');
  }
  const { bindingReceiptSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== bindingReceiptSha256) {
    throw new TypeError('application security binding receipt digest is invalid');
  }
  return value;
}

export function compileApplicationSecurityPreflight({
  hypothesisSet,
  candidateId,
  bindingReceipt,
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
  const candidate = ledger.candidates.find(item => item.id === candidateId);
  if (!candidate || candidate.selected !== true || receipt.candidateId !== candidate.id
    || receipt.hypothesisSha256 !== candidate.hypothesisSha256
    || receipt.intentSha256 !== candidate.template?.headerSecurityIntent?.intentSha256
    || receipt.method !== candidate.template?.method
    || receipt.targetOrigin !== candidate.template?.headerSecurityIntent?.targetOrigin) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_preflight_binding_mismatch',
      'application security receipt is detached from the selected protocol hypothesis',
    );
  }
  const obligation = 'request_security_materializer_unbound';
  if (!candidate.proofObligations.includes(obligation)) {
    throw new ApplicationSecurityMaterializationError(
      'application_security_preflight_obligation_missing',
      'selected protocol hypothesis does not carry the security materializer obligation',
    );
  }
  const remainingProofObligations = candidate.proofObligations.filter(item => item !== obligation);
  const d1b = receipt.schema === 'apc-application-security-binding-receipt.v2';
  const core = {
    schema: d1b
      ? 'apc-application-security-preflight.v2'
      : 'apc-application-security-preflight.v1',
    ...(d1b ? {
      securityTransportMode: receipt.securityTransportMode,
      ambientTransportProofSha256: receipt.ambientTransportProofSha256,
    } : {}),
    candidateId: candidate.id,
    hypothesisSha256: candidate.hypothesisSha256,
    hypothesisSetSha256: ledger.hypothesisSetSha256,
    bindingReceiptSha256: receipt.bindingReceiptSha256,
    resolvedProofObligations: [obligation],
    remainingProofObligations,
    requestStatus: remainingProofObligations.some(item => item.startsWith('request_')) ? 'partial' : 'closed',
    loweringStatus: remainingProofObligations.length === 0 ? 'eligible' : 'awaiting_proof',
    brokerBindingProved: true,
    authorityValuesPresent: false,
    preflightNetworkRequests: receipt.preflightNetworkRequests,
    materializationAuthority: false,
    dispatchAuthority: false,
  };
  return { ...core, preflightSha256: sha256(canonicalJson(core)) };
}

export function validateApplicationSecurityPreflight(input, {
  bindingReceipt = null,
} = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`application security preflight is not canonical JSON: ${error.message}`);
  }
  const d1a = value?.schema === 'apc-application-security-preflight.v1';
  const d1b = value?.schema === 'apc-application-security-preflight.v2';
  if (!(d1a || d1b)
    || !exactKeys(value, [
      'authorityValuesPresent', 'bindingReceiptSha256', 'brokerBindingProved', 'candidateId',
      'dispatchAuthority', 'hypothesisSetSha256', 'hypothesisSha256', 'loweringStatus',
      'materializationAuthority', 'preflightNetworkRequests', 'preflightSha256',
      'remainingProofObligations', 'requestStatus', 'resolvedProofObligations', 'schema',
      ...(d1b ? ['ambientTransportProofSha256', 'securityTransportMode'] : []),
    ])
    || !CANDIDATE_ID.test(value.candidateId ?? '') || !SHA256_HEX.test(value.hypothesisSha256 ?? '')
    || !SHA256_HEX.test(value.hypothesisSetSha256 ?? '') || !SHA256_HEX.test(value.bindingReceiptSha256 ?? '')
    || canonicalJson(value.resolvedProofObligations) !== canonicalJson(['request_security_materializer_unbound'])
    || !Array.isArray(value.remainingProofObligations)
    || canonicalJson(uniqueSorted(value.remainingProofObligations)) !== canonicalJson(value.remainingProofObligations)
    || !['closed', 'partial'].includes(value.requestStatus)
    || !['eligible', 'awaiting_proof'].includes(value.loweringStatus)
    || value.brokerBindingProved !== true || value.authorityValuesPresent !== false
    || !Number.isSafeInteger(value.preflightNetworkRequests) || value.preflightNetworkRequests < 0
    || value.preflightNetworkRequests > 8 || value.materializationAuthority !== false
    || d1b && (value.securityTransportMode !== 'ambient_cookie'
      || !SHA256_HEX.test(value.ambientTransportProofSha256 ?? ''))
    || value.dispatchAuthority !== false || !SHA256_HEX.test(value.preflightSha256 ?? '')) {
    throw new TypeError('application security preflight envelope is invalid');
  }
  const expectedRequestStatus = value.remainingProofObligations
    .some(item => item.startsWith('request_')) ? 'partial' : 'closed';
  const expectedLoweringStatus = value.remainingProofObligations.length === 0 ? 'eligible' : 'awaiting_proof';
  const { preflightSha256, ...core } = value;
  if (value.requestStatus !== expectedRequestStatus || value.loweringStatus !== expectedLoweringStatus
    || sha256(canonicalJson(core)) !== preflightSha256) {
    throw new TypeError('application security preflight status or digest is invalid');
  }
  if (bindingReceipt !== null) {
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const sameFamily = d1b
      ? receipt.schema === 'apc-application-security-binding-receipt.v2'
        && value.securityTransportMode === receipt.securityTransportMode
        && value.ambientTransportProofSha256 === receipt.ambientTransportProofSha256
      : receipt.schema === 'apc-application-security-binding-receipt.v1';
    if (!sameFamily || value.bindingReceiptSha256 !== receipt.bindingReceiptSha256) {
      throw new TypeError('application security preflight and binding receipt versions differ');
    }
  }
  return value;
}
