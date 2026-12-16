import { createHash, randomUUID } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { authenticationFailureObservationFromError } from './authentication-failure-observation.mjs';
import { authenticationResponseAssessmentMessage } from './authentication-response-assessment.mjs';
import { capturedAttemptJournalSourceActionMethods, isRequiredAuthenticatedSessionAuthorityJournal } from './attempt-journal.mjs';
import {
  AuthenticatedSessionAuthorityExternalizationDriver,
  authenticatedSessionAuthorityExternalizationDriverMatches,
} from './authenticated-session-authority-externalization-driver.mjs';
import {
  AsyncAuthenticatedSessionAuthorityExternalizationDriver,
  asyncAuthenticatedSessionAuthorityExternalizationDriverMatches,
} from './authenticated-session-authority-async-driver.mjs';
import { validateCheckpointKeyring } from './authenticated-session-checkpoint-keyring.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CONTEXT_SCHEMA,
  AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA,
  authenticateAuthenticatedSessionTransportCapsuleForReconciliation,
  authenticatedSessionCookieTransportPolicySha256,
  authenticatedSessionTransportCapsuleSha256,
  compileOriginAuthorityGraph,
  openAuthenticatedSessionTransportCapsule,
  projectAuthenticatedSessionCookieCheckpoint,
  restoreAuthenticatedSessionCookieCheckpoint,
  sealAuthenticatedSessionTransportCapsule,
} from './authenticated-session-transport-capsule.mjs';
import { compileApplication } from './application-compiler.mjs';
import {
  captureStructuredOperationSelection,
  captureStructuredSourceActionOperation,
  captureStructuredSourceReadOperation,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';
import { executeAuthenticatedSourceOperationRead, authenticatedSourceReadFailureCause } from './authenticated-source-operation-read.mjs';
import { captureAuthenticatedSourceActionInput, authenticatedSourceActionInputFailureCause } from './authenticated-source-action-input.mjs';
import { requestContractDigest } from './declared-read-predicate.mjs';
import { captureAuthenticatedDeploymentSession } from './authenticated-deployment-session-capture.mjs';
import { publicSourceActionChild, requestCatalogListing } from './request-public-view.mjs';
import { requestPairingListing } from './request-pairing-delivery.mjs';
import { structuredSourceFetchReadFailureCause } from './structured-source-fetch-read.mjs';
import { validateApplicationDevActionPackage } from './application-dev-action-package.mjs';
import { bindApplicationDevActionPackageSession } from './application-action-broker-session.mjs';
import { compileStartedApplicationActionPreflight } from './application-action-launch.mjs';
import { compileApplicationSecuritySplitMaterializationJoin } from './application-security-split-join.mjs';
import { compileEvidenceBackedApplicationActionAdapterCandidate } from './adapter-candidate.mjs';
import { AuthenticatedApplicationClient } from './application-session-client.mjs';
import { BrokerBearerMediatedSession } from './bearer-mediated-session.mjs';
import {
  compileAuthenticatedSessionPresencePlan,
  evaluateAuthenticatedSessionPresence,
} from './authenticated-session-presence.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_KINDS,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import {
  AuthenticatedAdapterContinuationError,
  bindPromotedAdapterToAuthenticatedSession,
} from './authenticated-adapter-continuation.mjs';
import {
  AuthenticatedAdapterCapabilityAdmissionError,
  bindAuthenticatedActionAdmissionManifest,
  bindSymbolicAuthenticatedAdapterManifest,
  buildAuthenticatedActionCapabilityAdmission,
  buildAuthenticatedAdapterCapabilityAdmission,
  createAuthenticatedActionAdmissionClaim,
  createAuthenticatedAdapterCapabilitySession,
  createAuthenticatedAdapterAdmissionClaim,
} from './authenticated-adapter-capability-admission.mjs';
import {
  AuthenticatedAdapterActionExecutionError,
  buildAuthenticatedAdapterActionExecution,
} from './authenticated-adapter-action-execution.mjs';
import {
  AuthenticatedAdapterFirstEdgeExecutionError,
  buildAuthenticatedAdapterFirstEdgeExecution,
} from './authenticated-adapter-first-edge-execution.mjs';
import {
  AuthenticatedAdapterPhaseContinuationError,
  bindSymbolicAuthenticatedAdapterContinuationManifest,
  buildAuthenticatedAdapterContinuationAdmission,
  buildAuthenticatedAdapterContinuationExecution,
  createAuthenticatedAdapterContinuationClaim,
} from './authenticated-adapter-phase-continuation.mjs';
import {
  authenticateRendererless,
  AuthenticatedMediatedSession,
  captureAuthenticatedSessionCookieCheckpointAsync,
  claimAuthenticatedSessionResponseCheckpointOwner,
  installAuthenticatedSessionResponseCheckpointHandler,
  RendererlessHttpSession,
  WebAuthError,
} from './web-auth.mjs';

const DEFAULT_MFA_LIFETIME_MS = 120_000;
const DEFAULT_WARM_IDLE_LIFETIME_MS = 30 * 60_000;
const DEFAULT_WARM_ABSOLUTE_LIFETIME_MS = 12 * 60 * 60_000;
const DEFAULT_WARM_PRESENCE_INTERVAL_MS = 5 * 60_000;
const DEFAULT_CHECKPOINT_RESTORE_LEASE_MS = 30_000;
const MAX_CHECKPOINT_RESTORE_LEASE_MS = 5 * 60_000;
const ALREADY_ADMITTED_WARM_COMPILATION = Symbol('already-admitted-warm-compilation');
const WARM_TERMINAL_RESULT_GRACE_MS = 60_000;
const DEFAULT_INLINE_WARM_RESULT_LIFETIME_MS = 5 * 60_000;
const MAX_WARM_RESULT_BYTES = 32 * 1024 * 1024;
const STRUCTURED_NONEXECUTION_SUCCESS = new Set(['discovered', 'compiled']);
const WARM_SESSION_TERMINAL_PHASES = new Set([
  'factor_selection_required',
  'unsupported',
  'failed',
  'expired',
  'reauth_required',
  'session_closed',
]);
const VISIBLE_PHASES = new Set([
  'mfa_required',
  'authenticated_warm',
  'approval_required',
  'verified_read',
  'discovered',
  'compiled',
  'adapter_validation_ready',
  'adapter_capability_ready',
  'adapter_action_reconciliation_required',
  'adapter_action_settled',
  'adapter_action_halted',
  'adapter_first_edge_settled',
  'adapter_continuation_ready',
  'adapter_lifecycle_settled',
  'adapter_lifecycle_halted',
  'adapter_first_edge_halted',
  'factor_selection_required',
  'unsupported',
  'failed',
  'expired',
  'reauth_required',
  'session_closed',
]);
const TERMINAL_PHASES = new Set([
  'approval_required',
  'verified_read',
  'discovered',
  'compiled',
  'factor_selection_required',
  'unsupported',
  'failed',
  'expired',
  'reauth_required',
  'session_closed',
  'adapter_action_settled',
  'adapter_action_halted',
  'adapter_first_edge_halted',
  'adapter_lifecycle_settled',
  'adapter_lifecycle_halted',
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const COLD_FLOW_MANAGER_BRAND = new WeakSet();
const COORDINATOR_FAILED_STARTUP_CLOSERS = new WeakMap();
const COORDINATOR_TERMINAL_SOURCE_DRAINS = new WeakMap();
const AUTHORITY_QUERY_PARAMETER = /(?:^|[_-])(?:auth|csrf|xsrf|nonce|otp|secret|sig|signature|signed|token|key|code|state|relaystate|samlresponse|requestverificationtoken|ticket|assertion)(?:$|[_-])/iu;
const AUTHORITY_OBJECT_FIELD = /^(?:authorization|cookie|credential|csrf|xsrf|nonce|otp|password|secret|sig|signature|signed|token|apiKey|accessKey|privateKey|RelayState|SAMLResponse|__RequestVerificationToken|ticket|assertion)$/iu;
const AUTHORITY_LITERAL_ASSIGNMENT = /(?:^|[?&;,\s'"`])(?:auth(?:entication|orization)?|csrf|xsrf|nonce|otp|password|secret|sig|signature|signed|token|relaystate|samlresponse|requestverificationtoken|ticket|assertion|api[_-]?key|access[_-]?key)\s*(?:=|:)\s*(?!\s*(?:\{|\$|:|<|\[))[A-Za-z0-9%._~+/-]{2,}/iu;

function checkpointHighWater(checkpoint) {
  return checkpoint ? Object.freeze({
    scope: checkpoint.flowId,
    sessionGeneration: checkpoint.sessionGeneration,
    checkpointEpoch: checkpoint.checkpointEpoch,
    capsuleSha256: checkpoint.capsuleSha256,
  }) : null;
}

function checkpointContext(checkpoint) {
  return {
    schema: AUTHENTICATED_SESSION_TRANSPORT_CONTEXT_SCHEMA,
    flowId: checkpoint.flowId,
    sessionGeneration: checkpoint.sessionGeneration,
    checkpointEpoch: checkpoint.checkpointEpoch,
    expiresAtMs: checkpoint.expiresAtMs,
    previousCheckpointSha256: checkpoint.previousCheckpointSha256,
    accountBindingSha256: checkpoint.accountBindingSha256,
    transportKind: checkpoint.transportKind,
    transportCapabilityDigest: checkpoint.transportCapabilityDigest,
    transportProfileDigest: checkpoint.transportProfileDigest,
    cookieTransportPolicySha256: checkpoint.cookieTransportPolicySha256,
    presencePlanDigest: checkpoint.presencePlanDigest,
    originAuthorityBindingSha256: checkpoint.originAuthorityBindingSha256,
    custodyClass: checkpoint.custodyClass,
    custodySecurityEpoch: checkpoint.custodySecurityEpoch,
  };
}

function exactCheckpointIdentity(left, right) {
  return left?.flowId === right?.flowId
    && left?.checkpointEpoch === right?.checkpointEpoch
    && left?.capsuleSha256 === right?.capsuleSha256
    && left?.sessionGeneration === right?.sessionGeneration;
}

function sameCheckpointHighWater(left, right) {
  if (left === null || right === null) return left === right;
  return left.scope === right.scope
    && left.sessionGeneration === right.sessionGeneration
    && left.checkpointEpoch === right.checkpointEpoch
    && left.capsuleSha256 === right.capsuleSha256;
}

function eraseProjectedCookieCheckpoint(cookieJar) {
  for (const cookie of cookieJar?.cookies ?? []) {
    for (const key of Object.keys(cookie)) {
      if (typeof cookie[key] === 'string') cookie[key] = '';
      else if (Array.isArray(cookie[key])) cookie[key].fill('');
    }
  }
  if (Array.isArray(cookieJar?.cookies)) cookieJar.cookies.length = 0;
}

function warmHasCheckpointMarker(warm) {
  return Object.prototype.hasOwnProperty.call(warm ?? {}, 'checkpointEpoch')
    || Object.prototype.hasOwnProperty.call(warm ?? {}, 'checkpointSha256');
}

function urlContainsAuthorityMaterial(url) {
  return [...url.searchParams.keys()].some(name => AUTHORITY_QUERY_PARAMETER.test(name))
    || /(?:^|;)jsessionid=/iu.test(url.pathname)
    || /(?:^|\/)[A-Za-z0-9_-]{33,}(?:\/|$)/u.test(url.pathname);
}

function stringContainsAuthorityLiteral(value) {
  if (AUTHORITY_LITERAL_ASSIGNMENT.test(value)
    || /(?:^|;)jsessionid=[^;\s]{1,}/iu.test(value)) return true;
  const candidates = value.match(/https?:\/\/[^\s'"`<>]+/giu) ?? [];
  for (const candidate of candidates.slice(0, 64)) {
    try {
      const url = new URL(candidate.replace(/[),.]+$/u, ''));
      if ([...url.searchParams.keys()].some(name => AUTHORITY_QUERY_PARAMETER.test(name))
        || /(?:^|;)jsessionid=/iu.test(url.pathname)) return true;
    } catch {}
  }
  return false;
}

async function assertWarmCompilationAuthorityErased(compilation, mediated) {
  const seen = new Set();
  const stack = [{ value: compilation, authorityContext: false }];
  let visited = 0;
  while (stack.length > 0) {
    const { value, authorityContext } = stack.pop();
    visited += 1;
    if (visited > 500_000) {
      throw new ColdFlowError(
        'authenticated_session_output_scan_limit',
        'authenticated compilation exceeded the public-output inspection budget',
      );
    }
    if (typeof value === 'string') {
      if ((authorityContext && value.length > 0) || stringContainsAuthorityLiteral(value)) {
        throw new ColdFlowError(
          'authenticated_session_authority_erasure_required',
          'authenticated compilation retained session authority and cannot leave the private session process',
        );
      }
      continue;
    }
    if (!value || typeof value !== 'object' || seen.has(value)) continue;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) stack.push({ value: item, authorityContext });
      continue;
    }
    for (const [name, item] of Object.entries(value)) {
      stack.push({
        value: item,
        authorityContext: authorityContext || AUTHORITY_OBJECT_FIELD.test(name),
      });
    }
  }
  let serialized;
  try {
    serialized = canonicalJson(compilation);
  } catch (error) {
    throw new ColdFlowError(
      'authenticated_session_output_serialization_invalid',
      `authenticated compilation cannot cross the warm output boundary: ${error.message}`,
    );
  }
  try {
    if (typeof mediated.assertNoTransportAuthorityInPublicValue !== 'function') {
      throw new ColdFlowError(
        'authenticated_session_authority_inspector_unavailable',
        'authenticated transport has no authority-erasure inspector',
      );
    }
    await mediated.assertNoTransportAuthorityInPublicValue(serialized);
  } catch (error) {
    if (error instanceof ColdFlowError) throw error;
    throw new ColdFlowError(
      'authenticated_session_authority_erasure_required',
      'authenticated compilation retained session authority and cannot leave the private session process',
    );
  } finally {
    serialized = '';
  }
  return true;
}

export class ColdFlowError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ColdFlowError';
    this.code = code;
  }
}

function selectedApplicationActionCandidate(packaged) {
  return packaged.application.hypothesisSet.candidates.find(candidate => (
    candidate.id === packaged.application.lowering.candidateId
  ));
}

export function validateColdApplicationActionPackage({
  applicationActionPackage,
  trustedIdempotencyKeyIds,
  nowMs = Date.now(),
  targetUrl,
  intent,
  arguments: typedArguments = {},
  accountBinding = null,
} = {}) {
  let packaged;
  try {
    packaged = validateApplicationDevActionPackage(applicationActionPackage, {
      trustedIdempotencyKeyIds,
      nowMs,
    });
  } catch (error) {
    throw new ColdFlowError(
      error?.code ?? 'application_action_package_invalid',
      'cold application action package is invalid',
    );
  }
  let packageOrigin;
  let targetOrigin;
  try {
    packageOrigin = new URL(packaged.invocation.entryUrl).origin;
    targetOrigin = new URL(targetUrl).origin;
  } catch {
    throw new ColdFlowError(
      'application_action_cold_invocation_mismatch',
      'cold application action package differs from the requested live invocation',
    );
  }
  if (packaged.invocation.intent !== intent
    || canonicalJson(packaged.invocation.arguments) !== canonicalJson(typedArguments)
    || packageOrigin !== targetOrigin
    || packaged.application.lowering.graph.origin !== targetOrigin
    || (accountBinding !== null
      && canonicalJson(packaged.application.lowering.graph.accountBinding)
        !== canonicalJson(accountBinding))) {
    throw new ColdFlowError(
      'application_action_cold_invocation_mismatch',
      'cold application action package differs from the requested live invocation',
    );
  }
  return packaged;
}

export function coldApplicationActionRequiresAmbientCompilerLineage(packaged) {
  const candidate = selectedApplicationActionCandidate(packaged);
  return candidate?.template?.securityMode === 'opaque-session'
    && candidate.template.ambientSessionTransportProof?.kind
      === 'ambient_session_cookie_transport';
}

function safeAuthLocation(input) {
  const url = new URL(input);
  return { origin: url.origin, path: url.pathname || '/' };
}

function publicAuthLocation(input) {
  try {
    const location = safeAuthLocation(input);
    return {
      origin: location.origin,
      pathSha256: sha256(location.path),
    };
  } catch {
    return null;
  }
}

function sanitizedFactorScreen(diagnostic) {
  const sanitizeTrace = trace => Array.isArray(trace)
    ? trace.slice(-16).map(entry => ({
      step: Number.isInteger(entry?.step) ? entry.step : null,
      kind: typeof entry?.kind === 'string' ? entry.kind : 'unknown',
      status: Number.isInteger(entry?.status) ? entry.status : null,
      location: publicAuthLocation(entry?.url),
    })) : [];
  return {
    schema: 'uwc-mfa-factor-screen.v1',
    reached: diagnostic?.reached === true,
    factors: Array.isArray(diagnostic?.factors) ? diagnostic.factors : [],
    factorCount: Number.isInteger(diagnostic?.factorCount)
      ? diagnostic.factorCount : Array.isArray(diagnostic?.factors)
        ? diagnostic.factors.length : 0,
    ...(typeof diagnostic?.queryParameterName === 'string'
      ? { queryParameterName: diagnostic.queryParameterName } : {}),
    location: publicAuthLocation(diagnostic?.url),
    ...(diagnostic?.compiledRequest ? {
      compiledRequest: {
        method: diagnostic.compiledRequest.method,
        encoding: diagnostic.compiledRequest.encoding,
        responseSha256: diagnostic.compiledRequest.responseSha256,
        location: publicAuthLocation(diagnostic.compiledRequest.url),
      },
    } : {}),
    trace: sanitizeTrace(diagnostic?.trace),
    targetCodeExecuted: false,
    dispatched: false,
  };
}

export function assertColdActionConformance({
  targetUrl,
  credentialOrigin,
  allowedOrigins = [],
  allowLoopbackHttp = false,
} = {}) {
  // Preserve the public compatibility name while applying the same
  // caller-supplied, custody-bound policy to cold actions and warm sessions.
  // A conformance-only loopback predicate here would turn the engine into a
  // site catalog rather than enforcing the actual intent's origin budget.
  return assertColdSessionPolicy({
    targetUrl,
    credentialOrigin,
    allowedOrigins,
    allowLoopbackHttp,
  });
}

export function assertColdSessionPolicy({
  targetUrl,
  credentialOrigin,
  allowedOrigins = [],
  allowLoopbackHttp = false,
} = {}) {
  if (!Array.isArray(allowedOrigins) || allowedOrigins.length > 16) {
    throw new ColdFlowError(
      'authenticated_session_origin_policy_invalid',
      'authenticated session origin policy must contain at most 16 origins',
    );
  }
  const inputs = [targetUrl, credentialOrigin, ...allowedOrigins];
  for (const [index, input] of inputs.entries()) {
    let url;
    try {
      url = new URL(input);
    } catch {
      throw new ColdFlowError(
        'authenticated_session_origin_invalid',
        'authenticated session origin policy contains an invalid URL',
      );
    }
    const numericLoopback = url.protocol === 'http:'
      && ['127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(allowLoopbackHttp === true && numericLoopback)) {
      throw new ColdFlowError(
        'authenticated_session_transport_forbidden',
        'authenticated sessions require HTTPS except on explicit numeric-loopback conformance',
      );
    }
    if (url.username || url.password) {
      throw new ColdFlowError(
        'authenticated_session_origin_invalid',
        'authenticated session URLs cannot contain user information',
      );
    }
    if (index === 0 && urlContainsAuthorityMaterial(url)) {
      throw new ColdFlowError(
        'authenticated_session_capability_url_refused',
        'authenticated session entry URL contains authority-bearing material',
      );
    }
  }
  return true;
}

function publicState(flowId, status, detail = {}) {
  return {
    schema: 'uwc-auth-flow-status.v1',
    flowId,
    status,
    ...detail,
  };
}

// Catalog discovery is public selection metadata, not a place to retain the
// authenticated compiler's private acquisition/result graph or raw arguments.
function publicStructuredCompilation(compilation) {
  return Object.freeze({
    schema: compilation.schema,
    status: compilation.status,
    reasonCode: compilation.reasonCode ?? null,
    selectionMode: compilation.selectionMode,
    catalog: compilation.catalog,
    artifactSetSha256: compilation.acquisition?.artifactSetSha256 ?? null,
  });
}

// The verified-read engine deliberately retains response history as a hidden
// private field. A warm result may expose the checked decoded result and its
// public verification facts, but it must not serialize that history or weaken
// canonical JSON's accessor/hidden-field checks to accommodate it.
function publicWarmCompilation(compilation) {
  if (!compilation || typeof compilation !== 'object' || types.isProxy(compilation)) {
    throw new ColdFlowError(
      'authenticated_session_output_serialization_invalid',
      'authenticated compilation has an invalid public result shape',
    );
  }
  let compilationDescriptors;
  try { compilationDescriptors = Object.getOwnPropertyDescriptors(compilation); } catch {
    throw new ColdFlowError(
      'authenticated_session_output_serialization_invalid',
      'authenticated compilation descriptors cannot be inspected safely',
    );
  }
  const executionDescriptor = compilationDescriptors.execution;
  if (!executionDescriptor || !Object.hasOwn(executionDescriptor, 'value')
    || executionDescriptor.enumerable !== true) return compilation;
  const execution = executionDescriptor.value;
  if (execution === null) return compilation;
  if (!execution || typeof execution !== 'object' || types.isProxy(execution)) {
    throw new ColdFlowError(
      'authenticated_session_output_serialization_invalid',
      'authenticated read execution has an invalid public result shape',
    );
  }
  let executionDescriptors;
  try { executionDescriptors = Object.getOwnPropertyDescriptors(execution); } catch {
    throw new ColdFlowError(
      'authenticated_session_output_serialization_invalid',
      'authenticated read execution descriptors cannot be inspected safely',
    );
  }
  const privateHistory = executionDescriptors.responseHistory;
  if (privateHistory !== undefined
    && (!Object.hasOwn(privateHistory, 'value') || privateHistory.enumerable !== false)) {
    throw new ColdFlowError(
      'authenticated_session_output_serialization_invalid',
      'authenticated read execution has an invalid private response history',
    );
  }
  const publicExecution = {};
  for (const key of Reflect.ownKeys(executionDescriptors)) {
    if (key === 'responseHistory') continue;
    const descriptor = executionDescriptors[key];
    if (typeof key !== 'string' || !Object.hasOwn(descriptor, 'value')
      || descriptor.enumerable !== true) {
      throw new ColdFlowError(
        'authenticated_session_output_serialization_invalid',
        'authenticated read execution has a non-public field',
      );
    }
    Object.defineProperty(publicExecution, key, {
      value: descriptor.value,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  const publicCompilation = {};
  for (const key of Reflect.ownKeys(compilationDescriptors)) {
    const descriptor = compilationDescriptors[key];
    if (typeof key !== 'string' || !Object.hasOwn(descriptor, 'value')
      || descriptor.enumerable !== true) {
      throw new ColdFlowError(
        'authenticated_session_output_serialization_invalid',
        'authenticated compilation has a non-public field',
      );
    }
    Object.defineProperty(publicCompilation, key, {
      value: key === 'execution' ? Object.freeze(publicExecution) : descriptor.value,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return Object.freeze(publicCompilation);
}

// The explicit legacy-planning lane still accepts JSON arguments, but its
// asynchronous warm continuation must never retain a caller-owned mutable
// object. Canonicalization performs the descriptor/proxy rejection before the
// copy is made; recursively freezing that copy prevents a later caller-side
// substitution from changing the already-claimed operation.
function frozenCanonicalArguments(value) {
  const copied = JSON.parse(canonicalJson(value));
  const freeze = current => {
    if (!current || typeof current !== 'object' || Object.isFrozen(current)) return current;
    for (const child of Object.values(current)) freeze(child);
    return Object.freeze(current);
  };
  return freeze(copied);
}

// A malformed outer options record must not strand a safely supplied ephemeral
// credential.  Read only its own data descriptor; proxies/accessors are never
// reflected through and therefore cannot turn rejection into a callback.
function destroyCredentialFromRejectedStartOptions(value) {
  if (!value || typeof value !== 'object' || types.isProxy(value)) return;
  let descriptor;
  try { descriptor = Object.getOwnPropertyDescriptor(value, 'credential'); } catch { return; }
  if (!descriptor || !Object.hasOwn(descriptor, 'value')) return;
  const credential = descriptor.value;
  if (!credential || typeof credential !== 'object' || types.isProxy(credential)) return;
  let current = credential;
  // Class-backed ephemeral credentials legitimately inherit destroy().  Walk
  // only inert own descriptors, never property reads, and refuse a suspicious
  // accessor or proxy at every bounded prototype hop.
  for (let depth = 0; current !== null && depth < 8; depth += 1) {
    if (types.isProxy(current)) return;
    let method;
    try { method = Object.getOwnPropertyDescriptor(current, 'destroy'); } catch { return; }
    if (method) {
      if (!Object.hasOwn(method, 'value') || typeof method.value !== 'function') return;
      try { method.value.call(credential); } catch {}
      return;
    }
    try { current = Object.getPrototypeOf(current); } catch { return; }
  }
}

function publicFailure(flowId, error) {
  const observation = error instanceof WebAuthError ? authenticationFailureObservationFromError(error) : null;
  const assessmentMessage = authenticationResponseAssessmentMessage(observation?.assessment);
  return publicState(flowId, 'failed', {
    reasonCode: typeof error?.code === 'string' ? error.code : 'cold_flow_failed',
    message: assessmentMessage ?? (error instanceof WebAuthError || error instanceof ColdFlowError
      || error instanceof AuthenticatedAdapterContinuationError
      || error instanceof AuthenticatedAdapterPhaseContinuationError
      || error instanceof AuthenticatedAdapterActionExecutionError
      ? error.message
      : 'cold authentication failed safely'),
    dispatched: false,
    ...(observation ? { authenticationFailure: observation } : {}),
  });
}

function normalizedWarmResultReceipt(receipt, {
  resultSha256 = null,
  resultBytes = null,
  nowMs = Date.now(),
} = {}) {
  const production = receipt?.schema === 'apc-private-session-result-receipt.v1';
  const inlineTest = receipt?.schema === 'apc-inline-test-session-result-receipt.v1';
  const allowedKeys = new Set([
    'schema', 'path', 'resultSha256', 'resultBytes', 'expiresAtMs', 'mode',
  ]);
  if ((!production && !inlineTest)
    || !receipt || typeof receipt !== 'object' || Array.isArray(receipt)
    || Object.keys(receipt).some(key => !allowedKeys.has(key))
    || typeof receipt.path !== 'string' || receipt.path.length === 0
    || Buffer.byteLength(receipt.path, 'utf8') > 4_096
    || !SHA256_HEX.test(receipt.resultSha256 ?? '')
    || resultSha256 !== null && receipt.resultSha256 !== resultSha256
    || !Number.isSafeInteger(receipt.resultBytes) || receipt.resultBytes <= 0
    || receipt.resultBytes > MAX_WARM_RESULT_BYTES
    || resultBytes !== null && receipt.resultBytes !== resultBytes
    || !Number.isSafeInteger(receipt.expiresAtMs) || receipt.expiresAtMs <= nowMs
    || production && (receipt.mode !== '0600' || !receipt.path.startsWith('/'))
    || inlineTest && (receipt.mode !== 'memory'
      || !receipt.path.startsWith('apc-inline-test://'))) {
    throw new ColdFlowError(
      'authenticated_session_result_receipt_invalid',
      'authenticated session result publisher returned an invalid receipt',
    );
  }
  return {
    schema: receipt.schema,
    path: receipt.path,
    resultSha256: receipt.resultSha256,
    resultBytes: receipt.resultBytes,
    expiresAtMs: receipt.expiresAtMs,
    mode: receipt.mode,
  };
}

export class ColdFlowManager {
  #postMutationAuthorityReconciliationErrors = new WeakSet();
  #authorityReconciliationErrors = new WeakSet();
  #latestAsyncAuthorityFailure = null;
  #pendingMfaContinuations = new Set();
  #sourceReadSigner = null;
  #sourceActionTerminalDeliveries = new Map();
  #sourceActionStatusCalls = new Map();
  #sourceActionPendingReceipts = new Map();
  #interruptedSourceReads = new Map();
  #warmOperationReservations = new WeakMap();
  #checkpointOwnerCapabilities = new WeakMap();
  #checkpointResponseDispatches = new WeakMap();
  #authorityMethods = null;
  #asyncAuthority = false;
  #background = new Set();

  constructor({
    engine,
    lifecycleEngine = null,
    readEngine = null,
    journal,
    ownerGeneration,
    now = () => Date.now(),
    mfaLifetimeMs = DEFAULT_MFA_LIFETIME_MS,
    warmIdleLifetimeMs = DEFAULT_WARM_IDLE_LIFETIME_MS,
    warmAbsoluteLifetimeMs = DEFAULT_WARM_ABSOLUTE_LIFETIME_MS,
    warmPresenceIntervalMs = DEFAULT_WARM_PRESENCE_INTERVAL_MS,
    onWarmTerminal = null,
    warmResultStore = null,
    bearerSessionFactory = options => BrokerBearerMediatedSession.create(options),
    checkpointKeyring = null,
    checkpointRestoreLeaseDurationMs = DEFAULT_CHECKPOINT_RESTORE_LEASE_MS,
    authenticatedSessionAuthorityDriver = null,
    asyncAuthenticatedSessionAuthorityReconciliation = null,
  } = {}) {
    if (!engine || !journal || typeof ownerGeneration !== 'string' || ownerGeneration.length === 0) {
      throw new ColdFlowError('cold_flow_configuration_invalid', 'cold-flow manager requires engine, journal, and owner generation');
    }
    if (!Number.isInteger(mfaLifetimeMs) || mfaLifetimeMs <= 0) {
      throw new ColdFlowError('cold_flow_configuration_invalid', 'MFA lifetime must be positive');
    }
    if (!Number.isInteger(warmIdleLifetimeMs) || warmIdleLifetimeMs <= 0
      || !Number.isInteger(warmAbsoluteLifetimeMs)
      || warmAbsoluteLifetimeMs < warmIdleLifetimeMs) {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'warm session lifetimes must be positive and absolute lifetime must cover idle lifetime',
      );
    }
    if (!Number.isInteger(warmPresenceIntervalMs) || warmPresenceIntervalMs <= 0) {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'warm session presence interval must be positive',
      );
    }
    if (onWarmTerminal !== null && typeof onWarmTerminal !== 'function') {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'warm terminal callback must be a function or null',
      );
    }
    if (warmResultStore !== null
      && (typeof warmResultStore !== 'object'
        || typeof warmResultStore.publish !== 'function'
        || (warmResultStore.recover !== undefined
          && typeof warmResultStore.recover !== 'function')
        || (warmResultStore.discard !== undefined
          && typeof warmResultStore.discard !== 'function'))) {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'warm result store must provide publish and optional recover/discard functions',
      );
    }
    if (typeof bearerSessionFactory !== 'function') {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'bearer session factory must be a function',
      );
    }
    if (checkpointKeyring !== null) {
      try {
        validateCheckpointKeyring(checkpointKeyring);
      } catch (error) {
        throw new ColdFlowError(
          error?.code ?? 'cold_flow_configuration_invalid',
          'authenticated session checkpoint custody is invalid',
        );
      }
    }
    if (asyncAuthenticatedSessionAuthorityReconciliation !== null) {
      const binding = snapshotStructuredOperationOptions(
        asyncAuthenticatedSessionAuthorityReconciliation,
        ['store', 'expectedActorContextSha256'],
      );
      if (Object.keys(binding).length !== 2 || checkpointKeyring === null
        || !isRequiredAuthenticatedSessionAuthorityJournal(journal)
        || !(authenticatedSessionAuthorityDriver instanceof AsyncAuthenticatedSessionAuthorityExternalizationDriver)
        || !asyncAuthenticatedSessionAuthorityExternalizationDriverMatches(
          authenticatedSessionAuthorityDriver, { journal, ...binding })) {
        throw new ColdFlowError('cold_flow_configuration_invalid',
          'async authority requires the exact journal, store, actor and independent checkpoint custody');
      }
      this.#asyncAuthority = true;
    }
    if (!this.#asyncAuthority && authenticatedSessionAuthorityDriver !== null
      && !(authenticatedSessionAuthorityDriver
        instanceof AuthenticatedSessionAuthorityExternalizationDriver
        && authenticatedSessionAuthorityExternalizationDriverMatches(
          authenticatedSessionAuthorityDriver,
          { journal, keyring: checkpointKeyring },
        ))) {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'authenticated-session authority driver must match the exact journal and checkpoint custody',
      );
    }
    if (!Number.isSafeInteger(checkpointRestoreLeaseDurationMs)
      || checkpointRestoreLeaseDurationMs <= 0
      || checkpointRestoreLeaseDurationMs > MAX_CHECKPOINT_RESTORE_LEASE_MS) {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'authenticated session restore lease must be a bounded positive integer',
      );
    }
    this.engine = engine;
    this.lifecycleEngine = lifecycleEngine;
    this.readEngine = readEngine;
    // Source reads must not follow a later own-property substitution on the
    // general read engine.  The coordinator constructs the engine and signer
    // together; retain that configuration-time signer for the source helper.
    this.#sourceReadSigner = readEngine?.signer ?? null;
    this.journal = journal;
    this.ownerGeneration = ownerGeneration;
    this.now = now;
    this.mfaLifetimeMs = mfaLifetimeMs;
    this.warmIdleLifetimeMs = warmIdleLifetimeMs;
    this.warmAbsoluteLifetimeMs = warmAbsoluteLifetimeMs;
    this.warmPresenceIntervalMs = warmPresenceIntervalMs;
    this.onWarmTerminal = onWarmTerminal;
    this.warmResultStore = warmResultStore;
    this.bearerSessionFactory = bearerSessionFactory;
    this.checkpointKeyring = checkpointKeyring;
    this.checkpointRestoreLeaseDurationMs = checkpointRestoreLeaseDurationMs;
    this.authenticatedSessionAuthorityDriver = authenticatedSessionAuthorityDriver;
    if (authenticatedSessionAuthorityDriver !== null) {
      const prototype = this.#asyncAuthority
        ? AsyncAuthenticatedSessionAuthorityExternalizationDriver.prototype
        : AuthenticatedSessionAuthorityExternalizationDriver.prototype;
      this.#authorityMethods = Object.freeze(Object.fromEntries([
        'reconcileFlow', 'reconcileAll', ...(this.#asyncAuthority ? ['readCheckpointHighWater'] : []),
      ].map(name => {
        const method = prototype[name];
        return [name, (...args) => Reflect.apply(method, authenticatedSessionAuthorityDriver, args)];
      })));
    }
    for (const name of ['journal', 'checkpointKeyring', 'authenticatedSessionAuthorityDriver', 'ownerGeneration']) {
      Object.defineProperty(this, name, { writable: false, configurable: false });
    }
    this.flows = new Map();
    this.inlineWarmResults = new Map();
    this.closing = false;
    COLD_FLOW_MANAGER_BRAND.add(this);
    COORDINATOR_FAILED_STARTUP_CLOSERS.set(this, () => this.#closePreservingAuthenticatedSessions({
      failedStartupCleanup: this.#asyncAuthority,
    }));
    COORDINATOR_TERMINAL_SOURCE_DRAINS.set(this,
      flowId => this.#drainTerminalSourceActionControls(flowId));
  }

  async #reconcileAuthenticatedSessionAuthority(flowId) {
    if (this.authenticatedSessionAuthorityDriver === null) return null;
    try {
      return await this.#authorityMethods.reconcileFlow(flowId);
    } catch (error) {
      throw this.#markAuthorityReconciliationError(error);
    }
  }

  async #reconcileAllAuthenticatedSessionAuthority() {
    if (this.authenticatedSessionAuthorityDriver === null) return null;
    try {
      return await this.#authorityMethods.reconcileAll();
    } catch (error) {
      throw this.#markAuthorityReconciliationError(error);
    }
  }

  #markAuthorityReconciliationError(error) {
    if (!this.#asyncAuthority) return error;
    const failure = error && (typeof error === 'object' || typeof error === 'function')
      ? error : new ColdFlowError('authenticated_session_authority_reconciliation_failed',
        'authenticated session authority reconciliation failed');
    this.#authorityReconciliationErrors.add(failure);
    this.#latestAsyncAuthorityFailure = { error: failure };
    return failure;
  }

  #isAsyncAuthorityReconciliationError(error) {
    return this.#asyncAuthority && this.#hasAuthorityFailureAncestor(error, this.#authorityReconciliationErrors);
  }

  #hasAuthorityFailureAncestor(error, failures) {
    // Only source-owned redaction wrappers establish ancestry. Do not inspect
    // arbitrary .cause/.code fields or invoke caller accessors. The exact
    // underlying failure must still have been tagged by this manager.
    for (let depth = 0; depth < 4 && error !== null
      && (typeof error === 'object' || typeof error === 'function'); depth += 1) {
      if (failures.has(error)) return true;
      error = authenticatedSourceReadFailureCause(error)
        ?? authenticatedSourceActionInputFailureCause(error)
        ?? structuredSourceFetchReadFailureCause(error);
    }
    return false;
  }

  async #recoverInterruptedSourceRead(record) {
    const key = `${record.flowId}:${record.operationId}`;
    const interrupted = this.#interruptedSourceReads.get(key);
    if (!interrupted || !interrupted.finished || record.phase !== 'in_progress') return record;
    if (record.inputSha256 !== interrupted.inputSha256
      || record.sessionGeneration !== interrupted.sessionGeneration
      || record.ownerGeneration !== interrupted.ownerGeneration) {
      throw new ColdFlowError('authenticated_session_operation_generation_mismatch',
        'interrupted source read differs from its exact durable claim');
    }
    // Reached only through a later explicit start/status call, after that call
    // reconciled authority. The failed worker itself cannot settle or retry.
    // No response is reconstructed and no transport is invoked here.
    const settled = await this.#settleAuthenticatedSessionOperation({
      flowId: record.flowId, operationId: record.operationId,
      sessionGeneration: record.sessionGeneration, ownerGeneration: record.ownerGeneration,
      inputSha256: record.inputSha256,
      publicState: {
        schema: 'apc-authenticated-session-operation.v1', operationId: record.operationId,
        sessionHandle: record.flowId, sessionGeneration: record.sessionGeneration,
        status: 'reauth_required', reasonCode: interrupted.reasonCode ?? 'authenticated_source_read_interrupted',
        ...(record.publicState.structuredSelection
          ? { structuredSelection: record.publicState.structuredSelection } : {}),
        dispatched: interrupted.dispatched, automaticReplay: false,
      },
    });
    if (this.#interruptedSourceReads.get(key) === interrupted) this.#interruptedSourceReads.delete(key);
    this.flows.get(record.flowId)?.warmOperations.delete(record.operationId);
    return settled;
  }

  async #claimWarmOperation(state, options) {
    const warm = state.warm;
    if (!warm || this.#warmOperationReservations.has(warm)
      || warm.operationStartPending || warm.operationInProgress || warm.presenceInProgress) {
      throw new ColdFlowError('authenticated_session_busy',
        'authenticated session already has one in-flight operation');
    }
    const reservation = {};
    this.#warmOperationReservations.set(warm, reservation);
    warm.operationStartPending = true;
    let retained = false;
    const assertReservation = () => {
      if (this.closing || this.flows.get(options.flowId) !== state || state.warm !== warm
        || this.#warmOperationReservations.get(warm) !== reservation) {
        throw new ColdFlowError('authenticated_session_owner_fence_lost',
          'authenticated session changed while its operation claim awaited authority');
      }
    };
    try {
      const claim = await this.#mutateAuthenticatedSessionAuthority(options.flowId, () => {
        assertReservation();
        return this.journal.claimAuthenticatedSessionOperation(options);
      });
      assertReservation();
      retained = claim.claimed;
      return claim;
    } catch (error) {
      // The native claim may have committed before its broker reply was lost.
      // No worker exists yet: retain a private no-dispatch recovery marker,
      // not another journal mutation inside this failed continuation.
      if (!options.publicState.structuredAction
        && (this.#isPostMutationAuthorityReconciliationError(error)
          || this.#isAsyncAuthorityReconciliationError(error))) {
        try {
          const record = this.journal.readAuthenticatedSessionOperation(options.flowId, options.operationId);
          if (record?.phase === 'in_progress' && record.inputSha256 === options.inputSha256
            && record.sessionGeneration === options.sessionGeneration
            && record.ownerGeneration === options.ownerGeneration) {
            this.#interruptedSourceReads.set(`${options.flowId}:${options.operationId}`, {
              inputSha256: record.inputSha256, sessionGeneration: record.sessionGeneration,
              ownerGeneration: record.ownerGeneration, dispatched: false, finished: true,
              reasonCode: 'authenticated_session_operation_claim_interrupted',
            });
          }
        } catch { /* Never replace the authority failure with a diagnostic read failure. */ }
      }
      throw error;
    } finally {
      if (this.#warmOperationReservations.get(warm) === reservation) {
        this.#warmOperationReservations.delete(warm);
        if (!retained) warm.operationStartPending = false;
      }
    }
  }

  async #readRemoteCheckpointHighWater(flowId) {
    try {
      return await this.#authorityMethods.readCheckpointHighWater(flowId);
    } catch (error) {
      throw this.#markAuthorityReconciliationError(error);
    }
  }

  async #readCheckpointHighWater(flowId) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    if (this.#asyncAuthority) {
      const remote = await this.#readRemoteCheckpointHighWater(flowId);
      const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(flowId);
      if (!sameCheckpointHighWater(remote, checkpointHighWater(latest))
        || !sameCheckpointHighWater(remote, this.checkpointKeyring.readHighWater(flowId))) {
        throw this.#markAuthorityReconciliationError(new ColdFlowError(
          'authenticated_session_checkpoint_high_water_mismatch',
          'remote commitment, durable checkpoint and independent local custody disagree'));
      }
    }
    return this.checkpointKeyring.readHighWater(flowId);
  }

  #localCheckpointHighWater(flowId) {
    if (this.authenticatedSessionAuthorityDriver !== null
      && this.journal.readPendingAuthenticatedSessionAuthorityExternalization(flowId) !== null) {
      throw new ColdFlowError('authenticated_session_owner_fence_lost',
        'checkpoint release has pending authority externalization');
    }
    return this.checkpointKeyring.readHighWater(flowId);
  }

  async #mutateAuthenticatedSessionAuthority(flowId, mutation) {
    if (typeof mutation !== 'function') {
      throw new ColdFlowError('authenticated_session_mutation_invalid', 'journal mutation must be a function');
    }
    const invoke = () => {
      const value = mutation();
      if (value != null && (typeof value === 'object' || typeof value === 'function')
        && typeof value.then === 'function') {
        Promise.resolve(value).catch(() => {});
        throw new ColdFlowError('authenticated_session_mutation_invalid',
          'journal mutation must complete synchronously');
      }
      return value;
    };
    if (this.authenticatedSessionAuthorityDriver === null) return invoke();
    const before = this.journal.readAuthFlow(flowId);
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    if (canonicalJson(this.journal.readAuthFlow(flowId)) !== canonicalJson(before)) {
      throw new ColdFlowError('auth_flow_transition_race',
        'auth flow changed while awaiting mutation admission');
    }
    let result;
    let mutationError = null;
    try {
      result = invoke();
    } catch (error) {
      mutationError = error;
    }
    try {
      (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    } catch (error) {
      if (mutationError) {
        let pending = true;
        try {
          pending = this.journal
            .readPendingAuthenticatedSessionAuthorityExternalization(flowId) !== null;
        } catch {
          // An unreadable post-mutation head cannot prove that the failed call was precommit.
        }
        if (!pending) throw mutationError;
      }
      if (error && (typeof error === 'object' || typeof error === 'function')) {
        this.#postMutationAuthorityReconciliationErrors.add(error);
      }
      throw error;
    }
    if (mutationError) throw mutationError;
    return result;
  }

  #isPostMutationAuthorityReconciliationError(error) {
    return this.#hasAuthorityFailureAncestor(error, this.#postMutationAuthorityReconciliationErrors);
  }

  async #reconcileCheckpointHighWater(flowId, checkpoint, { permitDatabaseAhead = false } = {}) {
    if (!this.checkpointKeyring) return null;
    const expected = checkpointHighWater(checkpoint);
    if (this.authenticatedSessionAuthorityDriver !== null) {
      (await this.#reconcileAuthenticatedSessionAuthority(flowId));
      // An unenrolled initial flow has no remote checkpoint projection yet.
      // Reconciliation proves its enrollment state, not possession of a capsule.
      if (this.#asyncAuthority && expected !== null) {
        const remote = await this.#readRemoteCheckpointHighWater(flowId);
        if (!sameCheckpointHighWater(remote, expected)) {
          throw this.#markAuthorityReconciliationError(new ColdFlowError(
            'authenticated_session_checkpoint_high_water_mismatch',
            'remote checkpoint commitment differs from the selected durable checkpoint'));
        }
      }
      const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(flowId);
      if (!sameCheckpointHighWater(checkpointHighWater(latest), expected)) {
        throw this.#markAuthorityReconciliationError(new ColdFlowError(
          'authenticated_session_checkpoint_high_water_mismatch',
          'durable checkpoint changed while awaiting external reconciliation'));
      }
    }
    const current = this.checkpointKeyring.readHighWater(flowId);
    if (sameCheckpointHighWater(current, expected)) return expected;
    if (expected === null) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_high_water_mismatch',
        'checkpoint custody is ahead of the durable journal',
      );
    }
    const databaseAhead = current === null
      ? expected.checkpointEpoch === 1
        && checkpoint.previousCheckpointSha256 === null
        && Number.isSafeInteger(expected.sessionGeneration)
        && expected.sessionGeneration >= 1
      : expected.checkpointEpoch === current.checkpointEpoch + 1
        && checkpoint.previousCheckpointSha256 === current.capsuleSha256
        && (expected.sessionGeneration === current.sessionGeneration
          || expected.sessionGeneration > current.sessionGeneration);
    if (!permitDatabaseAhead || !databaseAhead) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_high_water_mismatch',
        'checkpoint custody and the durable journal disagree',
      );
    }
    this.#authenticateDurableCheckpoint(checkpoint);
    try {
      this.checkpointKeyring.advanceHighWater(current, expected);
    } catch {
      let settledAfterLostAcknowledgement = false;
      try {
        settledAfterLostAcknowledgement = sameCheckpointHighWater(
          this.checkpointKeyring.readHighWater(flowId),
          expected,
        );
      } catch {
        // An unreadable custody head cannot settle an ambiguous advance.
      }
      if (!settledAfterLostAcknowledgement) {
        throw new ColdFlowError(
          'authenticated_session_checkpoint_high_water_mismatch',
          'checkpoint custody refused the durable journal advance',
        );
      }
    }
    let durableHighWater = null;
    try {
      durableHighWater = this.checkpointKeyring.readHighWater(flowId);
    } catch {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_high_water_mismatch',
        'checkpoint custody could not prove the durable journal advance',
      );
    }
    if (!sameCheckpointHighWater(durableHighWater, expected)) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_high_water_mismatch',
        'checkpoint custody changed during durable journal reconciliation',
      );
    }
    return expected;
  }

  #authenticateDurableCheckpoint(checkpoint) {
    if (!checkpoint?.capsule) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_capsule_unavailable',
        'authenticated session checkpoint has no restorable capsule',
      );
    }
    const authenticated = authenticateAuthenticatedSessionTransportCapsuleForReconciliation({
      capsule: checkpoint.capsule,
      keyring: this.checkpointKeyring,
      expectedContext: checkpointContext(checkpoint),
      capturedAtMs: checkpoint.capturedAtMs,
    });
    if (authenticated.capsuleSha256 !== checkpoint.capsuleSha256) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_reconciliation_mismatch',
        'authenticated session checkpoint digest changed during authentication',
      );
    }
    return authenticated;
  }

  async #reconcileDurableCheckpoint(checkpoint) {
    this.#authenticateDurableCheckpoint(checkpoint);
    (await this.#reconcileCheckpointHighWater(checkpoint.flowId, checkpoint, {
      permitDatabaseAhead: true,
    }));
    const exact = this.journal.readAuthenticatedSessionCheckpoint(
      checkpoint.flowId,
      checkpoint.checkpointEpoch,
    );
    if (!exactCheckpointIdentity(exact, checkpoint)
      || exact.capsule === null
      || !sameCheckpointHighWater(
        this.#localCheckpointHighWater(checkpoint.flowId),
        checkpointHighWater(checkpoint),
      )) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_reconciliation_mismatch',
        'authenticated session checkpoint changed during custody reconciliation',
      );
    }
    return exact;
  }

  async #claimAuthenticatedSessionRestore(candidate, nowMs) {
    const { checkpoint, stagedSuccessor, recoveryMode } = candidate;
    const custodyHead = stagedSuccessor ?? checkpoint;
    (await this.#reconcileDurableCheckpoint(custodyHead));
    let claim;
    if (recoveryMode === 'reclaim_staged_successor') {
      claim = (await this.#mutateAuthenticatedSessionAuthority(checkpoint.flowId, () =>
        this.journal.claimStagedAuthenticatedSessionRestore({
        flowId: checkpoint.flowId,
        parentCheckpointEpoch: checkpoint.checkpointEpoch,
        parentCapsuleSha256: checkpoint.capsuleSha256,
        stagedCheckpointEpoch: stagedSuccessor.checkpointEpoch,
        stagedCapsuleSha256: stagedSuccessor.capsuleSha256,
        expectedOwnerGeneration: checkpoint.claimOwnerGeneration,
        ownerGeneration: this.ownerGeneration,
        leaseDurationMs: this.checkpointRestoreLeaseDurationMs,
        nowMs,
        })));
    } else {
      claim = (await this.#mutateAuthenticatedSessionAuthority(checkpoint.flowId, () =>
        this.journal.claimAuthenticatedSessionRestore({
        flowId: checkpoint.flowId,
        checkpointEpoch: checkpoint.checkpointEpoch,
        capsuleSha256: checkpoint.capsuleSha256,
        expectedOwnerGeneration: recoveryMode === 'claim_active'
          ? checkpoint.sealedOwnerGeneration : checkpoint.claimOwnerGeneration,
        ownerGeneration: this.ownerGeneration,
        leaseDurationMs: this.checkpointRestoreLeaseDurationMs,
        nowMs,
        })));
    }
    if (claim?.claimed !== true || typeof claim.claimToken !== 'string') {
      throw new ColdFlowError(
        'authenticated_session_restore_busy',
        'authenticated session restore authority changed before it could be claimed',
      );
    }
    const claimed = this.journal.readCurrentAuthenticatedSessionCheckpoint(checkpoint.flowId);
    if (!exactCheckpointIdentity(claimed, claim.checkpoint)
      || claimed.phase !== 'restore_claimed'
      || claimed.claimOwnerGeneration !== this.ownerGeneration
      || claimed.restoreFence !== claim.checkpoint.restoreFence
      || !sameCheckpointHighWater(
        this.#localCheckpointHighWater(checkpoint.flowId),
        checkpointHighWater(claim.checkpoint),
      )) {
      throw new ColdFlowError(
        'authenticated_session_restore_claim_mismatch',
        'authenticated session restore claim changed before transport recovery',
      );
    }
    return { ...claim, checkpoint: claimed };
  }

  async #stageRestoredAuthenticatedSessionResponse({
    parent,
    claimToken,
    mediated,
    opened,
    cookieJar,
  }) {
    const capturedAtMs = this.now();
    const context = {
      ...checkpointContext(parent),
      checkpointEpoch: parent.checkpointEpoch + 1,
      previousCheckpointSha256: parent.capsuleSha256,
    };
    let projected = null;
    let intendedCapsuleSha256 = null;
    try {
      projected = projectAuthenticatedSessionCookieCheckpoint(cookieJar, {
        sourceAllowedOrigins: [...mediated.session.allowedOrigins].sort(),
        targetAllowedOrigins: [mediated.origin],
        allowLoopbackHttp: mediated.session.allowLoopbackHttp,
        capturedAtMs,
        capsuleExpiresAtMs: parent.expiresAtMs,
      });
      const capsule = sealAuthenticatedSessionTransportCapsule({
        context,
        state: {
          schema: AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA,
          transportKind: parent.transportKind,
          sessionRef: opened.sessionRef,
          targetOrigin: opened.targetOrigin,
          entryUrl: opened.entryUrl,
          allowedOrigins: [opened.targetOrigin],
          allowLoopbackHttp: opened.allowLoopbackHttp,
          accountBinding: opened.accountBinding,
          presencePlan: opened.presencePlan,
          sessionWitness: opened.sessionWitness,
          cookieJar: projected,
        },
        keyring: this.checkpointKeyring,
        nowMs: capturedAtMs,
      });
      intendedCapsuleSha256 = authenticatedSessionTransportCapsuleSha256(capsule);
      let staged = null;
      let stageError = null;
      try {
        staged = (await this.#mutateAuthenticatedSessionAuthority(parent.flowId, () =>
          this.journal.stageAuthenticatedSessionRestore({
          capsule,
          parentCheckpointEpoch: parent.checkpointEpoch,
          parentCapsuleSha256: parent.capsuleSha256,
          ownerGeneration: this.ownerGeneration,
          claimToken,
          restoreFence: parent.restoreFence,
          capturedAtMs,
          nowMs: this.now(),
          }))).checkpoint;
      } catch (error) {
        stageError = error;
        if (this.#isAsyncAuthorityReconciliationError(error)) throw error;
        const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(parent.flowId);
        if (latest?.phase === 'restore_staged'
          && latest.checkpointEpoch === context.checkpointEpoch
          && latest.capsuleSha256 === intendedCapsuleSha256
          && latest.previousCheckpointSha256 === parent.capsuleSha256
          && latest.parentRestoreFence === parent.restoreFence
          && latest.claimOwnerGeneration === this.ownerGeneration
          && latest.capturedAtMs === capturedAtMs
          && latest.capsule !== null) {
          staged = latest;
        } else {
          throw stageError;
        }
      }
      this.#authenticateDurableCheckpoint(staged);
      (await this.#reconcileCheckpointHighWater(parent.flowId, staged, {
        permitDatabaseAhead: true,
      }));
      const exactParent = this.journal.readCurrentAuthenticatedSessionCheckpoint(parent.flowId);
      const exactStaged = this.journal.readLatestAuthenticatedSessionCheckpoint(parent.flowId);
      const exactFlow = this.journal.readAuthFlow(parent.flowId);
      if (!exactCheckpointIdentity(exactParent, parent)
        || exactParent.phase !== 'restore_claimed'
        || exactParent.claimOwnerGeneration !== this.ownerGeneration
        || exactParent.restoreFence !== parent.restoreFence
        || exactParent.claimLeaseExpiresMs <= this.now()
        || !exactCheckpointIdentity(exactStaged, staged)
        || exactStaged.phase !== 'restore_staged'
        || exactStaged.previousCheckpointSha256 !== parent.capsuleSha256
        || exactStaged.parentRestoreFence !== parent.restoreFence
        || exactFlow?.phase !== 'authenticated_warm'
        || exactFlow.ownerGeneration !== this.ownerGeneration
        || !sameCheckpointHighWater(
          this.#localCheckpointHighWater(parent.flowId),
          checkpointHighWater(staged),
        )) {
        throw new ColdFlowError(
          'authenticated_session_restore_stage_mismatch',
          'rotated authenticated session changed before its response fence released',
        );
      }
      return staged;
    } finally {
      eraseProjectedCookieCheckpoint(projected);
      intendedCapsuleSha256 = null;
    }
  }

  async #liveWarmCheckpointPreflight(state, warm, mediated) {
    const durableBefore = (await this.#assertWarmOwnerFence(state, warm, mediated));
    const parent = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
    if (!parent || parent.phase !== 'active'
      || parent.checkpointEpoch !== warm.checkpointEpoch
      || parent.capsuleSha256 !== warm.checkpointSha256
      || parent.sessionGeneration !== state.sessionGeneration
      || parent.sealedOwnerGeneration !== this.ownerGeneration
      || durableBefore?.phase !== 'authenticated_warm'
      || durableBefore.ownerGeneration !== this.ownerGeneration) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_owner_lost',
        'authenticated session changed before graceful checkpoint capture',
      );
    }
    (await this.#reconcileCheckpointHighWater(state.flowId, parent));
    this.#assertLocalWarmOwnerFence(state, warm, mediated);
    if (!exactCheckpointIdentity(this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId), parent)) {
      throw new ColdFlowError('authenticated_session_owner_fence_lost',
        'checkpoint changed while awaiting acquisition preflight');
    }
    const transportCapability = requireAuthenticatedSessionTransport(mediated, {
      expectedCapabilityDigest: parent.transportCapabilityDigest,
    });
    if (transportCapability.transportKind !== parent.transportKind
      || transportCapability.transportProfileDigest !== parent.transportProfileDigest) {
      throw new ColdFlowError(
        'authenticated_session_transport_contract_mismatch',
        'live authenticated transport differs from its durable checkpoint',
      );
    }
    const requestStartedAtMs = this.now();
    if (requestStartedAtMs >= parent.expiresAtMs
      || requestStartedAtMs >= warm.idleExpiresAtMs) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_expired',
        'authenticated session expired before checkpointed acquisition',
      );
    }
    return { parent, durableBefore, transportCapability };
  }

  async #assertLiveWarmCheckpointRelease({
    state,
    warm,
    mediated,
    checkpoint,
    durableBefore,
  }) {
    const durable = (await this.#assertWarmOwnerFence(state, warm, mediated));
    const current = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
    const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(state.flowId);
    const durableEvent = durable.events.at(-1);
    const beforeEvent = durableBefore.events.at(-1);
    if (!exactCheckpointIdentity(current, checkpoint)
      || !exactCheckpointIdentity(latest, checkpoint)
      || current.phase !== 'active'
      || current.capsule === null
      || current.sealedOwnerGeneration !== this.ownerGeneration
      || latest.phase !== 'active'
      || latest.capsule === null
      || latest.sealedOwnerGeneration !== this.ownerGeneration
      || canonicalJson(latest) !== canonicalJson(current)
      || canonicalJson(durable.publicState) !== canonicalJson(durableBefore.publicState)
      || canonicalJson(durableEvent) !== canonicalJson(beforeEvent)
      || !sameCheckpointHighWater(
        this.#localCheckpointHighWater(state.flowId),
        checkpointHighWater(checkpoint),
      )) {
      throw new ColdFlowError(
        'authenticated_session_owner_fence_lost',
        'authenticated session changed before protected response release',
      );
    }
    return durable;
  }

  async #recordLiveWarmCheckpointFromCookieJar({
    state,
    warm,
    mediated,
    parent,
    durableBefore,
    transportCapability,
    cookieJar,
  }) {
    const capturedAtMs = this.now();
    if (capturedAtMs >= parent.expiresAtMs
      || capturedAtMs >= warm.idleExpiresAtMs) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_expired',
        'authenticated session expired before response-bound checkpoint capture',
      );
    }
    const context = {
      ...checkpointContext(parent),
      checkpointEpoch: parent.checkpointEpoch + 1,
      previousCheckpointSha256: parent.capsuleSha256,
    };
    let projected = null;
    let recorded = null;
    try {
      projected = projectAuthenticatedSessionCookieCheckpoint(cookieJar, {
        sourceAllowedOrigins: [...mediated.session.allowedOrigins].sort(),
        targetAllowedOrigins: [mediated.origin],
        allowLoopbackHttp: mediated.session.allowLoopbackHttp,
        capturedAtMs,
        capsuleExpiresAtMs: parent.expiresAtMs,
      });
      const transportState = {
        schema: AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA,
        transportKind: transportCapability.transportKind,
        sessionRef: mediated.sessionRef,
        targetOrigin: mediated.origin,
        entryUrl: warm.entryUrl,
        allowedOrigins: [mediated.origin],
        allowLoopbackHttp: mediated.session.allowLoopbackHttp,
        accountBinding: mediated.accountBinding,
        presencePlan: warm.presencePlan,
        sessionWitness: warm.sessionWitness,
        cookieJar: projected,
      };
      const capsule = sealAuthenticatedSessionTransportCapsule({
        context,
        state: transportState,
        keyring: this.checkpointKeyring,
        nowMs: capturedAtMs,
      });
      const intendedCapsuleSha256 = authenticatedSessionTransportCapsuleSha256(capsule);
      try {
        recorded = (await this.#mutateAuthenticatedSessionAuthority(state.flowId, () =>
          this.journal.recordAuthenticatedSessionCheckpoint({
          capsule,
          expectedOwnerGeneration: this.ownerGeneration,
          capturedAtMs,
          nowMs: this.now(),
          }))).checkpoint;
      } catch (recordError) {
        if (this.#isAsyncAuthorityReconciliationError(recordError)) throw recordError;
        const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(state.flowId);
        if (latest?.phase === 'active'
          && latest.checkpointEpoch === context.checkpointEpoch
          && latest.capsuleSha256 === intendedCapsuleSha256
          && latest.previousCheckpointSha256 === parent.capsuleSha256
          && latest.sealedOwnerGeneration === this.ownerGeneration
          && latest.capturedAtMs === capturedAtMs
          && latest.capsule !== null) {
          recorded = latest;
        } else {
          throw recordError;
        }
      }
      this.#authenticateDurableCheckpoint(recorded);
      (await this.#reconcileCheckpointHighWater(state.flowId, recorded, {
        permitDatabaseAhead: true,
      }));
      const exactParent = this.journal.readAuthenticatedSessionCheckpoint(
        state.flowId,
        parent.checkpointEpoch,
      );
      const exactCurrent = this.journal.readCurrentAuthenticatedSessionCheckpoint(
        state.flowId,
      );
      const exactLatest = this.journal.readLatestAuthenticatedSessionCheckpoint(state.flowId);
      const exactFlow = this.journal.readAuthFlow(state.flowId);
      if (!exactCheckpointIdentity(exactParent, parent)
        || exactParent.phase !== 'superseded'
        || exactParent.capsule !== null
        || !exactCheckpointIdentity(exactCurrent, recorded)
        || !exactCheckpointIdentity(exactLatest, recorded)
        || exactCurrent.phase !== 'active'
        || exactCurrent.capsule === null
        || exactCurrent.previousCheckpointSha256 !== parent.capsuleSha256
        || exactCurrent.sealedOwnerGeneration !== this.ownerGeneration
        || exactFlow?.phase !== 'authenticated_warm'
        || exactFlow.ownerGeneration !== this.ownerGeneration
        || canonicalJson(exactFlow.publicState) !== canonicalJson(durableBefore.publicState)
        || !sameCheckpointHighWater(
          this.#localCheckpointHighWater(state.flowId),
          checkpointHighWater(recorded),
        )) {
        throw new ColdFlowError(
          'authenticated_session_checkpoint_reconciliation_mismatch',
          'live authenticated-session checkpoint changed before response release',
        );
      }
      const settlementNowMs = this.now();
      warm.checkpointEpoch = recorded.checkpointEpoch;
      warm.checkpointSha256 = recorded.capsuleSha256;
      if (settlementNowMs >= parent.expiresAtMs
        || settlementNowMs >= warm.idleExpiresAtMs) {
        (await this.#settleCheckpointedWarmTerminal(state, warm, {
          authPhase: 'expired',
          reasonCode: settlementNowMs >= parent.expiresAtMs
            ? 'authenticated_session_absolute_expired'
            : 'authenticated_session_idle_expired',
        }));
        throw new ColdFlowError(
          'authenticated_session_checkpoint_expired',
          'authenticated session expired before checkpointed response release',
        );
      }
      return recorded;
    } finally {
      eraseProjectedCookieCheckpoint(projected);
    }
  }

  #checkpointOwnerCapability(mediated) {
    let capability = this.#checkpointOwnerCapabilities.get(mediated);
    if (!capability) {
      capability = claimAuthenticatedSessionResponseCheckpointOwner(mediated);
      this.#checkpointOwnerCapabilities.set(mediated, capability);
    }
    return capability;
  }

  #installCheckpointDispatcher(mediated, begin) {
    const existing = this.#checkpointResponseDispatches.get(mediated);
    if (existing) {
      // Only this private owner can promote its completed restore invocation
      // into live mode. No browser/controller receives the dispatch cell.
      existing.begin = begin;
      return;
    }
    const dispatch = { begin };
    installAuthenticatedSessionResponseCheckpointHandler(this.#checkpointOwnerCapability(mediated), {
      mode: 'awaited-response-checkpoint-v1',
      begin: (...args) => dispatch.begin(...args),
    });
    this.#checkpointResponseDispatches.set(mediated, dispatch);
  }

  async #rotateWarmCheckpointForPreservedClose(state, warm, mediated) {
    const preflight = (await this.#liveWarmCheckpointPreflight(state, warm, mediated));
    const checkpoint = await captureAuthenticatedSessionCookieCheckpointAsync(
      this.#checkpointOwnerCapability(mediated),
      async cookieJar => (await this.#recordLiveWarmCheckpointFromCookieJar({
        state,
        warm,
        mediated,
        ...preflight,
        cookieJar,
      })));
    // The private transport verifies its held capture. The outer continuation
    // independently rechecks durable ownership after the final promise hop.
    (await this.#assertLiveWarmCheckpointRelease({ state, warm, mediated, checkpoint,
      durableBefore: preflight.durableBefore }));
    this.#assertLocalWarmOwnerFence(state, warm, mediated);
    if (mediated.closed || mediated.provider.closed) {
      throw new ColdFlowError('authenticated_session_owner_fence_lost',
        'authenticated transport closed before preserved checkpoint release');
    }
    const releaseNowMs = this.now();
    if (releaseNowMs >= Math.min(warm.idleExpiresAtMs, warm.absoluteExpiresAtMs)) {
      (await this.#settleCheckpointedWarmTerminal(state, warm, {
        authPhase: 'expired',
        reasonCode: releaseNowMs >= warm.absoluteExpiresAtMs
          ? 'authenticated_session_absolute_expired' : 'authenticated_session_idle_expired',
      }));
      throw new ColdFlowError('authenticated_session_checkpoint_expired',
        'authenticated session expired before preserved checkpoint release');
    }
    return checkpoint;
  }

  async #settleWarmCheckpointPreservationFailure(state, warm, parent) {
    let latest = null;
    let current = null;
    let highWater = null;
    try {
      highWater = await this.#readCheckpointHighWater(state.flowId);
      latest = this.journal.readLatestAuthenticatedSessionCheckpoint(state.flowId);
      current = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
    } catch (error) {
      if (this.#isAsyncAuthorityReconciliationError(error)) throw error;
      return false;
    }
    const adjacentCommitted = latest?.checkpointEpoch === parent.checkpointEpoch + 1
      && latest.previousCheckpointSha256 === parent.capsuleSha256
      && latest.sessionGeneration === parent.sessionGeneration
      && latest.capsule !== null;
    if (adjacentCommitted) {
      try {
        (await this.#reconcileDurableCheckpoint(latest));
      } catch (error) {
        if (this.#isAsyncAuthorityReconciliationError(error)) throw error;
      }
      return false;
    }
    if (!exactCheckpointIdentity(current, parent)
      || current.phase !== 'active'
      || !exactCheckpointIdentity(latest, parent)
      || !sameCheckpointHighWater(highWater, checkpointHighWater(parent))) {
      return false;
    }
    const nowMs = this.now();
    const expired = nowMs >= parent.expiresAtMs || nowMs >= warm.idleExpiresAtMs;
    (await this.#settleCheckpointedWarmTerminal(state, warm, {
      authPhase: expired ? 'expired' : 'reauth_required',
      reasonCode: expired
        ? nowMs >= parent.expiresAtMs
          ? 'authenticated_session_absolute_expired'
          : 'authenticated_session_idle_expired'
        : 'authenticated_session_checkpoint_preservation_failed',
    }));
    return true;
  }

  #scheduleMediatedCleanup(state, mediated) {
    state.cleanupPromise ??= Promise.resolve()
      .then(() => mediated.close())
      .then(
        () => {
          state.cleanupError = null;
          return null;
        },
        cleanupError => {
          state.cleanupError = cleanupError;
          return cleanupError;
        },
      );
    return state.cleanupPromise;
  }

  #detachLiveWarmCheckpointOwner(state, warm, mediated, error, { quarantine }) {
    clearTimeout(warm?.timer);
    clearTimeout(warm?.presenceTimer);
    if (quarantine) this.#quarantineCheckpointFailure(state, error);
    if (state.mediated === mediated) state.mediated = null;
    if (state.warm === warm) state.warm = null;
    this.#scheduleMediatedCleanup(state, mediated);
  }

  async #isExactLiveWarmCheckpointTerminal(state, warm) {
    try {
      await this.#readCheckpointHighWater(state.flowId);
      const durable = this.journal.readAuthFlow(state.flowId);
      if (!new Set(['expired', 'reauth_required', 'session_closed']).has(durable?.phase)
        || durable.ownerGeneration !== this.ownerGeneration) return false;
      const terminalEvent = durable.events.at(-1);
      const checkpoint = this.journal.readAuthenticatedSessionCheckpoint(
        state.flowId,
        warm.checkpointEpoch,
      );
      const expectedCheckpointPhase = durable.phase === 'expired' ? 'expired' : 'revoked';
      return terminalEvent?.phase === durable.phase
        && canonicalJson(terminalEvent.detail) === canonicalJson(durable.publicState)
        && checkpoint?.flowId === state.flowId
        && checkpoint.checkpointEpoch === warm.checkpointEpoch
        && checkpoint.capsuleSha256 === warm.checkpointSha256
        && checkpoint.sessionGeneration === state.sessionGeneration
        && checkpoint.phase === expectedCheckpointPhase
        && checkpoint.capsule === null
        && this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId) === null
        && sameCheckpointHighWater(
          this.#localCheckpointHighWater(state.flowId),
          checkpointHighWater(checkpoint),
        );
    } catch {
      return false;
    }
  }

  async #failLiveWarmCheckpointOwner({
    state,
    warm,
    mediated,
    parent,
    error,
    terminalizeExactParent,
  }) {
    let failure = error;
    let exactlyTerminal = false;
    if (!this.#isAsyncAuthorityReconciliationError(failure) && terminalizeExactParent && parent) {
      try {
        exactlyTerminal = (await this.#settleWarmCheckpointPreservationFailure(
          state,
          warm,
          parent,
        ));
      } catch (settlementError) {
        failure = settlementError;
      }
    }
    if (!this.#isAsyncAuthorityReconciliationError(failure)) {
      exactlyTerminal ||= (await this.#isExactLiveWarmCheckpointTerminal(state, warm));
    }
    this.#detachLiveWarmCheckpointOwner(state, warm, mediated, failure, {
      quarantine: !exactlyTerminal,
    });
    return failure;
  }

  async #installLiveWarmResponseCheckpointHandler(state, warm, mediated) {
    try {
      this.#installCheckpointDispatcher(mediated, async () => {
        let preflight;
        try {
          preflight = (await this.#liveWarmCheckpointPreflight(state, warm, mediated));
          this.#assertLocalWarmOwnerFence(state, warm, mediated);
        } catch (error) {
          let parent = null;
          try {
            parent = this.journal.readAuthenticatedSessionCheckpoint(
              state.flowId,
              warm.checkpointEpoch,
            );
          } catch {}
          throw (await this.#failLiveWarmCheckpointOwner({
            state,
            warm,
            mediated,
            parent,
            error,
            terminalizeExactParent:
              error?.code === 'authenticated_session_checkpoint_expired',
          }));
        }
        let failed = false;
        let responseCheckpoint = preflight.parent;
        const failClosed = async error => {
          if (failed) return;
          failed = true;
          const failure = (await this.#failLiveWarmCheckpointOwner({
            state,
            warm,
            mediated,
            parent: preflight.parent,
            error,
            terminalizeExactParent: true,
          }));
          if (failure !== error) throw failure;
        };
        return {
          responseCheckpoint: async (cookieJar, detail) => {
            try {
              if (detail?.schema
                  === 'apc-authenticated-session-response-checkpoint-detail.v1'
                && detail.cookieMutationCount === 0) {
                const exactFlow = (await this.#assertWarmOwnerFence(state, warm, mediated));
                const exactParent = this.journal
                  .readCurrentAuthenticatedSessionCheckpoint(state.flowId);
                if (!exactCheckpointIdentity(exactParent, preflight.parent)
                  || canonicalJson(exactFlow.publicState)
                    !== canonicalJson(preflight.durableBefore.publicState)) {
                  throw new ColdFlowError(
                    'authenticated_session_owner_fence_lost',
                    'authenticated session changed before an unchanged response released',
                  );
                }
                const responseNowMs = this.now();
                if (responseNowMs >= preflight.parent.expiresAtMs
                  || responseNowMs >= warm.idleExpiresAtMs) {
                  (await this.#settleCheckpointedWarmTerminal(state, warm, {
                    authPhase: 'expired',
                    reasonCode: responseNowMs >= preflight.parent.expiresAtMs
                      ? 'authenticated_session_absolute_expired'
                      : 'authenticated_session_idle_expired',
                  }));
                  throw new ColdFlowError(
                    'authenticated_session_checkpoint_expired',
                    'authenticated session expired before unchanged response release',
                  );
                }
                return exactParent;
              }
              responseCheckpoint = (await this.#recordLiveWarmCheckpointFromCookieJar({
                state,
                warm,
                mediated,
                ...preflight,
                cookieJar,
              }));
              return responseCheckpoint;
            } catch (error) {
              (await failClosed(error));
              throw error;
            }
          },
          responseRelease: async () => {
            try {
              (await this.#assertLiveWarmCheckpointRelease({
                state,
                warm,
                mediated,
                checkpoint: responseCheckpoint,
                durableBefore: preflight.durableBefore,
              }));
              this.#assertLocalWarmOwnerFence(state, warm, mediated);
              const releaseNowMs = this.now();
              if (releaseNowMs >= warm.absoluteExpiresAtMs
                || releaseNowMs >= warm.idleExpiresAtMs) {
                (await this.#settleCheckpointedWarmTerminal(state, warm, {
                  authPhase: 'expired',
                  reasonCode: releaseNowMs >= warm.absoluteExpiresAtMs
                    ? 'authenticated_session_absolute_expired'
                    : 'authenticated_session_idle_expired',
                }));
                throw new ColdFlowError(
                  'authenticated_session_checkpoint_expired',
                  'authenticated session expired before protected response release',
                );
              }
              return true;
            } catch (error) {
              (await failClosed(error));
              throw error;
            }
          },
          failClosed,
        };
      });
    } catch (error) {
      let parent = null;
      try {
        parent = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
      } catch {}
      throw (await this.#failLiveWarmCheckpointOwner({
        state,
        warm,
        mediated,
        parent,
        error,
        terminalizeExactParent: true,
      }));
    }
  }

  #restoredWarmState({ opened, checkpoint, durablePublicState, nowMs }) {
    return {
      entryUrl: opened.entryUrl,
      fallbackEntryUrl: null,
      presenceUrl: opened.presencePlan.url,
      presencePlan: opened.presencePlan,
      authenticationOrigins: new Set(opened.presencePlan.authenticationOrigins),
      sessionWitness: opened.sessionWitness,
      sessionGeneration: checkpoint.sessionGeneration,
      authenticatedAtMs: durablePublicState.authenticatedAtMs,
      lastUsedAtMs: nowMs,
      absoluteExpiresAtMs: checkpoint.expiresAtMs,
      idleExpiresAtMs: durablePublicState.idleExpiresAtMs,
      operationInProgress: false,
      operationStartPending: false,
      timer: null,
      presenceTimer: null,
      presenceInProgress: false,
      presencePromise: null,
      lastPresenceAttemptAtMs: nowMs,
      lastPresenceSuccessAtMs: nowMs,
      lastPresenceAuthenticationVerified: true,
      consecutivePresenceFailures: 0,
      checkpointEpoch: checkpoint.checkpointEpoch,
      checkpointSha256: checkpoint.capsuleSha256,
      readbackOnly: checkpoint.readbackOnly === true,
    };
  }

  async #expireDiscoveredAuthenticatedSession({ checkpoint, stagedSuccessor }, nowMs) {
    const custodyHead = stagedSuccessor ?? checkpoint;
    (await this.#reconcileDurableCheckpoint(custodyHead));
    const durableBefore = this.journal.readAuthFlow(checkpoint.flowId);
    const expectedOwnerGeneration = checkpoint.phase === 'restore_claimed'
      ? checkpoint.claimOwnerGeneration : checkpoint.sealedOwnerGeneration;
    if (durableBefore?.phase !== 'authenticated_warm'
      || durableBefore.ownerGeneration !== expectedOwnerGeneration) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_owner_lost',
        'expired authenticated session changed before cleanup',
      );
    }
    const expectedPublicState = {
      ...durableBefore.publicState,
      status: 'expired',
      reusable: false,
      restoreStatus: 'expired',
      readbackOnly: checkpoint.readbackOnly,
      checkpointEpoch: checkpoint.checkpointEpoch,
      checkpointSha256: checkpoint.capsuleSha256,
      reasonCode: 'authenticated_session_absolute_expired',
      dispatched: false,
    };
    let settlementError = null;
    try {
      (await this.#mutateAuthenticatedSessionAuthority(checkpoint.flowId, () =>
        this.journal.expireAuthenticatedSessionCheckpoint({
          flowId: checkpoint.flowId,
          checkpointEpoch: checkpoint.checkpointEpoch,
          capsuleSha256: checkpoint.capsuleSha256,
          expectedOwnerGeneration,
          reasonCode: 'authenticated_session_absolute_expired',
          nowMs,
        })));
    } catch (error) {
      settlementError = error;
    }
    if (this.#isPostMutationAuthorityReconciliationError(settlementError)
      || this.#isAsyncAuthorityReconciliationError(settlementError)) {
      throw settlementError;
    }
    const flow = this.journal.readAuthFlow(checkpoint.flowId);
    const erased = this.journal.readAuthenticatedSessionCheckpoint(
      checkpoint.flowId,
      checkpoint.checkpointEpoch,
    );
    const erasedStaged = stagedSuccessor
      ? this.journal.readAuthenticatedSessionCheckpoint(
        stagedSuccessor.flowId,
        stagedSuccessor.checkpointEpoch,
      ) : null;
    const terminalEvent = flow?.events.at(-1);
    const exactlyExpired = flow?.phase === 'expired'
      && flow.ownerGeneration === expectedOwnerGeneration
      && canonicalJson(flow.publicState) === canonicalJson(expectedPublicState)
      && terminalEvent?.phase === 'expired'
      && canonicalJson(terminalEvent.detail) === canonicalJson(expectedPublicState)
      && exactCheckpointIdentity(erased, checkpoint)
      && erased.phase === 'expired'
      && erased.capsule === null
      && (!stagedSuccessor
        || exactCheckpointIdentity(erasedStaged, stagedSuccessor)
          && erasedStaged.phase === 'expired' && erasedStaged.capsule === null)
      && this.journal.readCurrentAuthenticatedSessionCheckpoint(checkpoint.flowId) === null
      && sameCheckpointHighWater(
        this.#localCheckpointHighWater(checkpoint.flowId),
        checkpointHighWater(custodyHead),
      );
    if (!exactlyExpired) {
      if (settlementError) throw settlementError;
      throw new ColdFlowError(
        'authenticated_session_checkpoint_terminal_race',
        'expired authenticated session cleanup was not durably proven',
      );
    }
  }

  async #settleClaimedRestoreTerminal({
    parent,
    staged = null,
    claimToken,
    authPhase,
    reasonCode,
    nowMs,
  }) {
    const durableBefore = this.journal.readAuthFlow(parent.flowId);
    if (durableBefore?.phase !== 'authenticated_warm'
      || durableBefore.ownerGeneration !== this.ownerGeneration) {
      throw new ColdFlowError(
        'authenticated_session_restore_claim_mismatch',
        'restore owner changed before terminal settlement',
      );
    }
    const terminalCheckpointPhase = authPhase === 'expired' ? 'expired' : 'revoked';
    const expectedPublicState = {
      ...durableBefore.publicState,
      status: authPhase,
      reusable: false,
      restoreStatus: terminalCheckpointPhase,
      readbackOnly: parent.readbackOnly,
      checkpointEpoch: parent.checkpointEpoch,
      checkpointSha256: parent.capsuleSha256,
      reasonCode,
      dispatched: false,
    };
    let settlementError = null;
    const options = {
      flowId: parent.flowId,
      checkpointEpoch: parent.checkpointEpoch,
      capsuleSha256: parent.capsuleSha256,
      expectedOwnerGeneration: this.ownerGeneration,
      claimToken,
      restoreFence: parent.restoreFence,
      reasonCode,
      nowMs,
    };
    try {
      if (authPhase === 'expired') {
        (await this.#mutateAuthenticatedSessionAuthority(parent.flowId, () =>
          this.journal.expireAuthenticatedSessionCheckpoint(options)));
      } else {
        (await this.#mutateAuthenticatedSessionAuthority(parent.flowId, () =>
          this.journal.revokeAuthenticatedSessionCheckpoint({ ...options, authPhase })));
      }
    } catch (error) {
      settlementError = error;
    }
    if (this.#isPostMutationAuthorityReconciliationError(settlementError)
      || this.#isAsyncAuthorityReconciliationError(settlementError)) {
      throw settlementError;
    }
    const durable = this.journal.readAuthFlow(parent.flowId);
    const erasedParent = this.journal.readAuthenticatedSessionCheckpoint(
      parent.flowId,
      parent.checkpointEpoch,
    );
    const erasedStaged = staged ? this.journal.readAuthenticatedSessionCheckpoint(
      staged.flowId,
      staged.checkpointEpoch,
    ) : null;
    const terminalEvent = durable?.events.at(-1);
    const custodyHead = staged ?? parent;
    const exactlySettled = durable?.phase === authPhase
      && durable.ownerGeneration === this.ownerGeneration
      && canonicalJson(durable.publicState) === canonicalJson(expectedPublicState)
      && terminalEvent?.phase === authPhase
      && canonicalJson(terminalEvent.detail) === canonicalJson(expectedPublicState)
      && exactCheckpointIdentity(erasedParent, parent)
      && erasedParent.phase === terminalCheckpointPhase
      && erasedParent.capsule === null
      && (!staged
        || exactCheckpointIdentity(erasedStaged, staged)
          && erasedStaged.phase === terminalCheckpointPhase
          && erasedStaged.capsule === null)
      && this.journal.readCurrentAuthenticatedSessionCheckpoint(parent.flowId) === null
      && sameCheckpointHighWater(
        this.#localCheckpointHighWater(parent.flowId),
        checkpointHighWater(custodyHead),
      );
    if (!exactlySettled) {
      if (settlementError) throw settlementError;
      throw new ColdFlowError(
        'authenticated_session_checkpoint_terminal_race',
        'claimed authenticated-session terminal settlement was not durably proven',
      );
    }
    return durable.publicState;
  }

  async #restoreAuthenticatedSessionCandidate(candidate, nowMs) {
    const claim = (await this.#claimAuthenticatedSessionRestore(candidate, nowMs));
    const parent = claim.checkpoint;
    const claimedFlow = this.journal.readAuthFlow(parent.flowId);
    const claimedPublicState = claimedFlow?.publicState;
    if (claimedFlow?.phase !== 'authenticated_warm'
      || claimedFlow.ownerGeneration !== this.ownerGeneration
      || claimedPublicState?.sessionGeneration !== parent.sessionGeneration
      || claimedPublicState?.absoluteExpiresAtMs !== parent.expiresAtMs
      || !Number.isSafeInteger(claimedPublicState.authenticatedAtMs)
      || !Number.isSafeInteger(claimedPublicState.idleExpiresAtMs)
      || claimedPublicState.authenticatedAtMs > claimedPublicState.idleExpiresAtMs
      || claimedPublicState.idleExpiresAtMs > parent.expiresAtMs) {
      throw new ColdFlowError(
        'authenticated_session_restore_state_invalid',
        'authenticated session durable expiry state is invalid or detached',
      );
    }
    if (nowMs >= claimedPublicState.idleExpiresAtMs) {
      (await this.#settleClaimedRestoreTerminal({
        parent,
        claimToken: claim.claimToken,
        authPhase: 'expired',
        reasonCode: 'authenticated_session_idle_expired',
        nowMs,
      }));
      return {
        adopted: false,
        terminal: true,
        expired: true,
        flowId: parent.flowId,
      };
    }
    let opened = null;
    let restoredJar = null;
    let rawSession = null;
    let mediated = null;
    let response = null;
    let installed = false;
    try {
      opened = openAuthenticatedSessionTransportCapsule({
        capsule: parent.capsule,
        keyring: this.checkpointKeyring,
        expectedContext: checkpointContext(parent),
        nowMs,
      });
      const target = new URL(opened.targetOrigin);
      if (opened.allowLoopbackHttp !== true || target.protocol !== 'http:'
        || !['127.0.0.1', '[::1]'].includes(target.hostname)
        || opened.allowedOrigins.length !== 1
        || opened.allowedOrigins[0] !== opened.targetOrigin
        || opened.presencePlan.method !== 'GET'
        || new URL(opened.presencePlan.url).origin !== opened.targetOrigin) {
        throw new ColdFlowError(
          'authenticated_session_checkpoint_real_origin_disabled',
          'authenticated session restore remains limited to one numeric-loopback authority',
        );
      }
      restoredJar = restoreAuthenticatedSessionCookieCheckpoint(opened.cookieJar, {
        allowedOrigins: [opened.targetOrigin],
        allowLoopbackHttp: opened.allowLoopbackHttp,
        capturedAtMs: parent.capturedAtMs,
        restoreStartedAtMs: nowMs,
        capsuleExpiresAtMs: parent.expiresAtMs,
      });
      rawSession = new RendererlessHttpSession({
        allowedOrigins: [opened.targetOrigin],
        allowLoopbackHttp: opened.allowLoopbackHttp,
        cookieJar: restoredJar,
      });
      restoredJar = null;
      eraseProjectedCookieCheckpoint(opened.cookieJar);
      mediated = new AuthenticatedMediatedSession({
        session: rawSession,
        sessionRef: opened.sessionRef,
        targetOrigin: opened.targetOrigin,
        finalUrl: opened.entryUrl,
      }, {
        accountBinding: opened.accountBinding,
        applicationSecurityKeySource: this.engine.signer,
      });
      rawSession = null;
      const transportCapability = requireAuthenticatedSessionTransport(mediated, {
        expectedCapabilityDigest: parent.transportCapabilityDigest,
      });
      if (transportCapability.transportKind !== parent.transportKind
        || transportCapability.transportProfileDigest !== parent.transportProfileDigest) {
        throw new ColdFlowError(
          'authenticated_session_transport_contract_mismatch',
          'restored transport contract differs from its sealed checkpoint',
        );
      }
      const probeHighWater = await this.#readCheckpointHighWater(parent.flowId);
      const probeNowMs = this.now();
      const probeParent = this.journal.readCurrentAuthenticatedSessionCheckpoint(
        parent.flowId,
      );
      const probeFlow = this.journal.readAuthFlow(parent.flowId);
      const exactProbeAuthority = exactCheckpointIdentity(probeParent, parent)
        && probeParent.phase === 'restore_claimed'
        && probeParent.capsule !== null
        && probeParent.claimOwnerGeneration === this.ownerGeneration
        && probeParent.restoreFence === parent.restoreFence
        && probeFlow?.phase === 'authenticated_warm'
        && probeFlow.ownerGeneration === this.ownerGeneration
        && canonicalJson(probeFlow.publicState) === canonicalJson(claimedPublicState)
        && sameCheckpointHighWater(
          probeHighWater,
          checkpointHighWater(parent),
        );
      if (exactProbeAuthority && probeNowMs >= parent.expiresAtMs) {
        (await this.#expireDiscoveredAuthenticatedSession({
          checkpoint: probeParent,
          stagedSuccessor: null,
        }, probeNowMs));
        return {
          adopted: false,
          terminal: true,
          expired: true,
          flowId: parent.flowId,
        };
      }
      const liveProbeClaim = exactProbeAuthority
        && Number.isSafeInteger(probeParent.claimLeaseExpiresMs)
        && probeParent.claimLeaseExpiresMs > probeNowMs;
      if (liveProbeClaim && probeNowMs >= claimedPublicState.idleExpiresAtMs) {
        (await this.#settleClaimedRestoreTerminal({
          parent: probeParent,
          claimToken: claim.claimToken,
          authPhase: 'expired',
          reasonCode: 'authenticated_session_idle_expired',
          nowMs: probeNowMs,
        }));
        return {
          adopted: false,
          terminal: true,
          expired: true,
          flowId: parent.flowId,
        };
      }
      if (!liveProbeClaim
        || probeNowMs >= parent.expiresAtMs
        || probeNowMs >= claimedPublicState.idleExpiresAtMs) {
        throw new ColdFlowError(
          'authenticated_session_restore_claim_mismatch',
          'authenticated session restore authority expired before protected probing',
        );
      }
      let staged = null;
      const assertLocalRestore = () => {
        const currentParent = this.journal.readCurrentAuthenticatedSessionCheckpoint(parent.flowId);
        const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(parent.flowId);
        const currentFlow = this.journal.readAuthFlow(parent.flowId);
        const nowMs = this.now();
        if (this.closing || mediated.closed || mediated.provider.closed
          || !exactCheckpointIdentity(currentParent, parent)
          || currentParent.phase !== 'restore_claimed'
          || currentParent.claimOwnerGeneration !== this.ownerGeneration
          || currentParent.restoreFence !== parent.restoreFence
          || currentParent.claimLeaseExpiresMs <= nowMs
          || nowMs >= Math.min(parent.expiresAtMs, claimedPublicState.idleExpiresAtMs)
          || currentFlow?.ownerGeneration !== this.ownerGeneration
          || currentFlow.phase !== 'authenticated_warm'
          || canonicalJson(currentFlow.publicState) !== canonicalJson(claimedPublicState)
          || !exactCheckpointIdentity(latest, staged ?? parent)
          || latest.phase !== (staged ? 'restore_staged' : 'restore_claimed')
          || staged && (latest.parentRestoreFence !== parent.restoreFence
            || latest.claimOwnerGeneration !== this.ownerGeneration)
          || !sameCheckpointHighWater(this.checkpointKeyring.readHighWater(parent.flowId),
            checkpointHighWater(staged ?? parent))
          || this.authenticatedSessionAuthorityDriver !== null
            && this.journal.readPendingAuthenticatedSessionAuthorityExternalization(parent.flowId) !== null) {
          throw new ColdFlowError('authenticated_session_restore_claim_mismatch',
            'restore response no longer holds its exact unexpired owner, claim and checkpoint');
        }
      };
      this.#installCheckpointDispatcher(mediated, async () => {
        await this.#readCheckpointHighWater(parent.flowId);
        assertLocalRestore();
        return {
          responseCheckpoint: async cookieJar => {
            assertLocalRestore();
            staged = await this.#stageRestoredAuthenticatedSessionResponse({
              parent, claimToken: claim.claimToken, mediated, opened, cookieJar,
            });
            assertLocalRestore();
          },
          responseRelease: async () => {
            await this.#readCheckpointHighWater(parent.flowId);
            assertLocalRestore();
          },
          // The provider owns failure erasure and close after releasing its
          // held invocation. Awaiting its close here would deadlock that hold.
          failClosed: async () => {},
        };
      });
      const acquired = await mediated.acquire({
        requestId: randomUUID(), sessionRef: mediated.sessionRef,
        method: 'GET', url: opened.presencePlan.url,
        purpose: 'application-presence',
        budget: { decodedBytes: opened.presencePlan.maximumDecodedBytes },
      });
      response = { ...acquired, url: acquired.finalUrl, responseHeaders: acquired.headers,
        location: acquired.redirect, contentType: acquired.headers?.['content-type'] ?? null };
      assertLocalRestore();
      if (!staged) {
        throw new ColdFlowError(
          'authenticated_session_restore_stage_missing',
          'protected restore response did not produce a staged checkpoint',
        );
      }
      const evaluationResponse = {
        status: response.status,
        finalUrl: response.url,
        contentType: response.contentType,
        headers: response.responseHeaders,
        redirect: response.location,
        body: response.body,
        compressedBytes: response.compressedBytes,
        decodedBytes: response.decodedBytes,
        bodySha256: response.bodySha256,
      };
      const evaluation = evaluateAuthenticatedSessionPresence({
        plan: opened.presencePlan,
        response: evaluationResponse,
      });
      if (evaluation.status === 'reauth_required') {
        (await this.#settleClaimedRestoreTerminal({
          parent,
          staged,
          claimToken: claim.claimToken,
          authPhase: 'reauth_required',
          reasonCode: evaluation.reasonCode,
          nowMs: this.now(),
        }));
        return {
          adopted: false,
          terminal: true,
          expired: false,
          flowId: parent.flowId,
        };
      }
      if (evaluation.status !== 'verified'
        || evaluation.authenticationStateVerified !== true) {
        throw new ColdFlowError(
          evaluation.reasonCode ?? 'authenticated_session_presence_unverified',
          'restored transport did not prove authenticated application presence',
        );
      }
      const presenceEvidenceSha256 = sha256(canonicalJson({
        schema: 'apc-authenticated-session-restore-presence-evidence.v1',
        flowId: parent.flowId,
        sessionGeneration: parent.sessionGeneration,
        parentCheckpointEpoch: parent.checkpointEpoch,
        parentCapsuleSha256: parent.capsuleSha256,
        stagedCheckpointEpoch: staged.checkpointEpoch,
        stagedCapsuleSha256: staged.capsuleSha256,
        restoreFence: parent.restoreFence,
        presencePlanDigest: opened.presencePlan.planDigest,
        response: {
          status: response.status,
          finalUrl: response.url,
          redirect: response.location,
          bodySha256: response.bodySha256,
          decodedBytes: response.decodedBytes,
        },
        evaluation,
      }));
      const adoptionNowMs = this.now();
      if (adoptionNowMs >= claimedPublicState.idleExpiresAtMs) {
        (await this.#settleClaimedRestoreTerminal({
          parent,
          staged,
          claimToken: claim.claimToken,
          authPhase: 'expired',
          reasonCode: 'authenticated_session_idle_expired',
          nowMs: adoptionNowMs,
        }));
        return {
          adopted: false,
          terminal: true,
          expired: true,
          flowId: parent.flowId,
        };
      }
      let adopted = null;
      let adoptionError = null;
      try {
        adopted = (await this.#mutateAuthenticatedSessionAuthority(parent.flowId, () =>
          this.journal.adoptAuthenticatedSessionRestore({
            flowId: parent.flowId,
            parentCheckpointEpoch: parent.checkpointEpoch,
            parentCapsuleSha256: parent.capsuleSha256,
            stagedCheckpointEpoch: staged.checkpointEpoch,
            stagedCapsuleSha256: staged.capsuleSha256,
            ownerGeneration: this.ownerGeneration,
            claimToken: claim.claimToken,
            restoreFence: parent.restoreFence,
            presenceEvidenceSha256,
            nowMs: this.now(),
          }))).checkpoint;
      } catch (error) {
        adoptionError = error;
        if (this.#isAsyncAuthorityReconciliationError(error)) throw error;
        const current = this.journal.readCurrentAuthenticatedSessionCheckpoint(parent.flowId);
        const flow = this.journal.readAuthFlow(parent.flowId);
        if (exactCheckpointIdentity(current, staged)
          && current?.phase === 'active'
          && current.presenceEvidenceSha256 === presenceEvidenceSha256
          && flow?.phase === 'authenticated_warm'
          && flow.ownerGeneration === this.ownerGeneration
          && flow.publicState?.checkpointEpoch === staged.checkpointEpoch
          && flow.publicState?.checkpointSha256 === staged.capsuleSha256) {
          adopted = current;
        } else {
          throw adoptionError;
        }
      }
      await this.#readCheckpointHighWater(parent.flowId);
      const durableFlow = this.journal.readAuthFlow(parent.flowId);
      const durableCheckpoint = this.journal.readCurrentAuthenticatedSessionCheckpoint(
        parent.flowId,
      );
      const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(parent.flowId);
      const publicationNowMs = this.now();
      if (!exactCheckpointIdentity(durableCheckpoint, adopted)
        || !exactCheckpointIdentity(latest, adopted)
        || durableCheckpoint.phase !== 'active'
        || durableCheckpoint.sealedOwnerGeneration !== this.ownerGeneration
        || durableCheckpoint.presenceEvidenceSha256 !== presenceEvidenceSha256
        || durableFlow?.phase !== 'authenticated_warm'
        || durableFlow.ownerGeneration !== this.ownerGeneration
        || durableFlow.publicState?.checkpointEpoch !== adopted.checkpointEpoch
        || durableFlow.publicState?.checkpointSha256 !== adopted.capsuleSha256
        || durableFlow.publicState?.readbackOnly !== adopted.readbackOnly
        || durableFlow.publicState?.reusable !== !adopted.readbackOnly
        || !sameCheckpointHighWater(
          this.#localCheckpointHighWater(parent.flowId),
          checkpointHighWater(adopted),
        )
        || publicationNowMs >= durableFlow.publicState.idleExpiresAtMs
        || publicationNowMs >= adopted.expiresAtMs
        || this.flows.has(parent.flowId)) {
        throw new ColdFlowError(
          'authenticated_session_restore_adoption_mismatch',
          'verified authenticated session changed before owner installation',
        );
      }
      const warm = this.#restoredWarmState({
        opened,
        checkpoint: adopted,
        durablePublicState: durableFlow.publicState,
        nowMs: publicationNowMs,
      });
      const state = {
        flowId: parent.flowId,
        pendingMfa: null,
        waiters: [],
        closed: false,
        jobId: null,
        mediated,
        adapterBinding: null,
        adapterArguments: null,
        adapterIntent: null,
        adapterAdmission: null,
        adapterCapabilitySession: null,
        adapterAdmissionInProgress: false,
        adapterExecution: null,
        adapterActionProjection: null,
        adapterActionCandidate: null,
        adapterContinuation: null,
        adapterExecutionInProgress: false,
        warm,
        warmSessionMode: true,
        sessionGeneration: adopted.sessionGeneration,
        warmOperations: new Map(),
        cleanupPromise: null,
        cleanupError: null,
        run: Promise.resolve(),
      };
      this.flows.set(parent.flowId, state);
      (await this.#installLiveWarmResponseCheckpointHandler(state, warm, mediated));
      try {
        this.#assertLocalWarmOwnerFence(state, warm, mediated);
        if (this.closing || this.now() >= Math.min(warm.idleExpiresAtMs, warm.absoluteExpiresAtMs)) {
          throw new ColdFlowError('authenticated_session_restore_adoption_mismatch',
            'restored owner closed or expired during its final installation return hop');
        }
      } catch (error) {
        this.#detachLiveWarmCheckpointOwner(state, warm, mediated, error, { quarantine: true });
        throw error;
      }
      mediated = null;
      installed = true;
      this.#armWarmExpiry(state);
      this.#armWarmPresence(state);
      return {
        adopted: true,
        terminal: false,
        flowId: parent.flowId,
        readbackOnly: adopted.readbackOnly === true,
        checkpointEpoch: adopted.checkpointEpoch,
      };
    } finally {
      response?.body?.fill(0);
      eraseProjectedCookieCheckpoint(opened?.cookieJar);
      if (restoredJar) {
        try {
          restoredJar.removeAllCookiesSync();
        } catch {}
      }
      if (!installed) {
        await mediated?.close().catch(() => undefined);
        await rawSession?.close().catch(() => undefined);
      }
    }
  }

  async restoreAuthenticatedSessions() {
    (await this.#reconcileAllAuthenticatedSessionAuthority());
    if (this.checkpointKeyring === null) {
      return Object.freeze({
        schema: 'apc-authenticated-session-restore-summary.v1',
        adopted: 0,
        readbackOnly: 0,
        expired: 0,
      });
    }
    const settledFlowIds = new Set();
    let adopted = 0;
    let readbackOnly = 0;
    let expired = 0;
    while (true) {
      const scanNowMs = this.now();
      const expiredCandidates = this.journal.listExpiredAuthenticatedSessionCheckpoints({
        nowMs: scanNowMs,
      }).filter(candidate => !settledFlowIds.has(candidate.checkpoint.flowId));
      for (const candidate of expiredCandidates) {
        (await this.#expireDiscoveredAuthenticatedSession(candidate, scanNowMs));
        settledFlowIds.add(candidate.checkpoint.flowId);
        expired += 1;
      }
      const restorable = this.journal.listRestorableAuthenticatedSessionCheckpoints({
        nowMs: this.now(),
      }).filter(candidate => !settledFlowIds.has(candidate.checkpoint.flowId));
      for (const candidate of restorable) {
        const result = await this.#restoreAuthenticatedSessionCandidate(
          candidate,
          this.now(),
        );
        settledFlowIds.add(candidate.checkpoint.flowId);
        if (result.adopted) {
          adopted += 1;
          if (result.readbackOnly) readbackOnly += 1;
        } else if (result.expired) {
          expired += 1;
        }
      }
      const pending = this.journal.listPendingAuthenticatedSessionRestoreClaims({
        nowMs: this.now(),
      }).filter(candidate => !settledFlowIds.has(candidate.checkpoint.flowId));
      if (pending.length === 0) break;
      const nowMs = this.now();
      const retryAtMs = Math.min(...pending.map(candidate => Math.min(
        candidate.retryAtMs,
        candidate.checkpoint.expiresAtMs,
      )));
      await new Promise(resolve => setTimeout(resolve, Math.max(1, retryAtMs - nowMs)));
    }
    return Object.freeze({
      schema: 'apc-authenticated-session-restore-summary.v1',
      adopted,
      readbackOnly,
      expired,
    });
  }

  async #publishVisibleState(state, phase, value) {
    const quarantinedFailure = phase === 'failed' && state.checkpointQuarantined === true;
    const before = this.journal.readAuthFlow(state.flowId);
    // A local quarantine report carries no usable session authority. It must
    // remain deliverable even when the broker or durable owner cannot be joined.
    if (!quarantinedFailure) await this.#reconcileAuthenticatedSessionAuthority(state.flowId);
    const durable = this.journal.readAuthFlow(state.flowId);
    if (this.flows.get(state.flowId) !== state
      || !quarantinedFailure && (!durable || durable.ownerGeneration !== this.ownerGeneration
        || canonicalJson(durable) !== canonicalJson(before) || durable.phase !== phase)
      || phase === 'authenticated_warm' && (state.closed || this.closing
        || state.checkpointQuarantined === true)) {
      throw new ColdFlowError('auth_flow_transition_race',
        'auth flow changed before visible state publication');
    }
    if (phase === 'mfa_required' && (!state.pendingMfa || state.pendingMfa.used
      || state.pendingMfa.challenge !== value.mfa?.challenge
      || this.now() >= state.pendingMfa.expiresMs)) {
      throw new ColdFlowError('mfa_expired', 'MFA challenge expired before visible publication');
    }
    if (phase === 'authenticated_warm') {
      this.#assertLocalWarmOwnerFence(state, state.warm, state.mediated);
      if (this.now() >= Math.min(state.warm.idleExpiresAtMs, state.warm.absoluteExpiresAtMs)) {
        return await this.#expireWarmSession(state);
      }
    }
    if (VISIBLE_PHASES.has(phase)) {
      for (const resolve of state.waiters.splice(0)) resolve(value);
    }
    if (state.warmSessionMode && WARM_SESSION_TERMINAL_PHASES.has(phase)) {
      const callback = this.onWarmTerminal;
      this.#trackBackground(state, () => callback?.({
        flowId: state.flowId,
        phase,
      }));
    }
    return value;
  }

  #quarantineCheckpointFailure(state, error) {
    state.checkpointQuarantined = true;
    state.checkpointFailure = publicFailure(state.flowId, error);
    return state.checkpointFailure;
  }

  #trackBackground(state, callback) {
    const task = Promise.resolve().then(callback).catch(error => {
      state.backgroundError ??= error;
    });
    this.#background.add(task);
    task.then(() => this.#background.delete(task));
    return task;
  }

  async #drainBackground() {
    while (this.#background.size) await Promise.allSettled([...this.#background]);
  }

  #releaseClosingWaiters(state) {
    const closed = publicState(state.flowId, 'reauth_required', {
      reasonCode: 'auth_session_owner_lost', reusable: false, dispatched: false,
    });
    for (const resolve of state.waiters.splice(0)) resolve(closed);
  }

  #warmCheckpointStatePresent(state, warm = state?.warm) {
    if (!this.checkpointKeyring) return false;
    if (warmHasCheckpointMarker(warm)) return true;
    try {
      return this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId) !== null;
    } catch {
      return true;
    }
  }

  async #assertWarmOwnerFence(state, warm, mediated = state?.mediated) {
    (await this.#reconcileAuthenticatedSessionAuthority(state.flowId));
    return this.#assertLocalWarmOwnerFence(state, warm, mediated);
  }

  // No broker calls or promise boundaries: use this immediately after awaited
  // admission and before a local mutation or the source-owned dispatch port.
  #assertLocalWarmOwnerFence(state, warm, mediated = state?.mediated) {
    const durable = this.journal.readAuthFlow(state.flowId);
    if (state.closed || state.checkpointQuarantined === true
      || state.warm !== warm || !mediated || state.mediated !== mediated
      || mediated.closed
      || durable?.phase !== 'authenticated_warm'
      || durable.ownerGeneration !== this.ownerGeneration
      || durable.publicState?.sessionGeneration !== state.sessionGeneration) {
      throw new ColdFlowError(
        'authenticated_session_owner_fence_lost',
        'authenticated session owner changed after network acquisition',
      );
    }
    if (this.authenticatedSessionAuthorityDriver !== null
      && this.journal.readPendingAuthenticatedSessionAuthorityExternalization(state.flowId) !== null) {
      throw new ColdFlowError('authenticated_session_owner_fence_lost',
        'authenticated session has an unsettled local authority head');
    }
    if (!this.checkpointKeyring) return durable;
    const checkpoint = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
    if (!warmHasCheckpointMarker(warm)) {
      if (checkpoint === null) return durable;
      throw new ColdFlowError(
        'authenticated_session_owner_fence_lost',
        'durable checkpoint authority is detached from its live owner',
      );
    }
    if (!checkpoint || checkpoint.phase !== 'active'
      || checkpoint.checkpointEpoch !== warm.checkpointEpoch
      || checkpoint.capsuleSha256 !== warm.checkpointSha256
      || checkpoint.sessionGeneration !== state.sessionGeneration
      || checkpoint.sealedOwnerGeneration !== this.ownerGeneration
      || !sameCheckpointHighWater(
        this.checkpointKeyring.readHighWater(state.flowId),
        checkpointHighWater(checkpoint),
      )) {
      throw new ColdFlowError(
        'authenticated_session_owner_fence_lost',
        'authenticated session checkpoint changed after network acquisition',
      );
    }
    return durable;
  }

  async #discardWarmOwnerAfterFenceFailure(state, warm, mediated, error) {
    clearTimeout(warm?.timer);
    clearTimeout(warm?.presenceTimer);
    if (this.#warmCheckpointStatePresent(state, warm)
      && (this.#isAsyncAuthorityReconciliationError(error)
        || !(await this.#isExactLiveWarmCheckpointTerminal(state, warm)))) {
      this.#quarantineCheckpointFailure(state, error);
    }
    if (state.mediated === mediated) state.mediated = null;
    if (state.warm === warm) state.warm = null;
    if (mediated) await this.#scheduleMediatedCleanup(state, mediated);
  }

  async #activateWarmCheckpoint({
    state,
    mediated,
    warm,
    ready,
    transportCapability,
  }) {
    const latest = this.journal.readLatestAuthenticatedSessionCheckpoint(state.flowId);
    (await this.#reconcileCheckpointHighWater(state.flowId, latest));
    const checkpointEpoch = (latest?.checkpointEpoch ?? 0) + 1;
    const capturedAtMs = this.now();
    const authority = compileOriginAuthorityGraph({
      applicationOrigin: mediated.origin,
      allowLoopbackHttp: mediated.session.allowLoopbackHttp,
    });
    const context = {
      schema: AUTHENTICATED_SESSION_TRANSPORT_CONTEXT_SCHEMA,
      flowId: state.flowId,
      sessionGeneration: state.sessionGeneration,
      checkpointEpoch,
      expiresAtMs: warm.absoluteExpiresAtMs,
      previousCheckpointSha256: latest?.capsuleSha256 ?? null,
      accountBindingSha256: sha256(canonicalJson(mediated.accountBinding)),
      transportKind: transportCapability.transportKind,
      transportCapabilityDigest: transportCapability.capabilityDigest,
      transportProfileDigest: transportCapability.transportProfileDigest,
      cookieTransportPolicySha256: authenticatedSessionCookieTransportPolicySha256({
        allowLoopbackHttp: mediated.session.allowLoopbackHttp,
      }),
      presencePlanDigest: warm.presencePlan.planDigest,
      originAuthorityBindingSha256: authority.originAuthorityBindingSha256,
      custodyClass: this.checkpointKeyring.custodyClass,
      custodySecurityEpoch: this.checkpointKeyring.custodySecurityEpoch,
    };
    const isExactDurableActivation = durableFlow => {
      const warmEvent = durableFlow?.events.at(-1);
      return durableFlow?.phase === 'authenticated_warm'
        && durableFlow.ownerGeneration === this.ownerGeneration
        && canonicalJson(durableFlow.publicState) === canonicalJson(ready)
        && warmEvent?.phase === 'authenticated_warm'
        && canonicalJson(warmEvent.detail) === canonicalJson(ready);
    };
    let activatedCheckpoint = null;
    let recordedCheckpoint = null;
    let durableActivationObserved = false;
    try {
      activatedCheckpoint = await captureAuthenticatedSessionCookieCheckpointAsync(
        this.#checkpointOwnerCapability(mediated),
        async (cookieJar) => {
          let projected = null;
          try {
            projected = projectAuthenticatedSessionCookieCheckpoint(cookieJar, {
              sourceAllowedOrigins: [...mediated.session.allowedOrigins].sort(),
              targetAllowedOrigins: [mediated.origin],
              allowLoopbackHttp: mediated.session.allowLoopbackHttp,
              capturedAtMs,
              capsuleExpiresAtMs: warm.absoluteExpiresAtMs,
            });
            const capsule = sealAuthenticatedSessionTransportCapsule({
              context,
              state: {
                schema: AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA,
                transportKind: transportCapability.transportKind,
                sessionRef: mediated.sessionRef,
                targetOrigin: mediated.origin,
                entryUrl: warm.entryUrl,
                allowedOrigins: [mediated.origin],
                allowLoopbackHttp: mediated.session.allowLoopbackHttp,
                accountBinding: mediated.accountBinding,
                presencePlan: warm.presencePlan,
                sessionWitness: warm.sessionWitness,
                cookieJar: projected,
              },
              keyring: this.checkpointKeyring,
              nowMs: capturedAtMs,
            });
            const intendedCapsuleSha256 = authenticatedSessionTransportCapsuleSha256(capsule);
            try {
              recordedCheckpoint = (await this.#mutateAuthenticatedSessionAuthority(
                state.flowId,
                () => this.journal.recordAuthenticatedSessionCheckpoint({
                  capsule,
                  expectedOwnerGeneration: this.ownerGeneration,
                  activatePublicState: ready,
                  capturedAtMs,
                  nowMs: capturedAtMs,
                }),
              )).checkpoint;
            } catch (recordError) {
              if (this.#isAsyncAuthorityReconciliationError(recordError)) {
                durableActivationObserved = this.journal.readAuthFlow(state.flowId)?.phase === 'authenticated_warm';
                throw recordError;
              }
              const committed = this.journal.readLatestAuthenticatedSessionCheckpoint(
                state.flowId,
              );
              const committedFlow = this.journal.readAuthFlow(state.flowId);
              const exactCommittedActivation = committed?.phase === 'active'
                && committed.checkpointEpoch === context.checkpointEpoch
                && committed.sessionGeneration === context.sessionGeneration
                && committed.capsuleSha256 === intendedCapsuleSha256
                && committed.capturedAtMs === capturedAtMs
                && committed.sealedOwnerGeneration === this.ownerGeneration
                && committed.capsule !== null
                && isExactDurableActivation(committedFlow);
              if (!exactCommittedActivation) {
                durableActivationObserved = (committed?.phase === 'active'
                  && committed.capsule !== null)
                  || committedFlow?.phase === 'authenticated_warm';
                throw recordError;
              }
              durableActivationObserved = true;
              recordedCheckpoint = committed;
            }
            const reconciled = authenticateAuthenticatedSessionTransportCapsuleForReconciliation({
              capsule: recordedCheckpoint.capsule,
              keyring: this.checkpointKeyring,
              expectedContext: {
                schema: AUTHENTICATED_SESSION_TRANSPORT_CONTEXT_SCHEMA,
                flowId: recordedCheckpoint.flowId,
                sessionGeneration: recordedCheckpoint.sessionGeneration,
                checkpointEpoch: recordedCheckpoint.checkpointEpoch,
                expiresAtMs: recordedCheckpoint.expiresAtMs,
                previousCheckpointSha256: recordedCheckpoint.previousCheckpointSha256,
                accountBindingSha256: recordedCheckpoint.accountBindingSha256,
                transportKind: recordedCheckpoint.transportKind,
                transportCapabilityDigest: recordedCheckpoint.transportCapabilityDigest,
                transportProfileDigest: recordedCheckpoint.transportProfileDigest,
                cookieTransportPolicySha256: recordedCheckpoint.cookieTransportPolicySha256,
                presencePlanDigest: recordedCheckpoint.presencePlanDigest,
                originAuthorityBindingSha256:
                  recordedCheckpoint.originAuthorityBindingSha256,
                custodyClass: recordedCheckpoint.custodyClass,
                custodySecurityEpoch: recordedCheckpoint.custodySecurityEpoch,
              },
              capturedAtMs: recordedCheckpoint.capturedAtMs,
            });
            if (reconciled.capsuleSha256 !== recordedCheckpoint.capsuleSha256) {
              throw new ColdFlowError(
                'authenticated_session_checkpoint_reconciliation_mismatch',
                'authenticated checkpoint reconciliation changed its durable digest',
              );
            }
            (await this.#reconcileCheckpointHighWater(state.flowId, recordedCheckpoint, {
              permitDatabaseAhead: true,
            }));
            const latestAfterCas = this.journal.readLatestAuthenticatedSessionCheckpoint(
              state.flowId,
            );
            const activatedFlowAfterCas = this.journal.readAuthFlow(state.flowId);
            if (!latestAfterCas || latestAfterCas.phase !== 'active'
              || latestAfterCas.checkpointEpoch !== recordedCheckpoint.checkpointEpoch
              || latestAfterCas.capsuleSha256 !== recordedCheckpoint.capsuleSha256
              || !isExactDurableActivation(activatedFlowAfterCas)
              || !sameCheckpointHighWater(
                this.#localCheckpointHighWater(state.flowId),
                checkpointHighWater(recordedCheckpoint),
              )) {
              throw new ColdFlowError(
                'authenticated_session_checkpoint_reconciliation_mismatch',
                'authenticated checkpoint changed before its capture barrier released',
              );
            }
            return recordedCheckpoint;
          } finally {
            eraseProjectedCookieCheckpoint(projected);
          }
        },
      );
      const exact = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
      const exactFlow = this.journal.readAuthFlow(state.flowId);
      if (this.closing || state.closed || mediated.closed || mediated.provider.closed
        || !exactCheckpointIdentity(exact, activatedCheckpoint)
        || exact.phase !== 'active' || exact.capsule === null
        || !isExactDurableActivation(exactFlow)) {
        throw new ColdFlowError('authenticated_session_checkpoint_reconciliation_mismatch',
          'authenticated checkpoint changed after its awaited capture released');
      }
      return activatedCheckpoint;
    } catch (error) {
      const durableCheckpoint = activatedCheckpoint ?? recordedCheckpoint;
      if (durableCheckpoint || durableActivationObserved) {
        state.checkpointActivationQuarantined = true;
        state.checkpointActivationFailure = this.#quarantineCheckpointFailure(state, error);
        Object.defineProperty(error, 'checkpointActivationQuarantined', {
          value: true,
          enumerable: false,
        });
      }
      throw error;
    }
  }

  async start(inputValue = {}) {
    let input;
    try {
      input = snapshotStructuredOperationOptions(inputValue, [
        'flowId', 'targetUrl', 'credentialOrigin', 'allowedOrigins', 'credential', 'intent', 'arguments',
        'selectedOperationId', 'allowLoopbackHttp', 'executeRead', 'accountBinding', 'adapterValidation',
        'applicationActionPackage', 'applicationSecurityCompilerLineage',
        'applicationBrokerOperationValueFlowAttestation', 'applicationSecurityForgeInputId',
        'applicationSecurityForgeExpiresAtMs', 'faultAdapter', 'warmSession', 'reauthentication',
        'experimentalTaskPlanning',
      ]);
    } catch (error) {
      destroyCredentialFromRejectedStartOptions(inputValue);
      throw error;
    }
    let {
      flowId = randomUUID(), targetUrl, credentialOrigin, allowedOrigins = [], credential,
      intent, arguments: suppliedArguments = {}, selectedOperationId = null,
      allowLoopbackHttp = false, executeRead = false, accountBinding = null, adapterValidation = null,
      applicationActionPackage = null, applicationSecurityCompilerLineage = null,
      applicationBrokerOperationValueFlowAttestation = null, applicationSecurityForgeInputId = null,
      applicationSecurityForgeExpiresAtMs = null, faultAdapter = null, warmSession = false,
      reauthentication = false, experimentalTaskPlanning = false,
    } = input;
    if (!credential || typeof credential.destroy !== 'function') {
      throw new ColdFlowError('credential_unavailable', 'cold flow requires an ephemeral broker credential');
    }
    const rejectInputs = () => {
      credential.destroy();
      Promise.resolve(faultAdapter?.close?.()).catch(() => undefined);
    };
    if (typeof warmSession !== 'boolean' || typeof executeRead !== 'boolean') {
      rejectInputs();
      throw new ColdFlowError(
        'cold_flow_mode_invalid',
        'warm-session and execute-read modes must be explicit booleans',
      );
    }
    if (experimentalTaskPlanning !== true && experimentalTaskPlanning !== false) {
      rejectInputs();
      throw new ColdFlowError('app_task_planning_opt_in_required', 'experimental task planning must be explicit boolean');
    }
    if (experimentalTaskPlanning === true && selectedOperationId !== null) {
      rejectInputs();
      throw new ColdFlowError(
        'structured_operation_selection_invalid',
        'experimental task planning cannot carry an explicit selectedOperationId',
      );
    }
    if (experimentalTaskPlanning === true && executeRead === true) {
      rejectInputs();
      throw new ColdFlowError(
        'experimental_task_planning_read_unsupported',
        'experimental task planning cannot request verified read execution',
      );
    }
    const structuredColdCompilation = warmSession !== true
      && applicationActionPackage === null && adapterValidation === null
      && experimentalTaskPlanning !== true;
    if (selectedOperationId !== null && !structuredColdCompilation) {
      rejectInputs();
      throw new ColdFlowError(
        'structured_operation_selection_invalid',
        'selectedOperationId is valid only for a structured cold compilation',
      );
    }
    let structuredSelection = null;
    let typedArguments = suppliedArguments;
    if (experimentalTaskPlanning === true
      && warmSession === false && applicationActionPackage === null && adapterValidation === null) {
      try {
        typedArguments = frozenCanonicalArguments(suppliedArguments);
      } catch (error) {
        rejectInputs();
        throw error;
      }
    }
    if (structuredColdCompilation) {
      try {
        structuredSelection = captureStructuredOperationSelection({
          selectedOperationId, arguments: suppliedArguments, executeRead,
        });
        typedArguments = structuredSelection.arguments;
      } catch (error) {
        rejectInputs();
        throw error;
      }
    }
    if (this.closing) {
      rejectInputs();
      throw new ColdFlowError(
        'auth_session_owner_closing',
        'cold-flow owner is no longer accepting authentication work',
      );
    }
    const formCredential = typeof credential.text === 'function';
    const bearerCredential = typeof credential.authorizationValue === 'function';
    if (formCredential === bearerCredential) {
      rejectInputs();
      throw new ColdFlowError(
        'credential_scheme_unsupported',
        'cold flow requires exactly one supported broker credential scheme',
      );
    }
    const sessionTransportKind = bearerCredential
      ? AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER
      : AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE;
    const startNowMs = this.now();
    try {
      if (warmSession === true) {
        assertColdSessionPolicy({ targetUrl, credentialOrigin, allowedOrigins, allowLoopbackHttp });
      } else {
        assertColdActionConformance({ targetUrl, credentialOrigin, allowedOrigins, allowLoopbackHttp });
      }
      if (this.checkpointKeyring !== null && warmSession === true
        && sessionTransportKind === AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE) {
        for (const input of [targetUrl, credentialOrigin, ...allowedOrigins]) {
          const url = new URL(input);
          if (allowLoopbackHttp !== true || url.protocol !== 'http:'
            || !['127.0.0.1', '[::1]'].includes(url.hostname)) {
            throw new ColdFlowError(
              'authenticated_session_checkpoint_real_origin_disabled',
              'ephemeral authenticated-session checkpoints require numeric-loopback HTTP origins',
            );
          }
        }
      }
    } catch (error) {
      rejectInputs();
      throw error;
    }
    if (structuredColdCompilation && intent !== undefined) {
      rejectInputs();
      throw new ColdFlowError(
        'app_task_planning_opt_in_required',
        'structured cold compilation does not accept task intent without explicit experimental planning',
      );
    }
    if (!structuredColdCompilation && (typeof intent !== 'string' || intent.length === 0)) {
      rejectInputs();
      throw new ColdFlowError('cold_flow_intent_invalid', 'cold flow requires an intent');
    }
    if (typeof reauthentication !== 'boolean'
      || (reauthentication && warmSession !== true)) {
      rejectInputs();
      throw new ColdFlowError(
        'authenticated_session_reauthentication_invalid',
        'replacement authentication is valid only for a warm session',
      );
    }
    if (warmSession === true && (executeRead === true || adapterValidation !== null
      || applicationActionPackage !== null || faultAdapter !== null
      || Object.keys(typedArguments).length !== 0)) {
      rejectInputs();
      throw new ColdFlowError(
        'authenticated_session_mode_invalid',
        'warm session bootstrap cannot carry arguments, an action, adapter, read execution, or fault adapter',
      );
    }
    if (warmSession !== true && bearerCredential) {
      rejectInputs();
      throw new ColdFlowError(
        'credential_scheme_unsupported',
        'bearer credentials are admitted only through the generic warm-session transport lane',
      );
    }
    if (applicationActionPackage !== null && (executeRead === true
      || adapterValidation !== null || !applicationActionPackage
      || typeof applicationActionPackage !== 'object'
      || Array.isArray(applicationActionPackage))) {
      rejectInputs();
      throw new ColdFlowError(
        'application_action_cold_input_invalid',
        'cold application action requires one package without execute-read or adapter validation',
      );
    }
    if (adapterValidation !== null && (executeRead === true
      || !adapterValidation || typeof adapterValidation !== 'object'
      || !adapterValidation.promotion || !adapterValidation.promotionTrust
      || !adapterValidation.currentGraph || !adapterValidation.currentLifecycle)) {
      rejectInputs();
      throw new ColdFlowError(
        'adapter_session_validation_input_invalid',
        'adapter validation requires promotion, trust, current graph, and current lifecycle without execute-read',
      );
    }
    let packaged = null;
    if (applicationActionPackage !== null) {
      try {
        packaged = validateColdApplicationActionPackage({
          applicationActionPackage,
          trustedIdempotencyKeyIds: this.engine.trustedIdempotencyKeyIds,
          nowMs: startNowMs,
          targetUrl,
          intent,
          arguments: typedArguments,
          accountBinding,
        });
      } catch (error) {
        rejectInputs();
        throw error;
      }
    }
    const hasCompilerLineage = applicationSecurityCompilerLineage !== null;
    const ambientCompilerLineageRequired = packaged !== null
      && coldApplicationActionRequiresAmbientCompilerLineage(packaged);
    const brokerValueFlowRequired = applicationSecurityCompilerLineage?.artifact?.schema
      === 'apc-application-security-compiler-lineage-envelope.v2';
    if (hasCompilerLineage && (!packaged
      || !applicationSecurityCompilerLineage
      || typeof applicationSecurityCompilerLineage !== 'object'
      || Array.isArray(applicationSecurityCompilerLineage)
      || !SHA256_HEX.test(
        applicationSecurityCompilerLineage.artifact?.compilerLineageSha256 ?? '',
      )
      || !SHA256_HEX.test(
        applicationSecurityCompilerLineage.erasureProof?.erasureProofSha256 ?? '',
      ))) {
      rejectInputs();
      throw new ColdFlowError(
        'application_security_compiler_lineage_invalid',
        'cold application security compiler lineage is invalid or detached from its package',
      );
    }
    if (ambientCompilerLineageRequired && !hasCompilerLineage) {
      rejectInputs();
      throw new ColdFlowError(
        'application_security_compiler_lineage_required',
        'ambient-cookie cold action requires exact replayed compiler evidence',
      );
    }
    if ((applicationBrokerOperationValueFlowAttestation !== null)
      !== brokerValueFlowRequired
      || applicationBrokerOperationValueFlowAttestation !== null
        && (!applicationBrokerOperationValueFlowAttestation
          || typeof applicationBrokerOperationValueFlowAttestation !== 'object'
          || Array.isArray(applicationBrokerOperationValueFlowAttestation)
          || !SHA256_HEX.test(
            applicationBrokerOperationValueFlowAttestation.attestationSha256 ?? '',
          ))) {
      rejectInputs();
      throw new ColdFlowError(
        'application_broker_operation_value_flow_invalid',
        brokerValueFlowRequired
          ? 'ambient-cookie cold action requires one signed broker-erased typed operation proof'
          : 'broker-erased typed operation proof is detached from D1b compiler lineage',
      );
    }
    if (hasCompilerLineage && (
      !faultAdapter
      || typeof faultAdapter !== 'object'
      || faultAdapter.targetOrigin !== new URL(targetUrl).origin
      || !SHA256_HEX.test(applicationSecurityForgeInputId ?? '')
      || !Number.isSafeInteger(applicationSecurityForgeExpiresAtMs)
    )) {
      rejectInputs();
      throw new ColdFlowError(
        'application_security_destination_witness_invalid',
        'cold application security requires current forge evidence and its exact destination-pinned transport witness',
      );
    }
    if (hasCompilerLineage && applicationSecurityForgeExpiresAtMs < startNowMs) {
      rejectInputs();
      throw new ColdFlowError(
        'application_security_forge_input_expired',
        'application security forge evidence expired before authentication could start',
      );
    }
    if (!hasCompilerLineage && (applicationSecurityForgeInputId !== null
      || applicationSecurityForgeExpiresAtMs !== null)) {
      rejectInputs();
      throw new ColdFlowError(
        'application_security_compiler_lineage_invalid',
        'cold application security forge metadata is detached from compiler lineage',
      );
    }
    const accountBindingDigest = accountBinding
      ? sha256(canonicalJson(accountBinding)) : null;
    const inputSha256 = sha256(canonicalJson(warmSession ? {
      schema: 'apc-authenticated-session-binding.v1',
      targetUrl,
      credentialOrigin,
      allowedOrigins: [...allowedOrigins].sort(),
      executionMode: 'authenticated_warm_session',
      sessionTransportKind,
      accountBindingDigest,
    } : {
      targetUrl,
      credentialOrigin,
      allowedOrigins: [...allowedOrigins].sort(),
      ...(structuredSelection ? { structuredSelection: structuredSelection.binding } : {
        intent,
        argumentDigest: sha256(canonicalJson(typedArguments)),
      }),
      executionMode: packaged ? 'application_action_package'
        : adapterValidation ? 'adapter_validation'
        : structuredSelection ? 'structured_compilation'
          : executeRead ? 'verified_read' : 'verified_action',
      applicationActionPackageDigest: packaged?.packageDigest ?? null,
      applicationSecurityForgeInputId,
      applicationSecurityForgeExpiresAtMs,
      applicationSecurityCompilerLineageSha256:
        applicationSecurityCompilerLineage?.artifact?.compilerLineageSha256 ?? null,
      applicationSecurityErasureProofSha256:
        applicationSecurityCompilerLineage?.erasureProof?.erasureProofSha256 ?? null,
      applicationBrokerOperationValueFlowAttestationSha256:
        applicationBrokerOperationValueFlowAttestation?.attestationSha256 ?? null,
      adapterPromotionId: adapterValidation?.promotion?.promotionId ?? null,
      adapterCurrentGraphDigest: adapterValidation?.currentGraph?.graphDigest ?? null,
      adapterCurrentLifecycleDigest: adapterValidation?.currentLifecycle?.lifecycleDigest ?? null,
      accountBindingDigest,
    }));
    let sessionGeneration = 1;
    let prior = null;
    let restartReplayCandidate = false;
    if (reauthentication) {
      if (this.flows.has(flowId)) {
        rejectInputs();
        throw new ColdFlowError(
          'authenticated_session_reauthentication_busy',
          'the active owner cannot replace its own session generation',
        );
      }
      try {
        (await this.#reconcileAuthenticatedSessionAuthority(flowId));
        prior = this.journal.readAuthFlow(flowId);
      } catch (error) {
        rejectInputs();
        throw error;
      }
      if (!prior) {
        rejectInputs();
        throw new ColdFlowError(
          'auth_flow_not_found',
          'authentication flow does not exist',
        );
      }
      let currentCheckpoint;
      try {
        currentCheckpoint = this.journal.readCurrentAuthenticatedSessionCheckpoint(flowId);
      } catch (error) {
        rejectInputs();
        throw error;
      }
      if (currentCheckpoint !== null) {
        rejectInputs();
        throw new ColdFlowError(
          'authenticated_session_checkpoint_restore_required',
          'a durable authenticated session must be restored or closed before reauthentication',
        );
      }
      restartReplayCandidate = prior.phase === 'authenticating'
        && prior.ownerGeneration === this.ownerGeneration
        && prior.inputSha256 === inputSha256
        && prior.publicState?.status === 'authenticating'
        && prior.publicState?.sessionHandle === flowId
        && Number.isSafeInteger(prior.publicState?.sessionGeneration)
        && prior.publicState.sessionGeneration >= 2;
      sessionGeneration = restartReplayCandidate
        ? prior.publicState.sessionGeneration
        : Math.max(
          1,
          ...prior.events.map(event => Number.isSafeInteger(event.detail?.sessionGeneration)
            ? event.detail.sessionGeneration : 0),
        ) + 1;
    }
    const initial = publicState(flowId, 'authenticating', {
      ...(warmSession ? { sessionHandle: flowId, sessionGeneration } : {}),
      ...(!warmSession && structuredSelection ? { structuredSelection: structuredSelection.binding } : {}),
      dispatched: false,
    });
    const restartReplay = restartReplayCandidate
      && prior.events.at(-1)?.phase === 'authenticating'
      && canonicalJson(prior.events.at(-1).detail) === canonicalJson(initial)
      && canonicalJson(prior.publicState) === canonicalJson(initial);
    try {
      if (reauthentication) {
        if (!restartReplay) {
          (await this.#mutateAuthenticatedSessionAuthority(flowId, () =>
            this.journal.restartAuthFlow({
              flowId,
              inputSha256,
              ownerGeneration: this.ownerGeneration,
              expectedOwnerGeneration: prior.ownerGeneration,
              expectedPhase: prior.phase,
              publicState: initial,
            })));
        }
      } else {
        (await this.#mutateAuthenticatedSessionAuthority(flowId, () =>
          this.journal.startAuthFlow({
            flowId,
            inputSha256,
            ownerGeneration: this.ownerGeneration,
            publicState: initial,
          })));
      }
      const admitted = this.journal.readAuthFlow(flowId);
      if (this.closing || admitted?.ownerGeneration !== this.ownerGeneration
        || admitted.inputSha256 !== inputSha256 || admitted.phase !== 'authenticating'
        || canonicalJson(admitted.publicState) !== canonicalJson(initial)) {
        throw new ColdFlowError('auth_flow_transition_race',
          'cold-flow admission changed while awaiting its authority settlement');
      }
    } catch (error) {
      rejectInputs();
      throw error;
    }
    const state = {
      flowId,
      pendingMfa: null,
      waiters: [],
      closed: false,
      jobId: null,
      mediated: null,
      adapterBinding: null,
      adapterArguments: null,
      adapterIntent: null,
      adapterAdmission: null,
      adapterCapabilitySession: null,
      adapterAdmissionInProgress: false,
      adapterExecution: null,
      adapterActionProjection: null,
      adapterActionCandidate: null,
      adapterContinuation: null,
      adapterExecutionInProgress: false,
      warm: null,
      warmSessionMode: warmSession === true,
      sessionGeneration,
      warmOperations: new Map(),
      cleanupPromise: null,
      cleanupError: null,
    };
    this.flows.set(flowId, state);
    state.run = this.#run(state, {
      targetUrl,
      credentialOrigin,
      allowedOrigins,
      credential,
      intent,
      typedArguments,
      structuredSelection,
      allowLoopbackHttp,
      executeRead,
      accountBinding,
      adapterValidation,
      applicationActionPackage: packaged,
      applicationSecurityCompilerLineage,
      applicationBrokerOperationValueFlowAttestation,
      applicationSecurityForgeInputId,
      applicationSecurityForgeExpiresAtMs,
      faultAdapter,
      warmSession,
      sessionTransportKind,
    });
    state.run.catch(() => {});
    return initial;
  }

  async #run(state, {
    targetUrl,
    credentialOrigin,
    allowedOrigins,
    credential,
    intent,
    typedArguments,
    structuredSelection,
    allowLoopbackHttp,
    executeRead,
    accountBinding,
    adapterValidation,
    applicationActionPackage,
    applicationSecurityCompilerLineage,
    applicationBrokerOperationValueFlowAttestation,
    applicationSecurityForgeInputId,
    applicationSecurityForgeExpiresAtMs,
    faultAdapter,
    warmSession,
    sessionTransportKind,
  }) {
    let mediated = null;
    let unownedFaultAdapter = faultAdapter;
    let credentialTransferred = false;
    let knownStructuredReadDispatch = null;
    try {
      let auth;
      if (warmSession && sessionTransportKind
        === AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER) {
        const target = new URL(targetUrl);
        if (target.origin !== new URL(credentialOrigin).origin
          || allowedOrigins.some(origin => new URL(origin).origin !== target.origin)) {
          throw new ColdFlowError(
            'authenticated_session_bearer_authority_graph_unsupported',
            'bearer warm session currently requires one exact application and credential origin',
          );
        }
        mediated = await this.bearerSessionFactory({
          targetOrigin: target.origin,
          credential,
          accountBinding,
          sessionRef: `apc-bearer-session://${state.flowId}:${state.sessionGeneration}`,
          applicationSecurityKeySource: this.engine.signer,
        });
        credentialTransferred = true;
        const probe = await mediated.acquire({
          requestId: randomUUID(),
          sessionRef: mediated.sessionRef,
          method: 'GET',
          url: target.href,
          purpose: 'application-presence',
          budget: { decodedBytes: 512 * 1024 },
        });
        try {
          if (probe.redirect || probe.status < 200 || probe.status >= 300) {
            throw new ColdFlowError(
              probe.status === 401 || probe.status === 403
                ? 'authenticated_session_bearer_rejected'
                : 'authenticated_session_bearer_probe_unverified',
              'bearer session did not prove one bounded authenticated application response',
            );
          }
        } finally {
          probe.body?.fill(0);
        }
        auth = {
          finalUrl: probe.finalUrl ?? target.href,
          targetOrigin: target.origin,
          authenticationOrigins: [target.origin],
          trace: [],
          sessionWitness: {
            schema: 'apc-rendererless-session-witness.v1',
            kind: 'broker_bearer_application_probe',
            protectedTargetObserved: true,
            targetTransportStateObserved: true,
            principalVerified: false,
          },
        };
      } else {
        auth = await authenticateRendererless({
          targetUrl,
          credentialOrigin,
          allowedOrigins,
          credential,
          allowLoopbackHttp,
          readMfa: async prompt => (await this.#waitForMfa(state, prompt)),
        });
        const actionAuth = applicationActionPackage && applicationSecurityCompilerLineage
          ? {
            ...auth,
            sessionRef: `apc-application-action-session://${state.flowId}`,
          }
          : auth;
        mediated = new AuthenticatedMediatedSession(actionAuth, {
          accountBinding,
          faultAdapter: unownedFaultAdapter,
          applicationSecurityKeySource: applicationActionPackage || executeRead || warmSession
            ? this.engine.signer
            : null,
        });
        unownedFaultAdapter = null;
      }
      await this.#reconcileAuthenticatedSessionAuthority(state.flowId);
      const authenticatedOwner = this.journal.readAuthFlow(state.flowId);
      if (state.closed || this.closing || this.flows.get(state.flowId) !== state
        || authenticatedOwner?.ownerGeneration !== this.ownerGeneration
        || authenticatedOwner.phase !== 'authenticating') {
        await mediated.close().catch(() => undefined);
        mediated = null;
        throw new ColdFlowError(
          'auth_session_owner_lost',
          'auth session owner closed before authentication completed',
        );
      }
      if (warmSession) {
        const nowMs = this.now();
        let transportCapability;
        try {
          transportCapability = requireAuthenticatedSessionTransport(mediated);
        } catch (error) {
          throw new ColdFlowError(
            'authenticated_session_transport_contract_invalid',
            `authenticated session owner transport contract is invalid: ${error.message}`,
          );
        }
        if (transportCapability.transportKind !== sessionTransportKind) {
          throw new ColdFlowError(
            'authenticated_session_transport_contract_mismatch',
            'authenticated session owner transport differs from its brokered bootstrap',
          );
        }
        const requestedEntry = new URL(targetUrl);
        requestedEntry.hash = '';
        const authenticatedEntryFallback = new URL(auth.finalUrl);
        authenticatedEntryFallback.hash = '';
        const fallbackContainsAuthority = urlContainsAuthorityMaterial(
          authenticatedEntryFallback,
        );
        authenticatedEntryFallback.search = '';
        const presenceUrl = !fallbackContainsAuthority
          && authenticatedEntryFallback.origin === mediated.origin
          ? authenticatedEntryFallback.href : `${mediated.origin}/`;
        const presencePlan = compileAuthenticatedSessionPresencePlan({
          presenceUrl,
          targetOrigin: mediated.origin,
          authenticationOrigins: [
            ...(auth.authenticationOrigins ?? []),
            new URL(credentialOrigin).origin,
            ...auth.trace.map(item => new URL(item.url).origin),
          ],
          sessionTransportKind: transportCapability.transportKind,
          sessionWitness: auth.sessionWitness,
        });
        const checkpointEnabled = this.checkpointKeyring !== null
          && transportCapability.transportKind
            === AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE;
        let warmEntryUrl = requestedEntry.href;
        let warmFallbackEntryUrl = !fallbackContainsAuthority
          && authenticatedEntryFallback.origin === mediated.origin
          && authenticatedEntryFallback.href !== requestedEntry.href
          ? authenticatedEntryFallback.href : null;
        if (checkpointEnabled) {
          const authenticatedEntry = new URL(auth.finalUrl);
          const effectiveEntryUrl = warmFallbackEntryUrl ?? warmEntryUrl;
          const numericLoopback = authenticatedEntry.protocol === 'http:'
            && ['127.0.0.1', '[::1]'].includes(authenticatedEntry.hostname);
          if (!allowLoopbackHttp || !numericLoopback
            || authenticatedEntry.username || authenticatedEntry.password
            || authenticatedEntry.search || authenticatedEntry.hash
            || authenticatedEntry.href !== effectiveEntryUrl
            || presencePlan.url !== effectiveEntryUrl) {
            throw new ColdFlowError(
              'authenticated_session_checkpoint_entry_unsupported',
              'checkpointed conformance requires one exact queryless authenticated entry',
            );
          }
          warmEntryUrl = effectiveEntryUrl;
          warmFallbackEntryUrl = null;
        }
        const warm = {
          entryUrl: warmEntryUrl,
          fallbackEntryUrl: warmFallbackEntryUrl,
          presenceUrl,
          presencePlan,
          authenticationOrigins: new Set(presencePlan.authenticationOrigins),
          sessionWitness: auth.sessionWitness,
          sessionGeneration: state.sessionGeneration,
          authenticatedAtMs: nowMs,
          lastUsedAtMs: nowMs,
          absoluteExpiresAtMs: nowMs + this.warmAbsoluteLifetimeMs,
          idleExpiresAtMs: nowMs + this.warmIdleLifetimeMs,
          operationInProgress: false,
          operationStartPending: false,
          timer: null,
          presenceTimer: null,
          presenceInProgress: false,
          presencePromise: null,
          lastPresenceAttemptAtMs: null,
          lastPresenceSuccessAtMs: null,
          lastPresenceAuthenticationVerified: false,
          consecutivePresenceFailures: 0,
          ...(checkpointEnabled ? {
            checkpointEpoch: null,
            checkpointSha256: null,
          } : {}),
        };
        const ready = publicState(state.flowId, 'authenticated_warm', {
          sessionHandle: state.flowId,
          sessionGeneration: state.sessionGeneration,
          applicationOrigin: mediated.origin,
          authenticatedAtMs: nowMs,
          idleExpiresAtMs: warm.idleExpiresAtMs,
          absoluteExpiresAtMs: warm.absoluteExpiresAtMs,
          reusable: true,
          sessionLocatorExposed: true,
          sessionTransportMaterialExposed: false,
          sessionWitness: auth.sessionWitness,
          presencePlanDigest: presencePlan.planDigest,
          dispatched: false,
        });
        const checkpoint = checkpointEnabled ? await this.#activateWarmCheckpoint({
          state,
          mediated,
          warm,
          ready,
          transportCapability,
        }) : null;
        if (checkpoint) {
          warm.checkpointEpoch = checkpoint.checkpointEpoch;
          warm.checkpointSha256 = checkpoint.capsuleSha256;
        } else {
          state.mediated = mediated;
          state.warm = warm;
          (await this.#transition(state, 'authenticated_warm', ready));
        }
        state.mediated = mediated;
        state.warm = warm;
        if (checkpoint) {
          let installed = null;
          let installedCheckpoint = null;
          let installedHighWater = null;
          let inspectionFailed = false;
          try {
            installedHighWater = await this.#readCheckpointHighWater(state.flowId);
            installed = this.journal.readAuthFlow(state.flowId);
            installedCheckpoint =
              this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
          } catch (error) {
            if (this.#isAsyncAuthorityReconciliationError(error)) throw error;
            inspectionFailed = true;
          }
          const installedWarmEvent = installed?.events.at(-1);
          const publicationNowMs = this.now();
          // The current-checkpoint read above is this publication's linearization
          // point. A restore claim that commits after it is ordered after the
          // warm publication; every subsequent callable operation rereads the
          // durable owner before using the transport.
          const exactInstalledOwner = !inspectionFailed
            && state.checkpointQuarantined !== true
            && state.warm === warm
            && state.mediated === mediated
            && installed?.phase === 'authenticated_warm'
            && installed.ownerGeneration === this.ownerGeneration
            && installed.publicState?.reusable === true
            && canonicalJson(installed.publicState) === canonicalJson(ready)
            && installedWarmEvent?.phase === 'authenticated_warm'
            && canonicalJson(installedWarmEvent.detail) === canonicalJson(ready)
            && installedCheckpoint?.phase === 'active'
            && installedCheckpoint.flowId === state.flowId
            && installedCheckpoint.checkpointEpoch === checkpoint.checkpointEpoch
            && installedCheckpoint.capsuleSha256 === checkpoint.capsuleSha256
            && installedCheckpoint.sessionGeneration === state.sessionGeneration
            && installedCheckpoint.sealedOwnerGeneration === this.ownerGeneration
            && sameCheckpointHighWater(
              installedHighWater,
              checkpointHighWater(checkpoint),
            );
          if (exactInstalledOwner
            && publicationNowMs < warm.idleExpiresAtMs
            && publicationNowMs < warm.absoluteExpiresAtMs) {
            (await this.#installLiveWarmResponseCheckpointHandler(
              state,
              warm,
              state.mediated,
            ));
            (await this.#publishVisibleState(state, 'authenticated_warm', ready));
            this.#armWarmExpiry(state);
            this.#armWarmPresence(state);
          } else if (exactInstalledOwner) {
            await this.#expireWarmSession(state);
          } else if (TERMINAL_PHASES.has(installed?.phase)) {
            const owner = state.mediated;
            state.mediated = null;
            state.warm = null;
            this.#purgeWarmOperations(state, { terminal: true });
            await owner?.close().catch(() => undefined);
            if (VISIBLE_PHASES.has(installed.phase)) {
              (await this.#publishVisibleState(state, installed.phase, installed.publicState));
            }
          } else {
            const error = new ColdFlowError(
              'authenticated_session_checkpoint_reconciliation_mismatch',
              'checkpointed warm owner was not installed before publication',
            );
            const failure = this.#quarantineCheckpointFailure(state, error);
            const owner = state.mediated;
            state.mediated = null;
            state.warm = null;
            this.#purgeWarmOperations(state, { all: true });
            await owner?.close().catch(() => undefined);
            (await this.#publishVisibleState(
              state,
              'failed',
              failure,
            ));
          }
        } else {
          this.#armWarmExpiry(state);
          this.#armWarmPresence(state);
        }
        mediated = null;
        return;
      }
      if (applicationActionPackage) {
        if (applicationSecurityCompilerLineage
          && this.now() > applicationSecurityForgeExpiresAtMs) {
          throw new ColdFlowError(
            'application_security_forge_input_expired',
            'application security forge evidence expired while authentication was paused',
          );
        }
        const bound = await bindApplicationDevActionPackageSession({
          applicationPackage: applicationActionPackage,
          session: mediated,
          trustedIdempotencyKeyIds: this.engine.trustedIdempotencyKeyIds,
          nowMs: this.now(),
        });
        if (applicationSecurityCompilerLineage
          && this.now() > applicationSecurityForgeExpiresAtMs) {
          await bound.session.close();
          throw new ColdFlowError(
            'application_security_forge_input_expired',
            'application security forge evidence expired before the action job could start',
          );
        }
        this.engine.registerSession(bound.session);
        const job = await this.engine.startGraphJob({
          graph: applicationActionPackage.application.lowering.graph,
          settlement: applicationActionPackage.application.lowering.settlement,
          url: applicationActionPackage.invocation.entryUrl,
          sessionScopeId: bound.session.sessionScopeId,
          intent: applicationActionPackage.invocation.intent,
          arguments: applicationActionPackage.invocation.arguments,
          devManifest: applicationActionPackage.manifest,
          applicationSecurityCompilerLineage,
          applicationBrokerOperationValueFlowAttestation,
        });
        state.jobId = job.jobId;
        let applicationSecurity = null;
        if (applicationSecurityCompilerLineage) {
          const jobAttestation = await this.engine.attestJobApplicationSecurity({
            jobId: job.jobId,
          });
          const d1b = applicationSecurityCompilerLineage.artifact.schema
            === 'apc-application-security-compiler-lineage-envelope.v2';
          let joinBinding = null;
          if (d1b) {
            const nowMs = this.now();
            const actionPreflight = compileStartedApplicationActionPreflight({
              applicationPackage: applicationActionPackage,
              sessionBinding: bound.binding,
              session: bound.session,
              started: job,
              signer: this.engine.signer,
              preflightId: state.flowId,
              trustedIdempotencyKeyIds: this.engine.trustedIdempotencyKeyIds,
              nowMs,
            });
            const join = compileApplicationSecuritySplitMaterializationJoin({
              compilerLineage: applicationSecurityCompilerLineage.artifact,
              erasureProof: applicationSecurityCompilerLineage.erasureProof,
              sessionBinding: bound.binding,
              actionPreflight,
              jobAttestation,
              signer: this.engine.signer,
              trustedActionPreflightKeyIds: [this.engine.signer.keyId],
              trustedJobAttestationKeyIds: [this.engine.signer.keyId],
              trustedCompilerLineageKeyIds: [this.engine.signer.keyId],
              createdAtMs: nowMs,
              expiresAtMs: Math.min(
                actionPreflight.approval.expiresMs,
                applicationSecurityForgeExpiresAtMs,
              ),
            });
            joinBinding = await this.engine.bindJobApplicationSecuritySplitJoin({
              jobId: job.jobId,
              join,
            });
          }
          applicationSecurity = {
            status: d1b
              ? 'split_materialization_join_bound'
              : 'job_security_attested',
            forgeInputId: applicationSecurityForgeInputId,
            forgeExpiresAtMs: applicationSecurityForgeExpiresAtMs,
            compilerLineageSha256:
              applicationSecurityCompilerLineage.artifact.compilerLineageSha256,
            erasureProofSha256:
              applicationSecurityCompilerLineage.erasureProof.erasureProofSha256,
            brokerOperationValueFlowAttestationSha256:
              applicationBrokerOperationValueFlowAttestation?.attestationSha256 ?? null,
            jobAttestationSha256: jobAttestation.jobAttestationSha256,
            ...(joinBinding ? { joinSha256: joinBinding.joinSha256 } : {}),
            targetRequests: 0,
            dispatched: false,
          };
        }
        const ready = publicState(state.flowId, 'approval_required', {
          jobId: job.jobId,
          job,
          applicationActionPackageDigest: applicationActionPackage.packageDigest,
          ...(applicationSecurity ? { applicationSecurity } : {}),
          dispatched: false,
        });
        (await this.#transition(state, 'approval_required', ready));
        mediated = null;
        return;
      }
      if (adapterValidation) {
        const bound = bindPromotedAdapterToAuthenticatedSession({
          ...adapterValidation,
          session: mediated,
          arguments: typedArguments,
          authFlowId: state.flowId,
          ownerGeneration: this.ownerGeneration,
          journal: this.journal,
        });
        state.mediated = mediated;
        state.adapterBinding = bound;
        state.adapterArguments = JSON.parse(canonicalJson(typedArguments));
        state.adapterIntent = intent;
        mediated = null;
        const ready = publicState(state.flowId, 'adapter_validation_ready', {
          validation: bound.validation,
          dispatched: false,
        });
        (await this.#transition(state, 'adapter_validation_ready', ready));
        return;
      }
      if (structuredSelection) {
        if (structuredSelection.executeRead && !this.readEngine) {
          throw new ColdFlowError('verified_read_engine_unavailable', 'cold flow has no verified-read engine');
        }
        const client = new AuthenticatedApplicationClient({
          provider: mediated,
          sessionRef: mediated.sessionRef,
          targetOrigin: mediated.origin,
        });
        const compilation = await compileApplication({
          url: auth.finalUrl,
          entryLocatorExposure: 'session_private',
          operationId: structuredSelection.selectedOperationId,
          experimentalTaskPlanning: false,
          arguments: typedArguments,
          client,
          executeRead: structuredSelection.executeRead,
          readEngine: structuredSelection.executeRead ? this.readEngine : null,
          sessionScopeId: mediated.sessionScopeId,
        });
        const executionDispatchCount = compilation?.execution?.dispatchCount;
        if (Number.isSafeInteger(executionDispatchCount) && executionDispatchCount >= 0) {
          knownStructuredReadDispatch = executionDispatchCount > 0;
        }
        const emittedCompilation = publicWarmCompilation(compilation);
        await assertWarmCompilationAuthorityErased(emittedCompilation, mediated);
        if (!structuredSelection.executeRead
          && STRUCTURED_NONEXECUTION_SUCCESS.has(compilation.status)) {
          const phase = compilation.status;
          const completed = publicState(state.flowId, phase, {
            compilation: publicStructuredCompilation(emittedCompilation),
            structuredSelection: structuredSelection.binding,
            dispatched: false,
          });
          const durableCompleted = publicState(state.flowId, phase, {
            compilation: Object.freeze({
              schema: compilation.schema,
              status: compilation.status,
              reasonCode: compilation.reasonCode ?? null,
              selectionMode: compilation.selectionMode,
              artifactSetSha256: compilation.acquisition?.artifactSetSha256 ?? null,
            }),
            structuredSelection: structuredSelection.binding,
            dispatched: false,
          });
          (await this.#transition(state, phase, completed, durableCompleted));
          return;
        }
        if (compilation.status !== 'verified_read') {
          const unsupported = publicState(state.flowId, 'unsupported', {
            reasonCode: compilation.reasonCode ?? 'app_proof_obligations_unresolved',
            compilation: publicStructuredCompilation(emittedCompilation),
            structuredSelection: structuredSelection.binding,
            dispatched: false,
          });
          const durableUnsupported = publicState(state.flowId, 'unsupported', {
            reasonCode: unsupported.reasonCode,
            compilation: Object.freeze({
              schema: compilation.schema,
              status: compilation.status,
              reasonCode: compilation.reasonCode ?? null,
              selectionMode: compilation.selectionMode,
              artifactSetSha256: compilation.acquisition?.artifactSetSha256 ?? null,
            }),
            structuredSelection: structuredSelection.binding,
            dispatched: false,
          });
          (await this.#transition(state, 'unsupported', unsupported, durableUnsupported));
          return;
        }
        const verified = publicState(state.flowId, 'verified_read', {
          compilation: emittedCompilation,
          structuredSelection: structuredSelection.binding,
          dispatched: compilation.execution.dispatchCount > 0,
        });
        const durableVerified = publicState(state.flowId, 'verified_read', {
          capabilityId: compilation.execution.capabilityId,
          artifactDigest: compilation.execution.artifactDigest,
          resultSha256: compilation.execution.resultSha256,
          responseHistoryDigest: compilation.execution.responseHistoryDigest,
          dispatchCount: compilation.execution.dispatchCount,
          replayCount: compilation.execution.replayCount,
          structuredSelection: structuredSelection.binding,
          dispatched: compilation.execution.dispatchCount > 0,
        });
        (await this.#transition(state, 'verified_read', verified, durableVerified));
        return;
      }
      this.engine.registerSession(mediated);
      const job = await this.engine.startJob({
        url: auth.finalUrl,
        sessionScopeId: mediated.sessionScopeId,
        intent,
        arguments: typedArguments,
      });
      state.jobId = job.jobId;
      const ready = publicState(state.flowId, 'approval_required', {
        jobId: job.jobId,
        job,
        dispatched: false,
      });
      (await this.#transition(state, 'approval_required', ready));
      mediated = null;
    } catch (error) {
      const durable = this.journal.readAuthFlow(state.flowId);
      if (this.#isAsyncAuthorityReconciliationError(error)
        || (this.#asyncAuthority && this.closing)) {
        // A lost broker reply is not permission for this invocation's failure
        // cleanup to replay the pending mutation. Publish only local quarantine;
        // a later explicit lifecycle/recovery call may reconcile the exact intent.
        const failure = this.#quarantineCheckpointFailure(state, error);
        if (knownStructuredReadDispatch !== null) {
          failure.dispatched = knownStructuredReadDispatch;
          failure.automaticReplay = false;
        }
        if (state.warmSessionMode) {
          failure.sessionHandle = state.flowId;
          failure.sessionGeneration = state.sessionGeneration;
        }
        clearTimeout(state.warm?.timer);
        clearTimeout(state.warm?.presenceTimer);
        if (state.mediated) this.#scheduleMediatedCleanup(state, state.mediated);
        state.mediated = null;
        state.warm = null;
        await this.#publishVisibleState(state, 'failed', failure);
        return;
      }
      if (error?.checkpointActivationQuarantined === true
        || state.checkpointQuarantined === true) {
        (await this.#publishVisibleState(
          state,
          'failed',
          state.checkpointActivationFailure ?? publicFailure(state.flowId, error),
        ));
        return;
      }
      if (durable?.phase === 'mfa_required' && state.pendingMfa?.expired === true) return;
      if (durable && ['expired', 'reauth_required'].includes(durable.phase)) return;
      if (error?.code === 'mfa_expired') {
        await this.#transition(state, 'expired', publicState(state.flowId, 'expired', {
          ...(state.warmSessionMode ? {
            sessionHandle: state.flowId, sessionGeneration: state.sessionGeneration,
          } : {}), reasonCode: 'mfa_expired', dispatched: false,
        }));
        return;
      }
      if (error instanceof WebAuthError && error.code === 'mfa_factor_selection_required') {
        const factor = publicState(state.flowId, 'mfa_factor_selection_required', {
          ...(state.warmSessionMode ? {
            sessionHandle: state.flowId,
            sessionGeneration: state.sessionGeneration,
          } : {}),
          challengeClass: 'factor_selection',
          factorScreen: sanitizedFactorScreen(error.diagnostic),
          resumable: false,
          reasonCode: 'factor_request_unproved',
          dispatched: false,
        });
        (await this.#transition(state, 'factor_selection_required', factor, {
          ...factor,
          status: 'factor_selection_required',
        }));
      } else {
        const failure = publicFailure(state.flowId, error);
        if (knownStructuredReadDispatch !== null) {
          failure.dispatched = knownStructuredReadDispatch;
          failure.automaticReplay = false;
        }
        if (state.warmSessionMode) {
          failure.sessionHandle = state.flowId;
          failure.sessionGeneration = state.sessionGeneration;
        }
        (await this.#transition(state, 'failed', failure));
      }
    } finally {
      if (!credentialTransferred) credential.destroy();
      await mediated?.close();
      await unownedFaultAdapter?.close?.();
    }
  }

  async #waitForMfa(state, prompt) {
    if (state.closed || state.pendingMfa) {
      throw new ColdFlowError('mfa_state_invalid', 'cold flow cannot open another MFA challenge');
    }
    const location = safeAuthLocation(prompt.url);
    const expiresMs = this.now() + this.mfaLifetimeMs;
    const ordinal = this.journal.readAuthFlow(state.flowId).events.length;
    const binding = {
      schema: 'uwc-auth-challenge-binding.v1',
      flowId: state.flowId,
      ownerGeneration: this.ownerGeneration,
      challengeClass: 'otp',
      origin: location.origin,
      path: location.path,
      ordinal,
      expiresMs,
    };
    const challenge = sha256(canonicalJson(binding));
    const status = publicState(state.flowId, 'mfa_required', {
      ...(state.warmSessionMode ? {
        sessionHandle: state.flowId,
        sessionGeneration: state.sessionGeneration,
      } : {}),
      mfa: {
        kind: 'otp',
        challenge,
        origin: location.origin,
        pathSha256: sha256(location.path),
        expiresMs,
      },
      dispatched: false,
    });
    let resolveChallenge;
    let rejectChallenge;
    const answer = new Promise((resolve, reject) => {
      resolveChallenge = resolve;
      rejectChallenge = reject;
    });
    // A timer/close may reject while initial authority publication is awaiting
    // the broker. Keep the rejection observed until the authentication runner
    // receives this exact promise; never use an async Promise executor.
    answer.catch(() => {});
    const resolve = resolveChallenge;
    const reject = rejectChallenge;
      const timer = setTimeout(() => {
        this.#trackBackground(state, async () => {
        if (!state.pendingMfa || state.pendingMfa.challenge !== challenge) return;
        const livePending = state.pendingMfa;
        const expired = publicState(state.flowId, 'expired', {
          ...(state.warmSessionMode ? {
            sessionHandle: state.flowId,
            sessionGeneration: state.sessionGeneration,
          } : {}),
          reasonCode: 'mfa_expired',
          dispatched: false,
        });
        let expirationError = new ColdFlowError('mfa_expired', 'MFA challenge expired');
        try {
          await this.#transition(state, 'expired', expired, expired, () => {
            if (state.pendingMfa !== livePending || livePending.used || state.closed) {
              throw new ColdFlowError('mfa_state_invalid', 'MFA expiry no longer owns its pending challenge');
            }
          });
          if (state.pendingMfa === livePending) state.pendingMfa = null;
        } catch (error) {
          if (state.pendingMfa !== livePending || livePending.used || state.closed) return;
          expirationError = error;
          if (this.#isPostMutationAuthorityReconciliationError(error)) {
            state.pendingMfa = null;
          } else {
            livePending.expired = true;
          }
        }
        reject(expirationError);
        });
      }, this.mfaLifetimeMs);
      timer.unref?.();
      state.pendingMfa = {
        challenge,
        expiresMs,
        used: false,
        resolve: value => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: error => {
          clearTimeout(timer);
          reject(error);
        },
      };
      try {
        await this.#transition(state, 'mfa_required', status, status, () => {
          if (state.closed || this.closing || state.pendingMfa?.challenge !== challenge
            || this.now() >= expiresMs) {
            throw new ColdFlowError('mfa_expired', 'MFA challenge expired before publication');
          }
        });
      } catch (error) {
        if (!this.#isPostMutationAuthorityReconciliationError(error)) {
          if (state.pendingMfa?.challenge === challenge) state.pendingMfa = null;
          clearTimeout(timer);
          reject(error);
          throw error;
        }
        // The durable prompt exists but cannot be released until a read/input entry
        // completes the exact externalization cut.
      }
    return answer;
  }

  continueMfa(input = {}) {
    const continuation = this.#continueMfa(input);
    this.#pendingMfaContinuations.add(continuation);
    const release = () => this.#pendingMfaContinuations.delete(continuation);
    continuation.then(release, release);
    return continuation;
  }

  async #continueMfa({ flowId, challenge, value } = {}) {
    if (this.closing) {
      throw new ColdFlowError('auth_session_owner_closing', 'auth session owner is closing');
    }
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const state = this.flows.get(flowId);
    const pending = state?.pendingMfa;
    const transitionReplay = durable.phase === 'authenticating'
      && pending && pending.used === false;
    if (durable.phase !== 'mfa_required' && !transitionReplay) {
      throw new ColdFlowError('mfa_phase_invalid', 'auth flow is not waiting for MFA');
    }
    if (!pending || pending.used) throw new ColdFlowError('mfa_state_invalid', 'MFA challenge is not live');
    if (this.now() >= pending.expiresMs) {
      const expired = publicState(flowId, 'expired', {
        ...(state.warmSessionMode ? {
          sessionHandle: flowId,
          sessionGeneration: state.sessionGeneration,
        } : {}),
        reasonCode: 'mfa_expired',
        dispatched: false,
      });
      try {
        await this.#transition(state, 'expired', expired, expired, () => {
          if (state.pendingMfa !== pending || pending.used || state.closed) {
            throw new ColdFlowError('mfa_state_invalid', 'MFA expiry lost its exact pending challenge');
          }
        });
        if (state.pendingMfa === pending) state.pendingMfa = null;
      } catch (error) {
        if (this.#isPostMutationAuthorityReconciliationError(error)) {
          if (state.pendingMfa === pending) state.pendingMfa = null;
        } else {
          pending.expired = true;
        }
        pending.reject(error);
        throw error;
      }
      pending.reject(new ColdFlowError('mfa_expired', 'MFA challenge expired'));
      return expired;
    }
    if (challenge !== pending.challenge) throw new ColdFlowError('mfa_challenge_mismatch', 'MFA challenge does not match the live flow');
    const evidence = String(value ?? '').trim();
    if (!/^[0-9A-Za-z-]{4,16}$/u.test(evidence)) {
      throw new ColdFlowError('mfa_invalid', 'MFA input must be 4-16 letters, digits, or hyphens');
    }
    const authenticating = publicState(flowId, 'authenticating', {
      ...(state.warmSessionMode ? {
        sessionHandle: flowId,
        sessionGeneration: state.sessionGeneration,
      } : {}),
      dispatched: false,
    });
    if (transitionReplay) {
      const event = durable.events.at(-1);
      if (event?.phase !== 'authenticating'
        || canonicalJson(event.detail) !== canonicalJson(authenticating)
        || canonicalJson(durable.publicState) !== canonicalJson(authenticating)) {
        throw new ColdFlowError(
          'mfa_state_invalid',
          'durable MFA continuation does not match the exact live challenge',
        );
      }
    } else {
      await this.#transition(state, 'authenticating', authenticating, authenticating, () => {
        if (this.closing || state.closed || state.pendingMfa !== pending
          || pending.used || pending.expired || this.now() >= pending.expiresMs) {
          throw new ColdFlowError('mfa_state_invalid', 'MFA input lost its pending challenge before admission');
        }
      });
    }
    const continued = this.journal.readAuthFlow(flowId);
    if (this.closing || state.closed || this.flows.get(flowId) !== state
      || state.pendingMfa !== pending || pending.used || pending.expired
      || this.now() >= pending.expiresMs
      || continued?.ownerGeneration !== this.ownerGeneration
      || continued.phase !== 'authenticating'
      || canonicalJson(continued.publicState) !== canonicalJson(authenticating)) {
      const error = new ColdFlowError('mfa_state_invalid',
        'MFA continuation changed while awaiting authority settlement');
      if (state.pendingMfa === pending) state.pendingMfa = null;
      pending.reject(error);
      throw error;
    }
    const nextVisible = new Promise(resolve => state.waiters.push(resolve));
    pending.used = true;
    state.pendingMfa = null;
    pending.resolve(evidence);
    return nextVisible;
  }

  async admitAdapterFirstEdge({ flowId, manifest = null, idempotencyProof = null } = {}) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.phase === 'adapter_first_edge_settled') {
      return this.#admitAdapterContinuation({ flowId, manifest });
    }
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    if (durable.phase !== 'adapter_validation_ready') {
      throw new ColdFlowError(
        'adapter_admission_phase_invalid',
        'auth flow is not holding an unconsumed adapter validation',
      );
    }
    const state = this.flows.get(flowId);
    if (!state?.mediated || !state.adapterBinding || !state.adapterArguments
      || !this.lifecycleEngine || !this.lifecycleEngine.signer) {
      throw new ColdFlowError(
        'adapter_admission_state_invalid',
        'live authenticated adapter state is unavailable',
      );
    }
    if (state.adapterAdmissionInProgress) {
      throw new ColdFlowError(
        'adapter_session_validation_consumed',
        'authenticated adapter validation is already being consumed',
      );
    }
    const action = state.adapterBinding.validation.schema
      === 'apc-authenticated-action-adapter-validation.v1';
    if (action) {
      if (manifest !== null || idempotencyProof === null) {
        throw new ColdFlowError(
          'authenticated_action_admission_input_invalid',
          'action adapter admission requires one current provider proof and no operator manifest',
        );
      }
      return this.#admitAdapterAction({ flowId, state, idempotencyProof });
    }
    if (idempotencyProof !== null || manifest === null) {
      throw new ColdFlowError(
        'authenticated_adapter_admission_input_invalid',
        'lifecycle adapter admission requires one symbolic manifest and no provider proof',
      );
    }
    state.adapterAdmissionInProgress = true;
    let admissionId = null;
    let admissionClaimed = false;
    try {
      const bound = bindSymbolicAuthenticatedAdapterManifest({
        manifest,
        validation: state.adapterBinding.validation,
        currentGraph: state.adapterBinding.currentGraph,
        currentLifecycle: state.adapterBinding.currentLifecycle,
        boundGraph: state.adapterBinding.boundGraph,
        boundLifecycle: state.adapterBinding.boundLifecycle,
        typedArguments: state.adapterArguments,
        session: state.mediated,
        expectedIntent: state.adapterIntent,
        nowMs: this.now(),
      });
      admissionId = randomUUID();
      const claim = createAuthenticatedAdapterAdmissionClaim({
        admissionId,
        validation: state.adapterBinding.validation,
        boundGraph: state.adapterBinding.boundGraph,
        boundLifecycle: state.adapterBinding.boundLifecycle,
        boundManifestDigest: bound.boundManifestDigest,
      });
      const preparing = publicState(flowId, 'adapter_admission_preparing', {
        admissionId,
        validationId: claim.validationId,
        dispatched: false,
      });
      this.journal.claimAdapterSessionValidation({
        claim,
        symbolicManifestDigest: bound.symbolicManifestDigest,
        publicState: preparing,
      });
      admissionClaimed = true;
      const capabilitySession = createAuthenticatedAdapterCapabilitySession({
        session: state.mediated,
        boundGraph: state.adapterBinding.boundGraph,
      });
      this.lifecycleEngine.registerSession(capabilitySession);
      state.adapterCapabilitySession = capabilitySession;
      const started = this.lifecycleEngine.startRun({
        graph: state.adapterBinding.boundGraph,
        lifecycle: state.adapterBinding.boundLifecycle,
        url: bound.boundManifest.target.entryUrl,
        sessionScopeId: state.mediated.sessionScopeId,
        intent: state.adapterIntent,
        arguments: state.adapterArguments,
        adapterAdmissionClaim: claim,
      });
      await this.lifecycleEngine.prepareNextEdge({
        runId: started.runId,
        manifest: bound.boundManifest,
      });
      const run = this.journal.readLifecycleRun(started.runId);
      const childJobId = run?.payload?.activeChild?.jobId;
      const job = childJobId ? this.journal.readJob(childJobId) : null;
      const recovery = childJobId ? this.journal.readGraphJobRecovery(childJobId) : null;
      const receipt = buildAuthenticatedAdapterCapabilityAdmission({
        claim,
        symbolicManifestDigest: bound.symbolicManifestDigest,
        lifecycleRun: run,
        job,
        recovery,
        signer: this.lifecycleEngine.signer,
        session: capabilitySession,
      });
      const ready = publicState(flowId, 'adapter_capability_ready', {
        admission: receipt,
        dispatched: false,
      });
      const completed = this.journal.completeAdapterSessionAdmission({
        admissionId,
        runId: started.runId,
        receipt,
        publicState: ready,
      });
      state.adapterAdmission = {
        claim,
        runId: started.runId,
        receipt: completed.admission,
      };
      return ready;
    } catch (error) {
      if (admissionClaimed && admissionId) {
        const current = this.journal.readAdapterSessionAdmission(admissionId);
        if (current?.phase === 'preparing') {
          const failed = publicState(flowId, 'failed', {
            reasonCode: typeof error?.code === 'string'
              ? error.code : 'authenticated_adapter_admission_failed',
            message: error instanceof AuthenticatedAdapterCapabilityAdmissionError
              || error instanceof ColdFlowError
              ? error.message : 'authenticated adapter admission failed safely',
            dispatched: false,
          });
          this.journal.failAdapterSessionAdmission(admissionId, failed);
        }
      }
      if (admissionClaimed) {
        await state.mediated?.close();
        state.mediated = null;
        state.adapterBinding = null;
        state.adapterArguments = null;
        state.adapterIntent = null;
        state.adapterCapabilitySession = null;
      }
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        error?.code ?? 'authenticated_adapter_admission_failed',
        error instanceof AuthenticatedAdapterCapabilityAdmissionError
          ? error.message : 'authenticated adapter admission failed safely',
      );
    } finally {
      state.adapterAdmissionInProgress = false;
    }
  }

  async #admitAdapterAction({ flowId, state, idempotencyProof } = {}) {
    state.adapterAdmissionInProgress = true;
    let admissionId = null;
    let admissionClaimed = false;
    try {
      const nowMs = this.now();
      const expiresMs = Math.min(
        nowMs + this.engine.approvalLifetimeMs,
        idempotencyProof?.body?.expiresMs ?? 0,
      );
      const capabilitySession = createAuthenticatedAdapterCapabilitySession({
        session: state.mediated,
        boundGraph: state.adapterBinding.boundGraph,
        privacyScoped: true,
      });
      const bound = bindAuthenticatedActionAdmissionManifest({
        validation: state.adapterBinding.validation,
        boundGraph: state.adapterBinding.boundGraph,
        actionProgram: state.adapterBinding.boundLifecycle,
        typedArguments: state.adapterArguments,
        session: capabilitySession,
        expectedIntent: state.adapterIntent,
        idempotencyProof,
        trustedIdempotencyKeyIds: this.engine.trustedIdempotencyKeyIds,
        expiresMs,
        nowMs,
      });
      admissionId = randomUUID();
      const claim = createAuthenticatedActionAdmissionClaim({
        admissionId,
        validation: state.adapterBinding.validation,
        boundGraph: state.adapterBinding.boundGraph,
        actionProgram: state.adapterBinding.boundLifecycle,
        manifestBinding: bound,
      });
      const preparing = publicState(flowId, 'adapter_admission_preparing', {
        admissionId,
        validationId: claim.validationId,
        dispatched: false,
      });
      this.journal.claimAdapterSessionValidation({
        claim,
        symbolicManifestDigest: bound.actionManifestTemplateDigest,
        publicState: preparing,
      });
      admissionClaimed = true;
      this.engine.registerSession(capabilitySession);
      state.adapterCapabilitySession = capabilitySession;
      const job = await this.engine.startGraphJob({
        graph: state.adapterBinding.boundGraph,
        lifecycle: state.adapterBinding.boundLifecycle,
        url: bound.boundManifest.target.entryUrl,
        sessionScopeId: capabilitySession.sessionScopeId,
        intent: state.adapterIntent,
        arguments: state.adapterArguments,
        devManifest: bound.boundManifest,
        adapterAdmissionClaim: claim,
      });
      const recovery = this.journal.readGraphJobRecovery(job.jobId);
      const receipt = buildAuthenticatedActionCapabilityAdmission({
        claim,
        actionProgram: state.adapterBinding.boundLifecycle,
        job: this.journal.readJob(job.jobId),
        recovery,
        signer: this.engine.signer,
        session: capabilitySession,
      });
      const ready = publicState(flowId, 'adapter_capability_ready', {
        admission: receipt,
        dispatched: false,
      });
      const completed = this.journal.completeAdapterSessionActionAdmission({
        admissionId,
        jobId: job.jobId,
        receipt,
        publicState: ready,
      });
      state.adapterAdmission = {
        claim,
        jobId: job.jobId,
        receipt: completed.admission,
      };
      return ready;
    } catch (error) {
      if (admissionClaimed && admissionId) {
        const current = this.journal.readAdapterSessionAdmission(admissionId);
        if (current?.phase === 'preparing') {
          const failed = publicState(flowId, 'failed', {
            reasonCode: typeof error?.code === 'string'
              ? error.code : 'authenticated_action_admission_failed',
            message: error instanceof AuthenticatedAdapterCapabilityAdmissionError
              || error instanceof ColdFlowError
              ? error.message : 'authenticated action admission failed safely',
            dispatched: false,
          });
          this.journal.failAdapterSessionAdmission(admissionId, failed);
        }
      }
      if (admissionClaimed) {
        await state.mediated?.close();
        state.mediated = null;
        state.adapterBinding = null;
        state.adapterArguments = null;
        state.adapterIntent = null;
        state.adapterCapabilitySession = null;
      }
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        error?.code ?? 'authenticated_action_admission_failed',
        error instanceof AuthenticatedAdapterCapabilityAdmissionError
          ? error.message : 'authenticated action admission failed safely',
      );
    } finally {
      state.adapterAdmissionInProgress = false;
    }
  }

  async #admitAdapterContinuation({ flowId, manifest } = {}) {
    const durable = this.journal.readAuthFlow(flowId);
    const state = this.flows.get(flowId);
    if (!durable || durable.phase !== 'adapter_first_edge_settled'
      || !state?.mediated || !state.adapterBinding || !state.adapterArguments
      || !state.adapterAdmission?.receipt || !state.adapterExecution?.receipt
      || !state.adapterCapabilitySession || !this.lifecycleEngine) {
      throw new ColdFlowError(
        'adapter_continuation_state_invalid',
        'live authenticated adapter continuation state is unavailable',
      );
    }
    if (state.adapterAdmissionInProgress) {
      throw new ColdFlowError(
        'adapter_session_continuation_consumed',
        'authenticated adapter continuation is already being consumed',
      );
    }
    state.adapterAdmissionInProgress = true;
    try {
      const lifecycleRun = this.journal.readLifecycleRun(state.adapterAdmission.runId);
      const bound = bindSymbolicAuthenticatedAdapterContinuationManifest({
        manifest,
        admission: state.adapterAdmission.receipt,
        firstExecution: state.adapterExecution.receipt,
        lifecycleRun,
        currentGraph: state.adapterBinding.currentGraph,
        currentLifecycle: state.adapterBinding.currentLifecycle,
        typedArguments: state.adapterArguments,
        session: state.mediated,
        expectedIntent: state.adapterIntent,
        nowMs: this.now(),
      });
      const claim = createAuthenticatedAdapterContinuationClaim({
        continuationId: randomUUID(),
        admission: state.adapterAdmission.receipt,
        firstExecution: state.adapterExecution.receipt,
        lifecycleRun,
        boundManifestDigest: bound.boundManifestDigest,
        session: state.mediated,
        ownerGeneration: this.ownerGeneration,
      });
      const preparing = publicState(flowId, 'adapter_continuation_preparing', {
        continuationId: claim.continuationId,
        phaseIndex: claim.phaseIndex,
        dispatched: false,
      });
      this.journal.claimAdapterSessionContinuation({
        claim,
        symbolicManifestDigest: bound.symbolicManifestDigest,
        ownerGeneration: this.ownerGeneration,
        publicState: preparing,
      });
      this.lifecycleEngine.attachAuthenticatedPhaseClaim({
        runId: lifecycleRun.runId,
        claim,
        arguments: state.adapterArguments,
      });
      await this.lifecycleEngine.prepareNextEdge({
        runId: lifecycleRun.runId,
        manifest: bound.boundManifest,
      });
      const run = this.journal.readLifecycleRun(lifecycleRun.runId);
      const childJobId = run?.payload?.activeChild?.jobId;
      const job = childJobId ? this.journal.readJob(childJobId) : null;
      const recovery = childJobId ? this.journal.readGraphJobRecovery(childJobId) : null;
      const receipt = buildAuthenticatedAdapterContinuationAdmission({
        claim,
        symbolicManifestDigest: bound.symbolicManifestDigest,
        lifecycleRun: run,
        job,
        recovery,
        signer: this.lifecycleEngine.signer,
        session: state.adapterCapabilitySession,
      });
      const ready = publicState(flowId, 'adapter_continuation_ready', {
        continuation: receipt,
        dispatched: false,
      });
      const completed = this.journal.completeAdapterSessionContinuationAdmission({
        continuationId: claim.continuationId,
        receipt,
        publicState: ready,
      });
      state.adapterContinuation = {
        claim,
        runId: lifecycleRun.runId,
        receipt: completed.continuation,
        executionId: null,
        executionReceipt: null,
      };
      return ready;
    } catch (error) {
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        error?.code ?? 'authenticated_adapter_continuation_failed',
        error instanceof AuthenticatedAdapterPhaseContinuationError
          ? error.message : 'authenticated adapter continuation failed safely',
      );
    } finally {
      state.adapterAdmissionInProgress = false;
    }
  }

  async dispatchAdapterFirstEdge({ flowId, challenge, yes = false } = {}) {
    if (yes !== true) {
      throw new ColdFlowError(
        'approval_confirmation_required',
        'authenticated adapter phase execution requires explicit --yes approval',
      );
    }
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (new Set(['adapter_action_settled', 'adapter_action_halted']).has(durable.phase)) {
      return durable.publicState;
    }
    if (new Set(['adapter_lifecycle_settled', 'adapter_lifecycle_halted'])
      .has(durable.phase)) {
      return durable.publicState;
    }
    if (new Set(['adapter_continuation_ready', 'adapter_continuation_authorized'])
      .has(durable.phase)) {
      return this.#dispatchAdapterContinuation({ flowId, challenge, yes });
    }
    if (new Set(['adapter_first_edge_settled', 'adapter_first_edge_halted']).has(durable.phase)) {
      return durable.publicState;
    }
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const state = this.flows.get(flowId);
    if (new Set([
      'adapter_action_authorized', 'adapter_action_reconciliation_required',
    ]).has(durable.phase)
      || state?.adapterAdmission?.receipt?.schema
        === 'apc-authenticated-action-adapter-capability-admission.v1') {
      return this.#dispatchAdapterAction({ flowId, challenge, yes });
    }
    const resumingReconciliation = durable.phase === 'adapter_effect_authorized';
    if (!new Set(['adapter_capability_ready', 'adapter_effect_authorized']).has(durable.phase)) {
      throw new ColdFlowError(
        'adapter_execution_phase_invalid',
        'auth flow is not holding one unconsumed authenticated first-edge approval',
      );
    }
    if (!state?.mediated || !state.adapterAdmission || !this.lifecycleEngine
      || (resumingReconciliation && !state.adapterExecution?.executionId)) {
      throw new ColdFlowError(
        'adapter_execution_state_invalid',
        'live authenticated adapter execution state is unavailable',
      );
    }
    if (state.adapterExecutionInProgress) {
      throw new ColdFlowError(
        'adapter_session_execution_consumed',
        'authenticated first-edge execution is already in progress',
      );
    }
    state.adapterExecutionInProgress = true;
    let execution = null;
    try {
      let lifecycleStatus;
      if (resumingReconciliation) {
        execution = this.journal.readAdapterSessionExecution(state.adapterExecution.executionId);
        if (!execution || execution.phase !== 'authorized'
          || execution.approvalChallenge !== challenge) {
          throw new ColdFlowError(
            'approval_challenge_mismatch',
            'approval challenge does not match the active authenticated reconciliation',
          );
        }
        if (state.adapterArguments) {
          const child = this.journal.readJob(execution.childJobId);
          if (new Set(['dispatch_intent_durable', 'dispatching', 'verifying']).has(child?.phase)) {
            this.lifecycleEngine.reattachAuthenticatedRecoveryArguments({
              runId: execution.runId,
              arguments: state.adapterArguments,
            });
          }
        }
        lifecycleStatus = await this.lifecycleEngine.resumeRun({ runId: execution.runId });
      } else {
        const authorizing = publicState(flowId, 'adapter_effect_authorized', {
          admissionId: state.adapterAdmission.claim.admissionId,
          dispatched: false,
        });
        execution = this.journal.claimAdapterSessionExecution({
          flowId,
          challenge,
          publicState: authorizing,
        });
        state.adapterExecution = { executionId: execution.executionId, receipt: null };
        lifecycleStatus = await this.lifecycleEngine.executePreparedEdge({
          runId: execution.runId,
          challenge,
          yes: true,
          authenticatedAdapterExecutionId: execution.executionId,
        });
      }
      if (lifecycleStatus.status === 'edge_in_flight') {
        const reconciling = publicState(flowId, 'adapter_effect_reconciliation_required', {
          executionId: execution.executionId,
          admissionId: execution.admissionId,
          lifecycle: lifecycleStatus,
          dispatched: true,
          recovery: 'readback_only_after_durable_intent',
          automaticAdvance: false,
          automaticRedispatch: false,
        });
        this.journal.recordAdapterSessionExecutionProgress(execution.executionId, reconciling);
        return reconciling;
      }
      if (lifecycleStatus.status !== 'awaiting_edge_approval') {
        const halted = publicState(flowId, 'adapter_first_edge_halted', {
          executionId: execution.executionId,
          admissionId: execution.admissionId,
          lifecycle: lifecycleStatus,
          reasonCode: lifecycleStatus.reasonCode ?? 'authenticated_first_edge_not_verified',
          dispatched: lifecycleStatus.dispatched ?? false,
          automaticAdvance: false,
          automaticRedispatch: false,
        });
        this.journal.haltAdapterSessionExecution(execution.executionId, halted);
        state.adapterExecution = { executionId: execution.executionId, receipt: null };
        return halted;
      }
      const run = this.journal.readLifecycleRun(execution.runId);
      const childJob = this.journal.readJob(execution.childJobId);
      const receipt = buildAuthenticatedAdapterFirstEdgeExecution({
        executionId: execution.executionId,
        admission: state.adapterAdmission.receipt,
        lifecycleRun: run,
        childJob,
      });
      const settled = publicState(flowId, 'adapter_first_edge_settled', {
        execution: receipt,
        dispatched: true,
        automaticAdvance: false,
        automaticRedispatch: false,
      });
      const completed = this.journal.completeAdapterSessionExecution({
        executionId: execution.executionId,
        receipt,
        publicState: settled,
      });
      state.adapterExecution = {
        executionId: execution.executionId,
        receipt: completed.execution,
      };
      return settled;
    } catch (error) {
      if (execution) {
        const binding = this.journal.readSettlementBindingForJob(execution.childJobId);
        if (binding) {
          const reconciling = publicState(flowId, 'adapter_effect_reconciliation_required', {
            executionId: execution.executionId,
            admissionId: execution.admissionId,
            reasonCode: error?.code ?? 'authenticated_effect_reconciliation_required',
            dispatched: true,
            recovery: 'readback_only_after_durable_intent',
            automaticAdvance: false,
            automaticRedispatch: false,
          });
          this.journal.recordAdapterSessionExecutionProgress(execution.executionId, reconciling);
          return reconciling;
        }
        const reauth = publicState(flowId, 'reauth_required', {
          executionId: execution.executionId,
          reasonCode: 'authenticated_pre_intent_approval_abandoned',
          dispatched: false,
          automaticAdvance: false,
          automaticRedispatch: false,
        });
        this.journal.abandonAdapterSessionExecution(execution.executionId, reauth);
        return reauth;
      }
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        error?.code ?? 'authenticated_adapter_execution_failed',
        error instanceof AuthenticatedAdapterFirstEdgeExecutionError
          ? error.message : 'authenticated adapter first-edge execution failed safely',
      );
    } finally {
      state.adapterExecutionInProgress = false;
    }
  }

  async #dispatchAdapterAction({ flowId, challenge, yes = false } = {}) {
    if (yes !== true) {
      throw new ColdFlowError(
        'approval_confirmation_required',
        'authenticated action execution requires explicit --yes approval',
      );
    }
    const durable = this.journal.readAuthFlow(flowId);
    const resumingReconciliation = new Set([
      'adapter_action_authorized', 'adapter_action_reconciliation_required',
    ]).has(durable?.phase);
    if (!durable || !new Set([
      'adapter_capability_ready',
      'adapter_action_authorized',
      'adapter_action_reconciliation_required',
    ]).has(durable.phase)) {
      throw new ColdFlowError(
        'adapter_action_execution_phase_invalid',
        'auth flow is not holding one unconsumed authenticated action approval',
      );
    }
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const state = this.flows.get(flowId);
    if (!state?.mediated || !state.adapterArguments || !state.adapterAdmission?.receipt
      || state.adapterAdmission.receipt.schema
        !== 'apc-authenticated-action-adapter-capability-admission.v1'
      || (resumingReconciliation && !state.adapterExecution?.executionId)) {
      throw new ColdFlowError(
        'adapter_action_execution_state_invalid',
        'live authenticated action execution state is unavailable',
      );
    }
    if (state.adapterExecutionInProgress) {
      throw new ColdFlowError(
        'adapter_action_execution_consumed',
        'authenticated action execution is already in progress',
      );
    }
    state.adapterExecutionInProgress = true;
    let execution = null;
    try {
      let jobStatus;
      if (resumingReconciliation) {
        execution = this.journal.readAdapterSessionActionExecution(
          state.adapterExecution.executionId,
        );
        if (!execution || execution.phase !== 'authorized'
          || execution.approvalChallenge !== challenge) {
          throw new ColdFlowError(
            'approval_challenge_mismatch',
            'approval challenge does not match the active authenticated action reconciliation',
          );
        }
        const job = this.journal.readJob(execution.jobId);
        if (job?.phase === 'approval_required') {
          this.engine.approveJob({
            jobId: execution.jobId,
            challenge,
            yes: true,
            authenticatedAdapterExecutionId: execution.executionId,
          });
        } else if (new Set(['dispatch_intent_durable', 'dispatching', 'verifying'])
          .has(job?.phase)) {
          this.engine.reattachAuthenticatedRecoveryArguments({
            jobId: execution.jobId,
            arguments: state.adapterArguments,
          });
        }
        jobStatus = await this.engine.resumeJob(execution.jobId);
      } else {
        const authorizing = publicState(flowId, 'adapter_action_authorized', {
          admissionId: state.adapterAdmission.claim.admissionId,
          dispatched: false,
        });
        execution = this.journal.claimAdapterSessionActionExecution({
          flowId,
          challenge,
          publicState: authorizing,
        });
        state.adapterExecution = { executionId: execution.executionId, receipt: null };
        this.engine.approveJob({
          jobId: execution.jobId,
          challenge,
          yes: true,
          authenticatedAdapterExecutionId: execution.executionId,
        });
        jobStatus = await this.engine.resumeJob(execution.jobId);
      }
      const durableJob = this.journal.readJob(execution.jobId);
      if (new Set(['dispatch_intent_durable', 'dispatching', 'verifying'])
        .has(durableJob?.phase)) {
        const reconciling = publicState(flowId, 'adapter_action_reconciliation_required', {
          executionId: execution.executionId,
          admissionId: execution.admissionId,
          job: jobStatus,
          reasonCode: 'authenticated_action_readback_pending',
          dispatched: true,
          recovery: 'readback_only_after_durable_intent',
          automaticRedispatch: false,
        });
        this.journal.recordAdapterSessionActionExecutionProgress(
          execution.executionId,
          reconciling,
        );
        return reconciling;
      }
      if (jobStatus.status !== 'verified' || jobStatus.verified !== true
        || jobStatus.dispatchCount !== 1 || jobStatus.mutationDispatchCount !== 1) {
        const halted = publicState(flowId, 'adapter_action_halted', {
          executionId: execution.executionId,
          admissionId: execution.admissionId,
          job: jobStatus,
          reasonCode: jobStatus.reasonCode ?? 'authenticated_action_not_verified',
          dispatched: jobStatus.dispatched ?? false,
          automaticRedispatch: false,
        });
        this.journal.haltAdapterSessionActionExecution(execution.executionId, halted);
        state.adapterExecution = { executionId: execution.executionId, receipt: null };
        state.adapterActionProjection = null;
        state.adapterActionCandidate = null;
        state.adapterArguments = null;
        state.adapterIntent = null;
        state.adapterBinding = null;
        await state.mediated.close().catch(() => undefined);
        state.mediated = null;
        state.adapterCapabilitySession = null;
        return halted;
      }
      if (!state.adapterActionCandidate) {
        state.adapterActionProjection ??=
          this.engine.consumeAuthenticatedVerifiedResponseProjection(execution.jobId);
        state.adapterActionCandidate =
          compileEvidenceBackedApplicationActionAdapterCandidate({
            journal: this.journal,
            jobId: execution.jobId,
            arguments: state.adapterArguments,
            verifiedResponseProjection: state.adapterActionProjection,
          });
      }
      const job = this.journal.readJob(execution.jobId);
      const receipt = buildAuthenticatedAdapterActionExecution({
        executionId: execution.executionId,
        admission: state.adapterAdmission.receipt,
        job,
        candidate: state.adapterActionCandidate,
      });
      const settled = publicState(flowId, 'adapter_action_settled', {
        execution: receipt,
        candidate: state.adapterActionCandidate,
        dispatched: true,
        automaticRedispatch: false,
      });
      const completed = this.journal.completeAdapterSessionActionExecution({
        executionId: execution.executionId,
        receipt,
        candidate: state.adapterActionCandidate,
        publicState: settled,
      });
      state.adapterExecution = {
        executionId: execution.executionId,
        receipt: completed.execution,
      };
      state.adapterActionProjection = null;
      state.adapterActionCandidate = null;
      state.adapterArguments = null;
      state.adapterIntent = null;
      state.adapterBinding = null;
      await state.mediated.close().catch(() => undefined);
      state.mediated = null;
      state.adapterCapabilitySession = null;
      return settled;
    } catch (error) {
      if (execution) {
        const binding = this.journal.readSettlementBindingForJob(execution.jobId);
        if (binding) {
          const durableJob = this.journal.readJob(execution.jobId);
          const readbackPending = new Set([
            'dispatch_intent_durable', 'dispatching', 'verifying',
          ]).has(durableJob?.phase);
          const reconciling = publicState(flowId, 'adapter_action_reconciliation_required', {
            executionId: execution.executionId,
            admissionId: execution.admissionId,
            job: durableJob?.publicState ?? null,
            reasonCode: readbackPending
              ? 'authenticated_action_readback_pending'
              : error?.code ?? 'authenticated_action_reconciliation_required',
            dispatched: true,
            recovery: 'readback_only_after_durable_intent',
            automaticRedispatch: false,
          });
          this.journal.recordAdapterSessionActionExecutionProgress(
            execution.executionId,
            reconciling,
          );
          return reconciling;
        }
        const reauth = publicState(flowId, 'reauth_required', {
          executionId: execution.executionId,
          reasonCode: 'authenticated_pre_intent_approval_abandoned',
          dispatched: false,
          automaticRedispatch: false,
        });
        this.journal.abandonAdapterSessionActionExecution(execution.executionId, reauth);
        state.adapterActionProjection = null;
        state.adapterActionCandidate = null;
        state.adapterArguments = null;
        state.adapterIntent = null;
        state.adapterBinding = null;
        await state.mediated.close().catch(() => undefined);
        state.mediated = null;
        state.adapterCapabilitySession = null;
        return reauth;
      }
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        error?.code ?? 'authenticated_action_execution_failed',
        error instanceof AuthenticatedAdapterActionExecutionError
          ? error.message : 'authenticated action execution failed safely',
      );
    } finally {
      state.adapterExecutionInProgress = false;
    }
  }

  async #dispatchAdapterContinuation({ flowId, challenge, yes = false } = {}) {
    if (yes !== true) {
      throw new ColdFlowError(
        'approval_confirmation_required',
        'authenticated continuation execution requires explicit --yes approval',
      );
    }
    const durable = this.journal.readAuthFlow(flowId);
    const resumingReconciliation = durable?.phase === 'adapter_continuation_authorized';
    if (!durable || !new Set([
      'adapter_continuation_ready',
      'adapter_continuation_authorized',
    ]).has(durable.phase)) {
      throw new ColdFlowError(
        'adapter_continuation_execution_phase_invalid',
        'auth flow is not holding one unconsumed authenticated continuation approval',
      );
    }
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const state = this.flows.get(flowId);
    if (!state?.mediated || !state.adapterArguments || !state.adapterContinuation
      || !state.adapterContinuation.receipt || !this.lifecycleEngine
      || (resumingReconciliation && !state.adapterContinuation.executionId)) {
      throw new ColdFlowError(
        'adapter_continuation_execution_state_invalid',
        'live authenticated continuation execution state is unavailable',
      );
    }
    if (state.adapterExecutionInProgress) {
      throw new ColdFlowError(
        'adapter_session_continuation_consumed',
        'authenticated continuation execution is already in progress',
      );
    }
    state.adapterExecutionInProgress = true;
    let execution = null;
    try {
      let lifecycleStatus;
      if (resumingReconciliation) {
        execution = this.journal.readAdapterSessionContinuation(
          state.adapterContinuation.executionId,
        );
        if (!execution || execution.phase !== 'authorized'
          || execution.approvalChallenge !== challenge) {
          throw new ColdFlowError(
            'approval_challenge_mismatch',
            'approval challenge does not match the active continuation reconciliation',
          );
        }
        const child = this.journal.readJob(execution.childJobId);
        if (new Set(['dispatch_intent_durable', 'dispatching', 'verifying']).has(child?.phase)) {
          this.lifecycleEngine.reattachAuthenticatedRecoveryArguments({
            runId: execution.runId,
            arguments: state.adapterArguments,
          });
        }
        lifecycleStatus = await this.lifecycleEngine.resumeRun({ runId: execution.runId });
      } else {
        const authorizing = publicState(flowId, 'adapter_continuation_authorized', {
          continuationId: state.adapterContinuation.claim.continuationId,
          dispatched: false,
        });
        execution = this.journal.claimAdapterSessionContinuationExecution({
          flowId,
          challenge,
          publicState: authorizing,
        });
        state.adapterContinuation.executionId = execution.continuationId;
        lifecycleStatus = await this.lifecycleEngine.executePreparedEdge({
          runId: execution.runId,
          challenge,
          yes: true,
          authenticatedAdapterExecutionId: execution.continuationId,
        });
      }
      if (lifecycleStatus.status === 'edge_in_flight') {
        const reconciling = publicState(flowId, 'adapter_continuation_reconciliation_required', {
          continuationId: execution.continuationId,
          lifecycle: lifecycleStatus,
          dispatched: true,
          recovery: 'readback_only_after_durable_intent',
          automaticAdvance: false,
          automaticRedispatch: false,
        });
        this.journal.recordAdapterSessionContinuationProgress(
          execution.continuationId,
          reconciling,
        );
        return reconciling;
      }
      if (lifecycleStatus.status !== 'complete'
        || lifecycleStatus.cleanupAbsenceProved !== true) {
        const halted = publicState(flowId, 'adapter_lifecycle_halted', {
          continuationId: execution.continuationId,
          lifecycle: lifecycleStatus,
          reasonCode: lifecycleStatus.reasonCode
            ?? 'authenticated_continuation_not_verified',
          dispatched: lifecycleStatus.dispatched ?? false,
          automaticAdvance: false,
          automaticRedispatch: false,
        });
        this.journal.haltAdapterSessionContinuation(execution.continuationId, halted);
        return halted;
      }
      const run = this.journal.readLifecycleRun(execution.runId);
      const childJob = this.journal.readJob(execution.childJobId);
      const receipt = buildAuthenticatedAdapterContinuationExecution({
        continuationId: execution.continuationId,
        admission: state.adapterContinuation.receipt,
        lifecycleRun: run,
        childJob,
      });
      const settled = publicState(flowId, 'adapter_lifecycle_settled', {
        execution: receipt,
        dispatched: true,
        automaticAdvance: false,
        automaticRedispatch: false,
      });
      const completed = this.journal.completeAdapterSessionContinuationExecution({
        continuationId: execution.continuationId,
        receipt,
        publicState: settled,
      });
      state.adapterContinuation.executionReceipt = completed.execution;
      return settled;
    } catch (error) {
      if (execution) {
        const binding = this.journal.readSettlementBindingForJob(execution.childJobId);
        if (binding) {
          const reconciling = publicState(flowId, 'adapter_continuation_reconciliation_required', {
            continuationId: execution.continuationId,
            reasonCode: error?.code ?? 'authenticated_continuation_reconciliation_required',
            dispatched: true,
            recovery: 'readback_only_after_durable_intent',
            automaticAdvance: false,
            automaticRedispatch: false,
          });
          this.journal.recordAdapterSessionContinuationProgress(
            execution.continuationId,
            reconciling,
          );
          return reconciling;
        }
      }
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        error?.code ?? 'authenticated_adapter_continuation_execution_failed',
        error instanceof AuthenticatedAdapterPhaseContinuationError
          ? error.message : 'authenticated adapter continuation execution failed safely',
      );
    } finally {
      state.adapterExecutionInProgress = false;
    }
  }

  async #settleCheckpointedWarmTerminal(state, warm, { authPhase, reasonCode }) {
    const hasCheckpointEpoch = Object.prototype.hasOwnProperty.call(
      warm ?? {},
      'checkpointEpoch',
    );
    const hasCheckpointSha256 = Object.prototype.hasOwnProperty.call(
      warm ?? {},
      'checkpointSha256',
    );
    if (!this.checkpointKeyring) return null;
    await this.#reconcileAuthenticatedSessionAuthority(state.flowId);
    const checkpoint = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
    if (!hasCheckpointEpoch && !hasCheckpointSha256) {
      if (checkpoint === null) return null;
      throw new ColdFlowError(
        'authenticated_session_checkpoint_state_invalid',
        'durable checkpoint authority exists without its private warm-session marker',
      );
    }
    if (!hasCheckpointEpoch || !hasCheckpointSha256
      || !Number.isSafeInteger(warm.checkpointEpoch)
      || warm.checkpointEpoch < 1
      || !SHA256_HEX.test(warm.checkpointSha256 ?? '')) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_state_invalid',
        'checkpointed warm session identity is missing or invalid',
      );
    }
    if (!checkpoint || checkpoint.phase !== 'active'
      || checkpoint.checkpointEpoch !== warm.checkpointEpoch
      || checkpoint.capsuleSha256 !== warm.checkpointSha256
      || checkpoint.sessionGeneration !== state.sessionGeneration
      || checkpoint.sealedOwnerGeneration !== this.ownerGeneration) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_owner_lost',
        'authenticated session checkpoint changed before terminal settlement',
      );
    }
    if (!sameCheckpointHighWater(
      this.#localCheckpointHighWater(state.flowId),
      checkpointHighWater(checkpoint),
    )) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_high_water_mismatch',
        'checkpoint custody must match the durable head before terminal erasure',
      );
    }
    const durableBefore = this.journal.readAuthFlow(state.flowId);
    if (!durableBefore || durableBefore.phase !== 'authenticated_warm'
      || durableBefore.ownerGeneration !== this.ownerGeneration) {
      throw new ColdFlowError(
        'authenticated_session_checkpoint_owner_lost',
        'authenticated session flow changed before terminal settlement',
      );
    }
    const expectedCheckpointPhase = authPhase === 'expired' ? 'expired' : 'revoked';
    const expectedPublicState = {
      ...durableBefore.publicState,
      status: authPhase,
      reusable: false,
      restoreStatus: expectedCheckpointPhase,
      readbackOnly: checkpoint.readbackOnly,
      checkpointEpoch: checkpoint.checkpointEpoch,
      checkpointSha256: checkpoint.capsuleSha256,
      reasonCode,
      dispatched: false,
    };
    const options = {
      flowId: state.flowId,
      checkpointEpoch: checkpoint.checkpointEpoch,
      capsuleSha256: checkpoint.capsuleSha256,
      expectedOwnerGeneration: this.ownerGeneration,
      reasonCode,
      nowMs: this.now(),
    };
    let settlementError = null;
    try {
      if (authPhase === 'expired') {
        (await this.#mutateAuthenticatedSessionAuthority(state.flowId, () =>
          this.journal.expireAuthenticatedSessionCheckpoint(options)));
      } else {
        (await this.#mutateAuthenticatedSessionAuthority(state.flowId, () =>
          this.journal.revokeAuthenticatedSessionCheckpoint({ ...options, authPhase })));
      }
    } catch (error) {
      settlementError = error;
    }
    if (this.#isPostMutationAuthorityReconciliationError(settlementError)
      || this.#isAsyncAuthorityReconciliationError(settlementError)) {
      throw settlementError;
    }
    let durable = null;
    let erased = null;
    let current = null;
    let durableHighWater = null;
    try {
      durableHighWater = await this.#readCheckpointHighWater(state.flowId);
      durable = this.journal.readAuthFlow(state.flowId);
      erased = this.journal.readAuthenticatedSessionCheckpoint(
        state.flowId,
        checkpoint.checkpointEpoch,
      );
      current = this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId);
    } catch {
      if (settlementError) throw settlementError;
    }
    const terminalEvent = durable?.events.at(-1);
    const exactlySettled = durable?.phase === authPhase
      && durable.ownerGeneration === this.ownerGeneration
      && canonicalJson(durable.publicState) === canonicalJson(expectedPublicState)
      && terminalEvent?.phase === authPhase
      && canonicalJson(terminalEvent.detail) === canonicalJson(expectedPublicState)
      && erased?.flowId === state.flowId
      && erased.checkpointEpoch === checkpoint.checkpointEpoch
      && erased.sessionGeneration === checkpoint.sessionGeneration
      && erased.capsuleSha256 === checkpoint.capsuleSha256
      && erased.phase === expectedCheckpointPhase
      && erased.capsule === null
      && current === null
      && sameCheckpointHighWater(durableHighWater, checkpointHighWater(checkpoint));
    if (!exactlySettled) {
      if (settlementError) throw settlementError;
      throw new ColdFlowError(
        'authenticated_session_checkpoint_terminal_race',
        'authenticated session checkpoint terminal erasure was not durably proven',
      );
    }
    return (await this.#publishVisibleState(state, authPhase, durable.publicState));
  }

  #armWarmExpiry(state) {
    if (!state.warm || !state.mediated) return;
    clearTimeout(state.warm.timer);
    if (this.closing || state.checkpointPreservationDraining === true) {
      state.warm.timer = null;
      return;
    }
    const expiresAtMs = Math.min(
      state.warm.idleExpiresAtMs,
      state.warm.absoluteExpiresAtMs,
    );
    const delayMs = Math.max(1, expiresAtMs - this.now());
    state.warm.timer = setTimeout(() => {
      if (this.closing || state.checkpointPreservationDraining === true) return;
      this.#expireWarmSession(state).catch(() => undefined);
    }, delayMs);
    state.warm.timer.unref?.();
  }

  #armWarmPresence(state) {
    if (!state.warm || !state.mediated || state.closed) return;
    const warm = state.warm;
    clearTimeout(warm.presenceTimer);
    if (this.closing || state.checkpointPreservationDraining === true) {
      warm.presenceTimer = null;
      return;
    }
    const remainingAbsoluteMs = warm.absoluteExpiresAtMs - this.now();
    if (remainingAbsoluteMs <= 0) {
      if (warm.operationStartPending || warm.operationInProgress || warm.presenceInProgress) {
        warm.expireAfterOperation = true;
      } else {
        this.#expireWarmSession(state).catch(() => undefined);
      }
      return;
    }
    const delayMs = Math.min(this.warmPresenceIntervalMs, remainingAbsoluteMs);
    warm.presenceTimer = setTimeout(() => {
      if (state.warm !== warm || !state.mediated || state.closed
        || this.closing || state.checkpointPreservationDraining === true) return;
      if (warm.operationStartPending || warm.operationInProgress || warm.presenceInProgress) {
        if (this.now() >= Math.min(warm.idleExpiresAtMs, warm.absoluteExpiresAtMs)) {
          warm.expireAfterOperation = true;
        } else {
          this.#armWarmPresence(state);
        }
        return;
      }
      const presence = this.#performWarmPresence(state, warm);
      warm.presencePromise = presence;
      presence.catch(() => undefined).finally(() => {
        if (warm.presencePromise === presence) warm.presencePromise = null;
        if (state.warm !== warm || !state.mediated || state.closed
          || this.closing || state.checkpointPreservationDraining === true) return;
        if (warm.expireAfterOperation
          || this.now() >= Math.min(warm.idleExpiresAtMs, warm.absoluteExpiresAtMs)) {
          warm.expireAfterOperation = false;
          this.#expireWarmSession(state).catch(() => undefined);
        } else {
          this.#armWarmPresence(state);
        }
      });
    }, delayMs);
    warm.presenceTimer.unref?.();
  }

  async #performWarmPresence(state, warm) {
    if (state.warm !== warm || !state.mediated || state.closed) return;
    const mediated = state.mediated;
    warm.presenceInProgress = true;
    warm.lastPresenceAttemptAtMs = this.now();
    let response = null;
    try {
      response = await mediated.acquire({
        requestId: randomUUID(),
        sessionRef: state.mediated.sessionRef,
        method: warm.presencePlan.method,
        url: warm.presencePlan.url,
        purpose: 'application-presence',
        budget: { decodedBytes: warm.presencePlan.maximumDecodedBytes },
      });
      try {
        (await this.#assertWarmOwnerFence(state, warm, mediated));
      } catch (error) {
        await this.#discardWarmOwnerAfterFenceFailure(state, warm, mediated, error);
        throw error;
      }
      const evaluation = evaluateAuthenticatedSessionPresence({
        plan: warm.presencePlan,
        response,
      });
      try {
        (await this.#assertWarmOwnerFence(state, warm, mediated));
      } catch (error) {
        await this.#discardWarmOwnerAfterFenceFailure(state, warm, mediated, error);
        throw error;
      }
      if (evaluation.status === 'reauth_required') {
        await this.#settleWarmReauthentication(
          state,
          warm,
          null,
          evaluation.reasonCode,
        );
        return;
      }
      if (evaluation.status !== 'verified') {
        warm.consecutivePresenceFailures += 1;
        warm.lastPresenceAuthenticationVerified = false;
        return;
      }
      if (state.warm !== warm || !state.mediated || state.closed) return;
      const nowMs = this.now();
      warm.lastUsedAtMs = nowMs;
      warm.lastPresenceSuccessAtMs = nowMs;
      warm.lastPresenceAuthenticationVerified = evaluation.authenticationStateVerified === true;
      warm.consecutivePresenceFailures = 0;
      if (!warmHasCheckpointMarker(warm)) {
        warm.idleExpiresAtMs = Math.min(
          nowMs + this.warmIdleLifetimeMs,
          warm.absoluteExpiresAtMs,
        );
      }
      this.#armWarmExpiry(state);
    } catch (error) {
      await state.cleanupPromise;
      if (state.warm === warm
        && error?.code !== 'authenticated_session_owner_fence_lost') {
        warm.consecutivePresenceFailures += 1;
        warm.lastPresenceAuthenticationVerified = false;
      }
    } finally {
      response?.body?.fill(0);
      warm.presenceInProgress = false;
    }
  }

  #expireWarmSession(state) {
    const warm = state?.warm;
    if (!warm) return Promise.resolve(null);
    if (warm.expiryPromise) return warm.expiryPromise;
    const pending = this.#expireWarmSessionOnce(state);
    warm.expiryPromise = pending;
    this.#background.add(pending);
    const release = () => {
      this.#background.delete(pending);
      if (warm.expiryPromise === pending) warm.expiryPromise = null;
    };
    pending.then(release, release);
    return pending;
  }

  async #expireWarmSessionOnce(state) {
    if (!state?.warm) return null;
    const durable = this.journal.readAuthFlow(state.flowId);
    if (!durable || durable.phase !== 'authenticated_warm') return durable?.publicState ?? null;
    const nowMs = this.now();
    const absolute = nowMs >= state.warm.absoluteExpiresAtMs;
    const idle = nowMs >= state.warm.idleExpiresAtMs;
    if (!absolute && !idle) {
      this.#armWarmExpiry(state);
      return durable.publicState;
    }
    if (state.warm.operationStartPending || state.warm.operationInProgress
      || state.warm.presenceInProgress) {
      state.warm.expireAfterOperation = true;
      return durable.publicState;
    }
    clearTimeout(state.warm.timer);
    clearTimeout(state.warm.presenceTimer);
    const expired = publicState(state.flowId, 'expired', {
      sessionHandle: state.flowId,
      sessionGeneration: state.sessionGeneration,
      reasonCode: absolute ? 'authenticated_session_absolute_expired'
        : 'authenticated_session_idle_expired',
      reusable: false,
      dispatched: false,
    });
    const warm = state.warm;
    const owner = state.mediated;
    let terminal = null;
    let terminalError = null;
    try {
      terminal = (await this.#settleCheckpointedWarmTerminal(state, warm, {
        authPhase: 'expired',
        reasonCode: expired.reasonCode,
      })) ?? (await this.#transition(state, 'expired', expired));
    } catch (error) {
      terminalError = error;
      if (this.#warmCheckpointStatePresent(state, warm)) {
        this.#quarantineCheckpointFailure(state, error);
      }
    } finally {
      this.#purgeWarmOperations(state, { terminal: true });
      state.mediated = null;
      state.warm = null;
      await owner?.close().catch(() => undefined);
    }
    if (terminalError) throw terminalError;
    return terminal;
  }

  #purgeWarmOperations(state, { all = false, terminal = false } = {}) {
    const nowMs = this.now();
    for (const [operationId, record] of state.warmOperations) {
      const expired = Number.isSafeInteger(record.expiresAtMs)
        && nowMs >= record.expiresAtMs;
      const triggeringTerminalOperation = terminal
        && record.publicState?.status === 'in_progress'
        && (record.preserveThroughTerminal === true
          || state.warm?.terminalOperationId === operationId);
      if (all || expired || (terminal && record.publicState?.status === 'in_progress'
        && !triggeringTerminalOperation)) {
        clearTimeout(record.timer);
        record.publicState = null;
        state.warmOperations.delete(operationId);
      } else if (terminal && record.publicState?.status !== 'in_progress') {
        record.expiresAtMs = Math.min(
          record.expiresAtMs ?? Number.MAX_SAFE_INTEGER,
          nowMs + WARM_TERMINAL_RESULT_GRACE_MS,
        );
        clearTimeout(record.timer);
        record.timer = setTimeout(() => {
          record.publicState = null;
          state.warmOperations.delete(operationId);
        }, Math.max(1, record.expiresAtMs - nowMs));
        record.timer.unref?.();
      }
    }
  }

  async #publishWarmResult({
    flowId,
    operationId,
    sessionGeneration,
    result,
    canonical = false,
  }) {
    let serialized;
    let bytes;
    try {
      serialized = canonical ? canonicalJson(result) : JSON.stringify(result);
      if (typeof serialized !== 'string') throw new Error('not serializable');
      bytes = Buffer.from(serialized, 'utf8');
    } catch {
      throw new ColdFlowError(
        'authenticated_session_result_invalid',
        'authenticated session result is not serializable',
      );
    } finally {
      serialized = '';
    }
    try {
      if (bytes.length === 0 || bytes.length > MAX_WARM_RESULT_BYTES) {
        throw new ColdFlowError(
          'authenticated_session_result_too_large',
          'authenticated session result exceeds its private publication budget',
        );
      }
      const resultSha256 = sha256(bytes);
      let receipt;
      if (this.warmResultStore) {
        receipt = await this.warmResultStore.publish({
          flowId,
          operationId,
          sessionGeneration,
          bytes,
          resultSha256,
          resultBytes: bytes.length,
        });
      } else {
        receipt = {
          schema: 'apc-inline-test-session-result-receipt.v1',
          path: `apc-inline-test://${flowId}/${operationId}`,
          resultSha256,
          resultBytes: bytes.length,
          expiresAtMs: this.now() + DEFAULT_INLINE_WARM_RESULT_LIFETIME_MS,
          mode: 'memory',
        };
      }
      const normalized = normalizedWarmResultReceipt(receipt, {
        resultSha256,
        resultBytes: bytes.length,
        nowMs: this.now(),
      });
      if (!this.warmResultStore) {
        this.inlineWarmResults.set(`${flowId}:${operationId}`, {
          receipt: normalized,
          result,
        });
      }
      return normalized;
    } finally {
      bytes?.fill(0);
    }
  }

  async #discardPublishedWarmResult({ flowId, operationId, receipt }) {
    this.inlineWarmResults.delete(`${flowId}:${operationId}`);
    if (typeof this.warmResultStore?.discard !== 'function') return;
    await this.warmResultStore.discard({
      flowId,
      operationId,
      resultSha256: receipt?.resultSha256,
    });
  }

  async #settleAuthenticatedSessionOperation(options, assertLocal = null) {
    return await this.#mutateAuthenticatedSessionAuthority(options.flowId, () => {
      assertLocal?.();
      return this.journal.settleAuthenticatedSessionOperation(options);
    });
  }

  #presentWarmOperation(record) {
    if (!record || record.phase === 'acknowledged') {
      throw new ColdFlowError(
        'authenticated_session_operation_not_found',
        'authenticated session operation does not exist',
      );
    }
    if (record.phase === 'in_progress'
      && record.ownerGeneration !== this.ownerGeneration) {
      return {
        schema: 'apc-authenticated-session-operation.v1',
        operationId: record.operationId,
        sessionHandle: record.flowId,
        sessionGeneration: record.sessionGeneration,
        status: 'reconciliation_required',
        reasonCode: 'authenticated_session_operation_owner_lost',
        ...(record.publicState?.structuredSelection
          ? { structuredSelection: record.publicState.structuredSelection }
          : {}),
        operationStateSha256: record.stateSha256,
        automaticReplay: false,
        dispatched: null,
      };
    }
    const presented = {
      ...record.publicState,
      operationStateSha256: record.stateSha256,
      ...(record.resultSha256 ? { resultSha256: record.resultSha256 } : {}),
    };
    const inline = this.inlineWarmResults.get(`${record.flowId}:${record.operationId}`);
    if (record.phase === 'complete' && inline
      && inline.receipt.resultSha256 === record.resultSha256) {
      presented.result = inline.result;
    }
    return presented;
  }

  async #sourceActionScope(flowId, operationId) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const flow = this.journal.readAuthFlow(flowId);
    if (!flow || flow.ownerGeneration !== this.ownerGeneration) {
      throw new ColdFlowError(
        'auth_session_owner_lost',
        'authenticated source action is not owned by this cold-flow manager',
      );
    }
    const record = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!record || record.phase === 'acknowledged'
      || record.publicState?.structuredAction?.schema !== 'apc-structured-source-action-selection.v1'
      || typeof record.publicState?.sourceActionJobId !== 'string') {
      throw new ColdFlowError(
        'authenticated_source_action_operation_invalid',
        'authenticated source action has no exact claimed operation binding',
      );
    }
    const link = this.journal.readSourceSessionActionLink(flowId, operationId);
    const sourceActionJobId = record.publicState.sourceActionJobId;
    // Once preparation has created its durable child, the reserved child ID is
    // part of every custody fence.  A stale or substituted link must never
    // survive long enough to reach a source request or an approval mutation.
    if (link && (link.jobId !== sourceActionJobId
      || link.flowId !== flowId
      || link.operationId !== operationId
      || link.sessionGeneration !== record.sessionGeneration
      || link.ownerGeneration !== record.ownerGeneration
      || link.inputSha256 !== record.inputSha256)) {
      throw new ColdFlowError(
        'authenticated_source_action_context_detached',
        'authenticated source action link differs from its reserved durable claim',
      );
    }
    const state = this.flows.get(flowId);
    // A durable link owns the original custody scope.  Prefer it over a
    // possibly reauthenticated live session so old action status can safely
    // become owner-lost rather than attaching to a new account/session.
    const sessionScopeId = link?.sessionScopeId ?? state?.mediated?.sessionScopeId;
    if (typeof sessionScopeId !== 'string' || sessionScopeId.length === 0) {
      throw new ColdFlowError(
        'authenticated_source_action_session_unavailable',
        'authenticated source action has no live or durably linked session scope',
      );
    }
    return Object.freeze({
      flowId,
      operationId,
      sessionGeneration: record.sessionGeneration,
      ownerGeneration: record.ownerGeneration,
      inputSha256: record.inputSha256,
      sessionScopeId,
      sourceActionJobId,
    });
  }

  async #assertWarmSourceActionContext(scope, options = {}) {
    (await this.#reconcileAuthenticatedSessionAuthority(scope.flowId));
    return this.#assertLocalWarmSourceActionContext(scope, options);
  }

  #assertLocalSourceActionControl(scope) {
    const flow = this.journal.readAuthFlow(scope.flowId);
    const record = this.journal.readAuthenticatedSessionOperation(scope.flowId, scope.operationId);
    const link = this.journal.readSourceSessionActionLink(scope.flowId, scope.operationId);
    if (flow?.ownerGeneration !== this.ownerGeneration
      || this.authenticatedSessionAuthorityDriver !== null
        && this.journal.readPendingAuthenticatedSessionAuthorityExternalization(scope.flowId) !== null
      || record?.phase !== 'in_progress'
      || record.sessionGeneration !== scope.sessionGeneration
      || record.ownerGeneration !== scope.ownerGeneration
      || record.inputSha256 !== scope.inputSha256
      || record.publicState?.structuredAction?.schema !== 'apc-structured-source-action-selection.v1'
      || record.publicState?.sourceActionJobId !== scope.sourceActionJobId
      || link?.jobId !== scope.sourceActionJobId
      || link.flowId !== scope.flowId || link.operationId !== scope.operationId
      || link.sessionGeneration !== scope.sessionGeneration
      || link.ownerGeneration !== scope.ownerGeneration
      || link.inputSha256 !== scope.inputSha256
      || link.sessionScopeId !== scope.sessionScopeId) {
      throw new ColdFlowError('authenticated_source_action_context_detached',
        'source-action recovery has lost its exact durable control owner and original linked operation');
    }
    // Control ownership is intentionally distinct from the original immutable
    // operation owner. This grants no transport, cookie, approval or warm slot.
    return scope;
  }

  #assertLocalWarmSourceActionContext(scope, { requireExclusive = true } = {}) {
    if (this.closing) {
      throw new ColdFlowError(
        'auth_session_owner_closing',
        'authenticated session owner is no longer accepting source actions',
      );
    }
    const record = this.journal.readAuthenticatedSessionOperation(
      scope.flowId,
      scope.operationId,
    );
    if (!record || record.phase !== 'in_progress'
      || record.sessionGeneration !== scope.sessionGeneration
      || record.ownerGeneration !== scope.ownerGeneration
      || record.inputSha256 !== scope.inputSha256
      || record.publicState?.structuredAction?.schema !== 'apc-structured-source-action-selection.v1'
      || record.publicState?.sourceActionJobId !== scope.sourceActionJobId) {
      throw new ColdFlowError(
        'authenticated_source_action_context_detached',
        'authenticated source action differs from its durable session operation claim',
      );
    }
    const link = this.journal.readSourceSessionActionLink(scope.flowId, scope.operationId);
    // The private engine binds this context before its atomic preparation
    // creates the child link.  There is no source dispatch before that
    // preparation.  Once a link exists, every later fence must join it.
    if (link && (link.jobId !== scope.sourceActionJobId
      || link.flowId !== scope.flowId || link.operationId !== scope.operationId
      || link.sessionGeneration !== scope.sessionGeneration
      || link.ownerGeneration !== scope.ownerGeneration
      || link.inputSha256 !== scope.inputSha256
      || link.sessionScopeId !== scope.sessionScopeId)) {
      throw new ColdFlowError(
        'authenticated_source_action_context_detached',
        'authenticated source action link differs from its current durable custody scope',
      );
    }
    const state = this.flows.get(scope.flowId);
    const warm = state?.warm;
    const mediated = state?.mediated;
    if (!state || !warm || !mediated || mediated.sessionScopeId !== scope.sessionScopeId
      || warm.readbackOnly === true) {
      throw new ColdFlowError(
        'authenticated_source_action_session_unavailable',
        'authenticated source action no longer has its exact live warm session',
      );
    }
    this.#assertLocalWarmOwnerFence(state, warm, mediated);
    if (this.now() >= Math.min(warm.idleExpiresAtMs, warm.absoluteExpiresAtMs)) {
      throw new ColdFlowError(
        'authenticated_source_action_session_expired',
        'authenticated source action cannot use an expired warm session',
      );
    }
    if (requireExclusive === true
      && (!warm.operationInProgress || warm.operationId !== scope.operationId)) {
      throw new ColdFlowError(
        'authenticated_source_action_operation_not_exclusive',
        'authenticated source action does not hold the live warm-session operation slot',
      );
    }
    return scope;
  }

  /** Internal-only context factory.  The exported wrapper below invokes this
   * captured prototype implementation so an own-property replacement cannot
   * manufacture authority for a source-action engine port. */
  async bindSourceSessionActionContext(value = {}) {
    if (!COLD_FLOW_MANAGER_BRAND.has(this)) {
      throw new ColdFlowError(
        'authenticated_source_action_manager_invalid',
        'source action context requires a native cold-flow manager',
      );
    }
    const input = snapshotStructuredOperationOptions(value, ['flowId', 'operationId']);
    const scope = (await this.#sourceActionScope(input.flowId, input.operationId));
    const assertCurrent = async (options = {}) => {
      const checked = snapshotStructuredOperationOptions(options, ['requireExclusive']);
      await this.#assertWarmSourceActionContext(scope, {
        requireExclusive: checked.requireExclusive ?? true,
      });
      return this.#assertLocalWarmSourceActionContext(scope, {
        requireExclusive: checked.requireExclusive ?? true,
      });
    };
    const assertLocalCurrent = (options = {}) => {
      const checked = snapshotStructuredOperationOptions(options, ['requireExclusive']);
      return this.#assertLocalWarmSourceActionContext(scope, {
        requireExclusive: checked.requireExclusive ?? true,
      });
    };
    const mutate = async mutation => {
      if (typeof mutation !== 'function') {
        throw new ColdFlowError(
          'authenticated_source_action_mutation_invalid',
          'source action journal mutation must be a function',
        );
      }
      (await this.#assertWarmSourceActionContext(scope, { requireExclusive: true }));
      const result = await this.#mutateAuthenticatedSessionAuthority(scope.flowId, () => {
        this.#assertLocalWarmSourceActionContext(scope, { requireExclusive: true });
        const result = mutation();
        if (result !== null && result !== undefined
          && (typeof result === 'object' || typeof result === 'function')
          && typeof result.then === 'function') {
          Promise.resolve(result).catch(() => {});
          throw new ColdFlowError('authenticated_source_action_mutation_invalid',
            'source action journal mutation must complete synchronously');
        }
        return result;
      });
      this.#assertLocalWarmSourceActionContext(scope, { requireExclusive: true });
      return result;
    };
    const assertLocalControlCurrent = () => this.#assertLocalSourceActionControl(scope);
    const assertControlCurrent = async () => {
      await this.#reconcileAuthenticatedSessionAuthority(scope.flowId);
      return assertLocalControlCurrent();
    };
    const mutateControl = async mutation => {
      if (typeof mutation !== 'function') {
        throw new ColdFlowError('authenticated_source_action_mutation_invalid',
          'source action control mutation must be a function');
      }
      await assertControlCurrent();
      const result = await this.#mutateAuthenticatedSessionAuthority(scope.flowId, () => {
        assertLocalControlCurrent();
        const value = mutation();
        if (value !== null && value !== undefined
          && (typeof value === 'object' || typeof value === 'function')
          && typeof value.then === 'function') {
          Promise.resolve(value).catch(() => {});
          throw new ColdFlowError('authenticated_source_action_mutation_invalid',
            'source action control mutation must complete synchronously');
        }
        return value;
      });
      assertLocalControlCurrent();
      return result;
    };
    const isAuthorityReconciliationError = error => this.#isAsyncAuthorityReconciliationError(error)
      || this.#isPostMutationAuthorityReconciliationError(error);
    return Object.freeze({ scope, assertCurrent, assertLocalCurrent, mutate,
      assertControlCurrent, assertLocalControlCurrent, mutateControl, isAuthorityReconciliationError });
  }

  #sourceActionPublic(record, child = null) {
    if (!child) return this.#presentWarmOperation(record);
    return Object.freeze({
      schema: 'apc-authenticated-session-operation.v1',
      operationId: record.operationId,
      sessionHandle: record.flowId,
      sessionGeneration: record.sessionGeneration,
      // Pending source-child state must not be mistaken for terminal outer
      // result delivery.  The child status remains nested and digest-bound.
      status: 'in_progress',
      structuredAction: record.publicState.structuredAction,
      sourceActionJobId: record.publicState.sourceActionJobId,
      sourceAction: publicSourceActionChild(child),
      operationStateSha256: record.stateSha256,
      automaticReplay: false,
      dispatched: child.dispatched ?? null,
    });
  }

  async #sourceActionPort(flowId, operationId) {
    if (typeof this.engine?.bindSourceSessionAction !== 'function') {
      throw new ColdFlowError(
        'authenticated_source_action_engine_unavailable',
        'verified action engine does not expose the private source-action port',
      );
    }
    const port = await this.engine.bindSourceSessionAction(this, { flowId, operationId });
    if (!port || typeof port.start !== 'function' || typeof port.approve !== 'function'
      || typeof port.resume !== 'function' || typeof port.status !== 'function') {
      throw new ColdFlowError(
        'authenticated_source_action_engine_invalid',
        'verified action engine returned an invalid private source-action port',
      );
    }
    return port;
  }

  #registerWarmSourceActionSession(state, mediated) {
    if (state.sourceActionEngineSession === mediated) return;
    if (typeof this.engine?.registerSession !== 'function') {
      throw new ColdFlowError(
        'authenticated_source_action_engine_unavailable',
        'verified action engine cannot register the live warm session',
      );
    }
    this.engine.registerSession(mediated);
    state.sourceActionEngineSession = mediated;
  }

  async #withWarmSourceActionExclusive(state, operationId, work) {
    const warm = state?.warm;
    const mediated = state?.mediated;
    if (!warm || !mediated) {
      throw new ColdFlowError(
        'authenticated_source_action_session_unavailable',
        'authenticated source action has no live warm session',
      );
    }
    if ((warm.operationStartPending && warm.operationId !== operationId)
      || warm.operationInProgress
      || warm.presenceInProgress) {
      throw new ColdFlowError(
        'authenticated_session_busy',
        'authenticated session already has one in-flight operation',
      );
    }
    let release;
    warm.operationStartPending = true;
    warm.operationInProgress = true;
    warm.operationId = operationId;
    warm.operationPromise = new Promise(resolve => { release = resolve; });
    try {
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      return await work({ warm, mediated });
    } finally {
      warm.operationInProgress = false;
      warm.operationStartPending = false;
      if (warm.operationId === operationId) {
        warm.operationId = null;
        warm.operationPromise = null;
      }
      release?.();
      if (state.warm === warm && warm.expireAfterOperation) {
        warm.expireAfterOperation = false;
        await this.#expireWarmSession(state);
      }
    }
  }

  async #completeWarmSourceAction({ record, result }) {
    const key = `${record.flowId}:${record.operationId}`;
    const current = this.#sourceActionTerminalDeliveries.get(key);
    if (current) return current;
    if (this.closing) {
      throw new ColdFlowError(
        'auth_session_owner_closing',
        'authenticated session owner is closing before source-action result delivery',
      );
    }
    const delivery = this.#completeWarmSourceActionOnce({ record, result });
    this.#sourceActionTerminalDeliveries.set(key, delivery);
    try {
      return await delivery;
    } finally {
      if (this.#sourceActionTerminalDeliveries.get(key) === delivery) {
        this.#sourceActionTerminalDeliveries.delete(key);
      }
    }
  }

  async #completeWarmSourceActionOnce({ record, result }) {
    const assertDeliveryLocal = () => {
      const flow = this.journal.readAuthFlow(record.flowId);
      const exact = this.journal.readAuthenticatedSessionOperation(record.flowId, record.operationId);
      const link = this.journal.readSourceSessionActionLink(record.flowId, record.operationId);
      if (flow?.ownerGeneration !== this.ownerGeneration
        || !['in_progress', 'complete'].includes(exact?.phase)
        || exact.sessionGeneration !== record.sessionGeneration
        || exact.ownerGeneration !== record.ownerGeneration
        || exact.inputSha256 !== record.inputSha256
        || exact.publicState?.sourceActionJobId !== record.publicState?.sourceActionJobId
        || link?.jobId !== record.publicState?.sourceActionJobId
        || link.sessionGeneration !== record.sessionGeneration
        || link.ownerGeneration !== record.ownerGeneration
        || link.inputSha256 !== record.inputSha256
        || result?.jobId !== link.jobId || result?.capabilityId !== link.capabilityId
        || !this.#isSourceActionTerminal(result?.status)
        || canonicalJson(result) !== canonicalJson(this.journal.readJob(link.jobId)?.publicState)
        || this.authenticatedSessionAuthorityDriver !== null
          && this.journal.readPendingAuthenticatedSessionAuthorityExternalization(record.flowId) !== null) {
        throw new ColdFlowError('authenticated_source_action_context_detached',
          'terminal source-action delivery lost its exact owner, original link or child result');
      }
      return exact;
    };
    const assertDeliveryOwner = async () => {
      (await this.#reconcileAuthenticatedSessionAuthority(record.flowId));
      if (this.journal.readAuthFlow(record.flowId)?.ownerGeneration !== this.ownerGeneration) {
        throw new ColdFlowError('auth_session_owner_lost',
          'source-action result delivery lost its current durable session owner');
      }
    };
    (await assertDeliveryOwner());
    assertDeliveryLocal();
    const current = this.journal.readAuthenticatedSessionOperation(
      record.flowId,
      record.operationId,
    );
    const link = this.journal.readSourceSessionActionLink(record.flowId, record.operationId);
    if (!current || !['in_progress', 'complete'].includes(current.phase)
      || current.sessionGeneration !== record.sessionGeneration
      || current.ownerGeneration !== record.ownerGeneration
      || current.inputSha256 !== record.inputSha256
      || current.publicState?.sourceActionJobId !== record.publicState?.sourceActionJobId
      || link?.jobId !== record.publicState?.sourceActionJobId
      || link.sessionGeneration !== record.sessionGeneration
      || link.ownerGeneration !== record.ownerGeneration
      || link.inputSha256 !== record.inputSha256
      || result?.jobId !== link.jobId || result?.capabilityId !== link.capabilityId
      || !this.#isSourceActionTerminal(result?.status)
      || canonicalJson(result) !== canonicalJson(this.journal.readJob(link.jobId)?.publicState)) {
      throw new ColdFlowError(
        'authenticated_source_action_context_detached',
        'authenticated source action terminal result is detached from its durable claim',
      );
    }
    if (current.phase === 'complete') return this.#presentWarmOperation(current);
    const state = this.flows.get(record.flowId);
    // Delivery of an already terminal receipt is not network execution. Its
    // durable owner/link fences work after expiry, close, or replacement login.
    const pendingKey = `${record.flowId}:${record.operationId}`;
    const pending = this.#sourceActionPendingReceipts.get(pendingKey);
    const resultReceipt = pending?.receipt ?? await this.#publishWarmResult({
      flowId: record.flowId,
      operationId: record.operationId,
      sessionGeneration: record.sessionGeneration,
      // The child journal canonicalizes its receipt. Publish those same key
      // bytes on the first delivery as after a restart; object insertion order
      // must not turn a surviving, identical terminal result into a conflict.
      result,
      canonical: true,
    });
    try {
      (await assertDeliveryOwner());
      assertDeliveryLocal();
    } catch (error) {
      await this.#discardPublishedWarmResult({
        flowId: record.flowId,
        operationId: record.operationId,
        receipt: resultReceipt,
      }).catch(() => undefined);
      this.#sourceActionPendingReceipts.delete(pendingKey);
      throw error;
    }
    let settled;
    try {
      settled = (await this.#settleAuthenticatedSessionOperation({
        flowId: record.flowId,
        operationId: record.operationId,
        sessionGeneration: record.sessionGeneration,
        ownerGeneration: record.ownerGeneration,
        inputSha256: record.inputSha256,
        publicState: {
          schema: 'apc-authenticated-session-operation.v1',
          operationId: record.operationId,
          sessionHandle: record.flowId,
          sessionGeneration: record.sessionGeneration,
          status: 'complete',
          structuredAction: record.publicState.structuredAction,
          sourceActionJobId: record.publicState.sourceActionJobId,
          resultReceipt,
        },
      }, assertDeliveryLocal));
    } catch (error) {
      const observed = this.journal.readAuthenticatedSessionOperation(
        record.flowId,
        record.operationId,
      );
      if (observed?.phase === 'complete' && observed.resultSha256 === resultReceipt.resultSha256) {
        this.#sourceActionPendingReceipts.delete(pendingKey);
        return this.#presentWarmOperation(observed);
      }
      // Keep a successfully published receipt private and retry only its
      // durable commit on a later status call.  If another result won, remove
      // this publication rather than stranding an orphaned result file.
      this.#sourceActionPendingReceipts.set(pendingKey, {
        flowId: record.flowId,
        operationId: record.operationId,
        receipt: resultReceipt,
      });
      if (observed && observed.phase !== 'in_progress') {
        await this.#discardPublishedWarmResult({
          flowId: record.flowId,
          operationId: record.operationId,
          receipt: resultReceipt,
        }).catch(() => undefined);
        this.#sourceActionPendingReceipts.delete(pendingKey);
      }
      throw error;
    }
    this.#sourceActionPendingReceipts.delete(pendingKey);
    const memory = state?.warmOperations.get(record.operationId);
    if (memory) {
      memory.publicState = settled.publicState;
      memory.publicStateSha256 = settled.stateSha256;
    }
    return this.#presentWarmOperation(settled);
  }

  async #settleUnlinkedWarmSourceAction(record) {
    const settled = (await this.#settleAuthenticatedSessionOperation({
      flowId: record.flowId,
      operationId: record.operationId,
      sessionGeneration: record.sessionGeneration,
      ownerGeneration: record.ownerGeneration,
      inputSha256: record.inputSha256,
      publicState: {
        schema: 'apc-authenticated-session-operation.v1',
        operationId: record.operationId,
        sessionHandle: record.flowId,
        sessionGeneration: record.sessionGeneration,
        status: 'reauth_required',
        structuredAction: record.publicState.structuredAction,
        sourceActionJobId: record.publicState.sourceActionJobId,
        reasonCode: 'authenticated_source_action_preparation_interrupted',
        dispatched: false,
        automaticReplay: false,
      },
    }));
    return this.#presentWarmOperation(settled);
  }

  #isSourceActionTerminal(status) {
    return new Set([
      'postcondition_observed', 'unknown_outcome', 'expired', 'reauth_required',
      'failed', 'unsupported',
    ]).has(status);
  }

  async #drainSourceActionPrivateDeliveries() {
    await Promise.allSettled([...this.#sourceActionTerminalDeliveries.values()]);
    this.#sourceActionTerminalDeliveries.clear();
    const pending = [...this.#sourceActionPendingReceipts.entries()];
    let failed = false;
    await Promise.all(pending.map(async ([key, entry]) => {
      try {
        const durable = this.journal.readAuthenticatedSessionOperation(entry.flowId, entry.operationId);
        if (!(durable?.phase === 'complete' && durable.resultSha256 === entry.receipt.resultSha256)) {
          await this.#discardPublishedWarmResult({
            flowId: entry.flowId, operationId: entry.operationId, receipt: entry.receipt,
          });
        }
        if (this.#sourceActionPendingReceipts.get(key) === entry) this.#sourceActionPendingReceipts.delete(key);
      } catch { failed = true; }
    }));
    if (failed) throw new ColdFlowError('authenticated_source_action_result_cleanup_failed',
      'private source-action result cleanup failed; its exact retry receipt remains retained');
  }

  /** Start source-owned capture/admission and its pre-read under one warm
   * session slot.  The claimed outer operation stays in_progress while the
   * private engine job awaits approval; it is never a preparation-only result. */
  async startWarmSourceAction(inputValue = {}) {
    let operationId;
    let flowId;
    let structuredAction;
    let writeOperationId;
    let writeArguments;
    let readOperationId;
    let readArguments;
    let acceptedReadStatuses;
    let requestContract = null;
    let entryUrl = null;
    {
      const input = snapshotStructuredOperationOptions(inputValue, [
        'operationId', 'flowId', 'writeOperationId', 'writeArguments',
        'readOperationId', 'readArguments', 'acceptedReadStatuses', 'requestContract', 'entryUrl',
      ]);
      requestContract = input.requestContract ?? null;
      entryUrl = input.entryUrl ?? null;
      const captured = captureStructuredSourceActionOperation({
        writeOperationId: input.writeOperationId,
        writeArguments: input.writeArguments ?? {},
        readOperationId: input.readOperationId,
        readArguments: input.readArguments ?? {},
        acceptedReadStatuses: input.acceptedReadStatuses,
      });
      operationId = input.operationId ?? randomUUID();
      flowId = input.flowId;
      structuredAction = captured.binding;
      writeOperationId = captured.writeOperationId;
      writeArguments = captured.writeArguments;
      readOperationId = captured.readOperationId;
      readArguments = captured.readArguments;
      acceptedReadStatuses = captured.acceptedReadStatuses;
    }
    if (typeof operationId !== 'string'
      || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu.test(operationId)) {
      throw new ColdFlowError(
        'authenticated_session_operation_id_invalid',
        'authenticated source action operation ID is invalid',
      );
    }
    if (this.closing) throw new ColdFlowError(
      'auth_session_owner_closing', 'authenticated session owner is no longer accepting operations',
    );
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const inputSha256 = sha256(canonicalJson({
      kind: 'source_action', flowId, structuredAction,
      ...(requestContract ? { requestContractSha256: requestContractDigest(requestContract) } : {}),
    }));
    let durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const existing = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    const existingState = this.flows.get(flowId);
    if (existing) {
      if (existing.phase === 'acknowledged') throw new ColdFlowError(
        'authenticated_session_operation_already_acknowledged',
        'authenticated source action operation was already acknowledged',
      );
      if (existing.inputSha256 !== inputSha256) throw new ColdFlowError(
        'authenticated_session_operation_mismatch',
        'authenticated source action operation ID is bound to different input',
      );
      if (existing.sessionGeneration !== existingState?.sessionGeneration
        && existingState?.sessionGeneration !== undefined) throw new ColdFlowError(
        'authenticated_session_operation_generation_mismatch',
        'authenticated source action operation belongs to a different session generation',
      );
      if (existing.phase === 'in_progress'
        && existingState?.warmOperations.get(operationId)?.preparationInProgress !== true
        && !this.journal.readSourceSessionActionLink(flowId, operationId)) {
        return (await this.#settleUnlinkedWarmSourceAction(existing));
      }
      return this.#presentWarmOperation(existing);
    }
    const state = existingState;
    if (durable.phase === 'authenticated_warm' && state?.warm
      && this.now() >= Math.min(state.warm.idleExpiresAtMs, state.warm.absoluteExpiresAtMs)
      && !state.warm.operationStartPending && !state.warm.operationInProgress && !state.warm.presenceInProgress) {
      await this.#expireWarmSession(state);
      durable = this.journal.readAuthFlow(flowId);
    }
    if (new Set(['expired', 'reauth_required', 'session_closed']).has(durable.phase)) {
      return { schema: 'apc-authenticated-session-operation.v1', operationId, sessionHandle: flowId,
        status: durable.phase, reasonCode: durable.publicState?.reasonCode
          ?? 'authenticated_session_not_reusable', dispatched: false };
    }
    if (durable.phase !== 'authenticated_warm' || !state?.warm || !state.mediated) throw new ColdFlowError(
      'authenticated_session_phase_invalid', 'authenticated session is not warm and reusable',
    );
    if (state.warm.readbackOnly === true || durable.publicState?.readbackOnly === true
      || durable.publicState?.reusable === false) throw new ColdFlowError(
      'authenticated_session_readback_only', 'restored authenticated session is restricted to durable readback',
    );
    if (state.warm.operationStartPending || state.warm.operationInProgress || state.warm.presenceInProgress) {
      throw new ColdFlowError('authenticated_session_busy', 'authenticated session already has one in-flight operation');
    }
    const accepted = {
      schema: 'apc-authenticated-session-operation.v1', operationId, sessionHandle: flowId,
      sessionGeneration: state.sessionGeneration, status: 'in_progress', structuredAction,
      sourceActionJobId: randomUUID(), dispatched: null, automaticReplay: false,
    };
    const claim = (await this.#claimWarmOperation(state, {
        flowId, operationId, sessionGeneration: state.sessionGeneration,
        ownerGeneration: this.ownerGeneration, inputSha256, publicState: accepted,
      }));
    if (!claim.claimed) return this.#presentWarmOperation(claim.operation);
    const record = {
      flowId, operationId, ownerGeneration: this.ownerGeneration,
      inputSha256, sessionGeneration: state.sessionGeneration, publicState: accepted,
      publicStateSha256: claim.operation.stateSha256, promise: null, expiresAtMs: null,
      timer: null, preserveThroughTerminal: false, preparationInProgress: true,
    };
    state.warmOperations.set(operationId, record);
    state.warm.operationStartPending = true;
    state.warm.operationId = operationId;
    record.promise = Promise.resolve().then(async () => {
      await this.#withWarmSourceActionExclusive(state, operationId, async ({ warm, mediated }) => {
        (await this.#assertWarmOwnerFence(state, warm, mediated));
        this.#registerWarmSourceActionSession(state, mediated);
        const port = await this.#sourceActionPort(flowId, operationId);
        const captured = await captureAuthenticatedSourceActionInput({
          session: mediated, signer: this.engine.signer,
          writeOperationId, writeArguments, readOperationId, readArguments,
          acceptedReadStatuses,
          ...(requestContract ? { requestContract, ...(entryUrl ? { entryUrl } : {}) } : {}),
        });
        (await this.#assertWarmOwnerFence(state, warm, mediated));
        const started = await port.start(captured.engineInput);
        (await this.#assertWarmOwnerFence(state, warm, mediated));
        return this.#isSourceActionTerminal(started?.status)
          ? this.#completeWarmSourceAction({ record: claim.operation, result: started }) : started;
      });
    }).catch(async error => {
      if (this.#isPostMutationAuthorityReconciliationError(error)
        || this.#isAsyncAuthorityReconciliationError(error)) return;
      const current = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
      if (!current || current.phase !== 'in_progress') return;
      // Once the engine has atomically prepared the linked child, only that
      // child’s own no-retry recovery may classify it.  Do not overwrite a
      // possible durable approval or dispatch boundary with a local failure.
      if (this.journal.readSourceSessionActionLink(flowId, operationId)) return;
      const failed = {
        schema: 'apc-authenticated-session-operation.v1', operationId, sessionHandle: flowId,
        sessionGeneration: record.sessionGeneration, status: 'failed', structuredAction,
        sourceActionJobId: accepted.sourceActionJobId,
        reasonCode: typeof error?.code === 'string' ? error.code : 'authenticated_source_action_start_failed',
        dispatched: false, automaticReplay: false,
      };
      try {
        const settled = (await this.#settleAuthenticatedSessionOperation({
          flowId, operationId, sessionGeneration: record.sessionGeneration,
          ownerGeneration: this.ownerGeneration, inputSha256, publicState: failed,
        }));
        record.publicState = settled.publicState;
        record.publicStateSha256 = settled.stateSha256;
      } catch {}
    }).finally(() => {
      // Do not retain caller-owned values after the engine has snapshot-bound
      // them.  This is best-effort collection hygiene, not secure erasure.
      writeArguments = {}; readArguments = {}; acceptedReadStatuses = [];
      record.preparationInProgress = false;
      const active = state.warm;
      if (active?.operationId === operationId && !active.operationInProgress) {
        active.operationStartPending = false;
        active.operationId = null;
      }
      if (!this.journal.readSourceSessionActionLink(flowId, operationId)
        && this.journal.readAuthenticatedSessionOperation(flowId, operationId)?.phase !== 'in_progress') {
        state.warmOperations.delete(operationId);
      }
    });
    return this.#presentWarmOperation(claim.operation);
  }

  async #drainTerminalSourceActionControls(flowId) {
    const native = capturedAttemptJournalSourceActionMethods();
    const read = name => Reflect.apply(native[name], this.journal, [flowId]);
    const inventory = () => read('listPendingSourceSessionActionControls');
    const operations = inventory();
    if (operations.length === 0) return 0;
    // A queued terminal notification cannot borrow a substituted public read
    // to recover an actually warm child and authorize premature owner teardown.
    // Admission and inventory share the original journal's native readers.
    const flow = read('readAuthFlow');
    if (this.closing || flow?.ownerGeneration !== this.ownerGeneration
      || !WARM_SESSION_TERMINAL_PHASES.has(flow.phase)
      || this.flows.get(flowId)?.checkpointQuarantined === true
      || this.authenticatedSessionAuthorityDriver !== null
        && read('readPendingAuthenticatedSessionAuthorityExternalization') !== null) {
      throw new ColdFlowError('authenticated_source_action_terminal_drain_unavailable',
        'automatic owner shutdown cannot abandon unresolved source-action control');
    }
    // Terminal owner maintenance is control-only. Never invoke approval,
    // resume, source capture, or transport from this shutdown continuation.
    // A failed authority call escapes immediately; it is not retried here.
    for (const operationId of operations) {
      await this.#sourceActionStatus(flowId, operationId);
    }
    if (inventory().length !== 0) throw new ColdFlowError(
      'authenticated_source_action_terminal_drain_incomplete',
      'automatic owner shutdown still has unresolved source-action control',
    );
    return operations.length;
  }

  async #sourceActionStatus(flowId, operationId) {
    const key = `${flowId}:${operationId}`;
    const pending = this.#sourceActionStatusCalls.get(key);
    if (pending) return pending;
    const call = this.#sourceActionStatusOnce(flowId, operationId);
    this.#sourceActionStatusCalls.set(key, call);
    try { return await call; }
    finally {
      if (this.#sourceActionStatusCalls.get(key) === call) this.#sourceActionStatusCalls.delete(key);
    }
  }

  async warmSourceActionStatus({ flowId, operationId } = {}) {
    return await this.#sourceActionStatus(flowId, operationId);
  }

  async #sourceActionStatusOnce(flowId, operationId) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const record = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!record || record.phase === 'acknowledged') throw new ColdFlowError(
      'authenticated_session_operation_not_found', 'authenticated source action operation does not exist',
    );
    if (record.phase !== 'in_progress') return this.#presentWarmOperation(record);
    const flow = this.journal.readAuthFlow(flowId);
    if (!flow || flow.ownerGeneration !== this.ownerGeneration) {
      return this.#presentWarmOperation(record);
    }
    const state = this.flows.get(flowId);
    const link = this.journal.readSourceSessionActionLink(flowId, operationId);
    if (!link) {
      if (state?.warmOperations.get(operationId)?.preparationInProgress === true) {
        return this.#presentWarmOperation(record);
      }
      return (await this.#settleUnlinkedWarmSourceAction(record));
    }
    if (state?.warm && !state.warm.operationStartPending && !state.warm.operationInProgress
      && !state.warm.presenceInProgress
      && this.now() >= Math.min(state.warm.idleExpiresAtMs, state.warm.absoluteExpiresAtMs)) {
      await this.#expireWarmSession(state);
    }
    const port = await this.#sourceActionPort(flowId, operationId);
    const child = await port.status();
    const latest = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!latest || latest.phase === 'acknowledged') throw new ColdFlowError(
      'authenticated_session_operation_not_found', 'authenticated source action operation does not exist',
    );
    if (latest.phase !== 'in_progress') return this.#presentWarmOperation(latest);
    if (this.#isSourceActionTerminal(child?.status)) {
      // A terminal child has already crossed its own no-retry boundary.  A
      // concurrent status may share its in-flight receipt publication. Never
      // compete with a resume or require a new live network slot to deliver it.
      return this.#completeWarmSourceAction({ record: latest, result: child });
    }
    return this.#sourceActionPublic(latest, child);
  }

  async approveWarmSourceAction({ flowId, operationId, challenge, yes = false, humanGrant = null } = {}) {
    const record = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!record || record.phase === 'acknowledged') throw new ColdFlowError(
      'authenticated_session_operation_not_found', 'authenticated source action operation does not exist',
    );
    if (record.phase !== 'in_progress') return this.#presentWarmOperation(record);
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const flow = this.journal.readAuthFlow(flowId);
    if (!flow || flow.ownerGeneration !== this.ownerGeneration) {
      return this.#presentWarmOperation(record);
    }
    if (!this.journal.readSourceSessionActionLink(flowId, operationId)) {
      if (this.flows.get(flowId)?.warmOperations.get(operationId)?.preparationInProgress === true) {
        return this.#presentWarmOperation(record);
      }
      return (await this.#settleUnlinkedWarmSourceAction(record));
    }
    const state = this.flows.get(flowId);
    const result = await this.#withWarmSourceActionExclusive(state, operationId, async ({ warm, mediated }) => {
      const port = await this.#sourceActionPort(flowId, operationId);
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      const approved = await port.approve({ challenge, yes, ...(humanGrant ? { humanGrant } : {}) });
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      return this.#isSourceActionTerminal(approved?.status)
        ? this.#completeWarmSourceAction({ record, result: approved }) : approved;
    });
    return result?.schema === 'apc-authenticated-session-operation.v1'
      && result.status === 'complete' ? result : this.#sourceActionPublic(record, result);
  }

  /** The origin a flow's session is bound to, for the approval gate. Null when no live session holds it. */
  flowOrigin(flowId) {
    return this.flows.get(flowId)?.mediated?.origin ?? null;
  }

  /** REQUEST33: the signed operations of one page of a warm session, for an agent to choose a pair from. No write. */
  async warmRequestCatalog({ flowId, url } = {}) {
    const state = this.flows.get(flowId);
    const durable = this.journal.readAuthFlow(flowId);
    if (!durable || !state?.warm || !state.mediated || durable.phase !== 'authenticated_warm') {
      throw new ColdFlowError('authenticated_session_phase_invalid', 'authenticated session is not warm and reusable');
    }
    if (state.warm.operationStartPending || state.warm.operationInProgress || state.warm.presenceInProgress) {
      throw new ColdFlowError('authenticated_session_busy', 'authenticated session already has one in-flight operation');
    }
    const capture = await captureAuthenticatedDeploymentSession({ session: state.mediated,
      entryUrl: url ?? state.mediated.entryUrl, signer: this.engine.signer, operationScope: true });
    return requestPairingListing(requestCatalogListing(capture.operationCatalog, capture.compilerEvidence.result.operations),
      capture, this.engine.requestPairingStore, { scope: state.mediated, page: url ?? state.mediated.entryUrl });
  }

  async resumeWarmSourceAction({ flowId, operationId } = {}) {
    const record = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!record || record.phase === 'acknowledged') throw new ColdFlowError(
      'authenticated_session_operation_not_found', 'authenticated source action operation does not exist',
    );
    if (record.phase !== 'in_progress') return this.#presentWarmOperation(record);
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const flow = this.journal.readAuthFlow(flowId);
    if (!flow || flow.ownerGeneration !== this.ownerGeneration) {
      return this.#presentWarmOperation(record);
    }
    if (!this.journal.readSourceSessionActionLink(flowId, operationId)) {
      if (this.flows.get(flowId)?.warmOperations.get(operationId)?.preparationInProgress === true) {
        return this.#presentWarmOperation(record);
      }
      return (await this.#settleUnlinkedWarmSourceAction(record));
    }
    const state = this.flows.get(flowId);
    const result = await this.#withWarmSourceActionExclusive(state, operationId, async ({ warm, mediated }) => {
      const port = await this.#sourceActionPort(flowId, operationId);
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      const resumed = await port.resume();
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      return this.#isSourceActionTerminal(resumed?.status)
        ? this.#completeWarmSourceAction({ record, result: resumed }) : resumed;
    });
    return result?.schema === 'apc-authenticated-session-operation.v1'
      && result.status === 'complete' ? result : this.#sourceActionPublic(record, result);
  }

  async startWarmCompilation(inputValue = {}) {
    const input = snapshotStructuredOperationOptions(inputValue, [
      'operationId', 'flowId', 'url', 'intent', 'selectedOperationId', 'arguments', 'executeRead',
      'experimentalTaskPlanning',
    ]);
    let {
      operationId = randomUUID(), flowId, url = null, intent,
      selectedOperationId = null, arguments: suppliedArguments = {}, executeRead = false,
      experimentalTaskPlanning = false,
    } = input;
    if (experimentalTaskPlanning !== true && experimentalTaskPlanning !== false) {
      throw new ColdFlowError('app_task_planning_opt_in_required', 'experimental task planning must be explicit boolean');
    }
    if (experimentalTaskPlanning === true && selectedOperationId !== null) {
      throw new ColdFlowError(
        'structured_operation_selection_invalid',
        'experimental task planning cannot carry an explicit selectedOperationId',
      );
    }
    if (experimentalTaskPlanning !== true && intent !== undefined) {
      throw new ColdFlowError(
        'app_task_planning_opt_in_required',
        'structured warm compilation does not accept task intent without explicit experimental planning',
      );
    }
    const structuredSelection = experimentalTaskPlanning === true ? null
      : captureStructuredOperationSelection({
        selectedOperationId, arguments: suppliedArguments, executeRead,
      });
    let typedArguments = structuredSelection?.arguments
      ?? frozenCanonicalArguments(suppliedArguments);
    if (typeof operationId !== 'string' || !/^[0-9a-f-]{36}$/iu.test(operationId)) {
      throw new ColdFlowError(
        'authenticated_session_operation_id_invalid',
        'authenticated session operation ID is invalid',
      );
    }
    if (this.closing) {
      throw new ColdFlowError(
        'auth_session_owner_closing',
        'authenticated session owner is no longer accepting operations',
      );
    }
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const state = this.flows.get(flowId);
    let durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const inputSha256 = sha256(canonicalJson({
      flowId,
      url,
      ...(structuredSelection ? { structuredSelection: structuredSelection.binding } : {
        intent,
        argumentDigest: sha256(canonicalJson(typedArguments)),
        executeRead: executeRead === true,
        experimentalTaskPlanning: true,
      }),
    }));
    const existing = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (existing) {
      if (existing.phase === 'acknowledged') {
        throw new ColdFlowError(
          'authenticated_session_operation_already_acknowledged',
          'authenticated session operation was already completed and acknowledged',
        );
      }
      if (existing.inputSha256 !== inputSha256) {
        throw new ColdFlowError(
          'authenticated_session_operation_mismatch',
          'authenticated session operation ID is bound to different input',
        );
      }
      const activeGeneration = state?.sessionGeneration
        ?? durable.publicState?.sessionGeneration;
      if (Number.isSafeInteger(activeGeneration)
        && existing.sessionGeneration !== activeGeneration) {
        throw new ColdFlowError(
          'authenticated_session_operation_generation_mismatch',
          'authenticated session operation ID belongs to a different session generation',
        );
      }
      return this.#presentWarmOperation(await this.#recoverInterruptedSourceRead(existing));
    }
    if (durable.phase === 'authenticated_warm' && state?.warm
      && this.now() >= Math.min(
        state.warm.idleExpiresAtMs,
        state.warm.absoluteExpiresAtMs,
      ) && !state.warm.operationStartPending && !state.warm.operationInProgress
      && !state.warm.presenceInProgress) {
      await this.#expireWarmSession(state);
      durable = this.journal.readAuthFlow(flowId);
    }
    if (new Set(['expired', 'reauth_required', 'session_closed']).has(durable.phase)) {
      return {
        schema: 'apc-authenticated-session-operation.v1',
        operationId,
        sessionHandle: flowId,
        status: durable.phase,
        reasonCode: durable.publicState?.reasonCode ?? 'authenticated_session_not_reusable',
        dispatched: false,
      };
    }
    if (durable.phase !== 'authenticated_warm' || !state?.warm || !state.mediated) {
      throw new ColdFlowError(
        'authenticated_session_phase_invalid',
        'authenticated session is not warm and reusable',
      );
    }
    if (state.warm.readbackOnly === true
      || durable.publicState?.readbackOnly === true
      || durable.publicState?.reusable === false) {
      throw new ColdFlowError(
        'authenticated_session_readback_only',
        'restored authenticated session is restricted to durable readback',
      );
    }
    if (state.warm.operationStartPending
      || state.warm.operationInProgress || state.warm.presenceInProgress) {
      throw new ColdFlowError(
        'authenticated_session_busy',
        'authenticated session already has one in-flight compiler operation',
      );
    }
    const accepted = {
      schema: 'apc-authenticated-session-operation.v1',
      operationId,
      sessionHandle: flowId,
      sessionGeneration: state.sessionGeneration,
      status: 'in_progress',
      ...(structuredSelection ? { structuredSelection: structuredSelection.binding } : {}),
      // Admission is durable, but compilation may already be entering a read.
      // Until the owned continuation reports a concrete dispatch fact, this is
      // deliberately unknown rather than a false no-dispatch claim.
      dispatched: null,
      automaticReplay: false,
    };
    const claim = (await this.#claimWarmOperation(state, {
        flowId,
        operationId,
        sessionGeneration: state.sessionGeneration,
        ownerGeneration: this.ownerGeneration,
        inputSha256,
        publicState: accepted,
      }));
    if (!claim.claimed) {
      const raced = claim.operation;
      if (raced.phase === 'acknowledged') {
        throw new ColdFlowError(
          'authenticated_session_operation_already_acknowledged',
          'authenticated session operation was already completed and acknowledged',
        );
      }
      if (raced.inputSha256 !== inputSha256) {
        throw new ColdFlowError(
          'authenticated_session_operation_mismatch',
          'authenticated session operation ID is bound to different input',
        );
      }
      if (raced.sessionGeneration !== state.sessionGeneration) {
        throw new ColdFlowError(
          'authenticated_session_operation_generation_mismatch',
          'authenticated session operation ID belongs to a different session generation',
        );
      }
      return this.#presentWarmOperation(raced);
    }
    state.warm.operationStartPending = true;
    const record = {
      inputSha256,
      sessionGeneration: state.sessionGeneration,
      publicState: accepted,
      promise: null,
      expiresAtMs: null,
      timer: null,
      retrievedAtMs: null,
      preserveThroughTerminal: false,
      publicStateSha256: claim.operation.stateSha256,
    };
    state.warmOperations.set(operationId, record);
    const applySettledOperation = (settled) => {
      record.publicState = settled.publicState;
      record.publicStateSha256 = settled.stateSha256;
      record.preserveThroughTerminal = false;
    };
    let publishedSettlementState = null;
    let knownDispatched = null;
    record.promise = Promise.resolve().then(() => this.compileWarmSession({
      operationId,
      flowId,
      url,
      ...(experimentalTaskPlanning ? { intent } : {}),
      selectedOperationId: structuredSelection?.selectedOperationId ?? null,
      arguments: typedArguments,
      executeRead: structuredSelection?.executeRead ?? executeRead,
      experimentalTaskPlanning,
    }, ALREADY_ADMITTED_WARM_COMPILATION)).then(async (result) => {
      const executionDispatchCount = result?.compilation?.execution?.dispatchCount;
      if (Number.isSafeInteger(executionDispatchCount) && executionDispatchCount >= 0) {
        knownDispatched = executionDispatchCount > 0;
      } else if (typeof result?.dispatched === 'boolean') {
        knownDispatched = result.dispatched;
      }
      let settledState;
      if (result?.schema === 'uwc-auth-flow-status.v1') {
        settledState = {
          schema: 'apc-authenticated-session-operation.v1',
          operationId,
          sessionHandle: flowId,
          sessionGeneration: record.sessionGeneration,
          status: result.status,
          ...(structuredSelection ? { structuredSelection: structuredSelection.binding } : {}),
          reasonCode: result.reasonCode ?? 'authenticated_session_not_reusable',
          dispatched: knownDispatched,
          automaticReplay: false,
        };
      } else {
        const warmOwner = state.warm;
        const mediatedOwner = state.mediated;
        try {
          (await this.#assertWarmOwnerFence(state, warmOwner, mediatedOwner));
        } catch (error) {
          await this.#discardWarmOwnerAfterFenceFailure(
            state,
            warmOwner,
            mediatedOwner,
            error,
          );
          throw error;
        }
        const resultReceipt = await this.#publishWarmResult({
          flowId,
          operationId,
          sessionGeneration: record.sessionGeneration,
          result,
        });
        try {
          (await this.#assertWarmOwnerFence(state, warmOwner, mediatedOwner));
        } catch (error) {
          await this.#discardPublishedWarmResult({
            flowId,
            operationId,
            receipt: resultReceipt,
          }).catch(() => undefined);
          await this.#discardWarmOwnerAfterFenceFailure(
            state,
            warmOwner,
            mediatedOwner,
            error,
          );
          throw error;
        }
        settledState = {
          schema: 'apc-authenticated-session-operation.v1',
          operationId,
          sessionHandle: flowId,
          sessionGeneration: record.sessionGeneration,
          status: 'complete',
          ...(structuredSelection ? { structuredSelection: structuredSelection.binding } : {}),
          resultReceipt,
        };
        try {
          (await this.#assertWarmOwnerFence(state, warmOwner, mediatedOwner));
        } catch (error) {
          await this.#discardPublishedWarmResult({
            flowId,
            operationId,
            receipt: resultReceipt,
          }).catch(() => undefined);
          await this.#discardWarmOwnerAfterFenceFailure(
            state,
            warmOwner,
            mediatedOwner,
            error,
          );
          throw error;
        }
        publishedSettlementState = settledState;
      }
      const settled = (await this.#settleAuthenticatedSessionOperation({
        flowId,
        operationId,
        sessionGeneration: record.sessionGeneration,
        ownerGeneration: this.ownerGeneration,
        inputSha256,
        publicState: settledState,
      }));
      applySettledOperation(settled);
    }).catch(async (error) => {
      if (error?.code === 'authenticated_session_owner_fence_lost') return;
      if (this.#isPostMutationAuthorityReconciliationError(error)
        || this.#isAsyncAuthorityReconciliationError(error)) return;
      if (publishedSettlementState) {
        try {
          const settled = (await this.#settleAuthenticatedSessionOperation({
            flowId,
            operationId,
            sessionGeneration: record.sessionGeneration,
            ownerGeneration: this.ownerGeneration,
            inputSha256,
            publicState: publishedSettlementState,
          }));
          applySettledOperation(settled);
          return;
        } catch (settlementError) {
          if (this.#isPostMutationAuthorityReconciliationError(settlementError)
            || this.#isAsyncAuthorityReconciliationError(settlementError)) return;
          const current = this.journal.readAuthenticatedSessionOperation(
            flowId,
            operationId,
          );
          if (current && current.phase !== 'in_progress') {
            applySettledOperation(current);
            return;
          }
          // The private publication is complete, but durable settlement remains in-progress.
          // A later status call reconciles the deterministic spool without rerunning compilation.
          return;
        }
      }
      const failedState = {
        schema: 'apc-authenticated-session-operation.v1',
        operationId,
        sessionHandle: flowId,
        sessionGeneration: record.sessionGeneration,
        status: 'failed',
        reasonCode: typeof error?.code === 'string'
          ? error.code : 'authenticated_session_compile_failed',
        ...(structuredSelection ? { structuredSelection: structuredSelection.binding } : {}),
        message: error instanceof ColdFlowError
          ? error.message : 'authenticated session operation failed safely',
        dispatched: knownDispatched,
        automaticReplay: false,
      };
      const settled = (await this.#settleAuthenticatedSessionOperation({
        flowId,
        operationId,
        sessionGeneration: record.sessionGeneration,
        ownerGeneration: this.ownerGeneration,
        inputSha256,
        publicState: failedState,
      }));
      applySettledOperation(settled);
    }).finally(async () => {
      const warm = state.warm;
      if (warm) warm.operationStartPending = false;
      intent = '';
      typedArguments = {};
      if (this.authenticatedSessionAuthorityDriver === null) {
        state.warmOperations.delete(operationId);
      }
      if (warm && state.warm === warm && warm.expireAfterOperation
        && !warm.operationInProgress) {
        warm.expireAfterOperation = false;
        await this.#expireWarmSession(state);
      }
    });
    return this.#presentWarmOperation(claim.operation);
  }

  /**
   * Execute one freshly captured, source-authenticated read through the live
   * ambient-cookie warm-session owner.  This is deliberately a separate
   * operation from compilation: it has no URL, intent, planner, or caller
   * supplied transport/client hook.  The claimed public state retains only
   * the existing selection commitment; the response is published solely via
   * the private warm-result spool.
  */
  async startWarmSourceRead(inputValue = {}) {
    let operationId;
    let flowId;
    let selectedOperationId;
    let acceptedStatuses;
    let structuredSelection;
    let sourceReadBinding;
    // Keep the caller snapshot and full capture (which includes raw named
    // strings) in this synchronous scope.  Async continuations below retain
    // only the nonsecret selection/status commitments and typedArguments.
    let typedArguments;
    {
      const input = snapshotStructuredOperationOptions(inputValue, [
        'operationId', 'flowId', 'selectedOperationId', 'arguments', 'acceptedStatuses',
      ]);
      const captured = captureStructuredSourceReadOperation({
        selectedOperationId: input.selectedOperationId,
        arguments: input.arguments ?? {},
        acceptedStatuses: input.acceptedStatuses,
      });
      operationId = input.operationId ?? randomUUID();
      flowId = input.flowId;
      selectedOperationId = captured.selectedOperationId;
      acceptedStatuses = captured.acceptedStatuses;
      structuredSelection = captured.binding;
      sourceReadBinding = captured.sourceRead;
      typedArguments = captured.arguments;
    }
    if (typeof operationId !== 'string'
      || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu.test(operationId)) {
      throw new ColdFlowError(
        'authenticated_session_operation_id_invalid',
        'authenticated session operation ID is invalid',
      );
    }
    if (this.closing) {
      throw new ColdFlowError(
        'auth_session_owner_closing',
        'authenticated session owner is no longer accepting operations',
      );
    }
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const state = this.flows.get(flowId);
    let durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const inputSha256 = sha256(canonicalJson({
      kind: 'source_read',
      flowId,
      sourceRead: sourceReadBinding,
    }));
    const existing = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (existing) {
      if (existing.phase === 'acknowledged') {
        throw new ColdFlowError(
          'authenticated_session_operation_already_acknowledged',
          'authenticated session operation was already completed and acknowledged',
        );
      }
      if (existing.inputSha256 !== inputSha256) {
        throw new ColdFlowError(
          'authenticated_session_operation_mismatch',
          'authenticated session operation ID is bound to different input',
        );
      }
      const activeGeneration = state?.sessionGeneration
        ?? durable.publicState?.sessionGeneration;
      if (!Number.isSafeInteger(activeGeneration)
        || existing.sessionGeneration !== activeGeneration) {
        throw new ColdFlowError(
          'authenticated_session_operation_generation_mismatch',
          'authenticated session operation ID belongs to a different session generation',
        );
      }
      return this.#presentWarmOperation(await this.#recoverInterruptedSourceRead(existing));
    }
    if (durable.phase === 'authenticated_warm' && state?.warm
      && this.now() >= Math.min(
        state.warm.idleExpiresAtMs,
        state.warm.absoluteExpiresAtMs,
      ) && !state.warm.operationStartPending && !state.warm.operationInProgress
      && !state.warm.presenceInProgress) {
      await this.#expireWarmSession(state);
      durable = this.journal.readAuthFlow(flowId);
    }
    if (new Set(['expired', 'reauth_required', 'session_closed']).has(durable.phase)) {
      return {
        schema: 'apc-authenticated-session-operation.v1',
        operationId,
        sessionHandle: flowId,
        status: durable.phase,
        reasonCode: durable.publicState?.reasonCode ?? 'authenticated_session_not_reusable',
        dispatched: false,
      };
    }
    if (durable.phase !== 'authenticated_warm' || !state?.warm || !state.mediated) {
      throw new ColdFlowError(
        'authenticated_session_phase_invalid',
        'authenticated session is not warm and reusable',
      );
    }
    if (state.warm.readbackOnly === true
      || durable.publicState?.readbackOnly === true
      || durable.publicState?.reusable === false) {
      throw new ColdFlowError(
        'authenticated_session_readback_only',
        'restored authenticated session is restricted to durable readback',
      );
    }
    if (state.warm.operationStartPending
      || state.warm.operationInProgress || state.warm.presenceInProgress) {
      throw new ColdFlowError(
        'authenticated_session_busy',
        'authenticated session already has one in-flight compiler operation',
      );
    }
    const accepted = {
      schema: 'apc-authenticated-session-operation.v1',
      operationId,
      sessionHandle: flowId,
      sessionGeneration: state.sessionGeneration,
      status: 'in_progress',
      structuredSelection,
      // The response-status policy is committed in inputSha256 rather than
      // this legacy public journal shape.  It remains in the private result.
      dispatched: null,
      automaticReplay: false,
    };
    const claim = (await this.#claimWarmOperation(state, {
        flowId,
        operationId,
        sessionGeneration: state.sessionGeneration,
        ownerGeneration: this.ownerGeneration,
        inputSha256,
        publicState: accepted,
      }));
    if (!claim.claimed) {
      const raced = claim.operation;
      if (raced.phase === 'acknowledged') {
        throw new ColdFlowError(
          'authenticated_session_operation_already_acknowledged',
          'authenticated session operation was already completed and acknowledged',
        );
      }
      if (raced.inputSha256 !== inputSha256) {
        throw new ColdFlowError(
          'authenticated_session_operation_mismatch',
          'authenticated session operation ID is bound to different input',
        );
      }
      if (raced.sessionGeneration !== state.sessionGeneration) {
        throw new ColdFlowError(
          'authenticated_session_operation_generation_mismatch',
          'authenticated session operation ID belongs to a different session generation',
        );
      }
      return this.#presentWarmOperation(raced);
    }
    state.warm.operationStartPending = true;
    const record = {
      inputSha256,
      sessionGeneration: state.sessionGeneration,
      publicState: accepted,
      promise: null,
      expiresAtMs: null,
      timer: null,
      retrievedAtMs: null,
      preserveThroughTerminal: false,
      publicStateSha256: claim.operation.stateSha256,
    };
    state.warmOperations.set(operationId, record);
    const applySettledOperation = (settled) => {
      record.publicState = settled.publicState;
      record.publicStateSha256 = settled.stateSha256;
      record.preserveThroughTerminal = false;
    };
    let publishedSettlementState = null;
    let knownDispatched = null;
    let warm = null;
    let mediated = null;
    let released = false;
    let settleOperation = null;
    const releaseOperation = () => {
      if (released) return;
      released = true;
      if (warm) {
        warm.operationInProgress = false;
        if (warm.operationId === operationId) {
          warm.operationId = null;
          warm.operationPromise = null;
        }
      }
      settleOperation?.();
    };
    record.promise = Promise.resolve().then(async () => {
      warm = state.warm;
      mediated = state.mediated;
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      warm.operationInProgress = true;
      warm.operationId = operationId;
      warm.operationPromise = new Promise(resolve => { settleOperation = resolve; });
      const result = await executeAuthenticatedSourceOperationRead({
        session: mediated,
        signer: this.#sourceReadSigner,
        readEngine: this.readEngine,
        selectedOperationId,
        arguments: typedArguments,
        acceptedStatuses,
      });
      if (typeof result?.dispatched === 'boolean') knownDispatched = result.dispatched;
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      const nowMs = this.now();
      warm.lastUsedAtMs = nowMs;
      if (!warmHasCheckpointMarker(warm)) {
        warm.idleExpiresAtMs = Math.min(
          nowMs + this.warmIdleLifetimeMs,
          warm.absoluteExpiresAtMs,
        );
      }
      if (nowMs >= warm.absoluteExpiresAtMs) {
        warm.terminalOperationId = operationId;
        record.preserveThroughTerminal = true;
        warm.expireAfterOperation = true;
      } else {
        warm.expireAfterOperation = false;
        this.#armWarmExpiry(state);
      }
      (await this.#assertWarmOwnerFence(state, warm, mediated));
      const resultReceipt = await this.#publishWarmResult({
        flowId,
        operationId,
        sessionGeneration: record.sessionGeneration,
        result,
      });
      try {
        (await this.#assertWarmOwnerFence(state, warm, mediated));
      } catch (error) {
        await this.#discardPublishedWarmResult({
          flowId,
          operationId,
          receipt: resultReceipt,
        }).catch(() => undefined);
        await this.#discardWarmOwnerAfterFenceFailure(state, warm, mediated, error);
        throw error;
      }
      const settledState = {
        schema: 'apc-authenticated-session-operation.v1',
        operationId,
        sessionHandle: flowId,
        sessionGeneration: record.sessionGeneration,
        status: 'complete',
        structuredSelection,
        resultReceipt,
      };
      publishedSettlementState = settledState;
      const settled = (await this.#settleAuthenticatedSessionOperation({
        flowId,
        operationId,
        sessionGeneration: record.sessionGeneration,
        ownerGeneration: this.ownerGeneration,
        inputSha256,
        publicState: settledState,
      }));
      applySettledOperation(settled);
    }).catch(async (error) => {
      if (error?.code === 'authenticated_session_owner_fence_lost') return;
      if (this.#isPostMutationAuthorityReconciliationError(error)
        || this.#isAsyncAuthorityReconciliationError(error)) {
        this.#interruptedSourceReads.set(`${flowId}:${operationId}`, {
          inputSha256, sessionGeneration: record.sessionGeneration,
          ownerGeneration: this.ownerGeneration, dispatched: knownDispatched, finished: false,
        });
        return;
      }
      if (publishedSettlementState) {
        try {
          const settled = (await this.#settleAuthenticatedSessionOperation({
            flowId,
            operationId,
            sessionGeneration: record.sessionGeneration,
            ownerGeneration: this.ownerGeneration,
            inputSha256,
            publicState: publishedSettlementState,
          }));
          applySettledOperation(settled);
          return;
        } catch (settlementError) {
          if (this.#isPostMutationAuthorityReconciliationError(settlementError)
            || this.#isAsyncAuthorityReconciliationError(settlementError)) return;
          const current = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
          if (current && current.phase !== 'in_progress') {
            applySettledOperation(current);
          }
          return;
        }
      }
      if (typeof error?.dispatched === 'boolean') knownDispatched = error.dispatched;
      const failedState = {
        schema: 'apc-authenticated-session-operation.v1',
        operationId,
        sessionHandle: flowId,
        sessionGeneration: record.sessionGeneration,
        status: 'failed',
        reasonCode: typeof error?.code === 'string'
          ? error.code : 'authenticated_session_source_read_failed',
        structuredSelection,
        message: error instanceof ColdFlowError
          ? error.message : 'authenticated session source read failed safely',
        dispatched: knownDispatched,
        automaticReplay: false,
      };
      const settled = (await this.#settleAuthenticatedSessionOperation({
        flowId,
        operationId,
        sessionGeneration: record.sessionGeneration,
        ownerGeneration: this.ownerGeneration,
        inputSha256,
        publicState: failedState,
      }));
      applySettledOperation(settled);
    }).finally(async () => {
      releaseOperation();
      const interrupted = this.#interruptedSourceReads.get(`${flowId}:${operationId}`);
      if (interrupted?.inputSha256 === inputSha256) interrupted.finished = true;
      const activeWarm = state.warm;
      if (activeWarm) activeWarm.operationStartPending = false;
      // Drop ColdFlow's last raw-argument reference. JavaScript collection is
      // best-effort; this is not a secure-erasure claim for immutable strings.
      typedArguments = {};
      if (this.authenticatedSessionAuthorityDriver === null) {
        state.warmOperations.delete(operationId);
      }
      if (activeWarm && state.warm === activeWarm && activeWarm.expireAfterOperation
        && !activeWarm.operationInProgress) {
        activeWarm.expireAfterOperation = false;
        await this.#expireWarmSession(state);
      }
    });
    return this.#presentWarmOperation(claim.operation);
  }

  async warmCompilationStatus({ flowId, operationId } = {}) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const state = this.flows.get(flowId);
    const durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    let record = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!record || record.phase === 'acknowledged') {
      throw new ColdFlowError(
        'authenticated_session_operation_not_found',
        'authenticated session operation does not exist',
      );
    }
    if (record.phase === 'in_progress'
      && record.publicState?.structuredAction?.schema === 'apc-structured-source-action-selection.v1') {
      return this.warmSourceActionStatus({ flowId, operationId });
    }
    return this.#presentWarmOperation(await this.#recoverInterruptedSourceRead(record));
  }

  async validateWarmCompilationAcknowledgement({
    flowId,
    operationId,
    operationStateSha256,
  } = {}) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    const record = this.journal.readAuthenticatedSessionOperation(flowId, operationId);
    if (!record) {
      throw new ColdFlowError(
        'authenticated_session_operation_not_found',
        'authenticated session operation does not exist',
      );
    }
    if (record.phase === 'in_progress') {
      throw new ColdFlowError(
        'authenticated_session_operation_in_progress',
        'authenticated session operation cannot be acknowledged before completion',
      );
    }
    if (!SHA256_HEX.test(operationStateSha256 ?? '')
      || operationStateSha256 !== record.stateSha256) {
      throw new ColdFlowError(
        'authenticated_session_operation_ack_mismatch',
        'authenticated session operation acknowledgement digest does not match',
      );
    }
    return record;
  }

  async acknowledgeWarmCompilation({ flowId, operationId, operationStateSha256 } = {}) {
    const record = (await this.validateWarmCompilationAcknowledgement({
      flowId,
      operationId,
      operationStateSha256,
    }));
    const acknowledgement = (await this.#mutateAuthenticatedSessionAuthority(flowId, () =>
      this.journal.acknowledgeAuthenticatedSessionOperation({
        flowId,
        operationId,
        operationStateSha256,
      })));
    if (typeof this.warmResultStore?.discard === 'function') {
      const discarded = this.warmResultStore.discard({
        flowId,
        operationId,
        sessionGeneration: record.sessionGeneration,
        resultSha256: record.resultSha256,
        receipt: record.publicState?.resultReceipt ?? null,
      });
      if (discarded && typeof discarded.then === 'function') {
        throw new ColdFlowError(
          'authenticated_session_result_discard_invalid',
          'warm result discard must be synchronous for acknowledgement',
        );
      }
    }
    this.inlineWarmResults.delete(`${flowId}:${operationId}`);
    const state = this.flows.get(flowId);
    const inMemory = state?.warmOperations.get(operationId);
    clearTimeout(inMemory?.timer);
    state?.warmOperations.delete(operationId);
    this.#interruptedSourceReads.delete(`${flowId}:${operationId}`);
    return acknowledgement;
  }

  async #settleWarmReauthentication(state, warm, operationId, reasonCode) {
    const reauth = publicState(state.flowId, 'reauth_required', {
      sessionHandle: state.flowId,
      sessionGeneration: state.sessionGeneration,
      reasonCode,
      reusable: false,
      dispatched: false,
    });
    warm.terminalOperationId = operationId;
    const record = state.warmOperations.get(operationId);
    if (record) record.preserveThroughTerminal = true;
    clearTimeout(warm.timer);
    clearTimeout(warm.presenceTimer);
    const owner = state.mediated;
    let terminal = null;
    let terminalError = null;
    try {
      terminal = (await this.#settleCheckpointedWarmTerminal(state, warm, {
        authPhase: 'reauth_required',
        reasonCode,
      })) ?? (await this.#transition(state, 'reauth_required', reauth));
    } catch (error) {
      terminalError = error;
      if (this.#warmCheckpointStatePresent(state, warm)) {
        this.#quarantineCheckpointFailure(state, error);
      }
    } finally {
      this.#purgeWarmOperations(state, { terminal: true });
      state.mediated = null;
      state.warm = null;
      await owner?.close().catch(() => undefined);
    }
    if (terminalError) throw terminalError;
    return terminal;
  }

  async compileWarmSession(inputValue = {}, admission = null) {
    const input = snapshotStructuredOperationOptions(inputValue, [
      'operationId', 'flowId', 'url', 'intent', 'selectedOperationId', 'arguments', 'executeRead',
      'experimentalTaskPlanning',
    ]);
    const {
      operationId = randomUUID(), flowId, url = null, intent,
      selectedOperationId = null, arguments: suppliedArguments = {}, executeRead = false,
      experimentalTaskPlanning = false,
    } = input;
    if (experimentalTaskPlanning !== true && experimentalTaskPlanning !== false) {
      throw new ColdFlowError('app_task_planning_opt_in_required', 'experimental task planning must be explicit boolean');
    }
    if (experimentalTaskPlanning === true && selectedOperationId !== null) {
      throw new ColdFlowError(
        'structured_operation_selection_invalid',
        'experimental task planning cannot carry an explicit selectedOperationId',
      );
    }
    if (experimentalTaskPlanning !== true && intent !== undefined) {
      throw new ColdFlowError(
        'app_task_planning_opt_in_required',
        'structured warm compilation does not accept task intent without explicit experimental planning',
      );
    }
    const structuredSelection = experimentalTaskPlanning === true ? null
      : captureStructuredOperationSelection({
        selectedOperationId, arguments: suppliedArguments, executeRead,
      });
    const typedArguments = structuredSelection?.arguments
      ?? frozenCanonicalArguments(suppliedArguments);
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    if (this.authenticatedSessionAuthorityDriver !== null
      && admission !== ALREADY_ADMITTED_WARM_COMPILATION) {
      throw new ColdFlowError(
        'authenticated_session_operation_claim_required',
        'authority-externalized warm compilation requires one durable operation claim',
      );
    }
    let durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const state = this.flows.get(flowId);
    if (this.closing && admission !== ALREADY_ADMITTED_WARM_COMPILATION) {
      throw new ColdFlowError(
        'auth_session_owner_closing',
        'authenticated session owner is no longer accepting operations',
      );
    }
    if (durable.phase === 'authenticated_warm' && state?.warm) {
      await this.#expireWarmSession(state);
      durable = this.journal.readAuthFlow(flowId);
    }
    if (new Set(['expired', 'reauth_required', 'session_closed']).has(durable.phase)) {
      return durable.publicState;
    }
    if (durable.phase !== 'authenticated_warm') {
      throw new ColdFlowError(
        'authenticated_session_phase_invalid',
        'authenticated session is not warm and reusable',
      );
    }
    if (!state?.warm || !state.mediated) {
      return (await this.#settleLostOwner(durable));
    }
    if (state.warm.readbackOnly === true
      || durable.publicState?.readbackOnly === true
      || durable.publicState?.reusable === false) {
      throw new ColdFlowError(
        'authenticated_session_readback_only',
        'restored authenticated session is restricted to durable readback',
      );
    }
    const ownedPendingOperation = state.warm.operationStartPending
      && state.warmOperations.has(operationId);
    if ((state.warm.operationStartPending && !ownedPendingOperation)
      || state.warm.operationInProgress || state.warm.presenceInProgress) {
      throw new ColdFlowError(
        'authenticated_session_busy',
        'authenticated session already has one in-flight compiler operation',
      );
    }
    let entry;
    try {
      entry = new URL(url ?? state.warm.entryUrl);
    } catch {
      throw new ColdFlowError(
        'authenticated_session_url_invalid',
        'authenticated session compile URL is invalid',
      );
    }
    if (entry.origin !== state.mediated.origin || entry.username || entry.password) {
      throw new ColdFlowError(
        'authenticated_session_origin_mismatch',
        'authenticated session compile URL differs from its bound application origin',
      );
    }
    if (urlContainsAuthorityMaterial(entry)) {
      throw new ColdFlowError(
        'authenticated_session_capability_url_refused',
        'authenticated session compile URL contains authority-bearing material',
      );
    }
    if (executeRead === true && !this.readEngine) {
      throw new ColdFlowError(
        'verified_read_engine_unavailable',
        'authenticated session has no verified-read engine',
      );
    }
    const warm = state.warm;
    const mediated = state.mediated;
    let settleOperation;
    let released = false;
    warm.operationInProgress = true;
    warm.operationId = operationId;
    warm.operationPromise = new Promise(resolve => { settleOperation = resolve; });
    const releaseOperation = () => {
      if (released) return;
      released = true;
      warm.operationInProgress = false;
      settleOperation();
      if (warm.operationId === operationId) {
        warm.operationId = null;
        warm.operationPromise = null;
      }
    };
    try {
      const client = new AuthenticatedApplicationClient({
        provider: mediated,
        sessionRef: mediated.sessionRef,
        targetOrigin: mediated.origin,
      });
      const compileEntry = (candidate, entryLocatorExposure) => compileApplication({
        url: candidate,
        entryLocatorExposure,
        ...(structuredSelection ? {
          operationId: structuredSelection.selectedOperationId,
          experimentalTaskPlanning: false,
        } : { intent, experimentalTaskPlanning: true }),
        arguments: typedArguments,
        client,
        executeRead: structuredSelection?.executeRead ?? executeRead,
        readEngine: (structuredSelection?.executeRead ?? executeRead) ? this.readEngine : null,
        sessionScopeId: mediated.sessionScopeId,
      });
      let compilation;
      try {
        compilation = await compileEntry(entry.href, 'caller_input');
      } catch (error) {
        try {
          (await this.#assertWarmOwnerFence(state, warm, mediated));
        } catch (fenceError) {
          await this.#discardWarmOwnerAfterFenceFailure(
            state,
            warm,
            mediated,
            fenceError,
          );
          throw fenceError;
        }
        const redirectOrigin = error?.diagnostic?.redirectOrigin;
        const authenticationRedirect = error?.code
          === 'application_session_cross_origin_redirect_refused'
          && warm.authenticationOrigins.has(redirectOrigin);
        const authenticationChallenge = error?.code
          === 'application_session_authentication_challenge';
        const fallbackEligible = url === null && Boolean(warm.fallbackEntryUrl)
          && (authenticationRedirect || authenticationChallenge);
        if (!fallbackEligible) {
          if (authenticationRedirect || authenticationChallenge) {
            return this.#settleWarmReauthentication(
              state,
              warm,
              operationId,
              authenticationChallenge
                ? 'authenticated_session_login_challenge'
                : 'authenticated_session_login_redirect',
            );
          }
          throw error;
        }
        try {
          compilation = await compileEntry(warm.fallbackEntryUrl, 'session_private');
        } catch (fallbackError) {
          try {
            (await this.#assertWarmOwnerFence(state, warm, mediated));
          } catch (fenceError) {
            await this.#discardWarmOwnerAfterFenceFailure(
              state,
              warm,
              mediated,
              fenceError,
            );
            throw fenceError;
          }
          const redirectOrigin = fallbackError?.diagnostic?.redirectOrigin;
          const authenticationChallenge = fallbackError?.code
            === 'application_session_authentication_challenge';
          if (authenticationChallenge
            || (fallbackError?.code === 'application_session_cross_origin_redirect_refused'
              && warm.authenticationOrigins.has(redirectOrigin))) {
            return this.#settleWarmReauthentication(
              state,
              warm,
              operationId,
              authenticationChallenge
                ? 'authenticated_session_login_challenge'
                : 'authenticated_session_login_redirect',
            );
          }
          throw fallbackError;
        }
      }
      if (!compilation) {
        throw new ColdFlowError(
          'authenticated_session_compile_failed',
          'authenticated warm-session compilation failed safely',
        );
      }
      try {
        (await this.#assertWarmOwnerFence(state, warm, mediated));
      } catch (error) {
        await this.#discardWarmOwnerAfterFenceFailure(
          state,
          warm,
          mediated,
          error,
        );
        throw error;
      }
      const emittedCompilation = publicWarmCompilation(compilation);
      await assertWarmCompilationAuthorityErased(emittedCompilation, mediated);
      try {
        (await this.#assertWarmOwnerFence(state, warm, mediated));
      } catch (error) {
        await this.#discardWarmOwnerAfterFenceFailure(
          state,
          warm,
          mediated,
          error,
        );
        throw error;
      }
      if (compilation.acquisition?.entry?.status === 401) {
        return this.#settleWarmReauthentication(
          state,
          warm,
          operationId,
          'authenticated_session_unauthorized',
        );
      }
      const current = this.journal.readAuthFlow(flowId);
      if (state.closed || current?.phase !== 'authenticated_warm'
        || state.mediated === null || state.warm !== warm) {
        releaseOperation();
        return current?.publicState ?? publicState(flowId, 'reauth_required', {
          reasonCode: 'auth_session_owner_lost',
          dispatched: false,
        });
      }
      const nowMs = this.now();
      warm.lastUsedAtMs = nowMs;
      if (!warmHasCheckpointMarker(warm)) {
        warm.idleExpiresAtMs = Math.min(
          nowMs + this.warmIdleLifetimeMs,
          warm.absoluteExpiresAtMs,
        );
      }
      const absoluteExpired = nowMs >= warm.absoluteExpiresAtMs;
      releaseOperation();
      let sessionStatus = 'authenticated_warm';
      let reusable = true;
      if (absoluteExpired) {
        warm.terminalOperationId = operationId;
        const record = state.warmOperations.get(operationId);
        if (record) record.preserveThroughTerminal = true;
        warm.expireAfterOperation = true;
        sessionStatus = 'expired';
        reusable = false;
      } else {
        warm.expireAfterOperation = false;
        this.#armWarmExpiry(state);
      }
      return {
        schema: 'apc-authenticated-session-compilation.v1',
        status: compilation.status,
        operationId,
        sessionHandle: flowId,
        sessionStatus,
        sessionReused: true,
        reusable,
        idleExpiresAtMs: warm.idleExpiresAtMs,
        absoluteExpiresAtMs: warm.absoluteExpiresAtMs,
        authorityMaterialExposed: false,
        sessionLocatorExposed: true,
        sessionTransportMaterialExposed: false,
        compilation: emittedCompilation,
      };
    } catch (error) {
      await state.cleanupPromise;
      if (error instanceof ColdFlowError) throw error;
      throw new ColdFlowError(
        typeof error?.code === 'string' ? error.code : 'authenticated_session_compile_failed',
        'authenticated warm-session compilation failed safely',
      );
    } finally {
      releaseOperation();
      if (state.warm === warm && warm.expireAfterOperation) {
        warm.expireAfterOperation = false;
        await this.#expireWarmSession(state);
      }
    }
  }

  async closeWarmSession(flowId) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    let durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (durable.ownerGeneration !== this.ownerGeneration) return (await this.#settleLostOwner(durable));
    const state = this.flows.get(flowId);
    const originalWarm = state?.warm;
    const originalOwner = state?.mediated;
    if (state?.warm?.presenceInProgress) {
      clearTimeout(state.warm.presenceTimer);
      await state.warm.presencePromise?.catch(() => undefined);
      await this.#reconcileAuthenticatedSessionAuthority(flowId);
      durable = this.journal.readAuthFlow(flowId);
    }
    if (new Set(['session_closed', 'expired', 'reauth_required']).has(durable.phase)) {
      const cleanupError = await state?.cleanupPromise;
      if (cleanupError) {
        throw new ColdFlowError(
          'authenticated_session_close_failed',
          'authenticated session transport cleanup failed',
        );
      }
      return durable.publicState;
    }
    if (durable.phase !== 'authenticated_warm') {
      throw new ColdFlowError(
        'authenticated_session_phase_invalid',
        'authenticated session is not warm and reusable',
      );
    }
    if (!state?.warm || !state.mediated) return (await this.#settleLostOwner(durable));
    if (this.flows.get(flowId) !== state || state.warm !== originalWarm
      || state.mediated !== originalOwner || durable?.ownerGeneration !== this.ownerGeneration) {
      throw new ColdFlowError('auth_session_owner_lost',
        'warm session changed while awaiting close admission');
    }
    if (state.warm.operationStartPending || state.warm.operationInProgress) {
      throw new ColdFlowError(
        'authenticated_session_busy',
        'authenticated session has one in-flight compiler operation',
      );
    }
    clearTimeout(state.warm.timer);
    clearTimeout(state.warm.presenceTimer);
    const closed = publicState(flowId, 'session_closed', {
      sessionHandle: flowId,
      sessionGeneration: state.sessionGeneration,
      reusable: false,
      dispatched: false,
    });
    const warm = state.warm;
    const owner = state.mediated;
    let terminal = null;
    let terminalError = null;
    try {
      terminal = (await this.#settleCheckpointedWarmTerminal(state, warm, {
        authPhase: 'session_closed',
        reasonCode: 'authenticated_session_closed',
      })) ?? (await this.#transition(state, 'session_closed', closed));
    } catch (error) {
      terminalError = error;
      if (this.#warmCheckpointStatePresent(state, warm)) {
        this.#quarantineCheckpointFailure(state, error);
      }
    } finally {
      this.#purgeWarmOperations(state, { all: true });
      state.mediated = null;
      state.warm = null;
      state.cleanupPromise = owner.close().then(
        () => null,
        error => error,
      );
      state.cleanupError = await state.cleanupPromise;
    }
    if (terminalError) throw terminalError;
    if (state.cleanupError) {
      throw new ColdFlowError(
        'authenticated_session_close_failed',
        'authenticated session transport cleanup failed',
      );
    }
    return terminal;
  }

  async status(flowId) {
    (await this.#reconcileAuthenticatedSessionAuthority(flowId));
    let durable = this.journal.readAuthFlow(flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    const state = this.flows.get(flowId);
    if (durable.phase === 'mfa_required'
      && state?.pendingMfa
      && this.now() >= state.pendingMfa.expiresMs) {
      const expired = publicState(flowId, 'expired', {
        ...(state.warmSessionMode ? {
          sessionHandle: flowId,
          sessionGeneration: state.sessionGeneration,
        } : {}),
        reasonCode: 'mfa_expired',
        dispatched: false,
      });
      const pending = state.pendingMfa;
      try {
        await this.#transition(state, 'expired', expired, expired, () => {
          if (state.pendingMfa !== pending || pending.used || state.closed) {
            throw new ColdFlowError('mfa_state_invalid', 'status expiry lost its exact pending challenge');
          }
        });
        if (state.pendingMfa === pending) state.pendingMfa = null;
      } catch (error) {
        if (state.pendingMfa === pending) {
          if (this.#isPostMutationAuthorityReconciliationError(error)) state.pendingMfa = null;
          else pending.expired = true;
        }
        pending.reject(error);
        throw error;
      }
      pending.reject(new ColdFlowError('mfa_expired', 'MFA challenge expired'));
      durable = this.journal.readAuthFlow(flowId);
    }
    if (state?.checkpointQuarantined === true) {
      return state.checkpointFailure ?? publicState(flowId, 'failed', {
        reasonCode: 'authenticated_session_checkpoint_high_water_mismatch',
        dispatched: false,
      });
    }
    if (durable.phase === 'authenticated_warm' && state?.warm
      && this.now() >= Math.min(
        state.warm.idleExpiresAtMs,
        state.warm.absoluteExpiresAtMs,
      ) && !state.warm.operationStartPending && !state.warm.operationInProgress
      && !state.warm.presenceInProgress) {
      await this.#expireWarmSession(state).catch(() => undefined);
      durable = this.journal.readAuthFlow(flowId);
      if (state.checkpointQuarantined === true) {
        return state.checkpointFailure ?? publicState(flowId, 'failed', {
          reasonCode: 'authenticated_session_checkpoint_high_water_mismatch',
          dispatched: false,
        });
      }
    }
    if (!TERMINAL_PHASES.has(durable.phase)
      && (durable.ownerGeneration !== this.ownerGeneration || !this.flows.has(flowId))) {
      return (await this.#settleLostOwner(durable));
    }
    if (durable.phase === 'authenticated_warm'
      && (!state?.warm || !state.mediated)
      && this.journal.readCurrentAuthenticatedSessionCheckpoint(flowId)) {
      return {
        ...durable.publicState,
        reusable: false,
        restoreStatus: 'owner_join_required',
        reasonCode: 'auth_session_owner_lost',
        dispatched: false,
      };
    }
    if (durable.phase === 'authenticated_warm' && state?.warm && state.mediated) {
      try {
        this.#assertLocalWarmOwnerFence(state, state.warm, state.mediated);
      } catch (error) {
        await this.#discardWarmOwnerAfterFenceFailure(state, state.warm, state.mediated, error);
        return state.checkpointFailure ?? publicFailure(flowId, error);
      }
      return {
        ...durable.publicState,
        lastUsedAtMs: state.warm.lastUsedAtMs,
        idleExpiresAtMs: state.warm.idleExpiresAtMs,
        absoluteExpiresAtMs: state.warm.absoluteExpiresAtMs,
        operationStatus: state.warm.operationStartPending ? 'starting'
          : state.warm.operationInProgress ? 'in_progress'
            : state.warm.presenceInProgress ? 'presence_check' : 'idle',
        presence: {
          enabled: true,
          method: state.warm.presencePlan.method,
          transportKind: state.warm.presencePlan.sessionTransportKind,
          verificationMode: state.warm.presencePlan.verificationMode,
          planDigest: state.warm.presencePlan.planDigest,
          authenticationStateVerified:
            state.warm.lastPresenceAuthenticationVerified === true,
          intervalMs: this.warmPresenceIntervalMs,
          lastAttemptAtMs: state.warm.lastPresenceAttemptAtMs,
          lastTransportSuccessAtMs: state.warm.lastPresenceSuccessAtMs,
          consecutiveFailures: state.warm.consecutivePresenceFailures,
        },
      };
    }
    return durable.publicState;
  }

  async #settleLostOwner(durable) {
    (await this.#reconcileAuthenticatedSessionAuthority(durable.flowId));
    durable = this.journal.readAuthFlow(durable.flowId);
    if (!durable) throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    if (TERMINAL_PHASES.has(durable.phase)) return durable.publicState;
    if (durable.phase === 'authenticated_warm') {
      const checkpoint = this.journal.readCurrentAuthenticatedSessionCheckpoint(durable.flowId);
      if (checkpoint) {
        return {
          ...durable.publicState,
          reusable: false,
          restoreStatus: 'owner_join_required',
          reasonCode: 'auth_session_owner_lost',
          dispatched: false,
        };
      }
    }
    if (this.flows.has(durable.flowId)) {
      return publicState(durable.flowId, 'reauth_required', {
        sessionHandle: durable.flowId,
        reasonCode: 'auth_session_owner_replaced',
        reusable: false,
        dispatched: false,
      });
    }
    const result = publicState(durable.flowId, 'reauth_required', {
      reasonCode: 'auth_session_owner_lost',
      dispatched: false,
    });
    try {
      (await this.#mutateAuthenticatedSessionAuthority(durable.flowId, () =>
        this.journal.transitionAuthFlow(durable.flowId, 'reauth_required', result, {
          expectedOwnerGeneration: durable.ownerGeneration,
          expectedPhase: durable.phase,
          replacementOwnerGeneration: this.ownerGeneration,
        })));
      return result;
    } catch (error) {
      if (!new Set([
        'auth_flow_owner_generation_mismatch',
        'auth_flow_transition_race',
      ]).has(error?.code)) throw error;
      return this.journal.readAuthFlow(durable.flowId)?.publicState ?? result;
    }
  }

  async #transition(state, phase, value, durableValue = value, assertLocal = null) {
    (await this.#reconcileAuthenticatedSessionAuthority(state.flowId));
    const current = this.journal.readAuthFlow(state.flowId);
    if (!current) {
      throw new ColdFlowError('auth_flow_not_found', 'auth flow does not exist');
    }
    await this.#mutateAuthenticatedSessionAuthority(state.flowId, () => {
      assertLocal?.();
      return this.journal.transitionAuthFlow(state.flowId, phase, durableValue, {
        expectedOwnerGeneration: this.ownerGeneration,
        expectedPhase: current.phase,
      });
    });
    return (await this.#publishVisibleState(state, phase, value));
  }

  async waitForVisible(flowId, timeoutMs = 30_000) {
    const current = (await this.status(flowId));
    if (current.status !== 'authenticating') return current;
    const state = this.flows.get(flowId);
    if (!state) return (await this.status(flowId));
    const latest = this.journal.readAuthFlow(flowId);
    if (state.closed || this.closing || latest?.phase !== 'authenticating'
      || latest?.ownerGeneration !== this.ownerGeneration) return this.status(flowId);
    return new Promise((resolve, reject) => {
      const wrapped = value => {
        clearTimeout(timer);
        resolve(value);
      };
      const timer = setTimeout(() => {
        const index = state.waiters.indexOf(wrapped);
        if (index >= 0) state.waiters.splice(index, 1);
        reject(new ColdFlowError('auth_flow_timeout', 'auth flow did not reach a visible state'));
      }, timeoutMs);
      state.waiters.push(wrapped);
      // Publication may have won during the outer status return hop. Reuse
      // the awaited public projection; never release a raw unexternalized row.
      this.status(flowId).then(value => {
        if (value.status === 'authenticating') return;
        const index = state.waiters.indexOf(wrapped);
        if (index >= 0) { state.waiters.splice(index, 1); wrapped(value); }
      }, error => {
        const index = state.waiters.indexOf(wrapped);
        if (index >= 0) state.waiters.splice(index, 1);
        clearTimeout(timer);
        reject(error);
      });
    });
  }

  async #closePreservingAuthenticatedSessions({ failedStartupCleanup = false } = {}) {
    let closeError = null;
    const authorityFailureAtEntry = this.#latestAsyncAuthorityFailure;
    this.closing = true;
    for (const state of this.flows.values()) {
      const drainCheckpointedWarm = this.checkpointKeyring !== null
        && state.warm !== null && state.mediated !== null
        && this.#warmCheckpointStatePresent(state);
      state.checkpointPreservationDraining = drainCheckpointedWarm;
      state.closed = !drainCheckpointedWarm;
      clearTimeout(state.warm?.timer);
      clearTimeout(state.warm?.presenceTimer);
      state.pendingMfa?.reject(new ColdFlowError(
        'auth_session_owner_lost',
        'auth session owner closed',
      ));
      state.pendingMfa = null;
    }
    await Promise.allSettled(
      [...this.#pendingMfaContinuations, ...[...this.flows.values()].flatMap(state => [
        state.run,
        state.warm?.operationPromise,
        state.warm?.presencePromise,
        state.cleanupPromise,
        ...[...state.warmOperations.values()].map(record => record.promise),
      ]).filter(Boolean)],
    );
    await this.#drainBackground();
    try { await this.#drainSourceActionPrivateDeliveries(); } catch (error) { closeError ??= error; }
    for (const state of this.flows.values()) {
      clearTimeout(state.warm?.timer);
      clearTimeout(state.warm?.presenceTimer);
      if (state.warm) {
        state.warm.timer = null;
        state.warm.presenceTimer = null;
      }
    }
    for (const state of this.flows.values()) {
      const warm = state.warm;
      const owner = state.mediated;
      try {
        // A partially restored startup may own earlier restored flows even
        // though a later candidate failed. Teardown has no fresh recovery
        // authority: retain durable state and drain only local resources.
        if (failedStartupCleanup) continue;
        if (this.#latestAsyncAuthorityFailure !== authorityFailureAtEntry) {
          throw this.#latestAsyncAuthorityFailure.error;
        }
        (await this.#reconcileAuthenticatedSessionAuthority(state.flowId));
        const durable = this.journal.readAuthFlow(state.flowId);
        const checkpoint = this.checkpointKeyring
          ? this.journal.readCurrentAuthenticatedSessionCheckpoint(state.flowId)
          : null;
        const checkpointedWarm = durable?.phase === 'authenticated_warm'
          && checkpoint !== null;
        if (checkpointedWarm && state.checkpointQuarantined !== true) {
          if (!warm || !owner || durable.ownerGeneration !== this.ownerGeneration) {
            throw new ColdFlowError(
              'authenticated_session_checkpoint_owner_lost',
              'checkpointed authenticated session has no exact live owner to preserve',
            );
          }
          const nowMs = this.now();
          if (nowMs >= Math.min(warm.idleExpiresAtMs, warm.absoluteExpiresAtMs)) {
            (await this.#settleCheckpointedWarmTerminal(state, warm, {
              authPhase: 'expired',
              reasonCode: nowMs >= warm.absoluteExpiresAtMs
                ? 'authenticated_session_absolute_expired'
                : 'authenticated_session_idle_expired',
            }));
          } else {
            try {
              await this.#rotateWarmCheckpointForPreservedClose(state, warm, owner);
            } catch (error) {
              if (!this.#isAsyncAuthorityReconciliationError(error)) {
                (await this.#settleWarmCheckpointPreservationFailure(
                  state,
                  warm,
                  checkpoint,
                ));
              }
              throw error;
            }
          }
        } else if (durable && !TERMINAL_PHASES.has(durable.phase)
          && durable.ownerGeneration === this.ownerGeneration
          && !checkpointedWarm) {
          const lost = publicState(state.flowId, 'reauth_required', {
            reasonCode: 'auth_session_owner_lost',
            dispatched: false,
          });
          (await this.#mutateAuthenticatedSessionAuthority(state.flowId, () =>
            this.journal.transitionAuthFlow(state.flowId, 'reauth_required', lost, {
              expectedOwnerGeneration: this.ownerGeneration,
              expectedPhase: durable.phase,
            })));
        }
      } catch (error) {
        closeError ??= error;
        if (this.#warmCheckpointStatePresent(state, warm)) {
          try {
            this.#quarantineCheckpointFailure(state, error);
          } catch {}
        }
      } finally {
        state.closed = true;
        state.checkpointPreservationDraining = false;
        try {
          await owner?.close();
        } catch {
          closeError ??= new ColdFlowError(
            'authenticated_session_close_failed',
            'authenticated session transport cleanup failed',
          );
        }
        state.mediated = null;
        state.adapterBinding = null;
        state.adapterArguments = null;
        state.adapterIntent = null;
        state.adapterAdmission = null;
        state.adapterCapabilitySession = null;
        state.adapterExecution = null;
        state.adapterActionProjection = null;
        state.adapterActionCandidate = null;
        state.adapterContinuation = null;
        clearTimeout(warm?.timer);
        clearTimeout(warm?.presenceTimer);
        state.warm = null;
        this.#purgeWarmOperations(state, { all: true });
        state.warmOperations.clear();
      }
    }
    await this.#drainBackground();
    for (const state of this.flows.values()) {
      closeError ??= state.backgroundError;
      if (state.cleanupError) {
        closeError ??= new ColdFlowError('authenticated_session_close_failed',
          'authenticated session transport cleanup failed');
      }
      this.#releaseClosingWaiters(state);
    }
    this.flows.clear();
    this.#interruptedSourceReads.clear();
    this.inlineWarmResults.clear();
    if (closeError) throw closeError;
  }

  async close({ preserveCheckpointedSessions = false } = {}) {
    if (typeof preserveCheckpointedSessions !== 'boolean') {
      throw new ColdFlowError(
        'cold_flow_configuration_invalid',
        'checkpoint preservation option must be boolean',
      );
    }
    if (preserveCheckpointedSessions) {
      return this.#closePreservingAuthenticatedSessions();
    }
    const authorityFailureAtEntry = this.#latestAsyncAuthorityFailure;
    this.closing = true;
    let closeError = null;
    if (this.#asyncAuthority) {
      // Do not queue cleanup reconciliation behind an in-flight broker call
      // whose outcome is still unknown. Quiesce owned work, then compare the
      // private failure cut. A separate later close gets a fresh entry cut.
      for (const state of this.flows.values()) {
        state.closed = true;
        clearTimeout(state.warm?.timer);
        clearTimeout(state.warm?.presenceTimer);
        state.pendingMfa?.reject(new ColdFlowError('auth_session_owner_lost',
          'auth session owner closed'));
        state.pendingMfa = null;
      }
      await Promise.allSettled([...this.#pendingMfaContinuations, ...[...this.flows.values()].flatMap(state => [
        state.run, state.warm?.operationPromise, state.warm?.presencePromise,
        state.cleanupPromise, ...[...state.warmOperations.values()].map(record => record.promise),
      ]).filter(Boolean)]);
      await this.#drainBackground();
    }
    for (const state of this.flows.values()) {
      state.closed = true;
      clearTimeout(state.warm?.timer);
      clearTimeout(state.warm?.presenceTimer);
      try {
        if (this.#latestAsyncAuthorityFailure !== authorityFailureAtEntry) {
          throw this.#latestAsyncAuthorityFailure.error;
        }
        (await this.#reconcileAuthenticatedSessionAuthority(state.flowId));
        const durable = this.journal.readAuthFlow(state.flowId);
        if (durable && !TERMINAL_PHASES.has(durable.phase)
          && state.checkpointQuarantined !== true) {
          let checkpointSettled = false;
          if (durable.phase === 'authenticated_warm'
            && durable.ownerGeneration === this.ownerGeneration
            && this.#warmCheckpointStatePresent(state)) {
            checkpointSettled = true;
            try {
              (await this.#settleCheckpointedWarmTerminal(state, state.warm, {
                authPhase: 'reauth_required',
                reasonCode: 'auth_session_owner_lost',
              }));
            } catch (error) {
              this.#quarantineCheckpointFailure(state, error);
              closeError ??= error;
            }
          }
          const lost = publicState(state.flowId, 'reauth_required', {
            reasonCode: 'auth_session_owner_lost',
            dispatched: false,
          });
          if (!checkpointSettled && durable.ownerGeneration === this.ownerGeneration) {
            try {
              (await this.#mutateAuthenticatedSessionAuthority(state.flowId, () =>
                this.journal.transitionAuthFlow(state.flowId, 'reauth_required', lost, {
                  expectedOwnerGeneration: this.ownerGeneration,
                  expectedPhase: durable.phase,
                })));
            } catch (error) {
              if (!new Set([
                'auth_flow_owner_generation_mismatch',
                'auth_flow_transition_race',
              ]).has(error?.code)) {
                closeError ??= error;
              }
            }
          }
        }
      } catch (error) {
        closeError ??= error;
        if (this.#warmCheckpointStatePresent(state)) {
          try {
            this.#quarantineCheckpointFailure(state, error);
          } catch {
            // Cleanup must continue even if failure projection itself is unavailable.
          }
        }
      } finally {
        state.pendingMfa?.reject(new ColdFlowError(
          'auth_session_owner_lost',
          'auth session owner closed',
        ));
        state.pendingMfa = null;
      }
    }
    await Promise.allSettled(
      [...this.flows.values()].flatMap(state => [
        state.run,
        state.warm?.operationPromise,
        state.warm?.presencePromise,
        state.cleanupPromise,
        ...[...state.warmOperations.values()].map(record => record.promise),
      ]).filter(Boolean),
    );
    await this.#drainBackground();
    try { await this.#drainSourceActionPrivateDeliveries(); } catch (error) { closeError ??= error; }
    for (const state of this.flows.values()) {
      if (state.cleanupError) {
        closeError ??= new ColdFlowError(
          'authenticated_session_close_failed',
          'authenticated session transport cleanup failed',
        );
      }
      try {
        await state.mediated?.close();
      } catch {
        closeError ??= new ColdFlowError(
          'authenticated_session_close_failed',
          'authenticated session transport cleanup failed',
        );
      }
      state.mediated = null;
      state.adapterBinding = null;
      state.adapterArguments = null;
      state.adapterIntent = null;
      state.adapterAdmission = null;
      state.adapterCapabilitySession = null;
      state.adapterExecution = null;
      state.adapterActionProjection = null;
      state.adapterActionCandidate = null;
      state.adapterContinuation = null;
      clearTimeout(state.warm?.timer);
      clearTimeout(state.warm?.presenceTimer);
      state.warm = null;
      this.#purgeWarmOperations(state, { all: true });
      state.warmOperations.clear();
    }
    await this.#drainBackground();
    for (const state of this.flows.values()) {
      closeError ??= state.backgroundError;
      this.#releaseClosingWaiters(state);
    }
    this.flows.clear();
    this.#interruptedSourceReads.clear();
    this.inlineWarmResults.clear();
    if (closeError) throw closeError;
  }
}

// The startup-teardown capability is minted only alongside a new manager. It
// cannot be retrieved from an existing/public manager or a coordinator handle.
export function createCoordinatorColdFlowManager(options) {
  const manager = new ColdFlowManager(options);
  return Object.freeze({
    manager,
    closeAfterFailedStartup: COORDINATOR_FAILED_STARTUP_CLOSERS.get(manager),
    drainTerminalSourceActions: COORDINATOR_TERMINAL_SOURCE_DRAINS.get(manager),
  });
}

// Capture the native implementation once at module initialization.  The
// verified-action engine calls the exported wrapper; a substituted instance
// property cannot replace this private custody bridge.
const NATIVE_BIND_SOURCE_SESSION_ACTION_CONTEXT =
  ColdFlowManager.prototype.bindSourceSessionActionContext;

export function bindColdFlowSourceActionContext(manager, value = {}) {
  if (!COLD_FLOW_MANAGER_BRAND.has(manager)) {
    throw new ColdFlowError(
      'authenticated_source_action_manager_invalid',
      'source action context requires a native cold-flow manager',
    );
  }
  return Reflect.apply(NATIVE_BIND_SOURCE_SESSION_ACTION_CONTEXT, manager, [value]);
}
