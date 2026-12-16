import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  AUTHENTICATED_SESSION_TRANSPORT_KINDS,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import {
  validateApplicationDevActionPackage,
  validateApplicationDevActionPackageForRecovery,
} from './application-dev-action-package.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import { validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import {
  validateApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  validateApplicationBrokerLifecycleReadSecurityAttestation,
} from './application-broker-lifecycle-read-security.mjs';
import {
  compileApplicationBrokerLifecycleSecurityPreflight,
  lifecycleBrokerCandidateId,
} from './application-broker-lifecycle-security.mjs';
import { compileApplicationSecurityPreflight } from './application-security-materialization.mjs';
import { validateApplicationSecurityMaterializationCommitment } from './application-security-lease.mjs';
import { lowerApplicationProtocolHypothesis } from './application-hypothesis-lowering.mjs';
import { validateClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import { materializeOperationGraphActionRequest } from './operation-graph-action-lowering.mjs';
import {
  compilePublicOmitFetchContractReconciliation,
} from './public-omit-fetch-reconciliation.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function exactBodyIdentity(body) {
  if (body === null || body === undefined) return { bodySha256: sha256(Buffer.alloc(0)), bodyBytes: 0 };
  if (!Buffer.isBuffer(body)) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_request_body_invalid',
      'application action dispatch body must be one exact byte buffer',
    );
  }
  return { bodySha256: sha256(body), bodyBytes: body.length };
}

export class ApplicationActionBrokerSessionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationActionBrokerSessionError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_session_binding_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function applicationSecurityTransport(session) {
  try {
    return requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.APPLICATION_SECURITY,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
      ],
    });
  } catch {
    return null;
  }
}

function requireBrokerSecurityIntent(candidate, { transportKind, effect } = {}) {
  const rawIntent = candidate?.template?.headerSecurityIntent;
  const intent = rawIntent ? validateApplicationHeaderSecurityIntent(rawIntent) : null;
  const bearerRecipes = intent?.intents?.filter(item => item.kind === 'broker_bearer'
    && item.headerName === 'authorization' && item.scheme === 'bearer') ?? [];
  const sessionRecipes = intent?.intents?.filter(item => new Set([
    'ambient_session_cookie_transport', 'session_cookie_echo',
    'session_document_token_echo',
  ]).has(item.kind)) ?? [];
  const bearerSession = transportKind
    === AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER;
  const authenticatedCookieSession = transportKind
    === AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE;
  if (authenticatedCookieSession && effect === false && !intent) return null;
  const ambientRecipes = sessionRecipes
    .filter(item => item.kind === 'ambient_session_cookie_transport');
  const bearerCompatible = bearerSession
    && intent?.schema === 'apc-application-header-security-intent.v1'
    && bearerRecipes.length === 1 && ambientRecipes.length === 0;
  const authenticatedCompatible = authenticatedCookieSession && (
    intent?.schema === 'apc-application-header-security-intent.v2'
      ? bearerRecipes.length === 0 && ambientRecipes.length === 1
      : intent?.schema === 'apc-application-header-security-intent.v1'
        && bearerRecipes.length === 0 && ambientRecipes.length === 0
        && sessionRecipes.length >= 1
      );
  if (!intent || !(bearerCompatible || authenticatedCompatible)) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_broker_security_unproved',
      'broker launch requires an exact value-free authority recipe compatible with its live session kind',
    );
  }
  return intent;
}

function sameCompiledAction(left, right) {
  return canonicalJson({
    graph: left.graph,
    effectPolicy: left.effectPolicy,
    settlement: left.settlement,
  }) === canonicalJson({
    graph: right.graph,
    effectPolicy: right.effectPolicy,
    settlement: right.settlement,
  });
}

function candidateFetchContract(candidate) {
  if (candidate?.template?.fetchContract === undefined
    || candidate.template.fetchContract === null) return null;
  try {
    return validateApplicationFetchContract(candidate.template.fetchContract, {
      method: candidate.template.method,
    });
  } catch (error) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_fetch_contract_invalid',
      `application action source Fetch contract is invalid: ${error.message}`,
    );
  }
}

class BoundApplicationActionSession {
  #session;
  #routes;
  #effectDispatches = new Set();
  #lifecyclePhaseBinder;
  #activeLifecycleEffectKey = null;
  #closed = false;

  constructor(session, routes, {
    materialSourceReads = 0,
    lifecyclePhaseBinder = null,
  } = {}) {
    this.#session = session;
    this.#routes = routes;
    this.origin = session.origin;
    this.entryUrl = session.entryUrl;
    this.sessionRef = session.sessionRef;
    this.sessionScopeId = session.sessionScopeId;
    this.accountBinding = JSON.parse(canonicalJson(session.accountBinding));
    this.destinationTransportWitness = session.destinationTransportWitness ?? null;
    this.providerName = 'apc_application_action_broker_session';
    this.preflightNetworkRequests = materialSourceReads;
    this.#lifecyclePhaseBinder = lifecyclePhaseBinder;
  }

  async bindApplicationBrokerLifecyclePhase(request = {}) {
    if (this.#closed) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_session_closed',
        'bound application action session is closed',
      );
    }
    if (typeof this.#lifecyclePhaseBinder !== 'function') {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_binding_unavailable',
        'bound application action session has no lifecycle phase binder',
      );
    }
    if (this.#activeLifecycleEffectKey !== null
      && !this.#effectDispatches.has(this.#activeLifecycleEffectKey)) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_phase_unsettled',
        'a lifecycle phase cannot be replaced before its one effect route is consumed',
      );
    }
    const bound = await this.#lifecyclePhaseBinder(request);
    if (!bound || !(bound.routes instanceof Map)
      || typeof bound.effectDispatchKey !== 'string'
      || !bound.binding || !bound.operationValueFlowAttestation) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_binding_invalid',
        'lifecycle phase binder returned an invalid exact-route set',
      );
    }
    this.#routes.clear();
    for (const [key, route] of bound.routes) this.#routes.set(key, route);
    this.#activeLifecycleEffectKey = bound.effectDispatchKey;
    this.preflightNetworkRequests = bound.materialSourceReads;
    return {
      binding: JSON.parse(canonicalJson(bound.binding)),
      operationValueFlowAttestation:
        JSON.parse(canonicalJson(bound.operationValueFlowAttestation)),
    };
  }

  async acquire() {
    throw new ApplicationActionBrokerSessionError(
      'application_action_acquisition_refused',
      'bound application action sessions expose only the compiled graph operations',
    );
  }

  #burnReadyAmbientCookieLease(route = null) {
    const routes = [...this.#routes.values()];
    const candidates = route
      ? [route, ...routes.filter(candidate => candidate !== route)]
      : routes;
    for (const candidate of candidates) {
      if (candidate?.effect !== true
        || candidate.bindingReceipt?.schema
          !== 'apc-application-security-binding-receipt.v2'
        || candidate.dispatchLeaseState !== 'ready') continue;
      const cancelled = this.#session.cancelApplicationSecurityMaterialization?.({
        bindingReceipt: candidate.bindingReceipt,
      }) ?? false;
      if (cancelled) candidate.dispatchLeaseState = 'consumed_failed';
    }
  }

  async dispatch(request = {}) {
    if (this.#closed) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_session_closed',
        'bound application action session is closed',
      );
    }
    let target;
    try {
      target = new URL(request.url);
    } catch {
      this.#burnReadyAmbientCookieLease();
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_invalid',
        'application action request URL is invalid',
      );
    }
    const route = this.#routes.get(`${request.method}\0${target.href}`);
    if (!route || request.bodySha256 !== route.bodySha256) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_unbound',
        'application action request is outside its live broker security binding',
      );
    }
    if (request.credentialsMode !== undefined
      && request.credentialsMode !== route.credentialsMode) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_credentials_mode_mismatch',
        'application action transport mode differs from its shipped-source binding',
      );
    }
    let bodyIdentity;
    try {
      bodyIdentity = exactBodyIdentity(request.body);
    } catch (error) {
      this.#burnReadyAmbientCookieLease(route);
      throw error;
    }
    if (bodyIdentity.bodySha256 !== route.bodySha256
      || bodyIdentity.bodyBytes !== route.bodyBytes) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_unbound',
        'application action body bytes differ from the bound graph request',
      );
    }
    if (route.effect && this.#effectDispatches.has(route.effectDispatchKey)) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_effect_replay_refused',
        'bound application action session permits one dispatch per exact effect route',
      );
    }
    if (route.effect && route.materialSetAttestation !== null
      && (typeof route.materialSetAttestation !== 'object'
        || Array.isArray(route.materialSetAttestation))) {
      const pending = route.materialSetAttestation === 'pending';
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        pending
          ? 'application_action_material_set_pending'
          : 'application_action_material_set_consumed',
        pending
          ? 'effect dispatch cannot overtake a pending D1 material-set attestation'
          : 'effect dispatch cannot follow a failed or consumed D1 material-set attestation',
      );
    }
    const d1b = route.bindingReceipt?.schema
      === 'apc-application-security-binding-receipt.v2';
    if (route.effect && d1b
      && (!route.materialSetAttestation
        || typeof route.materialSetAttestation !== 'object'
        || Array.isArray(route.materialSetAttestation)
        || route.attestedExecution === null
        || route.dispatchLeaseState !== 'ready')) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_d1c_lease_required',
        'ambient-cookie effect dispatch requires its attested fresh one-use lease',
      );
    }
    let requestHeadersJson;
    try {
      requestHeadersJson = canonicalJson(request.headers);
    } catch (error) {
      this.#burnReadyAmbientCookieLease(route);
      throw error;
    }
    if (route.effect && route.attestedExecution !== null
      && (requestHeadersJson !== route.attestedExecution.headersJson
        || request.bodySha256 !== route.attestedExecution.bodySha256
        || bodyIdentity.bodyBytes !== route.attestedExecution.bodyBytes
        || request.requestDigest !== route.attestedExecution.requestDigest)) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_attested_request_mismatch',
        'effect request changed after its exact D1 material-set attestation',
      );
    }
    if (route.effect) this.#effectDispatches.add(route.effectDispatchKey);
    if (route.bindingReceipt === null) {
      return this.#session.dispatch({ ...request, credentialsMode: route.credentialsMode });
    }
    const ownedBody = request.body === null || request.body === undefined
      ? null : Buffer.from(request.body);
    try {
      const response = await this.#session.dispatchWithApplicationSecurity({
        bindingReceipt: route.bindingReceipt,
        securityMaterialization: route.securityMaterialization,
        method: request.method,
        url: target.href,
        headers: request.headers,
        body: ownedBody,
        requestDigest: request.requestDigest,
        maxResponseBytes: request.maxResponseBytes,
        credentialsMode: route.credentialsMode,
      });
      if (d1b) route.dispatchLeaseState = 'consumed';
      return response;
    } catch (error) {
      if (d1b) route.dispatchLeaseState = 'consumed_failed';
      throw error;
    } finally {
      ownedBody?.fill(0);
    }
  }

  bindApplicationSecurityMaterialization(request = {}) {
    if (this.#closed) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_session_closed',
        'bound application action session is closed',
      );
    }
    let target;
    try {
      target = new URL(request.url);
    } catch {
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_invalid',
        'application action request URL is invalid',
      );
    }
    const route = this.#routes.get(`${request.method}\0${target.href}`);
    if (!route || request.bodySha256 !== route.bodySha256 || route.effect !== true) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_unbound',
        'application action materialization is outside its live effect binding',
      );
    }
    if (route.bindingReceipt.materialEpochs.length === 0) return null;
    const materialization = this.#session.sealApplicationSecurityMaterialization({
      bindingReceipt: route.bindingReceipt,
      method: request.method,
      url: target.href,
      headers: request.headers,
      bodySha256: request.bodySha256,
      requestDigest: request.requestDigest,
    });
    route.securityMaterialization = validateApplicationSecurityMaterializationCommitment(materialization);
    return route.securityMaterialization;
  }

  async attestApplicationSecurityMaterialization(request = {}) {
    if (this.#closed) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_session_closed',
        'bound application action session is closed',
      );
    }
    let target;
    try {
      target = new URL(request.url);
    } catch {
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_invalid',
        'application action request URL is invalid',
      );
    }
    const route = this.#routes.get(`${request.method}\0${target.href}`);
    if (!route || request.bodySha256 !== route.bodySha256
      || request.bodyBytes !== route.bodyBytes || route.effect !== true
      || route.bindingReceipt === null
      || typeof this.#session.attestApplicationSecurityMaterialization !== 'function') {
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_unbound',
        'D1 material-set attestation is outside its live effect security binding',
      );
    }
    if (route.materialSetAttestation !== null) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_material_set_replay_refused',
        'D1 material-set attestation may be issued only once per bound effect route',
      );
    }
    route.materialSetAttestation = 'pending';
    try {
      const baseHeaders = JSON.parse(route.baseHeadersJson);
      const publicProofs = request.publicHeaderProofs;
      const lifecycleRoute = route.securityBindingKind === 'lifecycle_phase';
      if (!Array.isArray(publicProofs)
        || (lifecycleRoute ? publicProofs.length !== 0 : publicProofs.length !== 1)) {
        throw new ApplicationActionBrokerSessionError(
          'application_action_public_augmentation_invalid',
          lifecycleRoute
            ? 'lifecycle D1 effect request cannot add a public header after compilation'
            : 'D1 effect request requires exactly one proved public augmentation',
        );
      }
      const [proof] = publicProofs;
      const expectedHeaders = lifecycleRoute ? baseHeaders : {
        ...baseHeaders,
        [proof?.headerName]: request.headers?.[proof?.headerName],
      };
      if (canonicalJson(request.headers) !== canonicalJson(expectedHeaders)
        || !lifecycleRoute && (proof?.kind !== 'provider_idempotency_header'
          || proof.headerName !== 'idempotency-key'
          || !SHA256_HEX.test(proof.valueSha256 ?? '')
          || typeof request.headers?.[proof.headerName] !== 'string'
          || sha256(request.headers[proof.headerName]) !== proof.valueSha256)) {
        throw new ApplicationActionBrokerSessionError(
          'application_action_public_augmentation_invalid',
          lifecycleRoute
            ? 'lifecycle D1 effect request differs from the exact compiled public request'
            : 'D1 effect request is not the sole exact provider Idempotency-Key augmentation',
        );
      }
      const attestation = await this.#session.attestApplicationSecurityMaterialization({
        bindingReceipt: route.bindingReceipt,
        method: request.method,
        url: target.href,
        headers: request.headers,
        bodySha256: request.bodySha256,
        bodyBytes: request.bodyBytes,
        requestDigest: request.requestDigest,
        erasedRequestSha256: request.erasedRequestSha256,
        publicHeaderProofs: request.publicHeaderProofs,
      });
      route.materialSetAttestation = attestation;
      route.attestedExecution = {
        headersJson: canonicalJson(request.headers),
        bodySha256: request.bodySha256,
        bodyBytes: request.bodyBytes,
        requestDigest: request.requestDigest,
      };
      route.dispatchLeaseState = route.bindingReceipt.schema
        === 'apc-application-security-binding-receipt.v2' ? 'attested' : 'unavailable';
      return attestation;
    } catch (error) {
      route.materialSetAttestation = 'consumed_failed';
      throw error;
    }
  }

  async attestApplicationSecurityMaterializationEvidence(request = {}) {
    let target;
    try {
      target = new URL(request.url);
    } catch {
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_invalid',
        'application action request URL is invalid',
      );
    }
    const route = this.#routes.get(`${request.method}\0${target.href}`);
    if (!route || route.effect !== true || route.bindingReceipt === null
      || route.securityPreflight === null) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_unbound',
        'D1 job evidence is outside its exact live effect security binding',
      );
    }
    const materializationAttestation = await this
      .attestApplicationSecurityMaterialization(request);
    if (route.securityBindingKind === 'lifecycle_phase') {
      return {
        schema: 'apc-application-security-lifecycle-bound-materialization-evidence.v1',
        candidateId: route.candidateId,
        nodeId: route.nodeId,
        lifecycleDigest: route.lifecycleDigest,
        phaseIndex: route.phaseIndex,
        phaseRole: route.phaseRole,
        operationValueFlowAttestationSha256:
          route.operationValueFlowAttestation.attestationSha256,
        bindingReceipt: JSON.parse(canonicalJson(route.bindingReceipt)),
        securityPreflight: JSON.parse(canonicalJson(route.securityPreflight)),
        materializationAttestation,
        destinationTransportWitness: JSON.parse(canonicalJson(this.destinationTransportWitness)),
        targetRequests: 0,
        mutationDispatches: 0,
        authorityValuesPresent: false,
        dispatchAuthority: false,
      };
    }
    const d1b = route.bindingReceipt.schema
      === 'apc-application-security-binding-receipt.v2';
    return {
      schema: d1b
        ? 'apc-application-security-bound-materialization-evidence.v2'
        : 'apc-application-security-bound-materialization-evidence.v1',
      ...(d1b ? {
        securityTransportMode: route.bindingReceipt.securityTransportMode,
        ambientTransportProofSha256:
          route.bindingReceipt.ambientTransportProofSha256,
      } : {}),
      candidateId: route.candidateId,
      nodeId: route.nodeId,
      bindingReceipt: JSON.parse(canonicalJson(route.bindingReceipt)),
      securityPreflight: JSON.parse(canonicalJson(route.securityPreflight)),
      materializationAttestation,
      destinationTransportWitness: JSON.parse(canonicalJson(this.destinationTransportWitness)),
      targetRequests: 0,
      mutationDispatches: 0,
      authorityValuesPresent: false,
      dispatchAuthority: false,
    };
  }

  async revalidateApplicationSecurityMaterialization(request = {}) {
    if (this.#closed) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_session_closed',
        'bound application action session is closed',
      );
    }
    let target;
    try {
      target = new URL(request.url);
    } catch {
      this.#burnReadyAmbientCookieLease();
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_invalid',
        'application action request URL is invalid',
      );
    }
    const route = this.#routes.get(`${request.method}\0${target.href}`);
    if (!route || request.bodySha256 !== route.bodySha256 || route.effect !== true) {
      this.#burnReadyAmbientCookieLease(route);
      throw new ApplicationActionBrokerSessionError(
        'application_action_request_unbound',
        'application action freshness check is outside its live effect binding',
      );
    }
    if (route.bindingReceipt.schema === 'apc-application-security-binding-receipt.v2') {
      let ownedBody = null;
      try {
        const bodyIdentity = exactBodyIdentity(request.body);
        ownedBody = request.body === null || request.body === undefined
          ? null : Buffer.from(request.body);
        if (!route.materialSetAttestation
          || typeof route.materialSetAttestation !== 'object'
          || Array.isArray(route.materialSetAttestation)
          || route.attestedExecution === null
          || route.dispatchLeaseState !== 'attested'
          || canonicalJson(request.headers) !== route.attestedExecution.headersJson
          || request.bodySha256 !== route.attestedExecution.bodySha256
          || bodyIdentity.bodyBytes !== route.attestedExecution.bodyBytes
          || request.requestDigest !== route.attestedExecution.requestDigest
          || typeof this.#session.revalidateApplicationSecurityMaterialization
            !== 'function') {
          throw new ApplicationActionBrokerSessionError(
            'application_action_d1c_attestation_required',
            'ambient-cookie freshness requires its exact attested execution request',
          );
        }
        route.dispatchLeaseState = 'snapshot_pending';
        const freshness = await this.#session.revalidateApplicationSecurityMaterialization({
          bindingReceipt: route.bindingReceipt,
          method: request.method,
          url: target.href,
          headers: request.headers,
          body: ownedBody,
          requestDigest: request.requestDigest,
          maxResponseBytes: request.maxResponseBytes,
        });
        if (freshness?.schema !== 'apc-application-security-freshness.v2'
          || freshness.exactDispatchLeaseReserved !== true
          || freshness.materialSetReprojected !== true
          || freshness.targetRequests !== 0
          || freshness.dispatchAuthority !== false
          || route.dispatchLeaseState !== 'snapshot_pending') {
          throw new ApplicationActionBrokerSessionError(
            'application_action_d1c_freshness_invalid',
            'ambient-cookie broker returned an invalid lease freshness receipt',
          );
        }
        route.dispatchLeaseState = 'ready';
        return freshness;
      } catch (error) {
        this.#session.cancelApplicationSecurityMaterialization?.({
          bindingReceipt: route.bindingReceipt,
        });
        route.dispatchLeaseState = 'consumed_failed';
        throw error;
      } finally {
        ownedBody?.fill(0);
      }
    }
    if (route.bindingReceipt.materialEpochs.length === 0) {
      return {
        schema: 'apc-application-security-freshness.v1',
        bindingReceiptSha256: route.bindingReceipt.bindingReceiptSha256,
        materialSourceReads: 0,
        fresh: true,
      };
    }
    if (typeof this.#session.revalidateApplicationSecurityMaterialization !== 'function') {
      throw new ApplicationActionBrokerSessionError(
        'application_action_freshness_unavailable',
        'document-token freshness requires its exact live material source provider',
      );
    }
    return this.#session.revalidateApplicationSecurityMaterialization({
      bindingReceipt: route.bindingReceipt,
    });
  }

  cancelApplicationSecurityMaterialization(request = {}) {
    let target;
    try {
      target = new URL(request.url);
    } catch {
      return false;
    }
    const route = this.#routes.get(`${request.method}\0${target.href}`);
    if (!route || route.bindingReceipt?.schema
      !== 'apc-application-security-binding-receipt.v2') return false;
    const cancelled = this.#session.cancelApplicationSecurityMaterialization?.({
      bindingReceipt: route.bindingReceipt,
    }) ?? false;
    if (route.dispatchLeaseState === 'ready'
      || route.dispatchLeaseState === 'snapshot_pending') {
      route.dispatchLeaseState = 'consumed_failed';
    }
    return cancelled;
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    await this.#session.close();
  }
}

class SettlementFinalizationSession {
  #session;
  #closed = false;

  constructor(session) {
    this.#session = session;
    this.origin = session.origin;
    this.entryUrl = session.entryUrl;
    this.sessionRef = session.sessionRef;
    this.sessionScopeId = session.sessionScopeId;
    this.accountBinding = JSON.parse(canonicalJson(session.accountBinding));
    this.providerName = 'apc_application_action_settlement_finalization_session';
    this.preflightNetworkRequests = 0;
  }

  async acquire() {
    throw new ApplicationActionBrokerSessionError(
      'application_action_settlement_finalization_acquisition_refused',
      'durable settlement finalization cannot acquire application resources',
    );
  }

  async dispatch() {
    throw new ApplicationActionBrokerSessionError(
      'application_action_settlement_finalization_dispatch_refused',
      'durable settlement finalization cannot issue application requests',
    );
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    await this.#session.close?.();
  }
}

async function bindApplicationPackageSession({
  applicationPackage,
  session,
  trustedIdempotencyKeyIds,
  nowMs = Date.now(),
  recoveryOnly = false,
} = {}) {
  const packaged = recoveryOnly
    ? validateApplicationDevActionPackageForRecovery(applicationPackage, {
        trustedIdempotencyKeyIds,
      })
    : validateApplicationDevActionPackage(applicationPackage, {
        trustedIdempotencyKeyIds,
        nowMs,
      });
  const lowering = packaged.application.lowering;
  const { graph, settlement, effectPolicy } = lowering;
  const transport = applicationSecurityTransport(session);
  if (!session || !transport || session.origin !== graph.origin
    || canonicalJson(session.accountBinding) !== canonicalJson(graph.accountBinding)
    || typeof session.preflightApplicationSecurityIntent !== 'function'
    || typeof session.dispatchWithApplicationSecurity !== 'function') {
    throw new ApplicationActionBrokerSessionError(
      'application_action_broker_session_mismatch',
      'application action package requires its exact broker origin and opaque account',
    );
  }
  const roles = [{
    candidateId: effectPolicy.effectCandidateId,
    nodeId: settlement.effectNodeId,
    effect: true,
  }, {
    candidateId: effectPolicy.readbackCandidateId,
    nodeId: settlement.readbackNodeId,
    effect: false,
  }].filter(role => !recoveryOnly || !role.effect);
  const routes = new Map();
  const securityPreflights = [];
  const bindings = [];
  for (const role of roles) {
    const candidate = packaged.application.hypothesisSet.candidates
      .find(item => item.id === role.candidateId);
    const intent = requireBrokerSecurityIntent(candidate, {
      transportKind: transport.transportKind,
      effect: role.effect,
    });
    const fetchContract = candidateFetchContract(candidate);
    const ambientIntent = intent?.intents?.find(
      item => item.kind === 'ambient_session_cookie_transport',
    ) ?? null;
    if (ambientIntent && (!fetchContract
      || ambientIntent.credentialsMode !== fetchContract.credentialsMode)) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_fetch_contract_mismatch',
        'ambient-cookie authority is detached from the exact shipped-source Fetch contract',
      );
    }
    const credentialsMode = fetchContract?.credentialsMode ?? 'same-origin';
    const fetchContractSha256 = fetchContract
      ? sha256(canonicalJson(fetchContract)) : null;
    const request = materializeOperationGraphActionRequest(graph, {
      nodeId: role.nodeId,
      arguments: packaged.invocation.arguments,
    });
    if (candidate.template.method !== request.method) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_graph_security_mismatch',
        'application action graph operation differs from its security-intent candidate',
      );
    }
    const bindingReceipt = intent ? await session.preflightApplicationSecurityIntent({
      intent,
      candidateId: candidate.id,
      hypothesisSha256: candidate.hypothesisSha256,
      targetUrl: request.url,
      sourceUrl: packaged.invocation.entryUrl,
    }) : null;
    const securityPreflight = bindingReceipt ? compileApplicationSecurityPreflight({
      hypothesisSet: packaged.application.hypothesisSet,
      candidateId: candidate.id,
      bindingReceipt,
    }) : null;
    if (securityPreflight) securityPreflights.push(securityPreflight);
    const routeKey = `${request.method}\0${request.url}`;
    if (routes.has(routeKey)) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_security_route_ambiguous',
        'application action security bindings are ambiguous by method and URL',
      );
    }
    if (!recoveryOnly || !role.effect) {
      routes.set(routeKey, {
        candidateId: candidate.id,
        nodeId: role.nodeId,
        bindingReceipt,
        securityPreflight,
        bodySha256: request.bodySha256,
        bodyBytes: request.bodyBytes,
        baseHeadersJson: canonicalJson(request.headers),
        credentialsMode,
        fetchContractSha256,
        effect: role.effect,
        effectDispatchKey: role.effect
          ? `package:${packaged.packageDigest}:${role.nodeId}` : null,
        securityBindingKind: 'application_package',
        securityMaterialization: null,
        materialSetAttestation: null,
        attestedExecution: null,
        dispatchLeaseState: 'unavailable',
      });
    }
    bindings.push({
      candidateId: candidate.id,
      nodeId: role.nodeId,
      method: request.method,
      targetUrlSha256: sha256(request.url),
      bodySha256: request.bodySha256,
      credentialsMode,
      fetchContractSha256,
      bindingReceiptSha256: bindingReceipt?.bindingReceiptSha256 ?? sha256(canonicalJson({
        schema: 'apc-authenticated-cookie-readback-binding.v1',
        candidateId: candidate.id,
        hypothesisSha256: candidate.hypothesisSha256,
        sessionScopeId: session.sessionScopeId,
        targetUrlSha256: sha256(request.url),
      })),
      securityPreflightSha256: securityPreflight?.preflightSha256 ?? sha256(canonicalJson({
        schema: 'apc-authenticated-cookie-readback-preflight.v1',
        candidateId: candidate.id,
        sessionScopeId: session.sessionScopeId,
        networkRequests: 0,
        dispatchAuthority: false,
      })),
      effect: role.effect,
    });
  }
  const currentLowering = recoveryOnly ? lowering : lowerApplicationProtocolHypothesis({
    hypothesisSet: packaged.application.hypothesisSet,
    candidateId: lowering.candidateId,
    accountBinding: graph.accountBinding,
    argumentNames: graph.inputContract.names,
    securityPreflights,
    effectPolicy,
    operationRelationshipSet: packaged.application.operationRelationshipSet,
    trustedIdempotencyKeyIds,
    nowMs,
  });
  if (!recoveryOnly && !sameCompiledAction(currentLowering, lowering)) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_live_reconciliation_failed',
      'current broker security binding does not reproduce the packaged action graph and settlement',
    );
  }
  const readbackBinding = bindings.find(item => item.effect === false);
  if (!readbackBinding) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_readback_binding_missing',
      'application action session requires one independent readback binding',
    );
  }
  const readbackBindingDigest = sha256(canonicalJson({
    schema: 'apc-application-action-readback-binding.v1',
    packageDigest: packaged.packageDigest,
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    sessionScopeId: session.sessionScopeId,
    accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
    binding: readbackBinding,
  }));
  const materialSourceReads = securityPreflights
    .reduce((sum, item) => sum + item.preflightNetworkRequests, 0);
  const core = {
    schema: 'apc-application-action-session-binding.v2',
    status: 'live_security_bound',
    bindingScope: recoveryOnly ? 'readback_only' : 'full',
    packageDigest: packaged.packageDigest,
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    sessionScopeId: session.sessionScopeId,
    accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
    currentLoweringSha256: currentLowering.loweringSha256,
    bindings,
    readbackBindingDigest,
    materialSourceReads,
    authorityValuesPresent: false,
    preflightNetworkRequests: materialSourceReads,
    dispatchAuthority: false,
  };
  const binding = { ...core, bindingDigest: sha256(canonicalJson(core)) };
  return {
    session: new BoundApplicationActionSession(session, routes, { materialSourceReads }),
    binding,
    securityPreflights,
  };
}

function exactLifecycleProgram(coldCandidate, reconciliation) {
  const matches = coldCandidate.protocolPrograms.flatMap(program => program.aliases
    .filter(alias => alias.operationProjectionSha256
      === reconciliation.operationProjectionSha256)
    .map(alias => ({ alias, program })));
  if (matches.length !== 1) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_operation_ambiguous',
      'lifecycle phase does not map to exactly one cold protocol operation',
    );
  }
  const [{ alias, program }] = matches;
  if (alias.operationId !== reconciliation.operationId
    || alias.programSha256 !== reconciliation.programSha256
    || program.programSha256 !== reconciliation.programSha256) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_operation_detached',
      'lifecycle phase operation is detached from its signed cold protocol program',
    );
  }
  return { alias, program };
}

function lifecycleResponseProjectionMap(input) {
  if (!Array.isArray(input) || input.length > 8) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_projection_invalid',
      'lifecycle phase route binding has an invalid response projection list',
    );
  }
  const responses = new Map();
  for (const item of input) {
    const projection = item?.projection ?? item;
    if (projection?.schema !== 'apc-operation-graph-response-projection.v1'
      || typeof projection.nodeId !== 'string' || responses.has(projection.nodeId)) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_projection_invalid',
        'lifecycle phase route binding requires unique verified response projections',
      );
    }
    responses.set(projection.nodeId, projection);
  }
  return responses;
}

function graphReadTemplate(node) {
  return {
    body: node.request.body,
    headers: {
      kind: 'object',
      fields: Object.entries(node.request.headers).map(([key, value]) => ({
        key: key.toLowerCase(),
        value,
      })).sort((left, right) => left.key.localeCompare(right.key)),
    },
  };
}

function expectedLifecycleReadSecurityMappings(coldCandidate, graph, lifecycle) {
  const required = new Set();
  for (const phase of lifecycle.phases) {
    for (const [mappingKind, nodeId] of [
      ['guard', phase.guard.nodeId],
      ['readback', phase.readbackNodeId],
    ]) {
      const node = graph.nodes.find(item => item.id === nodeId);
      const graphTemplate = graphReadTemplate(node);
      const matches = coldCandidate.protocolPrograms.filter(program => (
        program.effectClass === 'read'
          && program.requestSemantics.method === node.method
          && program.requestSemantics.urlTemplate === node.urlTemplate
          && canonicalJson(program.requestSemantics.requestTemplate.body)
            === canonicalJson(graphTemplate.body)
          && canonicalJson(program.requestSemantics.requestTemplate.headers)
            === canonicalJson(graphTemplate.headers)
      ));
      if (matches.length !== 1) {
        throw new ApplicationActionBrokerSessionError(
          'application_action_lifecycle_read_program_not_exact',
          `lifecycle ${mappingKind} does not have one exact current cold read program`,
        );
      }
      if (compilePublicOmitFetchContractReconciliation(matches[0]) === null) {
        required.add(`${phase.index}\0${mappingKind}`);
      }
    }
  }
  return required;
}

function insertLifecycleRoute(routes, request, route) {
  const routeKey = `${request.method}\0${request.url}`;
  const current = routes.get(routeKey);
  if (!current) {
    routes.set(routeKey, route);
    return;
  }
  if (current.effect || route.effect
    || current.bodySha256 !== route.bodySha256
    || current.bodyBytes !== route.bodyBytes
    || current.credentialsMode !== route.credentialsMode
    || current.baseHeadersJson !== route.baseHeadersJson) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_security_route_ambiguous',
      'lifecycle phase contains ambiguous exact method-and-URL routes',
    );
  }
  current.nodeIds = [...new Set([
    ...(current.nodeIds ?? [current.nodeId]),
    ...(route.nodeIds ?? [route.nodeId]),
  ])].sort();
}

export async function bindApplicationBrokerLifecycleSession({
  coldCandidate: coldInput,
  graph: graphInput,
  lifecycle: lifecycleInput,
  operationValueFlowAttestations = [],
  readSecurityAttestations = [],
  session,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  let coldCandidate;
  let graph;
  let lifecycle;
  try {
    coldCandidate = validateClientFlowAdapterCandidate(coldInput);
    graph = validateOperationGraph(graphInput);
    lifecycle = validateDeclaredPhaseLifecycle(graph, lifecycleInput);
  } catch (error) {
    throw new ApplicationActionBrokerSessionError(
      error.code ?? 'application_action_lifecycle_binding_invalid',
      `lifecycle broker binding input is invalid: ${error.message}`,
    );
  }
  const transport = applicationSecurityTransport(session);
  if (!session || !transport
    || session.origin !== graph.origin
    || canonicalJson(session.accountBinding) !== canonicalJson(graph.accountBinding)
    || typeof session.preflightApplicationSecurityIntent !== 'function'
    || typeof session.dispatchWithApplicationSecurity !== 'function'
    || !Array.isArray(trustedKeyIds) || trustedKeyIds.length < 1
    || !Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_broker_session_mismatch',
      'lifecycle broker binding requires its exact authenticated origin, account, and trust roots',
    );
  }
  if (!Array.isArray(operationValueFlowAttestations)
    || operationValueFlowAttestations.length !== lifecycle.phases.length) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_operation_set_invalid',
      'lifecycle broker binding requires one signed operation attestation per effect phase',
    );
  }
  if (!Array.isArray(readSecurityAttestations)
    || readSecurityAttestations.length > lifecycle.phases.length * 2) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_read_security_set_invalid',
      'lifecycle broker binding has an invalid authenticated read security set',
    );
  }
  const byPhase = new Map();
  for (const attestation of operationValueFlowAttestations) {
    let checked;
    try {
      checked = validateApplicationBrokerOperationValueFlowAttestation(attestation, {
        trustedKeyIds,
        nowMs,
        graphDigest: graph.graphDigest,
      });
    } catch (error) {
      throw new ApplicationActionBrokerSessionError(
        error.code ?? 'application_action_lifecycle_operation_invalid',
        `lifecycle broker operation attestation is invalid: ${error.message}`,
      );
    }
    const reconciliation = checked.proof.reconciliation;
    const phase = lifecycle.phases[reconciliation?.phaseIndex];
    if (reconciliation?.schema
        !== 'apc-application-broker-operation-erasure-reconciliation.v2'
      || !phase || phase.index !== reconciliation.phaseIndex
      || phase.role !== reconciliation.phaseRole
      || phase.effectNodeId !== reconciliation.graphNodeId
      || byPhase.has(phase.index)) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_operation_set_invalid',
        'signed lifecycle operation set is duplicated or detached from phase topology',
      );
    }
    const cold = exactLifecycleProgram(coldCandidate, reconciliation);
    byPhase.set(phase.index, {
      artifact: checked.artifact,
      checked,
      reconciliation,
      ...cold,
    });
  }
  if (byPhase.size !== lifecycle.phases.length) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_operation_set_invalid',
      'signed lifecycle operation set does not cover every effect phase exactly once',
    );
  }
  const readSecurityByMapping = new Map();
  for (const attestation of readSecurityAttestations) {
    let checked;
    try {
      checked = validateApplicationBrokerLifecycleReadSecurityAttestation(
        attestation,
        { trustedKeyIds, nowMs },
      );
    } catch (error) {
      throw new ApplicationActionBrokerSessionError(
        error.code ?? 'application_action_lifecycle_read_security_invalid',
        `lifecycle broker read security attestation is invalid: ${error.message}`,
      );
    }
    const reconciliation = checked.reconciliation;
    const phase = lifecycle.phases[reconciliation.phaseIndex];
    const expectedNodeId = reconciliation.mappingKind === 'guard'
      ? phase?.guard?.nodeId
      : reconciliation.mappingKind === 'readback'
        ? phase?.readbackNodeId : null;
    const key = `${reconciliation.phaseIndex}\0${reconciliation.mappingKind}`;
    if (!phase || expectedNodeId !== reconciliation.graphNodeId
      || reconciliation.coldCandidateSha256 !== coldCandidate.candidateSha256
      || reconciliation.graphDigest !== graph.graphDigest
      || reconciliation.lifecycleDigest !== lifecycle.lifecycleDigest
      || readSecurityByMapping.has(key)) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_read_security_set_invalid',
        'lifecycle broker read security set is duplicated or detached from current topology',
      );
    }
    readSecurityByMapping.set(key, checked);
  }
  const requiredReadSecurity = expectedLifecycleReadSecurityMappings(
    coldCandidate,
    graph,
    lifecycle,
  );
  if (readSecurityByMapping.size !== requiredReadSecurity.size
    || [...readSecurityByMapping.keys()]
      .some(key => !requiredReadSecurity.has(key))) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_lifecycle_read_security_set_invalid',
      'lifecycle broker read security set does not exactly cover every authenticated current-source read',
    );
  }
  let nextPhaseIndex = 0;
  const phaseBinder = async ({
    phaseIndex,
    arguments: runtimeArguments = {},
    verifiedResponseProjections = [],
  } = {}) => {
    if (phaseIndex !== nextPhaseIndex) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_phase_order_invalid',
        'live lifecycle security routes must be bound once in declared phase order',
      );
    }
    const phase = lifecycle.phases[phaseIndex];
    const operation = byPhase.get(phaseIndex);
    const responses = lifecycleResponseProjectionMap(verifiedResponseProjections);
    const effectRequest = materializeOperationGraphActionRequest(graph, {
      nodeId: phase.effectNodeId,
      arguments: runtimeArguments,
      responses,
    });
    const erasure = operation.reconciliation.erasureProof;
    if (effectRequest.method !== erasure.method
      || sha256(effectRequest.url) !== erasure.targetUrlSha256
      || effectRequest.bodySha256 !== erasure.bodySha256
      || effectRequest.bodyBytes !== erasure.bodyBytes
      || effectRequest.requestDigest !== erasure.requestDigest
      || sha256(canonicalJson(runtimeArguments))
        !== erasure.invocationArgumentsSha256) {
      throw new ApplicationActionBrokerSessionError(
        'application_action_lifecycle_request_detached',
        'materialized lifecycle effect differs from its signed D1 erasure request',
      );
    }
    const intent = validateApplicationHeaderSecurityIntent(
      operation.program.requestSemantics.headerSecurityIntent,
    );
    const candidateId = lifecycleBrokerCandidateId(operation.reconciliation);
    const bindingReceipt = await session.preflightApplicationSecurityIntent({
      intent,
      candidateId,
      hypothesisSha256: operation.reconciliation.programSha256,
      targetUrl: effectRequest.url,
    });
    const securityPreflight = compileApplicationBrokerLifecycleSecurityPreflight({
      operationValueFlowAttestation: operation.artifact,
      bindingReceipt,
      trustedKeyIds,
      nowMs,
    });
    const routes = new Map();
    for (const [mappingKind, nodeId] of [
      ['guard', phase.guard.nodeId],
      ['readback', phase.readbackNodeId],
    ]) {
      const publicRequest = materializeOperationGraphActionRequest(graph, {
        nodeId,
        arguments: runtimeArguments,
        responses,
      });
      const readSecurity = readSecurityByMapping.get(
        `${phase.index}\0${mappingKind}`,
      ) ?? null;
      let checkedReadSecurity = null;
      if (readSecurity !== null) {
        try {
          checkedReadSecurity =
            validateApplicationBrokerLifecycleReadSecurityAttestation(
              readSecurity.artifact,
              {
                coldCandidate,
                graph,
                lifecycle,
                argumentDigest: sha256(canonicalJson(runtimeArguments)),
                trustedKeyIds,
                nowMs,
              },
            );
        } catch (error) {
          throw new ApplicationActionBrokerSessionError(
            error.code ?? 'application_action_lifecycle_read_security_invalid',
            `materialized lifecycle ${mappingKind} differs from signed read security: ${error.message}`,
          );
        }
      }
      insertLifecycleRoute(routes, publicRequest, {
        candidateId: null,
        nodeId,
        nodeIds: [nodeId],
        bindingReceipt: null,
        securityPreflight: null,
        bodySha256: publicRequest.bodySha256,
        bodyBytes: publicRequest.bodyBytes,
        baseHeadersJson: canonicalJson(publicRequest.headers),
        credentialsMode:
          checkedReadSecurity?.reconciliation.credentialsMode ?? 'omit',
        fetchContractSha256:
          checkedReadSecurity?.reconciliation.fetchContractSha256 ?? null,
        effect: false,
        effectDispatchKey: null,
        securityBindingKind: checkedReadSecurity === null
          ? 'public_lifecycle_read'
          : 'authenticated_lifecycle_read',
        readSecurityAttestationSha256:
          checkedReadSecurity?.artifact.attestationSha256 ?? null,
        securityMaterialization: null,
        materialSetAttestation: null,
        attestedExecution: null,
        dispatchLeaseState: 'unavailable',
      });
    }
    const effectDispatchKey = `lifecycle:${lifecycle.lifecycleDigest}:${phase.index}:${phase.effectNodeId}`;
    insertLifecycleRoute(routes, effectRequest, {
      candidateId,
      nodeId: phase.effectNodeId,
      nodeIds: [phase.effectNodeId],
      lifecycleDigest: lifecycle.lifecycleDigest,
      phaseIndex: phase.index,
      phaseRole: phase.role,
      operationValueFlowAttestation: operation.artifact,
      bindingReceipt,
      securityPreflight,
      bodySha256: effectRequest.bodySha256,
      bodyBytes: effectRequest.bodyBytes,
      baseHeadersJson: canonicalJson(effectRequest.headers),
      credentialsMode: operation.reconciliation.credentialsMode,
      fetchContractSha256: operation.reconciliation.fetchContractSha256,
      effect: true,
      effectDispatchKey,
      securityBindingKind: 'lifecycle_phase',
      securityMaterialization: null,
      materialSetAttestation: null,
      attestedExecution: null,
      dispatchLeaseState: 'unavailable',
    });
    const routeProjection = [...routes.entries()].map(([routeKey, route]) => ({
      routeKeySha256: sha256(routeKey),
      nodeIds: route.nodeIds,
      effect: route.effect,
      bodySha256: route.bodySha256,
      credentialsMode: route.credentialsMode,
      bindingReceiptSha256: route.bindingReceipt?.bindingReceiptSha256 ?? null,
    })).sort((left, right) => left.routeKeySha256.localeCompare(right.routeKeySha256));
    const bindingCore = {
      schema: 'apc-application-broker-lifecycle-phase-session-binding.v1',
      status: 'exact_phase_routes_live_security_bound',
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      phaseIndex: phase.index,
      phaseRole: phase.role,
      effectNodeId: phase.effectNodeId,
      sessionScopeId: session.sessionScopeId,
      accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
      operationValueFlowAttestationSha256: operation.artifact.attestationSha256,
      securityPreflightSha256: securityPreflight.preflightSha256,
      routeProjection,
      mutationDispatchBudget: 1,
      authorityValuesPresent: false,
      preflightNetworkRequests: bindingReceipt.preflightNetworkRequests,
      dispatchAuthority: false,
    };
    nextPhaseIndex += 1;
    return {
      routes,
      effectDispatchKey,
      materialSourceReads: bindingReceipt.preflightNetworkRequests,
      operationValueFlowAttestation: operation.artifact,
      binding: {
        ...bindingCore,
        bindingDigest: sha256(canonicalJson(bindingCore)),
      },
    };
  };
  const bindingCore = {
    schema: 'apc-application-broker-lifecycle-session-binding.v1',
    status: 'awaiting_exact_phase_binding',
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    phaseCount: lifecycle.phases.length,
    sessionScopeId: session.sessionScopeId,
    accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
    operationValueFlowAttestationSha256s: [...byPhase.values()]
      .sort((left, right) => left.reconciliation.phaseIndex
        - right.reconciliation.phaseIndex)
      .map(item => item.artifact.attestationSha256),
    readSecurityAttestationSha256s: [...readSecurityByMapping.values()]
      .map(item => item.artifact.attestationSha256).sort(),
    mutationDispatchBudget: lifecycle.phases.length,
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  return {
    session: new BoundApplicationActionSession(session, new Map(), {
      materialSourceReads: 0,
      lifecyclePhaseBinder: phaseBinder,
    }),
    binding: {
      ...bindingCore,
      bindingDigest: sha256(canonicalJson(bindingCore)),
    },
  };
}

export async function bindApplicationDevActionPackageSession(options = {}) {
  return bindApplicationPackageSession({ ...options, recoveryOnly: false });
}

export async function bindApplicationActionRecoverySession(options = {}) {
  return bindApplicationPackageSession({ ...options, recoveryOnly: true });
}

export function bindApplicationActionSettlementFinalizationSession({
  applicationPackage,
  session,
  trustedIdempotencyKeyIds,
} = {}) {
  const packaged = validateApplicationDevActionPackageForRecovery(applicationPackage, {
    trustedIdempotencyKeyIds,
  });
  const graph = packaged.application.lowering.graph;
  const settlement = packaged.application.lowering.settlement;
  if (!session || typeof session !== 'object' || Array.isArray(session)
    || typeof session.origin !== 'string'
    || typeof session.sessionRef !== 'string'
    || typeof session.sessionScopeId !== 'string'
    || !session.accountBinding
    || typeof session.close !== 'function'
    || session.origin !== graph.origin
    || canonicalJson(session.accountBinding) !== canonicalJson(graph.accountBinding)) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_settlement_finalization_session_mismatch',
      'durable settlement finalization requires its exact broker identity without material acquisition',
    );
  }
  const core = {
    schema: 'apc-application-action-settlement-finalization-binding.v1',
    status: 'identity_bound',
    packageDigest: packaged.packageDigest,
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    sessionScopeId: session.sessionScopeId,
    accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
    preflightNetworkRequests: 0,
    dispatchAuthority: false,
  };
  return {
    session: new SettlementFinalizationSession(session),
    binding: { ...core, bindingDigest: sha256(canonicalJson(core)) },
  };
}

export function validateApplicationActionSessionBinding(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_session_binding_invalid',
      `application action session binding is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'accountBindingSha256', 'authorityValuesPresent', 'bindingDigest', 'bindingScope', 'bindings',
    'currentLoweringSha256', 'dispatchAuthority', 'graphDigest', 'packageDigest',
    'materialSourceReads', 'preflightNetworkRequests', 'readbackBindingDigest', 'schema',
    'sessionScopeId', 'settlementDigest', 'status',
  ], 'application action session binding');
  if (Array.isArray(value.bindings)) {
    for (const item of value.bindings) {
      exactKeys(item, [
        'bindingReceiptSha256', 'bodySha256', 'candidateId', 'effect', 'method',
        'credentialsMode', 'fetchContractSha256', 'nodeId',
        'securityPreflightSha256', 'targetUrlSha256',
      ], 'application action session operation binding');
    }
  }
  if (value.schema !== 'apc-application-action-session-binding.v2'
    || value.status !== 'live_security_bound'
    || !['full', 'readback_only'].includes(value.bindingScope)
    || !SHA256_HEX.test(value.packageDigest ?? '') || !SHA256_HEX.test(value.graphDigest ?? '')
    || !SHA256_HEX.test(value.settlementDigest ?? '')
    || !SHA256_HEX.test(value.accountBindingSha256 ?? '')
    || !SHA256_HEX.test(value.currentLoweringSha256 ?? '')
    || !SHA256_HEX.test(value.bindingDigest ?? '') || typeof value.sessionScopeId !== 'string'
    || !Array.isArray(value.bindings)
    || value.bindings.length !== (value.bindingScope === 'full' ? 2 : 1)
    || value.bindings.filter(item => item?.effect === true).length
      !== (value.bindingScope === 'full' ? 1 : 0)
    || value.bindings.some(item => typeof item?.candidateId !== 'string'
      || typeof item?.nodeId !== 'string' || !/^[A-Z]+$/u.test(item?.method ?? '')
      || typeof item?.effect !== 'boolean'
      || !['omit', 'same-origin', 'include'].includes(item?.credentialsMode)
      || item.fetchContractSha256 !== null
        && !SHA256_HEX.test(item.fetchContractSha256 ?? '')
      || !SHA256_HEX.test(item?.targetUrlSha256 ?? '')
      || !SHA256_HEX.test(item?.bodySha256 ?? '')
      || !SHA256_HEX.test(item?.bindingReceiptSha256 ?? '')
      || !SHA256_HEX.test(item?.securityPreflightSha256 ?? ''))
    || !SHA256_HEX.test(value.readbackBindingDigest ?? '')
    || !Number.isSafeInteger(value.materialSourceReads) || value.materialSourceReads < 0
    || value.materialSourceReads > 8
    || value.authorityValuesPresent !== false
    || value.preflightNetworkRequests !== value.materialSourceReads
    || value.dispatchAuthority !== false) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_session_binding_invalid',
      'application action session binding envelope is invalid',
    );
  }
  const { bindingDigest, ...core } = value;
  if (bindingDigest !== sha256(canonicalJson(core))) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_session_binding_invalid',
      'application action session binding digest is invalid',
    );
  }
  const readbackBinding = value.bindings.find(item => item.effect === false);
  const expectedReadbackDigest = sha256(canonicalJson({
    schema: 'apc-application-action-readback-binding.v1',
    packageDigest: value.packageDigest,
    graphDigest: value.graphDigest,
    settlementDigest: value.settlementDigest,
    sessionScopeId: value.sessionScopeId,
    accountBindingSha256: value.accountBindingSha256,
    binding: readbackBinding,
  }));
  if (value.readbackBindingDigest !== expectedReadbackDigest) {
    throw new ApplicationActionBrokerSessionError(
      'application_action_session_binding_invalid',
      'application action readback binding digest is invalid',
    );
  }
  return value;
}
