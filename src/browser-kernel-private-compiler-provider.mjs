// Trusted owner composition only. Response bytes do not cross the worker or
// product IPC: the actual compiler consumes them here under current authority.
import { createHash } from 'node:crypto';
import { compileApplication } from './application-compiler.mjs';
import { AuthenticatedApplicationClient } from './application-session-client.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { BROWSER_KERNEL_DISCOVERY_MAX_BYTES, browserKernelDiscoveryParameterName,
  snapshotBrowserKernelDiscoveryResult } from './browser-kernel-discovery-result.mjs';
import { snapshotBrowserKernelApplicationReadSelection,
  snapshotBrowserKernelApplicationReadResult } from './browser-kernel-application-read-result.mjs';
import { isBrowserKernelPrivateApplicationReadAuthority } from './browser-kernel-private-application-read-authority.mjs';
import { isVerifiedReadApplicationExecutionPort } from './verified-read-engine.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const OPERATION = /^apc-operation:[a-f0-9]{64}$/u;
const SHA = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_$][A-Za-z0-9_.$-]{0,127}$/u;
const MAX_BYTES = 16 * 1024 * 1024;
const ENTRY_CHALLENGES = new WeakMap();
const fail = suffix => {
  const error = new Error('private compiler acquisition could not be verified');
  error.code = `browser_kernel_private_compiler_${suffix}`;
  throw error;
};

function projectCatalog(report, { flowId, intentSha256, targetUrl }) {
  const catalog = report?.catalog;
  if (catalog?.schema !== 'apc-application-operation-catalog.v1'
    || !SHA.test(catalog.artifactSetSha256 ?? '') || catalog.dispatchAuthority !== false
    || !Array.isArray(catalog.operations) || catalog.operations.length > 1024) fail('catalog_invalid');
  const seen = new Set();
  const operations = catalog.operations.map(operation => {
    if (!OPERATION.test(operation?.operationId ?? '') || seen.has(operation.operationId)
      || operation.dispatchAuthority !== false || !Array.isArray(operation.parameterNames)
      || operation.parameterNames.length > 64
      || operation.parameterNames.some(name => !browserKernelDiscoveryParameterName(name))) fail('catalog_invalid');
    seen.add(operation.operationId);
    for (const field of ['protocol', 'method', 'effectClass']) {
      if (operation[field] !== null && (typeof operation[field] !== 'string'
        || !/^[A-Za-z_][A-Za-z0-9_-]{0,47}$/u.test(operation[field]))) fail('catalog_invalid');
    }
    return Object.freeze({
      operationId: operation.operationId, protocol: operation.protocol,
      method: operation.method, effectClass: operation.effectClass,
      functionHint: typeof operation.functionHint === 'string' && NAME.test(operation.functionHint)
        ? operation.functionHint : null,
      parameterNames: Object.freeze([...operation.parameterNames]), dispatchAuthority: false,
    });
  });
  // No private locator, request template, source body, response header, proof
  // object or compiler's public-transport-specific narrative is projected.
  const result = Object.freeze({
    schema: 'apc-browser-kernel-private-discovery-result.v1', flowId, intentSha256,
    targetUrlSha256: hash(targetUrl),
    status: operations.length > 0 ? 'catalog_discovered' : 'no_callable_operations',
    catalog: Object.freeze({ schema: catalog.schema, artifactSetSha256: catalog.artifactSetSha256,
      operations: Object.freeze(operations), dispatchAuthority: false }),
    provenance: Object.freeze({ bodyExposure: 'session_private',
      reusableProtocolAuthority: false, rawArtifactsIncluded: false }),
    operationExecuted: false, taskPlanningUsed: false, browserAuthority: false,
  });
  if (Buffer.byteLength(canonicalJson(result)) > BROWSER_KERNEL_DISCOVERY_MAX_BYTES) fail('catalog_budget');
  return snapshotBrowserKernelDiscoveryResult(result);
}

function privateClient({ targetUrl, sessionScopeId, authority, dispatch, assertLive,
  readAuthority = null, dispatchRead = null }) {
  const target = new URL(targetUrl);
  const sessionRef = `apc-owner-session://${sessionScopeId}`;
  const heldBodies = new Set();
  let pendingTicket = null;
  let acquisitionCount = 0;
  const provider = Object.freeze({
    async acquire(request) {
      assertLive();
      if (request?.schema !== 'apc-application-acquire-request.v1'
        || request.sessionRef !== sessionRef || request.method !== 'GET'
        || pendingTicket !== null) fail('request_invalid');
      const reading = request.purpose === 'application-read';
      acquisitionCount += 1;
      if (reading ? !isBrowserKernelPrivateApplicationReadAuthority(readAuthority)
        || typeof dispatchRead !== 'function' || !Object.hasOwn(request, 'dispatchAuthority')
        || Object.hasOwn(request, 'conditionalValidation') || request.budget?.redirectsRemaining !== 0
        : request.purpose !== 'application-artifact' || request.evidence?.currentTargetArtifact !== true
          || request.conditionalValidation !== null || Object.hasOwn(request, 'dispatchAuthority')) fail('request_invalid');
      const budget = request.budget;
      if (!budget || ![budget.headerMs, budget.bodyMs, budget.compressedBytes, budget.decodedBytes]
        .every(value => Number.isSafeInteger(value) && value > 0)) fail('budget_invalid');
      const owner = reading ? readAuthority : authority;
      const ticket = owner.prepare({ requestId: request.requestId, url: request.url,
        maxBytes: Math.min(MAX_BYTES, budget.compressedBytes, budget.decodedBytes),
        timeoutMs: Math.min(30_000, budget.headerMs + budget.bodyMs),
        ...(reading ? { dispatchAuthority: request.dispatchAuthority } : {}) });
      pendingTicket = { owner, ticket };
      try {
        const payload = owner.dispatch(ticket);
        const candidate = await (reading ? dispatchRead : dispatch)(payload);
        assertLive();
        const permitField = reading ? 'applicationReadPermitSha256' : 'acquisitionPermitSha256';
        if (candidate?.schema !== (reading ? 'apc-browser-kernel-application-read-result.v1'
          : 'apc-browser-kernel-artifact-acquisition-result.v1')
          || candidate[permitField] !== payload[permitField]
          || candidate.targetUrlSha256 !== hash(request.url)
          || candidate.candidateOnly !== true || candidate.browserAuthority !== false) fail('dispatch_unproved');
        // The browser candidate is not the response. Only this separate
        // receipt-authenticated outer custody port can supply compiler bytes.
        const response = await owner.consume(ticket);
        if (Buffer.isBuffer(response?.body)) heldBodies.add(response.body);
        assertLive();
        return response;
      } catch (error) {
        owner.abandon(ticket);
        // Only a genuine, settled first-entry artifact outcome can ask the
        // original allocation owner for recovery. This never handles an
        // application dispatch, later script failure or arbitrary thrown code.
        if (!reading && acquisitionCount === 1 && request.url === target.href
          && typeof authority.takeChallengeOutcome === 'function') {
          let outcome = null;
          try { outcome = authority.takeChallengeOutcome(error); } catch {}
          if (outcome !== null) {
            if (outcome.binding.requestId !== request.requestId
              || outcome.binding.url !== target.href || outcome.binding.leaseId !== sessionScopeId
              || outcome.evidence.mitigation !== 'challenge') fail('challenge_detached');
            ENTRY_CHALLENGES.set(error, { authority, outcome });
          }
        }
        throw error;
      } finally { pendingTicket = null; }
    },
  });
  const client = new AuthenticatedApplicationClient({ provider, sessionRef, targetOrigin: target.origin });
  return { client, dispose() {
    if (pendingTicket !== null) pendingTicket.owner.abandon(pendingTicket.ticket);
    for (const body of heldBodies) body.fill(0);
    heldBodies.clear();
  } };
}

export function takeBrowserKernelPrivateCompilerChallenge(error, authority) {
  const held = error !== null && (typeof error === 'object' || typeof error === 'function')
    ? ENTRY_CHALLENGES.get(error) : null;
  if (!held || held.authority !== authority) return null;
  ENTRY_CHALLENGES.delete(error);
  return held.outcome;
}

export async function compileBrowserKernelPrivateApplication({
  flowId, intentSha256, targetUrl, sessionScopeId, authority, dispatch, assertLive,
}) {
  const target = new URL(targetUrl);
  const { client, dispose } = privateClient({ targetUrl: target.href, sessionScopeId, authority, dispatch, assertLive });
  try {
    assertLive();
    const report = await compileApplication({ url: target.href, client, sessionScopeId,
      operationId: null, executeRead: false, experimentalTaskPlanning: false });
    assertLive();
    return projectCatalog(report, { flowId, intentSha256, targetUrl: target.href });
  } finally {
    dispose();
  }
}

export async function executeBrowserKernelPrivateApplicationRead({
  flowId, intentSha256, targetUrl, sessionScopeId, authority, dispatch, assertLive,
  readAuthority, dispatchRead, executionPort, operationId, arguments: typedArguments,
}) {
  const selection = snapshotBrowserKernelApplicationReadSelection({ operationId, arguments: typedArguments });
  if (!isVerifiedReadApplicationExecutionPort(executionPort)
    || !isBrowserKernelPrivateApplicationReadAuthority(readAuthority)) fail('execution_port_invalid');
  const target = new URL(targetUrl);
  const { client, dispose } = privateClient({ targetUrl: target.href, sessionScopeId, authority, dispatch,
    assertLive, readAuthority, dispatchRead });
  try {
    assertLive();
    // Reacquire/recompile current source before resolving the caller's token.
    // Discovery's catalog and the browser candidate never grant execution.
    const report = await compileApplication({ url: target.href, client, sessionScopeId,
      operationId: selection.operationId, arguments: selection.arguments,
      executeRead: true, readEngine: executionPort, experimentalTaskPlanning: false });
    assertLive();
    const execution = report.execution;
    if (report.status !== 'verified_read' || execution?.schema !== 'apc-verified-read-execution.v1'
      || execution.status !== 'verified_read' || execution.sessionScopeId !== sessionScopeId
      || execution.dispatchCount !== 1 || execution.replayCount !== 0
      || execution.steps?.length !== 1 || execution.steps[0].replayed !== false
      || execution.journalAttemptIds?.length !== 1
      || execution.applicationReadInvocation?.schema !== 'apc-application-read-invocation.v1'
      || execution.applicationReadInvocation.selectedOperationId !== selection.operationId
      || execution.applicationReadInvocation.argumentsSha256 !== hash(canonicalJson(selection.arguments))) fail('execution_unverified');
    const step = execution.steps[0];
    return snapshotBrowserKernelApplicationReadResult({
      schema: 'apc-browser-kernel-private-application-read-result.v1', flowId, intentSha256,
      targetUrlSha256: hash(target.href), selectedOperationId: selection.operationId,
      argumentsSha256: hash(canonicalJson(selection.arguments)),
      status: 'verified_read', result: execution.result, resultSha256: execution.resultSha256,
      verification: { qualification: 'source_bound_response_representation', independentGoalVerification: false,
        capabilityId: execution.capabilityId, artifactSetSha256: execution.artifactDigest,
        proofStateSha256: execution.proofStateDigest, requestSha256: step.request.requestDigest,
        responseBodySha256: step.response.bodySha256, attemptId: execution.journalAttemptIds[0] },
      provenance: { bodyExposure: 'session_private', rawArtifactsIncluded: false, reusableProtocolAuthority: false },
      dispatchCount: 1, replayCount: 0, operationExecuted: true, taskPlanningUsed: false, browserAuthority: false,
    });
  } finally { dispose(); }
}
