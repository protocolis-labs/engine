import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { isAttemptJournal } from './attempt-journal.mjs';
import { snapshotBrowserKernelExactShallowRecord, snapshotBrowserKernelShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import {
  browserKernelArtifactBindingSha256,
  browserKernelArtifactChallengeStatus,
  snapshotBrowserKernelArtifactAcquisitionBinding,
} from './browser-kernel-private-artifact-lease.mjs';
import {
  browserKernelMockttpArtifactAcquisitionPortMethods,
  isBrowserKernelMockttpArtifactAcquisitionPort,
} from './browser-kernel-mockttp-outer-host.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA = /^[a-f0-9]{64}$/u;
const MAX_REQUESTS = 256;
const MIN_BYTES = 1;
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_TIMEOUT_MS = 60_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function fail(code, message) {
  const error = new Error(message);
  error.name = 'BrowserKernelPrivateArtifactAuthorityError';
  error.code = `browser_kernel_private_artifact_${code}`;
  throw error;
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail: (_code, message) => fail('input_invalid', message),
    code: 'browser_kernel_private_artifact_input_invalid', field,
  });
}

function integer(value, field, minimum, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('input_invalid', `${field} is outside its bound`);
  }
  return value;
}

function urlForOrigin(value, targetOrigin) {
  let parsed;
  try { parsed = new URL(value); } catch { fail('url_invalid', 'artifact URL is invalid'); }
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.origin !== targetOrigin
    || parsed.username || parsed.password || parsed.hash || parsed.href !== value
    || Buffer.byteLength(value, 'utf8') > 4096) {
    fail('url_invalid', 'artifact URL is outside the current exact origin');
  }
  return parsed;
}

function currentAuthentication(readAuthentication, now) {
  const proof = exact(readAuthentication(), [
    'sourceDocumentGeneration', 'expiresAtMs', 'effectivenessEvidenceSha256',
    'accountBindingSha256',
  ], 'authentication proof');
  integer(proof.sourceDocumentGeneration, 'sourceDocumentGeneration', 1);
  integer(proof.expiresAtMs, 'authentication expiry', 1);
  if (!SHA.test(proof.effectivenessEvidenceSha256) || !SHA.test(proof.accountBindingSha256)
    || now >= proof.expiresAtMs) {
    fail('authentication_not_current', 'current authentication proof is absent or expired');
  }
  return Object.freeze({ ...proof });
}

function sameAuthentication(left, right) {
  return left.sourceDocumentGeneration === right.sourceDocumentGeneration
    && left.expiresAtMs === right.expiresAtMs
    && left.effectivenessEvidenceSha256 === right.effectivenessEvidenceSha256
    && left.accountBindingSha256 === right.accountBindingSha256;
}

function snapshotHeaders(headers, status, challenge = false) {
  const expected = challenge ? ['cf-mitigated'] : status === 200 ? ['content-type'] : ['location'];
  headers = exact(headers, expected, 'artifact response headers');
  if (typeof headers[expected[0]] !== 'string'
    || Buffer.byteLength(headers[expected[0]], 'utf8') > 4096
    || challenge && headers['cf-mitigated'] !== 'challenge') {
    fail('response_invalid', 'artifact response headers are not canonical');
  }
  return Object.freeze({ [expected[0]]: headers[expected[0]] });
}

function validateResponse(response, ticket) {
  response = snapshotBrowserKernelShallowRecord(response, {
    fail: () => fail('response_invalid', 'artifact response is not inert'),
    code: 'browser_kernel_artifact_response_invalid', field: 'artifact response',
  });
  const challenge = Object.hasOwn(response, 'mitigation');
  response = exact(response, [
    'requestId', 'status', 'finalUrl', 'headers', 'body', 'bodySha256',
    'compressedBytes', 'decodedBytes', 'receiptEvidence', ...(challenge ? ['mitigation'] : []),
  ], 'artifact response');
  if (response.requestId !== ticket.binding.requestId || response.finalUrl !== ticket.binding.url
    || !Number.isSafeInteger(response.status) || !Buffer.isBuffer(response.body)
    || !SHA.test(response.bodySha256) || sha256(response.body) !== response.bodySha256
    || !Number.isSafeInteger(response.compressedBytes) || response.compressedBytes < 0
    || !Number.isSafeInteger(response.decodedBytes) || response.decodedBytes !== response.body.length
    || response.compressedBytes > ticket.binding.maxBytes || response.decodedBytes > ticket.binding.maxBytes) {
    fail('response_invalid', 'artifact response is detached from its ticket');
  }
  const redirect = [301, 302, 303, 307, 308].includes(response.status);
  if (challenge ? !browserKernelArtifactChallengeStatus(response.status)
    : response.status !== 200 && !redirect) fail('response_invalid', 'artifact status is unsupported');
  if (challenge && (response.mitigation !== 'challenge' || response.body.length !== 0 || response.decodedBytes !== 0)) fail('response_invalid', 'challenge body is not compiler input');
  if (redirect && (response.body.length !== 0 || response.decodedBytes !== 0)) {
    fail('response_invalid', 'artifact redirect carries a body');
  }
  const headers = snapshotHeaders(response.headers, response.status, challenge);
  const evidence = exact(response.receiptEvidence, [
    'schema', 'leaseId', 'bindingSha256', 'requestId', 'permitSha256',
    'sourceDocumentGeneration', 'sourceOriginSha256', 'targetUrlSha256',
    'bodySha256', 'compressedBytes', 'decodedBytes', 'contentType', 'statusCode',
    'responseHeadersSha256', 'transitionId', 'candidateSha256', 'receiptHmacSha256',
    'evidenceSha256', 'egressProxySequence', ...(challenge ? ['mitigation'] : []),
  ], 'artifact receipt evidence');
  const bindingSha256 = browserKernelArtifactBindingSha256(ticket.binding);
  if (evidence.schema !== 'apc-browser-kernel-artifact-acquisition-evidence.v1'
    || evidence.leaseId !== ticket.binding.leaseId || evidence.bindingSha256 !== bindingSha256
    || evidence.requestId !== ticket.binding.requestId || evidence.permitSha256 !== ticket.binding.permitSha256
    || evidence.sourceDocumentGeneration !== ticket.binding.sourceDocumentGeneration
    || evidence.sourceOriginSha256 !== sha256(ticket.targetOrigin)
    || evidence.targetUrlSha256 !== sha256(ticket.binding.url)
    || evidence.bodySha256 !== response.bodySha256 || evidence.compressedBytes !== response.compressedBytes
    || evidence.decodedBytes !== response.decodedBytes || evidence.statusCode !== response.status
    || evidence.responseHeadersSha256 !== sha256(canonicalJson(headers))
    || evidence.contentType !== (redirect || challenge ? null : headers['content-type'])
    || challenge && evidence.mitigation !== 'challenge'
    || !UUID.test(evidence.transitionId) || !['candidateSha256', 'receiptHmacSha256', 'evidenceSha256'].every(key => SHA.test(evidence[key]))
    || !Number.isSafeInteger(evidence.egressProxySequence) || evidence.egressProxySequence < 0) {
    fail('response_invalid', 'artifact receipt evidence is detached');
  }
  return Object.freeze({
    requestId: response.requestId, status: response.status, finalUrl: response.finalUrl,
    headers, body: response.body, bodySha256: response.bodySha256,
    compressedBytes: response.compressedBytes, decodedBytes: response.decodedBytes,
    receiptEvidence: Object.freeze({ ...evidence }), ...(challenge ? { mitigation: 'challenge' } : {}),
  });
}

export function createBrowserKernelPrivateArtifactAuthority(configuration = {}) {
  const { flowId, leaseId, intentSha256, targetOrigin, expiresAtMs, journal, getOuterPort,
    readAuthentication, assertLive, clock, commit } = exact(configuration, [
    'flowId', 'leaseId', 'intentSha256', 'targetOrigin', 'expiresAtMs', 'journal', 'getOuterPort',
    'readAuthentication', 'assertLive', 'clock', 'commit',
  ], 'artifact authority configuration');
  if (!UUID.test(flowId ?? '') || !UUID.test(leaseId ?? '') || !SHA.test(intentSha256 ?? '')
    || !isAttemptJournal(journal) || typeof getOuterPort !== 'function'
    || typeof readAuthentication !== 'function' || typeof assertLive !== 'function'
    || typeof clock !== 'function' || typeof commit !== 'function') {
    fail('configuration_invalid', 'artifact authority requires exact private dependencies');
  }
  let origin;
  try { origin = new URL(targetOrigin); } catch { fail('configuration_invalid', 'target origin is invalid'); }
  if (!['https:', 'http:'].includes(origin.protocol) || origin.username || origin.password
    || origin.pathname !== '/' || origin.search || origin.hash || origin.origin !== targetOrigin) {
    fail('configuration_invalid', 'target origin is not canonical');
  }
  integer(expiresAtMs, 'flow expiry', 1);
  let destroyed = false;
  let sequence = 0;
  let active = null;
  const tickets = new WeakMap();
  const ownedBodies = new Set();
  const challengeOutcomes = new WeakMap();

  const now = () => integer(clock(), 'clock', 0);
  const live = () => {
    if (destroyed) fail('destroyed', 'artifact authority is closed');
    assertLive();
    const value = now();
    if (value >= expiresAtMs) fail('expired', 'artifact authority flow expired');
    return value;
  };
  const authenticationFor = ticket => {
    const proof = currentAuthentication(readAuthentication, live());
    if (ticket && !sameAuthentication(proof, ticket.authentication)) {
      fail('authentication_not_current', 'artifact authentication proof changed');
    }
    return proof;
  };
  const ticketLive = ticket => {
    const value = live();
    if (value >= ticket.binding.expiresAtMs) fail('expired', 'artifact ticket expired');
    return value;
  };
  const closeTicket = (ticket, phase) => {
    if (ticket.closed) return;
    ticket.closed = true;
    if (active === ticket) active = null;
    try { journal.transition(ticket.binding.attemptId, phase, {
      schema: 'apc-browser-kernel-artifact-journal.v1', permitSha256: ticket.binding.permitSha256,
      bindingSha256: browserKernelArtifactBindingSha256(ticket.binding), automaticRedispatch: false,
    }); ticket.settlement = phase; } catch {
      // Never contradict an already durable terminal settlement. If the
      // journal is unavailable or still nonterminal, preserve uncertainty.
      let durablePhase;
      try { durablePhase = journal.read(ticket.binding.attemptId)?.phase; } catch {}
      ticket.settlement = ['failed', 'verified', 'unknown_outcome'].includes(durablePhase)
        ? durablePhase : 'unknown_outcome';
    }
  };

  function prepare(input) {
    const startedAtMs = live();
    if (active || sequence >= MAX_REQUESTS) fail('lifecycle_invalid', 'artifact acquisition overlaps or exceeds its bound');
    input = exact(input, ['requestId', 'url', 'maxBytes', 'timeoutMs'], 'prepare request');
    if (!UUID.test(input.requestId ?? '')) fail('input_invalid', 'request ID is invalid');
    const requestUrl = urlForOrigin(input.url, targetOrigin);
    integer(input.maxBytes, 'maximum artifact bytes', MIN_BYTES, MAX_BYTES);
    integer(input.timeoutMs, 'artifact timeout', 1, MAX_TIMEOUT_MS);
    // Reserve before every callback (authentication, journal, commit, port).
    // A failed attempt is charged and cannot reopen the overlap window.
    sequence += 1;
    const reservation = {};
    active = reservation;
    let attemptId = null;
    const reserved = () => {
      if (destroyed || active !== reservation) fail('destroyed', 'artifact authority closed during prepare');
      live();
    };
    try {
      const authentication = currentAuthentication(readAuthentication, startedAtMs);
      reserved();
      const requestExpiry = startedAtMs + input.timeoutMs;
      const effectiveExpiry = Math.min(expiresAtMs, authentication.expiresAtMs, requestExpiry);
      if (effectiveExpiry <= live()) fail('expired', 'artifact acquisition has no live interval');
      attemptId = journal.start('read', 'planned', sha256(canonicalJson({
      flowId, leaseId, requestId: input.requestId, urlSha256: sha256(requestUrl.href),
      intentSha256, sourceDocumentGeneration: authentication.sourceDocumentGeneration,
      })), {
      schema: 'apc-browser-kernel-artifact-planned.v1', browserKernelLeaseId: leaseId,
      requestId: input.requestId, urlSha256: sha256(requestUrl.href), intentSha256,
      sourceDocumentGeneration: authentication.sourceDocumentGeneration,
      });
      const permitInput = Object.freeze({
      leaseId, flowId, requestId: input.requestId, sequence,
      targetUrlSha256: sha256(requestUrl.href), sourceDocumentGeneration: authentication.sourceDocumentGeneration,
      intentSha256, expiresAtMs: effectiveExpiry, maxBytes: input.maxBytes,
      });
      const permitSha256 = commit('ARTIFACT-ACQUISITION-PERMIT', permitInput);
      reserved();
    if (typeof permitSha256 !== 'string' || !SHA.test(permitSha256)) {
      fail('commit_invalid', 'private artifact permit commitment is invalid');
    }
    journal.bindRead(attemptId, {
      capabilityId: `cap_sha256:${permitSha256}`, operationId: 'browser-kernel-artifact-acquisition',
      effectKey: 'artifact-read', resolvedRequestSha256: sha256(canonicalJson(permitInput)),
      permitSha256, sessionScopeId: leaseId,
    });
      journal.reserveOneShotReadAuthorization(attemptId);
      reserved();
    journal.transition(attemptId, 'permit_durable', {
      schema: 'apc-browser-kernel-artifact-permit.v1', permitSha256,
      requestId: input.requestId, urlSha256: sha256(requestUrl.href), automaticRedispatch: false,
    });
      const binding = snapshotBrowserKernelArtifactAcquisitionBinding({
      schema: 'apc-browser-kernel-artifact-acquisition-binding.v1', flowId, leaseId, intentSha256,
      attemptId, requestId: input.requestId, permitSha256, url: requestUrl.href,
      sourceDocumentGeneration: authentication.sourceDocumentGeneration, issuedAtMs: startedAtMs,
      expiresAtMs: effectiveExpiry, maxBytes: input.maxBytes,
    });
    const port = getOuterPort();
      reserved();
    if (!isBrowserKernelMockttpArtifactAcquisitionPort(port)) fail('outer_port_invalid', 'artifact outer port is not branded');
    const methods = browserKernelMockttpArtifactAcquisitionPortMethods(port);
      reserved();
      const handle = methods.prepare(binding);
      try {
        reserved();
        if (live() >= effectiveExpiry) fail('expired', 'artifact acquisition expired during outer prepare');
      } catch (error) {
        try { methods.abandon(handle); } catch {}
        throw error;
      }
    if (!handle || (typeof handle !== 'object' && typeof handle !== 'function')) {
      fail('outer_port_invalid', 'artifact outer prepare returned no opaque handle');
    }
    const ticket = Object.freeze({});
    const state = { ticket, binding, handle, methods, authentication, targetOrigin, sequence, dispatched: false,
      decisionUsed: false, consuming: false, closed: false, response: null };
    tickets.set(ticket, state);
    active = state;
      return ticket;
    } catch (error) {
      if (attemptId !== null) {
        try {
          const phase = journal.read(attemptId)?.phase;
          if (phase === 'planned' || phase === 'permit_durable') journal.transition(attemptId, 'failed', {
            schema: 'apc-browser-kernel-artifact-failed.v1', automaticRedispatch: false,
          });
        } catch {}
      }
      if (active === reservation) active = null;
      throw error;
    }
  }

  function ticketFor(ticket) {
    const state = tickets.get(ticket);
    if (!state || state.closed || active !== state) fail('ticket_invalid', 'artifact ticket is absent or settled');
    return state;
  }

  function dispatch(ticket) {
    const state = ticketFor(ticket);
    ticketLive(state);
    authenticationFor(state);
    ticketLive(state);
    if (state.dispatched || state.consuming) fail('lifecycle_invalid', 'artifact ticket is already dispatched');
    journal.transition(state.binding.attemptId, 'dispatching', {
      schema: 'apc-browser-kernel-artifact-dispatch.v1', permitSha256: state.binding.permitSha256,
      bindingSha256: browserKernelArtifactBindingSha256(state.binding), automaticRedispatch: false,
    });
    state.dispatched = true;
    ticketLive(state);
    return Object.freeze({ url: state.binding.url, acquisitionPermitSha256: state.binding.permitSha256,
      timeoutMs: state.binding.expiresAtMs - ticketLive(state) });
  }

  function decide(input) {
    try {
      input = exact(input, ['schema', 'requestId', 'leaseId', 'sequence', 'deadlineAtMs', 'operation', 'url', 'permitSha256', 'documentGeneration'], 'policy request');
      if (!active || active.closed || active.decisionUsed || !active.dispatched) return 'unknown';
      ticketLive(active);
      authenticationFor(active);
      ticketLive(active);
      if (input.schema !== 'apc-browser-kernel-policy-request.v2' || input.operation !== 'acquire'
        || !UUID.test(input.requestId) || !Number.isSafeInteger(input.sequence) || input.sequence < 0
        // The policy-channel RPC deadline is sampled by the worker after
        // dispatch.  It proves only that this RPC is current; ticketLive()
        // remains the independent, non-extendable acquisition deadline.
        || !Number.isSafeInteger(input.deadlineAtMs) || input.deadlineAtMs < live()
        || input.permitSha256 !== active.binding.permitSha256
        || input.url !== active.binding.url || input.leaseId !== leaseId
        || input.documentGeneration !== active.binding.sourceDocumentGeneration) {
        return 'unknown';
      }
      active.decisionUsed = true;
      return 'allow_artifact_acquisition';
    } catch { return 'unknown'; }
  }

  async function consume(ticket) {
    const state = ticketFor(ticket);
    ticketLive(state);
    authenticationFor(state);
    ticketLive(state);
    if (!state.dispatched || !state.decisionUsed || state.consuming) fail('lifecycle_invalid', 'artifact consume requires one policy-decided ticket');
    state.consuming = true;
    let response;
    let challengeError = null;
    try {
      response = await state.methods.consume(state.handle);
      ticketLive(state);
      authenticationFor(state);
      ticketLive(state);
      const checked = validateResponse(response, state);
      ownedBodies.add(checked.body);
      state.response = checked;
      journal.transition(state.binding.attemptId, 'response_recorded', {
        schema: 'apc-browser-kernel-artifact-response.v1', permitSha256: state.binding.permitSha256,
        bindingSha256: browserKernelArtifactBindingSha256(state.binding), bodySha256: checked.bodySha256,
        compressedBytes: checked.compressedBytes, decodedBytes: checked.decodedBytes,
        evidenceSha256: checked.receiptEvidence.evidenceSha256, automaticRedispatch: false,
      });
      if (checked.mitigation === 'challenge') {
        // A verified HTTP challenge is a settled acquisition failure, not
        // application content, application success or an uncertain dispatch.
        journal.transition(state.binding.attemptId, 'failed', {
          schema: 'apc-browser-kernel-artifact-challenge.v1', permitSha256: state.binding.permitSha256,
          evidenceSha256: checked.receiptEvidence.evidenceSha256, automaticRedispatch: false,
        });
        state.closed = true; state.settlement = 'failed';
        if (active === state) active = null;
        ticketLive(state); authenticationFor(state); ticketLive(state);
        challengeError = Object.assign(new Error('private artifact acquisition requires same-owner challenge recovery'),
          { code: 'browser_kernel_private_artifact_challenge_observed', automaticRedispatch: false });
        challengeOutcomes.set(challengeError, state);
        throw challengeError;
      }
      journal.transition(state.binding.attemptId, 'verified', {
        schema: 'apc-browser-kernel-artifact-verified.v1', permitSha256: state.binding.permitSha256,
        evidenceSha256: checked.receiptEvidence.evidenceSha256, automaticRedispatch: false,
      });
      state.closed = true; state.settlement = 'verified';
      if (active === state) active = null;
      ticketLive(state);
      return checked;
    } catch (error) {
      if (challengeError !== null && error === challengeError) throw error;
      if (response?.body && Buffer.isBuffer(response.body)) response.body.fill(0);
      closeTicket(state, state.dispatched ? 'unknown_outcome' : 'failed');
      try { state.methods.abandon(state.handle); } catch {}
      throw error;
    }
  }

  function takeChallengeOutcome(error) {
    const state = error !== null && (typeof error === 'object' || typeof error === 'function')
      ? challengeOutcomes.get(error) : null;
    if (!state) return null;
    challengeOutcomes.delete(error); // one owner decision, consumed before any work
    try {
      // The response was validated and settled within its acquisition budget.
      // Its spent dispatch permit does not authorize recovery. Current owner,
      // unchanged authentication and a new navigation permit do that instead.
      live(); authenticationFor(state); live();
      if (active !== null || state.settlement !== 'failed'
        || journal.read(state.binding.attemptId)?.phase !== 'failed') return null;
      live();
      return Object.freeze({ binding: state.binding, authentication: state.authentication,
        evidence: state.response.receiptEvidence, status: state.response.status });
    } catch { return null; } // unavailable recovery never masks the settled error
  }

  function abandon(ticket) {
    const state = tickets.get(ticket);
    if (!state) fail('ticket_invalid', 'artifact ticket is not owned');
    if (state.closed) return Object.freeze({ status: state.settlement ?? 'failed', automaticRedispatch: false });
    if (active !== state) fail('ticket_invalid', 'artifact ticket is detached');
    const phase = state.dispatched ? 'unknown_outcome' : 'failed';
    closeTicket(state, phase);
    try { state.methods.abandon(state.handle); } catch {}
    return Object.freeze({ status: state.settlement, automaticRedispatch: false });
  }

  function destroy() {
    if (destroyed) return Object.freeze({ destroyed: true });
    destroyed = true;
    if (active?.binding && !active.closed) {
      const state = active;
      closeTicket(state, state.dispatched ? 'unknown_outcome' : 'failed');
      try { state.methods.abandon(state.handle); } catch {}
    }
    for (const body of ownedBodies) body.fill(0);
    ownedBodies.clear();
    return Object.freeze({ destroyed: true });
  }

  return Object.freeze({ prepare, dispatch, consume, abandon, destroy, decide, takeChallengeOutcome });
}
