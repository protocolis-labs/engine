import crypto from 'node:crypto';

import { MAX_VERIFIED_READ_RESPONSE_BYTES } from './read-policy.mjs';

const HASH_PATTERN = /^sha256:[0-9a-f]{64}$/u;
const MAX_EVENTS = 32;
const MAX_BODY_BYTES = MAX_VERIFIED_READ_RESPONSE_BYTES;

export class EffectHistoryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'EffectHistoryError';
    this.code = code;
  }
}

export function canonicalizeEffectValue(value) {
  if (Array.isArray(value)) return value.map(canonicalizeEffectValue);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value).sort().map(key => [key, canonicalizeEffectValue(value[key])]),
    );
  }
  return value;
}

export const canonicalEffectJson = value => JSON.stringify(canonicalizeEffectValue(value));

export function effectSha256(value) {
  const bytes = typeof value === 'string' || Buffer.isBuffer(value)
    ? value
    : canonicalEffectJson(value);
  return `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;
}

function requireHash(value, field) {
  if (!HASH_PATTERN.test(value ?? '')) {
    throw new EffectHistoryError('history_hash_invalid', `${field} must be a sha256 digest`);
  }
}

function normalizedHeaders(headers = {}) {
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new EffectHistoryError('history_headers_invalid', 'headers must be an object');
  }
  return canonicalizeEffectValue(Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [String(name).toLowerCase(), String(value)]),
  ));
}

export function createEffectHistory({ capsuleHash, sliceHash, events = [] }) {
  const history = {
    schema: 'uwc-effect-history.v1',
    capsuleHash,
    sliceHash,
    events: structuredClone(events),
  };
  validateEffectHistory(history);
  return history;
}

export function requestIntent({
  capsuleHash,
  sliceHash,
  callsiteId,
  transitionIndex,
  method = 'GET',
  canonicalUrl,
  headers = {},
  body = '',
}) {
  requireHash(capsuleHash, 'capsuleHash');
  requireHash(sliceHash, 'sliceHash');
  if (!callsiteId || !Number.isInteger(transitionIndex) || transitionIndex < 0) {
    throw new EffectHistoryError('effect_identity_invalid', 'callsiteId and non-negative transitionIndex are required');
  }
  const normalizedMethod = String(method).toUpperCase();
  const normalizedBody = String(body);
  if (!['GET', 'HEAD'].includes(normalizedMethod) || normalizedBody !== '') {
    throw new EffectHistoryError(
      'effect_mutation_disabled',
      'replay v1 accepts only bodyless GET/HEAD effects until settlement is bound to effect keys',
    );
  }
  const normalized = normalizedHeaders(headers);
  const bodyHash = effectSha256(normalizedBody);
  const requestDigest = effectSha256({
    bodyHash,
    canonicalUrl: String(canonicalUrl),
    headers: normalized,
    method: normalizedMethod,
  });
  const effectKey = effectSha256({ capsuleHash, callsiteId, requestDigest, sliceHash, transitionIndex });
  return {
    effectKey,
    capsuleHash,
    sliceHash,
    callsiteId,
    transitionIndex,
    method: normalizedMethod,
    canonicalUrl: String(canonicalUrl),
    headers: normalized,
    bodyHash,
    requestDigest,
  };
}

export function challengeIntent({
  capsuleHash,
  sliceHash,
  callsiteId,
  transitionIndex,
  challengeClass,
  publicPrompt,
}) {
  requireHash(capsuleHash, 'capsuleHash');
  requireHash(sliceHash, 'sliceHash');
  if (!callsiteId || !Number.isInteger(transitionIndex) || transitionIndex < 0) {
    throw new EffectHistoryError('effect_identity_invalid', 'callsiteId and non-negative transitionIndex are required');
  }
  const requestDigest = effectSha256({
    challengeClass: String(challengeClass),
    publicPrompt: String(publicPrompt),
  });
  const effectKey = effectSha256({ capsuleHash, callsiteId, requestDigest, sliceHash, transitionIndex });
  return {
    effectKey,
    capsuleHash,
    sliceHash,
    callsiteId,
    transitionIndex,
    challengeClass: String(challengeClass),
    publicPrompt: String(publicPrompt),
    requestDigest,
  };
}

export function verifyEffectIntent(intent) {
  if (!intent || typeof intent !== 'object') {
    throw new EffectHistoryError('effect_intent_invalid', 'effect intent must be an object');
  }
  const expected = Object.hasOwn(intent, 'canonicalUrl')
    ? requestIntent({ ...intent, body: '' })
    : challengeIntent(intent);
  for (const field of ['effectKey', 'requestDigest', 'capsuleHash', 'sliceHash', 'callsiteId', 'transitionIndex']) {
    if (intent[field] !== expected[field]) {
      throw new EffectHistoryError('effect_intent_digest_mismatch', `${field} does not match the canonical intent`);
    }
  }
  if (Object.hasOwn(intent, 'canonicalUrl') && intent.bodyHash !== expected.bodyHash) {
    throw new EffectHistoryError('effect_intent_digest_mismatch', 'bodyHash does not match the bounded GET intent');
  }
  return expected;
}

export function appendResponseEvidence(history, intent, response) {
  validateEffectHistory(history);
  const verified = verifyEffectIntent(intent);
  if (verified.capsuleHash !== history.capsuleHash || verified.sliceHash !== history.sliceHash) {
    throw new EffectHistoryError('history_identity_mismatch', 'response intent is outside this history');
  }
  if (history.events.some(event => event.effectKey === verified.effectKey)) {
    throw new EffectHistoryError('history_duplicate_effect', 'response effect already has recorded evidence');
  }
  if (history.events.length >= MAX_EVENTS) {
    throw new EffectHistoryError('history_event_budget', 'effect history event budget exceeded');
  }
  const body = String(response.body ?? '');
  if (Buffer.byteLength(body, 'utf8') > MAX_BODY_BYTES) {
    throw new EffectHistoryError('history_body_budget', 'response body exceeds 2 MiB');
  }
  requireHash(response.acquisitionEvidenceHash, 'acquisitionEvidenceHash');
  const headers = normalizedHeaders(response.headers);
  const status = Number(response.status);
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    throw new EffectHistoryError('history_status_invalid', 'response status must be 100-599');
  }
  const responseDigest = effectSha256({
    acquisitionEvidenceHash: response.acquisitionEvidenceHash,
    body,
    headers,
    status,
  });
  history.events.push({
    kind: 'ResponseEvidence',
    effectKey: verified.effectKey,
    requestDigest: verified.requestDigest,
    status,
    headers,
    body,
    responseDigest,
    acquisitionEvidenceHash: response.acquisitionEvidenceHash,
  });
  return history.events.at(-1);
}

export function appendUserChallengeEvidence(history, intent, evidence) {
  validateEffectHistory(history);
  const verified = verifyEffectIntent(intent);
  if (verified.capsuleHash !== history.capsuleHash || verified.sliceHash !== history.sliceHash) {
    throw new EffectHistoryError('history_identity_mismatch', 'challenge intent is outside this history');
  }
  if (history.events.some(event => event.effectKey === verified.effectKey)) {
    throw new EffectHistoryError('history_duplicate_effect', 'challenge effect already has recorded evidence');
  }
  if (history.events.length >= MAX_EVENTS) {
    throw new EffectHistoryError('history_event_budget', 'effect history event budget exceeded');
  }
  const opaqueValueReference = String(evidence.opaqueValueReference ?? '');
  if (!opaqueValueReference || Buffer.byteLength(opaqueValueReference, 'utf8') > 4096) {
    throw new EffectHistoryError('challenge_reference_invalid', 'opaque challenge reference must be 1-4096 bytes');
  }
  history.events.push({
    kind: 'UserChallengeEvidence',
    effectKey: verified.effectKey,
    requestDigest: verified.requestDigest,
    opaqueValueReference,
    evidenceHash: effectSha256({ effectKey: verified.effectKey, opaqueValueReference }),
  });
  return history.events.at(-1);
}

export function validateEffectHistory(history) {
  if (!history || history.schema !== 'uwc-effect-history.v1' || !Array.isArray(history.events)) {
    throw new EffectHistoryError('history_shape_invalid', 'expected uwc-effect-history.v1');
  }
  requireHash(history.capsuleHash, 'capsuleHash');
  requireHash(history.sliceHash, 'sliceHash');
  if (history.events.length > MAX_EVENTS) {
    throw new EffectHistoryError('history_event_budget', 'effect history event budget exceeded');
  }
  const keys = new Set();
  for (const event of history.events) {
    requireHash(event.effectKey, 'effectKey');
    requireHash(event.requestDigest, 'requestDigest');
    if (keys.has(event.effectKey)) {
      throw new EffectHistoryError('history_duplicate_effect', 'effect keys must be unique');
    }
    keys.add(event.effectKey);
    if (event.kind === 'ResponseEvidence') {
      requireHash(event.acquisitionEvidenceHash, 'acquisitionEvidenceHash');
      const expected = effectSha256({
        acquisitionEvidenceHash: event.acquisitionEvidenceHash,
        body: event.body,
        headers: normalizedHeaders(event.headers),
        status: event.status,
      });
      if (event.responseDigest !== expected) {
        throw new EffectHistoryError('history_response_digest_mismatch', 'response evidence digest mismatch');
      }
    } else if (event.kind === 'UserChallengeEvidence') {
      const expected = effectSha256({
        effectKey: event.effectKey,
        opaqueValueReference: event.opaqueValueReference,
      });
      if (event.evidenceHash !== expected) {
        throw new EffectHistoryError('history_challenge_digest_mismatch', 'challenge evidence digest mismatch');
      }
    } else {
      throw new EffectHistoryError('history_event_kind_invalid', `unknown history event kind: ${event.kind}`);
    }
  }
  return true;
}

export function runReplayWorkflow({
  history,
  execute,
  responseBroker = null,
  challengeProvider = null,
  maxExecutions = 16,
}) {
  validateEffectHistory(history);
  if (typeof execute !== 'function' || !Number.isInteger(maxExecutions) || maxExecutions < 1) {
    throw new EffectHistoryError('replay_configuration_invalid', 'execute and a positive execution budget are required');
  }
  const dispatchLedger = {};
  const promptLedger = {};
  const outcomes = [];
  for (let executionStarts = 1; executionStarts <= maxExecutions; executionStarts += 1) {
    validateEffectHistory(history);
    const outcome = execute(structuredClone(history));
    if (!outcome || outcome.schema !== 'uwc-replay-outcome.v1') {
      throw new EffectHistoryError('replay_outcome_invalid', 'capsule emitted an invalid replay outcome');
    }
    if (outcome.capsuleHash !== history.capsuleHash || outcome.sliceHash !== history.sliceHash) {
      throw new EffectHistoryError('replay_identity_mismatch', 'capsule outcome does not match history identity');
    }
    if (outcome.historyLength !== history.events.length) {
      throw new EffectHistoryError('replay_history_length_mismatch', 'capsule observed a different history length');
    }
    outcomes.push(canonicalizeEffectValue(outcome));
    if (outcome.kind === 'NeedResponse') {
      const verified = verifyEffectIntent(outcome.intent);
      if (outcome.effectKey !== verified.effectKey) {
        throw new EffectHistoryError('replay_effect_key_mismatch', 'response outcome and intent effect keys differ');
      }
      if (history.events.some(event => event.effectKey === outcome.effectKey)) {
        throw new EffectHistoryError('replay_repeated_effect', 'capsule requested an already-recorded response');
      }
      if (!responseBroker) {
        return { status: 'paused-response', history, pause: outcome, executionStarts, dispatchLedger, promptLedger, outcomes };
      }
      dispatchLedger[outcome.effectKey] = (dispatchLedger[outcome.effectKey] ?? 0) + 1;
      if (dispatchLedger[outcome.effectKey] !== 1) {
        throw new EffectHistoryError('replay_duplicate_dispatch', 'response effect would dispatch twice');
      }
      appendResponseEvidence(history, outcome.intent, responseBroker(outcome.intent));
      continue;
    }
    if (outcome.kind === 'NeedUserChallenge') {
      const verified = verifyEffectIntent(outcome.intent);
      if (outcome.effectKey !== verified.effectKey) {
        throw new EffectHistoryError('replay_effect_key_mismatch', 'challenge outcome and intent effect keys differ');
      }
      if (history.events.some(event => event.effectKey === outcome.effectKey)) {
        throw new EffectHistoryError('replay_repeated_effect', 'capsule requested an already-recorded challenge');
      }
      if (!challengeProvider) {
        return { status: 'paused-user', history, pause: outcome, executionStarts, dispatchLedger, promptLedger, outcomes };
      }
      promptLedger[outcome.effectKey] = (promptLedger[outcome.effectKey] ?? 0) + 1;
      if (promptLedger[outcome.effectKey] !== 1) {
        throw new EffectHistoryError('replay_duplicate_prompt', 'user challenge would prompt twice');
      }
      appendUserChallengeEvidence(history, outcome.intent, challengeProvider(outcome.intent));
      continue;
    }
    return {
      status: outcome.kind === 'Complete' ? 'complete' : 'stopped',
      history,
      outcome,
      executionStarts,
      dispatchLedger,
      promptLedger,
      outcomes,
    };
  }
  throw new EffectHistoryError('replay_execution_budget', 'capsule restart budget exceeded');
}
