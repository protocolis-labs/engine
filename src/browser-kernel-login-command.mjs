import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { URL } from 'node:url';

import { canonicalJson } from './canonical-json.mjs';
import { brokerAccountBinding } from './credential-packet.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const CREDENTIAL_REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const DTO_SCHEMA = 'apc-browser-kernel-candidate-login-command.v1';
const AUTHORITY_FLAGS = Object.freeze({
  candidateOnly: true,
  browserAuthority: false,
  credentialAuthority: false,
  dispatchAuthority: false,
  requestAuthority: false,
});
const COMMAND_KEYS = Object.freeze({
  start: Object.freeze([
    'action', 'requestedFlowId', 'targetUrl', 'requestedCredentialOrigin',
    'requestedOrigins', 'credentialRef', 'intent',
  ]),
  status: Object.freeze(['action', 'requestedFlowId']),
  close: Object.freeze(['action', 'requestedFlowId']),
  continue: Object.freeze([
    'action', 'requestedFlowId', 'requestedChallengeSha256', 'factorRef',
  ]),
  select: Object.freeze([
    'action', 'requestedFlowId', 'requestedChallengeSha256', 'method',
  ]),
  read: Object.freeze(['action', 'requestedFlowId', 'targetUrl', 'intent']),
  follow: Object.freeze(['action', 'requestedFlowId', 'intent']),
});
const INTENT_STOP_WORDS = new Set([
  'a', 'an', 'and', 'at', 'for', 'go', 'in', 'navigate', 'of', 'on', 'open',
  'or', 'read', 'show', 'the', 'to', 'view', 'with',
]);

export class BrowserKernelCandidateLoginCommandError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelCandidateLoginCommandError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelCandidateLoginCommandError(code, message);
}

function inputFailure(message) {
  fail('browser_kernel_candidate_login_input_invalid', message);
}

function shallowInput(value) {
  return snapshotBrowserKernelShallowRecord(value, {
    fail: () => inputFailure('candidate login command contains malformed inert data'),
    code: 'browser_kernel_candidate_login_input_invalid',
    field: 'candidate login command',
  });
}

function exactInput(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => inputFailure(`${field} contains malformed inert data`),
    code: 'browser_kernel_candidate_login_input_invalid',
    field,
  });
}

function requestedFlowId(value) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    inputFailure('requestedFlowId must be a UUID-shaped non-authority identifier');
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    inputFailure(`${field} must be SHA-256`);
  }
  return value;
}

function credentialReference(value, field) {
  if (typeof value !== 'string' || !CREDENTIAL_REF.test(value)) {
    inputFailure(`${field} must be an opaque KeeVault metadata reference`);
  }
  return value;
}

function canonicalOrigin(value, field) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 4_096) {
    inputFailure(`${field} is invalid`);
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    inputFailure(`${field} is invalid`);
  }
  if (url.protocol !== 'https:' || url.origin !== value
    || url.username || url.password || url.hash) {
    inputFailure(`${field} must be one canonical HTTPS origin request`);
  }
  return value;
}

function canonicalTargetUrl(value) {
  if (typeof value !== 'string' || value.length < 1
    || Buffer.byteLength(value, 'utf8') > 4_096) {
    inputFailure('targetUrl is invalid');
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    inputFailure('targetUrl is invalid');
  }
  if (url.protocol !== 'https:' || url.href !== value
    || url.username || url.password || url.hash) {
    inputFailure('targetUrl must be one canonical HTTPS URL without embedded authority or fragment');
  }
  return Object.freeze({ href: url.href, origin: url.origin });
}

function checkedIntent(value, field = 'intent') {
  if (typeof value !== 'string' || value.length < 1
    || Buffer.byteLength(value, 'utf8') > 4_096) {
    inputFailure(`${field} must be 1 to 4096 UTF-8 bytes`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function browserKernelCandidateIntentTerms(value) {
  if (arguments.length !== 1) inputFailure('intent helper accepts one value');
  const intent = checkedIntent(value);
  const terms = [...new Set(intent.normalize('NFKC').toLowerCase()
    .split(/[^a-z0-9_-]+/u)
    .filter(term => term.length > 0 && term.length <= 32 && !INTENT_STOP_WORDS.has(term)))];
  if (terms.length < 1 || terms.length > 8) {
    inputFailure('intent must yield 1 to 8 bounded semantic terms');
  }
  return Object.freeze(terms);
}

function requestedOriginList(value) {
  if (!Array.isArray(value) || value.length > 16) {
    inputFailure('requestedOrigins must be a bounded standard array');
  }
  const origins = value.map((origin, index) =>
    canonicalOrigin(origin, `requestedOrigins[${index}]`));
  if (new Set(origins).size !== origins.length) {
    inputFailure('requestedOrigins must not contain duplicates');
  }
  return Object.freeze(origins);
}

function candidateDto(fields) {
  return Object.freeze({
    schema: DTO_SCHEMA,
    ...fields,
    ...AUTHORITY_FLAGS,
  });
}

function lowerStart(command) {
  if (command.requestedFlowId !== null) {
    inputFailure('start must leave requestedFlowId null for assignment by the private owner');
  }
  const target = canonicalTargetUrl(command.targetUrl);
  const requestedCredentialOrigin = canonicalOrigin(
    command.requestedCredentialOrigin,
    'requestedCredentialOrigin',
  );
  const requestedOrigins = requestedOriginList(command.requestedOrigins);
  const credentialRef = credentialReference(command.credentialRef, 'credentialRef');
  const intent = checkedIntent(command.intent);
  const credentialContextHintSha256 = sha256(canonicalJson({
    account: brokerAccountBinding(credentialRef, target.origin),
    requestedCredentialOrigin,
  }));
  return candidateDto({
    action: 'start',
    requestedFlowId: null,
    targetUrl: target.href,
    requestedCredentialOrigin,
    requestedOrigins,
    credentialRef,
    intentSha256: sha256(intent),
    credentialContextHintSha256,
  });
}

function lowerFlowOnly(command) {
  return candidateDto({
    action: command.action,
    requestedFlowId: requestedFlowId(command.requestedFlowId),
  });
}

function lowerContinue(command) {
  return candidateDto({
    action: 'continue',
    requestedFlowId: requestedFlowId(command.requestedFlowId),
    requestedChallengeSha256: digest(
      command.requestedChallengeSha256,
      'requestedChallengeSha256',
    ),
    factorRef: credentialReference(command.factorRef, 'factorRef'),
  });
}

function lowerSelect(command) {
  if (!['push', 'webauthn'].includes(command.method)) {
    inputFailure('factor selection method is unsupported');
  }
  return candidateDto({
    action: 'select',
    requestedFlowId: requestedFlowId(command.requestedFlowId),
    requestedChallengeSha256: digest(
      command.requestedChallengeSha256,
      'requestedChallengeSha256',
    ),
    method: command.method,
  });
}

function lowerRead(command) {
  const target = canonicalTargetUrl(command.targetUrl);
  const intent = checkedIntent(command.intent, 'read intent');
  return candidateDto({
    action: 'read',
    requestedFlowId: requestedFlowId(command.requestedFlowId),
    targetUrl: target.href,
    intentSha256: sha256(intent),
  });
}

function lowerFollow(command) {
  const intent = checkedIntent(command.intent, 'follow intent');
  return candidateDto({
    action: 'follow',
    requestedFlowId: requestedFlowId(command.requestedFlowId),
    intentSha256: sha256(intent),
    intentTerms: browserKernelCandidateIntentTerms(intent),
  });
}

/**
 * Synchronously lowers inert public input into a candidate-only description.
 * The output is not a command capability and cannot dispatch or prove success.
 * A private composition root exclusively owns flow assignment, challenge and
 * replay state, clocks, origin admission, factor-reference resolution,
 * dispatch, result production, and result validation. No installed or runtime
 * authority is issued here.
 */
export function lowerBrowserKernelCandidateLoginCommand(value) {
  if (arguments.length !== 1) inputFailure('candidate lowerer accepts one command');
  const shallow = shallowInput(value);
  const action = shallow.action;
  if (typeof action !== 'string' || !Object.hasOwn(COMMAND_KEYS, action)) {
    inputFailure('candidate login action is unsupported');
  }
  const command = exactInput(shallow, COMMAND_KEYS[action], `${action} candidate command`);
  if (command.action !== action) inputFailure('candidate login action changed during parsing');

  if (action === 'start') return lowerStart(command);
  if (action === 'status' || action === 'close') return lowerFlowOnly(command);
  if (action === 'continue') return lowerContinue(command);
  if (action === 'select') return lowerSelect(command);
  if (action === 'read') return lowerRead(command);
  return lowerFollow(command);
}

export function browserKernelCandidateLoginCommandVersion() {
  return 'candidate-browser-kernel-login-command-v3';
}

// Preserve the legacy import surface only so excluded callers fail closed at
// invocation instead of making the surrounding module graph unloadable. These
// shims deliberately do not inspect arguments, invoke callbacks, or produce a
// request/result object. Runtime dispatch belongs to the private product root.
export {
  BrowserKernelCandidateLoginCommandError as BrowserKernelLoginCommandError,
};

export const browserKernelIntentTerms = browserKernelCandidateIntentTerms;

function runtimeUnavailable() {
  fail(
    'browser_kernel_login_runtime_unavailable',
    'login runtime dispatch requires the private installed product root',
  );
}

export function createBrowserKernelProductStartRequest() {
  runtimeUnavailable();
}

export async function runBrowserKernelLoginCommand() {
  runtimeUnavailable();
}
