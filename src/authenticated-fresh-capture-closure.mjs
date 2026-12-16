import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  validateAuthenticatedSessionTransportCapability,
} from './authenticated-session-transport-capability.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import {
  validateAuthenticatedSourceSecurityClosure,
} from './authenticated-source-security-closure.mjs';
import {
  validateStructuredOperationSelectionBinding,
} from './structured-operation-selection.mjs';

const PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-fresh-capture-closure.v3+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-fresh-capture-closure/v3';
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const SUMMARY_DOMAIN =
  'APC-AUTHENTICATED-FRESH-CAPTURE-SUMMARY-V3\0';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedFreshCaptureClosureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedFreshCaptureClosureError';
    this.code = code;
  }
}

function clone(value, field) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 2_000_000,
      maxBytes: 128 * 1024 * 1024,
    }));
  } catch (error) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function d3Boundary() {
  return {
    sourceProtocolSandwichComplete: true,
    securityProjectionSandwichComplete: true,
    valueFlowProjectionSandwichComplete: true,
    installedFreshCaptureComplete: true,
    completeD3: true,
    realOriginQualified: false,
  };
}

function captureSummaryCore(capture, phase) {
  let transportCapability = null;
  try {
    transportCapability = validateAuthenticatedSessionTransportCapability(
      capture?.session?.transportCapability,
      {
        requiredCapabilities: [
          AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
          AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE,
        ],
      },
    );
  } catch {}
  let selectionBinding = null;
  try {
    selectionBinding = validateStructuredOperationSelectionBinding(
      capture?.selection?.binding,
    );
  } catch {}
  if (capture?.schema !== 'apc-authenticated-deployment-session-capture.v3'
    || capture.status !== 'fresh_capture_complete'
    || !['pre', 'post'].includes(phase)
    || !Number.isSafeInteger(capture.capturedAtMs) || capture.capturedAtMs < 0
    || capture.witness?.status !== 'attested'
    || capture.revalidationReceipt?.status !== 'revalidated'
    || !transportCapability
    || capture.session.ownerRemainsLive !== true
    || capture.mutationRequests !== 0
    || capture.targetCodeExecuted !== false
    || capture.authority?.evidenceOnly !== true
    || capture.authority?.authorityValuesPresent !== false
    || capture.authority?.dispatchAuthority !== false
    || capture.authority?.capabilityAuthority !== false
    || capture.authority?.promotionAuthority !== false
    || capture.authority?.warmInstallationAuthority !== false
    || capture.authority?.lifecycleAuthority !== false
    || capture.authority?.realOriginAuthority !== false
    || !selectionBinding
    || selectionBinding.executeRead !== false
    || capture.selection?.bindingSha256
      !== sha256(canonicalJson(selectionBinding))) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_evidence_invalid',
      `${phase} capture was not emitted by one live authority-free authenticated owner`,
    );
  }
  const source = capture.source;
  const session = capture.session;
  if (!source || !session
    || typeof source.applicationOrigin !== 'string'
    || typeof source.authenticatedEntryUrl !== 'string'
    || !/^[a-f0-9]{64}$/u.test(source.authenticatedEntryBodySha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(source.artifactSetSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(source.causalClosureSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(source.candidateSha256 ?? '')
    || !Number.isSafeInteger(source.authenticatedEntryRequests)
    || source.authenticatedEntryRequests < 1
    || !Number.isSafeInteger(source.authenticatedArtifactCount)
    || source.authenticatedArtifactCount < 1
    || !Number.isSafeInteger(source.anonymousRevalidationRequests)
    || source.anonymousRevalidationRequests < 1
    || !/^[a-f0-9]{24}$/u.test(session.sessionScopeId ?? '')
    || !/^[a-f0-9]{64}$/u.test(session.accountBindingSha256 ?? '')
    || transportCapability.binding.originSha256
      !== sha256(canonicalJson(source.applicationOrigin))
    || transportCapability.binding.sessionScopeSha256
      !== sha256(session.sessionScopeId)
    || transportCapability.binding.accountBindingSha256
      !== session.accountBindingSha256) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_evidence_invalid',
      `${phase} capture summary is incomplete`,
    );
  }
  return {
    schema: 'apc-authenticated-fresh-capture-summary-core.v3',
    phase,
    capturedAtMs: capture.capturedAtMs,
    witnessSha256: capture.witness.witnessSha256,
    revalidationReceiptSha256: capture.revalidationReceipt.receiptSha256,
    applicationOrigin: source.applicationOrigin,
    authenticatedEntryUrl: source.authenticatedEntryUrl,
    authenticatedEntryBodySha256: source.authenticatedEntryBodySha256,
    artifactSetSha256: source.artifactSetSha256,
    causalClosureSha256: source.causalClosureSha256,
    candidateSha256: source.candidateSha256,
    sessionScopeId: session.sessionScopeId,
    accountBindingSha256: session.accountBindingSha256,
    selectionBinding,
    selectionBindingSha256: sha256(canonicalJson(selectionBinding)),
    transportCapability: clone(transportCapability, `${phase} transport capability`),
    authenticatedEntryRequests: source.authenticatedEntryRequests,
    authenticatedArtifactCount: source.authenticatedArtifactCount,
    anonymousRevalidationRequests: source.anonymousRevalidationRequests,
    ownerRemainedLive: true,
    targetCodeExecuted: false,
    mutationRequests: 0,
    authority: authorityBoundary(),
  };
}

export function summarizeAuthenticatedFreshCapture({ capture, phase } = {}) {
  const core = captureSummaryCore(capture, phase);
  return {
    ...core,
    schema: 'apc-authenticated-fresh-capture-summary.v3',
    captureSha256: sha256(`${SUMMARY_DOMAIN}${canonicalJson(core)}`),
  };
}

function checkedSummary(input, phase) {
  const value = clone(input, `${phase} capture summary`);
  exactKeys(value, [
    'accountBindingSha256', 'anonymousRevalidationRequests',
    'applicationOrigin', 'artifactSetSha256', 'authenticatedArtifactCount',
    'authenticatedEntryBodySha256', 'authenticatedEntryRequests',
    'authenticatedEntryUrl', 'authority', 'candidateSha256', 'captureSha256',
    'capturedAtMs', 'causalClosureSha256', 'mutationRequests',
    'ownerRemainedLive', 'phase',
    'revalidationReceiptSha256', 'schema', 'sessionScopeId',
    'selectionBinding', 'selectionBindingSha256', 'targetCodeExecuted',
    'transportCapability', 'witnessSha256',
  ], `${phase} capture summary`);
  let transportCapability = null;
  try {
    transportCapability = validateAuthenticatedSessionTransportCapability(
      value.transportCapability,
      {
        requiredCapabilities: [
          AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
          AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE,
        ],
      },
    );
  } catch {}
  const core = { ...value };
  delete core.captureSha256;
  core.schema = 'apc-authenticated-fresh-capture-summary-core.v3';
  let selectionBinding = null;
  try { selectionBinding = validateStructuredOperationSelectionBinding(value.selectionBinding); } catch {}
  if (value.schema !== 'apc-authenticated-fresh-capture-summary.v3'
    || value.phase !== phase
    || value.captureSha256 !== sha256(`${SUMMARY_DOMAIN}${canonicalJson(core)}`)
    || !sameJson(value.authority, authorityBoundary())
    || !transportCapability
    || !selectionBinding
    || selectionBinding.executeRead !== false
    || value.selectionBindingSha256 !== sha256(canonicalJson(selectionBinding))
    || !/^[a-f0-9]{64}$/u.test(value.accountBindingSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.artifactSetSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.authenticatedEntryBodySha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.candidateSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.causalClosureSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.revalidationReceiptSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.witnessSha256 ?? '')
    || !/^[a-f0-9]{24}$/u.test(value.sessionScopeId ?? '')
    || typeof value.applicationOrigin !== 'string'
    || typeof value.authenticatedEntryUrl !== 'string'
    || !Number.isSafeInteger(value.capturedAtMs) || value.capturedAtMs < 0
    || !Number.isSafeInteger(value.authenticatedEntryRequests)
    || value.authenticatedEntryRequests < 1
    || !Number.isSafeInteger(value.authenticatedArtifactCount)
    || value.authenticatedArtifactCount < 1
    || !Number.isSafeInteger(value.anonymousRevalidationRequests)
    || value.anonymousRevalidationRequests < 1
    || value.ownerRemainedLive !== true
    || value.targetCodeExecuted !== false
    || value.mutationRequests !== 0
    || transportCapability.binding.originSha256
      !== sha256(canonicalJson(value.applicationOrigin))
    || transportCapability.binding.sessionScopeSha256
      !== sha256(value.sessionScopeId)
    || transportCapability.binding.accountBindingSha256
      !== value.accountBindingSha256) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_summary_invalid',
      `${phase} capture summary failed its digest or boundary`,
    );
  }
  return value;
}

function checkedContext({
  lifecycleRun,
  sourceSandwich,
  chronology,
  phaseEvidenceRecords,
  d3bClosure,
  preCapture,
  postCapture,
  trustedKeyIds,
}) {
  let d3b;
  try {
    d3b = validateAuthenticatedSourceSecurityClosure(d3bClosure, {
      lifecycleRun,
      sourceSandwich,
      chronology,
      phaseEvidenceRecords,
      trustedKeyIds,
    });
  } catch (error) {
    throw new AuthenticatedFreshCaptureClosureError(
      error.code ?? 'authenticated_fresh_capture_d3b_invalid',
      `D3c requires one valid complete D3b closure: ${error.message}`,
    );
  }
  const pre = checkedSummary(preCapture, 'pre');
  const post = checkedSummary(postCapture, 'post');
  const preSource = d3b.d3a.pre.sourceProjection;
  const postSource = d3b.d3a.postPair.source.statement.predicate;
  const run = d3b.d3a.run;
  if (pre.witnessSha256 !== sourceSandwich.preWitness.witnessSha256
    || pre.revalidationReceiptSha256
      !== sourceSandwich.preRevalidationReceipt.receiptSha256
    || post.witnessSha256 !== sourceSandwich.postWitness.witnessSha256
    || post.revalidationReceiptSha256
      !== sourceSandwich.postRevalidationReceipt.receiptSha256
    || pre.applicationOrigin !== preSource.applicationOrigin
    || post.applicationOrigin !== postSource.applicationOrigin
    || pre.authenticatedEntryUrl !== preSource.authenticatedEntry.url
    || post.authenticatedEntryUrl !== postSource.authenticatedEntry.url
    || pre.authenticatedEntryBodySha256 !== preSource.authenticatedEntry.bodySha256
    || post.authenticatedEntryBodySha256 !== postSource.authenticatedEntry.bodySha256
    || pre.artifactSetSha256 !== preSource.artifactSetSha256
    || post.artifactSetSha256 !== postSource.artifactSetSha256
    || pre.causalClosureSha256 !== preSource.causalClosureSha256
    || post.causalClosureSha256 !== postSource.causalClosureSha256
    || pre.candidateSha256 !== preSource.candidateSha256
    || post.candidateSha256 !== postSource.candidateSha256
    || pre.sessionScopeId !== run.sessionScopeId
    || post.sessionScopeId !== run.sessionScopeId
    || pre.accountBindingSha256 !== run.accountBindingSha256
    || post.accountBindingSha256 !== run.accountBindingSha256
    || !sameJson(pre.selectionBinding, post.selectionBinding)
    || pre.selectionBindingSha256 !== post.selectionBindingSha256
    || !sameJson(pre.transportCapability, post.transportCapability)
    || pre.capturedAtMs
      !== d3b.d3a.pre.pair.source.statement.predicate.createdAtMs
    || post.capturedAtMs !== postSource.createdAtMs
    || post.capturedAtMs < chronology.completionEvent.createdMs
    || post.capturedAtMs < pre.capturedAtMs) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_context_detached',
      'D3c capture summaries differ from the exact D3a/D3b source, run, or chronology',
    );
  }
  return { d3b, pre, post, run };
}

function closureStatement({ checked, createdAtMs }) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:authenticated-source-security-closure/d3b',
      digest: { sha256: checked.d3b.closure.closureSha256 },
    }, {
      name: 'apc:authenticated-fresh-capture/pre',
      digest: { sha256: checked.pre.captureSha256 },
    }, {
      name: 'apc:authenticated-fresh-capture/post',
      digest: { sha256: checked.post.captureSha256 },
    }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-fresh-capture-closure-predicate.v3',
      status: 'installed_fresh_capture_closed',
      coordinator: 'apc_authenticated_fresh_capture_coordinator_v3',
      runId: checked.run.runId,
      graphDigest: checked.run.graphDigest,
      lifecycleDigest: checked.run.lifecycleDigest,
      sessionScopeId: checked.run.sessionScopeId,
      accountBindingSha256: checked.run.accountBindingSha256,
      d3bClosureSha256: checked.d3b.closure.closureSha256,
      preCaptureSha256: checked.pre.captureSha256,
      postCaptureSha256: checked.post.captureSha256,
      selectionBinding: checked.pre.selectionBinding,
      selectionBindingSha256: checked.pre.selectionBindingSha256,
      preCapturedAtMs: checked.pre.capturedAtMs,
      postCapturedAtMs: checked.post.capturedAtMs,
      transportKind: checked.pre.transportCapability.transportKind,
      transportProfileDigest:
        checked.pre.transportCapability.transportProfileDigest,
      transportCapabilityDigest:
        checked.pre.transportCapability.capabilityDigest,
      oneLiveAuthenticatedOwner: true,
      cookieFreeLifecycleChild: true,
      callerSuppliedSourceEvidenceAccepted: false,
      createdAtMs,
      targetRequests: 0,
      boundary: d3Boundary(),
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedFreshCaptureClosure({
  lifecycleRun,
  sourceSandwich,
  chronology,
  phaseEvidenceRecords,
  d3bClosure,
  preCapture,
  postCapture,
  trustedKeyIds,
  signer,
  createdAtMs = Date.now(),
} = {}) {
  const checked = checkedContext({
    lifecycleRun,
    sourceSandwich,
    chronology,
    phaseEvidenceRecords,
    d3bClosure,
    preCapture,
    postCapture,
    trustedKeyIds,
  });
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < checked.post.capturedAtMs
    || signer?.keyId !== checked.d3b.keyId) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_signer_invalid',
      'D3c closure must follow post capture under the exact D3b signer',
    );
  }
  const statement = closureStatement({ checked, createdAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const closure = {
    schema: 'apc-authenticated-fresh-capture-closure.v3',
    status: 'installed_fresh_capture_closed',
    runId: checked.run.runId,
    d3bClosureSha256: checked.d3b.closure.closureSha256,
    preCaptureSha256: checked.pre.captureSha256,
    postCaptureSha256: checked.post.captureSha256,
    selectionBindingSha256: checked.pre.selectionBindingSha256,
    envelope,
    closureSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    boundary: d3Boundary(),
    authority: authorityBoundary(),
  };
  validateAuthenticatedFreshCaptureClosure(closure, {
    lifecycleRun,
    sourceSandwich,
    chronology,
    phaseEvidenceRecords,
    d3bClosure,
    preCapture,
    postCapture,
    trustedKeyIds,
  });
  return closure;
}

export function validateAuthenticatedFreshCaptureClosure(input, {
  lifecycleRun,
  sourceSandwich,
  chronology,
  phaseEvidenceRecords,
  d3bClosure,
  preCapture,
  postCapture,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'D3c closure');
  exactKeys(value, [
    'authority', 'boundary', 'closureSha256', 'd3bClosureSha256', 'envelope',
    'postCaptureSha256', 'preCaptureSha256', 'runId', 'schema', 'status',
    'selectionBindingSha256', 'targetRequests',
  ], 'D3c closure');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedFreshCaptureClosureError(
      error.code ?? 'authenticated_fresh_capture_signature_invalid',
      `D3c closure signature is invalid: ${error.message}`,
    );
  }
  const checked = checkedContext({
    lifecycleRun,
    sourceSandwich,
    chronology,
    phaseEvidenceRecords,
    d3bClosure,
    preCapture,
    postCapture,
    trustedKeyIds,
  });
  const createdAtMs = verified.value?.predicate?.createdAtMs;
  const expected = closureStatement({ checked, createdAtMs });
  if (value.schema !== 'apc-authenticated-fresh-capture-closure.v3'
    || value.status !== 'installed_fresh_capture_closed'
    || value.runId !== checked.run.runId
    || value.d3bClosureSha256 !== checked.d3b.closure.closureSha256
    || value.preCaptureSha256 !== checked.pre.captureSha256
    || value.postCaptureSha256 !== checked.post.captureSha256
    || value.selectionBindingSha256 !== checked.pre.selectionBindingSha256
    || value.targetRequests !== 0
    || !sameJson(value.boundary, d3Boundary())
    || !sameJson(value.authority, authorityBoundary())
    || !Number.isSafeInteger(createdAtMs) || createdAtMs < checked.post.capturedAtMs
    || verified.keyId !== checked.d3b.keyId
    || value.closureSha256 !== verified.payloadSha256
    || !sameJson(verified.value, expected)) {
    throw new AuthenticatedFreshCaptureClosureError(
      'authenticated_fresh_capture_closure_detached',
      'D3c closure is stale, incomplete, contradictory, or signer-detached',
    );
  }
  return {
    closure: value,
    statement: verified.value,
    d3b: checked.d3b,
    preCapture: checked.pre,
    postCapture: checked.post,
    keyId: verified.keyId,
  };
}

export const authenticatedFreshCaptureClosureConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
  statementType: STATEMENT_TYPE,
});

export {
  checkedSummary as validateAuthenticatedFreshCaptureSummary,
};
