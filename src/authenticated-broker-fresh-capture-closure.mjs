import { createHash } from 'node:crypto';

import {
  validateAuthenticatedFreshCaptureSummary,
} from './authenticated-fresh-capture-closure.mjs';
import {
  validateAuthenticatedSourceBrokerSecurityClosure,
} from './authenticated-source-broker-security-closure.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-fresh-capture-closure.v4+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-fresh-capture-closure/v4';
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedBrokerFreshCaptureClosureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedBrokerFreshCaptureClosureError';
    this.code = code;
  }
}

function clone(value, field) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 4_000_000,
      maxBytes: 128 * 1024 * 1024,
    }));
  } catch (error) {
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      'authenticated_broker_fresh_capture_invalid',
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
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      'authenticated_broker_fresh_capture_shape_invalid',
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
    brokerMaterializedLifecycleComplete: true,
    installedFreshCaptureComplete: true,
    completeD3: true,
    realOriginQualified: false,
  };
}

function checkedContext({
  lifecycleRun,
  sourceSandwich,
  chronology,
  brokerLifecycleEvidence,
  phaseEvidenceRecords,
  operationEvidenceRecords,
  d3bClosure,
  preCapture,
  postCapture,
  trustedKeyIds,
}) {
  let d3b;
  try {
    d3b = validateAuthenticatedSourceBrokerSecurityClosure(d3bClosure, {
      lifecycleRun,
      sourceSandwich,
      chronology,
      brokerLifecycleEvidence,
      phaseEvidenceRecords,
      operationEvidenceRecords,
      trustedKeyIds,
    });
  } catch (error) {
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      error.code ?? 'authenticated_broker_fresh_capture_d3b_invalid',
      `broker D3c requires one valid broker D3b closure: ${error.message}`,
    );
  }
  const pre = validateAuthenticatedFreshCaptureSummary(preCapture, 'pre');
  const post = validateAuthenticatedFreshCaptureSummary(postCapture, 'post');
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
    || pre.candidateSha256 !== d3b.lifecycleValueFlow.artifact.candidateSha256
    || pre.sessionScopeId !== run.sessionScopeId
    || post.sessionScopeId !== run.sessionScopeId
    || pre.accountBindingSha256 !== run.accountBindingSha256
    || post.accountBindingSha256 !== run.accountBindingSha256
    || pre.selectionBinding.executeRead !== false
    || post.selectionBinding.executeRead !== false
    || !sameJson(pre.selectionBinding, post.selectionBinding)
    || pre.selectionBindingSha256 !== post.selectionBindingSha256
    || canonicalJson(pre.transportCapability)
      !== canonicalJson(post.transportCapability)
    || pre.capturedAtMs !== d3b.d3a.pre.pair.source.statement.predicate.createdAtMs
    || post.capturedAtMs !== postSource.createdAtMs
    || post.capturedAtMs < chronology.completionEvent.createdMs
    || post.capturedAtMs < pre.capturedAtMs) {
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      'authenticated_broker_fresh_capture_context_detached',
      'broker D3c captures differ from the exact source, value flow, run, or chronology',
    );
  }
  return { d3b, pre, post, run };
}

function closureStatement({ checked, createdAtMs }) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:authenticated-source-security-closure/d3b-broker',
      digest: { sha256: checked.d3b.closure.closureSha256 },
    }, {
      name: 'apc:broker-lifecycle-value-flow',
      digest: {
        sha256: checked.d3b.lifecycleValueFlow.artifact.attestationSha256,
      },
    }, {
      name: 'apc:authenticated-fresh-capture/pre',
      digest: { sha256: checked.pre.captureSha256 },
    }, {
      name: 'apc:authenticated-fresh-capture/post',
      digest: { sha256: checked.post.captureSha256 },
    }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-fresh-capture-closure-predicate.v4',
      status: 'installed_broker_fresh_capture_closed',
      coordinator: 'apc_authenticated_broker_fresh_capture_coordinator_v4',
      runId: checked.run.runId,
      graphDigest: checked.run.graphDigest,
      lifecycleDigest: checked.run.lifecycleDigest,
      sessionScopeId: checked.run.sessionScopeId,
      accountBindingSha256: checked.run.accountBindingSha256,
      d3bClosureSha256: checked.d3b.closure.closureSha256,
      lifecycleValueFlowAttestationSha256:
        checked.d3b.lifecycleValueFlow.artifact.attestationSha256,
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
      cookieFreeLifecycleChild: false,
      brokerMaterializedLifecycleChild: true,
      callerSuppliedSourceEvidenceAccepted: false,
      createdAtMs,
      targetRequests: 0,
      boundary: d3Boundary(),
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedBrokerFreshCaptureClosure({
  lifecycleRun,
  sourceSandwich,
  chronology,
  brokerLifecycleEvidence,
  phaseEvidenceRecords,
  operationEvidenceRecords,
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
    brokerLifecycleEvidence,
    phaseEvidenceRecords,
    operationEvidenceRecords,
    d3bClosure,
    preCapture,
    postCapture,
    trustedKeyIds,
  });
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < checked.post.capturedAtMs
    || signer?.keyId !== checked.d3b.keyId) {
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      'authenticated_broker_fresh_capture_signer_invalid',
      'broker D3c closure must follow post capture under the exact D3b signer',
    );
  }
  const statement = closureStatement({ checked, createdAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const closure = {
    schema: 'apc-authenticated-fresh-capture-closure.v4',
    status: 'installed_broker_fresh_capture_closed',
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
  validateAuthenticatedBrokerFreshCaptureClosure(closure, {
    lifecycleRun,
    sourceSandwich,
    chronology,
    brokerLifecycleEvidence,
    phaseEvidenceRecords,
    operationEvidenceRecords,
    d3bClosure,
    preCapture,
    postCapture,
    trustedKeyIds,
  });
  return closure;
}

export function validateAuthenticatedBrokerFreshCaptureClosure(input, {
  lifecycleRun,
  sourceSandwich,
  chronology,
  brokerLifecycleEvidence,
  phaseEvidenceRecords,
  operationEvidenceRecords,
  d3bClosure,
  preCapture,
  postCapture,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'broker D3c closure');
  exactKeys(value, [
    'authority', 'boundary', 'closureSha256', 'd3bClosureSha256', 'envelope',
    'postCaptureSha256', 'preCaptureSha256', 'runId', 'schema',
    'selectionBindingSha256', 'status', 'targetRequests',
  ], 'broker D3c closure');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      error.code ?? 'authenticated_broker_fresh_capture_signature_invalid',
      `broker D3c closure signature is invalid: ${error.message}`,
    );
  }
  const checked = checkedContext({
    lifecycleRun,
    sourceSandwich,
    chronology,
    brokerLifecycleEvidence,
    phaseEvidenceRecords,
    operationEvidenceRecords,
    d3bClosure,
    preCapture,
    postCapture,
    trustedKeyIds,
  });
  const createdAtMs = verified.value?.predicate?.createdAtMs;
  const expected = closureStatement({ checked, createdAtMs });
  if (value.schema !== 'apc-authenticated-fresh-capture-closure.v4'
    || value.status !== 'installed_broker_fresh_capture_closed'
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
    throw new AuthenticatedBrokerFreshCaptureClosureError(
      'authenticated_broker_fresh_capture_closure_detached',
      'broker D3c closure is stale, incomplete, contradictory, or signer-detached',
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

export const authenticatedBrokerFreshCaptureClosureConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
  statementType: STATEMENT_TYPE,
});
