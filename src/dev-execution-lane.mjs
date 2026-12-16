import { createHash } from 'node:crypto';

import { compileApplication } from './application-compiler.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  createActionEvidenceLoop,
  DevActionManifestError,
  validateDevActionManifest,
} from './dev-action-manifest.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export function publicAnonymousAccountBinding(origin) {
  return { kind: 'public_anonymous', opaqueId: `public:${origin}` };
}

function decideRead(validated, compilation) {
  const manifest = validated.body;
  const execution = compilation.execution;
  if (manifest.action.tier !== 'D0') {
    throw new DevActionManifestError('dev_read_tier_invalid', 'public dev-read execution accepts only D0 manifests');
  }
  if (!manifest.target.allowedOrigins.includes(compilation.proposal.destinationOrigin)
    || canonicalJson(manifest.target.account) !== canonicalJson(publicAnonymousAccountBinding(compilation.proposal.destinationOrigin))
    || execution.sessionScopeId !== manifest.target.account.opaqueId) {
    throw new DevActionManifestError('dev_manifest_account_mismatch', 'D0 compilation escaped its exact public origin/session binding');
  }
  const input = {
    schema: 'apc-dev-policy-input.v1',
    principal: manifest.target.account,
    action: {
      tier: 'D0',
      mode: 'read',
      intentSha256: sha256(manifest.action.intent),
      argumentDigest: validated.argumentDigest,
    },
    resource: {
      origin: compilation.proposal.destinationOrigin,
      class: manifest.action.resource.class,
      maximumCardinality: manifest.action.resource.maximumCardinality,
    },
    context: {
      manifestDigest: validated.manifestDigest,
      capabilityId: execution.capabilityId,
      proofStateDigest: execution.proofStateDigest,
      artifactDigest: execution.artifactDigest,
      sessionScopeId: execution.sessionScopeId,
      expiresMs: manifest.expiresMs,
    },
  };
  const inputDigest = sha256(canonicalJson(input));
  return {
    schema: 'apc-dev-policy-decision.v1',
    decisionId: `decision_sha256:${inputDigest}`,
    decision: 'admit',
    tier: 'D0',
    manifestDigest: validated.manifestDigest,
    inputDigest,
    obligations: {
      maximumMutationDispatches: 0,
      maximumEffects: 0,
      exactApproval: false,
      independentlyVerifiedResponse: true,
    },
  };
}

export async function executeDevReadManifest({ manifest, readEngine, client = null, nowMs = Date.now() } = {}) {
  if (!readEngine) throw new DevActionManifestError('dev_read_engine_required', 'D0 dev execution requires the verified-read engine');
  const validated = validateDevActionManifest(manifest, { nowMs });
  if (validated.body.action.tier !== 'D0') {
    throw new DevActionManifestError('dev_read_tier_invalid', 'D0 read execution cannot execute a mutating tier');
  }
  const expectedAccount = publicAnonymousAccountBinding(new URL(validated.body.target.entryUrl).origin);
  if (canonicalJson(validated.body.target.account) !== canonicalJson(expectedAccount)) {
    throw new DevActionManifestError('dev_manifest_account_mismatch', 'D0 public account binding must equal the exact destination origin');
  }
  const compilation = await compileApplication({
    url: validated.body.target.entryUrl,
    intent: validated.body.action.intent,
    arguments: validated.body.action.arguments,
    executeRead: true,
    client,
    readEngine,
    sessionScopeId: expectedAccount.opaqueId,
  });
  const decision = decideRead(validated, compilation);
  const execution = compilation.execution;
  const operationId = execution.steps.at(-1)?.operationId ?? 'read-operation';
  const evidenceLoop = createActionEvidenceLoop({
    decision,
    capabilityId: execution.capabilityId,
    operationId,
    intention: {
      tier: 'D0',
      intentSha256: sha256(validated.body.action.intent),
      argumentDigest: validated.argumentDigest,
      account: validated.body.target.account,
      resource: validated.body.action.resource,
    },
    request: {
      steps: execution.steps.map(step => step.request),
      dispatchCount: execution.dispatchCount,
      replayCount: execution.replayCount,
    },
    approval: { required: false, permit: 'verified-read-one-use-permit' },
    before: { classification: 'not_applicable_read_only' },
    response: { steps: execution.steps.map(step => step.response) },
    stateChange: { classification: 'not_applicable_read_only', mutationDispatchCount: 0 },
    readback: {
      resultSha256: execution.resultSha256,
      responseHistoryDigest: execution.responseHistoryDigest,
      verifiedSteps: execution.steps.length,
    },
    settlement: { status: 'verified_read', mutationDispatchCount: 0 },
    continuationCursor: {
      attemptId: compilation.attemptId,
      journalAttemptIds: execution.journalAttemptIds,
      phase: 'verified_read',
    },
  });
  const evidenceAttemptId = execution.journalAttemptIds.at(-1) ?? null;
  readEngine.journal.recordEvidenceLoop({ loop: evidenceLoop, kind: 'dev_read', attemptId: evidenceAttemptId });
  return {
    schema: 'apc-dev-execution.v1',
    status: 'verified_read',
    dev: {
      tier: 'D0',
      manifestDigest: validated.manifestDigest,
      decisionId: decision.decisionId,
      decision: 'admit',
    },
    compilation,
    evidenceLoop,
    dispatched: true,
    mutationDispatchCount: 0,
  };
}
