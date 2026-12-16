import { createHash, randomUUID } from 'node:crypto';

import {
  applicationAccessorSourceArtifacts,
  applicationCurrentSourceArtifacts,
  compileApplication,
  compileApplicationEntrySurface,
} from './application-compiler.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  applicationIntentInputMode, materializeApplicationIntentInputs,
} from './application-intent-inputs.mjs';
import { createDefaultApplicationPublicClient } from './public-interaction.mjs';
import { executeApplicationPublicQuery } from './application-public-query-execution.mjs';
import { ProofCausalArtifactFactCache } from './proof-causal-artifact-facts.mjs';
import { ProofCausalClientFlowCache } from './proof-causal-client-flow.mjs';
import { SealedApplicationSnapshotClient } from './warm-acquisition-snapshot.mjs';
import { WarmAuthenticatedApplicationClient } from './warm-application-client.mjs';
import { WarmEvidenceStore } from './warm-evidence-store.mjs';
import {
  createWarmPlanningInput,
  currentWarmCompilerBuild,
  signWarmPlanningRecord,
  verifyWarmPlanningRecord,
  WarmPlanningRecordError,
  WarmPlanningStore,
} from './warm-planning-record.mjs';
import { WarmPublicHttpsClient } from './warm-public-client.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class WarmApplicationCompilerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmApplicationCompilerError';
    this.code = code;
  }
}

function planningProduct(report) {
  if (report?.reusableProtocolAuthority !== true
    || report?.authorityProvenance?.status !== 'public_static_closed'
    || report?.authorityProvenance?.reusableProtocolAuthority !== true) return null;
  const {
    attemptId: ignoredAttemptId,
    durationMs: ignoredDuration,
    execution: ignoredExecution,
    ...rest
  } = report;
  return JSON.parse(canonicalJson({
    ...rest,
    status: report.proposal || report.publicQueryPlan ? 'compiled' : 'unsupported',
    execution: null,
    credentialAccess: report.credentialAccess === true,
    mutationAuthority: false,
  }));
}

function sessionPrivateProduct(report) {
  const {
    attemptId: ignoredAttemptId,
    durationMs: ignoredDuration,
    execution: ignoredExecution,
    proposal,
    ...rest
  } = report;
  return JSON.parse(canonicalJson({
    ...rest,
    status: proposal ? 'compiled_session_private' : 'unsupported',
    proposal: null,
    sessionPrivateCandidate: proposal ? {
      ...proposal,
      dispatchAuthority: false,
      reusableProtocolAuthority: false,
    } : null,
    execution: null,
    credentialAccess: report.credentialAccess === true,
    mutationAuthority: false,
    reusableProtocolAuthority: false,
  }));
}

function planContractDigest(report) {
  if (report?.publicQueryPlan) return sha256(`APC-WARM-QUERY-CONTRACT-V1\0${canonicalJson(report.publicQueryPlan)}`);
  if (!report?.proposal) return null;
  const {
    artifactSetSha256: ignoredArtifactSetSha256,
    ...contract
  } = report.proposal;
  return sha256(`APC-WARM-PLAN-CONTRACT-V1\0${canonicalJson(contract)}`);
}

function currentArtifactSetSha256(report) {
  return report?.acquisition?.artifactSetSha256
    ?? report?.proposal?.artifactSetSha256
    ?? null;
}

function requestContextKey(value) {
  return canonicalJson({
    requestUrl: value.requestUrl,
    requestKind: value.requestKind ?? 'document',
    referrer: value.referrer ?? null,
  });
}

function projectResponse(event, body, entryUrl, exactEntry = false, sourceRetention = null) {
  const entry = new URL(entryUrl).href;
  const isEntry = !exactEntry && event.requestUrl === entry
    && event.effectiveStatus === 200
    && /html/iu.test(event.contentType ?? '');
  return {
    requestUrl: event.requestUrl,
    requestKind: event.requestKind ?? 'document',
    referrer: event.referrer ?? null,
    requestVariantSha256: event.requestVariantSha256,
    finalUrl: event.finalUrl,
    reuseScopeSha256: event.reuseScopeSha256 ?? event.requestVariantSha256,
    effectiveStatus: event.effectiveStatus,
    compilerInputKind: isEntry ? 'entry-script-surface' : 'decoded-body',
    compilerInputSha256: isEntry
      ? compileApplicationEntrySurface(body, event.finalUrl).surfaceSha256
      : event.objectSha256,
    contentType: event.contentType ?? null,
    redirectSha256: event.redirectSha256,
    locatorExposure: event.locatorExposure,
    bodyExposure: event.bodyExposure,
    ...(sourceRetention ? { sourceRetention } : {}),
  };
}

// This admits a compiler commitment, not cached response bytes or an HTTP hit.
// Full-body digests are checked by the current public acquisition, and every
// later use must obtain a new complete response. Other storage refusals stay out.
function freshNoStoreSource(event) {
  return event.observationStored === false && event.observationReasonCode === 'response_no_store'
    && event.networkStatus === 200 && event.effectiveStatus === 200
    && event.decodedBodyDigestVerified === true && event.varyStar === false
    && ['caller_input', 'public_static'].includes(event.locatorExposure)
    && event.bodyExposure === 'public_static';
}

function inputBindingReusable(report) {
  if (typeof report?.publicQueryCompilation?.reasonCode === 'string') return false;
  if (report?.publicQueryPlan) return report.publicQueryPlan.dispatchAuthority === false
    && report.publicQueryPlan.applicationTruthProved === false;
  return (!report?.inputBinding && !report?.outputBindings?.length)
    || report.proposal?.executionReadiness?.ready === true;
}

function requiresExactEntry(report) {
  return Boolean(report?.inputBinding || report?.publicQueryPlan)
    || (report?.proposal?.operations ?? []).some(item => (
      item.formRequestDocument || item.interactionRequestDocument || item.pageDataReadDocument
    ));
}

async function storedTranscript(events, evidenceStore, entryUrl, exactEntry = false, bindingReady = true) {
  if (!bindingReady) return {
    status: 'unavailable', reasonCode: 'warm_input_interpretation_incomplete',
    storageReasonCode: 'unready_input_interpretation_not_storable', transcript: null,
  };
  const result = [];
  const canonicalEntry = new URL(entryUrl).href;
  const latestByContext = new Map();
  const requestOrder = [];
  for (const event of events) {
    const key = requestContextKey(event);
    if (!latestByContext.has(key)) requestOrder.push(key);
    latestByContext.set(key, event);
  }
  for (const key of requestOrder) {
    const event = latestByContext.get(key);
    if (freshNoStoreSource(event)) {
      // No body lookup, body retention, entry parsing or validator is needed:
      // this mode binds the entire current decoded source, including HTML.
      result.push(projectResponse(event, null, entryUrl, true, 'fresh_no_store'));
      continue;
    }
    if (event.observationStored === false) {
      return {
        status: 'unavailable',
        reasonCode: event.requestUrl === canonicalEntry
          ? 'warm_entry_not_storable'
          : 'warm_compiler_input_not_storable',
        storageReasonCode: event.observationReasonCode,
        transcript: null,
      };
    }
    const body = await evidenceStore.readVerified({
      exactOrigin: new URL(event.requestUrl).origin,
      requestUrl: event.requestUrl,
      requestVariantSha256: event.requestVariantSha256,
      reuseScopeSha256: event.reuseScopeSha256 ?? event.requestVariantSha256,
    });
    if (!body) {
      throw new WarmApplicationCompilerError(
        'warm_planning_evidence_unavailable',
        'compiler input is not present in the verified evidence store',
      );
    }
    result.push(projectResponse(event, body, entryUrl, exactEntry));
  }
  return {
    status: 'available',
    reasonCode: null,
    storageReasonCode: null,
    transcript: result,
  };
}

async function revalidateTranscript(record, client, entryUrl) {
  const observed = [];
  const snapshots = [];
  const drifts = [];
  const expectedByContext = new Map();
  for (const expected of record.transcript) {
    const key = requestContextKey(expected);
    const previous = expectedByContext.get(key);
    if (previous && canonicalJson(previous) !== canonicalJson(expected)) {
      return {
        status: 'invalidated',
        reasonCode: 'warm_current_transcript_duplicate_conflict',
        observed,
        snapshots,
        drifts: [{
          requestUrl: expected.requestUrl,
          reasonCode: 'warm_current_transcript_duplicate_conflict',
        }],
      };
    }
    expectedByContext.set(key, expected);
  }
  for (const expected of expectedByContext.values()) {
    if (!['caller_input', 'public_static'].includes(expected.locatorExposure)
      || expected.bodyExposure !== 'public_static') {
      return {
        status: 'invalidated',
        reasonCode: 'warm_authority_provenance_unclosed',
        observed,
        snapshots,
        drifts: [{
          requestUrl: null,
          reasonCode: 'warm_authority_provenance_unclosed',
        }],
      };
    }
    const currentQueryEntry = record.planningProduct.publicQueryPlan?.candidate.entry;
    // The HTTP evidence CAS does not retain Referrer-Policy. A query entry
    // therefore needs full current response headers, never a reconstructed 304.
    const requiresQueryHeaders = currentQueryEntry?.url === expected.finalUrl;
    const response = await client.get(expected.requestUrl, {
      locatorExposure: expected.locatorExposure,
      redirectPolicy: 'same-origin',
      requestKind: expected.requestKind,
      referrer: expected.referrer,
      ...(expected.sourceRetention === 'fresh_no_store' || requiresQueryHeaders ? { requireFreshBody: true } : {}),
    });
    const event = client.events.at(-1);
    const currentFreshNoStore = freshNoStoreSource(event);
    const projection = projectResponse({
      ...event,
      effectiveStatus: response.status,
      objectSha256: response.bodySha256,
      contentType: response.headers?.['content-type'] ?? event.contentType,
    }, response.body, entryUrl, currentFreshNoStore || expected.compilerInputKind === 'decoded-body',
    currentFreshNoStore ? 'fresh_no_store' : null);
    observed.push(projection);
    snapshots.push({ requestUrl: expected.requestUrl, requestKind: expected.requestKind,
      referrer: expected.referrer, requestVariantSha256: event.requestVariantSha256, response });
    const sourceHeaderDrift = currentQueryEntry?.url === response.finalUrl
      && (response.headers?.['referrer-policy'] ?? null) !== currentQueryEntry.responseReferrerPolicy;
    const storageRefused = event.observationStored === false && !currentFreshNoStore;
    const retentionDrift = (expected.sourceRetention ?? 'evidence_cas')
      !== (projection.sourceRetention ?? 'evidence_cas');
    if (canonicalJson(projection) !== canonicalJson(expected) || storageRefused || sourceHeaderDrift) {
      drifts.push({
        requestUrl: expected.requestUrl,
        reasonCode: storageRefused
          ? expected.requestUrl === new URL(entryUrl).href
            ? 'warm_entry_not_storable'
            : 'warm_compiler_input_not_storable'
          : sourceHeaderDrift ? 'warm_compiler_input_drift'
          : retentionDrift ? 'warm_source_retention_drift'
          : projection.reuseScopeSha256 !== expected.reuseScopeSha256
            ? 'warm_account_or_request_scope_drift'
            : projection.compilerInputSha256 !== expected.compilerInputSha256
              && projection.compilerInputKind === expected.compilerInputKind
              && projection.effectiveStatus === 200
              ? 'warm_compiler_input_drift'
              : 'warm_current_transcript_drift',
        expectedCompilerInputSha256: expected.compilerInputSha256,
        currentCompilerInputSha256: projection.compilerInputSha256,
        storageReasonCode: storageRefused ? event.observationReasonCode : null,
      });
    }
  }
  if (drifts.length > 0) {
    const reasonCode = drifts.some(drift => drift.reasonCode === 'warm_account_or_request_scope_drift')
      ? 'warm_account_or_request_scope_drift'
      : drifts.some(drift => drift.reasonCode === 'warm_entry_not_storable')
        ? 'warm_entry_not_storable'
        : drifts.some(drift => drift.reasonCode === 'warm_compiler_input_not_storable')
          ? 'warm_compiler_input_not_storable'
          : drifts.some(drift => drift.reasonCode === 'warm_source_retention_drift')
            ? 'warm_source_retention_drift'
          : drifts.some(drift => drift.reasonCode === 'warm_current_transcript_drift')
            ? 'warm_current_transcript_drift'
            : 'warm_compiler_input_drift';
    return {
      status: 'invalidated',
      reasonCode,
      observed,
      snapshots,
      drifts,
    };
  }
  return {
    status: 'eligible',
    reasonCode: null,
    observed,
    snapshots,
    drifts,
  };
}

function snapshotTranscriptEvents(events, requestContexts) {
  const latestByContext = new Map(events.map(event => [requestContextKey(event), event]));
  return requestContexts.map(context => {
    const event = latestByContext.get(requestContextKey(context));
    if (!event) {
      throw new WarmApplicationCompilerError(
        'warm_snapshot_event_missing',
        'snapshot compiler input has no corresponding acquisition event',
      );
    }
    return event;
  });
}

function snapshotReconciliationReport({ prior, current, revalidation, snapshotClient }) {
  const priorDigest = planContractDigest(prior);
  const currentDigest = planContractDigest(current);
  return {
    schema: 'apc-warm-snapshot-reconciliation.v1',
    triggerReasonCode: revalidation.reasonCode,
    priorArtifactSetSha256: currentArtifactSetSha256(prior),
    currentArtifactSetSha256: currentArtifactSetSha256(current),
    priorPlanContractSha256: priorDigest,
    currentPlanContractSha256: currentDigest,
    changedCompilerInputUrls: revalidation.drifts
      .map(drift => drift.requestUrl)
      .sort((left, right) => left.localeCompare(right)),
    semanticStatus: priorDigest && currentDigest
      ? priorDigest === currentDigest ? 'equivalent' : 'changed'
      : 'unavailable',
    snapshot: snapshotClient.metrics(),
    staleProposalUsed: false,
    planningAuthorityReused: false,
    executionCapabilityReused: false,
    executionPermitReused: false,
    credentialMaterialExposed: false,
    networkAuthority: false,
    mutationAuthority: false,
    dispatchAuthority: false,
    browserUsed: false,
    domUsed: false,
    targetCodeExecuted: false,
  };
}

function makeWarmClient({ entryUrl, client, evidenceStore }) {
  if (client.credentialAccess === true) {
    return new WarmAuthenticatedApplicationClient({ client, store: evidenceStore });
  }
  return new WarmPublicHttpsClient({ entryUrl, client, store: evidenceStore });
}

function artifactFactStorageDisposition({ artifact, events, entryUrl }) {
  let effectiveUrl = artifact.url;
  try {
    const parsed = new URL(effectiveUrl);
    if (/^#uwc-inline-[1-9][0-9]*$/u.test(parsed.hash)) {
      effectiveUrl = new URL(entryUrl).href;
    } else {
      parsed.hash = '';
      effectiveUrl = parsed.href;
    }
  } catch {
    return { storageAllowed: false, storageReasonCode: 'proof_causal_artifact_url_invalid' };
  }
  const event = [...events].reverse().find(candidate => {
    try {
      const final = new URL(candidate.finalUrl);
      final.hash = '';
      return candidate.requestUrl === effectiveUrl || final.href === effectiveUrl;
    } catch {
      return candidate.requestUrl === effectiveUrl;
    }
  });
  if (!event) {
    return { storageAllowed: false, storageReasonCode: 'proof_causal_storage_evidence_missing' };
  }
  return {
    storageAllowed: event.observationStored !== false,
    storageReasonCode: event.observationStored === false
      ? event.observationReasonCode ?? 'publisher_storage_refused'
      : null,
  };
}

function clientFlowStorageDisposition({ artifacts, events, entryUrl }) {
  const inputs = [{ url: new URL(entryUrl).href }, ...artifacts];
  const dispositions = inputs.map(artifact => artifactFactStorageDisposition({
    artifact,
    events,
    entryUrl,
  }));
  const refused = dispositions.find(disposition => !disposition.storageAllowed);
  return refused ?? { storageAllowed: true, storageReasonCode: null };
}

async function executeFreshRead({ report, executeRead, readEngine, client, sessionScopeId, typedArguments, sourceArtifacts }) {
  if (!executeRead) return null;
  if (report?.reusableProtocolAuthority !== true
    || report?.authorityProvenance?.status !== 'public_static_closed') {
    throw new WarmApplicationCompilerError(
      'warm_read_authority_provenance_unclosed',
      'warm read execution requires independently public reusable protocol provenance',
    );
  }
  if (!readEngine || !report.proposal) {
    throw new WarmApplicationCompilerError(
      report.proposal ? 'warm_read_engine_required' : 'warm_read_proposal_unavailable',
      report.proposal
        ? 'warm application execution requires the verified-read engine'
        : 'warm application did not compile a complete read proposal',
    );
  }
  const scope = sessionScopeId ?? (client.credentialAccess === true
    ? null
    : `public:${report.proposal.destinationOrigin}`);
  if (!scope) {
    throw new WarmApplicationCompilerError(
      'warm_authenticated_session_scope_required',
      'authenticated warm execution requires the current opaque session scope',
    );
  }
  return readEngine.execute({
    proposal: report.proposal,
    origin: report.proposal.destinationOrigin,
    sessionScopeId: scope,
    arguments: typedArguments,
    client,
    sourceArtifacts,
  });
}

export async function compileWarmApplication({
  url,
  entryLocatorExposure = 'caller_input',
  operationId = null,
  experimentalTaskPlanning = false,
  intent,
  arguments: typedArguments = {},
  storeRoot,
  signer,
  executeRead = false,
  executePublicQuery = false,
  publicQueryApproved = false,
  publicQueryJournal = null,
  publicQueryJournalPath = null,
  readEngine = null,
  client = null,
  sessionScopeId = null,
  accountBinding = null,
  nowMs = Date.now(),
  auditClientFlowReuse = false,
  inputProposer = null,
  outputProposer = null,
} = {}) {
  if (typeof storeRoot !== 'string' || storeRoot.length === 0 || !signer) {
    throw new WarmApplicationCompilerError(
      'warm_compiler_configuration_invalid',
      'warm compilation requires a private store and planning signer',
    );
  }
  const started = performance.now();
  if (typeof experimentalTaskPlanning !== 'boolean') {
    throw new WarmApplicationCompilerError(
      'app_task_planning_opt_in_required',
      'task planning must be explicitly enabled with experimentalTaskPlanning: true',
    );
  }
  if (experimentalTaskPlanning && operationId !== null) {
    throw new WarmApplicationCompilerError(
      'app_task_planning_operation_conflict',
      'experimental task planning cannot combine an explicit operationId',
    );
  }
  if (!experimentalTaskPlanning && (intent !== undefined || inputProposer !== null || outputProposer !== null)) {
    throw new WarmApplicationCompilerError(
      'app_task_planning_opt_in_required',
      'intent and proposer inputs require experimentalTaskPlanning: true',
    );
  }
  if (inputProposer !== null && typeof inputProposer !== 'function') {
    throw new WarmApplicationCompilerError('app_intent_input_proposer_invalid', 'input proposer must be a function');
  }
  if (outputProposer !== null && typeof outputProposer !== 'function') {
    throw new WarmApplicationCompilerError('app_intent_output_proposer_invalid', 'output proposer must be a function');
  }
  // Match ordinary application acquisition before any request variant, evidence
  // key, or compiler input is constructed. Structured calls still recompile
  // fresh and intentionally bypass semantic planning reuse below.
  const activeClient = client ?? createDefaultApplicationPublicClient();
  if (!experimentalTaskPlanning) {
    const report = await compileApplication({
      url,
      entryLocatorExposure,
      operationId,
      arguments: typedArguments,
      executeRead,
      client: activeClient,
      readEngine,
      sessionScopeId,
    });
    return {
      ...report,
      attemptId: randomUUID(),
      durationMs: Number((performance.now() - started).toFixed(3)),
      warmReuse: {
        schema: 'apc-warm-application-reuse.v1',
        status: 'structured_operation_cache_bypassed',
        reasonCode: 'structured_operation_semantic_plan_cache_disabled',
        storageReasonCode: null,
        inputDigest: null,
        signedRecordId: null,
        buildDigest: currentWarmCompilerBuild().buildDigest,
        acquisitionEvents: [],
        metrics: null,
        snapshotReconciliation: null,
        proofCausalArtifactFacts: null,
        proofCausalClientFlow: null,
        compilerStageAttribution: {
          schema: 'apc-compiler-stage-attribution.v1',
          semanticAuthority: false,
          events: [],
        },
        planningAuthorityReused: false,
        executionCapabilityReused: false,
        executionPermitReused: false,
      },
    };
  }
  typedArguments = { ...typedArguments };
  const binding = accountBinding ?? {
    kind: 'public_credential_free',
    opaqueId: `public:${new URL(url).origin}`,
  };
  const build = currentWarmCompilerBuild();
  const input = createWarmPlanningInput({
    entryUrl: url,
    intent,
    arguments: typedArguments,
    accountBinding: binding,
    build,
    inputBindingMode: inputProposer === null ? null : applicationIntentInputMode,
    outputBindingMode: outputProposer === null ? null : 'source-display-selection.v1',
  });
  const evidenceStore = new WarmEvidenceStore(storeRoot);
  const planningStore = new WarmPlanningStore(storeRoot);
  const warmClient = makeWarmClient({ entryUrl: url, client: activeClient, evidenceStore });
  const artifactFactCache = new ProofCausalArtifactFactCache({
    root: storeRoot,
    signer,
    tacticCatalogDigest: build.tacticCatalogDigest,
    nowMs,
  });
  const clientFlowCache = new ProofCausalClientFlowCache({
    root: storeRoot,
    signer,
    tacticCatalogDigest: build.tacticCatalogDigest,
    nowMs,
    auditReuse: auditClientFlowReuse,
  });
  const accessorSourceArtifacts = new Map();
  const needsExecutionSource = executeRead || executePublicQuery;
  const entryArtifactObserver = artifact => {
    if (needsExecutionSource) accessorSourceArtifacts.set(artifact.url, artifact);
  };
  const artifactFactResolver = request => {
    if (needsExecutionSource) accessorSourceArtifacts.set(request.artifact.url, request.artifact);
    return artifactFactCache.resolve({
      ...request,
      ...artifactFactStorageDisposition({
        artifact: request.artifact,
        events: warmClient.events,
        entryUrl: url,
      }),
    });
  };
  const clientFlowResolver = request => clientFlowCache.resolve({
    ...request,
    ...clientFlowStorageDisposition({
      artifacts: request.artifacts,
      events: warmClient.events,
      entryUrl: url,
    }),
  });
  const compilerStageEvents = [];
  const stageObserver = compilerPass => event => compilerStageEvents.push({
    compilerPass,
    ...event,
  });
  let record = null;
  let recordBody = null;
  let reuseStatus = 'cold';
  let reasonCode = 'warm_planning_record_missing';
  let storageReasonCode = null;
  let report;
  let signedRecordId = null;
  let snapshotReconciliation = null;
  let accessorSourceSnapshots = [];
  try {
    try {
      record = await planningStore.load(input.inputDigest);
      if (record) {
        recordBody = verifyWarmPlanningRecord(record, {
          expectedInput: input,
          trustedKeyIds: [signer.keyId],
          nowMs,
        });
        if (!inputBindingReusable(recordBody.planningProduct)) {
          recordBody = null;
          reasonCode = 'warm_input_interpretation_incomplete';
        }
      }
    } catch (error) {
      if (!(error instanceof WarmPlanningRecordError)) throw error;
      reasonCode = error.code;
      recordBody = null;
    }

    if (recordBody) {
      const revalidation = await revalidateTranscript(recordBody, warmClient, url);
      if (needsExecutionSource) accessorSourceSnapshots = revalidation.snapshots;
      if (revalidation.status === 'eligible') {
        report = JSON.parse(canonicalJson(recordBody.planningProduct));
        reuseStatus = 'warm_planning_reused';
        reasonCode = null;
        signedRecordId = record.recordId;
      } else {
        reasonCode = revalidation.reasonCode;
        if (revalidation.snapshots.length > 0) {
          const snapshotClient = new SealedApplicationSnapshotClient({
            responses: revalidation.snapshots,
            fallbackClient: warmClient,
            credentialAccess: activeClient.credentialAccess === true,
            targetOrigin: activeClient.targetOrigin ?? activeClient.origin ?? null,
          });
          const currentReport = await compileApplication({
            url,
            entryLocatorExposure,
            intent,
            experimentalTaskPlanning,
            arguments: typedArguments,
            executeRead: false,
            client: snapshotClient,
            artifactFactResolver,
            clientFlowResolver,
            stageObserver: stageObserver('snapshot_recompile'),
            entryArtifactObserver: needsExecutionSource ? entryArtifactObserver : null,
            inputProposer,
            outputProposer,
          });
          const reusableProduct = planningProduct(currentReport);
          const product = reusableProduct ?? sessionPrivateProduct(currentReport);
          if (revalidation.reasonCode === 'warm_compiler_input_drift') {
            snapshotReconciliation = snapshotReconciliationReport({
              prior: recordBody.planningProduct,
              current: product,
              revalidation,
              snapshotClient,
            });
          }
          const currentEvents = snapshotTranscriptEvents(
            warmClient.events,
            snapshotClient.uniqueRequestContexts(),
          );
          const transcriptResult = reusableProduct
            ? await storedTranscript(currentEvents, evidenceStore, url, requiresExactEntry(currentReport), inputBindingReusable(currentReport))
            : {
                status: 'unavailable',
                reasonCode: 'warm_authority_provenance_unclosed',
                storageReasonCode: 'session_private_evidence_not_storable',
                transcript: null,
              };
          report = product;
          if (reusableProduct && transcriptResult.status === 'available'
            && transcriptResult.transcript.length > 0) {
            const signed = signWarmPlanningRecord({
              input,
              transcript: transcriptResult.transcript,
              artifactSetSha256: currentArtifactSetSha256(report),
              planningProduct: product,
              signer,
              createdMs: nowMs,
            });
            await planningStore.save(input.inputDigest, signed);
            signedRecordId = signed.recordId;
            reuseStatus = revalidation.reasonCode === 'warm_compiler_input_drift'
              ? 'warm_snapshot_recompiled_and_recorded'
              : 'cold_recompiled_after_drift';
            reasonCode = revalidation.reasonCode === 'warm_compiler_input_drift'
              ? 'warm_compiler_input_drift_reconciled'
              : revalidation.reasonCode;
          } else if (transcriptResult.status === 'unavailable') {
            reuseStatus = 'warm_planning_unavailable';
            reasonCode = transcriptResult.reasonCode;
            storageReasonCode = transcriptResult.storageReasonCode
              ?? revalidation.drifts.find(drift => drift.storageReasonCode)?.storageReasonCode
              ?? null;
          }
        }
      }
    }

    if (!report) {
      const compileEventStart = warmClient.events.length;
      report = await compileApplication({
        url,
        entryLocatorExposure,
        intent,
        experimentalTaskPlanning,
        arguments: typedArguments,
        executeRead: false,
        client: warmClient,
        artifactFactResolver,
        clientFlowResolver,
        stageObserver: stageObserver('cold_compile'),
        entryArtifactObserver: needsExecutionSource ? entryArtifactObserver : null,
        inputProposer,
        outputProposer,
      });
      const reusableProduct = planningProduct(report);
      const transcriptResult = reusableProduct
        ? await storedTranscript(
            warmClient.events.slice(compileEventStart),
            evidenceStore,
            url,
            requiresExactEntry(report),
            inputBindingReusable(report),
          )
        : {
            status: 'unavailable',
            reasonCode: 'warm_authority_provenance_unclosed',
            storageReasonCode: 'session_private_evidence_not_storable',
            transcript: null,
          };
      const product = reusableProduct ?? sessionPrivateProduct(report);
      report = product;
      if (reusableProduct && transcriptResult.status === 'available'
        && transcriptResult.transcript.length > 0) {
        const signed = signWarmPlanningRecord({
          input,
          transcript: transcriptResult.transcript,
          artifactSetSha256: report.acquisition.artifactSetSha256,
          planningProduct: product,
          signer,
          createdMs: nowMs,
        });
        await planningStore.save(input.inputDigest, signed);
        signedRecordId = signed.recordId;
        reuseStatus = recordBody ? 'cold_recompiled_after_drift' : 'cold_compiled_and_recorded';
      } else if (transcriptResult.status === 'unavailable') {
        reuseStatus = 'warm_planning_unavailable';
        reasonCode = transcriptResult.reasonCode;
        storageReasonCode = transcriptResult.storageReasonCode;
      }
    }

    // Source-derived POST plans are distinct from read proposals. A caller must
    // select this execution class and supply current exact-run approval; a warm
    // planning record cannot supply either authority.
    const runPublicQuery = executePublicQuery && report.publicQueryPlan;
    if (runPublicQuery && (activeClient.credentialAccess === true
      || report.reusableProtocolAuthority !== true
      || report.authorityProvenance?.status !== 'public_static_closed')) {
      throw new WarmApplicationCompilerError('warm_query_authority_provenance_unclosed',
        'public query execution requires current credential-free public source provenance');
    }
    const querySources = runPublicQuery ? applicationCurrentSourceArtifacts([
      report.publicQueryPlan.candidate.entry.url,
      ...report.publicQueryPlan.candidate.sourceClosure.sourceSet.map(item => item.url),
    ], { artifacts: [...accessorSourceArtifacts.values()], snapshots: accessorSourceSnapshots }) : [];
    const execution = runPublicQuery ? await executeApplicationPublicQuery({
      plan: report.publicQueryPlan, intent,
      sourceArtifacts: querySources, artifactSetSha256: currentArtifactSetSha256(report),
      client: activeClient, signer, approved: publicQueryApproved,
      journal: publicQueryJournal, journalPath: publicQueryJournalPath,
    }) : await executeFreshRead({
      report,
      executeRead,
      readEngine,
      client: activeClient,
      sessionScopeId,
      typedArguments: materializeApplicationIntentInputs({
        binding: report.inputBinding, intent, operations: report.proposal?.operations ?? [],
        arguments: typedArguments, artifactSetSha256: currentArtifactSetSha256(report),
      }),
      sourceArtifacts: applicationAccessorSourceArtifacts(report.proposal, {
        artifacts: [...accessorSourceArtifacts.values()],
        snapshots: accessorSourceSnapshots,
      }),
    });
    return {
      ...report,
      attemptId: randomUUID(),
      status: execution?.status ?? report.status,
      execution,
      credentialAccess: activeClient.credentialAccess === true || report.credentialAccess === true,
      durationMs: Number((performance.now() - started).toFixed(3)),
      warmReuse: {
        schema: 'apc-warm-application-reuse.v1',
        status: reuseStatus,
        reasonCode,
        storageReasonCode,
        inputDigest: input.inputDigest,
        signedRecordId,
        buildDigest: build.buildDigest,
        acquisitionEvents: warmClient.events,
        metrics: warmClient.metrics(),
        snapshotReconciliation,
        proofCausalArtifactFacts: artifactFactCache.metrics(),
        proofCausalClientFlow: clientFlowCache.metrics(),
        compilerStageAttribution: {
          schema: 'apc-compiler-stage-attribution.v1',
          semanticAuthority: false,
          events: compilerStageEvents,
        },
        planningAuthorityReused: false,
        executionCapabilityReused: false,
        executionPermitReused: false,
      },
      claimBoundary: execution
        ? runPublicQuery
          ? 'Current source was retranslated before the exact one-shot POST, with fresh signed authority and journal settlement. Response projections are source-declared representations, not independent application truth; plan reuse grants no execution authority.'
          : 'Current source compatibility was checked by HTTP revalidation or fresh full-body commitments before execution; plan reuse grants no authority, and the live GET used a newly signed capability, a new durable one-use permit, and fresh response verification.'
        : report.claimBoundary,
    };
  } finally {
    accessorSourceArtifacts.clear();
    accessorSourceSnapshots = [];
    evidenceStore.close();
  }
}
