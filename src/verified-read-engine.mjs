import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { types } from 'node:util';
import { assertDocumentReadTransport } from './application-document-read.mjs';

import { AttemptJournal, isAttemptJournal, capturedAttemptJournalReadMethods } from './attempt-journal.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { signCapability } from './capability-artifact.mjs';
import { applicationOperationId } from './application-operation-selection.mjs';
import { snapshotBrowserKernelPlainData, snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { evaluateDirectResponseAccessor } from './direct-response-accessor.mjs';
import { evaluateSourceOutputProjection } from './source-output-projection.mjs';
import { evaluateInteractionOutput } from './application-interaction-output.mjs';
import { evaluatePageDataOutput } from './application-page-data-output.mjs';
import {
  appendResponseEvidence,
  createEffectHistory,
  effectSha256,
  requestIntent,
  validateEffectHistory,
} from './effect-history.mjs';
import {
  lowerReadCapability,
  materializeReadOperation,
  namedReadArguments,
  validateReadCapabilityForExecution,
  verifyReadResponse,
} from './read-capability.mjs';
import { translateReadProofState, validateReadSourceOutputSelectionBinding,
  validateReadResponseAccessorBinding, readInteractionSourceValidationWitness,
  readPageDataSourceValidationWitness } from './read-proof-state.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const VERIFIED_READ_ENGINES = new WeakSet();
const VERIFIED_READ_ENGINE_BINDINGS = new WeakMap();
const VERIFIED_READ_EXECUTION_PORTS = new WeakSet();
const APPLICATION_EXECUTION_PORTS = new WeakMap();
const APPLICATION_EXECUTION_INVOCATIONS = new WeakMap();
const APPLICATION_DISPATCH_AUTHORITIES = new WeakMap();
const APPLICATION_ENGINE_ACTIVE = new WeakSet();

function capturedApplicationSigner(signer) {
  if (!signer || typeof signer !== 'object' || types.isProxy(signer)) return null;
  const values = {};
  for (const key of ['keyId', 'generation', 'privateKey', 'publicKey', 'publicKeySpki']) {
    const descriptor = Object.getOwnPropertyDescriptor(signer, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) return null;
    values[key] = descriptor.value;
  }
  return Object.freeze(values);
}

export class VerifiedReadEngineError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'VerifiedReadEngineError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function replayedResponse(history, effectKey) {
  const event = history.events.find(item => item.kind === 'ResponseEvidence' && item.effectKey === effectKey);
  if (!event) return null;
  return {
    status: event.status,
    headers: event.headers,
    body: Buffer.from(event.body, 'utf8'),
    bodySha256: sha256(Buffer.from(event.body, 'utf8')),
    redirects: [],
  };
}

function publicResponse(operationId, request, response, verified, replayed) {
  return {
    operationId,
    request: {
      method: request.method,
      url: request.url,
      requestDigest: request.requestDigest,
    },
    response: {
      status: response.status,
      contentType: response.headers?.['content-type'] ?? null,
      bodySha256: verified.bodySha256,
      decodedBytes: verified.decodedBytes,
    },
    replayed,
  };
}

function exactReadRequest(capabilityBody, request) {
  const binding = capabilityBody.exactReadBinding;
  const operations = capabilityBody.operationGraph?.operations;
  const operation = operations?.[0];
  if (!binding || binding.schema !== 'apc-exact-read-binding.v1'
    || !Array.isArray(operations) || operations.length !== 1
    || operation?.id !== binding.operationId || operation?.method !== 'GET'
    || operation?.role !== 'read' || operation?.index !== 0
    || operation?.urlTemplate !== request?.url || operation?.bindings?.length !== 0
    || request?.operationId !== binding.operationId || request?.method !== 'GET'
    || request?.body !== null || request?.bodyBytes !== 0
    || request?.bodySha256 !== sha256(Buffer.alloc(0))
    || !request.headers || typeof request.headers !== 'object' || Array.isArray(request.headers)
    || !/^[a-f0-9]{64}$/u.test(request?.requestDigest ?? '')
    || binding.requestDigest !== request.requestDigest
    || !Array.isArray(binding.successStatuses) || binding.successStatuses.length < 1
    || binding.successStatuses.some(status => !Number.isInteger(status) || status < 100 || status > 599)
    || binding.maximumResponseBytes !== capabilityBody.verifierPlan?.maximumResponseBytes
    || binding.automaticRedispatch !== false) {
    throw new VerifiedReadEngineError(
      'exact_read_binding_invalid',
      'signed exact-read capability does not match the supplied request',
    );
  }
  let url;
  try {
    url = new URL(request.url);
  } catch {
    throw new VerifiedReadEngineError('exact_read_url_invalid', 'exact-read request URL is invalid');
  }
  if (url.origin !== capabilityBody.origin || url.username || url.password || url.hash) {
    throw new VerifiedReadEngineError('exact_read_origin_escape', 'exact-read request left its signed origin');
  }
  const graphFact = {
    nodeId: request.operationId,
    method: request.method,
    url: request.url,
    headers: request.headers,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
  };
  if (sha256(canonicalJson(graphFact)) !== request.requestDigest) {
    throw new VerifiedReadEngineError('exact_read_request_digest_invalid', 'exact-read request digest is invalid');
  }
  return binding;
}

function expectedSourceValidation(capabilityBody) {
  const witnesses = [];
  for (const operation of capabilityBody.operationGraph.operations) {
    if (operation.response?.documentReadContract) {
      const contract = operation.response.documentReadContract;
      witnesses.push({ schema: 'apc-read-source-validation.v1', sourceKind: 'acquired_html_document',
        operationId: operation.id, sourceSha256: contract.acquiredBodySha256,
        contractSha256: contract.contractSha256, requestVariantSha256: contract.requestVariant.requestVariantSha256 });
    }
    if (operation.response?.pageDataOutputPlan) {
      witnesses.push(readPageDataSourceValidationWitness(operation, operation.response.pageDataOutputPlan));
    }
    if (operation.response?.interactionOutputPlan) {
      witnesses.push(readInteractionSourceValidationWitness(operation, operation.response.interactionOutputPlan));
    }
    const projection = operation.response?.sourceOutputProjection;
    if (projection) {
      witnesses.push({
        schema: 'apc-read-source-validation.v1',
        sourceKind: 'source_output_projection',
        operationId: operation.id,
        projectionSchema: projection.schema,
        sourceUrl: projection.evidence.networkEvidence.sourceUrl,
        sourceSha256: projection.sourceSha256,
        projectionDigest: projection.projectionDigest,
        networkEvidenceDigest: projection.evidence.networkEvidenceDigest,
        ...(projection.schema === 'apc-source-output-projection.v2'
          ? { formRequestFlowDigest: projection.formRequestFlowDigest }
          : {}),
        qualification: 'source_retranslation_not_independent_semantic_or_native_proof',
      });
    }
    const accessor = operation.response?.directAccessor;
    if (accessor) {
      witnesses.push({
        schema: 'apc-read-source-validation.v1',
        sourceKind: 'direct_response_accessor',
        operationId: operation.id,
        accessorSchema: accessor.schema,
        sourceUrl: accessor.evidence.networkEvidence.sourceUrl,
        sourceSha256: accessor.sourceSha256,
        accessorDigest: accessor.accessorDigest,
        networkEvidenceDigest: accessor.evidence.networkEvidenceDigest,
        qualification: 'source_retranslation_not_independent_semantic_or_native_proof',
      });
    }
  }
  return witnesses;
}

function bindSourceValidation(observed, capabilityBody) {
  const expected = expectedSourceValidation(capabilityBody);
  if (canonicalJson(observed) !== canonicalJson(expected)) {
    throw new VerifiedReadEngineError(
      'read_source_validation_witness_invalid',
      'current source-validation witnesses do not match the signed read capability',
    );
  }
  return expected;
}

export class VerifiedReadEngine {
  constructor({ signer, journal = null, journalPath = null } = {}) {
    if (!signer) throw new VerifiedReadEngineError('read_engine_signer_required', 'verified-read engine requires a capability signer');
    const signerKeyId = signer.keyId;
    this.signer = signer;
    this.journal = journal ?? new AttemptJournal(journalPath ?? undefined);
    this.ownsJournal = journal === null;
    VERIFIED_READ_ENGINES.add(this);
    VERIFIED_READ_ENGINE_BINDINGS.set(this, Object.freeze({
      signerKeyId,
      applicationSigner: capturedApplicationSigner(signer),
      journal: this.journal,
    }));
  }

  async execute({
    proposal,
    origin,
    sessionScopeId,
    arguments: typedArguments = {},
    client,
    history = null,
    sourceArtifacts = [],
  } = {}) {
    const applicationInvocation = APPLICATION_EXECUTION_INVOCATIONS.get(this) ?? null;
    if (applicationInvocation === null && APPLICATION_ENGINE_ACTIVE.has(this)) {
      throw portError('verified_read_application_execution_busy', 'application read execution is already active');
    }
    if (!client || (typeof client.executeRead !== 'function' && typeof client.get !== 'function')) {
      throw new VerifiedReadEngineError('read_engine_client_invalid', 'verified-read engine requires a mediated read client');
    }
    const observedSourceValidation = [];
    const proofState = translateReadProofState({
      proposal,
      origin,
      sessionScopeId,
      arguments: typedArguments,
      sourceArtifacts,
      sourceValidationObserver: witness => observedSourceValidation.push(witness),
    });
    const lowered = lowerReadCapability({ proofState, signer: this.signer });
    // A fresh dispatch authorization instance does not change deterministic
    // operation/artifact identity or pretend to be a newly compiled protocol.
    const capability = applicationInvocation === null ? lowered : signCapability({
      ...lowered.body, provenance: { ...lowered.body.provenance,
        applicationReadInvocation: applicationInvocation.commitment },
    }, this.signer);
    const capabilityBody = validateReadCapabilityForExecution(capability, {
      trustedKeyIds: [this.signer.keyId],
      origin,
      sessionScopeId,
      artifactDigest: proposal.artifactSetSha256,
    });
    const sourceValidation = bindSourceValidation(observedSourceValidation, capabilityBody);
    const args = namedReadArguments(capabilityBody.argumentContract, typedArguments);
    for (const operation of capabilityBody.operationGraph.operations) {
      if (operation.response?.documentReadContract) await assertDocumentReadTransport(operation, client);
      if (operation.readCachePolicy && history !== null) {
        throw new VerifiedReadEngineError('read_no_store_history_refused', 'source no-store reads require a new attempt without response-history reuse');
      }
      if ((operation.readCachePolicy || Object.keys(operation.headers ?? {}).length > 0)
        && typeof client.executeRead !== 'function') {
        throw new VerifiedReadEngineError('read_full_request_transport_required', 'this read requires a transport that receives the full signed request, including headers and cache semantics');
      }
    }
    const capsuleHash = effectSha256(capability.body);
    const sliceHash = `sha256:${capabilityBody.artifactDigest}`;
    const activeHistory = history ?? createEffectHistory({ capsuleHash, sliceHash });
    validateEffectHistory(activeHistory);
    if (activeHistory.capsuleHash !== capsuleHash || activeHistory.sliceHash !== sliceHash) {
      throw new VerifiedReadEngineError('read_history_stale', 'response history does not match the signed read capability');
    }

    const responses = new Map();
    const accessorResults = new Map();
    const sourceOutputResults = new Map();
    const interactionOutputResults = new Map();
    const pageDataOutputResults = new Map();
    const transcript = [];
    const attempts = [];
    for (const operation of capabilityBody.operationGraph.operations) {
      const request = materializeReadOperation(operation, capabilityBody, args, responses);
      const intent = requestIntent({
        capsuleHash,
        sliceHash,
        callsiteId: operation.id,
        transitionIndex: operation.index,
        method: request.method,
        canonicalUrl: request.url,
        headers: request.headers,
      });
      let response = replayedResponse(activeHistory, intent.effectKey);
      let attemptId = null;
      const wasReplayed = response !== null;
      if (!response) {
        const permit = randomBytes(32);
        applicationInvocation?.permits.add(permit);
        const permitSha256 = sha256(permit);
        attemptId = this.journal.start('read', 'planned', request.requestDigest);
        this.journal.bindRead(attemptId, {
          capabilityId: capability.capabilityId,
          operationId: operation.id,
          effectKey: intent.effectKey,
          resolvedRequestSha256: request.requestDigest,
          permitSha256,
          sessionScopeId,
        });
        if (applicationInvocation !== null) {
          try { this.journal.reserveOneShotReadAuthorization(attemptId); }
          catch (error) {
            permit.fill(0);
            this.journal.transition(attemptId, 'failed', {
              reasonCode: error.code ?? 'one_shot_read_authorization_failed', automaticRedispatch: false,
            });
            throw error;
          }
        }
        this.journal.transition(attemptId, 'permit_durable', {
          capabilityId: capability.capabilityId,
          operationId: operation.id,
          effectKey: intent.effectKey,
          requestDigest: request.requestDigest,
          permitSha256,
        });
        this.journal.transition(attemptId, 'dispatching', {
          operationId: operation.id,
          effectKey: intent.effectKey,
          requestDigest: request.requestDigest,
        });
        let dispatchAuthority = null;
        try {
          if (applicationInvocation !== null) {
            dispatchAuthority = createApplicationDispatchAuthority(applicationInvocation, {
              attemptId, capabilityId: capability.capabilityId, operationId: operation.id,
              effectKey: intent.effectKey, requestDigest: request.requestDigest, permitSha256,
              sessionScopeId, artifactDigest: capabilityBody.artifactDigest, request,
            });
          }
          response = typeof client.executeRead === 'function'
            ? await client.executeRead(request, {
                permit,
                capabilityId: capability.capabilityId,
                operationId: operation.id,
                effectKey: intent.effectKey,
                requestDigest: request.requestDigest,
                permitSha256,
                ...(dispatchAuthority === null ? {} : { dispatchAuthority }),
              })
            : await client.get(request.url, operation.response?.documentReadContract ? { redirectPolicy: 'refuse' } : undefined);
          if (dispatchAuthority !== null && APPLICATION_DISPATCH_AUTHORITIES.get(dispatchAuthority)?.consumed !== true) {
            throw portError('verified_read_application_dispatch_unconsumed', 'private application response lacks consumed dispatch authority');
          }
          if (dispatchAuthority !== null) {
            // The provider's consume is not a lease on future currentness.
            // Recheck the captured journal before accepting its awaited bytes.
            applicationJournalCurrent(applicationInvocation,
              APPLICATION_DISPATCH_AUTHORITIES.get(dispatchAuthority).metadata);
          }
        } catch (error) {
          this.journal.transition(attemptId, 'unknown_outcome', {
            operationId: operation.id,
            effectKey: intent.effectKey,
            reasonCode: error.code ?? 'read_dispatch_failed',
          });
          throw error;
        } finally {
          if (dispatchAuthority !== null) {
            APPLICATION_DISPATCH_AUTHORITIES.delete(dispatchAuthority);
            applicationInvocation.handles.delete(dispatchAuthority);
          }
          permit.fill(0);
          applicationInvocation?.permits.delete(permit);
        }
        const observedDigest = Buffer.isBuffer(response?.body) ? sha256(response.body) : null;
        if (!observedDigest || response.bodySha256 !== observedDigest) {
          this.journal.transition(attemptId, 'unknown_outcome', {
            operationId: operation.id,
            effectKey: intent.effectKey,
            reasonCode: 'read_response_digest_mismatch',
          });
          throw new VerifiedReadEngineError('read_response_digest_mismatch', `${operation.id} returned unverifiable response bytes`);
        }
        appendResponseEvidence(activeHistory, intent, {
          status: response.status,
          headers: response.headers ?? {},
          body: response.body.toString('utf8'),
          acquisitionEvidenceHash: `sha256:${observedDigest}`,
        });
        this.journal.transition(attemptId, 'response_recorded', {
          operationId: operation.id,
          effectKey: intent.effectKey,
          status: response.status,
          bodySha256: observedDigest,
          decodedBytes: response.body.length,
        });
      }
      let verified;
      try {
        verified = verifyReadResponse(response, operation.id, operation);
        if (operation.response?.pageDataOutputPlan) {
          validateReadResponseAccessorBinding(operation, capabilityBody.argumentContract.names, {
            intent: capabilityBody.provenance.outputSelectionIntent, artifactSetSha256: capabilityBody.artifactDigest,
          });
          pageDataOutputResults.set(operation.id, evaluatePageDataOutput({
            plan: operation.response.pageDataOutputPlan, selection: operation.response.pageDataOutputSelection,
            intent: capabilityBody.provenance.outputSelectionIntent, artifactSetSha256: capabilityBody.artifactDigest,
            responseBody: verified.value,
          }));
        }
        if (operation.response?.interactionOutputPlan) {
          validateReadResponseAccessorBinding(operation, capabilityBody.argumentContract.names, {
            intent: capabilityBody.provenance.outputSelectionIntent, artifactSetSha256: capabilityBody.artifactDigest,
          });
          interactionOutputResults.set(operation.id, evaluateInteractionOutput({
            plan: operation.response.interactionOutputPlan, selection: operation.response.interactionOutputSelection,
            intent: capabilityBody.provenance.outputSelectionIntent, artifactSetSha256: capabilityBody.artifactDigest,
            responseBody: verified.value,
          }));
        }
        if (operation.response?.directAccessor) {
          accessorResults.set(operation.id, evaluateDirectResponseAccessor({
            accessor: operation.response.directAccessor,
            operationId: operation.id,
            arguments: args,
            responseBody: verified.value,
          }));
        }
        if (operation.response?.sourceOutputProjection) {
          const selection = validateReadSourceOutputSelectionBinding(operation, {
            intent: capabilityBody.provenance.outputSelectionIntent,
            artifactSetSha256: capabilityBody.artifactDigest,
          });
          sourceOutputResults.set(operation.id, evaluateSourceOutputProjection({
            projection: operation.response.sourceOutputProjection,
            operationId: operation.id, responseBody: verified.value,
            selectedExpression: selection?.expression ?? null,
          }));
        }
      } catch (error) {
        if (attemptId) {
          this.journal.transition(attemptId, 'failed', {
            operationId: operation.id,
            effectKey: intent.effectKey,
            reasonCode: error.code ?? 'read_response_verification_failed',
          });
        }
        throw error;
      }
      responses.set(operation.id, verified.value);
      if (attemptId) {
        this.journal.transition(attemptId, 'verified', {
          operationId: operation.id,
          effectKey: intent.effectKey,
          bodySha256: verified.bodySha256,
        });
        attempts.push(attemptId);
      }
      transcript.push(publicResponse(operation.id, request, response, verified, wasReplayed));
    }

    const finalOperation = capabilityBody.operationGraph.operations.at(-1);
    const accessorResult = accessorResults.get(finalOperation.id);
    const sourceOutputResult = sourceOutputResults.get(finalOperation.id);
    const interactionOutputResult = interactionOutputResults.get(finalOperation.id);
    const pageDataOutputResult = pageDataOutputResults.get(finalOperation.id);
    if (finalOperation.response?.pageDataOutputPlan && !pageDataOutputResult) {
      throw new VerifiedReadEngineError('read_page_data_result_missing', 'page-data read has no validated output result');
    }
    if (finalOperation.response?.interactionOutputPlan && !interactionOutputResult) {
      throw new VerifiedReadEngineError('read_interaction_result_missing', 'interaction read has no validated output result');
    }
    const finalValue = pageDataOutputResult ? pageDataOutputResult.value
      : interactionOutputResult ? interactionOutputResult.value : sourceOutputResult ? sourceOutputResult.value
      : accessorResult ? accessorResult.value : responses.get(finalOperation.id);
    const result = {
      schema: 'apc-verified-read-execution.v1',
      status: 'verified_read',
      capabilityId: capability.capabilityId,
      proofStateDigest: capabilityBody.provenance.proofStateDigest,
      artifactDigest: capabilityBody.artifactDigest,
      sessionScopeId: capabilityBody.sessionScopeId,
      steps: transcript,
      result: finalValue,
      resultSha256: sha256(canonicalJson(finalValue)),
      ...(finalOperation.response?.documentReadContract ? { resultProjection: {
        schema: 'apc-acquired-html-document-result.v1', qualification: 'static_html_representation',
        actualDomExecution: false, independentGoalVerification: false,
        contractSha256: finalOperation.response.documentReadContract.contractSha256,
        requestVariantSha256: finalOperation.response.documentReadContract.requestVariant.requestVariantSha256,
        representationSha256: sha256(canonicalJson(finalValue)),
      } } : {}),
      ...(sourceValidation.length > 0 ? { sourceValidation } : {}),
      ...(pageDataOutputResult ? {
        resultProjection: {
          schema: 'apc-source-declared-page-data-result.v1',
          qualification: 'source_declared_response_representation', independentGoalVerification: false,
          inputResponseIdentityProved: false, actualDomExecution: false,
          operationId: finalOperation.id,
          planDigest: finalOperation.response.pageDataOutputPlan.planDigest,
          flowDigest: finalOperation.response.pageDataOutputPlan.flowDigest,
          selectionDigest: finalOperation.response.pageDataOutputSelection.selectionDigest,
          sourceSha256: finalOperation.response.pageDataOutputPlan.sourceSha256,
          documentSha256: finalOperation.response.pageDataOutputPlan.entry.bodySha256,
          bodySha256: transcript.at(-1).response.bodySha256,
          representationSha256: sha256(canonicalJson(pageDataOutputResult)),
          observations: pageDataOutputResult.observations,
          selectionQualification: 'cold_proposed_source_output_not_independent_semantic_proof',
        },
      } : {}),
      ...(interactionOutputResult ? {
        resultProjection: {
          schema: 'apc-source-declared-interaction-result.v1',
          qualification: 'source_declared_response_representation', independentGoalVerification: false,
          inputResponseIdentityProved: false, actualDomExecution: false,
          operationId: finalOperation.id,
          planDigest: finalOperation.response.interactionOutputPlan.planDigest,
          flowDigest: finalOperation.response.interactionOutputPlan.flowDigest,
          presentationDigest: finalOperation.response.interactionOutputPlan.presentationDigest,
          selectionDigest: finalOperation.response.interactionOutputSelection.selectionDigest,
          sourceSha256: finalOperation.response.interactionOutputPlan.sourceSha256,
          documentSha256: finalOperation.response.interactionOutputPlan.entry.bodySha256,
          bodySha256: transcript.at(-1).response.bodySha256,
          representationSha256: sha256(canonicalJson(interactionOutputResult)),
          observations: interactionOutputResult.observations,
          selectionQualification: 'cold_proposed_source_output_not_independent_semantic_proof',
        },
      } : {}),
      ...(accessorResult ? {
        resultProjection: {
          schema: 'apc-source-derived-read-result.v1',
          qualification: 'source_declared_response_representation',
          independentGoalVerification: false,
          operationId: finalOperation.id,
          accessorDigest: finalOperation.response.directAccessor.accessorDigest,
          sourceSha256: finalOperation.response.directAccessor.sourceSha256,
          bodySha256: transcript.at(-1).response.bodySha256,
          candidateCount: accessorResult.candidateCount,
          matchCount: accessorResult.matchCount,
        },
      } : {}),
      ...(sourceOutputResult ? {
        resultProjection: {
          schema: 'apc-source-declared-text-result.v1',
          qualification: 'source_declared_response_representation',
          independentGoalVerification: false,
          inputResponseIdentityProved: false,
          actualDomExecution: false,
          operationId: finalOperation.id,
          projectionDigest: finalOperation.response.sourceOutputProjection.projectionDigest,
          sourceSha256: finalOperation.response.sourceOutputProjection.sourceSha256,
          bodySha256: transcript.at(-1).response.bodySha256,
          representationSha256: sha256(canonicalJson(sourceOutputResult)),
          ...(Object.hasOwn(sourceOutputResult, 'renderedText') ? {
            renderedText: sourceOutputResult.renderedText,
            selectionDigest: finalOperation.response.sourceOutputSelection.selectionDigest,
            selectionQualification: 'cold_proposed_source_expression_not_independent_semantic_proof',
          } : {}),
          metadata: sourceOutputResult.metadata,
          // Literal comparisons are facts, not assignments of identity roles.
          metadataArgumentEqualities: sourceOutputResult.metadata.flatMap(item => (
            Object.entries(args).map(([argumentName, value]) => ({
              kind: item.kind, propertyKey: item.propertyKey, argumentName,
              equal: item.value === value,
            }))
          )),
        },
      } : {}),
      responseHistoryDigest: effectSha256(activeHistory),
      journalAttemptIds: attempts,
      dispatchCount: transcript.filter(step => !step.replayed).length,
      replayCount: transcript.filter(step => step.replayed).length,
      credentialAccess: client.credentialAccess === true,
      mutationAuthority: false,
      verificationBoundary: 'Signed artifact identity, exact request intent, one-use permit, response byte digest, HTTP success, declared representation decoding, and response-transition uniqueness were verified. Application-level truth beyond the returned representation was not inferred.',
    };
    Object.defineProperty(result, 'responseHistory', {
      value: activeHistory,
      enumerable: false,
      configurable: false,
      writable: false,
    });
    return result;
  }

  async executeExactRead({
    capability,
    origin,
    sessionScopeId,
    artifactDigest,
    request,
    client,
  } = {}) {
    if (!client || (typeof client.executeRead !== 'function' && typeof client.dispatch !== 'function')) {
      throw new VerifiedReadEngineError(
        'read_engine_client_invalid',
        'exact-read execution requires an existing mediated read client',
      );
    }
    const capabilityBody = validateReadCapabilityForExecution(capability, {
      trustedKeyIds: [this.signer.keyId],
      origin,
      sessionScopeId,
      artifactDigest,
    });
    const binding = exactReadRequest(capabilityBody, request);
    const permit = randomBytes(32);
    const permitSha256 = sha256(permit);
    const effectKey = `shadow_sha256:${sha256(canonicalJson({
      capabilityId: capability.capabilityId,
      operationId: binding.operationId,
      requestDigest: binding.requestDigest,
    }))}`;
    const attemptId = this.journal.start('read', 'planned', request.requestDigest);
    this.journal.bindRead(attemptId, {
      capabilityId: capability.capabilityId,
      operationId: binding.operationId,
      effectKey,
      resolvedRequestSha256: request.requestDigest,
      permitSha256,
      sessionScopeId,
    });
    try {
      this.journal.reserveOneShotReadAuthorization(attemptId);
    } catch (error) {
      this.journal.transition(attemptId, 'failed', {
        operationId: binding.operationId,
        effectKey,
        reasonCode: error.code ?? 'one_shot_read_authorization_failed',
        automaticRedispatch: false,
      });
      throw error;
    }
    this.journal.transition(attemptId, 'permit_durable', {
      capabilityId: capability.capabilityId,
      operationId: binding.operationId,
      effectKey,
      requestDigest: request.requestDigest,
      permitSha256,
      automaticRedispatch: false,
    });
    this.journal.transition(attemptId, 'dispatching', {
      operationId: binding.operationId,
      effectKey,
      requestDigest: request.requestDigest,
      automaticRedispatch: false,
    });
    let response;
    try {
      response = typeof client.executeRead === 'function'
        ? await client.executeRead(request, {
            permit,
            capabilityId: capability.capabilityId,
            operationId: binding.operationId,
            effectKey,
            requestDigest: request.requestDigest,
            permitSha256,
          })
        : await client.dispatch({ ...request, maxResponseBytes: binding.maximumResponseBytes });
    } catch (error) {
      this.journal.transition(attemptId, 'unknown_outcome', {
        operationId: binding.operationId,
        effectKey,
        reasonCode: error.code ?? 'exact_read_dispatch_failed',
        automaticRedispatch: false,
      });
      throw error;
    } finally {
      permit.fill(0);
    }
    const observedDigest = Buffer.isBuffer(response?.body) ? sha256(response.body) : null;
    const redirect = (Number.isInteger(response?.status) && response.status >= 300 && response.status <= 399)
      || Boolean(response?.redirect)
      || (Array.isArray(response?.redirects) && response.redirects.length > 0);
    if (!observedDigest || response.bodySha256 !== observedDigest
      || response.body.length > binding.maximumResponseBytes
      || redirect || !binding.successStatuses.includes(response.status)) {
      this.journal.transition(attemptId, 'response_recorded', {
        operationId: binding.operationId,
        effectKey,
        status: response?.status ?? null,
        bodySha256: observedDigest,
        decodedBytes: response?.body?.length ?? null,
      });
      this.journal.transition(attemptId, 'failed', {
        operationId: binding.operationId,
        effectKey,
        reasonCode: redirect ? 'exact_read_redirect_refused' : 'exact_read_response_invalid',
      });
      throw new VerifiedReadEngineError(
        redirect ? 'exact_read_redirect_refused' : 'exact_read_response_invalid',
        'exact-read response failed its signed status, redirect, byte, or digest contract',
      );
    }
    this.journal.transition(attemptId, 'response_recorded', {
      operationId: binding.operationId,
      effectKey,
      status: response.status,
      bodySha256: observedDigest,
      decodedBytes: response.body.length,
    });
    this.journal.transition(attemptId, 'verified', {
      operationId: binding.operationId,
      effectKey,
      bodySha256: observedDigest,
      automaticRedispatch: false,
    });
    return {
      schema: 'apc-exact-read-execution.v1',
      status: 'verified_read',
      capabilityId: capability.capabilityId,
      attemptId,
      operationId: binding.operationId,
      requestDigest: request.requestDigest,
      responseStatus: response.status,
      responseBody: response.body,
      responseSha256: observedDigest,
      responseBytes: response.body.length,
      responseHeaders: response.headers ?? {},
      dispatchCount: 1,
      automaticRedispatch: false,
      mutationAuthority: false,
    };
  }

  close() {
    if (this.ownsJournal) this.journal.close();
  }
}

const EXACT_READ_EXECUTION = VerifiedReadEngine.prototype.executeExactRead;
const APPLICATION_READ_EXECUTION = VerifiedReadEngine.prototype.execute;

function portError(code, message) {
  return new VerifiedReadEngineError(code, message);
}

function requireLivePortJournal(journal) {
  if (!isAttemptJournal(journal)) {
    throw portError(
      'verified_read_execution_port_revoked',
      'exact-read execution port is unavailable after its source-owned journal closes',
    );
  }
  return journal;
}

function capturedJournalCall(journal, method) {
  return (...args) => Reflect.apply(method, requireLivePortJournal(journal), args);
}

/**
 * A narrow source-owned route to the exact-read journal transaction. This is
 * not a same-process sandbox: its purpose is only to prevent a caller-owned
 * engine or journal property from replacing the already-selected APC objects.
 */
export function createVerifiedReadExecutionPort(engine) {
  // The journal owns its native captures after its class is defined. Reading
  // them here avoids a module-initialization cycle without consulting mutable
  // caller journal methods or delaying the native capture itself.
  const JOURNAL_EXECUTION_METHODS = capturedAttemptJournalReadMethods();
  if (arguments.length !== 1 || !VERIFIED_READ_ENGINES.has(engine)) {
    throw portError(
      'verified_read_execution_port_invalid',
      'exact-read execution port requires one direct verified-read engine instance',
    );
  }
  const binding = VERIFIED_READ_ENGINE_BINDINGS.get(engine);
  if (!binding || !isAttemptJournal(binding.journal)) {
    throw portError(
      'verified_read_execution_port_invalid',
      'exact-read execution port requires one live source-owned signer and journal',
    );
  }
  const { signerKeyId } = binding;
  if (typeof signerKeyId !== 'string' || signerKeyId.length < 1) {
    throw portError(
      'verified_read_execution_port_invalid',
      'exact-read execution port requires one live source-owned signer and journal',
    );
  }
  const executionJournal = Object.freeze(Object.assign(Object.create(null), {
    start: capturedJournalCall(binding.journal, JOURNAL_EXECUTION_METHODS.start),
    bindRead: capturedJournalCall(binding.journal, JOURNAL_EXECUTION_METHODS.bindRead),
    reserveOneShotReadAuthorization: capturedJournalCall(
      binding.journal, JOURNAL_EXECUTION_METHODS.reserveOneShotReadAuthorization,
    ),
    transition: capturedJournalCall(binding.journal, JOURNAL_EXECUTION_METHODS.transition),
  }));
  const journal = Object.freeze(Object.assign(Object.create(null), {
    readOneShotReadAuthorization: capturedJournalCall(
      binding.journal, JOURNAL_EXECUTION_METHODS.readOneShotReadAuthorization,
    ),
    readReadBinding: capturedJournalCall(binding.journal, JOURNAL_EXECUTION_METHODS.readReadBinding),
    read: capturedJournalCall(binding.journal, JOURNAL_EXECUTION_METHODS.read),
  }));
  const facade = Object.freeze(Object.assign(Object.create(null), {
    signer: Object.freeze(Object.assign(Object.create(null), { keyId: signerKeyId })),
    journal: executionJournal,
  }));
  const port = Object.freeze(Object.assign(Object.create(null), {
    signerKeyId,
    journal,
    executeExactRead: input => {
      requireLivePortJournal(binding.journal);
      return Reflect.apply(EXACT_READ_EXECUTION, facade, [input]);
    },
  }));
  VERIFIED_READ_EXECUTION_PORTS.add(port);
  return port;
}

export function isVerifiedReadExecutionPort(value) {
  return Boolean(value && typeof value === 'object' && VERIFIED_READ_EXECUTION_PORTS.has(value));
}

const APPLICATION_SNAPSHOT_OPTIONS = Object.freeze({
  fail: (code, message) => { throw portError(code, message); },
  code: 'verified_read_application_input_invalid', field: 'private application read',
});
const applicationSnapshot = value => snapshotBrowserKernelPlainData(value, APPLICATION_SNAPSHOT_OPTIONS);

function dataMember(object, name) {
  if (!object || typeof object !== 'object' || types.isProxy(object)) {
    throw portError('verified_read_application_input_invalid', 'application read client is not an owned object');
  }
  let current = object;
  while (current !== null) {
    if (types.isProxy(current)) throw portError('verified_read_application_input_invalid', 'application read prototype is unsupported');
    const descriptor = Object.getOwnPropertyDescriptor(current, name);
    if (descriptor) {
      if (!Object.hasOwn(descriptor, 'value')) throw portError('verified_read_application_input_invalid', 'application read member is an accessor');
      return descriptor.value;
    }
    current = Object.getPrototypeOf(current);
  }
  return undefined;
}

function applicationJournalCurrent(invocation, metadata) {
  const binding = invocation.binding;
  requireLivePortJournal(binding.journal);
  if (!invocation.active || !APPLICATION_ENGINE_ACTIVE.has(invocation.engine)
    || APPLICATION_EXECUTION_PORTS.get(invocation.port)?.invocation !== invocation) {
    throw portError('verified_read_application_dispatch_retired', 'application dispatch invocation is retired');
  }
  const native = invocation.native;
  const read = Reflect.apply(native.read, binding.journal, [metadata.attemptId]);
  const bound = Reflect.apply(native.readReadBinding, binding.journal, [metadata.attemptId]);
  const reservation = Reflect.apply(native.readOneShotReadAuthorization, binding.journal, [metadata.capabilityId]);
  if (read?.kind !== 'read' || read.phase !== 'dispatching'
    || read.attemptId !== metadata.attemptId || read.inputSha256 !== metadata.requestDigest
    || !bound || !reservation || bound.attemptId !== metadata.attemptId
    || bound.capabilityId !== metadata.capabilityId || bound.operationId !== metadata.operationId
    || bound.effectKey !== metadata.effectKey || bound.resolvedRequestSha256 !== metadata.requestDigest
    || bound.permitSha256 !== metadata.permitSha256 || bound.sessionScopeId !== metadata.sessionScopeId
    || reservation.attemptId !== metadata.attemptId || reservation.capabilityId !== metadata.capabilityId
    || reservation.operationId !== metadata.operationId || reservation.resolvedRequestSha256 !== metadata.requestDigest
    || reservation.sessionScopeId !== metadata.sessionScopeId) {
    throw portError('verified_read_application_journal_detached', 'application dispatch journal no longer matches its signed request');
  }
}

function createApplicationDispatchAuthority(invocation, value) {
  const { request, ...binding } = value;
  const metadata = applicationSnapshot({
    schema: 'apc-verified-read-application-dispatch.v1', ...binding,
    invocationId: invocation.commitment.invocationId,
    selectedOperationId: invocation.commitment.selectedOperationId,
    proposalSha256: invocation.commitment.proposalSha256,
    argumentsSha256: invocation.commitment.argumentsSha256,
    request: { method: request.method, url: request.url, headers: request.headers,
      bodySha256: request.bodySha256, bodyBytes: request.bodyBytes,
      ...(request.readCachePolicy ? { readCachePolicy: request.readCachePolicy } : {}) },
  });
  applicationJournalCurrent(invocation, metadata);
  const handle = Object.freeze({});
  invocation.handles.add(handle);
  APPLICATION_DISPATCH_AUTHORITIES.set(handle, { invocation, metadata, consumed: false });
  return handle;
}

function checkedApplicationDispatch(handle, options, consumed) {
  const expected = snapshotBrowserKernelExactShallowRecord(options,
    ['executionPort', 'sessionScopeId'], APPLICATION_SNAPSHOT_OPTIONS);
  const state = APPLICATION_DISPATCH_AUTHORITIES.get(handle);
  if (!state || state.consumed !== consumed || state.invocation.port !== expected.executionPort
    || state.metadata.sessionScopeId !== expected.sessionScopeId
    || !APPLICATION_EXECUTION_PORTS.has(expected.executionPort)) {
    throw portError('verified_read_application_dispatch_invalid', 'application dispatch authority is detached or reused');
  }
  applicationJournalCurrent(state.invocation, state.metadata);
  return state;
}

export function consumeVerifiedReadApplicationDispatchAuthority(handle, options) {
  const state = checkedApplicationDispatch(handle, options, false);
  state.consumed = true;
  return state.metadata;
}

// Currentness only: does not consume or grant another network dispatch.
export function assertVerifiedReadApplicationDispatchCurrent(handle, options) {
  checkedApplicationDispatch(handle, options, true);
  return true;
}

/** Private compileApplication-compatible execution port. No caller-selected
 * signer, journal, history, planner or request factory is accepted by execute.
 * This is a source-owned capability boundary, not a same-process JS sandbox. */
export function createVerifiedReadApplicationExecutionPort(engine) {
  const binding = VERIFIED_READ_ENGINE_BINDINGS.get(engine);
  if (arguments.length !== 1 || !VERIFIED_READ_ENGINES.has(engine)
    || !binding?.applicationSigner || !isAttemptJournal(binding.journal)) {
    throw portError('verified_read_application_port_invalid', 'application execution requires its genuine engine and live journal');
  }
  const native = capturedAttemptJournalReadMethods();
  const journal = Object.freeze(Object.fromEntries(['start', 'bindRead', 'reserveOneShotReadAuthorization', 'transition']
    .map(name => [name, capturedJournalCall(binding.journal, native[name])])));
  const state = { invocation: null };
  const port = Object.freeze({
    async execute(input) {
      if (APPLICATION_ENGINE_ACTIVE.has(engine)) {
        throw portError('verified_read_application_execution_busy', 'application read execution is already active');
      }
      requireLivePortJournal(binding.journal);
      APPLICATION_ENGINE_ACTIVE.add(engine);
      const invocation = { engine, port, binding, native, active: true, handles: new Set(), permits: new Set(), copies: [] };
      state.invocation = invocation;
      const facade = Object.freeze({ signer: binding.applicationSigner, journal });
      try {
        const top = snapshotBrowserKernelShallowRecord(input, APPLICATION_SNAPSHOT_OPTIONS);
        if (Object.keys(top).some(key => !['proposal', 'origin', 'sessionScopeId', 'arguments', 'client', 'history', 'sourceArtifacts'].includes(key))
          || top.history !== undefined && top.history !== null) {
          throw portError('verified_read_application_input_invalid', 'application execution accepts no history or extra controls');
        }
        const proposal = applicationSnapshot(top.proposal);
        const args = applicationSnapshot(top.arguments ?? {});
        if (typeof top.origin !== 'string' || typeof top.sessionScopeId !== 'string'
          || proposal.selectionMode !== 'explicit-operation' || proposal.intent !== proposal.operationId
          || !/^apc-operation:[a-f0-9]{64}$/u.test(proposal.operationId ?? '')
          || proposal.operations?.length !== 1 || proposal.transitions?.length !== 0
          || applicationOperationId(proposal.operations[0]) !== proposal.operationId) {
          throw portError('verified_read_application_selection_invalid', 'application execution requires one exact explicit operation');
        }
        const executeRead = dataMember(top.client, 'executeRead');
        const describe = dataMember(top.client, 'describeAcquisitionRequestVariant');
        if (typeof executeRead !== 'function' || types.isProxy(executeRead)) {
          throw portError('verified_read_application_client_invalid', 'application execution requires an exact read transport');
        }
        const client = Object.freeze({
          credentialAccess: dataMember(top.client, 'credentialAccess') === true,
          executeRead: (request, authority) => Reflect.apply(executeRead, top.client, [request, authority]),
          ...(typeof describe === 'function' && !types.isProxy(describe)
            ? { describeAcquisitionRequestVariant: url => Reflect.apply(describe, top.client, [url]) } : {}),
        });
        const artifacts = top.sourceArtifacts ?? [];
        if (!Array.isArray(artifacts) || types.isProxy(artifacts) || Object.getPrototypeOf(artifacts) !== Array.prototype
          || artifacts.length > 256) throw portError('verified_read_application_input_invalid', 'source artifact collection is invalid');
        let totalBytes = 0;
        const sourceArtifacts = [];
        const descriptors = Object.getOwnPropertyDescriptors(artifacts);
        if (Reflect.ownKeys(artifacts).length !== artifacts.length + 1) throw portError('verified_read_application_input_invalid', 'source artifact array is decorated');
        for (let index = 0; index < artifacts.length; index += 1) {
          const descriptor = descriptors[index];
          if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw portError('verified_read_application_input_invalid', 'source artifact is an accessor');
          const artifact = snapshotBrowserKernelShallowRecord(descriptor.value, APPLICATION_SNAPSHOT_OPTIONS);
          const { body, ...metadata } = artifact;
          if (typeof body !== 'string' && (!Buffer.isBuffer(body) || types.isProxy(body)
            || Object.getPrototypeOf(body) !== Buffer.prototype
            || Reflect.ownKeys(body).some(key => typeof key !== 'string' || !/^(?:0|[1-9][0-9]*)$/u.test(key)))) {
            throw portError('verified_read_application_input_invalid', 'source artifact body is unsupported');
          }
          totalBytes += typeof body === 'string' ? Buffer.byteLength(body) : body.length;
          if (totalBytes > 32 * 1024 * 1024) throw portError('verified_read_application_input_invalid', 'source artifact byte bound exceeded');
          const copied = typeof body === 'string' ? body : Buffer.from(body);
          if (Buffer.isBuffer(copied)) invocation.copies.push(copied);
          sourceArtifacts.push(Object.freeze({ ...applicationSnapshot(metadata), body: copied }));
        }
        invocation.commitment = applicationSnapshot({ schema: 'apc-application-read-invocation.v1',
          invocationId: randomUUID(), selectedOperationId: proposal.operationId,
          proposalSha256: sha256(canonicalJson(proposal)), argumentsSha256: sha256(canonicalJson(args)) });
        APPLICATION_EXECUTION_INVOCATIONS.set(facade, invocation);
        const result = await Reflect.apply(APPLICATION_READ_EXECUTION, facade, [{
          proposal, origin: top.origin, sessionScopeId: top.sessionScopeId, arguments: args,
          client, history: null, sourceArtifacts,
        }]);
        // Never expose the legacy non-enumerable raw responseHistory handle.
        // Private caller checks the actual signed invocation's selection; it
        // must not relabel a valid execution with its own requested operation.
        return Object.freeze({ ...result, applicationReadInvocation: invocation.commitment });
      } finally {
        invocation.active = false;
        for (const handle of invocation.handles) APPLICATION_DISPATCH_AUTHORITIES.delete(handle);
        for (const permit of invocation.permits) permit.fill(0);
        for (const copy of invocation.copies) copy.fill(0);
        invocation.handles.clear(); invocation.permits.clear(); invocation.copies.length = 0;
        APPLICATION_EXECUTION_INVOCATIONS.delete(facade);
        state.invocation = null;
        APPLICATION_ENGINE_ACTIVE.delete(engine);
      }
    },
  });
  APPLICATION_EXECUTION_PORTS.set(port, state);
  return port;
}

export function isVerifiedReadApplicationExecutionPort(port) {
  const state = APPLICATION_EXECUTION_PORTS.get(port);
  return state !== undefined;
}
