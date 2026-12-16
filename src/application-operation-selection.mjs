import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { compileContractEvidencePolicy } from './contract-evidence-policy.mjs';
import { documentReadSelectionIdentity } from './application-document-read.mjs';

// Bind the callable identifier to the recovered operation and its evidence,
// not just a URL/byte offset which could designate different code after drift.
// Acquired-document reads instead select exact URL/GET/representation; their
// current document evidence is independently re-derived before every dispatch.
export function applicationOperationId(operation) {
  return `apc-operation:${createHash('sha256').update(canonicalJson(documentReadSelectionIdentity(operation) ?? operation)).digest('hex')}`;
}

export function selectExplicitApplicationOperation(operations, operationId, args) {
  const refuse = (reasonCode, details = {}) => ({
    selected: [], rankings: [], complete: false, expectedSteps: 1,
    refusals: [{ operationId, reasonCode, ...details }],
  });
  if (operationId === null) return {
    selected: [], rankings: [], refusals: [], complete: false, expectedSteps: 0,
  };
  const matches = operations.filter(operation => applicationOperationId(publicApplicationOperation(operation)) === operationId);
  if (!matches.length) return refuse('app_operation_not_found');
  if (matches.length !== 1) return refuse('app_operation_ambiguous');
  const operation = matches[0];
  if (operation.destinationProof?.status !== 'proved' || operation.proofValid === false
    || (operation.requestTemplate?.unresolvedProofObligations?.length ?? 0) > 0) {
    return refuse('app_operation_evidence_unclosed');
  }
  const required = [...new Set(operation.parameterNames ?? [])].sort();
  const supplied = Object.keys(args).sort();
  if (canonicalJson(required) !== canonicalJson(supplied)) {
    return refuse('app_operation_arguments_mismatch', { requiredArguments: required, suppliedArguments: supplied });
  }
  return { selected: [operation], rankings: [], refusals: [], complete: true, expectedSteps: 1 };
}

export function publicApplicationOperation(operation) {
  if (operation.clientCall || operation.inferenceStatus === 'inferred_from_client_code') return {
    id: operation.id, protocol: operation.protocol, method: operation.method, effectClass: operation.effectClass,
    inferenceStatus: 'inferred_from_client_code',
    ...(['open', 'closed'].includes(operation.artifactSet) ? { artifactSet: operation.artifactSet } : {}), urlTemplate: operation.clientCall ? operation.publicUrlTemplate ?? null : operation.urlTemplate,
    baseResolution: 'client-call-site', destinationProof: operation.destinationProof,
    parameterNames: operation.parameterNames, bodyEncoding: operation.clientCall?.bodyEncoding ?? operation.bodyEncoding ?? null,
    bodyFields: operation.clientCall?.bodyFields ?? operation.bodyFields ?? [], representation: operation.representation,
    evidence: operation.evidence, securityMode: operation.securityMode ?? null,
  };
  return {
    id: operation.id,
    protocol: operation.protocol,
    method: operation.method,
    effectClass: operation.effectClass,
    functionHint: operation.functionHint,
    operationName: operation.operationName ?? null,
    urlTemplate: operation.publicUrlTemplate ?? operation.urlTemplate,
    baseResolution: operation.baseResolution,
    destinationProof: operation.destinationProof,
    parameterNames: operation.parameterNames,
    ...(operation.requestArgumentNames !== undefined ? {
      requestArgumentNames: operation.requestArgumentNames,
      predicateArgumentNames: operation.predicateArgumentNames,
    } : {}),
    requestTemplate: operation.requestTemplate ?? null,
    payloadFlowProof: operation.payloadFlowProof ?? null,
    headerFlowProof: operation.headerFlowProof ?? null,
    ...(operation.urlBindings ? { urlBindings: operation.urlBindings } : {}),
    ...(operation.formRequestFlow ? { formRequestFlow: operation.formRequestFlow,
      formRequestBaseUrl: operation.formRequestBaseUrl, formRequestDocument: operation.formRequestDocument } : {}),
    ...(operation.interactionRequestFlow ? {
      interactionRequestFlow: operation.interactionRequestFlow,
      interactionRequestBaseUrl: operation.interactionRequestBaseUrl,
      interactionRequestDocument: operation.interactionRequestDocument,
      interactionPresentation: operation.interactionPresentation,
    } : {}),
    ...(operation.pageDataReadFlow ? {
      pageDataReadFlow: operation.pageDataReadFlow,
      pageDataReadBaseUrl: operation.pageDataReadBaseUrl,
      pageDataReadDocument: operation.pageDataReadDocument,
    } : {}),
    ...(operation.sourceRepresentationLexicalCue ? {
      sourceRepresentationLexicalCue: operation.sourceRepresentationLexicalCue,
    } : {}),
    ...(operation.queryFlowProof ? { queryFlowProof: operation.queryFlowProof } : {}),
    fetchContract: operation.fetchContract ?? null,
    ambientSessionTransportProof: operation.ambientSessionTransportProof ?? null,
    headerSecurityIntent: operation.headerSecurityIntent ?? null,
    publisherRequestContract: operation.publisherRequestContract ?? null,
    publisherResponseContract: operation.publisherResponseContract ?? null,
    ...(operation.publisherResponseContractConflict ? {
      publisherResponseContractConflict: operation.publisherResponseContractConflict,
    } : {}),
    publisherTransportProof: operation.publisherTransportProof ?? null,
    publisherSdkRequestMaterialization: operation.publisherSdkRequestMaterialization ?? null,
    securityMode: operation.securityMode ?? null,
    response: operation.response,
    representation: operation.representation,
    evidence: operation.evidence,
    reconciliation: operation.reconciliation ?? null,
    contractEvidence: compileContractEvidencePolicy(operation),
  };
}
