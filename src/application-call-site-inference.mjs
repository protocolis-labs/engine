// Only this class may enter the forge as an inference; other classes retain their existing evidence requirements.
export const CALL_SITE_INFERENCE_STATUS = 'inferred_from_client_code';
export function isClientCallSiteInference(operation) {
  return operation?.baseResolution === 'client-call-site'
    && operation.inferenceStatus === CALL_SITE_INFERENCE_STATUS
    && operation.destinationProof?.status === CALL_SITE_INFERENCE_STATUS
    && operation.destinationProof.kind === 'client-call'
    && operation.destinationProof.transport === 'client-call'
    && operation.destinationProof.sourceClass === 'artifact-client-call-site'
    && operation.clientCall?.status === CALL_SITE_INFERENCE_STATUS
    && operation.clientCall.grammar === 'closed-request-v1'
    && operation.sourceBinding?.status === CALL_SITE_INFERENCE_STATUS
    && !operation.operationTransportProof && !operation.ambientSessionTransportProof;
}
