// Scope only from owner state and validated admission, never from origin or requestFacts.
export function requiresRequestHumanApproval(state) {
  return Boolean(state?.requestContract)
    || state?.inferenceStatus === 'inferred_from_client_code'
    || ['write', 'read'].some(role => state?.admission?.[role]?.materialized?.record?.operation?.inferenceStatus
      === 'inferred_from_client_code');
}
