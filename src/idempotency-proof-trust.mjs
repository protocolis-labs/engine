import { canonicalJson } from './canonical-json.mjs';

const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;

export class IdempotencyProofTrustError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'IdempotencyProofTrustError';
    this.code = code;
  }
}

export function validateIdempotencyProofTrust(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || canonicalJson(Object.keys(input).sort())
      !== canonicalJson(['schema', 'trustedKeyIds'])) {
    throw new IdempotencyProofTrustError(
      'idempotency_proof_trust_invalid',
      'idempotency proof trust has an invalid fixed shape',
    );
  }
  if (input.schema !== 'apc-idempotency-proof-trust.v1'
    || !Array.isArray(input.trustedKeyIds)
    || input.trustedKeyIds.length < 1 || input.trustedKeyIds.length > 16
    || input.trustedKeyIds.some(keyId => !KEY_ID.test(keyId ?? ''))
    || new Set(input.trustedKeyIds).size !== input.trustedKeyIds.length
    || canonicalJson(input.trustedKeyIds)
      !== canonicalJson([...input.trustedKeyIds].sort())) {
    throw new IdempotencyProofTrustError(
      'idempotency_proof_trust_invalid',
      'idempotency proof trust requires 1-16 unique canonical provider key IDs',
    );
  }
  return {
    schema: input.schema,
    trustedKeyIds: [...input.trustedKeyIds],
  };
}
