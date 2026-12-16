// Pure transport-version consistency only. These functions neither issue nor
// authenticate a proof: the private verifier brand and one-use consumer remain
// the authority boundary. Never replace an original proof with a copied DTO.
import { types as utilTypes } from 'node:util';

const SHA256 = /^[a-f0-9]{64}$/u;
const TRANSPORT = 'transportBindingHmacSha256';

function own(value, key) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || utilTypes.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype) return null;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, 'value') && descriptor.enumerable
    ? descriptor : null;
}

function version(value, stem) {
  const schema = own(value, 'schema')?.value;
  if (schema === `${stem}.v1`) return Object.hasOwn(value, TRANSPORT) ? null : 1;
  if (schema !== `${stem}.v2`) return null;
  const binding = own(value, TRANSPORT)?.value;
  return typeof binding === 'string' && SHA256.test(binding) ? 2 : null;
}

export function browserKernelSessionEffectivenessProofVersion(proof) {
  return version(proof, 'apc-browser-kernel-session-effectiveness-proof');
}

export function browserKernelSessionEffectivenessReceiptsMatch(proof, consumption) {
  const proofVersion = browserKernelSessionEffectivenessProofVersion(proof);
  if (proofVersion === null) return false;
  const matching = (value, stem) => version(value, stem) === proofVersion
    && (proofVersion === 1 || own(value, TRANSPORT)?.value === own(proof, TRANSPORT)?.value);
  if (!matching(own(proof, 'baseSessionEvidenceReceipt')?.value,
    'apc-browser-kernel-session-evidence-receipt')
    || !matching(own(proof, 'effectTransactionReceipt')?.value,
      'apc-browser-kernel-session-verification-transaction-receipt')) return false;
  return arguments.length === 1 || arguments.length === 2
    && matching(consumption, 'apc-browser-kernel-session-effectiveness-consumption-receipt');
}
