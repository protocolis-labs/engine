import { types } from 'node:util';

export const APPLICATION_CHALLENGE_RECOVERY = Object.freeze({
  disposition: 'challenge', applicationContent: false,
  recoveryRequired: true, recoveryAvailable: false, automaticRetry: false,
});

// This is a response-content signal, not a site policy or a recovery backend.
// Match only the documented finite header enum, allowing HTTP OWS and case
// variation. Never infer a challenge from status, HTML, title, or body text.
const challengeValue = value => typeof value === 'string' && value.length <= 64
  && /^[\t ]*challenge[\t ]*$/iu.test(value);

function containsChallenge(value) {
  if (challengeValue(value)) return true;
  if (!Array.isArray(value) || types.isProxy(value)) return false;
  const length = Object.getOwnPropertyDescriptor(value, 'length')?.value;
  if (!Number.isInteger(length) || length > 128) return false;
  for (let index = 0; index < length; index += 1) {
    if (challengeValue(Object.getOwnPropertyDescriptor(value, String(index))?.value)) return true;
  }
  return false;
}

export function isApplicationMitigationChallenge(headers) {
  if (!headers || typeof headers !== 'object' || types.isProxy(headers)) return false;
  // Wire transports already bound header bytes to 32 KiB. Bound synthetic
  // records too, without invoking accessors, coercion, or inherited properties.
  const names = Object.getOwnPropertyNames(headers);
  if (names.length > 4096) return false;
  for (const name of names) {
    if (name.length === 12 && name.toLowerCase() === 'cf-mitigated'
      && containsChallenge(Object.getOwnPropertyDescriptor(headers, name)?.value)) return true;
  }
  return false;
}
