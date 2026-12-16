// Which names read like a secret. Pure: no state, no policy, nothing imported, so the mapper and
// the worker's trusted state share the one rule.
//
// A reviewed output may not be a field that is named like a secret (`sessionToken`, `api_key`).
// A word list is a net for a reviewer's slip, not a classifier: what a field holds is still the
// reviewer's decision.
const SENSITIVE_WORDS = new Set([
  'password', 'passcode', 'passphrase', 'secret', 'token', 'credential', 'credentials', 'cookie', 'session',
  'authorization', 'apikey', 'ssn', 'cvv', 'pin', 'otp',
]);
export function isSensitivePortalOutputName(name) {
  const words = String(name).replace(/([a-z0-9])([A-Z])/gu, '$1_$2').toLowerCase().split('_').filter(Boolean);
  return words.some((word, index) => SENSITIVE_WORDS.has(word) || SENSITIVE_WORDS.has(`${word}${words[index + 1] ?? ''}`));
}

/**
 * The same word list for a version 2 operation, where a name may be a member name on a field's
 * path. Words also break at a hyphen, at a dot, and after a run of capitals (`APIToken`,
 * `HTTPAuthorization`, `api-key`). The version 1 rule above is unchanged and stays in use for
 * version 1 operations.
 */
export function isSensitivePortalMemberName(name) {
  const words = String(name).replace(/([A-Z])([A-Z][a-z])/gu, '$1_$2').replace(/([a-z0-9])([A-Z])/gu, '$1_$2')
    .toLowerCase().split(/[_.-]/u).filter(Boolean);
  return words.some((word, index) => SENSITIVE_WORDS.has(word) || SENSITIVE_WORDS.has(`${word}${words[index + 1] ?? ''}`));
}
