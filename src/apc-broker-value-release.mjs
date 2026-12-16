// All descriptor-based consumers enter the same pure lock check before the
// vault accessor. The accessor repeats it using current authoritative state.
// PASSKEYTRUST (I1): the accessor refuses a passkey's private-key field to every caller of releaseBrokerValue
// (broker_passkey_field_unreleasable); only releasePasskeyRecord, the passkey op's own read, passes its custody mark.
import { siteLockDecision } from './apc-broker-site-lock.mjs';
import { PASSKEY_FIELD, PASSKEY_RECORD_READ } from './apc-passkey-custody.mjs';
export function releaseBrokerValue(vault, entryId, field, destination) {
  const entry = (vault.list?.().entries ?? []).find(row => row.id === entryId);
  siteLockDecision(entry, destination);
  return vault.revealValue(entryId, field, destination);
}
// The passkey op's own read of its record (src/apc-passkey-broker.mjs only): the lock check, then the custody read.
export function releasePasskeyRecord(vault, entryId) {
  const entry = (vault.list?.().entries ?? []).find(row => row.id === entryId);
  siteLockDecision(entry, undefined);
  return vault.revealValue(entryId, PASSKEY_FIELD, undefined, PASSKEY_RECORD_READ);
}
