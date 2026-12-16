// Ruling 218. One current generation belongs to the entry. History and unrelated
// properties can move independently of an authenticated expiry comparison.
export const EXPIRY_GENERATION_KEY = 'apc.entry-expiry-generation.v1';

export function expiryPair(enabled, date) {
  const utc = enabled && date instanceof Date && Number.isFinite(date.getTime())
    ? new Date(Math.floor(date.getTime() / 1000) * 1000).toISOString() : null;
  return { enabled, utc };
}

export function entryExpiry(entry) {
  return { ...expiryPair(entry.times.expires === true, entry.times.expiryTime),
    generation: entry.customData?.get(EXPIRY_GENERATION_KEY)?.value ?? null };
}

export function sameExpiryPair(left, right) {
  return left.enabled === right.enabled && left.utc === right.utc;
}

export function sameExpiry(left, right) {
  return left.generation === right.generation && sameExpiryPair(left, right);
}

export function validExpiryState(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)
      || Object.keys(state).length !== 3 || !['enabled', 'utc', 'generation'].every(key => Object.hasOwn(state, key))) return false;
  if (state.generation !== null && !(typeof state.generation === 'string' && /^[0-9a-f]{32}$/.test(state.generation))) return false;
  return state.enabled === false ? state.utc === null : state.enabled === true && typeof state.utc === 'string'
    && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z$/.test(state.utc) && expiryPair(true, new Date(state.utc)).utc === state.utc;
}

export function validExpiryChange(before, after) {
  if (!validExpiryState(before) || !validExpiryState(after)) return false;
  if (sameExpiryPair(before, after)) return after.generation === before.generation;
  return after.generation !== null && after.generation !== before.generation;
}

export function proposeExpiry(before, pair) {
  if (sameExpiryPair(before, pair)) return before;
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const generation = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  return { enabled: pair.enabled, utc: pair.utc, generation };
}

export function applyEntryExpiry(entry, state) {
  const current = entryExpiry(entry);
  if (!sameExpiryPair(current, state)) {
    entry.times.expires = state.enabled;
    entry.times.expiryTime = state.enabled ? new Date(state.utc) : undefined;
  }
  if (state.generation !== current.generation) {
    if (state.generation === null) entry.customData?.delete(EXPIRY_GENERATION_KEY);
    else (entry.customData ??= new Map()).set(EXPIRY_GENERATION_KEY, { value: state.generation });
  }
}

// A restore or import copies the expiry pair, never the source's generation.
/** @param {Parameters<typeof entryExpiry>[0]} entry @param {ReturnType<typeof entryExpiry>} [previous] */
export function applyCopiedExpiry(entry, previous = { enabled: false, utc: null, generation: null }) {
  applyEntryExpiry(entry, proposeExpiry(previous, entryExpiry(entry)));
}
