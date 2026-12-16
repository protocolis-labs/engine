import { createHmac } from 'node:crypto';
import { recipeCaseFold } from './apc-recipe-casefold.mjs';

export const recipeShapeValue = value => recipeCaseFold(value.normalize('NFKC'));
export const recipeValueDigest = (value, key) => `~${createHmac('sha256', key).update(recipeShapeValue(value)).digest('hex').slice(0, 16)}`;
export function recipeSlotValue(value) {
  for (let n = 0; n < 8; n++) {
    const before = value;
    value = value.normalize('NFKC');
    try { value = decodeURIComponent(value); } catch {}
    value = recipeShapeValue(value);
    if (value === before) break;
  }
  return value;
}
export const recipeBoundValueDigest = (value, key) => recipeValueDigest(recipeSlotValue(value), key);
// Path-only equality class (§16f). Fixed route digests and query equality keep
// their existing normalization; only typed path operands use slug equality.
export const recipePathSlotValue = value => recipeSlotValue(value).normalize('NFD').replace(/\p{M}/gu, '')
  .replace(/[\s_+.,-]+/gu, ' ');
export const recipeBoundPathDigest = (value, key) => recipeValueDigest(recipePathSlotValue(value), key);

// A source reference contains only an ordinal, never an object key, URL name,
// value, or hash of a typed value. Resolve it again from this run's binding.
// Sorting object keys makes JSON property order irrelevant. URL query order
// (including duplicate names) is retained, as it is in the bound URL itself.
export function recipeSlotParts(value) {
  const parts = [], paths = [];
  const visit = item => {
    if (typeof item === 'string') {
      parts.push(item);
      try {
        const url = new URL(item);
        if (!['http:', 'https:'].includes(url.protocol)) return;
        parts.push(...url.searchParams.values());
        if (/^#(?:!\/|\/)/u.test(url.hash)) {
          const at = url.hash.indexOf('?');
          if (at >= 0) parts.push(...new URLSearchParams(url.hash.slice(at + 1)).values());
        }
        // Append paths AFTER existing query parts: sealed source ordinals
        // continue to refer to exactly the same query values.
        paths.push(...url.pathname.split('/').filter(Boolean));
        if (/^#(?:!\/|\/)/u.test(url.hash)) {
          const route = url.hash.slice(url.hash.startsWith('#!') ? 2 : 1).split('?')[0];
          paths.push(...route.split('/').filter(Boolean));
        }
      } catch {}
    } else if (typeof item === 'boolean' || typeof item === 'number' && Number.isFinite(item)) parts.push(String(item));
    else if (Array.isArray(item)) item.forEach(visit);
    else if (item && typeof item === 'object') Object.keys(item).sort().forEach(key => visit(item[key]));
  };
  visit(value);
  return [...parts, ...paths];
}

// Digests are ephemeral owner context. They never enter a recipe or reply.
export function recipeSlotDigests(definitions, bindings, key) {
  const result = Object.create(null);
  for (const slot of definitions) {
    const value = slot.source ? recipeSlotParts(bindings[slot.source.slot])[slot.source.part] : bindings[slot.name];
    if (slot.source && typeof value !== 'string') throw new TypeError('slot_kind');
    if (typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number' && Number.isFinite(value)) {
      result[slot.name] = recipeBoundValueDigest(String(value), key);
      result[`path:${slot.name}`] = recipeBoundPathDigest(String(value), key);
    }
  }
  return result;
}
