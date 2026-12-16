// Session-only typed-value index. Values are discarded after hashing.
import { sealedFold, sealedSpecValid } from './pure/account-lane.mjs';
import { failureUrlComponents, foldFailureText } from './pure/failure-address.mjs';
import { confirmCanonical } from './pure/confirm-memory.mjs';

// The landed containment spellings, with no minimum value length on account reads.
const spellings = value => [...new Set([confirmCanonical(value), confirmCanonical(foldFailureText(value))]
  .flatMap(word => [word.replace(/\s+/gu, ' ').trim(), word.replace(/[^\p{L}\p{M}\p{N}]/gu, '')]).filter(Boolean))];

export function createSealedTypedIndex() {
  const digests = new Set(), contained = new Map(), checked = new Map();
  let containedSize = 0;
  let digest = null, key = null, lost = false, noted = false;
  function signature(value) {
    const result = digest?.(value);
    if (!result || !/^[0-9a-f]{32}$/u.test(result.key ?? '') || !/^[0-9a-f]{32}$/u.test(result.digest ?? '')) throw new Error('digest unavailable');
    if (key !== null && key !== result.key) throw new Error('digest key changed');
    key = result.key;
    return result.digest;
  }
  return {
    bind(fn) { if (noted || digest || typeof fn !== 'function') { lost = true; return; } digest = fn; },
    note(value) {
      noted = true;
      if (lost || !digest) { lost = true; return; }
      try {
        let nodes = 0, chars = 0;
        const visit = (v, depth) => {
          if (++nodes > 4096 || depth > 12) throw new Error('overflow');
          if (typeof v === 'number') { if (!Number.isFinite(v)) throw new Error('malformed number'); v = String(v); }
          if (typeof v === 'boolean') v = String(v);
          if (typeof v === 'string') {
            chars += v.length;
            if (chars > 65536 || v.length > 8192) throw new Error('overflow');
            const forms = [v, ...failureUrlComponents(v)];
            if (forms.length > 256) throw new Error('overflow');
            for (const form of forms) {
              const folded = sealedFold(form);
              if (folded) { digests.add(signature(folded)); if (digests.size >= 4096) throw new Error('overflow'); }
              for (const word of spellings(form)) {
                const pool = contained.get(word.length) ?? new Set();
                const hash = signature(word);
                if (!pool.has(hash)) { pool.add(hash); containedSize += 1; checked.clear(); }
                contained.set(word.length, pool);
                if (containedSize >= 4096) throw new Error('overflow');
              }
            }
          } else if (v === null || v === undefined) return;
          else if (Array.isArray(v)) { if (v.length > 256) throw new Error('overflow'); for (const item of v) visit(item, depth + 1); }
          else if (typeof v === 'object' && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null)) {
            const entries = Object.entries(v); if (entries.length > 256) throw new Error('overflow');
            for (const [, item] of entries) visit(item, depth + 1);
          } else throw new Error('malformed');
        };
        visit(value, 0);
      } catch { lost = true; }
    },
    hit(spec) {
      try {
        if (lost || !digest || !sealedSpecValid(spec)) return true;
        signature('');
        return ['shows', 'gone'].some(name => spec.sealed[name] && digests.has(spec.sealed[name].d));
      } catch { lost = true; return true; }
    },
    contains(words) {
      try {
        if (lost || !digest || !Array.isArray(words) || words.length > 256) return true;
        signature('');
        let budget = 32768;
        const until = Date.now() + 2;
        for (const value of words) {
          if (typeof value !== 'string' || value.length > 8192 || (budget -= value.length) < 0) return true;
          const id = signature(value);
          if (checked.has(id)) { if (checked.get(id)) return true; continue; }
          for (const word of spellings(value)) for (const [length, pool] of contained) {
            for (let at = 0; at + length <= word.length; at++) {
              if ((budget -= length) < 0 || Date.now() > until) return true;
              if (pool.has(signature(word.slice(at, at + length)))) { checked.set(id, true); return true; }
            }
          }
          if (checked.size >= 256) checked.delete(checked.keys().next().value);
          checked.set(id, false);
        }
        return false;
      } catch { lost = true; return true; }
    },
    lose() { lost = true; },
  };
}
