import { nativeEquivalence } from './native-equivalence.mjs';

// Only the field's own declared language, never the browser or inferred geography.
// Require the same explicit currency (or neither); no exchange or unit conversion.
function amount(value, lang) {
  const shape = lang === 'en-us' ? /^(?:([A-Z]{3}) )?(-?(?:\d+|\d{1,3}(?:,\d{3})+)(?:\.\d+)?)$/u
    : lang === 'de-de' ? /^(?:([A-Z]{3}) )?(-?(?:\d+|\d{1,3}(?:\.\d{3})+)(?:,\d+)?)$/u : null;
  const match = shape?.exec(value);
  if (!match) return null;
  return { unit: match[1], number: lang === 'en-us' ? match[2].replaceAll(',', '') : match[2].replaceAll('.', '').replace(',', '.') };
}

export function structuredDisplay(requested, observed, facts) {
  if (facts.type !== 'text' || typeof observed !== 'string' || requested === observed || requested.length > 128 || observed.length > 128) return null;
  const token = facts.autocomplete.trim().toLowerCase().split(/\s+/u).at(-1);
  if (token === 'postal-code') {
    const postal = /^(?:\d{5}-?\d{4}|[A-Z]\d[A-Z] ?\d[A-Z]\d)$/iu;
    if (postal.test(requested) && postal.test(observed) && requested.replace(/[ -]/u,'').toUpperCase() === observed.replace(/[ -]/u,'').toUpperCase()) return 'postal_spacing';
  }
  if (token === 'transaction-amount') {
    const lang = facts.lang.toLowerCase();
    const a = amount(requested, lang), b = amount(observed, lang);
    if (a && b && a.unit === b.unit && nativeEquivalence('number',a.number,b.number) !== 'different') return 'localized_amount';
  }
  return null;
}
