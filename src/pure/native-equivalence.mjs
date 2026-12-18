// Compare the full HTML number spelling, not a binary float or a parsed prefix.
// Keep the scale as an exponent: never expand powers of ten or round the digits.
function decimalKey(text) {
  if (typeof text !== 'string' || text.length > 512) return null;
  const parts = /^(-?)(\d+|\d*\.\d+)(?:[eE]([+-]?\d{1,6}))?$/u.exec(text);
  if (!parts) return null;
  const [whole, fraction = ''] = parts[2].split('.');
  const digits = (whole + fraction).replace(/^0+/u, '');
  const significant = digits.replace(/0+$/u, '');
  if (!significant) return `${parts[1]}0`;
  const scale = Number(parts[3] ?? 0) - fraction.length + digits.length - significant.length;
  return `${parts[1]}${significant}e${scale}`;
}

// Only called for native fields, after conversion to the field's ISO representation.
export function nativeEquivalence(type, requested, observed) {
  if (requested === observed) return 'exact';
  if (type === 'number') {
    const key = decimalKey(requested);
    if (key !== null && key === decimalKey(observed)) return 'decimal_equivalent';
  }
  if (type === 'time' || type === 'datetime-local') {
    const minute = type === 'time' ? /^(?:[01]\d|2[0-3]):[0-5]\d$/u : /^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d$/u;
    if ((minute.test(requested) && observed === `${requested}:00`) || (minute.test(observed) && requested === `${observed}:00`)) return 'time_equivalent';
  }
  return 'different';
}
