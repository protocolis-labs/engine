// A distance bound tied to a textual center is distinct from odometer mileage.
// No geocoding, implicit current location, or gazetteer is used here.
export function taskRadii(text) {
  const records = [];
  const distance = '(\\d+(?:\\.\\d+)?)';
  const unit = '(miles?|mi|kilomet(?:er|re)s?|km)';
  const measure = `${distance}[ \\u2010-\\u2014-]+${unit}`;
  const center = "([^;.!?\\n]+?)";
  const end = '(?=\\s+(?:and|or|with|under|over|priced|costing|that|which|departing|returning|on|at)\\b|[;.!?\\n]|$)';
  const add = (m, amount, units, place, placeIndex) => {
    if (records.some(r => r.start < m.index + m[0].length && m.index < r.end)) return;
    const value = Number(amount), name = place?.trim().replace(/^(?:zip(?:\s+code)?|postcode|postal\s+code)\s*:?\s+/iu, '') || null;
    const anchorStart = name ? m.index + placeIndex + place.indexOf(name) : null;
    const before = text.slice(0, m.index).split(/[;.!?]/u).at(-1);
    const after = text.slice(m.index + m[0].length);
    const ambiguous = /[-−+]\s*$/u.test(before) || /\b(?:or|either)\b/iu.test(before)
      || /^\s+or\b/iu.test(after) || /^\.\s+\p{Lu}/u.test(after);
    records.push({ start: m.index, end: m.index + m[0].length, want: { max: value },
      unit: /^(?:mi|mile)/iu.test(units) ? 'mi' : 'km',
      radius: { center: name, span: name ? { start: anchorStart, end: anchorStart + name.length } : null },
      ...(!name || !Number.isFinite(value) || ambiguous || /\b(?:or|either)\b/iu.test(name) ? { strength: 'proposed' } : {}) });
  };
  for (const m of text.matchAll(new RegExp(`\\bwithin\\s+(?:a\\s+)?${measure}\\s+(?:of|from)\\s+${center}${end}`, 'giu'))) add(m, m[1], m[2], m[3], m[0].lastIndexOf(m[3]));
  for (const m of text.matchAll(new RegExp(`\\b${measure}\\s+radius(?:\\s+(?:of|around|from|centered (?:on|at))\\s+${center}${end})?`, 'giu'))) add(m, m[1], m[2], m[3], m[3] ? m[0].lastIndexOf(m[3]) : 0);
  for (const m of text.matchAll(new RegExp(`\\bnear\\s+([^;.!?\\n]+?)\\s+within\\s+${measure}\\b`, 'giu'))) add(m, m[2], m[3], m[1], m[0].indexOf(m[1]));
  return records.sort((a, b) => a.start - b.start);
}
