// Inspect before URL normalization, including path-parameter and nested percent-encoding forms.
export function unsafeDotSegment(address) {
  let path = address.split(/[?#]/u, 1)[0];
  try {
    for (let i = 0; i < 4 && /%[0-9a-f]{2}/iu.test(path); i += 1) path = decodeURIComponent(path);
  } catch { return true; }
  if (/%[0-9a-f]{2}/iu.test(path)) return true;
  return path.split(/[\\/]/u).some(segment => /^\.{1,2}(?:;|$)/u.test(segment));
}

/** Only a segment wholly written in the sink's literal is public. */
export function publicCallSiteAddress(parts, baseUrl) {
  let index = 0;
  const spans = [], bindings = new Map();
  const text = parts.map(part => {
    let value = part.lit;
    if (typeof value !== 'string') {
      if (!bindings.has(part.binding)) bindings.set(part.binding, ++index);
      value = `{id${bindings.get(part.binding)}}`;
    }
    spans.push({ start: spans.at(-1)?.end ?? 0, end: (spans.at(-1)?.end ?? 0) + value.length,
      private: part.sourceValue === true || typeof part.lit !== 'string', value });
    return value;
  }).join('');
  const prefix = text.match(/^https?:\/\/[^/?#]*/iu)?.[0] ?? '';
  const end = text.search(/[?#]/u), pathEnd = end < 0 ? text.length : end;
  let offset = prefix.length;
  const pathname = text.slice(offset, pathEnd).split('/').map(segment => {
    const start = offset; offset += segment.length + 1;
    const covering = spans.filter(span => span.start < start + segment.length && span.end > start);
    if (!segment || covering.length === 1 && !covering[0].private) return segment;
    const formal = segment.match(/^\{id\d+\}$/u);
    return formal ? segment : `{id${++index}}`;
  }).join('/');
  const base = new URL(baseUrl);
  base.pathname = base.pathname.split('/').map(segment => segment ? `{id${++index}}` : '').join('/');
  const masked = new URL(prefix + pathname + text.slice(pathEnd), base);
  const query = [...masked.searchParams].map(([key,value]) => `${encodeURIComponent(key)}=${/^\{id\d+\}$/u.test(value) ? value : '[redacted]'}`).join('&');
  return `${masked.origin}${masked.pathname}${query ? `?${query}` : ''}`.replace(/%7B(id\d+)%7D/giu, '{$1}');
}
