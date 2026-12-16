// Runs in the cancellable worker. Never serializes the complete reply to size
// it: a string's cheap UTF-16 length lower bound rejects huge leaves first.
export const ROOT_PAYLOAD_CAP = 16 * 1024 * 1024;
export function boundedJSONBytes(value, cap = ROOT_PAYLOAD_CAP, expired = () => false) {
  let bytes = 0, entries = 0;
  const seen = new Set();
  const fail = code => { throw Object.assign(new Error(code), { code }); };
  const add = n => { bytes += n; if (bytes > cap) fail('root_payload_cap'); };
  const string = s => {
    if (s.length > cap - bytes - 2) fail('root_payload_cap');
    add(2);
    for (let i = 0; i < s.length; i++) {
      if (!(i % 4096) && expired()) fail('root_acquisition_timeout');
      const c = s.charCodeAt(i);
      if (c === 34 || c === 92 || [8,9,10,12,13].includes(c)) add(2);
      else if (c < 32) add(6);
      else if (c < 128) add(1);
      else if (c < 2048) add(2);
      else if (c >= 0xd800 && c <= 0xdbff && s.charCodeAt(i + 1) >= 0xdc00 && s.charCodeAt(i + 1) <= 0xdfff) { add(4); i++; }
      else if (c >= 0xd800 && c <= 0xdfff) add(6);
      else add(3);
    }
  };
  const visit = (v, depth) => {
    if (expired()) fail('root_acquisition_timeout');
    if (++entries > 1_000_000 || depth > 1200) fail('root_payload_cap');
    if (v === null) { add(4); return; }
    if (typeof v === 'string') { string(v); return; }
    if (typeof v === 'number') { add(Number.isFinite(v) ? String(v).length : 4); return; }
    if (typeof v === 'boolean') { add(v ? 4 : 5); return; }
    if (!v || typeof v !== 'object' || seen.has(v)) fail('root_payload_invalid');
    seen.add(v); add(2);
    if (Array.isArray(v)) {
      if (v.length > 1_000_000 || v.length > cap - bytes + 1) fail('root_payload_cap');
      for (let i = 0; i < v.length; i++) { if (i) add(1); visit(v[i], depth + 1); }
    } else {
      let count = 0;
      for (const key in v) if (Object.hasOwn(v, key)) {
        if (count++) add(1);
        string(key); add(1); visit(v[key], depth + 1);
      }
    }
    seen.delete(v);
  };
  visit(value, 0);
  return bytes;
}
