// Session-local browser request recorder for automatic read mapping. It keeps
// request identity and bounded metadata in memory only. Callers supply Playwright
// request/response events; no body, cookie or header value is returned.
import { randomUUID } from 'node:crypto';

const READS = new Set(['GET', 'HEAD']);
const REPEAT_SPAN_MS = 1_000;
const MAX = 48;
const ownOrigin = value => { try { return new URL(value).origin; } catch { return null; } };
const valueType = value => value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;

export function createAutoMapRecorder({ enabled = false, now = () => Date.now(), origins = [] } = {}) {
  let active = enabled === true;
  let generation = 0;
  let lastAct = null;
  let actSerial = 0;
  let documentGeneration = 0;
  const lastReads = new Map(); // signature -> { records, lastAt, count }
  const pollSignatures = new Map(); // signature -> actSerial at which it became a poll
  const engineUrls = new Set();
  const values = new Map(); // value -> custody-only provenance; values never leave this object
  const records = new Map();
  const reasons = [];
  const allowedOrigins = new Set(origins.map(ownOrigin).filter(Boolean));
  const note = (reason, key) => { reasons.push({ key, reason }); if (reasons.length > MAX) reasons.shift(); };
  const enabledNow = () => active;
  function clear() { records.clear(); lastReads.clear(); pollSignatures.clear(); engineUrls.clear(); values.clear(); reasons.length = 0; generation += 1; lastAct = null; actSerial = 0; documentGeneration = 0; }
  function engineProbe(url) { if (typeof url === 'string') engineUrls.add(url.split('#')[0]); }
  function document() { documentGeneration += 1; settle(documentGeneration); lastReads.clear(); if (lastAct?.kind === 'send') lastAct = null; }
  function setEnabled(value) { const next = value === true; if (active !== next) clear(); active = next; return active; }
  function act({ kind = 'act', inputs = [] } = {}) {
    if (!active) return null;
    lastAct = { at: now(), kind, inputs: inputs.length, inputsList: inputs, serial: ++actSerial, documentGeneration };
    for (const input of inputs) if (input && input.value !== undefined) values.set(String(input.value), { kind: input.kind === 'captured' ? 'captured' : 'input', name: input.name ?? null, at: lastAct.at });
    return lastAct.at;
  }
  function rememberAnswer(valuesFound = [], source = 'answer', name = null) {
    if (!active) return;
    for (const value of valuesFound) if (value !== undefined && value !== null && `${value}`.length <= 512) values.set(String(value), { kind: 'captured', source, at: now(), ...(name ? { name } : {}) });
  }
  function start({ method, url, resourceType = 'other', initiator = null } = {}) {
    const key = randomUUID();
    const at = now();
    const origin = ownOrigin(url);
    const verb = `${method ?? ''}`.toUpperCase();
    const record = { key, method: verb, url: typeof url === 'string' ? url.split('#')[0] : null, origin, resourceType, initiator, startedAt: at, headersAt: null, endedAt: null, body: null, decision: null, provenance: {}, inputHints: Object.fromEntries((lastAct?.inputsList ?? []).filter(item => item?.name && item?.value !== undefined).map(item => [item.name, item.value])), documentGeneration, actSerial: lastAct?.serial ?? actSerial };
    if (!active) return { key, accepted: false, reason: 'off' };
    if (!READS.has(verb)) { record.decision = 'not_a_read'; note(record.decision, key); }
    else if (initiator === 'engine' || engineUrls.has(record.url)) { record.decision = 'engine_request'; note(record.decision, key); return { key: null, accepted: false, reason: record.decision }; }
    else if (origin && allowedOrigins.size && !allowedOrigins.has(origin)) { record.decision = 'outside_origin'; note(record.decision, key); }
    else if (lastAct?.kind === 'send') { record.decision = 'read_after_send'; note(record.decision, key); }
    else if (resourceType === 'beacon' || initiator === 'timer' || initiator === 'keepalive' || initiator === 'analytics') { record.decision = 'background_call'; note(record.decision, key); }
    if (record.decision === null) {
      const signature = `${verb} ${(() => { try { return new URL(record.url).pathname; } catch { return record.url; } })()}`;
      const pollAct = pollSignatures.get(signature);
      if (pollAct !== undefined) { record.decision = 'background_call'; note(record.decision, key); }
      const prior = lastReads.get(signature);
      if (prior && prior.documentGeneration === documentGeneration && prior.actSerial === record.actSerial) {
        if (at - prior.lastAt >= REPEAT_SPAN_MS) prior.count += 1;
        prior.lastAt = at;
        prior.records.push(record);
        if (prior.count >= 2) {
          for (const repeated of prior.records) repeated.decision = 'background_call';
          pollSignatures.set(signature, record.actSerial);
          note('background_call', key);
        }
      } else if (prior && prior.documentGeneration === documentGeneration) {
        const elapsed = at - prior.lastAt;
        prior.records.push(record); prior.lastAt = at; prior.actSerial = record.actSerial;
        if (elapsed >= REPEAT_SPAN_MS || prior.records.length >= 3) {
          prior.count += 1;
          if (prior.count >= 2) { for (const repeated of prior.records) if (repeated.decision === null) repeated.decision = 'background_call'; pollSignatures.set(signature, record.actSerial); note('background_call', key); }
        }
      } else lastReads.set(signature, { records: [record], lastAt: at, count: 0, documentGeneration, actSerial: record.actSerial });
    }
    records.set(key, record);
    if (records.size > MAX) records.delete(records.keys().next().value);
    return { key, accepted: record.decision === null, reason: record.decision };
  }
  function headers(key, headerNames = [], { headerSources = {}, values: headerValues = {} } = {}) {
    const record = records.get(key); if (!record) return null;
    record.headersAt = now(); record.headerValues = {};
    for (const name of headerNames.slice(0, 32)) {
      const source = headerSources[name] ?? null;
      const lower = `${name}`.toLowerCase();
      const headerValue = headerValues[name] ?? headerValues[lower];
      const bearer = typeof headerValue === 'string' ? headerValue.match(/^Bearer\s+(.+)$/iu)?.[1] : null;
      const learned = typeof headerValue === 'string' ? values.get(headerValue) ?? (bearer ? values.get(bearer) : null) : null;
      const capturedName = source?.kind === 'captured' ? source.name : learned?.kind === 'captured' && learned.at <= record.startedAt ? learned.name : null;
      record.provenance[lower] = capturedName ? { kind: 'captured', name: capturedName } : { kind: source?.kind ?? 'browser' };
      if (!capturedName && typeof headerValue === 'string' && headerValue.length <= 512) record.headerValues[lower] = headerValue;
    }
    return { key, decision: record.decision, headerNames: Object.keys(record.provenance) };
  }
  function body(key, { contentType = null, status = null, jsonShape = undefined, shown = null, valuesFound = [] } = {}) {
    const record = records.get(key); if (!record) return null;
    record.answerValues = Array.isArray(valuesFound) ? valuesFound.slice(0, 32) : [];
    const collect = (value, out = []) => { if (out.length >= 64 || value === null || value === undefined) return out; if (typeof value === 'string' || typeof value === 'number') out.push(String(value)); else if (Array.isArray(value)) for (const item of value) collect(item, out); else if (typeof value === 'object') for (const item of Object.values(value)) collect(item, out); return out; };
    record.answerValues = jsonShape === undefined ? record.answerValues ?? [] : collect(jsonShape);
    if (jsonShape !== undefined) {
      const markCaptured = (value, field = '') => {
        if (typeof value === 'string' && /(?:token|bearer|authorization)/iu.test(field)) rememberAnswer([value], 'answer', 'accessToken');
        else if (Array.isArray(value)) value.forEach(item => markCaptured(item, field));
        else if (value && typeof value === 'object') Object.entries(value).forEach(([name, child]) => markCaptured(child, name));
      };
      markCaptured(jsonShape);
    }
    record.body = { ...(record.body ?? {}), contentType, status, shape: jsonShape === undefined ? record.body?.shape ?? null : valueType(jsonShape), ...(jsonShape === undefined ? {} : { answerShape: jsonShape }), shown: shown === true ? true : shown === false ? false : record.body?.shown ?? null };
    record.endedAt = now();
    if (shown === true) rememberAnswer(valuesFound);
    if (record.decision === null && shown === false) { record.decision = 'answer_not_shown'; note(record.decision, key); }
    engineUrls.delete(record.url);
    return { key, decision: record.decision, status, contentType };
  }
  function shown(key, valuesFound = []) {
    const record = records.get(key); if (!record) return null;
    const text = arguments.length >= 3 && typeof arguments[2] === 'string' ? arguments[2] : null;
    const values = valuesFound.length > 0 ? valuesFound : record.answerValues ?? [];
    const useful = values.filter(value => typeof value === 'string' && value.trim().length >= 3);
    const shownValue = text === null ? null : useful.length === 0 ? (record.actSerial ? null : false) : useful.some(value => {
      const needle = `${value}`.toLowerCase().replace(/[^a-z0-9]+/gu, '');
      const hay = text.toLowerCase().replace(/[^a-z0-9]+/gu, '');
      return needle.length > 0 && hay.includes(needle);
    });
    if (record.body) record.body.shown = shownValue;
    else record.body = { contentType: null, status: null, shape: null, shown: shownValue };
    rememberAnswer(useful);
    if (shownValue === false) { record.decision = 'answer_not_shown'; note(record.decision, key); }
    else if (record.decision === 'answer_not_shown' && shownValue === true) record.decision = null;
    return { key, decision: record.decision };
  }
  function shownSince(atMs, valuesFound = [], text = null) {
    // A page's text says something only about what that page asked for. What was shown once stays shown; that a value is
    // missing is decided when the document is over (settle), not by a text that was read before the answer was drawn.
    let count = 0;
    for (const record of records.values()) {
      if (record.startedAt < atMs || record.body === null || record.documentGeneration !== documentGeneration || record.body.shown === true || typeof text !== 'string') continue;
      record.looked = true; count += 1;
      if (standsIn(valuesFound.length > 0 ? valuesFound : record.answerValues ?? [], text)) { record.body.shown = true; rememberAnswer(record.answerValues ?? []); if (record.decision === 'answer_not_shown') record.decision = null; }
    }
    return count;
  }
  const showable = values => values.filter(value => typeof value !== 'boolean' && !/^(?:true|false|null)$/iu.test(`${value}`)).map(value => `${value}`.toLowerCase().replace(/[^a-z0-9]+/gu, '')).filter(value => value.length >= 3);
  const telling = values => showable(values).filter(value => !/^\d{1,3}$/u.test(value));
  function standsIn(values, text) { const hay = text.toLowerCase().replace(/[^a-z0-9]+/gu, ''); return telling(values).some(needle => hay.includes(needle)); }
  // The records of documents that are over. Seen text without the value: not shown. No value a page could show at all (true,
  // false, a bare ok): nothing for an agent to read. Never looked at, or an answer without a telling value (an empty list, small counts): not known.
  function settle(before) {
    for (const record of records.values()) {
      if (record.decision !== null || record.body === null || record.body.shown === true || record.resourceType === 'document' || record.documentGeneration >= before) continue;
      const reason = record.answerValues !== undefined && record.body.answerShape !== undefined && !JSON.stringify(record.body.answerShape).match(/\d|"[^"]*"(?=[,\]}])/u) ? 'nothing_to_show' : record.looked === true && telling(record.answerValues ?? []).length > 0 ? 'answer_not_shown' : null;
      if (reason) { record.decision = reason; if (reason === 'answer_not_shown') record.body.shown = false; note(reason, record.key); }
    }
  }
  function finish(key) { const record = records.get(key); if (!record) return null; record.endedAt ??= now(); if (record.body === null) { records.delete(key); note('no_answer', key); return { key, decision: 'no_answer', startedAt: record.startedAt, endedAt: record.endedAt }; } return { key, decision: record.decision, startedAt: record.startedAt, endedAt: record.endedAt }; }
  function snapshot() { return [...records.values()].map(record => ({ key: record.key, method: record.method, origin: record.origin, resourceType: record.resourceType, initiator: record.initiator, startedAt: record.startedAt, headersAt: record.headersAt, endedAt: record.endedAt, decision: record.decision, provenance: record.provenance, body: record.body })); }
  function decisions() { return reasons.map(row => ({ ...row })); }
  function snapshotForMapper() {
    settle(documentGeneration + 1);
    const grouped = new Map();
    for (const record of records.values()) {
      let pathname = record.url;
      try { pathname = new URL(record.url).pathname; } catch { /* retain safe fallback */ }
      const group = grouped.get(pathname) ?? []; group.push(record); grouped.set(pathname, group);
    }
    for (const group of grouped.values()) {
      const captured = group.flatMap(record => Object.entries(record.provenance).filter(([name, source]) => source?.kind === 'captured' && /authorization|cookie|token|csrf/iu.test(name)));
      if (captured.length === 0) continue;
      for (const record of group) {
        if (record.decision !== null) continue;
        const missing = captured.some(([name]) => record.provenance[name]?.kind !== 'captured');
        if (missing) { record.decision = 'header_not_reconstructable'; note(record.decision, record.key); }
      }
    }
    return [...records.values()].map(record => { const { answerValues, ...safe } = record; return { ...safe, headers: { ...(record.headerValues ?? {}) }, provenance: { ...record.provenance }, body: record.body ? { ...record.body, ...(record.body.answerShape !== undefined ? { shape: record.body.answerShape } : {}) } : null }; });
  }
  return Object.freeze({ act, body, clear, decisions, document, enabled: enabledNow, engineProbe, finish, headers, rememberAnswer, setEnabled, shown, shownSince, snapshot, snapshotForMapper, start, generation: () => generation });
}
