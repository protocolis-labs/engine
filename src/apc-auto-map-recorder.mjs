// Session-local browser request recorder for automatic read mapping. It keeps
// request identity and bounded metadata in memory only. Callers supply Playwright
// request/response events; no body, cookie or header value is returned.
import { createHmac, randomUUID } from 'node:crypto';

const READS = new Set(['GET', 'HEAD']);
const REPEAT_SPAN_MS = 1_000;
const MAX = 48;
const MAX_JSON_BYTES = 262_144;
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
  const typed = []; // { value, digest, name, serial }: each value an act typed, by its keyed digest; a name joins a form field by it
  const formKey = randomUUID();
  const records = new Map();
  let formAtPress = null;
  // The values the pressed form held in fields no act typed or chose (a select left at its first option): they are
  // inputs of the task all the same, so the confirmation line names them as inputs too. Custody-only, like `values`.
  let pressValues = [];
  // The acts of the press at hand: a line confirms a press by the values typed since the press before it (a second
  // task's page still shows the first task's values in its table; those are not this press's words).
  let previousPressSerial = 0, pressSerial = 0;
  // The record a pressed form acts on (a row among rows): its value stays here, in custody, from the press; the rows
  // carry its digest and where it sat. Found when the page's line is read: a value that stands in the page's text or
  // came from an earlier answer (`?created=B1`), in the form's address or in a hidden field that is not a secret.
  let recordCustody = null, pressAt = 0;
  const SAFE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u; // a name of ours: an input
  const SECRET_FIELD = /pass(word)?|token|cookie|authorization|csrf|secret|credential|otp|bearer|key|private/iu;
  const pathSegments = value => { try { return new URL(value).pathname.split('/').filter(Boolean); } catch { return []; } };
  const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  const standsAlone = (value, text) => new RegExp(`(^|[^\\p{L}\\p{N}_-])${escapeRegExp(value)}(?=$|[^\\p{L}\\p{N}_-])`, 'u').test(text);
  // An answer that came before this press named it (`?created=B1`): never this press's own answer.
  const earlierAnswer = value => [...records.values()].some(record => record.startedAt < pressAt && [record.url, record.body?.location].some(raw => { if (typeof raw !== 'string') return false; try { return [...new URL(raw).searchParams.values()].includes(value); } catch { return false; } }));
  function findRecord(text) {
    const custody = recordCustody;
    if (!custody || custody.found || typeof text !== 'string') return;
    const pressed = new Set(`${custody.pressed ?? ''}`.toLowerCase().split(/[^a-z0-9]+/u).filter(Boolean));
    const actionPath = pathSegments(custody.action), pagePath = pathSegments(custody.address);
    const candidates = [
      ...actionPath.flatMap((segment, index) => !segment || pagePath.includes(segment) || pressed.has(decodeURIComponent(segment).toLowerCase()) ? [] : [{ value: decodeURIComponent(segment), source: 'address', segment: index }]),
      ...custody.hidden.map(field => ({ value: field.value, source: 'hidden', field: field.name })),
    ];
    const hits = candidates.filter(candidate => candidate.value.length <= 128 && (standsAlone(candidate.value, text) || earlierAnswer(candidate.value)));
    if (hits.length === 0) return;
    const distinct = [...new Set(hits.map(hit => hit.value))];
    const head = actionPath[0] ?? '';
    const name = SAFE.test(head) && /^[a-z]+s$/u.test(head) ? head.slice(0, -1) : 'record'; // bookings -> booking; a word of the site's own
    custody.found = distinct.length === 1 ? { ...hits[0], name, pageSegment: pagePath.findIndex(segment => decodeURIComponent(segment) === hits[0].value) } : { ambiguous: true, name, count: distinct.length };
    custody.form.record = { name, ...(custody.found.ambiguous ? { ambiguous: true } : { digest: digestValue(custody.found.value), source: custody.found.source, ...(Number.isInteger(custody.found.segment) ? { segment: custody.found.segment } : {}), ...(custody.found.pageSegment >= 0 ? { pageSegment: custody.found.pageSegment } : {}), ...(custody.found.field ? { field: custody.found.field } : {}) }) };
  }
  const reasons = [];
  const allowedOrigins = new Set(origins.map(ownOrigin).filter(Boolean));
  const note = (reason, key) => { reasons.push({ key, reason }); if (reasons.length > MAX) reasons.shift(); };
  const enabledNow = () => active;
  function clear() { records.clear(); lastReads.clear(); pollSignatures.clear(); engineUrls.clear(); values.clear(); typed.length = 0; pressValues = []; signInBoxes.length = 0; previousPressSerial = 0; pressSerial = 0; recordCustody = null; reasons.length = 0; generation += 1; lastAct = null; actSerial = 0; documentGeneration = 0; }
  function engineProbe(url) { if (typeof url === 'string') engineUrls.add(url.split('#')[0]); }
  // A box the broker filled for the sign-in: which vault field it carries and its selector. Held until the sign-in's form
  // is seen at its press; never a value.
  const signInBoxes = [];
  function signInBox({ field = null, selector = null } = {}) { if (typeof field !== 'string' || typeof selector !== 'string' || !selector) return null; signInBoxes.push({ field, selector: selector.slice(0, 1_024) }); if (signInBoxes.length > 8) signInBoxes.shift(); return true; }
  function document() { documentGeneration += 1; settle(documentGeneration); lastReads.clear(); if (lastAct?.kind === 'send') lastAct = null; }
  function setEnabled(value) { const next = value === true; if (active !== next) clear(); active = next; return active; }
  function act({ kind = 'act', inputs = [] } = {}) {
    if (!active) return null;
    lastAct = { at: now(), kind, inputs: inputs.length, inputsList: inputs, serial: ++actSerial, documentGeneration };
    for (const input of inputs) if (input && input.value !== undefined) {
      values.set(String(input.value), { kind: input.kind === 'captured' ? 'captured' : 'input', name: input.name ?? null, at: lastAct.at, ...(kind === 'signIn' ? { signIn: true } : {}) });
      if (kind !== 'signIn') { typed.push({ value: String(input.value), digest: createHmac('sha256', formKey).update(`${input.value ?? ''}`).digest('hex'), name: input.name ?? null, serial: lastAct.serial }); if (typed.length > MAX) typed.shift(); }
    }
    return lastAct.at;
  }
  function rememberAnswer(valuesFound = [], source = 'answer', name = null) {
    if (!active) return;
    for (const value of valuesFound) if (value !== undefined && value !== null && `${value}`.length <= 512) values.set(String(value), { kind: 'captured', source, at: now(), ...(name ? { name } : {}) });
  }
  const digestValue = value => createHmac('sha256', formKey).update(`${value ?? ''}`).digest('hex');
  // A sign-in form (a password field in it) is not part of a task: its fields and their digests are not kept, and the
  // values typed into it stop being inputs (they are the sign-in's, not the task's).
  function formAtPressSeen(form) {
    if (!active || !form || typeof form !== 'object' || typeof form.address !== 'string') return false;
    const rawFields = Array.isArray(form.fields) ? form.fields.filter(field => field && typeof field.name === 'string' && typeof field.kind === 'string' && typeof field.value === 'string') : [];
    // After a sign-in's act, a press on a form without a password box is the sign-in's own next step, not a task's; the
    // sign-in form itself (a password box in it) is seen, as a sign-in.
    if (lastAct?.kind === 'signIn' && !rawFields.some(field => field.kind === 'password')) return false;
    const fields = rawFields.map(field => ({ name: field.name, kind: field.kind, digest: digestValue(field.value) }));
    pressValues = [];
    const previousPress = previousPressSerial;
    previousPressSerial = pressSerial;
    pressSerial = actSerial;
    const signIn = fields.some(field => field.kind === 'password');
    if (signIn) {
      const digests = new Set(fields.map(field => field.digest));
      for (const [value] of values) if (digests.has(digestValue(value))) values.delete(value);
      for (let index = typed.length - 1; index >= 0; index -= 1) if (digests.has(typed[index].digest)) typed.splice(index, 1);
      // The form's fields stay in memory with their keyed digests (the POST is classified by them); the record keeps
      // names and kinds only (start() below), and no snapshot holds a digest of the sign-in.
      formAtPress = { address: form.address.split('#')[0], method: `${form.method ?? 'GET'}`.toUpperCase(), action: typeof form.action === 'string' ? form.action.split('#')[0] : null, pressed: typeof form.pressed === 'string' ? form.pressed.slice(0, 64) : null, signIn: true, fields,
        signInBoxes: Array.isArray(form.signInBoxes) ? form.signInBoxes.filter(box => box && typeof box.field === 'string' && typeof box.name === 'string').slice(0, 8) : [] };
      recordCustody = null;
      return true;
    }
    // Names: the act knows the label, the form the field. Joined by the keyed digest of the value: one name for a
    // field, or `ambiguous` where two acts typed one value under two names (a case of its own: not ready).
    for (const field of fields) {
      if (field.kind === 'hidden') continue;
      const matches = typed.filter(item => item.digest === field.digest);
      const names = [...new Set(matches.map(item => item.name))];
      if (names.length === 1) { field.label = names[0]; field.input = field.name; for (const item of matches) item.input = field.name; }
      else if (names.length > 1) { field.input = field.name; field.ambiguous = true; for (const item of matches) item.input = field.name; }
    }
    formAtPress = { address: form.address.split('#')[0], method: `${form.method ?? 'GET'}`.toUpperCase(), action: typeof form.action === 'string' ? form.action.split('#')[0] : null, pressed: typeof form.pressed === 'string' ? form.pressed.slice(0, 64) : null, fields, ...(Number.isInteger(form.twins) ? { twins: form.twins } : {}) };
    pressAt = now();
    recordCustody = { form: formAtPress, pressed: formAtPress.pressed, address: formAtPress.address, action: formAtPress.action, hidden: rawFields.filter(field => field.kind === 'hidden' && field.value && !SECRET_FIELD.test(field.name)).map(field => ({ name: field.name, value: field.value })), found: null };
    for (const field of rawFields) {
      if (['hidden', 'password'].includes(field.kind) || field.value.length === 0 || field.value.includes('\u001f')) continue;
      if (typed.some(item => item.serial > previousPress && item.digest === digestValue(field.value))) continue;
      if (typed.some(item => item.digest === digestValue(field.value))) continue;
      pressValues.push({ value: field.value, input: formAtPress.fields.find(item => item.name === field.name)?.input ?? field.name });
    }
    return true;
  }
  function start({ method, url, resourceType = 'other', initiator = null, bodyMeta = null, actionSerial = null, redirectedFrom = null } = {}) {
    const key = randomUUID();
    const at = now();
    const origin = ownOrigin(url);
    const verb = `${method ?? ''}`.toUpperCase();
    const recordUrl = typeof url === 'string' ? url.split('#')[0] : null;
    const bodyNames = new Set(Array.isArray(bodyMeta?.fields) ? bodyMeta.fields.map(field => field?.name).filter(Boolean) : []);
    const hiddenNames = formAtPress?.fields.filter(field => field.kind === 'hidden').map(field => field.name) ?? [];
    const bodyMatchesForm = Array.isArray(bodyMeta?.fields) && bodyMeta.fields.every(field => formAtPress?.fields.some(formField => formField.name === field.name && formField.digest === field.digest));
    const attachForm = formAtPress && ((recordUrl === formAtPress.action && verb === formAtPress.method) || (!READS.has(verb) && hiddenNames.length > 0 && hiddenNames.every(name => bodyNames.has(name)) && bodyMatchesForm));
    const attachedForm = attachForm ? formAtPress : null;
    const sentFields = Array.isArray(bodyMeta?.fields) ? bodyMeta.fields.map(field => {
      const matched = attachedForm?.fields.find(formField => formField.name === field.name && formField.digest === field.digest);
      // A select's option or a ticked box is a choice the person made: an input like a typed value.
      return { name: field.name, type: field.type, ...(matched ? { source: matched.kind === 'hidden' ? 'hidden_form' : ['visible', 'select', 'checkbox'].includes(matched.kind) ? 'typed_or_chosen' : matched.kind } : { source: 'unknown' }), ...(matched?.input ? { input: matched.input } : {}), ...(matched?.label ? { label: matched.label } : {}), ...(matched?.ambiguous ? { ambiguous: true } : {}) };
    }) : null;
    const safeBodyMeta = bodyMeta ? { ...bodyMeta, ...(sentFields ? { fields: sentFields } : {}) } : bodyMeta;
    const record = { key, method: verb, url: recordUrl, origin, resourceType, initiator, startedAt: at, headersAt: null, endedAt: null, body: null, decision: null, provenance: {}, ...(typeof redirectedFrom === 'string' ? { redirectedFrom: redirectedFrom.split('#')[0] } : {}), ...(attachedForm ? { form: attachedForm } : {}), ...(safeBodyMeta ? { bodyMeta: safeBodyMeta } : {}), ...(Number.isInteger(actionSerial) ? { actionSerial } : {}), inputHints: Object.fromEntries((lastAct?.inputsList ?? []).filter(item => item?.name && item?.value !== undefined).map(item => [item.name, item.value])), documentGeneration, actSerial: lastAct?.serial ?? actSerial };
    if (attachForm) formAtPress = null;
    // A sign-in's rows (its own act, or its form) are marked, never drafted from as a task. What they keep of the form is
    // names and kinds only (never a digest, never a value), and which boxes the broker filled for the sign-in: enough to
    // learn the sign-in itself, step by step.
    if (lastAct?.kind === 'signIn' || attachedForm?.signIn === true) { record.signIn = true; if (record.form) record.form = { ...record.form, fields: (record.form.fields ?? []).map(field => ({ name: field.name, kind: field.kind })), ...(attachedForm?.signInBoxes?.length ? { signInBoxes: attachedForm.signInBoxes } : {}) }; if (attachedForm?.signIn === true) record.signInForm = true; }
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
      if (typeof headerValue === 'string' && headerValue.length <= 512) {
        record.headerRaw ??= {}; record.headerRaw[lower] = headerValue;
        if (!capturedName) record.headerValues[lower] = headerValue;
      }
    }
    return { key, decision: record.decision, headerNames: Object.keys(record.provenance) };
  }
  function body(key, { contentType = null, status = null, jsonShape = undefined, rawText = undefined, shown = null, valuesFound = [], location = null } = {}) {
    const record = records.get(key); if (!record) return null;
    record.answerValues = Array.isArray(valuesFound) ? valuesFound.slice(0, 32) : [];
    const collect = (value, out = []) => { if (out.length >= 64 || value === null || value === undefined) return out; if (typeof value === 'string' || typeof value === 'number') out.push(String(value)); else if (Array.isArray(value)) for (const item of value) collect(item, out); else if (typeof value === 'object') for (const item of Object.values(value)) collect(item, out); return out; };
    const parsedAtArrival = jsonShape === undefined && typeof rawText === 'string' && Buffer.byteLength(rawText, 'utf8') <= MAX_JSON_BYTES
      && /(?:application\/(?:[\w.+-]+\+)?json|text\/json)/iu.test(contentType ?? '');
    if (parsedAtArrival) { try { record.parsedBody = JSON.parse(rawText); } catch { /* malformed answers remain unknown */ } }
    const bodyShape = jsonShape === undefined ? undefined : jsonShape;
    record.answerValues = bodyShape === undefined ? (record.parsedBody !== undefined ? collect(record.parsedBody) : record.answerValues ?? []) : collect(bodyShape);
    if (bodyShape !== undefined || record.parsedBody !== undefined) {
      const markCaptured = (value, field = '') => {
        if (typeof value === 'string' && /(?:token|bearer|authorization)/iu.test(field)) rememberAnswer([value], 'answer', 'accessToken');
        else if (Array.isArray(value)) value.forEach(item => markCaptured(item, field));
        else if (value && typeof value === 'object') Object.entries(value).forEach(([name, child]) => markCaptured(child, name));
      };
      markCaptured(bodyShape ?? record.parsedBody);
    }
    record.body = { ...(record.body ?? {}), contentType, status, ...(location ? { location: String(location).split('#')[0] } : {}), shape: bodyShape === undefined ? record.body?.shape ?? null : valueType(bodyShape), ...(bodyShape === undefined ? {} : { answerShape: bodyShape }), shown: shown === true ? true : shown === false ? false : record.body?.shown ?? null };
    // The first body callback is the browser response event. A deferred close-time parse must never replace that
    // arrival timestamp: later request provenance is judged against when the answer arrived, not when the page closed.
    record.endedAt ??= now();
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
  // The one line of a page that says what the task did: the line with the most typed values in it, each replaced by its
  // input's name (the form's field where the form named it, else the act's label). Only the part around the typed values
  // stays: before the first and after the last, word by word, while the words are plain (no digit, no bracket, no
  // capital after the first): a reference, a date, an amount is the site's own value and may not be in the text.
  const PLAIN_WORD = /^[\p{Ll}]+[.:,;!]?$/u;
  function templateLine(text) {
    const record = recordCustody?.found && !recordCustody.found.ambiguous ? [{ value: recordCustody.found.value, input: recordCustody.found.name }] : [];
    const inputs = [...typed.filter(item => item.name && item.value.length > 0 && item.serial > previousPressSerial), ...pressValues, ...record];
    const earlier = typed.filter(item => item.name && item.value.length > 0 && item.serial <= previousPressSerial);
    let best = null;
    for (const raw of text.split(/\r?\n/u)) {
      const line = raw.trim();
      if (!line) continue;
      const here = inputs.filter(item => line.includes(item.value));
      if (here.length === 0) continue;
      // At equal worth (the inputs of this press it names) a line that restates earlier presses' values is history
      // (a table row), not this press's confirmation.
      const old = earlier.filter(item => line.includes(item.value)).length;
      // A notice is a sentence about the inputs, a table row bare values: at a tie, the line with more plain words
      // around them. (The comparison is on the line before templating: a value is never a plain word.)
      const plain = line.split(/\s+/u).filter(word => !inputs.some(item => word.includes(item.value)) && /^[\p{L}]+[.:,;!]?$/u.test(word)).length;
      if (best && (here.length < best.here.length || (here.length === best.here.length && (old > best.old || (old === best.old && plain <= best.plain))))) continue;
      best = { line, here, old, plain };
    }
    if (!best) return null;
    let templated = best.line;
    for (const item of [...best.here].sort((a, b) => b.value.length - a.value.length)) templated = templated.split(item.value).join(`{{input.${item.input ?? item.name}}}`);
    const words = templated.split(' ');
    const first = words.findIndex(word => word.includes('{{input.')), last = words.findLastIndex(word => word.includes('{{input.'));
    let start = 0, end = words.length;
    for (let index = first - 1; index >= 0; index -= 1) { if (!/^[\p{L}]+[.:,;!]?$/u.test(words[index])) { start = index + 1; break; } }
    for (let index = last + 1; index < words.length; index += 1) { if (!PLAIN_WORD.test(words[index])) { end = index; break; } }
    return { text: words.slice(start, end).join(' '), dropped: [...words.slice(0, start), ...words.slice(end)].filter(Boolean) };
  }
  // One function sets both: the line and the evidence of which inputs it names are one fact, on the same rows (the
  // sending row among them: the commit is found from the chain that led to the line).
  function confirmationText(text, atMs = 0) {
    if (typeof text !== 'string' || !active) return 0;
    findRecord(text);
    const line = templateLine(text);
    if (line === null) return 0;
    let count = 0;
    for (const record of records.values()) {
      // Only this press's rows (those started under its act): a later press's line never rewrites an earlier task's.
      if (record.startedAt < atMs || !record.body || record.signIn || (pressSerial > 0 && record.actSerial !== pressSerial)) continue;
      record.body.confirmationText = line.text.slice(0, 512);
      if (line.dropped.length > 0) record.body.confirmationDropped = line.dropped.slice(0, 8);
      record.body.taskEvidence = [...new Set([...line.text.matchAll(/\{\{input\.([^}]+)\}\}/gu)].map(match => match[1]))].map(name => ({ name }));
      count += 1;
    }
    return count;
  }
  function taskEvidence(text, atMs = 0) {
    if (typeof text !== 'string' || !active) return 0;
    let count = 0;
    for (const record of records.values()) {
      if (record.startedAt < atMs || record.body === null || record.signIn) continue;
      const names = [...new Set(typed.filter(item => item.name && text.includes(item.value)).map(item => item.input ?? item.name))];
      if (names.length) { record.body.taskEvidence = names.map(name => ({ name })); count += 1; }
    }
    return count;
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
  function snapshot() { return [...records.values()].map(record => ({ key: record.key, method: record.method, url: record.url, origin: record.origin, resourceType: record.resourceType, initiator: record.initiator, ...(record.redirectedFrom ? { redirectedFrom: record.redirectedFrom } : {}), startedAt: record.startedAt, headersAt: record.headersAt, endedAt: record.endedAt, decision: record.decision, provenance: record.provenance, ...(record.form ? { form: record.form } : {}), ...(record.bodyMeta ? { bodyMeta: record.bodyMeta } : {}), ...(Number.isInteger(record.actionSerial ?? record.actSerial) ? { actionSerial: record.actionSerial ?? record.actSerial } : {}), body: record.body })); }
  function decisions() { return reasons.map(row => ({ ...row })); }
  function snapshotForMapper() {
    settle(documentGeneration + 1);
    // Header callbacks can happen before a response body callback. Resolve captured header sources at close, in event
    // order, so a token in an earlier JSON answer is available to the next request even when the browser closed the
    // page before the mapper took its snapshot. Values remain private in headerRaw and are never returned.
    for (const record of records.values()) if (record.body?.answerShape === undefined && record.parsedBody !== undefined) record.body.answerShape = record.parsedBody;
    const answerEvents = [...records.values()].filter(record => record.body?.answerShape !== undefined).sort((a, b) => (a.endedAt ?? Infinity) - (b.endedAt ?? Infinity));
    for (const record of [...records.values()].sort((a, b) => a.startedAt - b.startedAt)) {
      for (const [name, raw] of Object.entries(record.headerRaw ?? {})) {
        const token = raw.match(/^Bearer\s+(.+)$/iu)?.[1] ?? raw;
        const source = answerEvents.find(answer => (answer.endedAt ?? Infinity) <= record.startedAt && JSON.stringify(answer.body.answerShape).includes(token));
        if (source) { record.provenance[name] = { kind: 'captured', name: 'accessToken' }; delete record.headerValues?.[name]; }
      }
    }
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
    return [...records.values()].map(record => { const { answerValues, headerRaw, parsedBody, ...safe } = record; return { ...safe, url: record.url, headers: { ...(record.headerValues ?? {}) }, provenance: { ...record.provenance }, body: record.body ? { ...record.body, ...(record.body.answerShape !== undefined ? { shape: record.body.answerShape } : {}) } : null }; });
  }
  // A task's rows: every row the page exchanged, sending ones included (the read mapper's filter is its own and stays).
  // Sign-in rows and engine rows are left out. Names only: the values stay in this object.
  function snapshotForTask() {
    settle(documentGeneration + 1);
    for (const record of records.values()) if (record.body?.answerShape === undefined && record.parsedBody !== undefined) record.body.answerShape = record.parsedBody;
    return [...records.values()].filter(record => record.signIn !== true).sort((a, b) => a.startedAt - b.startedAt).map(record => ({
      key: record.key, method: record.method, url: record.url, origin: record.origin, resourceType: record.resourceType, initiator: record.initiator,
      startedAt: record.startedAt, endedAt: record.endedAt, decision: record.decision, documentGeneration: record.documentGeneration,
      ...(Number.isInteger(record.actionSerial ?? record.actSerial) ? { actionSerial: record.actionSerial ?? record.actSerial } : {}),
      ...(record.redirectedFrom ? { redirectedFrom: record.redirectedFrom } : {}),
      ...(record.form ? { form: { address: record.form.address, method: record.form.method, action: record.form.action, ...(typeof record.form.pressed === 'string' ? { pressed: record.form.pressed } : {}), ...(Number.isInteger(record.form.twins) ? { twins: record.form.twins } : {}), ...(record.form.record ? { record: { ...record.form.record } } : {}), ...(record.form.signIn ? { signIn: true } : {}), fields: (record.form.fields ?? []).map(field => ({ name: field.name, kind: field.kind, ...(field.input ? { input: field.input } : {}), ...(field.label ? { label: field.label } : {}), ...(field.ambiguous ? { ambiguous: true } : {}) })) } } : {}),
      ...(record.bodyMeta ? { bodyMeta: { ...record.bodyMeta } } : {}),
      body: record.body ? { status: record.body.status ?? null, ...(record.body.location ? { location: record.body.location } : {}), shown: record.body.shown ?? null, ...(record.body.confirmationText ? { confirmationText: record.body.confirmationText } : {}), ...(record.body.confirmationDropped ? { confirmationDropped: record.body.confirmationDropped } : {}), ...(record.body.taskEvidence ? { taskEvidence: record.body.taskEvidence } : {}) } : null,
    }));
  }
  // What a map needs to keep a session, from the sign-in's own rows and nothing of its fields: the sign-in page's
  // address (where the person is sent to sign in) and the first page the browser landed on afterwards (the read that
  // tells a live session from none). Both are facts of the trace; neither says what the site answers without a session.
  function signInFacts() {
    let address = null, pageStatus = 200;
    for (const record of records.values()) if (record.signIn && record.form?.address && record.form.signIn) address ??= record.form.address;
    const page = [...records.values()].find(record => record.signIn === true && READS.has(record.method) && address && record.url === address.split('#')[0]);
    if (page?.body?.status) pageStatus = page.body.status;
    const landing = [...records.values()].filter(record => record.signIn === true && READS.has(record.method) && record.body?.status === 200 && record.resourceType === 'document' && (!address || record.url !== address.split('#')[0])).sort((a, b) => a.startedAt - b.startedAt)[0];
    // The sign-in's own POST, with the form that was pressed: which sent field is the user name and which the password,
    // by the boxes the broker filled (a vault field and a box, never a value). Whole only when the form has exactly one
    // password field and the POST carries the hidden fields and the login's two, nothing else.
    // Several sign-in POSTs (a name on one page, a code on the next): not one whole sign-in, so none is taken.
    const posts = [...records.values()].filter(record => record.signIn === true && record.signInForm === true && !READS.has(record.method) && record.form?.action && Array.isArray(record.bodyMeta?.fields));
    let post = null;
    if (posts.length === 1 && address) {
      const [sent] = posts, form = sent.form, sentFields = sent.bodyMeta.fields;
      const passwordFields = (form.fields ?? []).filter(field => field.kind === 'password');
      // The login's two, by the boxes the broker filled for the vault's fields: the password is the vault's only when the
      // box it filled is the form's one password field; a password box the vault did not fill is not learned.
      const boxNamed = vaultField => (form.signInBoxes ?? []).filter(box => box.field.toLowerCase() === vaultField).map(box => box.name)[0] ?? null;
      const userName = boxNamed('username'), passwordName = boxNamed('password');
      const fields = sentFields.map(field => ({ name: field.name, source: field.source, ...(field.source === 'password' && field.name === passwordName ? { login: 'password' } : field.source !== 'hidden_form' && userName === field.name ? { login: 'username' } : {}) }));
      const whole = passwordFields.length === 1 && passwordName === passwordFields[0].name && fields.filter(field => field.login === 'password').length === 1 && fields.filter(field => field.login === 'username').length === 1 && fields.every(field => ['hidden_form', 'password'].includes(field.source) || field.login === 'username');
      post = { method: sent.method, url: sent.form.action, address: form.address, pressed: typeof form.pressed === 'string' ? form.pressed : null, status: sent.body.status ?? null, fields, whole };
    }
    return { address, pageStatus, ...(landing ? { landing: { url: landing.url, status: landing.body.status, ...(typeof landing.body.contentType === 'string' && /html/iu.test(landing.body.contentType) ? { contentType: 'html' } : {}) } } : {}), ...(post ? { post } : {}) };
  }
  return Object.freeze({ act, body, clear, confirmationText, decisions, document, enabled: enabledNow, engineProbe, finish, formAtPressSeen, digestValue, headers, rememberAnswer, setEnabled, shown, shownSince, signInBox, signInBoxes: () => signInBoxes.slice(), signInFacts, snapshotForTask, taskEvidence, snapshot, snapshotForMapper, start, generation: () => generation });
}
