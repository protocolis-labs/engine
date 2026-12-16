// Tier 3 ("CHECKED"): the agent lists conditions with its finish, and each is
// checked, by a pure function, against the evidence that same finish already
// returned — which answer values the reply says shown (in view, uncovered, a
// settled look, the page unchanged) and the line that says each of them. No
// page read, no scroll, no model. A row is an observation, never a claim that
// the task is done. What the line cannot show — a labelled field's value, a
// record's identity, the browser's own date — is listed unchecked, never guessed.

export const FINISH_CHECK_KINDS = Object.freeze(['date', 'words']);
// Agent kinds of the tier 3 vocabulary that need a labelled field or a record
// identity. Finish reads neither, so they are named and left unchecked.
export const FINISH_CHECK_UNREAD_KINDS = Object.freeze(['field', 'answers']);
export const FINISH_CHECK_MAX = 8;
export const FINISH_CHECK_EXPANDED_MAX = 12;
export const FINISH_CHECK_ROWS_MAX = 16;
export const FINISH_CHECK_LINE_BYTES = 240;
export const FINISH_CHECK_BYTES = 2400;
export const FINISH_CHECK_WHY = Object.freeze(['malformed', 'unsupported_kind', 'unsupported_want', 'unknown_id', 'no_task', 'cap', 'browser_date_unavailable', 'page_changed', 'no_look']);
export const RESOLVED_RELATIVE = /^(?:today|tonight|tomorrow|day after tomorrow|upcoming|last month|previous month|past month)$/u;
const RESOLVED_RELATIVE_WORDS = /\b(?:today|tonight|tomorrow|upcoming|(?:last|previous|past) month)\b/u;
const UNOBSERVABLE_KINDS = new Set(['act', 'location', 'sort', 'pick']);
const LINE_KINDS = new Set(['words', 'date']);
const key = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const norm = s => String(s ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
const cut = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n) : s; };
const recordName = i => cut(String(i?.name ?? i?.text ?? ''), 60);
const isFramed = i => !!i && i.framed === true && i.clipped !== true;
const plainObject = value => !!value && typeof value === 'object' && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const has = (object, name) => Object.prototype.hasOwnProperty.call(object, name);
const distinctNames = names => [...new Set(names.map(name => cut(name, 60)))].slice(0, 3);
const genericDateName = name => name == null || key(name) === 'date';
const boundedWant = want => {
  const form = typeof want === 'string' ? want : JSON.stringify(want);
  return form?.length > 80 ? cut(form, 80) : want;
};

export const relativeFinishDate = value => /\b(?:today|tonight|tomorrow|upcoming|(?:last|past|previous|this|current|next)\s+(?:\d+\s+)?(?:day|week|month|year)s?)\b/iu.test(String(value ?? ''));
export function finishISODate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(value)) return null;
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(+date) && date.toISOString().slice(0, 10) === value ? value : null;
}
// A whole-token phrase of the line's own words; false when `not`, `no` or
// `without` stands within two words before it.
export function finishContains(text, value) {
  const wanted = key(value);
  if (!wanted) return false;
  const escaped = wanted.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  const match = new RegExp(`(^|[^\\p{L}\\p{N}])(${escaped})(?=$|[^\\p{L}\\p{N}])`, 'u').exec(key(text));
  return !!match && !/\b(?:not|no|without)\s+(?:\w+\s+){0,2}$/u.test(key(text).slice(0, match.index + match[1].length));
}
// ASCII has the same token boundaries as the Unicode predicate: the first
// occurrence with no letter or digit on either side, then the same negation
// test. Found by indexOf, so a check compiles no pattern of its own.
const asciiWord = c => c >= 'a' && c <= 'z' || c >= '0' && c <= '9';
function containsWords(text, want) {
  const observed = key(text), wanted = key(want);
  if (!wanted) return false;
  if (/[^\x00-\x7f]/u.test(observed + wanted)) return finishContains(text, want);
  for (let at = observed.indexOf(wanted); at >= 0; at = observed.indexOf(wanted, at + 1)) {
    const end = at + wanted.length;
    if ((at === 0 || !asciiWord(observed[at - 1])) && (end === observed.length || !asciiWord(observed[end]))) {
      return !/\b(?:not|no|without)\s+(?:\w+\s+){0,2}$/u.test(observed.slice(0, at));
    }
  }
  return false;
}
// The one ISO day the line says; two different days name no role.
function lineDate(record) {
  const dates = [...new Set((String(record.text ?? '').match(/\b\d{4}-\d{2}-\d{2}\b/gu) ?? []).map(finishISODate).filter(Boolean))];
  return dates.length === 1 ? dates[0] : null;
}
function wordsWant(want) {
  const valid = value => typeof value === 'string' && norm(value).length >= 1 && norm(value).length <= 80;
  if (valid(want)) return norm(want);
  return Array.isArray(want) && want.length >= 1 && want.length <= 4 && want.every(valid) ? want.map(norm) : null;
}
const isoRange = want => plainObject(want) && Object.keys(want).length >= 1
  && Object.keys(want).every(k => ['min', 'max'].includes(k) && finishISODate(want[k]) !== null)
  && (!has(want, 'min') || !has(want, 'max') || want.min <= want.max);

function cutBytes(value, limit) {
  const text = String(value ?? '');
  if (Buffer.byteLength(text) <= limit) return text;
  let result = '', bytes = 0;
  for (const char of text) {
    bytes += Buffer.byteLength(char);
    if (bytes > limit) break;
    result += char;
  }
  return result;
}

// Why a registered condition cannot be checked against the lines, or null.
function taskWhy(condition) {
  if (UNOBSERVABLE_KINDS.has(condition.kind)) return 'unsupported_kind';
  if (condition.strength !== 'firm') return 'unsupported_want';
  if (!LINE_KINDS.has(condition.kind)) return 'unsupported_kind';
  if (condition.kind === 'words') return wordsWant(condition.want) === null ? 'unsupported_want' : null;
  if (condition.period || condition.dateSafety || condition.invalid || !genericDateName(condition.name)) return 'unsupported_want';
  if (relativeFinishDate(condition.words)) return RESOLVED_RELATIVE_WORDS.test(key(condition.words)) ? 'browser_date_unavailable' : 'unsupported_want';
  return finishISODate(condition.want) === null ? 'unsupported_want' : null;
}
/** Whether finish can check this registered condition on its answers' lines. */
export const finishCheckable = condition => !!condition && typeof condition === 'object' && taskWhy(condition) === null;

function validateAgentCondition(entry) {
  if (Object.keys(entry).some(k => !['kind', 'name', 'want', 'unit'].includes(k))) return { why: 'malformed' };
  if (!FINISH_CHECK_KINDS.includes(entry.kind)) return { why: 'unsupported_kind' };
  const named = has(entry, 'name'), united = has(entry, 'unit');
  if (named && (typeof entry.name !== 'string' || norm(entry.name).length < 1 || norm(entry.name).length > 40)) return { why: 'malformed' };
  if (united && (typeof entry.unit !== 'string' || entry.unit.length < 1 || entry.unit.length > 8)) return { why: 'malformed' };
  const want = entry.want;
  if (entry.kind === 'date') {
    const relative = typeof want === 'string' && RESOLVED_RELATIVE.test(key(want));
    if (finishISODate(want) === null && !relative && !isoRange(want)) return { why: 'unsupported_want' };
    // A named date (start, check-in) is a labelled field's value: not read.
    if (named && !genericDateName(entry.name)) return { why: 'unsupported_want' };
    // Relative days need the browser's own date: finish does not read it.
    if (relative) return { why: 'browser_date_unavailable' };
    return { kind: 'date', name: 'date', want };
  }
  if (named) return { why: 'malformed' };
  const words = wordsWant(want);
  return words === null ? { why: 'unsupported_want' } : { kind: 'words', want: words };
}

export function normalizeFinishConditions(requested, ledger) {
  let entries = [];
  const seenIds = new Set();
  let agentIndex = 0;
  const text = typeof ledger?.text === 'string' ? ledger.text : '';
  const unch = row => entries.push({ ...row, status: 'unchecked' });
  const wantable = want => ['string', 'number', 'boolean'].includes(typeof want)
    || want && typeof want === 'object' && !Array.isArray(want);
  const pushTask = condition => {
    if (seenIds.has(condition.id)) return;
    seenIds.add(condition.id);
    const why = taskWhy(condition);
    if (why) unch({ id: condition.id, kind: cut(condition.kind, 16), source: 'task', words: cut(condition.words, 60), why });
    else entries.push({ check: true, id: condition.id, kind: cut(condition.kind, 16), source: 'task',
      ...(condition.name != null ? { name: cut(condition.name, 40) } : {}),
      ...(wantable(condition.want) ? { want: condition.want } : {}),
      ...(condition.words != null ? { words: cut(condition.words, 60) } : {}),
      spec: condition.kind === 'words' ? { kind: 'words', want: wordsWant(condition.want) } : { kind: 'date', want: condition.want } });
  };
  for (const entry of requested) {
    if (entry === 'all') {
      if (!ledger) unch({ id: 'all', kind: '?', source: 'task', why: 'no_task' });
      else for (const condition of ledger.conditions) {
        if (condition.strength === 'firm' || condition.kind === 'date' && relativeFinishDate(condition.words)) pushTask(condition);
      }
    } else if (typeof entry === 'string' && /^c[1-9]\d?$/u.test(entry)) {
      if (!ledger) unch({ id: entry, kind: '?', source: 'task', why: 'no_task' });
      else {
        const condition = ledger.conditions.find(candidate => candidate.id === entry);
        if (!condition) unch({ id: entry, kind: '?', source: 'task', why: 'unknown_id' });
        else pushTask(condition);
      }
    } else if (plainObject(entry)) {
      const id = `a${++agentIndex}`;
      const validated = validateAgentCondition(entry);
      const named = [...FINISH_CHECK_KINDS, ...FINISH_CHECK_UNREAD_KINDS].includes(entry.kind) ? entry.kind : '?';
      if (validated.why) unch({ id, kind: named, source: 'agent', why: validated.why });
      else entries.push({ check: true, id, ...validated, source: 'agent', spec: { kind: validated.kind, want: validated.want } });
    } else unch({ id: `a${++agentIndex}`, kind: '?', source: 'agent', why: 'malformed' });
  }
  let evaluated = 0;
  entries = entries.map(entry => {
    if (!entry.check || ++evaluated <= FINISH_CHECK_EXPANDED_MAX) return entry;
    return { id: entry.id, kind: entry.kind, source: entry.source,
      ...(entry.words != null ? { words: entry.words } : {}), status: 'unchecked', why: 'cap' };
  });
  if (entries.length > FINISH_CHECK_ROWS_MAX) {
    entries.splice(FINISH_CHECK_ROWS_MAX - 1, entries.length, { id: 'more', kind: '?', source: 'task',
      status: 'unchecked', why: 'cap', actual: `${entries.length - (FINISH_CHECK_ROWS_MAX - 1)} more` });
  }
  const fromTask = entries.filter(entry => entry.source === 'task').length;
  return { entries, text, fromTask, fromAgent: entries.length - fromTask };
}

// One condition over every answer: words are present or absent on each answer's
// line (never contradicted); a date contradicts only where a shown answer's line
// says exactly one ISO day and it fails the condition.
function lineRow(base, spec, records) {
  const results = records.map(record => {
    if (!isFramed(record)) return { record, value: null };
    if (spec.kind === 'date') {
      const actual = lineDate(record);
      if (actual === null) return { record, value: null };
      const want = spec.want;
      const value = plainObject(want) ? (want.min == null || actual >= want.min) && (want.max == null || actual <= want.max) : actual === want;
      return { record, value, actual };
    }
    const wants = Array.isArray(spec.want) ? spec.want : [spec.want];
    return { record, value: wants.every(want => containsWords(record.text, want)) ? true : null };
  });
  const failed = results.filter(result => result.value === false);
  const missing = results.filter(result => result.value === null);
  const status = failed.length ? 'contradicted' : missing.length || !results.length ? 'not_shown' : 'shown';
  return { ...base, status,
    ...(status !== 'shown' ? { items: distinctNames((failed.length ? failed : missing).map(result => recordName(result.record))) } : {}),
    ...(failed.length ? { actual: cut(failed[0].actual, 60) } : {}) };
}

export function checkFinishConditions(normalized, { items = [], unknown = false, changed = false, startedAt } = {}) {
  const started = Number.isFinite(startedAt) ? startedAt : performance.now();
  const records = items.filter(item => item && typeof item === 'object');
  const framed = records.filter(isFramed);
  const rows = normalized.entries.map(entry => {
    if (!entry.check) return entry;
    const base = { id: entry.id, kind: entry.kind, source: entry.source,
      ...(entry.name != null ? { name: entry.name } : {}),
      ...(entry.want !== undefined ? { want: entry.want } : {}),
      ...(entry.words != null ? { words: entry.words } : {}) };
    if (changed) return { ...base, status: 'unchecked', why: 'page_changed' };
    if (framed.length === 0 && unknown) return { ...base, status: 'unchecked', why: 'no_look' };
    return lineRow(base, entry.spec, records);
  }).map(row => {
    const kept = {};
    for (const field of ['id', 'kind', 'source', 'status', 'name', 'want', 'words', 'items', 'actual', 'labels', 'today', 'why']) {
      if (row[field] !== undefined) kept[field] = row[field];
    }
    return kept;
  });
  const shown = rows.filter(row => row.status === 'shown').length;
  const total = rows.filter(row => row.status !== 'unchecked').length;
  const unchecked = rows.length - total;
  const line = finishCheckLine({ shown, total, unchecked, rows });
  for (const row of rows) if (row.want !== undefined) row.want = boundedWant(row.want);
  const checkMs = Math.max(0, Math.round(performance.now() - started));
  return boundFinishCheck({ shown, total, unchecked, checkMs, line, rows });
}

// One plain line, three forms (a reviewer-FIT): every checkable condition shown →
// `done: <ids> held`; a contradicted or not-shown condition → the condition
// named with the operation that applies it (`refine` for a filter/sort/date
// condition, `find` for words); what this page cannot check → `finished; <ids>
// not checkable on this page`, said once. An agent reads any of the three and
// knows whether to stop — never "unchecked"/"UNMET", which measured agents
// finishing again (13 Oct 2026).
export function finishCheckLine({ shown, total, unchecked, rows }) {
  const met = rows.filter(row => row.status === 'shown');
  const unmet = rows.filter(row => row.status === 'contradicted' || row.status === 'not_shown');
  const label = row => `${row.id} ${row.kind}${row.name && !['date', 'answers'].includes(row.kind) ? ` ${row.name}` : ''}`;
  const item = row => row.items?.[0] ?? 'the answer';
  const list = row => row.items?.length ? row.items.join(', ') : 'the answers';
  const wanted = row => row.source === 'task' ? ` (${row.words})`
    : plainObject(row.want) ? ` (outside ${row.want.min ?? '…'}..${row.want.max ?? '…'})` : ` (wanted ${row.want})`;
  const unmetPhrases = unmet.map(row => {
    if (row.status === 'contradicted') {
      return `${label(row)} — ${item(row)} shows ${row.actual}${wanted(row)}; apply it with refine`;
    }
    if (row.kind === 'date') return `${label(row)} — no single date seen with ${list(row)}; apply it with refine`;
    const want = row.source === 'task' ? row.words : Array.isArray(row.want) ? row.want.join(' ') : row.want;
    return `${label(row)} ${JSON.stringify(want)} — not seen with ${list(row)}; find it`;
  });
  let uncheckable = rows.filter(row => row.status === 'unchecked').map(row => row.id).join(' ');
  let held = met.map(row => row.id);
  let popped = false;
  const build = () => {
    const lead = unmetPhrases.length === 0 && held.length ? [`done: ${held.join(' ')} held`] : [];
    const body = [...lead, ...unmetPhrases].join('; ');
    if (body) return uncheckable ? `${body}; ${uncheckable} not checkable on this page` : body;
    if (uncheckable) return `finished; ${uncheckable} not checkable on this page`;
    // Nothing fits (one irreducibly long phrase): the counts, as before.
    return `CHECKED ${shown}/${total} shown${unchecked ? `, ${unchecked} unchecked` : ''}.`;
  };
  let line = build();
  while (Buffer.byteLength(line) > FINISH_CHECK_LINE_BYTES) {
    if (uncheckable) uncheckable = '';
    else if (unmetPhrases.length) unmetPhrases.pop();
    else if (held.length > 1) held = held.slice(0, -1);
    else break;
    popped = true;
    line = build();
  }
  return popped && (unmetPhrases.length || uncheckable || held.length) ? `${line}…` : line;
}

export function boundFinishCheck(checked) {
  checked.line = cutBytes(checked.line, FINISH_CHECK_LINE_BYTES);
  if (checked.rows.length > FINISH_CHECK_ROWS_MAX) {
    checked.rows = [...checked.rows.slice(0, FINISH_CHECK_ROWS_MAX - 1), { id: 'more', kind: '?', source: 'task',
      status: 'unchecked', why: 'cap', actual: `${checked.rows.length - (FINISH_CHECK_ROWS_MAX - 1)} more` }];
  }
  while (Buffer.byteLength(JSON.stringify(checked)) > FINISH_CHECK_BYTES) {
    const reversed = [...checked.rows].reverse();
    let changed = false;
    for (const field of ['items', 'labels', 'actual']) {
      const row = reversed.find(candidate => has(candidate, field));
      if (row) { delete row[field]; changed = true; break; }
    }
    if (changed) continue;
    for (const row of reversed) {
      const want = typeof row.want === 'string' ? row.want : JSON.stringify(row.want);
      if (want?.length > 40) { row.want = cut(want, 40); changed = true; break; }
      if (row.words?.length > 40) { row.words = cut(row.words, 40); changed = true; break; }
    }
    if (changed) continue;
    const row = reversed.find(candidate => ['name', 'want', 'words', 'today'].some(field => has(candidate, field)));
    if (row) { for (const field of ['name', 'want', 'words', 'today']) delete row[field]; }
    else {
      // An oversized line, unknown top-level fields, or irreducible row keys
      // must not turn the empty-rows fallback into a no-progress loop.
      const safe = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
      return { shown: safe(checked.shown), total: safe(checked.total), unchecked: safe(checked.unchecked),
        checkMs: safe(checked.checkMs), line: checked.line, rows: [] };
    }
  }
  return checked;
}

export function journalFinishCheck(checked) {
  const rows = Array.isArray(checked?.rows) ? checked.rows : [];
  const safe = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
  const checkMs = Math.min(60000, Math.max(0, Math.round(checked?.checkMs ?? 0)));
  const result = { requested: rows.length, fromTask: rows.filter(row => row.source === 'task').length,
    fromAgent: rows.filter(row => row.source === 'agent').length,
    shown: rows.filter(row => row.status === 'shown').length, notShown: rows.filter(row => row.status === 'not_shown').length,
    contradicted: rows.filter(row => row.status === 'contradicted').length, unchecked: rows.filter(row => row.status === 'unchecked').length, checkMs };
  return Object.fromEntries(Object.entries(result).map(([name, value]) => [name, safe(value)]));
}

/** The answers of one finish reply as records: each value the reply names, its
 * `line` when the reply says it shown, and `framed` only for a value shown on
 * a settled look of an unchanged page. Reads the reply, never the page. */
export function finishEvidenceRecords(command = {}, reply = {}, { changed = false } = {}) {
  // (As the owner's finish cuts a long answer: its first 200 characters, at a word.)
  const normal = value => {
    const whole = `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
    if (whole.length <= 200) return whole;
    const cut = whole.slice(0, 200);
    return (cut.lastIndexOf(' ') > 120 ? cut.slice(0, cut.lastIndexOf(' ')) : cut).trim();
  };
  const pageChanged = changed === true || reply.changed === true || reply.navigated === true;
  const unknown = reply.unknown === true;
  const line = typeof reply.line === 'string' ? reply.line : '';
  if (Array.isArray(command.refs) || Array.isArray(command.text)) {
    const refs = Array.isArray(command.refs);
    const shown = Array.isArray(reply.shown) ? reply.shown : [];
    // One line per shown value, in `shown` order; any other count is not attributable.
    const lines = line ? line.split('\n') : [];
    const aligned = lines.length === shown.length;
    const clipped = new Set(Array.isArray(reply.clipped) ? reply.clipped : []);
    const parts = plainObject(reply.parts) ? reply.parts : {};
    const pageForm = value => Object.keys(parts).find(part => parts[part] === value) ?? value;
    const values = refs ? [...new Set(command.refs)] : [...new Set(command.text.map(normal))];
    const items = values.map(value => {
      const name = refs ? value : pageForm(value);
      const at = shown.indexOf(name);
      const framed = at >= 0 && !unknown && !pageChanged && !clipped.has(name);
      return { name, text: framed && aligned ? lines[at] : '', framed,
        ...(clipped.has(name) ? { clipped: true } : {}), ...(refs ? { ref: value } : {}) };
    });
    return { items, unknown, changed: pageChanged };
  }
  const name = typeof reply.words === 'string' && reply.words ? reply.words
    : typeof command.text === 'string' ? normal(command.text) : '';
  if (!name) return { items: [], unknown: true, changed: pageChanged };
  const framed = reply.shown === true && !unknown && !pageChanged && reply.refLost !== true;
  return { items: [{ name, text: framed ? line : '', framed, ...(typeof command.ref === 'string' ? { ref: command.ref } : {}) }],
    unknown, changed: pageChanged };
}

/** The whole check for one finish reply; checkMs covers every step here. */
export function checkFinish(requested, ledger, command, reply, { changed = false } = {}) {
  const startedAt = performance.now();
  const normalized = normalizeFinishConditions(requested, ledger);
  return checkFinishConditions(normalized, { ...finishEvidenceRecords(command, reply, { changed }), startedAt });
}

/** One check of synthetic words, once, so that compiling this code and its
 * patterns happens when the owner starts, never inside an agent's first finish. */
export function warmFinishCheck() {
  const task = { text: '', conditions: [{ id: 'c1', kind: 'words', name: 'words', want: 'alpha', words: 'alpha', strength: 'firm' },
    { id: 'c2', kind: 'date', name: 'date', want: '2024-01-01', words: '2024-01-01', strength: 'firm' },
    { id: 'c3', kind: 'date', name: 'date', want: '2024-01-01', words: 'today', strength: 'firm' }] };
  const command = { op: 'finish', text: ['Alpha one', 'Beta two'] };
  const reply = { ok: true, found: true, shown: ['Alpha one', 'Beta two'], line: 'Alpha one · alpha · 2024-01-01\nBeta two · not alpha · é 2024-01-02' };
  checkFinish(['all', 'c9', null, { kind: 'words', want: ['alpha', 'é'] }, { kind: 'date', want: { min: '2024-01-01', max: '2024-12-31' } },
    { kind: 'date', want: 'today' }, { kind: 'field', name: 'x', want: 1 }], task, command, reply);
  checkFinish(['all'], task, { op: 'finish', text: 'Alpha one' }, { ok: true, found: true, shown: true, line: 'Alpha one 2024-01-01' });
}
