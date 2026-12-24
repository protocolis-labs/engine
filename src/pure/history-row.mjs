// The history record's row: what a row may hold, how rows are chained, and how a chain is checked.
//
// Nothing here reads a clock, a disk or a page. A row is built only from the members named below: whatever else a
// caller passes never reaches it. Text that came from a page or from a caller (a control's name, a field's name, a
// path, a label) is kept only after the caller's scrub has run over it, after this module's own check of its shape,
// and up to a fixed length. Where the scrub is missing or fails, that text is not kept at all.
import { createHash } from 'node:crypto';
import { canonicalJson } from '../canonical-json.mjs';

export const HISTORY_SCHEMA = 'apc-history.v1';
export const HISTORY_PHASES = Object.freeze(['started', 'ended', 'single']);
// What came of an act, in the engine's own words (never a fresh guess):
//   confirmed  the page was seen to answer it          done     carried out, nothing was there to confirm it
//   unclear    carried out, the outcome is not known   failed   not carried out, or seen to fail
//   refused    the engine or a person said no          held     the engine did not send it again
export const HISTORY_RESULTS = Object.freeze(['confirmed', 'done', 'unclear', 'failed', 'refused', 'held']);
export const HISTORY_ANSWERS = Object.freeze(['yes', 'no', 'no_answer']);
export const HISTORY_APPROVALS = Object.freeze(['card', 'credential']);
// Why, where a result needs a why. A closed list: a reader shows a word it does not know as it stands.
export const HISTORY_REASONS = Object.freeze([
  'repeat_of_unconfirmed_purchase', 'repeat_of_unconfirmed_write', 'no_confirmation_seen', 'not_verified',
  'page_refused', 'not_found', 'not_reached', 'timed_out', 'challenge', 'sign_in_failed',
  'approval_needed', 'approval_refused', 'approval_no_answer', 'nobody_present',
  'card_not_allowed', 'credential_not_allowed', 'outside_scope', 'not_allowed',
  'session_closed', 'idle', 'cancelled', 'engine_error',
]);
// What an act was seen to change. A closed list too.
export const HISTORY_CHANGES = Object.freeze([
  'address', 'page', 'dialog', 'content', 'control', 'field', 'tab', 'file', 'signed_in', 'signed_out', 'setting',
]);
export const HISTORY_NAME_MAX = 120;
export const HISTORY_FIELD_MAX = 60;
export const HISTORY_FIELDS_MAX = 20;
export const HISTORY_LABEL_MAX = 80;
export const HISTORY_PATH_MAX = 200;
export const HISTORY_FILE_NAME = /^\d{4}-\d{2}-\d{2}-[A-Za-z0-9._-]{1,80}\.jsonl$/u;
// The one file that is not a session's: what was removed by age, so that a removed file is not taken for a missing one.
export const HISTORY_REMOVED_FILE = 'removed.jsonl';

export class HistoryRowError extends Error {
  constructor(code, message) { super(message); this.name = 'HistoryRowError'; this.code = code; }
}
const refuse = (code, message) => { throw new HistoryRowError(code, message); };

const HEX64 = /^[0-9a-f]{64}$/u;
const ACTION = /^[A-Za-z][A-Za-z0-9.]{0,39}$/u;
const SESSION_ID = /^[A-Za-z0-9._-]{1,80}$/u;
const ACT_ID = /^a[0-9]{1,9}$/u;
const TASK_ID = /^t[0-9]{1,6}$/u;
const SETTING = /^[a-z][A-Za-z0-9.]{0,63}$/u;
const DAY = /^\d{4}-\d{2}-\d{2}$/u;
const HIDDEN = '#';

const luhn = digits => {
  let sum = 0;
  for (let i = digits.length - 1, double = false; i >= 0; i -= 1, double = !double) {
    let n = digits.charCodeAt(i) - 48;
    if (double) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
  }
  return sum % 10 === 0;
};
// A run of letters and digits long enough to be a key, a token or a hash rather than a word.
const tokenPiece = piece => (piece.length >= 20 && /[0-9]/u.test(piece) && /[A-Za-z]/u.test(piece)) || /^[0-9a-f]{16,}$/iu.test(piece);
const tokenRun = run => {
  if (/^eyJ[A-Za-z0-9_-]{8,}/u.test(run)) return true;
  if (run.split(/[-_.+/=]/u).some(tokenPiece)) return true;
  const bare = run.replace(/[-_.+/=]/gu, '');
  return bare.length >= 20 && /[0-9]/u.test(bare) && /[a-z]/u.test(bare) && /[A-Z]/u.test(bare);
};
const calendarDay = run => { const m = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(run); return m !== null && m[2] >= '01' && m[2] <= '12' && m[3] >= '01' && m[3] <= '31'; };

// This module's own look at a piece of text, whatever the caller's scrub did. Hidden (replaced by `#`): digits, six or
// more in all, written together or in groups with single spaces or dashes between them (a code, a card, an account, a
// telephone number; a calendar day is left); and anything shaped like a key, a token or a hash.
export function hideHistoryShapes(text) {
  return text
    .replace(/[0-9](?:[ -]?[0-9]){5,}/gu, run => (calendarDay(run) ? run : HIDDEN))
    .replace(/[A-Za-z0-9_+/=-]+(?:\.[A-Za-z0-9_+/=-]+)*/gu, run => (run.length >= 16 && tokenRun(run) ? HIDDEN : run));
}

const wellFormed = text => (typeof text.toWellFormed === 'function' ? text.toWellFormed() : text.replace(/[\ud800-\udfff]/gu, '�'));
const cut = (text, max) => { const points = Array.from(text); return points.length <= max ? text : `${points.slice(0, max - 1).join('')}…`; };

// One piece of text for a row, or null: scrubbed by the caller, looked at here, made one line, cut to `max`.
export function historyText(text, max, scrub) {
  if (typeof text !== 'string' || typeof scrub !== 'function') return null;
  let out;
  try { out = scrub(text); } catch { return null; }
  if (typeof out !== 'string') return null;
  // eslint-disable-next-line no-control-regex
  out = hideHistoryShapes(wellFormed(out)).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/gu, ' ').replace(/\s+/gu, ' ').trim();
  return out ? cut(out, max) : null;
}

// An address as a row keeps it: the origin, and the path without query or fragment. A part of the path that the
// caller's scrub changes, or that is shaped like a number or a token someone could use, is replaced by `*`. Without a
// scrub the path is not kept. Anything but http and https keeps its scheme alone.
export function historyAddress(address, scrub) {
  let url;
  try { url = new URL(address); } catch { return { site: null, path: null }; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { site: url.protocol, path: null };
  if (typeof scrub !== 'function') return { site: url.origin, path: null };
  const parts = url.pathname.split('/').slice(1);
  const kept = [];
  for (const part of parts) {
    let plain = part;
    try { plain = decodeURIComponent(part); } catch { /* kept as written */ }
    let scrubbed;
    try { scrubbed = scrub(plain); } catch { return { site: url.origin, path: null }; }
    if (typeof scrubbed !== 'string') return { site: url.origin, path: null };
    const secretShape = scrubbed !== plain || hideHistoryShapes(plain) !== plain || plain.includes('@')
      || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(plain) || Array.from(plain).length > 64;
    kept.push(secretShape ? '*' : part);
  }
  return { site: url.origin, path: cut(`/${kept.join('/')}`, HISTORY_PATH_MAX) };
}

const sha256 = text => createHash('sha256').update(text, 'utf8').digest('hex');
// The hash a row carries: SHA-256 over the canonical JSON of the row without its `hash`.
export function historyRowHash(row) {
  const { hash: _, ...rest } = row;
  return sha256(canonicalJson(rest));
}

const isoTime = value => {
  const at = typeof value === 'number' ? new Date(value) : new Date(String(value));
  if (Number.isNaN(at.getTime())) refuse('history_time', 'a row needs the time it was made');
  return at.toISOString();
};
const word = (value, list, what) => (value === null || value === undefined ? null
  : list.includes(value) ? value : refuse('history_word', `${what} is not one of the record's words`));

/**
 * One row, hashed and linked to the one before it.
 *
 * input: { at, session: {id, label}|null, agent: {name, model}|null, act, phase, action, address, name, fields, write,
 *          result, reason, changed, approval: {kind, answer}|null, task }
 *   and, by action: history.opened { after: {file, hash}|null } · history.gap { missed, since }
 *                   history.removed { before, files } · setting.changed { setting, value }
 * link:  { seq, prev, scrub }: the row's place in its file, the hash of the row before it (null for the first), and
 *        the caller's scrub for text (a function from text to text; text is dropped without it).
 */
export function makeHistoryRow(input, { seq, prev, scrub } = {}) {
  if (!input || typeof input !== 'object') refuse('history_input', 'a row is made from an object');
  if (!Number.isSafeInteger(seq) || seq < 0) refuse('history_seq', 'a row needs its place in the file');
  if (prev !== null && !(typeof prev === 'string' && HEX64.test(prev))) refuse('history_prev', 'a row needs the hash of the row before it');
  if ((seq === 0) !== (prev === null)) refuse('history_prev', 'only the first row has no row before it');
  const action = typeof input.action === 'string' && ACTION.test(input.action) ? input.action : refuse('history_action', 'a row needs its action');
  if ((seq === 0) !== (action === 'history.opened')) refuse('history_first', 'a file begins with history.opened, once');
  const phase = HISTORY_PHASES.includes(input.phase) ? input.phase : refuse('history_phase', 'a row is started, ended or single');
  const act = input.act === null || input.act === undefined ? null
    : typeof input.act === 'string' && ACT_ID.test(input.act) ? input.act : refuse('history_act', 'an act is named a1, a2, …');
  if (phase !== 'single' && act === null) refuse('history_act', 'a started or ended row names its act');
  if (phase !== 'single' && input.write !== true) refuse('history_write', 'only a write has a started and an ended row');
  const result = word(input.result, HISTORY_RESULTS, 'the result');
  if (phase === 'started' && result !== null) refuse('history_result', 'a started row has no result yet');
  if (phase === 'ended' && result === null) refuse('history_result', 'an ended row says what came of it');
  let session = null;
  if (input.session !== null && input.session !== undefined) {
    const id = typeof input.session.id === 'string' && SESSION_ID.test(input.session.id) ? input.session.id : refuse('history_session', 'a row names its session');
    session = { id, label: historyText(input.session.label, HISTORY_LABEL_MAX, scrub) };
  }
  let agent = null;
  if (input.agent && typeof input.agent === 'object') {
    const name = historyText(input.agent.name, 64, scrub), model = historyText(input.agent.model, 64, scrub);
    if (name !== null || model !== null) agent = { name, model };
  }
  const { site, path } = typeof input.address === 'string' ? historyAddress(input.address, scrub) : { site: null, path: null };
  const fields = [];
  if (Array.isArray(input.fields)) {
    for (const field of input.fields.slice(0, HISTORY_FIELDS_MAX)) {
      const kept = historyText(field, HISTORY_FIELD_MAX, scrub);
      if (kept !== null && !fields.includes(kept)) fields.push(kept);
    }
  }
  const changed = [];
  if (Array.isArray(input.changed)) for (const item of input.changed) { const kept = word(item, HISTORY_CHANGES, 'a change'); if (kept !== null && !changed.includes(kept)) changed.push(kept); }
  let approval = null;
  if (input.approval !== null && input.approval !== undefined) {
    approval = { kind: word(input.approval.kind, HISTORY_APPROVALS, 'the approval') ?? refuse('history_word', 'an approval says what it was for'),
      by: 'person', answer: word(input.approval.answer, HISTORY_ANSWERS, 'the answer') ?? refuse('history_word', 'an approval says what was answered') };
  }
  const task = input.task === null || input.task === undefined ? null
    : typeof input.task === 'string' && TASK_ID.test(input.task) ? input.task : refuse('history_task', 'a task is named t1, t2, …');
  const row = {
    schema: HISTORY_SCHEMA, seq, at: isoTime(input.at), session, agent, act, phase, action, site, path,
    name: historyText(input.name, HISTORY_NAME_MAX, scrub), fields, write: input.write === true,
    result, reason: word(input.reason, HISTORY_REASONS, 'the reason'), changed, approval, task,
  };
  if (action === 'history.opened') {
    const after = input.after;
    if (after === null || after === undefined) row.after = null;
    else if (typeof after.file === 'string' && HISTORY_FILE_NAME.test(after.file) && typeof after.hash === 'string' && HEX64.test(after.hash)) row.after = { file: after.file, hash: after.hash };
    else refuse('history_after', 'the last file seen is named with its last hash');
  } else if (action === 'history.gap') {
    row.missed = Number.isSafeInteger(input.missed) && input.missed > 0 ? input.missed : refuse('history_gap', 'a gap says how many rows were not saved');
    row.since = input.since === null || input.since === undefined ? null : isoTime(input.since);
  } else if (action === 'history.removed') {
    row.before = typeof input.before === 'string' && DAY.test(input.before) ? input.before : refuse('history_removed', 'a removal says before which day');
    row.files = Number.isSafeInteger(input.files) && input.files >= 0 ? input.files : refuse('history_removed', 'a removal says how many files');
  } else if (action === 'setting.changed') {
    row.setting = typeof input.setting === 'string' && SETTING.test(input.setting) ? input.setting : refuse('history_setting', 'a changed setting is named');
    row.value = typeof input.value === 'boolean' || Number.isFinite(input.value) ? input.value : null;
  }
  row.prev = prev;
  row.hash = historyRowHash(row);
  return Object.freeze(row);
}

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// Whether rows, in the order of their file, are the chain that was written: each row's hash is its own, each names
// the row before it, and they are numbered from 0 with history.opened first. { state: 'whole' } or
// { state: 'edited', at, why } with the first row that does not fit ('schema', 'hash', 'order', 'link', 'first',
// 'after_close').
export function checkHistoryRows(rows) {
  let prev = null;
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index];
    const bad = why => ({ state: 'edited', at: index, why });
    if (!plain(row) || row.schema !== HISTORY_SCHEMA || typeof row.hash !== 'string') return bad('schema');
    let hash;
    try { hash = historyRowHash(row); } catch { return bad('schema'); }
    if (hash !== row.hash) return bad('hash');
    if (row.seq !== index) return bad('order');
    if (row.prev !== prev) return bad('link');
    if ((index === 0) !== (row.action === 'history.opened')) return bad('first');
    // A session's close is its file's last row: a row after it was put there by something else.
    if (index > 0 && rows[index - 1].action === 'session.closed') return bad('after_close');
    prev = row.hash;
  }
  return { state: 'whole', at: null, why: null };
}

const parsedRow = line => { try { const row = JSON.parse(line); return plain(row) ? row : null; } catch { return null; } };
// A file's text as rows and a state: 'whole'; 'edited', with the first line that does not fit; or 'unfinished':
// every full row fits, and the text ends in a row that was cut off while it was being written, or holds no row yet.
// `rows` are the rows that fit, up to the first that does not.
export function readHistoryText(text) {
  const lines = String(text).split('\n');
  const tail = lines.pop(); // what follows the last line end: nothing, for a file that ends on a full row
  const rows = [];
  let unreadable = -1;
  for (let index = 0; index < lines.length && unreadable < 0; index += 1) {
    const row = parsedRow(lines[index]);
    if (row === null) unreadable = index; else rows.push(row);
  }
  let cutOff = false;
  if (unreadable < 0 && tail !== '') {
    const row = parsedRow(tail);
    if (row === null) cutOff = true; else rows.push(row);
  }
  const checked = checkHistoryRows(rows);
  if (checked.state !== 'whole') return { rows: rows.slice(0, checked.at), ...checked };
  if (unreadable >= 0) return { rows, state: 'edited', at: unreadable, why: 'unreadable' };
  if (cutOff || rows.length === 0) return { rows, state: 'unfinished', at: rows.length, why: cutOff ? 'cut_off' : 'empty' };
  return { rows, ...checked };
}

// The rows of one file as a reader shows them: a write's `started` and `ended` rows are one entry (the ended row,
// with `started: { at, seq }`); a `started` row whose end was never written stays as it is, with `result: null`: an
// action with no known result. File order is kept.
export function joinHistoryRows(rows) {
  const out = [], open = new Map();
  for (const row of rows) {
    if (row.phase === 'started') { open.set(row.act, out.length); out.push({ ...row }); continue; }
    if (row.phase === 'ended' && open.has(row.act)) {
      const at = open.get(row.act), started = out[at];
      open.delete(row.act);
      out[at] = null;
      out.push({ ...row, started: { at: started.at, seq: started.seq } });
      continue;
    }
    out.push({ ...row });
  }
  return out.filter(Boolean);
}
