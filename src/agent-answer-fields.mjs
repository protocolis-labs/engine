import { tableAnswerRows, tableAnswerLabels } from './answer-table-headings.mjs';
import { ANSWERS_ASK_MAX, ANSWERS_MAX } from './pure/finish-answers.mjs';
import { STOPWORDS } from './pure/ui-vocabulary.mjs';
import { containsTaskValue } from './task-value-match.mjs';
import { ownerTextNormal } from './pure/finish-push.mjs';
import { requestsRoutePlan } from './route-plan-answer.mjs'; // ROWCONTEXT
import { answerReview } from './pure/answer-review.mjs';

const scalar = value => typeof value === 'string' || typeof value === 'boolean' || Number.isFinite(value) ? String(value).trim() : '';
const list = value => Array.isArray(value) ? value : [];
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const norm = ownerTextNormal;
const label = value => norm(value).toLowerCase();
const MAX_CHARS = 512_000;
const fieldLine = fields => fields.map(({ name, value }) => `${name}: ${value}`).join(' | ');
const words = text => ' ' + (label(text).match(/[\p{L}\p{N}]+/gu) ?? []).join(' ') + ' ';

// A bare item name can supply its requested columns only if every occurrence gives
// the same answer. A repeated name with a different or missing cell is ambiguous.
function contextualRow(records, value, ask) {
  let result;
  for (const record of records) {
    const fields = [...record.values()].filter(Boolean);
    const identifiers = fields.filter(field => norm(field.value) === norm(value));
    if (!identifiers.length) continue;
    if (identifiers.length !== 1) return null;
    const requested = fields.filter(field => {
      const header = words(field.name);
      return field !== identifiers[0] && header.trim() && (ask.includes(header) || ask.includes(header.trimEnd() + 's '));
    });
    if (!requested.length) return null;
    const line = fieldLine([...identifiers, ...requested]);
    if (result && result !== line) return null;
    result = line;
  }
  return result;
}

// Keep only words the page reader returned. Rendered tool messages also contain the caller's
// search terms, refused finishes, task instructions and ready commands. None is a page source.
const isPageReply = reply => reply?.ok === true && reply.shown !== false && !reply.walled && reply.from !== 'data';
function pageBlock(op, reply, local) {
  if (!isPageReply(reply)) return null;
  const lines = new Map(), rows = [];
  let chars = 0;
  const add = value => {
    const word = scalar(value);
    if (!word || word.length > 3200 || chars + word.length > MAX_CHARS) return false;
    chars += word.length;
    lines.set(norm(word), word);
    return true;
  };
  const row = pairs => {
    const fields = new Map();
    for (const [name, value] of pairs) {
      if (typeof name !== 'string' || !name.trim() || name.length > ANSWERS_ASK_MAX || !add(value)) continue;
      const key = label(name);
      chars += name.length;
      fields.set(key, fields.has(key) ? null : { name, value: scalar(value) });
    }
    if (fields.size) rows.push(fields);
  };
  const addLine = line => {
    if (!add(line) || typeof line !== 'string') return;
    const pair = /^([^:\r\n]{1,160}):\s+(.+)$/u.exec(line);
    if (pair) row([[pair[1].trim(), pair[2]]]);
  };
  if (op === 'read' && typeof reply.text === 'string') {
    for (const line of reply.text.split('\n')) addLine(line);
  } else if (op === 'find') {
    for (const hit of list(reply.hits)) {
      for (const line of [...list(hit?.before), hit?.line, ...list(hit?.after)]) addLine(line);
    }
  } else if (op === 'extract') {
    for (const cells of list(reply.rows)) if (Array.isArray(cells)) row(list(reply.columns).map((name, i) => [name, cells[i]]));
    const visible = new Set(['title', 'price', 'date', 'label', 'text', ...list(reply.partsNamed)]);
    for (const item of list(reply.items)) if (object(item)) row(Object.entries(item).filter(([key]) => visible.has(key)));
  }
  const tableRows = op === 'extract' && local ? tableAnswerRows(reply, MAX_CHARS - chars) : null;
  return chars || tableRows ? { lines, rows, chars: chars + (tableRows?.chars ?? 0), tableRows } : null;
}

// ROWCONTEXT: a reading that only reads. One of the five reading ops, with none but the arguments that choose WHAT is read
// (listed here; never one that turns pages, answers a page dialog or asks a wait: pages, pageTurn, dialog, a replay's readiness
// wait, or any argument this list does not know), a follow-up that only reads by the same list, and a reply that waited for
// nothing. Anything else may have changed the page, or waited for it to change, and counts as a wait: the rows read before it
// stay where .28 shows them (the verifier on e00e6ff8c: a scroll whose follow-up waits; round 3d of the third attack: an
// extract that turns pages, a read that answers a dialog, a follow-up with a readiness wait of its own).
const PLAIN = Object.freeze({ read: ['limit', 'show', 'within', 'from', 'scope', 'end'], describe: ['links', 'query', 'full', 'within'],
  find: ['text', 'around', 'show', 'within'], scroll: ['to', 'times', 'target', 'then'],
  extract: ['what', 'near', 'fields', 'sort', 'limit', 'links', 'from', 'where', 'offset', 'budget', 'keys', 'like', 'show', 'has', 'count'] });
const PLAIN_VIEWS = ['read', 'describe', 'find', 'extract'];
const plainKeys = (given, ...lists) => Object.keys(given).every(key => lists.some(list => list.includes(key)));
const plainFollow = follow => {
  if (follow === undefined || follow === null || follow === true || follow === false) return true;
  if (typeof follow === 'string') return PLAIN_VIEWS.includes(follow); // (its arguments stand beside it: judged with the command's)
  if (!object(follow)) return false;
  if (typeof follow.op === 'string') return PLAIN_VIEWS.includes(follow.op) && plainKeys(follow, ['op'], PLAIN[follow.op]);
  // (Of the keyed forms only {find: words} is known to only read, as the engine's own classifier of state-changing ops holds:
  // src/pure/agent-state-ops.mjs.)
  return typeof follow.find === 'string' && plainKeys(follow, ['find'], PLAIN.find);
};
// (A readiness note says the op waited for the page; one that says it waited 0 ms is the note every describe carries. A find or
// an extract that waited for the page's own data calls and looked again says so as `waitedMs` on the reply itself: round 3e.)
const waited = part => part?.waitedMs > 0 || [part?.readiness, part?.model?.readiness].some(note => object(note) && note.waitedMs !== 0);
const plainReading = (op, command, reply) => {
  if (!Object.hasOwn(PLAIN, op)) return false;
  if (command !== undefined && command !== null) {
    if (!object(command) || object(command.replay) && command.replay.readiness !== undefined) return false;
    const beside = typeof command.then === 'string' && PLAIN_VIEWS.includes(command.then) ? PLAIN[command.then] : [];
    if (!plainKeys(command, ['op', 'id', 'lease', 'expect', 'replay'], PLAIN[op], beside) || !plainFollow(command.then)) return false;
  }
  return !waited(reply) && !(reply?.view && (!object(reply.view) || ![...PLAIN_VIEWS, 'text'].includes(reply.view.op) || waited(reply.view)));
};
export function createAnswerEvidence() {
  const blocks = [];
  let chars = 0;
  let lastAddress;
  // ROWCONTEXT: how many times the page may have changed (the test below that drops a table reading: a move, a frame
  // or popup, any op that is not a reading) or met more than a plain reading (plainReading above). A reading notes the count it
  // was taken at; one from a frame or a popup, none.
  let turn = 0;
  const observe = (op, reply, local) => {
    const block = pageBlock(op, reply, local);
    if (!block) return;
    block.turn = local ? turn : -1;
    block.named = local && op === 'extract' && reply.ownTableHeadings === true && !reply.hidden && !reply.cellsCut
      && !reply.pages && !reply.offset && !reply.truncated && !reply.fieldsMissing && !reply.fieldsEmpty && reply.complete !== false
      && Array.isArray(reply.rows) && !reply.items && reply.rows.length === block.rows.length && reply.rows.length <= 200
      && reply.rows.every(row => row.length === reply.columns?.length) && (!reply.count || reply.count === reply.rows.length)
      && block.rows.every(row => row.size === reply.columns?.length && [...row.values()].every(Boolean));
    while (blocks.length && chars + block.chars > MAX_CHARS) chars -= blocks.shift().chars;
    blocks.push(block);
    chars += block.chars;
  };
  return {
    observe(op, reply, command) {
      const address = reply?.page?.url ?? reply?.model?.url ?? reply?.url;
      const moved = typeof address === 'string' && address !== lastAddress;
      if (typeof address === 'string') lastAddress = address;
      const local = !command?.frame && !command?.popup && !reply?.frame && !reply?.frameHint && !reply?.popup;
      if (moved || !local || !['read', 'describe', 'find', 'extract', 'scroll', 'waitFor', 'settle'].includes(op)) {
        for (const block of blocks) block.tableRows = null;
        turn += 1; // ROWCONTEXT
      } else if (!plainReading(op, command, reply)) turn += 1; // ROWCONTEXT: more than a plain reading (a wait, a page turn, a dialog answered)
      observe(op, reply, local);
      if (isPageReply(reply) && reply.view) observe(reply.view.op, reply.view, local);
    },
    review(task, answer, checked) {
      return answerReview(task, answer, blocks.filter(block => block.turn === turn), checked);
    },
    // A plain answer naming a single row would otherwise skip the presenter
    // entirely. Only use the current complete table's own requested columns.
    // Never join two reads, or infer a field from nearby page words.
    supplement(task, answer) {
      if (typeof task !== 'string' || typeof answer !== 'string' || answer.length > 200 || !/\p{L}/u.test(answer)
        || /[\r\n]/u.test(answer) || /\b(?:not|except|without|exclude|only|omit|ignore)\b/iu.test(task)
        || !/\b(?:give|report|provide|include|show|list|return|tell|what)\b/iu.test(task)) return null;
      const block = blocks.at(-1);
      if (!block?.named || block.turn !== turn) return null;
      const sameName = row => norm(row.values().next().value?.value) === norm(answer);
      const rows = block.rows.filter(sameName);
      if (rows.length !== 1 || blocks.some(other => other !== block && other.turn === turn
        && other.rows.some(row => row.size > 1 && sameName(row)))) return null;
      const requested = words(task);
      const fields = [...rows[0].values()].slice(1).filter(({ name }) => requested.includes(words(name)));
      if (!fields.length || fields.length > ANSWERS_MAX || fields.some(({ name }) => !/^[\p{L} ]{2,40}$/u.test(name))) return null;
      // A placeholder is a limitation, not a measurement. Never put an
      // unrelated cell or arbitrary prose after a bare model-selected name.
      const measured = fields.map(({ name, value }) => ({ name, value: /^(?:[-–—]|n\/a|not shown|not listed)$/iu.test(value)
        ? 'not shown' : /^[\p{Sc}\d][\d.,:/ %–-]{0,32}(?:[\p{L}★]{1,16})?$/u.test(value) ? value : null }));
      return measured.some(field => !field.value) ? null : fieldLine(measured);
    },
    capture(command, reply, previous) {
      const account = previous ? previous.account : command.answers;
      if (account == null && !blocks.some(block => block.tableRows)) return null;
      const located = new Set(previous?.located);
      const offered = new Set(previous?.offered);
      if (reply?.ok === true && reply.found === true && !reply.unknown && !reply.changed && !reply.bounded) {
        const shown = reply.shown === true ? (reply.words ?? command.text) : reply.shown;
        for (const value of typeof shown === 'string' ? [shown] : list(shown)) {
          if (typeof value === 'string') located.add(norm(value));
        }
        // The owner can append an unchecked tail to the items it offers for the next screen.
        for (const value of typeof reply.rest === 'string' ? [reply.rest] : list(reply.rest)) {
          if (typeof value === 'string') offered.add(norm(value));
        }
      }
      return { account, blocks: blocks.slice(), located, offered, continued: !!previous, turn }; // (ROWCONTEXT: turn)
    },
  };
}

// Use the complete field name at word boundaries. A heading can also give the
// reporting period after the field name (e.g. "Peak today").
const reportingPeriod = /\b(?:today|yesterday|tomorrow|(?:this|last|next) (?:week|month|quarter|year))\b/u;
function namesField(request, name) {
  const heading = words(name).trim();
  if (!heading || heading.split(' ').every(word => STOPWORDS.includes(word))) return false;
  const mentioned = field => request.includes(` ${field} `) || request.includes(` ${field}s `);
  if (mentioned(heading)) return true;
  const period = heading.match(reportingPeriod);
  return period && period.index > 0 && heading.endsWith(period[0]) && !reportingPeriod.test(request)
    && mentioned(heading.slice(0, period.index).trimEnd());
}

function labelledValue(records, value, request) {
  const key = norm(value);
  let presentation;
  for (const row of records) {
    const fields = [...row.values()];
    if (fields.length > 1 && fields.every(Boolean) && norm(fields.map(f => f.value).join(' ')) === key) {
      if (fields.some(field => namesField(request, field.name))) {
        const line = fields.map(field => namesField(request, field.name) ? `${field.name}: ${field.value}` : field.value).join(' | ');
        if (presentation && presentation !== line) return null;
        presentation = line;
      }
    }
    for (const field of fields) {
      if (!field || norm(field.value) !== key || !namesField(request, field.name) || label(value).startsWith(label(field.name) + ':')) continue;
      const line = `${field.name}: ${value}`;
      if (presentation && presentation !== line) return null;
      presentation = line;
    }
  }
  return presentation;
}

// The answer keeps every selected occurrence in its original order. Source labels may
// accompany these values. Additional read evidence is separate from the finish verdict.
function answerFields(task, selected, verified, evidence) { // (ROWCONTEXT: the sealed presenter, its body unchanged)
  if (!evidence || !Array.isArray(selected) || !selected.length) return null;
  const { account, blocks, located, offered, continued } = evidence;
  const entries = Array.isArray(account) ? account : object(account)
    ? Object.hasOwn(account, 'ask') ? [account] : Object.entries(account).map(([ask, value]) => ({ ask, value })) : [];
  const usable = entries.length > 0 && entries.length <= ANSWERS_MAX && entries.every(entry =>
    typeof entry?.ask === 'string' && entry.ask.trim() && entry.ask.length <= ANSWERS_ASK_MAX && !/[\r\n]/u.test(entry.ask));
  const tableLabels = verified && !continued ? tableAnswerLabels(blocks, selected) : [];
  if (!usable) {
    const answer = selected.map((value, i) => tableLabels[i] || value);
    return answer.some((value, i) => value !== selected[i]) ? { answer, details: [] } : null;
  }
  const records = blocks.flatMap(block => block.rows);
  const cited = new Set(selected.map(norm));
  const readLine = value => {
    const key = norm(value);
    for (const block of blocks) if (block.lines.has(key)) return block.lines.get(key);
    for (const block of blocks) for (const line of block.lines.values()) {
      if (label(line).includes(label(value)) && containsTaskValue(line, value)) return line;
    }
    return null;
  };
  const details = new Set(), referenced = new Set();
  for (const { ask, value } of entries) {
    const values = Array.isArray(value) ? value : [value];
    if (values.length > 60) continue;
    for (const item of values) {
      if (object(item)) {
        const pairs = Object.entries(item);
        if (!pairs.length || pairs.length > 20 || !pairs.every(([, v]) => scalar(v))) continue;
        const row = records.find(record => pairs.every(([name, v]) => norm(record.get(label(name))?.value ?? '') === norm(v)));
        if (!row) continue;
        const fields = pairs.map(([name]) => row.get(label(name)));
        for (const field of fields) referenced.add(norm(field.value));
        referenced.add(norm([...row.values()].map(f => f?.value).join(' ')));
        if (fields.length > 1) details.add(fieldLine(fields));
      } else if (scalar(item)) {
        referenced.add(norm(item));
        const context = label(task).includes(label(ask)) && contextualRow(records, item, words(ask));
        if (context) details.add(context);
        else if (!cited.has(norm(item))) {
          const line = readLine(item);
          if (line) details.add(line);
        }
      }
    }
  }
  // Do not attach a different account's evidence to a kept list or a partial
  // proposal. Its cited words still go back to the caller.
  if ([...cited].some(key => !referenced.has(key))) details.clear();
  const multiPart = selected.length > 1 && entries.length > 1;
  const hasIndependentQuote = !verified && multiPart && selected.some(value => readLine(value) !== null);
  const request = [task, ...entries.map(entry => entry.ask)].map(words).join('\n');
  const answer = selected.map((value, i) => {
    const fullRow = tableLabels[i];
    if (fullRow !== undefined) return fullRow ?? value;
    const labelled = referenced.has(norm(value)) && labelledValue(records, value, request);
    if (labelled) {
      if (continued && multiPart && !verified) return `Page field (attribution unconfirmed): ${labelled}`;
      return labelled;
    }
    if (verified || !multiPart) return value;
    const line = readLine(value), key = norm(value);
    // A word match within a page or across accepted screens does not identify the subject.
    if (continued && line) return `Page quote (attribution unconfirmed): “${value}”`;
    if (!line && located.has(key) && (continued || hasIndependentQuote)) return `Page wording (attribution unconfirmed): “${value}”`;
    if (!line && !located.has(key) && offered.has(key)) return `Unconfirmed value: “${value}”`;
    return value;
  });
  for (const line of answer) details.delete(line);
  if (!details.size && answer.every((value, i) => value === selected[i])) return null;
  return { answer, details: [...details] };
}

// ROWCONTEXT (4 Dec 2026, the agent's own rows). A verified list of one column's cells lost each
// row's own context in `answer` (ESPN--22: six transaction texts, no date), though the finish
// account had named every row as an object and the sealed presenter printed those rows beside the
// answer, in `details`. Two attacks showed the engine cannot pair a value with a row itself: the
// run's evidence is cut, evicted and re-shaped, so a value's source is never certain. The only
// certain pairing is the one the agent states. So, and only so: where every selected value has
// its row named by an account object the sealed presenter confirmed and printed, those printed
// lines become the answer lines, in the finish's own order, and leave the details. Nothing else
// moves: no table is matched here, no cell the agent did not name is shown, no line is new.
// Silent (the reply as sealed) for anything else: one value, an unverified or continued finish,
// a route-plan task, a value given without a row or with a row the page evidence does not hold,
// and (the third attack) wherever the agent's rows do not say one plain thing about a value:
//   - its rows hold it under two headings ("Wins: 3" beside "Losses: 3"), or, for a value selected
//     once, stand under two asks (a row the account set aside under another ask is no answer line);
//   - the page may have changed since the row was read, by the sealed standard for a table
//     reading: any op that is not a reading, a move to another address, a frame or a popup (a
//     board read before a refresh, an earlier page, an advertisement's frame); or the run
//     did more than plainly read after reading it (a wait as an op or as a reading's follow-up, a
//     readiness wait, an extract that turns pages, a dialog answered, an argument not known to
//     only read: rounds 3c and 3d of the third attack, the verifier on e00e6ff8c); or
//     the run's latest reading of that value under its heading does not hold the row;
//   - a value selected several times is written two ways, or has not exactly one row each;
//   - a cell or heading holds a bar, a colon or an unseen character in any written form, or a
//     heading imitates a line of this reply.
const ROWS_MAX = 60;
// (Bars and colons in the forms a page can write them. No such list is complete: the reply's `answer` is one array of
// strings, so a cell can imitate a field inside its own line and nothing more.)
const BARS = '|\\u00A6\\u01C0\\u01C1\\u04C0\\u04CF\\u05C0\\u0964\\u0965\\u2016\\u2223\\u2225\\u23D0\\u2502\\u2503\\u2758\\u2759\\u275A\\uFE31\\uFE32\\uFFE8';
const COLONS = ':\\u02D0\\u02F8\\u0589\\u05C3\\u0703\\u0704\\u16EC\\u1803\\u1804\\u205A\\u205D\\u2236\\uA4FD\\uA789';
const UNSAYABLE = new RegExp(`[${BARS}\\p{C}\\p{Default_Ignorable_Code_Point}\\u2028\\u2029\\u2800]`, 'u');
const COLON = new RegExp(`[${COLONS}]`, 'u'), COLON_SPACE = new RegExp(`[${COLONS}]\\s`, 'u');
const ENGINE_WORDS = /\b(?:unconfirmed|verified|attribution|basis|page (?:details?|quote|field|wording|row))\b/iu;
const ENGINE_FORMS = /\battribution\s+un|\bunconfirmed value\b/iu;
const written = text => `${text}`.normalize('NFKC');
function ownRows(task, selected, verified, evidence, base) {
  if (verified !== true || !base || !evidence || evidence.continued || !Array.isArray(selected)
    || selected.length < 2 || selected.length > ROWS_MAX || base.answer.length !== selected.length || requestsRoutePlan(task)) return null;
  const keys = selected.map(norm), picked = new Set(keys);
  if (keys.some(key => !key)) return null;
  const times = new Map(), spelt = new Map();
  for (const [i, key] of keys.entries()) {
    // (A value selected several times is written one way: two spellings of it have an order of their own.)
    if (spelt.has(key) && spelt.get(key) !== selected[i]) return null;
    spelt.set(key, selected[i]);
    times.set(key, (times.get(key) ?? 0) + 1);
  }
  const { account, blocks, turn } = evidence;
  const entries = Array.isArray(account) ? account : object(account)
    ? Object.hasOwn(account, 'ask') ? [account] : Object.entries(account).map(([ask, value]) => ({ ask, value })) : [];
  if (!entries.length || entries.length > ANSWERS_MAX) return null;
  // The account first, by itself: every object, and for each selected value the one heading and the one ask its rows stand under.
  const objects = [], stands = new Map();
  for (const [ask, entry] of entries.entries()) {
    const items = Array.isArray(entry?.value) ? entry.value : [entry?.value];
    if (items.length > 60) return null;
    for (const item of items) {
      if (!object(item)) { if (picked.has(norm(scalar(item)))) return null; continue; }
      const pairs = Object.entries(item);
      if (!pairs.length || pairs.length > 20 || !pairs.every(([, value]) => scalar(value))) return null;
      const mine = pairs.filter(([, value]) => picked.has(norm(scalar(value))));
      const cells = pairs.map(([name, value]) => [label(name), norm(value)]);
      if (!mine.length) { objects.push({ pairs, cells }); continue; }
      if (mine.length !== 1 || pairs.length < 2 || new Set(pairs.map(([name]) => label(name))).size !== pairs.length) return null;
      const key = norm(scalar(mine[0][1])), heading = label(mine[0][0]), stand = stands.get(key);
      if (stand && (stand.heading !== heading || stand.ask !== ask && times.get(key) === 1)) return null;
      if (!stand) stands.set(key, { heading, ask });
      objects.push({ pairs, cells, key, cell: [heading, norm(mine[0][1])] });
    }
  }
  if (keys.some(key => !stands.has(key))) return null;
  // One pass over the run's records, kept only where an object asks (by heading, then by value): each object's first
  // record is the record the sealed presenter found for it (the same test, the same order), looked for among the
  // records of its cell that fewest hold.
  const wanted = new Map(), index = new Map();
  for (const { cells } of objects) for (const [heading, value] of cells) wanted.set(heading, (wanted.get(heading) ?? new Set()).add(value));
  for (const [at, block] of blocks.entries()) {
    for (const record of block.rows) {
      for (const [heading, field] of record) {
        const values = field ? wanted.get(heading) : undefined;
        if (!values) continue;
        const value = norm(field.value);
        if (!values.has(value)) continue;
        const under = index.get(heading) ?? new Map(), held = under.get(value);
        if (held) held.push({ at, record }); else under.set(value, [{ at, record }]);
        index.set(heading, under);
      }
    }
  }
  const readOf = ([heading, value]) => index.get(heading)?.get(value) ?? [];
  const printed = new Set(base.details), rows = new Map();
  for (const { pairs, cells, key, cell } of objects) {
    // Confirmed exactly as the sealed presenter confirms it: one evidence record holds every named cell. ALL OR NOTHING
    // (the routing seat's ruling, 16:55Z 4 Dec): one object of the account that the evidence does not hold, whichever
    // value it is about, and the reply stays as sealed.
    const holds = ({ record }) => pairs.every(([name, value]) => norm(record.get(label(name))?.value ?? '') === norm(value));
    const hit = cells.map(readOf).reduce((least, list) => (list.length < least.length ? list : least)).find(holds);
    if (!hit) return null;
    if (key === undefined) continue;
    // The run's latest reading of this value, under this heading, holds the row, and nothing may have changed the page since.
    const read = readOf(cell), latest = read.at(-1)?.at;
    if (latest === undefined || blocks[latest].turn !== turn || hit.at !== latest && !read.some(one => one.at === latest && holds(one))) return null;
    const fields = pairs.map(([name]) => hit.record.get(label(name)));
    const held = fields.filter(field => picked.has(norm(field.value)));
    if (held.length !== 1 || norm(held[0].value) !== key) return null;
    if (fields.some(field => { const name = written(field.name), value = written(field.value);
      return UNSAYABLE.test(name) || UNSAYABLE.test(value) || COLON.test(name) || ENGINE_WORDS.test(name) || ENGINE_FORMS.test(value)
        || field !== held[0] && COLON_SPACE.test(value); })) return null;
    const line = fieldLine(fields);
    if (!printed.has(line)) return null;
    // (One page row is one answer line: an object that names a row a second time, in another order or with more of
    // its cells, leaves its line where the sealed reply printed it.)
    const own = rows.get(key) ?? { name: held[0].name, lines: [], records: [] };
    if (!own.records.includes(hit.record)) { own.records.push(hit.record); own.lines.push(line); }
    rows.set(key, own);
  }
  const used = new Map(), answer = [];
  for (const [i, key] of keys.entries()) {
    const own = rows.get(key);
    if (!own) return null;
    // The sealed line is the value itself, bare or under the one heading its rows hold it under.
    if (base.answer[i] !== selected[i] && label(base.answer[i]) !== label(`${own.name}: ${selected[i]}`)) return null;
    if (times.get(key) === 1) { answer.push(...own.lines); continue; }
    // A value selected several times: one row for each, in the account's order, or nothing.
    if (own.lines.length !== times.get(key)) return null;
    answer.push(own.lines[used.get(key) ?? 0]);
    used.set(key, (used.get(key) ?? 0) + 1);
  }
  if (answer.length > ROWS_MAX) return null;
  const moved = new Set(answer);
  return { answer, details: base.details.filter(line => !moved.has(line)) };
}
export function presentAnswerFields(task, selected, verified, evidence) {
  const base = answerFields(task, selected, verified, evidence);
  try { return ownRows(task, selected, verified, evidence, base) ?? base; } catch { return base; }
}
