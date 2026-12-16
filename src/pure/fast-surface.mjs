import { documentIdentityOf } from './look-skip.mjs';
import { validateNavigationHint } from '../navigation-rank-hint.mjs';
// UF24 (APC Ultra Fast Mode, 24 Oct 2026): APC's compiled page as a fast chooser's numbered elements, and a chosen
// element back as APC's own commands. See fast-surface.spec.md beside this file; the golden vectors in
// tests/vectors/fast-surface.vectors.json are the contract (JS today, Rust later). Pure: JSON in, JSON out; no DOM, no
// I/O, no clock, no site strings.

export const MAX_ELEMENTS = 150;
const MAX_LABEL = 90;
const MAX_CONTEXT = 60;
const MAX_TEXT = 2500;
const MAX_FACTS = 16;
const MAX_FOUND = 1500;
const REGION_RANK = { dialog: 0, main: 1, page: 2, nav: 3, header: 3, aside: 3, footer: 4 };
// Words that send or commit beyond the page (RESOLVER18's list, as phrases so "Sort order" or a filter form's bare
// "Apply" stay offered): a control or link that says one is never a fast step.
export const COMMIT = new RegExp(
  '\\b(buy|pay|purchase|check ?out|delete|remove|unsubscribe|send|submit|confirm|place (?:an |your |the )?order|'
  + 'order now|book(?: now| it)?|reserve|sign ?(?:in|up|on|out)|log ?(?:in|on|out)|login|logout|register|subscribe|'
  + 'donate|publish|post (?:a|an|your|the) \\w+|agree|accept(?: all)?|apply (?:now|for|online|today))\\b', 'iu');
// A field that holds a secret or payment data, or personal data, is never typed into by a fast step.
const SECRET = /\b(pass(?:word|wort|code|phrase)?|pin|cvv|cvc|otp|totp|2fa|mfa|card ?number|security code|expir\w*|iban|routing|account number|ssn|social security)\b/iu;
const PERSONAL = /\b(e-?mail|phone|mobile|telephone|first name|last name|full name|surname|birth\w*|username)\b/iu;
const TEXT_TYPES = new Set(['text', 'search', 'textarea', 'number', 'url', 'date', 'month', 'combobox', 'searchbox', 'textbox', '']);
export const OPERATIONS = ['CLICK', 'FILL', 'SEARCH', 'SELECT', 'CHECK', 'DISMISS', 'FIND', 'DONE', 'BLOCKED'];

const str = value => (value === null || value === undefined ? '' : String(value));
export function clip(value, size) {
  const text = str(value).replace(/\s+/gu, ' ').trim();
  const points = Array.from(text);
  return points.length <= size ? text : `${points.slice(0, size - 1).join('').trimEnd()}…`;
}
const json = value => (typeof value === 'string' ? value : JSON.stringify(value));

function hostOf(url) {
  try { return new URL(str(url)).hostname.toLowerCase(); } catch { return ''; }
}

// The registrable part of a URL's host, near enough for "stay on the starting site": two labels; three under a short
// second-level label such as co.uk.
export function siteOf(url) {
  const parts = hostOf(url).split('.').filter(Boolean);
  if (parts.length >= 3 && parts.at(-1).length === 2 && parts.at(-2).length <= 3) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}

export const fieldLabel = field => clip(field.label || field.placeholder || field.name || '', MAX_LABEL);

function optionLabels(field) {
  const out = [];
  for (const option of Array.isArray(field.options) ? field.options : []) {
    const label = option && typeof option === 'object' ? option.label || option.text || option.value : option;
    if (label !== null && label !== undefined && label !== '') out.push(clip(label, MAX_LABEL));
  }
  return out;
}

// elementsOf({model, startUrl, identity}) → the numbered elements of a describe model, safest and most central first.
// BUNDLE31 fix round 3 (decision 1): with `identity: true` every row also carries `source` — the listed control's own structured
// identity as the describe model lists it (a field's label, group and type — the group as the receipt would carry it, a listing's
// `default` being none — an activation's or a link's phrase, group and type null), so an option row knows which FIELD it selects in and
// a drive can compute the prospective key of the act it would emit from the same fields the owner computed it from. Without the flag the
// rows are exactly as before (the golden vectors).
export function elementsOf({ model = {}, startUrl = '', identity = false, task, document = model.documentIdentity } = {}) {
  const advice = model.navigationRank ? validateNavigationHint(model, { task, document }) : null;
  const home = siteOf(startUrl);
  const rows = [];
  const sourced = (row, source) => (identity === true ? { ...row, source } : row);
  const annotate = (row, source, at = null) => {
    if (advice) row.navigation = { foreground: source.foreground === true || source.region === 'dialog',
      ...(at === null ? {} : { at, phrase: source.phrase, rank: advice.get(at)?.rank ?? null,
        row: advice.get(at)?.row ?? null }) };
    return row;
  };
  for (const f of Array.isArray(model.fields) ? model.fields : []) {
    if (!f || f.disabled) continue;
    const label = fieldLabel(f);
    const words = ['label', 'placeholder', 'name', 'autocomplete'].map(k => str(f[k])).join(' ');
    const kind = str(f.type).toLowerCase();
    if (!label || kind === 'password' || SECRET.test(words) || PERSONAL.test(words)) continue;
    const group = f.group && f.group !== 'default' ? f.group : '';
    const base = annotate({ label, region: f.region || (f.inHeader ? 'header' : 'main'), context: clip(f.context || group, MAX_CONTEXT) }, f);
    const source = { label: str(f.label), group: group || null, type: str(f.type) || null };
    const options = optionLabels(f);
    if (['checkbox', 'radio', 'switch'].includes(kind)) {
      rows.push(sourced({ ...base, kind, ops: ['CHECK'], checked: f.checked === true }, source));
    } else if (options.length) {
      const value = clip(f.value || '', MAX_LABEL);
      for (const option of options) {
        rows.push(sourced({ ...base, kind: 'option', ops: ['SELECT'], field: label, option, label: `${label} → ${option}`,
          selected: option === value }, source));
      }
    } else if (TEXT_TYPES.has(kind) || f.searchLandmark) {
      rows.push(sourced({ ...base, kind: 'field', ops: ['FILL', 'SEARCH'], value: clip(f.value || '', MAX_LABEL),
        search: f.searchLandmark === true, type: kind }, source));
    }
  }
  for (const a of Array.isArray(model.activations) ? model.activations : []) {
    const phrase = clip(a?.phrase, MAX_LABEL);
    if (!a || a.disabled || !phrase || COMMIT.test(phrase)) continue;
    const row = { kind: str(a.type) || 'button', ops: ['CLICK'], label: phrase, region: a.region ?? null,
      context: clip(a.context || '', MAX_CONTEXT) };
    for (const flag of ['selected', 'expanded', 'disclosure']) if (a[flag]) row[flag] = true;
    rows.push(sourced(annotate(row, a), { label: str(a.phrase), group: null, type: null }));
  }
  for (const [at, l] of (Array.isArray(model.links) ? model.links : []).entries()) {
    const phrase = clip(l?.phrase, MAX_LABEL);
    const href = str(l?.href);
    if (!phrase || COMMIT.test(phrase) || (href.startsWith('http') && home && siteOf(href) !== home)) continue;
    let path = '';
    if (href.startsWith('http')) { try { path = new URL(href).pathname; } catch { path = ''; } }
    rows.push(sourced(annotate({ kind: 'link', ops: ['CLICK'], label: phrase, region: l.region ?? null, href, context: clip(path, MAX_CONTEXT) }, l, at), { label: str(l.phrase), group: null, type: null }));
  }
  // Count the entire admitted snapshot before either cut. A promoted row must
  // never become falsely unique because its twin fell beyond the 150/60 caps.
  if (advice) {
    const counts = new Map();
    for (const row of rows) { const key = `${row.kind}\u0000${row.label}`; counts.set(key, (counts.get(key) ?? 0) + 1); }
    for (const row of rows) row.navigation = { ...row.navigation, count: counts.get(`${row.kind}\u0000${row.label}`) };
  }
  // Stable: document order within a region.
  const ranked = rows.map((row, at) => ({ row, at }))
    .sort((x, y) => (advice ? Number(y.row.navigation.foreground) - Number(x.row.navigation.foreground)
      || (x.row.navigation.rank ?? Infinity) - (y.row.navigation.rank ?? Infinity) : 0)
      || (REGION_RANK[x.row.region || 'page'] ?? 2) - (REGION_RANK[y.row.region || 'page'] ?? 2) || x.at - y.at)
    .map(({ row }) => row).slice(0, MAX_ELEMENTS);
  const counts = new Map();
  const key = row => `${row.kind === 'link'}\u0000${row.label}`;
  for (const row of ranked) counts.set(key(row), (counts.get(key(row)) ?? 0) + 1);
  return ranked.map((row, i) => ({ ...row, i, duplicate: counts.get(key(row)) > 1 || (row.navigation?.count ?? 0) > 1 }));
}

// operationsOf({elements, dialogs}) → the operations a chooser may answer. SEARCH is always offered: with no target
// APC's search op finds the site's search box itself (describe does not list every header box); FIND always (a read).
export function operationsOf({ elements = [], dialogs = [] } = {}) {
  const ops = [];
  for (const op of ['CLICK', 'FILL', 'SEARCH', 'SELECT', 'CHECK']) {
    if (op === 'SEARCH' || elements.some(e => e.ops.includes(op))) ops.push(op);
  }
  if (Array.isArray(dialogs) && dialogs.length) ops.push('DISMISS');
  return [...ops, 'FIND', 'DONE', 'BLOCKED'];
}

// One element as a chat chooser reads it.
export function describeLine(e) {
  const bits = [String(e.i), e.kind, `"${e.label}"`];
  if (e.value) bits.push(`= "${e.value}"`);
  if (e.search) bits.push('(the site search box)');
  for (const flag of ['checked', 'selected', 'expanded']) if (e[flag]) bits.push(`[${flag}]`);
  if (e.context) bits.push(`(${e.context})`);
  if (e.region && !['main', 'page'].includes(e.region)) bits.push(`<${e.region}>`);
  return bits.join(' ');
}

// commandOf({element, op, text, pick}) → APC's commands for a chosen step (a list run in one invocation), or null
// when the element does not take the operation or the words commit beyond the page.
export const WAIT_MS = 8_000;
export function commandOf({ element = null, op, text = null, pick = null } = {}) {
  if (op === 'DISMISS') return [{ op: 'dismiss' }];
  // WAIT: until what the page shows changes (APC's waitFor change, bounded).
  if (op === 'WAIT') return [{ op: 'waitFor', change: true, timeoutMs: WAIT_MS }];
  if (op === 'FIND') return text ? [{ op: 'find', text }] : null;
  if (op === 'SEARCH' && (!element || element.search)) return text ? [{ op: 'search', text }] : null;
  if (op === 'CLICK' && !element) return text && !COMMIT.test(text) ? [{ op: 'clickPhrase', phrase: text }] : null;
  if (!element || !element.ops.includes(op)) return null;
  if (op === 'SEARCH') {
    return text ? [{ op: 'fill', label: element.label, value: text }, { op: 'press', key: 'Enter', label: element.label }] : null;
  }
  let command;
  if (op === 'CLICK' && element.navigation && COMMIT.test(element.navigation.phrase ?? element.label)) return null;
  if (op === 'CLICK') command = { op: 'clickPhrase', phrase: element.navigation && element.kind === 'link' && !element.duplicate ? element.navigation.phrase : element.label };
  // Coalesced/clipped duplicates keep the existing ambiguous phrase. A hint
  // cannot choose the first hidden full-name variant as if it were unique.
  // A hint carries no pick/frame authority. Identical full names still go
  // through the owner's ordinary ambiguity enumeration and document guard.
  else if (op === 'FILL') { if (!text) return null; command = { op: 'fill', label: element.label, value: text }; }
  else if (op === 'SELECT') command = { op: 'fill', label: element.field, value: element.option };
  else command = { op: 'check', phrase: element.label, checked: !element.checked };
  if (Number.isInteger(pick)) command.pick = pick;
  return [command];
}

function linesOf(lines) {
  return lines.map(x => (typeof x === 'string' ? x : x && typeof x === 'object' ? str(x.text || x.line || json(x)) : str(x)))
    .join('\n').slice(0, MAX_FOUND);
}

// stateOf({replies, previous}) → the page after one invocation: {url, title, headings, model, facts, dialogs, text,
// found}. A describe that says nothing keeps the previous model; what a find showed belongs to its own step only.
export function stateOf({ replies = [], previous = null } = {}) {
  const state = { ...(previous ?? {}) };
  delete state.found;
  for (const r of replies) {
    if (!r || typeof r !== 'object') continue;
    if (Array.isArray(r.refs) && Array.isArray(r.lines)) {
      // Describe's flattened headings can start with a navigation heading.
      // Ownership belongs to the structural article h1, not that list's order.
      const subject = r.refs.find(ref => ref.role === 'heading' && ref.states?.includes('level=1'))?.name;
      state.primaryRecord = primaryRecordOf({ scan: r, subject: subject || state.headings?.[0] || state.title });
      continue;
    }
    if (r.action === 'find' && Array.isArray(r.hits)) {
      state.found = linesOf(r.hits.filter(h => h && typeof h === 'object')
        .map(h => [...(h.before ?? []), h.line ?? '', ...(h.after ?? [])].join(' / ')));
    } else if (Array.isArray(r.lines)) state.found = linesOf(r.lines);
    const model = r.model && typeof r.model === 'object' ? r.model : r.view?.model;
    if (model && typeof model === 'object' && str(model.schema).startsWith('apc-surface-model')) {
      const facts = Array.isArray(r.facts) ? r.facts : Array.isArray(r.view?.facts) ? r.view.facts : [];
      // BUNDLE31: the describe's markers of the reads the engine's own history holds for listed controls (the form and the source
      // only: never a word), beside the model they ride with; absent on a reply without them.
      delete state.bundled;
      delete state.primaryRecord;
      if (Array.isArray(r.bundled) && r.bundled.length > 0) state.bundled = r.bundled;
      Object.assign(state, {
        model: model.navigationRank ? { ...model, documentIdentity: documentIdentityOf(r) } : model,
        url: model.url || state.url, title: model.title || '',
        headings: (Array.isArray(model.headings) ? model.headings : []).slice(0, 8).map(h => clip(h, 80)),
        dialogs: Array.isArray(model.dialogs) ? model.dialogs : [],
        facts: facts.slice(0, MAX_FACTS).filter(f => f && typeof f === 'object' && f.key)
          .map(f => `${clip(f.key, 40)}: ${clip(f.value, 160)}`),
      });
    }
    // A read's text: a read always says its scope (main or body); `lines` is there only when the read was cut, so a short
    // page's read has none (FASTREAD28: the chooser saw no page text and Ultrafast could not answer on a short page).
    if (typeof r.scope === 'string' && typeof r.text === 'string') delete state.primaryRecord;
    if (typeof r.text === 'string' && r.action !== 'find' && (typeof r.scope === 'string' || ('lines' in r && !Array.isArray(r.lines)))) {
      state.text = r.text.slice(0, MAX_TEXT);
    }
    if (r.page && typeof r.page === 'object' && r.page.url) state.url = r.page.url;
  }
  return state;
}

// actSummary({command, reply}) → one line for the step history: what ran and what APC said happened.
export function actSummary({ command, reply = {} } = {}) {
  const { op, ...rest } = command;
  // ENUM29 fix 1: the pick rides in the receipt's note below, never in the head the chooser reads back (recent_actions).
  const { pick: _pick, ...read } = rest.confirm && typeof rest.confirm === 'object' ? rest.confirm : {};
  const shown = rest.confirm && typeof rest.confirm === 'object' && 'pick' in rest.confirm ? { ...rest, confirm: read } : rest;
  const head = `${op} ${clip(json(shown), 120)}`;
  if (!reply.ok) {
    const why = reply.error || reply.code || reply.reason || (reply.candidates ? 'several match' : 'refused');
    return `${head} → NOT DONE (${clip(json(why), 120)})${enumeratedNote(reply)}`;
  }
  const effect = reply.effect && typeof reply.effect === 'object' ? reply.effect : {};
  const note = effect.why || effect.reading || '';
  const landed = reply.page?.url;
  return `${head} → ok${note ? ` (${note})` : ''}${landed ? `, now on ${landed}` : ''}${enumeratedNote(reply)}`;
}
// ENUM29: a receipt whose confirmation the engine enumerated and the chooser picked says so on the step's line, with
// the pick's source, probability and confidence (the agent-facing form of `confirm.source: "enumerated"`).
function enumeratedNote(reply = {}) {
  const confirm = reply.confirm;
  // BUNDLE31: a receipt the engine's own remembered read settled (`confirm.source: "learned"`: reader 1's history, or `by: "shape"`)
  // says so on the step's line too, so the drive's record attributes the verdict to its source.
  if (confirm && typeof confirm === 'object' && confirm.source === 'learned' && !confirm.pick) {
    const by = confirm.by === 'shape' ? 'shape' : 'history';
    const verdict = reply.confirmed === true ? `confirmed by the remembered read (${by})` : confirm.met === true ? `the remembered read (${by}) held; APC's own reading stands against it`
      : confirm.met === false ? `not confirmed by the remembered read (${by})` : `the remembered read (${by}) could not be read`;
    return ` — ${verdict}`;
  }
  if (!confirm || typeof confirm !== 'object' || confirm.source !== 'enumerated' || !confirm.pick || typeof confirm.pick !== 'object') return '';
  // The read held beside a contrary derived verdict (a refusal, a widget in its old state): APC's own reading stands.
  const verdict = reply.confirmed === true ? 'confirmed by the enumerated read'
    : confirm.met === true ? "the enumerated read held; APC's own reading stands against it"
      : confirm.met === false ? 'not confirmed by the enumerated read' : 'confirmation unknown by the enumerated read';
  const number = value => (typeof value === 'number' && Number.isFinite(value) ? String(Math.round(value * 100) / 100) : '?');
  return ` — ${verdict} (${confirm.pick.source ?? '?'}, p ${number(confirm.pick.p)}, confidence ${number(confirm.pick.confidence)})`;
}

const RANK_STOP = new Set(['the', 'and', 'for', 'with', 'from', 'that', 'this', 'then', 'into', 'its', 'are', 'was', 'has', 'have',
  'use', 'find', 'open', 'list', 'page', 'site', 'website', 'search', 'click', 'report', 'what', 'which', 'their', 'there', 'they',
  'any', 'all', 'you', 'your', 'not', 'only', 'one', 'first']);
const rankWords = text => (String(text ?? '').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).filter(w => w.length >= 3 && !RANK_STOP.has(w));

// rankElements({elements, task, phrases, max}) → the elements a chooser should see first: one per (kind, label) with how
// many share it (`count`), a dialog's own controls first (they block the page), then by overlap with the task's words and
// phrases (a field +1), then document order; renumbered from 0; at most `max` (60).
export function rankElements({ elements = [], task = '', phrases = [], max = 60 } = {}) {
  const taskWords = new Set([...rankWords(task), ...phrases.flatMap(rankWords)]);
  const seen = new Map(), unique = [];
  for (const e of elements) {
    const key = `${e.kind}\u0000${e.label}`;
    if (seen.has(key)) {
      const prior = seen.get(key);
      prior.count = e.navigation ? Math.max(prior.count, e.navigation.count) : prior.count + 1;
      continue;
    }
    const row = { ...e, count: e.navigation?.count ?? 1 };
    seen.set(key, row);
    unique.push(row);
  }
  const score = e => {
    const words = new Set(rankWords(`${e.label} ${e.context ?? ''}`));
    let s = [...words].filter(w => taskWords.has(w)).length;
    if (phrases.some(p => p.length >= 3 && e.label.toLowerCase().includes(p.toLowerCase()))) s += 2;
    if (e.kind === 'field') s += 1;
    return s;
  };
  return unique.map((e, at) => ({ e, at, s: score(e), d: e.region === 'dialog' ? 1 : 0 }))
    .sort((x, y) => Number(y.e.navigation?.foreground === true) - Number(x.e.navigation?.foreground === true)
      || y.d - x.d || (x.e.navigation?.rank ?? Infinity) - (y.e.navigation?.rank ?? Infinity)
      || y.s - x.s || x.at - y.at).slice(0, max)
    .map(({ e }, i) => ({ ...e, i, duplicate: e.count > 1 }));
}

// UFREAD34 structural evidence and resolved-word arbitration live in this shipped
// surface module so the existing npm artifact allowlist remains sufficient.
// Read the existing scan's structural lines, not flattened facts. Scan names
// are bounded to 120 code points; a value reaching that bound is incomplete.
export function primaryRecordOf({ scan = {}, subject = '' } = {}) {
  if (!Array.isArray(scan.lines) || !Array.isArray(scan.refs) || scan.offset > 0) return [];
  const clean = value => String(value ?? '').replace(/\s+/gu, ' ').trim();
  const norm = value => clean(value).normalize('NFKC').toLowerCase();
  const refs = new Map(scan.refs.map(ref => [ref.ref, ref]));
  const tokens = scan.lines.map(line => {
    const depth = line.length - line.trimStart().length;
    const match = line.match(/^(\s*)(e\d+)\s+/u);
    const ref = match ? refs.get(match[2]) : null;
    if (ref) {
      // A keyed unnamed generic can render its plain text inline rather than
      // on descendant lines. This is text content, not an accessible name.
      const inline = ref.role === 'generic' && line.match(/ : ("(?:[^"\\]|\\.)*")/u);
      return { role: ref.role, name: clean(ref.name), states: ref.states ?? [], depth,
        inline: inline ? clean(JSON.parse(inline[1])) : '' };
    }
    const text = line.trim();
    if (text.startsWith('"')) {
      try { return { role: 'text', name: clean(JSON.parse(text)), depth }; } catch { /* not a text token */ }
    }
    // Unkeyed structural/text nodes still carry names (notably captions).
    const plain = text.match(/^(table|caption|rowgroup|row|rowheader|columnheader|cell|term|definition|link|generic|text)(?:\s+("(?:[^"\\]|\\.)*"))?$/u);
    return plain ? { role: plain[1], name: plain[2] ? clean(JSON.parse(plain[2])) : '', depth }
      : { role: 'boundary', name: '', depth };
  });
  // The article heading may itself sit inside a layout table. Retain that
  // ancestry even though record selection starts after the heading.
  const tableDepths = [];
  for (const token of tokens) {
    while (tableDepths.length && token.depth <= tableDepths.at(-1)) tableDepths.pop();
    if (token.role === 'table') {
      token.nested = tableDepths.length > 0;
      tableDepths.push(token.depth);
    }
  }
  const start = tokens.findIndex(token => token.role === 'heading' && token.states.includes('level=1') && norm(token.name) === norm(subject));
  if (start < 0) return [];
  // Each cell chooses one representation: its own accessible name,
  // otherwise its descendant text. Named descendants likewise contribute
  // once, without their deeper echoes. The public renderer can compact
  // non-indenting descendants to the cell's depth, so equal-depth content
  // continues until the next structural token; an outdent always ends it.
  const content = new Set(['text', 'link', 'generic']);
  const textOf = (at, ownName = true) => {
    const root = tokens[at], parts = [];
    const named = ownName && Boolean(root.name);
    let complete = true, coveredDepth = null, next = at + 1;
    const take = text => {
      if (text) parts.push(text);
      if ([...text].length >= 120) complete = false;
    };
    take((ownName && root.name) || root.inline || '');
    for (; next < tokens.length; next++) {
      const token = tokens[next];
      if (!content.has(token.role) || token.depth < root.depth) break;
      if (named || coveredDepth !== null && token.depth > coveredDepth) continue;
      coveredDepth = null;
      const text = token.name || token.inline || '';
      if (text) { take(text); coveredDepth = token.name ? token.depth : null; }
    }
    return { text: clean(parts.join(' ')), complete, next };
  };
  const records = [];
  const newRecord = nested => {
    const record = { pairs: [], owners: [], priorOwners: [], columnOwners: [], rowgroups: 0, nested, key: '', value: '', reading: null, complete: true };
    records.push(record);
    return record;
  };
  const flush = record => {
    if (record.key) record.pairs.push({ key: record.key.replace(/[:：]\s*$/u, ''), value: record.value, complete: record.complete });
    record.key = ''; record.value = ''; record.complete = true; record.reading = null;
  };
  const addCell = (record, role, text) => {
    if (role === 'term') { flush(record); record.reading = 'key'; }
    else if (role === 'rowheader') record.reading = 'key';
    else if (role === 'cell' || role === 'definition') {
      if (!record.key) return;
      if (record.reading === 'value') record.complete = false;
      record.reading = 'value';
    } else return;
    record.complete = record.complete && text.complete;
    if (record.reading === 'key') record.key = clean(`${record.key} ${text.text}`);
    if (record.reading === 'value') record.value = clean(`${record.value} ${text.text}`);
  };
  // A table owns only its own rows. Recursing consumes a nested table as a
  // separate record, without feeding any of its names or cells to its parent.
  const tableOf = (at, nested = tokens[at].nested) => {
    const table = tokens[at], record = newRecord(nested);
    if (table.name) record.owners.push(table.name);
    let cells = [], rowNumber = 0;
    const row = () => {
      // Retain the old row-name constraints as vetoes, even for an untyped
      // data row that no longer supplies a predicate. Dropping a td-only
      // Name/Other record must not promote its later Launched row to primary.
      let label = '', value = '', reading = null;
      for (const cell of cells) {
        if (cell.role === 'rowheader') reading = 'label';
        else if (cell.role === 'cell') reading = !label && reading === null ? 'label' : 'value';
        else continue;
        if (reading === 'label') label = clean(`${label} ${cell.text.text}`);
        else value = clean(`${value} ${cell.text.text}`);
      }
      if (/^(?:name|title|subject)$/iu.test(label.replace(/[:：]\s*$/u, '')) && value) record.priorOwners.push(value);
      // Columnheader owner evidence can only constrain the old admission.
      // It never turns a columnheader predicate into a key.
      for (let i = 0; i < cells.length; i++) {
        if (cells[i].role !== 'columnheader' || !/^(?:name|title|subject)$/iu.test(cells[i].text.text.replace(/[:：]\s*$/u, ''))) continue;
        const values = [];
        for (let j = i + 1; j < cells.length && cells[j].role === 'cell'; j++) values.push(cells[j].text.text);
        if (clean(values.join(' '))) record.columnOwners.push(clean(values.join(' ')));
      }
      // A sole header covers the row in the structural tree. Only the first
      // row names the owner; later spanning rows are section labels. A
      // columnheader beside a value remains outside the predicate grammar.
      if (cells.length === 1 && ['columnheader', 'rowheader'].includes(cells[0].role)) {
        if (rowNumber === 1 && cells[0].text.text) record.owners.push(cells[0].text.text);
      } else if (cells.find(cell => cell.role !== 'columnheader')?.role === 'rowheader') {
        for (const cell of cells) addCell(record, cell.role, cell.text);
      }
      flush(record);
      cells = [];
    };
    let next = at + 1;
    for (; next < tokens.length; next++) {
      const token = tokens[next];
      if (token.role === 'heading' || token.depth <= table.depth) break;
      if (token.role === 'table') {
        next = tableOf(next, true) - 1;
        continue;
      }
      if (token.role === 'rowgroup') record.rowgroups++;
      if (token.role === 'row') { row(); rowNumber++; continue; }
      if (token.role === 'caption') {
        const text = textOf(next, false);
        if (token.name) record.owners.push(token.name);
        if (text.text) record.owners.push(text.text);
        next = text.next - 1;
      } else if (['rowheader', 'columnheader', 'cell'].includes(token.role)) {
        const text = textOf(next);
        cells.push({ role: token.role, text });
        next = text.next - 1;
      }
    }
    row();
    return next;
  };
  for (let at = start + 1; at < tokens.length; at++) {
    const token = tokens[at];
    if (token.role === 'heading') break;
    if (token.role === 'table') { tableOf(at); break; }
    if (token.role !== 'term') continue;
    const record = newRecord(false);
    for (; at < tokens.length; at++) {
      const entry = tokens[at];
      if (entry.role === 'heading' || ['table', 'paragraph', 'generic', 'main'].includes(entry.role)) break;
      if (!['term', 'definition'].includes(entry.role)) continue;
      const text = textOf(at);
      addCell(record, entry.role, text);
      at = text.next - 1;
    }
    flush(record);
    break;
  }
  // A cut scan cannot prove that a row/cell ended. Its labels still stop the
  // harmful click, but none of its values can complete an answer.
  const cut = scan.truncated === true || scan.cut !== undefined || scan.framesUnread > 0;
  return records.flatMap(({ pairs, owners, priorOwners, columnOwners, rowgroups, nested }) => {
    const named = pairs.filter(row => /^(?:name|title|subject)$/iu.test(row.key)).map(row => row.value);
    const names = [...new Set([...owners, ...named].filter(Boolean).map(norm))];
    // Keep the empty-owner fallback exactly as before. All new conditions
    // are conjunctive vetoes: neither added owners nor discarded data keys
    // can create an admission that the previous parser would have refused.
    const priorNames = [...new Set([...names, ...priorOwners.filter(Boolean).map(norm)])];
    const priorPrimary = priorNames.length === 0 ? !nested : priorNames.length === 1 && priorNames[0] === norm(subject);
    const allNames = [...new Set([...names, ...columnOwners.filter(Boolean).map(norm)])];
    const ownerPrimary = allNames.length === 0 ? !nested : allNames.length === 1 && allNames[0] === norm(subject);
    const primary = priorPrimary && rowgroups <= 1 && ownerPrimary;
    return pairs.map(row => ({ key: row.key, value: row.value, record: {
      subject: allNames.length === 1 ? allNames[0] : null, primary, complete: row.complete && !cut,
    } }));
  });
}

// UFREAD34: refuse a predicate-only click when the primary labelled record
// may already contain the requested attribute. Only the declared model answers.
const clean = value => String(value ?? '').replace(/\s+/gu, ' ').trim().toLowerCase();
export const temporalTask = task => /\b(?:year|date|when|day)\b/iu.test(task);

// The caller resolves the visible click word at dispatch. Ranking, chooser kind,
// verification source and ambiguity-pick indices are not page evidence.
export function guardTaskWordClick({ task = '', state = {}, word: resolvedWord = null } = {}) {
  if (!temporalTask(task)) return false;
  const word = clean(resolvedWord);
  if (!/^[a-z]+$/u.test(word) || temporalTask(word)) return false;
  if (!new RegExp(`\\b${word}\\b`, 'iu').test(task)) return false;
  return (state.primaryRecord ?? []).some(row => row.record?.primary === true && clean(row.key) === word);
}
