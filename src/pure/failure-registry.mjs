// The registry has no I/O, clock, environment, or repository dependencies.
export const FAILURE_REGISTRY_STATUSES = Object.freeze([
  'open', 'designed', 'in_fix', 'landed', 'verified', 'regressed', 'residual', 'dropped',
]);
export const FAILURE_REGISTRY_KINDS = Object.freeze(['page', 'reply', 'capability', 'tooling', 'measurement', 'agent']);

const NEXT = Object.freeze({ open: ['designed'], designed: ['in_fix'], in_fix: ['landed'],
  landed: ['verified', 'regressed'], verified: ['regressed'], regressed: ['in_fix'], residual: [], dropped: [] });
const SECTIONS = Object.freeze([
  ['Open', ['open']], ['Designed / in fix', ['designed', 'in_fix']],
  ['Fixed: landed, awaiting verification', ['landed']], ['Resolved ✓ (landed and verified)', ['verified']],
  ['Regressed (fired again after its fix)', ['regressed']], ['Residual (known, accepted for now)', ['residual']],
  ['Dropped (not an engine class)', ['dropped']],
]);
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = value => typeof value === 'string' && value.trim().length > 0;
const string = value => typeof value === 'string';
const idNumber = value => typeof value === 'string' && /^FC-[0-9]{4,}$/.test(value) ? Number(value.slice(3)) : NaN;
const canonicalId = value => Number.isSafeInteger(idNumber(value)) && idNumber(value) > 0
  && value === `FC-${String(idNumber(value)).padStart(4, '0')}`;
const allowed = (from, to) => from === to || to === 'residual' || to === 'dropped' || NEXT[from]?.includes(to) === true;
const uniqueStrings = value => Array.isArray(value) && value.every(text) && new Set(value).size === value.length;
const keysAre = (value, keys) => Object.keys(value).every(key => keys.includes(key));

function date(value) {
  if (typeof value !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(value)) return false;
  const [year, month, day] = value.split('-').map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return year > 0 && month >= 1 && month <= 12 && day >= 1
    && day <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
}

function localTime(value) {
  if (typeof value !== 'string') return false;
  const match = /^([0-9]{4}-[0-9]{2}-[0-9]{2}) ([1-9]|1[0-2]):([0-5][0-9]) (AM|PM)$/.exec(value);
  return !!match && date(match[1]);
}

function invalid(message) {
  const error = new Error(message);
  error.code = 'failure_registry_invalid';
  throw error;
}

function assertRegistry(registry) {
  const validation = validateFailureRegistry(registry);
  if (!validation.ok) invalid(validation.error);
}

export function validateFailureRegistry(registry) {
  const fail = error => ({ ok: false, error });
  if (!object(registry) || !keysAre(registry, ['version', 'updated', 'writer', 'classes'])) return fail('invalid registry object');
  if (registry.version !== 1) return fail('unsupported failure registry version');
  if (!localTime(registry.updated) || !text(registry.writer)) return fail('registry requires local 12-hour updated time and writer');
  if (!Array.isArray(registry.classes)) return fail('registry classes must be an array');
  const ids = new Set(), labels = new Set();
  for (const row of registry.classes) {
    if (!object(row) || !keysAre(row, ['id', 'name', 'kind', 'aliases', 'status', 'lane', 'branch', 'commits', 'landed', 'evidence', 'codes', 'related', 'note', 'history'])) return fail('invalid failure class object');
    if (!canonicalId(row.id) || ids.has(row.id)) return fail(`invalid or duplicate failure class id: ${row.id}`);
    ids.add(row.id); labels.add(row.id);
    if (!text(row.name) || !FAILURE_REGISTRY_KINDS.includes(row.kind) || !FAILURE_REGISTRY_STATUSES.includes(row.status)) return fail(`invalid name, kind, or status for ${row.id}`);
    if (!string(row.lane) || own(row, 'branch') && !text(row.branch) || own(row, 'note') && !string(row.note)) return fail(`invalid lane, branch, or note for ${row.id}`);
    if (own(row, 'landed') && row.landed !== null && !date(row.landed)) return fail(`invalid landed date for ${row.id}`);
    for (const field of ['aliases', 'commits', 'evidence', 'codes', 'related']) {
      if (!uniqueStrings(row[field])) return fail(`${row.id} ${field} must contain unique nonempty strings`);
    }
    if (row.commits.some(commit => !/^[0-9a-f]{7,40}$/i.test(commit))) return fail(`${row.id} commits must contain hexadecimal SHAs (7–40 characters)`);
    if (!Array.isArray(row.history) || !row.history.length) return fail(`${row.id} requires history`);
    let previous;
    for (const event of row.history) {
      if (!object(event) || !keysAre(event, ['at', 'by', 'status', 'note']) || !localTime(event.at) || !text(event.by)
        || !FAILURE_REGISTRY_STATUSES.includes(event.status) || !string(event.note)) return fail(`invalid history for ${row.id}`);
      if (previous && !allowed(previous, event.status)) return fail(`invalid history transition for ${row.id}: ${previous} → ${event.status}`);
      previous = event.status;
    }
    if (previous !== row.status) return fail(`${row.id} history must end at its current status`);
    if (['landed', 'verified', 'regressed'].includes(row.status) && !row.commits.length) return fail(`${row.id} ${row.status} requires a commit`);
    if (['verified', 'regressed'].includes(row.status) && !row.evidence.length) return fail(`${row.id} ${row.status} requires evidence`);
    // The unchanged seed has a residual note in history rather than on the row.
    if (['residual', 'dropped'].includes(row.status) && !text(row.note) && !text(row.history.at(-1).note)) return fail(`${row.id} ${row.status} requires a note`);
  }
  for (const row of registry.classes) {
    for (const alias of row.aliases) {
      // Reserve future ids too: aliases cannot strand the append-only sequence.
      if (canonicalId(alias) || labels.has(alias)) return fail(`duplicate alias or id collision: ${alias}`);
      labels.add(alias);
    }
    for (const related of row.related) if (!ids.has(related)) return fail(`${row.id} has unknown related id: ${related}`);
  }
  return { ok: true };
}

export function resolveFailureClass(registry, idOrAlias) {
  assertRegistry(registry);
  return registry.classes.find(row => row.id === idOrAlias || row.aliases.includes(idOrAlias)) ?? null;
}

export function applyFailureRegistryChange(registry, change, { at, by } = {}) {
  assertRegistry(registry);
  if (!localTime(at) || !text(by)) invalid('writes require local 12-hour at time and by');
  if (!object(change)) invalid('invalid registry change');
  const fields = {
    add: ['action', 'name', 'kind', 'aliases', 'lane', 'evidence'],
    set: ['action', 'id', 'status', 'lane', 'branch', 'commits', 'evidence', 'note'],
    alias: ['action', 'id', 'aliases'],
  };
  if (!own(fields, change.action) || !keysAre(change, fields[change.action])) invalid('invalid registry action or fields');
  for (const field of ['aliases', 'commits', 'evidence']) {
    if (own(change, field) && !uniqueStrings(change[field])) invalid(`${field} must contain unique nonempty strings`);
  }
  if (own(change, 'lane') && !string(change.lane) || own(change, 'branch') && !text(change.branch)
    || own(change, 'note') && !string(change.note)) invalid('invalid lane, branch, or note');
  const next = JSON.parse(JSON.stringify(registry));
  const append = (row, note) => row.history.push({ at, by, status: row.status, note });
  if (change.action === 'add') {
    if (!text(change.name) || !FAILURE_REGISTRY_KINDS.includes(change.kind)) invalid('add requires name and valid kind');
    const number = next.classes.reduce((max, row) => Math.max(max, idNumber(row.id)), 0) + 1;
    if (!Number.isSafeInteger(number)) invalid('failure class id space exhausted');
    const row = { id: `FC-${String(number).padStart(4, '0')}`, name: change.name, kind: change.kind,
      aliases: [...(change.aliases ?? [])], status: 'open', lane: change.lane ?? '', commits: [],
      evidence: [...(change.evidence ?? [])], codes: [], related: [], history: [] };
    append(row, 'registered');
    next.classes.push(row);
  } else {
    if (!text(change.id)) invalid(`${change.action} requires an id or alias`);
    const row = next.classes.find(item => item.id === change.id || item.aliases.includes(change.id));
    if (!row) invalid(`unknown failure class: ${change.id}`);
    if (change.action === 'alias') {
      if (!change.aliases?.length) invalid('alias requires at least one alias');
      for (const alias of change.aliases) {
        if (canonicalId(alias) || next.classes.some(item => item.id === alias || item.aliases.includes(alias))) invalid(`duplicate alias or id collision: ${alias}`);
      }
      row.aliases.push(...change.aliases);
      append(row, `aliases added: ${change.aliases.join(', ')}`);
    } else {
      if (!FAILURE_REGISTRY_STATUSES.includes(change.status) || !allowed(row.status, change.status)) invalid(`invalid transition: ${row.status} → ${change.status}`);
      if (['residual', 'dropped'].includes(change.status) && !text(change.note)) invalid(`${change.status} requires a note`);
      if (row.status !== change.status && ['verified', 'regressed'].includes(change.status) && !change.evidence?.length) invalid(`${change.status} requires new evidence`);
      for (const field of ['commits', 'evidence']) if (own(change, field)) row[field] = [...new Set([...row[field], ...change[field]])];
      for (const field of ['lane', 'branch', 'note']) if (own(change, field)) row[field] = change[field];
      if (row.status !== 'landed' && change.status === 'landed') row.landed = at.slice(0, 10);
      row.status = change.status;
      append(row, change.note ?? '');
    }
  }
  next.updated = at;
  next.writer = by;
  assertRegistry(next);
  return next;
}

export function renderFailureRegistry(registry) {
  assertRegistry(registry);
  const rows = registry.classes;
  const cell = value => String(value).replaceAll('|', '\\|').replaceAll('\n', ' ');
  const out = ['# Failure-class registry (canonical)\n',
    `Updated ${registry.updated} · ${rows.length} classes · writer: ${registry.writer} · source: registry.json (this file is generated by src/pure/failure-registry.mjs)\n`,
    "Every session cites classes by their FC id. Older labels (FIELDFIX20 A–J, K-numbers, the benchmark's F-numbers, DEADEND23's",
    'D-numbers) are aliases: the alias index below maps each to its FC id. Changes go through main (support): post one board line',
    '`REGISTRY: FC-00xx <new status> <evidence>` (or `REGISTRY: new <name> <evidence>`). Nothing is deleted: every row keeps its history.\n',
    'Statuses: open → designed → in_fix → landed → verified ✓ (re-measured: no new occurrences on builds that contain the fix); a',
    'verified or landed class that fires again on a build containing its fix becomes regressed. A checkmark needs a commit AND evidence.\n'];
  for (const [title, statuses] of SECTIONS) {
    const selected = rows.filter(row => statuses.includes(row.status));
    out.push(`## ${title} (${selected.length})\n`);
    if (!selected.length) { out.push('None.\n'); continue; }
    out.push('| ID | Class | Aliases | Kind | Status | Lane | Commits | Evidence |', '|---|---|---|---|---|---|---|---|');
    for (const row of selected) {
      out.push('| ' + [row.id, row.name + (row.note ? ` — ${row.note}` : ''), row.aliases.join(', '), row.kind,
        row.status + (row.landed ? ` ${row.landed}` : ''), row.lane, row.commits.join(', ') || '—', row.evidence.join('; ') || '—'].map(cell).join(' | ') + ' |');
    }
    out.push('');
  }
  out.push('## Alias index\n');
  // Stable lowercase ordering matches Python's sorted(..., key=str.lower).
  const pairs = rows.flatMap(row => row.aliases.map(alias => [alias, row.id]));
  pairs.sort((a, b) => a[0].toLowerCase() < b[0].toLowerCase() ? -1 : a[0].toLowerCase() > b[0].toLowerCase() ? 1 : 0);
  out.push(pairs.map(([alias, id]) => `${alias} → ${id}`).join(' · ') + '\n');
  return out.join('\n');
}
