// PET0912: presentation and validation only. These projections do not authorize
// a mutation or a release and are never an agent response.
import { isIP } from 'node:net';

function invalid() {
  throw Object.assign(new Error('An exact HTTPS site origin is required. Nothing changed.'), {code: 'broker_tidy_origin_invalid'});
}

/** Accept an entire canonical HTTPS origin, not a URL to trim or sanitize. */
export function exactTidyOrigin(input) {
  if (typeof input !== 'string' || input.length > 270 || !/^https:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?$/u.test(input)) invalid();
  let url;
  try { url = new URL(input); } catch { invalid(); }
  if (input !== url.origin || url.protocol !== 'https:') invalid();
  const host = url.hostname;
  if (host.length > 253 || isIP(host) || host === 'localhost' || host.endsWith('.localhost') ||
    host.split('.').some(s => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(s))) invalid();
  return input;
}

/** Both authenticated review and persisted change history use this exact line.
 * null/empty = never had a saved site; unchanged = no origin-change assertion. */
export function tidyOriginDisclosure(before, after) {
  const next = exactTidyOrigin(after);
  const first = before === null || before === '';
  const old = first ? null : exactTidyOrigin(before);
  if (old === next) return null;
  const text = `This password may now be filled on ${next}` + (first ? '' : `. This replaces the saved origin ${old}.`);
  return Object.freeze({kind: 'origin', text});
}

// Input is an already-authorized, owner-private diff, never a raw entry or an
// agent proposal. Values remain text until escaped by the destination renderer.
// This display function deliberately grants no approval or write capability.
const tidyFields = new Set(['Title', 'Folder', 'URL', 'Notes', 'UserName']);
function badDiff() {
  throw Object.assign(new Error('The complete change cannot be displayed.'), {code: 'broker_tidy_diff_invalid'});
}
function displayCell(value) {
  if (value === null) return '(absent)';
  if (typeof value !== 'string' || value.length > 8192) badDiff();
  return JSON.stringify(value).replace(/[\p{Cf}\u2028\u2029\u007f-\u009f]/gu, ch => `\\u{${ch.codePointAt(0).toString(16)}}`);
}
/** One escaped edit line and nothing else: `Field: before → after`, absent told apart from empty. */
export function tidyEditLine(field, before, after) {
  if (!tidyFields.has(field) || typeof after !== 'string') badDiff();
  return Object.freeze({kind: 'edit', text: `${field}: ${displayCell(before)} → ${displayCell(after)}`});
}
export function ownerTidyLines(diff) {
  if (!Array.isArray(diff) || diff.length === 0 || diff.length > tidyFields.size) badDiff();
  const seen = new Set(), lines = [];
  for (const row of diff) {
    if (!row || Object.getPrototypeOf(row) !== Object.prototype || Object.keys(row).length !== 3 ||
      !Object.hasOwn(row, 'field') || !Object.hasOwn(row, 'before') || !Object.hasOwn(row, 'after') ||
      !tidyFields.has(row.field) || seen.has(row.field) || typeof row.after !== 'string') badDiff();
    seen.add(row.field);
    const before = displayCell(row.before), after = displayCell(row.after);
    const disclosure = row.field === 'URL' ? tidyOriginDisclosure(row.before, row.after) : null;
    lines.push(Object.freeze({kind: 'edit', text: `${row.field}: ${before} → ${after}`}));
    if (disclosure !== null) lines.push(disclosure);
  }
  return Object.freeze(lines);
}
