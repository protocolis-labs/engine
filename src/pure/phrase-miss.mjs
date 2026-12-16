import { secretDisplayContractSource } from '../browser-kernel-surface-model.mjs';
import { controlNameMatch } from './control-name-match.mjs';
import { nameKey, nameKeys } from './control-name.mjs';

import { normalizeWords, overlapParts, STOPWORDS, GUARDS } from './ui-vocabulary.mjs';

// JSON-only decisions for a true clickPhrase miss. The caller reads controls;
// nothing in this module reads a page, remembers a list, or chooses an action.
export const PHRASE_MISS_NEXT = "clickPhrase one of alike by its phrase";

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
// ONE NAME FORM (0.10.5): an exact name is exact in the one name form, on both sides (a hint written must be the
// control's own).
const literal = (name, phrase) => nameKeys(name).includes(nameKey(phrase));
const text = value => typeof value === 'string' ? value.replace(/\s+/gu, ' ').trim() : '';
const content = phrase => normalizeWords(phrase).split(' ').filter(word => word && !STOPWORDS.includes(word));
const named = control => typeof control?.name === 'string' ? control.name : typeof control?.label === 'string' ? control.label : '';
const unavailable = control => !object(control) || control.disabled === true || control.ariaDisabled === true
  || control.ariaDisabled === 'true';
const guarded = (phrase, name) => {
  const a = ` ${normalizeWords(phrase)} `, b = ` ${normalizeWords(name)} `;
  const has = (value, side) => side.some(words => value.includes(` ${normalizeWords(words)} `));
  return GUARDS.some(([left, right]) => (has(a, left) && has(b, right)) || (has(a, right) && has(b, left)));
};

function gate(command, reply) {
  return object(command) && command.op === 'clickPhrase'
    && command.identityId === undefined && command.within === undefined && command.pick === undefined && command.target === undefined
    && object(reply) && reply.ok === false && reply.matched === 0 && reply.activated !== true && reply.truncated !== true
    && !['blocking', 'disabled', 'reason', 'refused', 'candidates', 'alike', 'hidden', 'asText', 'unconfirmed', 'error', 'code']
      .some(key => own(reply, key))
    && typeof command.phrase === 'string' && content(command.phrase).length > 0;
}

function rank(phrase, controls) {
  const words = [...new Set(content(phrase))];
  if (words.length === 0 || !Array.isArray(controls)) return [];
  const shared = (word, have) => overlapParts([word]).some(part => have.has(part));
  const names = [];
  for (let index = 0; index < controls.length; index += 1) {
    const raw = controls[index];
    if (unavailable(raw)) continue;
    const control = { ...raw, ...(typeof raw.name === 'string' ? { name: redactOutput(raw.name) } : { label: redactOutput(raw.label) }),
      ...(typeof raw.under === 'string' ? { under: redactOutput(raw.under) } : {}) };
    const name = named(control), normalized = normalizeWords(name), nameWords = normalized.split(' ').filter(Boolean);
    if (!normalized || guarded(phrase, name)) continue;
    const at = Number.isSafeInteger(control.at) ? control.at : index;
    const have = new Set(overlapParts(nameWords));
    const common = words.filter(word => shared(word, have));
    if (common.length > 0) {
      let score = common.length * 3;
      let contiguous = false;
      for (let wantedAt = 0; wantedAt + 1 < words.length && !contiguous; wantedAt += 1) {
        for (let nameAt = 0; nameAt + 1 < nameWords.length; nameAt += 1) {
          if (shared(words[wantedAt], new Set(overlapParts([nameWords[nameAt]])))
            && shared(words[wantedAt + 1], new Set(overlapParts([nameWords[nameAt + 1]])))) { contiguous = true; break; }
        }
      }
      if (contiguous) score += 2;
      const number = /^\p{N}+$/u.test(normalized) && new Set(overlapParts(words)).has(normalized);
      if (number) score += 2;
      names.push({ ...control, at, score, why: number ? 'number' : 'name' });
      continue;
    }
  }
  const order = (a, b) => b.score - a.score || a.at - b.at;
  return names.sort(order);
}

// Keep whole leading words when a printable control name must be shortened.
export function phraseMissPrintedName(value, limit) {
  const valueText = typeof value === 'string' ? value.replace(/\s+/gu, ' ').trim() : '';
  if (valueText.length <= limit) return valueText;
  const prefix = valueText.slice(0, limit - 1), boundary = prefix.lastIndexOf(' ');
  return boundary > 0 ? `${prefix.slice(0, boundary)}…` : '';
}

// One string-only output choke point. Check the actual printable string and
// its JSON form after whitespace, shortening and descriptor construction.
// Retained as a pure inspection seam; printable entries mask in place.
export function phraseMissOutput(value, redactLabelled) {
  if (typeof value === 'string') {
    // Structural JSON quotes are not part of a string; preserve the shared
    // redactor's already-masked placeholders while checking wire escapes.
    const serialized = JSON.stringify(value).slice(1, -1);
    return redactLabelled(value) === value && redactLabelled(serialized) === serialized;
  }
  if (value && typeof value === 'object') return Object.values(value).every(item => phraseMissOutput(item, redactLabelled));
  return true;
}
const redactOutput = secretDisplayContractSource().redactLabelled;
const publicOutput = value => phraseMissOutput(value, redactOutput);
// Shared final entry construction, also injected into both page readers so
// masking precedes scan/name quotas and exactness, not just ranking.
export function phraseMissEntry(control, lane, redactLabelled) {
  if (!control || typeof control !== 'object') return null;
  const name = typeof control.name === 'string' ? control.name : typeof control.label === 'string' ? control.label : '';
  const printed = phraseMissPrintedName(redactLabelled(name), 60);
  if (!printed) return null;
  const account = lane === 'account';
  const kind = account ? control.type ?? (control.role === 'link' ? 'link' : control.role === 'tab' ? 'tab' : 'button')
    : control.role ?? (control.type === 'link' ? 'link' : control.type === 'tab' ? 'tab' : 'button');
  const entry = account ? { label: printed, type: kind, group: control.group ?? null }
    : { phrase: printed, ...(control.named === 'icon' ? { named: 'icon' } : {}), role: kind, region: control.region ?? 'page' };
  if (account) {
    if (typeof control.region === 'string' && control.region) entry.region = control.region;
    if (typeof control.frame === 'string') try {
      const address = new URL(control.frame);
      if (/^https?:$/u.test(address.protocol) && address.origin === control.frame) entry.frame = control.frame;
    } catch { /* Only an exact origin is a frame descriptor. */ }
  }
  const under = phraseMissPrintedName(typeof control.under === 'string' ? redactLabelled(control.under) : '', 50);
  if (under) entry.under = under;
  if (kind === 'link' && typeof control.path === 'string' && control.path.startsWith('/')
    && !control.path.startsWith('//') && !/[?#]/u.test(control.path) && control.path.length <= 100) entry.href = control.path;
  entry.why = control.why;
  const mask = value => typeof value === 'string' ? redactLabelled(value)
    : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([key, part]) => [key, mask(part)])) : value;
  return mask(entry);
}
function chromeEntries(ranked) {
  return ranked.flatMap(control => {
    const entry = phraseMissEntry(control, 'chrome', redactOutput);
    return entry ? [entry] : [];
  });
}
function accountEntries(ranked) {
  return ranked.flatMap(control => {
    const entry = phraseMissEntry(control, 'account', redactOutput);
    return entry ? [entry] : [];
  });
}

// Dedupe display phrases. Repeated phrases cannot identify a unique location.
function distinctEntries(entries, key) {
  const phrases = new Map();
  for (const entry of entries) {
    const previous = phrases.get(entry[key]);
    if (previous) previous.shared = true;
    else phrases.set(entry[key], { entry, shared: false });
  }
  return [...phrases.values()].map(({ entry, shared }) => shared ? { [key]: entry[key], why: entry.why } : entry);
}

// Count the serialized JSON's UTF-8 bytes, including escapes and astral characters.
function jsonBytes(value) {
  let bytes = 0;
  for (const char of JSON.stringify(value)) {
    const code = char.codePointAt(0);
    bytes += code <= 0x7f ? 1 : code <= 0x7ff ? 2 : code <= 0xffff ? 3 : 4;
  }
  return bytes;
}

function decorate(input) {
  const { command, reply, read, held } = input;
  if (!gate(command, reply) || held !== false || !object(read) || read.exact !== false || !Array.isArray(read.controls)) return reply;
  const eligible = read.controls.filter(control => chromeEntries([control]).length > 0);
  const ranked = rank(command.phrase, eligible);
  if (ranked.length === 0) return reply;
  const entries = distinctEntries(chromeEntries(ranked), 'phrase').slice(0, 6);
  if (entries.length === 0) return reply;
  const next = own(reply, 'next') || !publicOutput(PHRASE_MISS_NEXT) ? {} : { next: PHRASE_MISS_NEXT };
  const before = jsonBytes(reply);
  while (entries.length > 0) {
    const answer = { ...reply, alike: entries, ...next };
    if (jsonBytes(answer) - before <= 600) return answer;
    entries.pop();
  }
  return reply;
}

function account(input) {
  if (Array.isArray(input.ranked)) {
    const kept = input.ranked.filter(control => !unavailable(control) && accountEntries([control]).length > 0);
    if (kept.some(control => control.exact === true)) return { standAside: true };
    const entries = accountEntries(kept);
    const alike = distinctEntries(entries, 'label').slice(0, 6);
    while (alike.length && jsonBytes({ alike }) - 1 > 600) alike.pop();
    return { standAside: false, alike };
  }
  const command = input.command;
  if (!object(command) || typeof command.phrase !== 'string' || command.pick !== undefined || command.within !== undefined
    || content(command.phrase).length === 0) return { standAside: true };
  const candidates = (Array.isArray(input.candidates) ? input.candidates : []).map((candidate, at) => ({ ...candidate,
    at: Number.isSafeInteger(candidate?.at) ? candidate.at : at,
    exact: typeof candidate?.exact === 'boolean' ? candidate.exact : literal(named(candidate), command.phrase) }));
  return { standAside: false, ranked: rank(command.phrase, candidates.filter(control => accountEntries([control]).length > 0)) };
}

export function phraseMiss(input = {}) {
  if (input.op === 'displayNames') return { names: (Array.isArray(input.names) ? input.names : [])
    .filter(name => typeof name === 'string').map(redactOutput) };
  if (input.op === 'nearest') return controlNameMatch({ op: 'nearest', phrase: input.phrase,
    names: (Array.isArray(input.names) ? input.names : []).filter(name => typeof name === 'string').map(redactOutput) });
  if (input.op === 'words') return { words: [...new Set(content(input.phrase))], phrase: normalizeWords(input.phrase) };
  if (input.op === 'gate') return gate(input.command, input.reply);
  if (input.op === 'rank') return rank(input.phrase, input.controls);
  if (input.op === 'decorate') return decorate(input);
  if (input.op === 'account') return account(input);
  return { error: 'unknown_op' };
}
