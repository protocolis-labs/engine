// FORMVERIFY1812 (owner, 18 Dec 2026, Greenhouse report): a structured box may show what it was given in its own
// display form, 2025550146 as (202) 555-0146. One generic rule decides whether the box holds the requested value:
// the same significant characters, in the same order, once only display separators are removed. Nothing per site or
// per widget. Zero I/O.
//
//   'exact'               the same text (as the engine's ordinary comparison reads it)
//   'display_punctuation' the same significant characters; only separators were added or removed
//   'ambiguous'           the box may hold it but cannot be read as such (a mask glyph, or characters the page put in
//                         front, such as a country code): never a fill, never a failure: unconfirmed
//   'different'           anything else, and every box that is not structured

const SEPARATORS = /[\s  -​  　\-‐-―.\/()]/gu;
const MASK = /[•●∙·*_]|(?<![a-z])x{2,}(?![a-z])/iu;
const EXTENSION = /\s*(?:ext\.?|extension|x|#)\s*(\d{1,8})\s*$/iu;
// A value the rule may read: digits, letters (a postcode), '+', separators, and an extension at the end.
const STRUCTURED_VALUE = /^[+]?[\p{L}\p{N}\s \-‐-―.\/()]{1,64}$/u;

const plain = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();

/** The significant characters: letters, digits and a leading '+', with an extension kept as 'x' + its digits. */
export function significantCharacters(value) {
  let text = plain(value);
  let extension = '';
  const ext = EXTENSION.exec(text);
  if (ext) { extension = `x${ext[1]}`; text = text.slice(0, ext.index); }
  const plus = text.startsWith('+') ? '+' : '';
  const body = text.replace(/^\+/u, '').replace(SEPARATORS, '');
  if (!/^[\p{L}\p{N}]*$/u.test(body)) return null; // a character that is neither significant nor a separator
  return `${plus}${body}${extension}`;
}

/**
 * Telephone punctuation is not neutral in ordinary text, amounts, identifiers or codes.
 */
export function structuredControl({ type = '', inputMode = '', autocomplete = '' } = {}) {
  const tokens = `${autocomplete ?? ''}`.toLowerCase().split(/\s+/u);
  if (tokens.includes('one-time-code') || !['', 'text', 'tel'].includes(`${type}`.toLowerCase())) return false;
  return `${type}`.toLowerCase() === 'tel' || `${inputMode}`.toLowerCase() === 'tel'
    || tokens.some(token => /^tel(?:-national|-local|-area-code|-country-code)?$/u.test(token));
}

/**
 * Does the box hold the requested value? `structured` is the control's own fact (structuredControl), or that the page
 * itself rewrote the value while it was typed (a formatter), for a value the rule can read.
 */
export function displayEquivalence(requested, observed, { structured = false } = {}) {
  if (plain(requested) === plain(observed)) return 'exact';
  if (!structured || !STRUCTURED_VALUE.test(`${requested ?? ''}`.trim().replace(EXTENSION, ''))) return 'different';
  const want = significantCharacters(requested);
  if (!want || want === '+') return 'different';
  if (MASK.test(`${observed ?? ''}`)) return 'ambiguous';
  if (!numberish(observed) || [requested, observed].some(value => /^[-‐-―]/u.test(plain(value)))) return 'different';
  const got = significantCharacters(observed);
  if (got === null) return 'different';
  if (got === want) return 'display_punctuation';
  // An explicit country prefix the box dropped: perhaps the same number, but no longer said as asked.
  if (want.startsWith('+') && got === want.slice(1)) return 'ambiguous';
  // Characters the page put in front (a country code it added): the same number, perhaps; unreadable as such.
  const wantDigits = want.replace(/^\+/u, '');
  if (got.length > want.length && got.endsWith(wantDigits) && /^[+\d]+$/u.test(got.slice(0, got.length - wantDigits.length))) return 'ambiguous';
  return 'different';
}

/** A value made only of digits, a leading '+', separators and an extension: a number however the box shows it. */
export const numberish = value => /^\+?[\d\s\u00a0\-\u2010-\u2015.\/()]{1,40}(?:\s*(?:ext\.?|extension|x|#)\s*\d{1,8})?$/iu.test(`${value ?? ''}`.trim())
  && /\d/u.test(`${value ?? ''}`);

/** True when the box holds the value: exactly, or in its display form. */
export const holdsDisplayed = (requested, observed, facts) => ['exact', 'display_punctuation'].includes(displayEquivalence(requested, observed, facts));
