// R11 (0.10.4, "two lower gears agree"): is gear 2's answer, asked without gear 1's, the SAME answer as gear 1's?
// Pure: strings in, a boolean out; no I/O, clock or state. The gearbox reads only the boolean (it never reads words).
//
// STRICT (main's ruling after the review, 16 Nov 2026): a false agreement costs a wrong answer, a false disagreement only
// today's behaviour. Two answers are the same only if their forms are equal, the form being the text after:
//   1. Unicode NFC (canonical composition only: no compatibility folding, so 10² is not 102, １２ is not 12);
//   2. trimming, and every run of white space collapsed to one space;
//   3. one pair of surrounding quotes removed ("…", '…', “…”, ‘…’, «…», `…`), then trimmed again;
//   4. one final full stop removed (not from "..", and never the clip mark …);
//   5. CASE-SENSITIVE throughout (REVIEW-2 R2, main's ruling): the one exception is the first character of the whole
//      answer, lower-cased only where it begins a capitalised word (a lower-case letter next, no capital after it):
//      "The answer" = "the answer", "Apple" = "apple"; but MB / Mb, GB / Gb, pH / PH, US / us, Size M / Size m,
//      ID: abc / ID: ABC, and a one-letter M / m all differ.
// Everything else must be equal character for character: every digit (1,200 is not 1200; 3.50 is not 3.5; 07 is not 7;
// numbers of any length, so beyond 15 digits too, compare as the digit strings they are), every sign and operator
// (+ - − – — ± ~ < > ≤ ≥ * ^ × /), bracket, currency or unit symbol, superscript, a trailing + or …, and punctuation
// other than the one final full stop. An empty form is never the same as anything.
const QUOTES = [['"', '"'], ["'", "'"], ['“', '”'], ['‘', '’'], ['«', '»'], ['`', '`']];

export function answerForm(text) {
  if (typeof text !== 'string') return null;
  let form = text.normalize('NFC').trim().replace(/\s+/gu, ' ');
  for (const [open, close] of QUOTES) {
    if (form.length >= open.length + close.length && form.startsWith(open) && form.endsWith(close)) {
      form = form.slice(open.length, form.length - close.length).trim();
      break;
    }
  }
  if (form.endsWith('.') && !form.endsWith('..')) form = form.slice(0, -1).trimEnd();
  if (!form) return null;
  const first = form.split(' ')[0];
  return /^\p{Lu}\p{Ll}[^\p{Lu}\p{Lt}]*$/u.test(first) ? form[0].toLowerCase() + form.slice(1) : form;
}

export function sameAnswer(a, b) {
  const left = answerForm(a), right = answerForm(b);
  return left !== null && left === right;
}
