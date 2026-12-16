// Pure interface words for miss replies only. The two functions are self-contained
// so the bounded page reader can inline the same rules without a module closure.
import { withControlName } from './control-name.mjs';
export const STOPWORDS = Object.freeze(['a', 'an', 'the', 'of', 'in', 'on', 'at', 'to', 'for', 'and', 'or', 'by',
  'with', 'from', 'my', 'your', 'this', 'that', 'it', 'is', 'me', 'us']);

export const GUARDS = Object.freeze([
  [['accept', 'agree', 'allow'], ['reject', 'decline', 'deny']],
  [['sign in'], ['sign up', 'register', 'create account']],
  [['sign in', 'log in', 'login'], ['sign out', 'log out', 'logout']],
  [['next'], ['previous', 'back']], [['open'], ['close']], [['enable'], ['disable']],
  [['show'], ['hide']], [['add'], ['remove']], [['subscribe'], ['unsubscribe']],
  [['increase'], ['decrease']], [['yes'], ['no']], [['on'], ['off']],
].map(pair => Object.freeze(pair.map(side => Object.freeze(side)))));

// ONE NAME FORM (0.10.5): a name's or a phrase's words are read in the one name form (format characters out, every
// space a space, a trailing key chord the hint) after NFKC; its source holds controlName's own (withControlName).
export const normalizeWords = withControlName(function normalizeWords(text) {
  const controlName = __APC_CONTROL_NAME__;
  const exceptions = new Set(['news', 'series', 'species', 'always']);
  return controlName(`${text ?? ''}`.normalize('NFKC')).name.toLowerCase().replace(/&/gu, ' and ')
    .replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(/\s+/u).filter(Boolean).map(word => {
      if (word.length < 4 || exceptions.has(word) || /(?:ss|us|is)$/u.test(word)) return word;
      if (word.length >= 5 && /ies$/u.test(word)) return `${word.slice(0, -3)}y`;
      if (/(?:sses|xes|zes|ches|shes)$/u.test(word)) return word.slice(0, -2);
      return word.length >= 5 && word.endsWith('s') ? word.slice(0, -1) : word;
    }).join(' ');
});

export function overlapParts(words) {
  const out = [];
  const add = word => { if (word && !out.includes(word)) out.push(word); };
  const list = Array.isArray(words) ? words : `${words ?? ''}`.split(/\s+/u);
  for (const value of list) {
    const word = `${value ?? ''}`;
    add(word);
    if (/\p{L}/u.test(word) && /\p{N}/u.test(word)) {
      for (const part of word.match(/\p{L}+|\p{N}+/gu) ?? []) add(part);
    }
  }
  return out;
}

export function uiVocabulary(input = {}) {
  if (input.op === 'normalize') return normalizeWords(input.text);
  if (input.op === 'overlap') return overlapParts(input.words);
  if (input.op === 'guard') {
    const phrase = ` ${normalizeWords(input.phrase)} `, name = ` ${normalizeWords(input.name)} `;
    const has = (text, side) => side.some(words => text.includes(` ${normalizeWords(words)} `));
    return GUARDS.some(([left, right]) => (has(phrase, left) && has(name, right))
      || (has(phrase, right) && has(name, left)));
  }
  return { error: 'unknown_op' };
}
