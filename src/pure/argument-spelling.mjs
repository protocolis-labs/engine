// Argument spelling only: JSON in, JSON out; never page data or effects.
import { browserKeyRefusal, keyCombination } from './key-combination.mjs';

export const FIELDS_MAX = 9;
export const TYPE_WORDS = Object.freeze(['string', 'str', 'integer', 'int', 'float', 'double', 'decimal', 'boolean', 'bool', 'array', 'object']);
export const NUMBER_WORDS = Object.freeze(['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen', 'nineteen', 'twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety', 'hundred', 'thousand', 'million', 'dozen']);
export const ORDINAL_WORDS = Object.freeze(['first', 'second', 'third', 'fourth', 'fifth', 'sixth', 'seventh', 'eighth', 'ninth', 'tenth', 'eleventh', 'twelfth', 'thirteenth', 'fourteenth', 'fifteenth', 'sixteenth', 'seventeenth', 'eighteenth', 'nineteenth', 'twentieth', 'thirtieth', 'fortieth', 'fiftieth', 'sixtieth', 'seventieth', 'eightieth', 'ninetieth', 'hundredth', 'thousandth', 'millionth', 'nth']);
export const POSITION_WORDS = Object.freeze(['last', 'final', 'finally', 'penultimate', 'end', 'bottom', 'top', 'start', 'beginning', 'initial', 'middle', 'mid', 'center', 'centre', 'half', 'halfway', 'quarter', 'head', 'tail', 'lower', 'upper', 'lowest', 'highest', 'latest', 'newest', 'oldest', 'earliest', 'next', 'previous', 'prev', 'prior', 'former', 'latter', 'subsequent', 'rest', 'remaining', 'more', 'following', 'after', 'before', 'later', 'earlier', 'below', 'above', 'here', 'current', 'now', 'onward', 'onwards', 'forward', 'backward', 'back', 'page', 'index', 'offset', 'position', 'rank']);
export const PRESSABLE_NAMES = Object.freeze(['Enter', 'Escape', 'Tab', 'Shift+Tab', 'Space', 'Backspace', 'Delete', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'PageUp', 'PageDown', 'Home', 'End']);
export const CORRECTIONS = Object.freeze({
  chord: 'press takes one key and no chord but Shift+Tab: Home or End moves within the focused field or list, scroll {"to":"top"} or {"to":"bottom"} moves the page, fill chooses a select\'s option',
  fields: 'fields takes a list of names, not an object: send them as a list (its keys, or its values when those are column headers)',
  waitFor: 'then "waitFor" needs the words to wait for beside it ("text":"…")',
  within: 'scroll takes no within: its to is looked for over the whole page; give words that only that place says',
  from: 'from takes the record number (1–200) alone',
});
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const fold = value => value.trim().toLowerCase();
const numericString = value => typeof value === 'string' && /^[0-9]{1,7}$/u.test(value.trim());
const compound = word => /^(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)(?:one|two|three|four|five|six|seven|eight|nine|first|second|third|fourth|fifth|sixth|seventh|eighth|ninth)$/u.test(word);
const positional = word => /\p{Nd}/u.test(word) || NUMBER_WORDS.includes(word) || ORDINAL_WORDS.includes(word)
  || POSITION_WORDS.includes(word) || compound(word)
  || /(?:st|nd|rd|th)$/u.test(word) && (NUMBER_WORDS.includes(word.replace(/(?:st|nd|rd|th)$/u, '')) || compound(word.replace(/(?:st|nd|rd|th)$/u, '')));

function fieldsSpelling(value, limit = FIELDS_MAX) {
  let fields = value; let warning = null;
  if (record(value)) {
    const keys = Object.keys(value);
    const accepted = keys.every(key => value[key] === '' || value[key] === true || value[key] === null
      || typeof value[key] === 'string' && (fold(value[key]) === fold(key) || TYPE_WORDS.includes(fold(value[key]))));
    fields = keys.length ? keys : undefined;
    warning = accepted
      ? (keys.length ? 'fields: an object; its keys taken as the names' : 'fields: an empty object; the default fields read')
      : 'fields: an object; its keys taken as the names; values ignored';
  } else if (typeof value === 'string') fields = value.split(/[,;]/u).map(part => part.trim()).filter(Boolean);
  else if (value === true) { fields = undefined; warning = 'fields: true; the default fields read'; }
  if (Array.isArray(fields) && fields.length > limit
    && fields.slice(0, limit).every(name => typeof name === 'string' && name.length <= 40)) {
    const cut = fields.length === limit + 1 ? 'field 10 left out' : `fields 10–${fields.length} left out`;
    warning = warning ? `${warning}; ${cut}` : cut;
    fields = fields.slice(0, limit);
  }
  return { fields, warning };
}

export function argumentSpelling(input) {
  const original = input?.command;
  if (input?.op !== 'spell' || !record(original) || original.op === 'identityPage') return { command: original, warnings: [], correction: null };
  const command = { ...original }; const takes = new Set(input.takes ?? []); const warnings = [];
  const answer = correction => ({ command, warnings, correction });
  if (command.op === 'eval' && command.source === undefined && command.expression === undefined) {
    const keys = ['js', 'code', 'script', 'javascript', 'expr'].filter(key => Object.hasOwn(command, key));
    if (keys.length === 1 && typeof command[keys[0]] === 'string' && command[keys[0]].trim()) {
      command.source = command[keys[0]]; delete command[keys[0]];
    }
  }
  const spellFields = (holder, limit = FIELDS_MAX) => {
    if (!Object.hasOwn(holder, 'fields')) return null;
    const spelled = fieldsSpelling(holder.fields, limit);
    if (spelled.correction) return spelled.correction;
    if (spelled.fields === undefined) delete holder.fields; else holder.fields = spelled.fields;
    if (spelled.warning && !warnings.includes(spelled.warning)) warnings.push(spelled.warning);
    return null;
  };
  // A string identity routes to the page owner, even beside from:"data".
  const dataPath = command.from === 'data' && typeof command.identityId !== 'string';
  if (command.op === 'extract' && (!dataPath || Array.isArray(command.fields))) {
    const correction = spellFields(command, dataPath ? Infinity : FIELDS_MAX);
    if (correction) return answer(correction);
  }
  if (takes.has('then')) {
    if (typeof command.then === 'string' && ['null', 'none', ''].includes(fold(command.then))) {
      delete command.then; warnings.push('ignored parameter then: names no view');
    }
    if (command.then === 'extract') { const correction = spellFields(command); if (correction) return answer(correction); }
    else if (record(command.then)) {
      if (command.then.op === 'extract') {
        command.then = { ...command.then }; const correction = spellFields(command.then); if (correction) return answer(correction);
      } else if (record(command.then.extract)) {
        command.then = { ...command.then, extract: { ...command.then.extract } };
        const correction = spellFields(command.then.extract); if (correction) return answer(correction);
      }
    }
    if (command.then === 'waitFor' && command.text === undefined) return answer(CORRECTIONS.waitFor);
    if (command.then === 'find' && command.text === undefined
      && (command.op === 'clickPhrase' || !takes.has('text'))
      && !(command.op === 'scroll' && typeof command.to === 'string')) {
      const keys = ['find', 'query', 'words'].filter(key => Object.hasOwn(command, key));
      if (keys.length === 1 && typeof command[keys[0]] === 'string' && command[keys[0]].trim()) {
        command.text = command[keys[0]]; delete command[keys[0]];
      }
    }
  }
  if (command.op === 'press' && typeof command.key === 'string') {
    const compact = command.key.toLowerCase().replace(/\s+/gu, '');
    const aliases = { __proto__: null, right: 'ArrowRight', left: 'ArrowLeft', up: 'ArrowUp', down: 'ArrowDown', esc: 'Escape', return: 'Enter', spacebar: 'Space', del: 'Delete', pgup: 'PageUp', pgdn: 'PageDown' };
    if (/^shift(?:\+|-|\s)+tab$/iu.test(command.key.trim())) command.key = 'Shift+Tab';
    else if ((command.key.trim().split(/[+\s-]+/u).length > 1
      && command.key.trim().split(/[+\s-]+/u).some(part => /^(?:control|ctrl|alt|option|opt|meta|cmd|command|super|win|shift|mod)$/iu.test(part)))
      || /[⌘⌥⇧⌃]/u.test(command.key)) {
      // KEYS (0.10.5 row 2): a combination is passed on in one spelling; whether the page takes it (a control that
      // declares it, or Mod+Enter into a named field) is the page's to say. The browser's own reserved keys are
      // refused here, by name, before any page is read; a spelling of no combination is refused as today.
      const combination = keyCombination(command.key);
      if (combination === null) return answer(CORRECTIONS.chord);
      const reserved = browserKeyRefusal(combination);
      if (reserved !== null) return answer(reserved);
      command.key = combination.text;
    }
    else command.key = aliases[compact] ?? PRESSABLE_NAMES.find(name => name.toLowerCase() === compact) ?? command.key;
  }
  if (command.op === 'scroll' && command.within !== undefined) return answer(CORRECTIONS.within);
  if (command.op === 'finish' && command.what !== undefined && command.from !== undefined) {
    if (typeof command.from === 'string') {
      const from = command.from.normalize('NFKC').trim();
      if (/^[0-9]{1,7}$/u.test(from)) command.from = Number(from);
      else if (from.toLowerCase().split(/[^\p{L}\p{N}]+/u).some(positional)) return answer(CORRECTIONS.from);
      else { delete command.from; warnings.push('ignored parameter from: not a record number'); }
    } else if (command.from === null || typeof command.from === 'boolean' || record(command.from)) {
      delete command.from; warnings.push('ignored parameter from: not a record number');
    }
  }
  for (const key of ['ms', 'timeoutMs', 'replyTimeoutMs']) if (takes.has(key) && numericString(command[key])) command[key] = Number(command[key].trim());
  return answer(null);
}
