// Only the native-select decision uses numeric labels and DOM option values,
// and only where main's own text rules chose nothing.
// ONE NAME FORM (0.10.5 switch 2): an option's text and the value in the one name form (src/pure/control-name.mjs), on
// both sides: exact is nameKeys(option) holding nameKey(value) (a written hint must be the option's own); the complete
// words are the name's words (a key hint is no word of it), and there too a hint the value writes must be the option's
// own (hintAgrees, the same written-hint rule; the reader's C1, 20 Nov).
import { controlName, countedChoice, hintAgrees, nameKey, nameKeys } from './pure/control-name.mjs';
import { matchSelectOption } from './pure/select-option-match.mjs';

// SELECTFILL01431: `meaning` (what the field's own words say its value is: month, year, country, state, phone-code; null
// lets the option list speak for itself; not given: no such step, as before). `settings`: the shared rule's own, for that
// step: `numbers: false` where the field's own words name something that is no date (twelve options 1-12 under
// "Tickets" are no months; the attack's F4), `locales` (the page's language, for a month's name in it).
export function nativeSelectChoice(options, value, pick, meaning = undefined, settings = {}) {
  const words = text => controlName(`${text ?? ''}`.normalize('NFKC')).name.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
  const wanted = nameKey(value), asked = words(value);
  if (Number.isSafeInteger(pick)) return { choice: options.find(option => option.index === pick) ?? null, near: [] };
  // Main's rules: an option that says exactly the value; else the one whose
  // complete words are the value's (punctuation and order aside). Complete
  // words keep "1" from "10", and Economy from Premium Economy.
  const exact = options.filter(option => wanted !== '' && nameKeys(option.text).includes(wanted));
  const containing = options.filter(option => {
    if (!hintAgrees(option.text, value)) return false;
    const rest = words(option.text);
    return asked.length > 0 && asked.every(word => { const at = rest.indexOf(word); if (at < 0) return false; rest.splice(at, 1); return true; });
  });
  const pool = exact.length ? exact : containing;
  const choice = pool.length === 1 && (exact.length === 1 || words(pool[0].text).length === asked.length) ? pool[0] : null;
  if (choice) return { choice, near: pool };
  // SELECTFILL01431, where main's own words chose nothing: the one shared rule's MEANING step (src/pure/
  // select-option-match.mjs), before the option's number or value attribute. A month asked as 07 or Jul is the option
  // shown as July, a year asked as 2028 the one shown as 28, a country asked as USA the one shown as United States; a
  // list valued 0-11 and shown as the twelve months takes "1" as January (what is shown), not as the value 1. Only one
  // option alone; two leave the choice to the rules below.
  // (An option that cannot be chosen is no choice of that step (the attack's F9): the rules below still name it, and its
  // refusal says it is disabled. Two options that mean different things for the value are both named (F10): `ambiguous`,
  // never a near match on one of them.)
  if (meaning !== undefined && exact.length === 0) {
    const meant = matchSelectOption(options.map(option => ({ value: option.value, text: option.text, disabled: option.disabled === true })), value, meaning,
      { ...(settings?.numbers === false ? { numbers: false } : {}), ...(Array.isArray(settings?.locales) ? { locales: settings.locales } : {}), steps: ['meaning'] });
    if (meant.state === 'chosen') return { choice: options[meant.index], near: [options[meant.index]] };
    if (meant.state === 'ambiguous') return { choice: null, near: meant.indexes.map(index => options[index]) };
  }
  // K25, where those chose nothing: the number a person reads ("4" →
  // "4 people"), then the option's own value attribute ("US" → United States)
  // when no option reads that number.
  const numbered = exact.length === 0 && /^\d+$/u.test(wanted)
    ? options.filter(option => /^\s*(\d+(?:\.\d+)?)(?=\s|$|[^\p{L}\p{N}])/u.exec(option.text)?.[1] === wanted) : [];
  if (numbered.length === 1) return { choice: numbered[0], near: numbered };
  const values = exact.length === 0 && numbered.length === 0 ? options.filter(option => option.value === value) : [];
  if (values.length === 1) return { choice: values[0], near: values };
  // H10 (0.10.5, additive only), where all of those chose nothing: the one option whose NAME before its count in words the
  // value names, unique among the options (countedChoice: "Lisbon" for "Lisbon: 2,036 properties"). The value's own words
  // are never stripped.
  const counted = countedChoice(options.map(option => option.text), wanted);
  if (counted >= 0) return { choice: options[counted], near: [options[counted]] };
  return { choice: null, near: pool.length ? pool : options.filter(option => wanted && nameKey(option.text).includes(wanted)) };
}
