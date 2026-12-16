// ONE NAME FORM (0.10.5 reliability row 1): the one normal form of a control's name, used on BOTH sides of every
// place that compares a control's name with words from the agent (the phrase matcher, the commit guard, press / fill /
// submit by label, within, the nearest list, the condition and facet readers).
// - Format characters (\p{Cf}: zero widths, joiners, bidi embeddings and isolates, LRM/RLM, BOM, soft hyphen) are
//   removed: they are no part of what a name says.
// - Every kind of space (\p{Zs}, and every JS \s: no-break, narrow, figure, tab, line breaks) is a space; runs are
//   one space; the ends are trimmed.
// - One trailing key chord in brackets, made only of key names, modifiers, single keys and key symbols joined by "+",
//   "-" or spaces, with at least one modifier or named key, is the name's key HINT, not a word of it:
//   "Send (⌘Enter)" is {name: "Send", hint: "⌘Enter"}; "(Ctrl+Enter)", "(⌘↩)", "(Esc)", "(F5)" are chords;
//   "(Enter)", "(Home)", "(Alt)", "(Enter account)", "(2)", "(A)" are not (the grammar below). A name that is nothing but
//   a chord keeps it as its name.
// - `text` is the same words with the hint kept: the one TEXT form, for page words (find, conditions, facets,
//   shortcut legends), where a hint is no hint (main, 19 Nov 18:43Z: a hint belongs to a control's name only).
// So controlName(text) is {name, hint, text}; name and text differ only by the hint.
// Case, compatibility forms (NFKC) and punctuation are each comparer's own, before or after this, as today: they are
// not what every comparer agrees on (the punctuation fold reads U+2033 before NFKC). A chord is read case-insensitively
// and after NFKC of its own letters, so a comparer that folds case or NFKC first gets the same split.
// Pure and self-contained (no imports, no outer names): pages and self-contained rules inline its source
// (composeSecretPageFunction's __APC_CONTROL_NAME__, withControlName below).
// (H11, 0.10.5: its first step, the one TEXT form, is controlText below, composed into it: one source. A bounded page
// read that needs only the text form carries controlText alone, __APC_CONTROL_TEXT__, and stays under the read's bound.)
// (H14, 0.10.5: the hint grammar is controlChord below, composed into it: one source. `withChord`: the answer also
// carries the hint's ONE spelling, `chord` (controlChord's), read in the same pass: the keys and the written-hint checks
// ask for it; every other caller gets exactly {name, hint, text}, the hint as written.)
export const controlName = withControlName(function controlName(text, withChord = false) {
  const controlText = __APC_CONTROL_TEXT__, controlChord = __APC_CONTROL_CHORD__;
  const spaced = controlText(text);
  const found = /\s*[([]([^()[\]]{1,32})[)\]]$/u.exec(spaced);
  const chord = found === null ? null : controlChord(found[1]);
  const name = chord === null ? '' : spaced.slice(0, found.index).trim();
  if (name.length === 0) return { name: spaced, hint: null, text: spaced };
  return withChord === true ? { name, hint: found[1].trim(), text: spaced, chord } : { name, hint: found[1].trim(), text: spaced };
});

// The one TEXT form alone: format characters (\p{Cf}) out, every kind of space one space, the ends trimmed; no hint is
// read. controlName's own first step (composed into it above), and all a reader of page words in the text form needs.
// (Self-contained: a page function inlines it as __APC_CONTROL_TEXT__, through withControlName.)
export function controlText(text) {
  return `${text ?? ''}`.replace(/\p{Cf}/gu, '').replace(/[\p{Zs}\s]+/gu, ' ').trim();
}

// THE HINT GRAMMAR (ruled 20 Nov 2026), as its own function: whether a bracket's inside is a key chord, and the chord's
// ONE spelling. A trailing bracket is a key hint only when it is unambiguously a shortcut: a modifier WITH a key
// ("Ctrl+B", "Alt+F4", "Shift+Tab", "Ctrl+Shift+K"), a key SYMBOL ("⌘Enter", "⌘Z", "↵"), a function key ("F5"), or a
// named key that is no everyday word ("Esc", "Escape", "Backspace", "PgUp", "PgDn", "Del", "Ins"). A LONE everyday word
// ("Home", "End", "Up", "Tab", "Enter", "Delete", "Page Up", …) or a LONE modifier ("Alt", "Shift", …) is part of the
// name: "Phone (Home)", "Photo (Alt)". null when the inside is no chord.
// A chord's one spelling (H14, 0.10.5): its keys in order, NFKC and lower case, joined by "+" whatever separated them
// ("Ctrl-Enter", "Ctrl + Enter", "Ctrl+Enter"), each modifier by one name for its word, aliases and symbol (the ONE
// CHORD VOCABULARY). The grammar decides first, so no alias makes a lone word a hint, and only a chord is respelled:
// name text never is.
// ONE CHORD VOCABULARY (ruled 20 Nov): each modifier's word, alias and symbol are one: Ctrl = Control = ⌃; Shift = ⇧;
// Alt = Option = Opt = ⌥; Meta = Cmd = Command = Win = Super = ⌘. A lone symbol chord keeps its symbol (a lone word is
// no chord: "(Ctrl)" is a name, "(⌃)" a hint; their keys never meet).
// (0.10.6: the key tables are constant strings, a token is in one when " token " is: nothing is built per call, the
// function stays self-contained for every copy composed into a page, and nothing outside it can change them. A token
// is letters and digits only, or one key symbol, so the spaced lookup is exact.)
// (Self-contained: controlName and the keys inline it as __APC_CONTROL_CHORD__, through withControlName.)
export function controlChord(value) {
  const MODIFIERS = ' ctrl control cmd command alt option opt shift meta win super ';
  const KEYS = ' enter return esc escape tab space backspace del delete ins insert home end pgup pgdn pageup pagedown up down left right ';
  const OWN = ' esc escape backspace pgup pgdn del ins ';
  const listed = (table, token) => table.includes(` ${token} `);
  const SYMBOLS = '⌘⌥⇧⌃↵⏎↩⌫⎋⇥';
  const inside = `${value ?? ''}`.normalize('NFKC').toLowerCase().trim().replace(/\bpage\s*up\b/gu, 'pageup').replace(/\bpage\s*down\b/gu, 'pagedown');
  // (The two patterns are literals, compiled once, not built per call: their symbol class is SYMBOLS', as a row checks.)
  const tokens = inside.match(/[⌘⌥⇧⌃↵⏎↩⌫⎋⇥]|[a-z0-9]+/gu) ?? [];
  const rest = inside.replace(/[⌘⌥⇧⌃↵⏎↩⌫⎋⇥]|[a-z0-9]+|[+\-\s]/gu, '');
  const fkey = token => /^f(?:[1-9]|1\d|2[0-4])$/u.test(token);
  const symbol = token => SYMBOLS.includes(token);
  const key = token => listed(KEYS, token) || fkey(token) || /^[a-z0-9]$/u.test(token);
  if (tokens.length === 0 || rest !== '' || !tokens.every(token => listed(MODIFIERS, token) || key(token) || symbol(token))) return null;
  const chord = tokens.some(symbol) || (tokens.some(token => listed(MODIFIERS, token)) && tokens.some(key))
    || (tokens.length === 1 && (fkey(tokens[0]) || listed(OWN, tokens[0])));
  if (!chord) return null;
  const alias = token => (listed(' control ⌃ ', token) ? 'ctrl' : token === '⇧' ? 'shift' : listed(' cmd command meta win super ', token) ? '⌘'
    : listed(' option opt alt ', token) ? '⌥' : token);
  return tokens.length === 1 ? tokens[0] : tokens.map(alias).join('+');
}

// The key of the agent's words for the matchers that fold compatibility forms and case (the phrase matcher, the label
// matcher, the phrase lists): NFKC, the one name form, lower case, and the hint the agent wrote, if any, as
// "name (hint)". On text with no format character and no key hint it is exactly their former key (NFKC, every \s run
// one space, trimmed, lower case).
// (Self-contained: a page function inlines it as __APC_NAME_KEY__, through withControlName.)
// (H14: the hint in its one spelling, controlChord's: "Ctrl-Enter" and "Control + Enter" key as "ctrl+enter".)
export const nameKey = withControlName(function nameKey(text) {
  const controlName = __APC_CONTROL_NAME__;
  const { name, hint, chord } = controlName(`${text ?? ''}`.normalize('NFKC'), true);
  return (hint === null ? name : `${name} (${chord})`).toLowerCase();
});

// The keys a control's name answers to (main, 19 Nov 18:43Z, 1b): its name, and its name with its own hint. Words
// without a hint (nameKey) equal the first whatever the hint; words with a hint equal only the second, so the hint
// written must be the control's own. A name without a hint has one key, its former one.
// (Self-contained: a page function inlines it as __APC_NAME_KEYS__, through withControlName.)
export const nameKeys = withControlName(function nameKeys(text) {
  const controlName = __APC_CONTROL_NAME__;
  const { name, hint, chord } = controlName(`${text ?? ''}`.normalize('NFKC'), true);
  const bare = name.toLowerCase();
  return hint === null ? [bare] : [bare, `${name} (${chord})`.toLowerCase()];
});

// The written-hint rule (main, 19 Nov 18:43Z, 1b) for a comparer that matches PART of a name (complete words, a word
// set): words that write no hint agree with any control; words that write one agree only with a control whose own hint
// it is, decided exactly as for a whole name: nameKeys(control) holds that control's name with the written hint
// (nameKey). Another hint, or a hint the control lacks, does not agree; the same chord in another spelling does (H14:
// the keys read a chord in controlChord's one spelling).
// (Self-contained, built on nameKey and nameKeys through withControlName.)
export const hintAgrees = withControlName(function hintAgrees(control, words) {
  const controlName = __APC_CONTROL_NAME__, nameKey = __APC_NAME_KEY__, nameKeys = __APC_NAME_KEYS__;
  const written = controlName(`${words ?? ''}`.normalize('NFKC')).hint;
  if (written === null) return true;
  const own = controlName(`${control ?? ''}`.normalize('NFKC'));
  return own.hint !== null && nameKeys(control).includes(nameKey(`${own.name} (${written})`));
});

// THE ONE COUNT NORMALISER (H10 round 4, the reader's R3-D1): the text a count is read from, for every reader of a count
// and every twin check, so they cannot drift: NFKC first (fullwidth and superscript digits become ASCII), trimmed, then
// every other Unicode decimal digit mapped to its ASCII value by its place in its block of ten ("١٢", "१२" → "12"). The
// engine's established count reader (mappingText, src/browser-page-facets.mjs) is this function; optionCount and
// countlessKeys read through it before any digit test. (ASCII digits are their own value, so only the others are mapped.)
// (HIDDENMARKS01431, refine: and no format character, by the one rule for compared text, directly after NFKC: a count a
// direction mark follows, "Acme (3)[PDI]", or whose digits a word joiner parts, "(1[WJ]2)", is the same count.)
// (Self-contained: a page function inlines it as __APC_COUNT_TEXT__, through withControlName.)
export const countText = withControlName(function countText(text) {
  return `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').trim().replace(/(?![0-9])\p{Nd}/gu, digit => {
    let start = digit.codePointAt(0);
    while (start > 0 && /\p{Nd}/u.test(String.fromCodePoint(start - 1))) start -= 1;
    return String((digit.codePointAt(0) - start) % 10);
  });
});

// H10 (0.10.5; ADDITIVE ONLY, the coordinator's rule on the reader's review, 21 Nov): a COUNT written after an OPTION's
// name, in words: "Free cancellation: 2036 properties", "Lisbon · 1,204 results", "Pool - 12 hotels", "Porto (1,204
// properties)". A whole number (its thousands grouped by commas or not) and a thing a page counts, after a separator (":",
// "·", "|", a dash with a space before it) or in brackets, at the end; the option's name is what is before it. null when
// the text ends in no such count, and where the number is the option's meaning. Each of those is a named exclusion with
// its own row (tests/h10optioncount0105):
//   RANGE      a number a dash joins to another: "10 - 20 items", "Reviews: 50 - 100 reviews";
//   PAGE SIZE  a name that is the size of a page: "Show: 20 items", "Per page: 50 results", "Items per page | 24 items";
//   THRESHOLD  a number with a "+": "Popular | 500+ reviews", "Rating: 4+ reviews";
//   QUANTITY   a name that says how many go together ("Bundle (4 items)", "Quantity: 3 items", "Family pack (2 cars)",
//              "Season pass (10 matches)"), or a thing the option itself holds ("Raffle (5 entries)", "Choose: 2 options");
//   YEAR       a year that names models or styles: "Year: 2024 models", "Sedan - 2024 models", "Spring | 2024 styles";
//   MEASURE    a unit is no thing a page counts ("5 km", "3 nights", "2 rooms"); a dash with no space before it is no
//              separator ("Pool-12 hotels").
// Read on the page's OPTION text only, never on the agent's words. It never replaces the option's own text: its name is
// a SECOND key, below the option's own (optionNameKeys, countedChoice).
// (Self-contained, in the one TEXT form: a page function inlines it as __APC_OPTION_COUNT__, through withControlName.)
export const optionCount = withControlName(function optionCount(text) {
  const controlText = __APC_CONTROL_TEXT__, countText = __APC_COUNT_TEXT__;
  const NOUNS = ' item items product products result results listing listings match matches record records hit hits '
    + 'title titles vehicle vehicles car cars truck trucks home homes property properties rental rentals stay stays hotel hotels '
    + 'job jobs offer offers deal deals course courses event events model models style styles review reviews article articles '
    + 'post posts ';
  const QUANTITY = ' bundle bundles pack packs package packages set sets kit kits combo combos box boxes case cases bag bags '
    + 'pass passes quantity qty choose pick select ';
  const HOLDS = ' option options entry entries piece pieces unit units ';
  const YEARS = ' model models style styles edition editions collection collections release releases season seasons ';
  const value = countText(text);
  if (!/\d/u.test(value)) return null;
  const said = controlText(value);
  // (From the end: the count, then everything before it is the name; no lazy scan over the whole text. A separator, or
  // brackets: the first ends in the count's word, the second in a bracket, so at most one of them holds.)
  const sep = /(?:[:·|]|\s([-–—]))\s*(\d{1,3}(?:,\d{3})+|\d+)(\+?)\s+(\p{L}+)$/u.exec(said);
  const found = sep ?? /[([]\s*(\d{1,3}(?:,\d{3})+|\d+)(\+?)\s+(\p{L}+)\s*[)\]]$/u.exec(said);
  if (found === null) return null;
  const [number, plus, noun] = sep === null ? found.slice(1, 4) : sep.slice(2, 5);
  const thing = ` ${noun.toLowerCase()} `;
  const name = said.slice(0, found.index).trim();
  const named = name.toLowerCase().replace(/\s+/gu, ' ');
  const words = named.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  if (!/[\p{L}\p{N}]/u.test(name)) return null;
  if (plus !== '') return null; // THRESHOLD
  if (HOLDS.includes(thing) || words.some(word => QUANTITY.includes(` ${word} `))) return null; // QUANTITY
  if (!NOUNS.includes(thing)) return null; // MEASURE (and any word that is no thing a page counts)
  if (sep?.[1] !== undefined && /\d$/u.test(name)) return null; // RANGE
  if (/^(?:show(?:ing)?|display(?:ing)?|view(?:ing)?|limit|rows|(?:\p{L}+ )?per page|page size)$/u.test(named)) return null; // PAGE SIZE
  if (/^(?:19|20)\d\d$/u.test(number) && (YEARS.includes(thing) || words.some(word => /^(?:years?|seasons?|editions?|vintage)$/u.test(word)))) {
    return null; // YEAR
  }
  return { name, count: number.replace(/,/gu, '') };
});

// H10: the keys of an OPTION's NAME before a count in words (optionCount), or none where its text ends in no count: the
// second key, below the option's own text (nameKeys). The agent's words are keyed by nameKey alone: never stripped.
// (Self-contained: a page function inlines it as __APC_OPTION_NAME_KEYS__, through withControlName.)
export const optionNameKeys = withControlName(function optionNameKeys(text) {
  const nameKeys = __APC_NAME_KEYS__, optionCount = __APC_OPTION_COUNT__;
  const counted = optionCount(text);
  return counted === null ? [] : nameKeys(counted.name);
});

// H10 (round 3, the reader's R2-D1): the keys of the names an option's text reads as with a COUNT removed, in every form
// the engine reads a count: its established forms (mappingCount and the grade check, src/browser-page-facets.mjs:
// "Lisbon (12)", "Lisbon [12]", "Lisbon (1K+)", "Lisbon · 12", a bare number after a word: "Lisbon 12") and a count in
// words in ANY of optionCount's shapes, its exclusions aside ("Lisbon: 300 properties", and as much "Lisbon: 2024
// models" or "Lisbon | 500+ reviews"). Two options whose names are the same words under ANY of these forms are TWINS for
// the second tier (countedChoice; refine's countedList): neither is chosen by its name. Broader than the count readers
// themselves on purpose: a twin read too often only refuses. (Self-contained: a page function inlines it as
// __APC_COUNTLESS_KEYS__, through withControlName.)
export const countlessKeys = withControlName(function countlessKeys(text) {
  const controlText = __APC_CONTROL_TEXT__, nameKeys = __APC_NAME_KEYS__, countText = __APC_COUNT_TEXT__;
  const value = countText(text);
  if (!/\d/u.test(value)) return [];
  const said = controlText(value).trim();
  const names = [
    /^(.*?\S)\s*[([]\s*\d[\d.,]*\s*[kKmM]?\+?\s*[)\]]$/u.exec(said)?.[1],
    /^(.*?\S)\s+·\s*\d[\d,]*$/u.exec(said)?.[1],
    /^(.*?\p{L})\s+\d[\d,]*$/u.exec(said)?.[1],
    /^(.*?\S)\s*(?:[:·|]|\s[-–—])\s*\d[\d,]*\+?\s+\p{L}+$/u.exec(said)?.[1],
    /^(.*?\S)\s*[([]\s*\d[\d,]*\+?\s+\p{L}+\s*[)\]]$/u.exec(said)?.[1],
  ].filter(name => typeof name === 'string' && /[\p{L}\p{N}]/u.test(name));
  return [...new Set(names.flatMap(name => nameKeys(name)))];
});

// H10, THE SECOND TIER, for a comparer whose own rules (the option's own text first, and everything after it) chose
// nothing: the one option whose NAME before its count in words (optionNameKeys) the words name, where it is UNIQUE among
// the options; else none (-1). `texts`: per option, its text or its texts (its words, its aria-label); `wanted`: the
// agent's words, keyed (nameKey). An option whose own text the words name is never passed over for another's name: the
// answer is then none. So is a TWIN: another option the words name once any count form is removed from it ("Lisbon
// (12)", "Lisbon · 12", "Lisbon 12", or a second count in words; countlessKeys).
// (Self-contained: a page function inlines it as __APC_COUNTED_CHOICE__, through withControlName.)
export const countedChoice = withControlName(function countedChoice(texts, wanted) {
  const nameKeys = __APC_NAME_KEYS__, optionNameKeys = __APC_OPTION_NAME_KEYS__, countlessKeys = __APC_COUNTLESS_KEYS__;
  if (typeof wanted !== 'string' || wanted === '' || !Array.isArray(texts)) return -1;
  const textsAt = at => [texts[at]].flat().filter(one => typeof one === 'string' && one !== '');
  let found = -1;
  for (let at = 0; at < texts.length; at += 1) {
    const own = textsAt(at);
    if (own.some(one => nameKeys(one).includes(wanted))) return -1;
    if (found === -1 && own.some(one => optionNameKeys(one).includes(wanted))) found = at;
  }
  // UNIQUE: no other option the words name once any count form is removed from it (a second count in words, "Lisbon
  // (12)", "Lisbon · 12", "Lisbon 12"; countlessKeys). Read only where there is a name to choose.
  if (found !== -1 && texts.some((_, at) => at !== found && textsAt(at).some(one => countlessKeys(one).includes(wanted)))) return -1;
  return found;
});

// A self-contained function whose source names __APC_CONTROL_NAME__ (or __APC_NAME_KEY__, __APC_NAME_KEYS__: the keys
// built on it) gets that function's own source in its place: the result is still self-contained (its source names
// nothing outside itself), so it can be inlined into a page or rebuilt from its text, and there is still one
// controlName.
export function withControlName(source) {
  const text = `${source}`.replaceAll('__APC_COUNTED_CHOICE__', () => `(${countedChoice})`).replaceAll('__APC_COUNTLESS_KEYS__', () => `(${countlessKeys})`)
    .replaceAll('__APC_OPTION_NAME_KEYS__', () => `(${optionNameKeys})`).replaceAll('__APC_OPTION_COUNT__', () => `(${optionCount})`)
    .replaceAll('__APC_COUNT_TEXT__', () => `(${countText})`)
    .replaceAll('__APC_CONTROL_TEXT__', () => `(${controlText})`).replaceAll('__APC_CONTROL_CHORD__', () => `(${controlChord})`)
    .replaceAll('__APC_CONTROL_NAME__', () => `(${controlName})`)
    .replaceAll('__APC_NAME_KEYS__', () => `(${nameKeys})`).replaceAll('__APC_NAME_KEY__', () => `(${nameKey})`);
  return new Function(`return (${text});`)();
}
