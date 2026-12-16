// Pure rules for what an act's reply must say about which thing it acted on and what stopped it (see
// act-receipt.spec.md beside this file). There are four:
// - picked: a press (or a fill) that chose one of several says which: its number, of how many, the heading above it;
// - blocked: a submit the browser's own constraint validation stopped (its bubble is drawn by the browser, never by
//   the page) says so, with the first field and the browser's message;
// - option: whether the option a numeric pick names is the value the caller asked for;
// - optionPick: whether a fill's pick goes on to choose the option, or was spent choosing the field.
// No DOM, no globals, no clock: the page is read elsewhere, and this decides. Every input comes in as plain JSON and
// every answer goes out as plain JSON (actReceipt). The golden vectors in tests/vectors/act-receipt.vectors.json are
// the contract any implementation must pass (JS today; Rust → WebAssembly later).

const UNDER_CHARACTERS = 80;
const LABEL_CHARACTERS = 60;
const MESSAGE_CHARACTERS = 120;

const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const squeeze = value => `${value ?? ''}`.normalize('NFKC').replace(/[\s\u200b]+/gu, ' ').trim();
// Characters as a person counts them: code points (an emoji, a character outside the basic plane, is one — never half
// of one, as a cut by UTF-16 units would leave it).
const clip = (value, max) => {
  const characters = Array.from(value);
  return characters.length <= max ? value : `${characters.slice(0, max - 1).join('')}…`;
};
const words = value => squeeze(value).toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);

// picked: the number the caller gave (0-based), of how many there were, and the heading above the one pressed.
function picked({ pick, of, under }) {
  if (!Number.isSafeInteger(pick) || !Number.isSafeInteger(of)) return { error: 'bad_input' };
  if (under !== undefined && under !== null && typeof under !== 'string') return { error: 'bad_input' };
  if (of < 2 || pick < 0 || pick >= of) return { picked: null };
  const heading = squeeze(under);
  return { picked: { pick, of, ...(heading ? { under: clip(heading, UNDER_CHARACTERS) } : {}) } };
}

// blocked: armed before the press (a submitter of a form the browser validates, some field of it invalid then);
// after it, the browser's invalid events on that form's fields and no submit event, the form still in the page.
// A guarded field (a password, a card's, a one-time code, a declared secret) says only `not valid` unless it is empty:
// the browser's own words can carry its value's words or its length.
const flag = value => value === undefined || typeof value === 'boolean';
function blocked({ armed, after }) {
  if (armed !== undefined && armed !== null && !(plainObject(armed) && count(armed.invalid))) return { error: 'bad_input' };
  if (after !== undefined && after !== null) {
    if (!plainObject(after) || typeof after.connected !== 'boolean' || typeof after.submitted !== 'boolean'
      || !Array.isArray(after.invalid) || !after.invalid.every(entry => plainObject(entry) && flag(entry.guarded) && flag(entry.empty))
      || (after.count !== undefined && !count(after.count))) return { error: 'bad_input' };
  }
  if (!armed || !(armed.invalid > 0) || !after || after.connected !== true || after.submitted === true) return { blocked: null };
  const total = Math.max(after.count ?? 0, after.invalid.length);
  const first = after.invalid[0];
  if (!(total > 0) || first === undefined) return { blocked: null };
  const label = clip(squeeze(first.label), LABEL_CHARACTERS);
  const said = first.guarded === true && first.empty !== true ? '' : squeeze(first.message);
  const message = clip(said || 'not valid', MESSAGE_CHARACTERS);
  return { blocked: `browser validation: ${label ? `${label}: ` : ''}${message}${total > 1 ? ` (+${total - 1} more)` : ''}` };
}

// option: every word of the value begins a word of the option (a number is the whole word), each its own; or the
// value is the option's words, its label or its value attribute. An empty value asks for nothing in particular.
function option({ value, option: offered }) {
  if (typeof value !== 'string' || !plainObject(offered) || typeof offered.text !== 'string') return { error: 'bad_input' };
  for (const key of ['label', 'value']) {
    if (offered[key] !== undefined && offered[key] !== null && typeof offered[key] !== 'string') return { error: 'bad_input' };
  }
  const wanted = squeeze(value).toLowerCase();
  if (wanted === '') return { agrees: true };
  const surfaces = [offered.text, offered.label, offered.value].filter(item => typeof item === 'string');
  if (surfaces.some(surface => squeeze(surface).toLowerCase() === wanted)) return { agrees: true };
  const asked = words(wanted);
  if (asked.length === 0) return { agrees: false };
  const begins = surface => {
    const left = words(surface);
    return asked.every(word => {
      const at = left.findIndex(have => (/\p{L}/u.test(word) ? have.startsWith(word) : have === word));
      if (at < 0) return false;
      left.splice(at, 1);
      return true;
    });
  };
  return { agrees: [offered.text, offered.label].filter(item => typeof item === 'string').some(begins) };
}

// optionPick: a numeric pick that chose among several fields is spent; any other pick goes on to the option.
function optionPick({ fields, pick }) {
  if (!count(fields)) return { error: 'bad_input' };
  if (pick !== undefined && pick !== null && !Number.isSafeInteger(pick) && typeof pick !== 'string') return { error: 'bad_input' };
  if (pick === undefined || pick === null) return { pick: null };
  return { pick: fields > 1 && Number.isSafeInteger(pick) ? null : pick };
}

export function actReceipt(input) {
  switch (input?.op) {
    case 'picked': return picked(input);
    case 'blocked': return blocked(input);
    case 'option': return option(input);
    case 'optionPick': return optionPick(input);
    default: return { error: 'unknown_op' };
  }
}
