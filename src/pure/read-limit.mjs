// Pure rule for `read {limit}` (see read-limit.spec.md beside this file): what a limit counts and how a page's text is
// cut to it. A limit under 1,000 counts lines (40, 120, 200: how agents ask for "the first lines"), 1,000 or more counts
// characters, and one over the cap is held to the cap rather than refused. No DOM, no globals, no clock: the caller
// reads the page, this decides. Every input comes in as plain JSON and every answer goes out as plain JSON (readLimit).
// The golden vectors in tests/vectors/read-limit.vectors.json are the contract any implementation must pass (JS today;
// Rust → WebAssembly later).

const DEFAULT_CHARACTERS = 16_000;
const MAX_CHARACTERS = 16_384;
const LINES_BELOW = 1_000;

const whole = value => Number.isSafeInteger(value);

// plan: the unit and count a limit asks for.
function plan({ limit }) {
  if (limit === undefined || limit === null) return { unit: 'characters', count: DEFAULT_CHARACTERS };
  if (!whole(limit) || limit < 1) return { error: 'bad_limit' };
  if (limit < LINES_BELOW) return { unit: 'lines', count: limit };
  if (limit > MAX_CHARACTERS) return { unit: 'characters', count: MAX_CHARACTERS, clamped: true };
  return { unit: 'characters', count: limit };
}

// A line is what lies between two '\n'; only lines with something other than whitespace are counted (a page's blank
// lines are kept where they stand, never counted against the limit).
const blank = line => line.trim() === '';

// cut: the text as the limit gives it. `sourceCut` says the reader had already cut the page's text at its own bound,
// so the whole is not known: the answer then says truncated, never `of`.
function cut({ text, limit, sourceCut = false }) {
  if (typeof text !== 'string' || typeof sourceCut !== 'boolean') return { error: 'bad_input' };
  const asked = plan({ limit });
  if (asked.error) return asked;
  let given;
  let total;
  let shown;
  if (asked.unit === 'characters') {
    given = text.slice(0, asked.count);
    shown = given.length;
    total = text.length;
  } else {
    const lines = text.split('\n');
    const counted = lines.filter(line => !blank(line)).length;
    let kept = 0;
    let end = 0;
    for (; end < lines.length && kept < asked.count; end += 1) if (!blank(lines[end])) kept += 1;
    given = lines.slice(0, end).join('\n');
    // A page whose lines run long is still held to the characters a read may carry.
    if (given.length > DEFAULT_CHARACTERS) {
      given = given.slice(0, DEFAULT_CHARACTERS);
      kept = given.split('\n').filter(line => !blank(line)).length;
    }
    shown = kept;
    total = counted;
  }
  // Cut: the reader's own bound, or something other than whitespace left after what is given.
  const truncated = sourceCut || (given.length < text.length && text.slice(given.length).trim() !== '');
  return { text: given, unit: asked.unit, truncated,
    ...(truncated && !sourceCut ? { shown, of: total } : {}),
    ...(asked.clamped ? { clamped: MAX_CHARACTERS } : {}) };
}

// The one entry: { op: 'plan' | 'cut', ... } in, plain JSON out; an unknown op answers { error: 'unknown_op' }.
export function readLimit(input) {
  switch (input?.op) {
    case 'plan': return plan(input);
    case 'cut': return cut(input);
    default: return { error: 'unknown_op' };
  }
}
