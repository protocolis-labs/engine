// Pure rule for a finish beside a wide table (see row-cells.spec.md beside this file): when the finish showed only
// rows' labels (each row's first worded cell) while a cell the task names by its column (the header's words in the
// task) lies out of view across the holder that turns sideways (a wide table's wrapper), the cell is not on the
// screen a screenshot judge sees. Fit the label and the cell together in the holder → one turn across shows both;
// else the finish is refused once per row, column and page state, with a ready finish of the cell's words, and the
// same finish again is accepted with that line stated (a repeated refusal loops a weak model). A cell the finish named
// itself is the only one weighed when there is one, and is turned to — beside the labels when they fit together, else
// alone — never refused (fix 9(b), 17 Oct 2026). No DOM, no globals, no
// clock: the caller reads the page and turns it, this decides. Plain JSON in and out (rowCells). The golden vectors in
// tests/vectors/row-cells.vectors.json are the contract any implementation must pass (JS today; Rust later).

// What is kept clear at each side of the holder when the label and the cell are fitted in it together.
const ROOM = 4;
const MAX_ROWS = 10;
const MAX_CELLS = 12;
const MAX_WORDS = 200;
const MAX_NEXT = 10;

const key = value => value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const lower = value => value.normalize('NFKC').toLowerCase();
const escape = value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const wordsOf = value => lower(value).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
const wordChar = /[\p{L}\p{N}]/u;

// A word as the task may say it: singular or plural, any case ("balances" → Balance; "Names" → name).
function wordForm(word) {
  if (word.length > 4 && word.endsWith('ies')) return `${escape(word.slice(0, -3))}(?:y|ie|ies)`;
  if (/(?:ss|sh|ch|x|z)es$/u.test(word)) return `${escape(word.slice(0, -2))}(?:es)?`;
  if (word.length > 3 && word.endsWith('s') && !word.endsWith('ss')) return `${escape(word.slice(0, -1))}s?`;
  return `${escape(word)}(?:s|es)?`;
}

// The header's words in order, anything but letters and digits between them, the last singular or plural; null for a
// header that names nothing (no letters, more than four words, a word of one character).
function patternOf(header) {
  const words = wordsOf(header);
  if (words.length === 0 || words.length > 4 || header.length > 40) return null;
  if (!words.some(word => (word.match(/\p{L}/gu) ?? []).length >= 3) || words.some(word => word.length < 2)) return null;
  const body = words.map((word, at) => (at === words.length - 1 ? wordForm(word) : escape(word))).join('[^\\p{L}\\p{N}]+');
  return new RegExp(body, 'giu');
}
// Whether the text says the pattern as whole words (checked by hand, not by look-around, so any regex engine runs it).
function says(pattern, text) {
  const said = text.normalize('NFKC');
  pattern.lastIndex = 0;
  for (let match = pattern.exec(said); match !== null; match = pattern.exec(said)) {
    const before = match.index > 0 ? said[match.index - 1] : '';
    const after = said[match.index + match[0].length] ?? '';
    if (!wordChar.test(before) && !wordChar.test(after)) return true;
    // Step past the whole character: under /u a lastIndex inside a surrogate pair snaps back to the pair's start, so +1
    // on a pair re-finds the same match forever (30 Nov 2026, as in read-proof's wholeMatch).
    pattern.lastIndex = match.index + ((said.codePointAt(match.index) ?? 0) > 0xFFFF ? 2 : 1);
  }
  return false;
}

const isString = value => typeof value === 'string';
const isBox = box => box !== null && typeof box === 'object' && Number.isFinite(box.left) && Number.isFinite(box.right);
function valid(input) {
  const { task, conditions, texts, shown, rows } = input;
  if (!isString(task) || !Array.isArray(conditions) || !Array.isArray(texts) || !Array.isArray(shown) || !Array.isArray(rows)) return false;
  if (rows.length > MAX_ROWS || texts.length > 20 || shown.length > 20 || conditions.length > 64) return false;
  if (!texts.every(isString) || !shown.every(isString)) return false;
  if (!conditions.every(condition => condition !== null && typeof condition === 'object' && isString(condition.id) && isString(condition.words))) return false;
  if (input.stamp !== undefined && input.stamp !== null && !isString(input.stamp)) return false;
  if (input.refused !== undefined && input.refused !== null && !(typeof input.refused === 'object' && isString(input.refused.key))) return false;
  return rows.every(row => row !== null && typeof row === 'object' && isString(row.value) && typeof row.label === 'boolean'
    && isBox(row.holder) && isBox(row.box) && Array.isArray(row.cells) && row.cells.length <= MAX_CELLS
    && row.cells.every(cell => cell !== null && typeof cell === 'object' && isString(cell.header) && isString(cell.words) && isBox(cell)));
}

function decide(input) {
  if (!valid(input)) return { error: 'bad_input' };
  const texts = new Set(input.texts.map(key));
  const shown = new Set(input.shown.map(key));
  const rows = input.rows.filter(row => shown.has(key(row.value)));
  // A finish that showed a cell other than a row's label shows more than the label: nothing to weigh.
  if (rows.length === 0 || rows.some(row => !row.label)) return { gap: null };
  const named = new Map();
  const asked = header => {
    if (!named.has(header)) {
      const pattern = patternOf(header);
      const id = pattern === null || !says(pattern, input.task) ? undefined
        : input.conditions.find(condition => says(pattern, condition.words))?.id ?? null;
      named.set(header, id);
    }
    return named.get(header) !== undefined;
  };
  const unique = list => [...new Set(list)];
  const sayable = words => words.length > 0 && words.length <= MAX_WORDS && words !== '[masked]';
  // The cells the finish named itself (fix 9(b), 17 Oct 2026: the PrimeVue run's finish named the first customer's
  // Balance and was refused with a finish of the second's, which it never asked for): of the rows' cells the task's
  // columns name, those whose words are the finish's own values and that it did not show. When there is one, only
  // they are weighed, and one turn brings them in — never a refusal (the finish asked for them).
  const own = [];
  for (const row of rows) {
    for (const cell of row.cells) {
      const words = key(cell.words);
      if (!sayable(words) || !texts.has(words) || shown.has(words) || own.some(entry => entry.words === words) || !asked(key(cell.header))) continue;
      const id = named.get(key(cell.header));
      own.push({ row, cell, words, entry: { value: key(row.value), header: key(cell.header), words, ...(id ? { id } : {}) } });
    }
  }
  if (own.length > 0) {
    if (input.turned === true) return { gap: null };
    const gap = { kind: 'cells', named: true, cells: own.map(({ entry }) => entry) };
    const values = unique(rows.map(row => key(row.value)));
    const words = unique(own.map(entry => entry.words));
    // The shown labels and the named cells side by side in one holder, a little room at each side, ten looks at most.
    const holder = rows[0].holder;
    const left = Math.min(...rows.map(row => row.box.left), ...own.map(({ cell }) => cell.left));
    const right = Math.max(...rows.map(row => row.box.right), ...own.map(({ cell }) => cell.right));
    const fits = values.length + words.length <= MAX_NEXT
      && rows.every(row => row.holder.left === holder.left && row.holder.right === holder.right)
      && right - left <= holder.right - holder.left - 2 * ROOM;
    return { gap, turn: fits ? { texts: [...values, ...words], keep: values } : { texts: words.slice(0, MAX_NEXT), keep: [] } };
  }
  const cells = [];
  const held = [];
  for (const row of rows) {
    const out = row.cells.filter(cell => {
      const words = key(cell.words);
      return sayable(words) && !texts.has(words) && asked(key(cell.header));
    });
    if (out.length === 0) continue;
    held.push({ row, out });
    for (const cell of out) {
      const id = named.get(key(cell.header));
      cells.push({ value: key(row.value), header: key(cell.header), words: key(cell.words), ...(id ? { id } : {}) });
    }
  }
  if (cells.length === 0) return { gap: null };
  const gap = { kind: 'cells', cells };
  // The label and its row's cells side by side in the holder, a little room at each side: one turn shows them all.
  const fits = held.every(({ row, out }) => {
    const left = Math.min(row.box.left, ...out.map(cell => cell.left));
    const right = Math.max(row.box.right, ...out.map(cell => cell.right));
    return right - left <= row.holder.right - row.holder.left - 2 * ROOM;
  });
  if (fits && input.turned !== true) {
    return { gap, turn: { texts: unique([...held.map(({ row }) => key(row.value)), ...cells.map(cell => cell.words)]).slice(0, MAX_NEXT) } };
  }
  const pairs = unique(cells.map(cell => `${cell.value}→${cell.header}`)).sort();
  const stateKey = `${input.stamp ?? ''}|${pairs.join(';')}`;
  const headers = unique(cells.map(cell => cell.header));
  const line = `${headers.map(header => {
    const id = named.get(header);
    return `${id ? `${id} ` : ''}"${header}"`;
  }).join(', ')} out of view across`;
  const words = unique(cells.map(cell => cell.words)).slice(0, MAX_NEXT);
  return { gap, refuse: input.refused?.key !== stateKey, key: stateKey, line,
    next: { op: 'finish', text: words.length === 1 ? words[0] : words } };
}

// The one entry: { op: 'decide', task, conditions, texts, shown, rows, turned?, refused?, stamp? } in;
// { gap: null }, { gap, turn }, or { gap, refuse, key, line, next } out; an unknown op answers { error: 'unknown_op' }.
export function rowCells(input) {
  switch (input?.op) {
    case 'decide': return decide(input);
    default: return { error: 'unknown_op' };
  }
}
