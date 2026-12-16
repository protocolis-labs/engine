// DOCREAD0105 (tier 1, digital PDFs): what readDocument makes of a parsed document, as pure functions. No I/O, no clock,
// no imports: the parse child (src/apc-document-parse-child.mjs) hands in each page's text runs with their boxes, the
// parser's layout blocks in reading order, and the page's ruling lines; this module gives each page's text in reading
// order with its tables as markdown, joins a table that runs on across a page break, and cuts the whole into bounded
// windows with a continuation.
//
// Tables come from two places. A table drawn with rules (a lattice) is read here from its rules: the grid their
// positions make, a cell whose inner rule is missing merged with its neighbour, and each word placed in the cell under
// its centre; so merged cells come out whole and exact. A table with no rules is the parser's own reading (aligned
// columns of text). Coordinates are PDF points, top-left origin (the parser's viewport space at 72 dpi).

export const DOCUMENT_LIMITS = Object.freeze({
  maxBytes: 50 * 1024 * 1024, // the largest document read (50 MiB)
  maxPagesPerCall: 100, // pages parsed in one call; the rest by a continuation
  defaultCharacters: 16_000, // a reply's text, as read's
  minCharacters: 1_000,
  maxCharacters: 16_384,
  boxesPerPage: 400,
  boxesPerReply: 1_200,
});

const TOL = 2; // points: rules this close are one rule

// ---- page ranges: "3", "1-5", "5-", "1,3,7-9", or a page number ----

export function parsePageRange(spec) {
  if (spec === undefined || spec === null) return { ranges: [[1, Infinity]] };
  if (Number.isSafeInteger(spec)) return spec >= 1 ? { ranges: [[spec, spec]] } : { error: 'pages counts from 1' };
  if (typeof spec !== 'string' || spec.length > 64 || !spec.trim()) return { error: 'pages takes a page or a range: 3, "1-5", "5-", "1,3,7-9"' };
  const ranges = [];
  for (const part of spec.split(',')) {
    const match = /^\s*(\d{1,6})\s*(?:(-)\s*(\d{1,6})?)?\s*$/u.exec(part);
    if (!match) return { error: `pages takes a page or a range: 3, "1-5", "5-", "1,3,7-9" (not ${JSON.stringify(part.trim())})` };
    const first = Number(match[1]), last = match[2] ? (match[3] ? Number(match[3]) : Infinity) : first;
    if (first < 1 || last < first) return { error: `pages ${JSON.stringify(part.trim())} is not a range from a first page to a later one` };
    ranges.push([first, last]);
  }
  if (ranges.length > 20) return { error: 'pages takes at most 20 ranges' };
  return { ranges };
}

// The pages a range names in a document of `total` pages, in order, at most `cap` of them; `rest` the ones past the cap.
export function pagesOf(ranges, total, cap = DOCUMENT_LIMITS.maxPagesPerCall) {
  const wanted = new Set();
  for (const [first, last] of ranges) for (let page = first; page <= Math.min(last, total); page += 1) wanted.add(page);
  const all = [...wanted].sort((a, b) => a - b);
  return { pages: all.slice(0, cap), rest: all.slice(cap), missing: ranges.some(([first]) => first > total) };
}

// "1-5,7": the compact form of a sorted page list.
export function rangeText(pages) {
  const parts = [];
  for (let i = 0; i < pages.length; i += 1) {
    let j = i;
    while (j + 1 < pages.length && pages[j + 1] === pages[j] + 1) j += 1;
    parts.push(j > i ? `${pages[i]}-${pages[j]}` : `${pages[i]}`);
    i = j;
  }
  return parts.join(',');
}

// ---- the lattice: tables read from their rules ----

const cluster = values => {
  const sorted = [...values].sort((a, b) => a - b), out = [];
  for (const value of sorted) {
    const last = out.at(-1);
    if (last && value - last.max <= TOL) { last.sum += value; last.count += 1; last.max = value; }
    else out.push({ sum: value, count: 1, max: value });
  }
  return out.map(group => group.sum / group.count);
};

function ruleSegments(rules) {
  const h = [], v = [];
  for (const [x1, y1, x2, y2] of rules ?? []) {
    const dx = Math.abs(x2 - x1), dy = Math.abs(y2 - y1);
    if (dy <= 1.5 && dx >= 6) h.push({ y: (y1 + y2) / 2, a: Math.min(x1, x2), b: Math.max(x1, x2) });
    else if (dx <= 1.5 && dy >= 6) v.push({ x: (x1 + x2) / 2, a: Math.min(y1, y2), b: Math.max(y1, y2) });
  }
  return { h, v };
}

// The words of a page as [text, x, y, w, h, bold?]: an item's own words when the parser split it, else the item whole; a
// word of a run set in bold carries true sixth.
export function pageWords(page) {
  const words = [];
  for (const item of page.items ?? []) {
    if (Array.isArray(item.words) && item.words.length > 0) for (const word of item.words) words.push(item.bold === true ? [...word.slice(0, 5), true] : word);
    else if (`${item.text ?? ''}`.trim()) words.push([`${item.text}`.trim(), item.x, item.y, item.width, item.height, ...(item.bold === true ? [true] : [])]);
  }
  return words;
}

// Words in reading order (top to bottom, a line at a time, left to right) as one string.
function wordsText(words) {
  const sorted = [...words].sort((p, q) => p[2] - q[2] || p[1] - q[1]);
  const lines = [];
  for (const word of sorted) {
    const line = lines.at(-1);
    if (line && Math.abs(word[2] - line.y) <= Math.max(2, 0.5 * Math.min(word[4], line.h))) line.words.push(word);
    else lines.push({ y: word[2], h: word[4], words: [word] });
  }
  return lines.map(line => line.words.sort((p, q) => p[1] - q[1]).map(word => word[0]).join(' ')).join(' ').replace(/\s+/gu, ' ').trim();
}

export function latticeTables(page) {
  const { h, v } = ruleSegments(page.rules);
  if (h.length < 2 || v.length < 2 || h.length + v.length > 4_000) return [];
  // Rules that touch belong to one table.
  const parent = Array.from({ length: h.length + v.length }, (_, i) => i);
  const find = i => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  for (let i = 0; i < h.length; i += 1) for (let j = 0; j < v.length; j += 1) {
    const H = h[i], V = v[j];
    if (V.x >= H.a - TOL && V.x <= H.b + TOL && H.y >= V.a - TOL && H.y <= V.b + TOL) parent[find(i)] = find(h.length + j);
  }
  const groups = new Map();
  for (let i = 0; i < parent.length; i += 1) {
    const root = find(i);
    if (!groups.has(root)) groups.set(root, { h: [], v: [] });
    if (i < h.length) groups.get(root).h.push(h[i]); else groups.get(root).v.push(v[i - h.length]);
  }
  const words = pageWords(page);
  const tables = [];
  for (const group of groups.values()) {
    const table = latticeTable(group, words);
    if (table) tables.push(table);
  }
  return tables.sort((p, q) => p.bbox.y - q.bbox.y || p.bbox.x - q.bbox.x);
}

function latticeTable({ h, v }, words) {
  if (h.length < 2 || v.length < 2) return null;
  const xs = cluster(v.map(s => s.x)), ys = cluster(h.map(s => s.y));
  const R = ys.length - 1, C = xs.length - 1;
  if (R < 1 || C < 1 || R * C < 2) return null;
  const covers = (s, from, to) => s.a <= from + (to - from) * 0.25 && s.b >= to - (to - from) * 0.25;
  const ruleV = (x, y0, y1) => v.some(s => Math.abs(s.x - x) <= TOL && covers(s, y0, y1));
  const ruleH = (y, x0, x1) => h.some(s => Math.abs(s.y - y) <= TOL && covers(s, x0, x1));
  const parent = Array.from({ length: R * C }, (_, i) => i);
  const find = i => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  const join = (a, b) => { const ra = find(a), rb = find(b); if (ra !== rb) parent[Math.max(ra, rb)] = Math.min(ra, rb); };
  for (let r = 0; r < R; r += 1) for (let c = 0; c < C - 1; c += 1) if (!ruleV(xs[c + 1], ys[r], ys[r + 1])) join(r * C + c, r * C + c + 1);
  for (let r = 0; r < R - 1; r += 1) for (let c = 0; c < C; c += 1) if (!ruleH(ys[r + 1], xs[c], xs[c + 1])) join(r * C + c, (r + 1) * C + c);
  const cells = new Map();
  for (let r = 0; r < R; r += 1) for (let c = 0; c < C; c += 1) {
    const root = find(r * C + c);
    const cell = cells.get(root) ?? { r, c, r2: r, c2: c, words: [] };
    cell.r = Math.min(cell.r, r); cell.c = Math.min(cell.c, c); cell.r2 = Math.max(cell.r2, r); cell.c2 = Math.max(cell.c2, c);
    cells.set(root, cell);
  }
  // A frame around one block of text is no table: at least two cells side by side somewhere.
  if (![...cells.values()].some(cell => [...cells.values()].some(other => other !== cell && other.r <= cell.r2 && cell.r <= other.r2 && other.c !== cell.c))) return null;
  const bbox = { x: xs[0], y: ys[0], width: xs[C] - xs[0], height: ys[R] - ys[0] };
  const index = (edges, value) => { for (let i = 0; i < edges.length - 1; i += 1) if (value >= edges[i] && value < edges[i + 1]) return i; return -1; };
  let placed = 0;
  for (const word of words) {
    const cx = word[1] + word[3] / 2, cy = word[2] + word[4] / 2;
    const r = index(ys, cy), c = index(xs, cx);
    if (r < 0 || c < 0) continue;
    cells.get(find(r * C + c)).words.push(word);
    placed += 1;
  }
  if (placed === 0) return null;
  // A word whose box runs across a rule of its own cell (past it by more than 1.5 pt) cannot be given to one cell: the
  // table is ambiguous, read as positioned words, never as cells that may put a value under the wrong heading.
  let crossing = null;
  for (const cell of cells.values()) for (const word of cell.words) {
    const [text, x, y, w, hgt] = word, left = xs[cell.c], right = xs[cell.c2 + 1], top = ys[cell.r], bottom = ys[cell.r2 + 1];
    const across = (x < left - 1.5 && ruleV(left, Math.max(top, y), Math.min(bottom, y + hgt)))
      || (x + w > right + 1.5 && ruleV(right, Math.max(top, y), Math.min(bottom, y + hgt)))
      || (y < top - 1.5 && ruleH(top, Math.max(left, x), Math.min(right, x + w)))
      || (y + hgt > bottom + 1.5 && ruleH(bottom, Math.max(left, x), Math.min(right, x + w)));
    if (across) { crossing = text; break; }
  }
  const list = [...cells.values()].map(cell => ({ r: cell.r, c: cell.c, rowspan: cell.r2 - cell.r + 1, colspan: cell.c2 - cell.c + 1,
    text: wordsText(cell.words), ...(cell.words.length > 0 && cell.words.every(word => word[5] === true) ? { bold: true } : {}),
    box: { x: xs[cell.c], y: ys[cell.r], width: xs[cell.c2 + 1] - xs[cell.c], height: ys[cell.r2 + 1] - ys[cell.r] } }))
    .sort((p, q) => p.r - q.r || p.c - q.c);
  return { source: 'rules', bbox, rows: R, columns: C, xs, ys, cells: list, ...(crossing !== null ? { ambiguous: `"${crossing}" runs across a column's or a row's rule` } : {}) };
}

// A lattice table as a header and rows of text. Header rows: the first row, and every row a cell starting in them spans
// into (a heading over two rows); their headings are joined down each column ("2025" over "H1": "2025 H1"). A body cell
// that spans rows is given on each of its rows (each row reads whole); one that spans columns is given in its first.
export function gridOf(table) {
  const at = new Map();
  for (const cell of table.cells) for (let r = cell.r; r < cell.r + cell.rowspan; r += 1) for (let c = cell.c; c < cell.c + cell.colspan; c += 1) at.set(`${r}:${c}`, cell);
  let head = 1;
  for (let changed = true; changed;) {
    changed = false;
    for (const cell of table.cells) if (cell.r < head && cell.r + cell.rowspan > head) { head = cell.r + cell.rowspan; changed = true; }
  }
  if (head >= table.rows) head = 1;
  const header = Array.from({ length: table.columns }, (_, c) => {
    const seen = new Set(), parts = [];
    for (let r = 0; r < head; r += 1) {
      const cell = at.get(`${r}:${c}`);
      if (cell && !seen.has(cell)) { seen.add(cell); if (cell.text) parts.push(cell.text); }
    }
    return parts.join(' ');
  });
  const rows = [];
  for (let r = head; r < table.rows; r += 1) {
    const row = Array.from({ length: table.columns }, (_, c) => {
      const cell = at.get(`${r}:${c}`);
      return !cell || (cell.colspan > 1 && c !== cell.c) ? '' : cell.text;
    });
    if (row.some(text => text !== '')) rows.push(row);
  }
  // Whether the header's rows' words are all set in bold: a row in bold reads as headings.
  const lettered = table.cells.filter(cell => cell.r < head && cell.text);
  return { header, rows, headerRows: head, headerBold: lettered.length > 0 && lettered.every(cell => cell.bold === true) };
}

// Words as they stand on the page, a line to a row of text, each word at its place (about 4 points to a character).
export function positionedLines(words, box) {
  const inside = words.filter(word => { const cx = word[1] + word[3] / 2, cy = word[2] + word[4] / 2;
    return cx >= box.x - TOL && cx <= box.x + box.width + TOL && cy >= box.y - TOL && cy <= box.y + box.height + TOL; });
  const sorted = [...inside].sort((p, q) => p[2] - q[2] || p[1] - q[1]);
  const lines = [];
  for (const word of sorted) {
    const line = lines.at(-1);
    if (line && Math.abs(word[2] - line.y) <= Math.max(2, 0.5 * Math.min(word[4], line.h))) line.words.push(word);
    else lines.push({ y: word[2], h: word[4], words: [word] });
  }
  return lines.map(line => {
    let out = '';
    for (const word of line.words.sort((p, q) => p[1] - q[1])) {
      const column = Math.max(0, Math.round((word[1] - box.x) / 4));
      out = `${out}${' '.repeat(Math.max(out.length ? 1 : 0, column - out.length))}${word[0]}`;
    }
    return out;
  });
}

// ---- a page's blocks in reading order ----

const centre = box => ({ x: box.x + box.width / 2, y: box.y + box.height / 2 });
const inside = (point, box, pad = TOL) => point.x >= box.x - pad && point.x <= box.x + box.width + pad
  && point.y >= box.y - pad && point.y <= box.y + box.height + pad;
const clean = text => `${text ?? ''}`.replace(/\s+/gu, ' ').trim();

function parserTable(block) {
  const header = (block.header ?? []).map(clean);
  let rows = (block.rows ?? []).map(row => row.map(clean));
  let head = header;
  if (!head.some(Boolean) && rows.length > 1) { head = rows[0]; rows = rows.slice(1); }
  const width = Math.max(head.length, ...rows.map(row => row.length));
  const pad = row => [...row, ...Array(Math.max(0, width - row.length)).fill('')];
  return { source: 'text', header: pad(head), rows: rows.map(pad), bbox: block.bbox ?? null };
}

// The page as ordered blocks: the parser's, with every rule-drawn table put in place of the blocks inside it.
export function layoutPage(page) {
  const blocks = [];
  for (const block of page.blocks ?? []) {
    if (block.kind === 'rule') continue;
    // A parser's table with a guessed cell (estimated: no ink behind a cell's words) is read as positioned words.
    if (block.kind === 'table' && block.estimated && block.bbox) blocks.push({ kind: 'positioned', lines: positionedLines(pageWords(page), block.bbox), bbox: block.bbox,
      why: 'some of its cells are the parser\'s guess' });
    else if (block.kind === 'table') blocks.push({ kind: 'table', table: parserTable(block), bbox: block.bbox ?? null });
    else blocks.push({ ...block });
  }
  for (const table of latticeTables(page)) {
    let at = -1;
    for (let i = blocks.length - 1; i >= 0; i -= 1) {
      if (blocks[i].bbox && inside(centre(blocks[i].bbox), table.bbox)) { blocks.splice(i, 1); at = i; }
    }
    if (at < 0) {
      at = blocks.findIndex(block => block.bbox && block.bbox.y > table.bbox.y);
      if (at < 0) at = blocks.length;
    }
    if (table.ambiguous) {
      blocks.splice(at, 0, { kind: 'positioned', lines: positionedLines(pageWords(page), table.bbox), bbox: table.bbox, why: table.ambiguous });
      continue;
    }
    const grid = gridOf(table);
    blocks.splice(at, 0, { kind: 'table', bbox: table.bbox, table: { source: 'rules', header: grid.header, rows: grid.rows,
      headerRows: grid.headerRows, xs: table.xs, ...(grid.headerBold ? { headerBold: true } : {}) } });
  }
  const text = (page.items ?? []).some(item => `${item.text ?? ''}`.trim());
  return { page: page.page, ...(page.label ? { label: page.label } : {}), width: page.width, height: page.height, blocks, noTextLayer: !text,
    images: page.images ?? null, needsOcr: page.needsOcr === true, shapes: page.shapes ?? 0, rules: (page.rules ?? []).length };
}

// A table that ends a page and one that opens the next are one table only on a real signal: the second repeats the first's
// header; or, with the same column rules, the first runs to the foot of its page, the second starts at the head of its own,
// and the second's first row reads as the first's rows do (the same kind, text or number, in each column) and not as the
// first's header does. Equal widths alone never join two tables: a second table's own headings stay its own. A second
// table under its own section heading (a heading above it on its page) is a new table, and so is one whose first row looks
// like a header (set in bold), whatever the first table's last row is: that row heads it, never continues another. A bold
// last row (a total) is never a sign of a continuation.
const cellKind = text => { const t = clean(text); return t === '' ? 'e' : /^[-+(]?[$€£¥]?\s?[\d.,]+%?\)?$/u.test(t) ? 'n' : 't'; };
export function linkTables(laid) {
  const same = (a, b) => a.length === b.length && a.every((text, i) => clean(text).toLowerCase() === clean(b[i]).toLowerCase());
  for (let i = 1; i < laid.length; i += 1) {
    const before = laid[i - 1], page = laid[i];
    if (page.page !== before.page + 1) continue;
    const edge = (layout, block, band) => block.bbox && (band === 'foot' ? block.bbox.y >= layout.height * 0.88
      : block.bbox.y + block.bbox.height <= layout.height * 0.12);
    let last = before.blocks.length - 1;
    while (last >= 0 && before.blocks[last].kind !== 'table' && edge(before, before.blocks[last], 'foot')) last -= 1;
    let first = 0;
    while (first < page.blocks.length && page.blocks[first].kind !== 'table' && edge(page, page.blocks[first], 'head')) first += 1;
    const A = before.blocks[last], B = page.blocks[first];
    if (!A || !B || A.kind !== 'table' || B.kind !== 'table') continue;
    if (page.blocks.slice(0, first).some(block => block.kind === 'heading')) continue;
    const a = A.table, b = B.table;
    if (a.header.length !== b.header.length) continue;
    const aligned = a.xs && b.xs && a.xs.length === b.xs.length && a.xs.every((x, k) => Math.abs(x - b.xs[k]) <= 3);
    const kinds = row => row.map(cellKind).join('');
    const lastRow = a.rows.at(-1);
    const runsOn = A.bbox && B.bbox && A.bbox.y + A.bbox.height >= before.height * 0.8 && B.bbox.y <= page.height * 0.2
      && lastRow && kinds(b.header) === kinds(lastRow) && kinds(b.header) !== kinds(a.header) && /n/u.test(kinds(b.header))
      && b.headerBold !== true;
    if (same(a.header, b.header)) b.continuedFrom = before.page;
    else if (aligned && (b.headerRows ?? 1) === 1 && runsOn) {
      b.continuedFrom = before.page;
      b.rows = [b.header, ...b.rows];
      b.header = [...a.header];
    }
  }
  return laid;
}

// ---- rendering ----

const cellText = text => clean(text).replace(/\|/gu, '\\|');
export function renderTable({ header, rows }) {
  const line = cells => `| ${cells.map(cellText).join(' | ')} |`;
  return [line(header), `|${header.map(() => '---').join('|')}|`, ...rows.map(line)].join('\n');
}

function renderBlock(block) {
  switch (block.kind) {
    case 'heading': return `${'#'.repeat(Math.min(6, Math.max(1, block.level ?? 2)))} ${clean(block.text)}`;
    case 'list_item': {
      const marker = block.marker ?? (block.ordered ? '1.' : '-');
      const text = clean(block.text);
      return `${'  '.repeat(Math.max(0, (block.level ?? 1) - 1))}${text.startsWith(marker) ? text : `${marker} ${text}`}`;
    }
    case 'code': case 'grid_fallback': return (block.lines ?? [block.text ?? '']).join('\n');
    case 'figure': return '[figure]';
    case 'positioned': return `(a table APC cannot read cell by cell: ${block.why}; its words as they stand on the page, which APC cannot verify; its picture offered)\n${block.lines.join('\n')}`;
    case 'table': return `${block.table.continuedFrom ? `(table continued from page ${block.table.continuedFrom})\n` : ''}${renderTable(block.table)}`;
    default: return clean(block.text);
  }
}

// DOCREAD0108 (tier 3, REV2 part 4): which pages a local model reads.
// For a page the text reader parsed (its model: items, images, reasons, needsOcr):
// 'auto'  it has no words at all and is a scan (the parser says scanned, or one image covers it): read by the model;
// 'offer' it has words of its own and the parser flagged it (a hidden layer, a few words over an image, a sparse title),
//         or it has no words and holds some image: its text layer stands, and the explicit call is offered;
// 'none'  everything else (a digital page, a blank one, a drawing): as today.
export function scanTrigger(page) {
  const words = (page?.items ?? []).some(item => `${item?.text ?? ''}`.trim() !== '');
  const reasons = Array.isArray(page?.reasons) ? page.reasons : [];
  if (!words) {
    if (reasons.includes('scanned') || page?.images?.full === true) return 'auto';
    return (page?.images?.count ?? 0) > 0 ? 'offer' : 'none';
  }
  return page?.needsOcr === true ? 'offer' : 'none';
}

// DOCREAD0108: a page's blocks as renderPage words them, each with where it lies (its text is these, joined by a blank line).
export const pageBlockTexts = layout => layout.blocks.map(block => ({ text: renderBlock(block), bbox: block.bbox ?? null })).filter(entry => entry.text);

// A page's text, and what is said of a page that has none.
export function renderPage(layout) {
  const label = layout.label && layout.label !== `${layout.page}` ? { label: layout.label } : {};
  if (layout.noTextLayer) {
    const image = layout.images && (layout.images.count > 0 || layout.images.full);
    const drawing = !image && ((layout.shapes ?? 0) > 0 || (layout.rules ?? 0) > 0);
    return { page: layout.page, ...label, text: '', note: image
      ? `page ${layout.page}: APC has no extracted text for this page (no text layer: a scan); its picture is offered (picture), and an answer read from it is not checked by APC`
      : drawing ? `page ${layout.page}: APC has no extracted text for this page (a drawing: lines and shapes, no text layer); its picture is offered (picture), and an answer read from it is not checked by APC`
        : `page ${layout.page}: no text and no image (a blank page)`, ...(image || drawing ? { noTextLayer: true, ...(drawing ? { drawing: true } : {}) } : { blank: true }) };
  }
  const text = layout.blocks.map(renderBlock).filter(Boolean).join('\n\n');
  const tables = layout.blocks.filter(block => block.kind === 'table').length;
  // A page that is mostly one image with a thin text layer (a stamped scan): the parser's needs-OCR check, which fires on
  // every sparse page, read with an image over half the page. Its text layer is given; the rest is said.
  const mostlyImage = layout.needsOcr && (layout.images?.full || (layout.images?.coverage ?? 0) >= 0.5);
  const uncertain = layout.blocks.some(block => block.kind === 'positioned');
  const note = mostlyImage
    ? `page ${layout.page}: APC's extracted text for this page is only what is given here; the page is mostly an image (picture offered), and anything read from the image is not checked by APC`
    : uncertain ? `page ${layout.page}: a table's rows and columns are not certain (given as positioned words), so APC cannot verify a value read from it; its picture is offered (picture)` : null;
  return { page: layout.page, ...label, text, ...(tables ? { tables } : {}), ...(uncertain ? { uncertain: true } : {}),
    ...(mostlyImage ? { mostlyImage: true } : {}), ...(note ? { note } : {}) };
}

// ---- the window a reply gives, and where the rest begins ----

// Offsets count the pages' texts end to end (no separator). A page with no text is given when the window reaches it.
export function documentWindow(pages, { from = 0, limit = DOCUMENT_LIMITS.defaultCharacters } = {}) {
  const total = pages.reduce((sum, page) => sum + page.text.length, 0);
  const given = [];
  let offset = 0, budget = limit, next = null;
  for (const page of pages) {
    const start = offset, length = page.text.length;
    offset += length;
    if (offset < from || (length > 0 && offset === from)) continue;
    const within = Math.max(0, from - start);
    if (budget <= 0) { next = start + within; break; }
    const take = Math.min(length - within, budget);
    const { text, ...facts } = page;
    given.push({ ...facts, text: text.slice(within, within + take), ...(within > 0 ? { from: within } : {}),
      ...(within + take < length ? { cut: true } : {}) });
    budget -= take;
    if (within + take < length) { next = start + within + take; break; }
  }
  return { pages: given, total, next, characters: next === null ? 0 : total - next };
}

// Text runs and their boxes, [x, y, w, h, text] rounded to a tenth of a point, at most `cap`.
export function pageBoxes(page, cap = DOCUMENT_LIMITS.boxesPerPage) {
  const r = value => Math.round(value * 10) / 10;
  const out = [];
  for (const item of page.items ?? []) {
    const text = clean(item.text);
    if (!text) continue;
    if (out.length >= cap) return { boxes: out, cut: true };
    out.push([r(item.x), r(item.y), r(item.width), r(item.height), text]);
  }
  return { boxes: out, cut: false };
}
