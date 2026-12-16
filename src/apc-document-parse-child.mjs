// DOCREAD0105 (tier 1): the document parser's own process. readDocument (src/apc-document-read.mjs) forks it on the
// op's first call and keeps it for a short idle while; nothing else starts it. It is the only module that loads the
// parser, LiteParse (Apache-2.0; Rust on PDFium, a native Node binding), so the owner's process never loads native
// parsing code, a document that crashes or stalls the parser takes only this process with it, and its time is bounded
// by a kill from outside. It answers one parse at a time over the IPC channel and exits with its parent.
//
// The page model it hands back is the parser's text runs (with their words' boxes), its layout blocks in reading order
// and the page's ruling lines: what src/apc-document-layout.mjs reads tables and text from. No OCR is asked: a page
// with no text layer comes back with no text runs (tier 3 reads scans later, behind the same model).

// DOCREAD0108: the library's loader falls back silently to a loose binary of another build when its platform package fails
// to load, so the binding this process actually mapped is checked against the release's pin BEFORE it is given a byte:
// one start-up promise loads the library and verifies what it mapped, and every parse and every picture waits for it. A
// binding that fails the check parses nothing, in this process, ever (the same rejection answers every later request).
import { pinnedBinding, watchBindings } from './apc-document-pins.mjs';

let parserReady = null;
function loadParser() {
  return parserReady ??= (async () => {
    const opened = watchBindings();
    const { LiteParse } = await import('@llamaindex/liteparse');
    await pinnedBinding('text', opened());
    return { LiteParse };
  })();
}

const round = value => Math.round(value * 100) / 100;

export function pageModel(page) {
  return {
    page: page.pageNum,
    ...(page.pageLabel ? { label: page.pageLabel } : {}),
    width: round(page.width),
    height: round(page.height),
    // (The page's size as the parser gave it, unrounded: what a pixel bound is worked out from. The two above are for show.)
    exact: [page.width, page.height],
    // A run set in a bold face (its weight, or its font's name where the weight is not given: Helvetica-Bold) is marked:
    // a table's row in bold reads as headings (src/apc-document-layout.mjs linkTables).
    items: (page.textItems ?? []).map(item => ({ text: item.text, x: round(item.x), y: round(item.y), width: round(item.width),
      height: round(item.height), ...(item.words?.length > 1 ? { words: item.words.map(word => [word.text, round(word.x), round(word.y), round(word.width), round(word.height)]) } : {}),
      ...((item.fontWeight ?? 0) >= 600 || /bold|black|heavy|semibold|demi/iu.test(`${item.fontName ?? ''}`) ? { bold: true } : {}) })),
    blocks: (page.blocks ?? []).map(block => ({ kind: block.kind,
      ...(block.text !== undefined ? { text: block.text } : {}), ...(block.level !== undefined ? { level: block.level } : {}),
      ...(block.ordered !== undefined ? { ordered: block.ordered } : {}), ...(block.marker !== undefined ? { marker: block.marker } : {}),
      ...(block.lines ? { lines: block.lines } : {}), ...(block.bbox ? { bbox: block.bbox } : {}),
      ...(block.header ? { header: block.header.map(cell => cell.text) } : {}),
      ...(block.rows ? { rows: block.rows.map(row => row.map(cell => cell.text)) } : {}),
      // A table cell with no ink behind it is the parser's guess (padding, or half of a run split at an estimated place).
      ...(block.kind === 'table' && [...(block.header ?? []), ...(block.rows ?? []).flat()].some(cell => !cell.bbox && `${cell.text ?? ''}`.trim()) ? { estimated: true } : {}) })),
    rules: (page.vectorGraphics?.lines ?? []).map(line => [round(line.x1), round(line.y1), round(line.x2), round(line.y2)]),
    shapes: (page.vectorGraphics?.shapes ?? []).length,
    images: page.complexity ? { count: page.complexity.imageBlockCount ?? 0, full: page.complexity.fullPageImage === true,
      coverage: round(page.complexity.largestImageCoverage ?? page.complexity.imageCoverage ?? 0) } : null,
    // The parser's own needs-OCR check: it flags every sparse page (a digital page of one short line too), so it is read
    // with the image facts beside it, never alone (src/apc-document-layout.mjs renderPage).
    ...(page.complexity ? { needsOcr: page.complexity.needsOcr === true, reasons: page.complexity.reasons ?? [] } : {}),
  };
}

// The parser's settings for one parse. `ocr` is the seam for the scan tier: LiteParse sends the pages its own needs-OCR
// check flags to an HTTP OCR server itself (`ocrServerUrl`), so a later backend (tier 3: a document model behind
// llama-server, bound to 127.0.0.1) plugs in as `ocr: {serverUrl, headers?, language?}`. Tier 1 passes none: no OCR.
export function parserConfig({ targetPages, maxPages, ocr = null } = {}) {
  return {
    ocrEnabled: Boolean(ocr?.serverUrl), // tier 1 reads the text layer only; a page without one is said, never guessed
    ...(ocr?.serverUrl ? { ocrServerUrl: ocr.serverUrl, ...(ocr.headers ? { ocrServerHeaders: ocr.headers } : {}),
      ...(ocr.language ? { ocrLanguage: ocr.language } : {}), ocrFailureFatal: false } : {}),
    outputFormat: 'json',
    extractBlocks: true,
    extractVectorGraphics: true, // the rules a ruled table is read from
    emitWordBoxes: true, // words placed into cells one by one
    includeComplexity: true, // the parser's per-page needs-OCR check and image facts (what isComplex gives), in the same pass
    keepHeadersFooters: true, // never drop a line for repeating on every page: a table's repeated header is one
    continueOnPageError: true,
    quiet: true,
    ...(targetPages ? { targetPages } : {}),
    maxPages,
  };
}

async function parse({ bytes, targetPages, maxPages, ocr = null }) {
  const { LiteParse } = await loadParser();
  const lite = new LiteParse(parserConfig({ targetPages, maxPages, ocr }));
  const started = performance.now();
  const result = await lite.parse(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength));
  return { totalPages: result.totalPages, pages: result.pages.map(pageModel),
    pageErrors: (result.pageErrors ?? []).map(error => ({ page: error.pageNum, message: `${error.message}`.slice(0, 200) })),
    parseMs: Math.round(performance.now() - started) };
}

// One page as a picture, for a model that sees (a page with no text layer above all): its size read first (a one-page
// parse), then drawn at the resolution that keeps its longer side within maxSide pixels (150 dpi at most). PNG.
export const pictureDpi = (width, height, maxSide) => Math.min(150, Math.floor((maxSide * 72) / Math.max(width, height, 1)));
async function render({ bytes, page, maxSide }) {
  const { LiteParse } = await loadParser();
  const input = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // The page read as a parse reads it (its blocks, rules and words): its size, and what the reader says of it with its
  // picture (a table not certain cell by cell), worked out from the page itself on every call, never from what is cached.
  const sized = await new LiteParse(parserConfig({ targetPages: String(page), maxPages: 1 })).parse(input);
  const one = sized.pages.find(entry => entry.pageNum === page);
  if (!one) return { totalPages: sized.totalPages, missing: true };
  // The drawn size is checked, not assumed (a page's /UserUnit scales it): drawn again smaller until both sides keep to
  // maxSide; a page too large even at 1 dpi is refused, never drawn past the limit.
  let dpi = pictureDpi(one.width, one.height, maxSide), shot = null;
  for (let tries = 0; tries < 4; tries += 1) {
    if (dpi < 1) break;
    [shot] = await new LiteParse({ ocrEnabled: false, quiet: true, dpi }).screenshot(input, [page]);
    const longest = Math.max(shot.width, shot.height);
    if (longest <= maxSide) break;
    const smaller = Math.floor((dpi * maxSide) / longest);
    shot = Object.assign(shot, { over: true });
    dpi = smaller < dpi ? smaller : dpi - 1;
  }
  if (!shot || shot.over === true) return { totalPages: sized.totalPages, page, tooLarge: true, width: shot?.width ?? null, height: shot?.height ?? null };
  return { totalPages: sized.totalPages, page, dpi, width: shot.width, height: shot.height, png: shot.imageBuffer, blank: shot.isSolidFill === true,
    textChars: (one.textItems ?? []).reduce((sum, item) => sum + `${item.text ?? ''}`.trim().length, 0), model: pageModel(one) };
}

// Wired only in the parser's own process, which readDocument forks with this mark (a test may import parserConfig).
if (process.env.APC_DOCUMENT_PARSER_PROCESS === '1' && typeof process.send === 'function') {
process.on('disconnect', () => process.exit(0));
process.on('message', async message => {
  if (message?.type !== 'parse' && message?.type !== 'render') return;
  try {
    const result = message.type === 'render' ? await render(message) : await parse(message);
    process.send({ type: 'result', id: message.id, ok: true, result });
  } catch (error) {
    const text = `${error?.message ?? error}`;
    const code = error?.code === 'parser_binding' ? 'parser_binding' : /password/iu.test(text) ? 'locked' : /native module|Failed to load/iu.test(text) ? 'parser_unavailable' : 'parse_failed';
    process.send({ type: 'result', id: message.id, ok: false, code, error: text.slice(0, 300) });
  }
});
process.send?.({ type: 'ready' });
}
