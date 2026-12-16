// DOCREAD0108 (tier 3): the scan reader's own process. readDocument (src/apc-document-scan-host.mjs) starts it for one
// call's scanned pages and it is gone when the call ends. It is the only module that loads the scan parser: LiteParse
// 2.21.4 under the alias `liteparse-scan` (the text reader keeps 2.20.0 and its own process), with the local model
// OCRia-nano-1, which it finds only through LITEPARSE_MODEL_DIR (given by its parent; the model folder was checked against
// the engine's manifest before this process was started). Its parent denies it the network and bounds its memory from
// outside, gives it a temporary folder of its own, and kills it at the call's deadline: there is no deadline in here.
//
// One request, one page: a PDF's page, or an image (its original bytes, as a Buffer). The page model handed back is the
// text reader's (src/apc-document-parse-child.mjs pageModel), each run marked with where it came from: the page's own
// text layer, or the model (`ocr`, with the line's confidence).
import { pageModel } from './apc-document-parse-child.mjs';
import { assertPinnedBinding, watchBindings } from './apc-document-pins.mjs';
import { SCAN_DPI } from './apc-document-scan.mjs';

// The settings the scan parser is constructed with (pure). The local backend is named, there is no server address, an OCR
// failure fails the parse (never a silent page without words), one worker (one page at a time), never Tesseract.
// (`modelRoot` is not a setting of the parser's: the library reads it from LITEPARSE_MODEL_DIR; it is taken here so the
// caller states which model this configuration is for.)
export function scanParserConfig({ modelRoot, targetPages } = {}) {
  void modelRoot;
  return {
    ocrEnabled: true,
    ocrBackend: 'ocria-nano',
    ocrFailureFatal: true,
    numWorkers: 1,
    outputFormat: 'json',
    extractBlocks: true,
    extractVectorGraphics: true,
    emitWordBoxes: true,
    includeComplexity: true,
    keepHeadersFooters: true,
    continueOnPageError: true,
    quiet: true,
    ...(targetPages ? { targetPages: `${targetPages}` } : {}),
    maxPages: 1,
  };
}

let loaded = null;
async function loadParser() {
  if (loaded) return loaded;
  const opened = watchBindings();
  const { LiteParse } = await import('liteparse-scan');
  assertPinnedBinding('scan', opened());
  loaded = { LiteParse };
  return loaded;
}

const round4 = value => Math.round(value * 10_000) / 10_000;
// The text reader's page model, each run marked: the library sets a recognized line's font to "OCR" and gives it a score.
function scanModel(page) {
  const model = pageModel(page);
  const source = page.textItems ?? [];
  model.items = model.items.map((item, at) => (source[at]?.fontName === 'OCR'
    ? { ...item, ocr: true, ...(typeof source[at].confidence === 'number' && Number.isFinite(source[at].confidence) ? { confidence: round4(source[at].confidence) } : {}) }
    : item));
  // This parser's table without ruling lines (its kind "merged_table": rows of cells, no header row named) is a table to
  // the layout, read as the text reader's are: a cell with words and no ink behind it is the parser's guess.
  model.blocks = model.blocks.map((block, at) => (block.kind !== 'merged_table' ? block
    : { ...block, kind: 'table', ...((page.blocks?.[at]?.rows ?? []).flat().some(cell => !cell.bbox && `${cell.text ?? ''}`.trim()) ? { estimated: true } : {}) }));
  return model;
}

// picture: the page is first drawn (at the model's resolution; its size was bounded by the parent) and the picture is what
// the model reads: for an explicit request on a page the library would not send to its model (a digital page), so that an
// explicit request is always a model's read. Its boxes are scaled back to the page's own points.
async function scan({ bytes, page = null, picture = false, size = null }) {
  const { LiteParse } = await loadParser();
  const input = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const started = performance.now();
  if (picture) {
    const [shot] = await new LiteParse({ ocrEnabled: false, quiet: true, dpi: SCAN_DPI }).screenshot(input, [page]);
    if (!shot) return { missing: true };
    const result = await new LiteParse(scanParserConfig()).parse(Buffer.from(shot.imageBuffer));
    const one = result.pages?.[0];
    if (!one) return { missing: true };
    const model = scanModel(one);
    const kx = size?.width && model.width ? size.width / model.width : 1, ky = size?.height && model.height ? size.height / model.height : 1;
    const r = value => Math.round(value * 100) / 100;
    model.items = model.items.map(item => ({ ...item, x: r(item.x * kx), y: r(item.y * ky), width: r(item.width * kx), height: r(item.height * ky),
      ...(item.words ? { words: item.words.map(([text, x, y, w, h]) => [text, r(x * kx), r(y * ky), r(w * kx), r(h * ky)]) } : {}) }));
    model.blocks = model.blocks.map(block => (block.bbox ? { ...block, bbox: { ...block.bbox, x: block.bbox.x * kx, y: block.bbox.y * ky, width: block.bbox.width * kx, height: block.bbox.height * ky } } : block));
    model.rules = [];
    return { model: { ...model, page, width: size?.width ?? model.width, height: size?.height ?? model.height }, picture: true, parseMs: Math.round(performance.now() - started) };
  }
  const result = await new LiteParse(scanParserConfig({ targetPages: page ?? undefined })).parse(input);
  const one = page === null ? result.pages?.[0] : result.pages?.find(entry => entry.pageNum === page);
  if (!one) return { missing: true, pageErrors: (result.pageErrors ?? []).map(error => ({ page: error.pageNum, message: `${error.message}`.slice(0, 200) })) };
  return { model: scanModel(one), picture: false, parseMs: Math.round(performance.now() - started) };
}

// Wired only in the scan reader's own process (a test may import scanParserConfig).
if (process.env.APC_DOCUMENT_SCAN_PROCESS === '1' && typeof process.send === 'function') {
  process.on('disconnect', () => process.exit(0));
  process.on('message', async message => {
    if (message?.type !== 'scan') return;
    try {
      process.send({ type: 'result', id: message.id, ok: true, result: await scan(message) });
    } catch (error) {
      const text = `${error?.message ?? error}`;
      const code = error?.code === 'parser_binding' ? 'parser_binding' : /password/iu.test(text) ? 'locked' : 'scan_failed';
      process.send({ type: 'result', id: message.id, ok: false, code, error: text.slice(0, 300) });
    }
  });
  process.send({ type: 'ready' });
}
