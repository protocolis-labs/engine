// DOCREAD0105 (tier 1, digital PDFs): readDocument {url? | link?, pages?}, on demand: a PDF read where it is, in one call
// from what the agent already holds (a link describe lists, the address it navigated to, the download that produced).
//
// The owner loads this module on the op's first call only (a dynamic import), and this module starts the parser's own
// process (src/apc-document-parse-child.mjs) only when a document is parsed or drawn: a run that never reads a document
// loads none of it. Only node built-ins and the pure layout module are imported here.
//
// Where the bytes come from, first to last: the document this session already holds (the latest file a page handed the
// browser: a PDF a click or a navigation downloaded) when it is the one asked for or none is named; this process's memory
// (an address already read in the session); else the address (a url, a link's words as describe lists it, or the page
// itself when it is a PDF no form submission produced: a form's answer is never sent again) read in memory by the session
// (runtime documentRequest: on Chromium the browser's own network stack, streamed and cut at the bound). Reading never
// saves a user download and keeps no persistent copy of its own (the bytes live in this process's memory, bounded; the
// held download is the session's own slot, read where it is); the only file it writes is a page's picture, when asked.
//
// What comes back: each page's text in reading order, its tables as markdown (src/apc-document-layout.mjs), boxes on
// request, a reply bounded as read's is, with the call that reads on in `more` (its `next`). A page with no text layer
// is said plainly and its picture offered (pageImage), answered as the image op answers one, with what APC cannot vouch
// for said. The seams for the later tiers: hooks.ocr (an OCR server the parser sends flagged pages to) and the parse
// process's page model.
import { createHash } from 'node:crypto';
import { randomUUID } from 'node:crypto';   // (its own line: the line above is a pinned pre-image of the 0.10.5 mutant test)
import { closeSync, constants as fsConstants, fstatSync, mkdirSync, openSync, readSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DOCUMENT_LIMITS, documentWindow, layoutPage, linkTables, pageBoxes, parsePageRange, rangeText, renderPage, scanTrigger } from './apc-document-layout.mjs';

const MiB = 1024 * 1024;
const mib = bytes => `${(bytes / MiB).toFixed(1)} MiB`;
const CAP_WORDS = `readDocument reads documents up to ${DOCUMENT_LIMITS.maxBytes / MiB} MiB`;
const SHAPE = '{"op":"readDocument","url":"…"} or {"op":"readDocument","link":"words of the link"}; pages?, from?, limit?, boxes?; a page\'s picture: pageImage, path?';

// ---- the parser's process ----

const CHILD = fileURLToPath(new URL('./apc-document-parse-child.mjs', import.meta.url));
const IDLE_MS = 30_000;
// A page's picture: its longer side at most this many pixels (what a model that sees takes whole), and at most the
// engine's inline screenshot bound in bytes (drawn again at half the resolution once when over it).
export const PICTURE_MAX_SIDE = 1_568;
const PICTURE_MAX_BYTES = 8 * 1024 * 1024;
let host = null;

// DOCREAD0108: what a reader's process must never inherit (REV2 part 2): variables the parser's bindings read to pick a
// model, an ONNX Runtime or a PDFium of someone else's choosing. The text reader gets none of them; the scan reader gets its
// model root from its parent alone (src/apc-document-scan-host.mjs).
export const READER_ENV_OVERRIDES = Object.freeze(['LITEPARSE_MODEL_DIR', 'ORT_DYLIB_PATH', 'PDFIUM_LIB_PATH', 'TESSDATA_PREFIX']);
// DOCREAD0108 (tier 3): what decides and words a scan read (src/apc-document-scan.mjs), loaded on the first call that has
// an image or a page for the model: a read of digital pages loads this module and its layout alone, as before.
let scanKit = null;
const loadScanKit = async () => (scanKit ??= await import('./apc-document-scan.mjs'));
function textReaderEnv() {
  const env = { ...process.env, APC_DOCUMENT_PARSER_PROCESS: '1' };
  for (const name of READER_ENV_OVERRIDES) delete env[name];
  return env;
}
function startHost() {
  const child = fork(CHILD, [], { serialization: 'advanced', stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
    execArgv: ['--max-old-space-size=768'], env: textReaderEnv() });
  const state = { child, pending: new Map(), stderr: '', idle: null, exited: false, next: 1 };
  child.stderr?.on('data', chunk => { state.stderr = `${state.stderr}${chunk}`.slice(-2_000); });
  child.on('message', message => {
    if (message?.type !== 'result') return;
    const waiter = state.pending.get(message.id);
    if (!waiter) return;
    state.pending.delete(message.id);
    clearTimeout(waiter.timer);
    if (message.ok) waiter.resolve(message.result); else waiter.reject(Object.assign(new Error(message.error), { code: message.code }));
  });
  child.on('exit', (code, signal) => {
    state.exited = true;
    if (host === state) host = null;
    clearTimeout(state.idle);
    for (const waiter of state.pending.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(Object.assign(new Error(`the document parser stopped (${signal ?? `exit ${code}`})${state.stderr ? `: ${state.stderr.trim().split('\n').at(-1).slice(0, 200)}` : ''}`),
        { code: waiter.killed ? 'parse_timeout' : 'parse_crashed' }));
    }
    state.pending.clear();
  });
  child.on('error', () => {});
  return state;
}

const rest = state => { state.child.unref(); state.child.channel?.unref?.(); };
const busy = state => { state.child.ref(); state.child.channel?.ref?.(); };

// One call into the parser's process (a parse, a page drawn), killed when it outlives timeoutMs. The process stays for
// IDLE_MS after its last call (it never keeps the owner alive), so a second document, a continuation or a page's picture
// does not pay its start again.
function callParser(message, timeoutMs) {
  if (!host || host.exited) host = startHost();
  const state = host;
  clearTimeout(state.idle);
  busy(state);
  const id = state.next++;
  return new Promise((resolve, reject) => {
    const waiter = { resolve, reject, killed: false, timer: setTimeout(() => {
      waiter.killed = true;
      try { state.child.kill('SIGKILL'); } catch {}
    }, Math.max(1_000, timeoutMs)) };
    state.pending.set(id, waiter);
    try { state.child.send({ ...message, id }); }
    catch (error) { state.pending.delete(id); clearTimeout(waiter.timer); reject(Object.assign(error, { code: 'parse_crashed' })); }
  }).finally(() => {
    if (state.exited || state.pending.size > 0) return;
    rest(state);
    state.idle = setTimeout(() => { try { state.child.kill(); } catch {} }, IDLE_MS);
    state.idle.unref?.();
  });
}
export const parseDocument = (bytes, { targetPages, maxPages = DOCUMENT_LIMITS.maxPagesPerCall, timeoutMs = 20_000, ocr = null } = {}) =>
  callParser({ type: 'parse', bytes, targetPages, maxPages, ocr }, timeoutMs);
// One page drawn as a PNG whose longer side is at most maxSide pixels.
export const renderDocumentPage = (bytes, { page, maxSide = PICTURE_MAX_SIDE, timeoutMs = 15_000 } = {}) =>
  callParser({ type: 'render', bytes, page, maxSide }, timeoutMs);

export function stopDocumentParser() {
  const state = host;
  host = null;
  if (state && !state.exited) { clearTimeout(state.idle); try { state.child.kill('SIGKILL'); } catch {} }
}
export const documentParserRunning = () => Boolean(host && !host.exited);

// ---- what the bytes are ----

export function sniffDocument(bytes) {
  const head = bytes.subarray(0, 1024);
  const text = head.toString('latin1');
  // (DOCREAD0108) A definite signature at the file's first byte is read before any looser mark: an image that also carries
  // a PDF marker in its first kilobyte is neither clearly one nor the other, and is handed to neither parser.
  const pictured = /^(?:\x89PNG|\xff\xd8\xff|GIF8|II\*\x00|MM\x00\*|RIFF....WEBP)/su.test(text);
  if (pictured && head.includes('%PDF-')) return { kind: 'other', said: 'a file that begins as an image and also carries a PDF marker; readDocument does not guess which it is' };
  if (head.includes('%PDF-')) return { kind: 'pdf' };
  if (text.startsWith('PK\x03\x04')) return { kind: 'office', said: 'an Office or zip file (DOCX, XLSX, PPTX and the like are not read by readDocument)' };
  if (/^(?:\x89PNG|\xff\xd8\xff|GIF8|II\*\x00|MM\x00\*|RIFF....WEBP)/su.test(text)) return { kind: 'image', said: 'an image, not a PDF (see it with image or screenshot)' };
  if (/^\s*<(?:!doctype|html|head|body|\?xml)/iu.test(text)) return { kind: 'page', said: 'a web page, not the document (often a sign-in or an error page served in its place)' };
  return { kind: 'other', said: 'not a PDF document' };
}

// ---- held documents and continuations (this process, a few at a time) ----

// In this process's memory only (nothing is written to disk), for the session's life, bounded by size:
// - documents: a document's bytes by its id (the first 12 hex of its SHA-256), the most recently read last; the oldest go
//   first once their bytes pass MEMORY_MAX_BYTES (the latest is always kept), and its renders with it;
// - addresses: the address a document was fetched from, with the validators its answer gave (ETag, Last-Modified), so a
//   second read of that address (another page range) asks the site nothing; a continuation names the document (doc);
// - renders: a document's pages as read, by document and page range, the most recent four.
export const MEMORY_MAX_BYTES = 64 * 1024 * 1024;
const ALIASES_MAX = 256; // addresses kept, each counted at its own length plus 128 bytes toward the bound
const documents = new Map(), addresses = new Map(), renders = new Map();
const aliasBytes = () => [...addresses.keys()].reduce((sum, key) => sum + key.length * 2 + 128, 0);
function keepAddress(address, entry) {
  addresses.delete(address);
  addresses.set(address, entry);
  while (addresses.size > ALIASES_MAX) addresses.delete(addresses.keys().next().value);
}
const remember = (key, value) => { renders.delete(key); renders.set(key, value); while (renders.size > 4) renders.delete(renders.keys().next().value); };
function keepDocument(doc, bytes, facts) {
  documents.delete(doc);
  documents.set(doc, { bytes, facts });
}
// The bound, checked once the latest document and its address are both in: the oldest documents go (their renders and
// addresses with them) until the documents' bytes and every address kept fit; the latest is always kept.
function fitMemory(latest) {
  let total = [...documents.values()].reduce((sum, entry) => sum + entry.bytes.length, 0) + aliasBytes();
  for (const [old, entry] of [...documents]) {
    if (total <= MEMORY_MAX_BYTES) break;
    if (old === latest) continue;
    documents.delete(old);
    total -= entry.bytes.length;
    for (const key of [...renders.keys()]) if (key.startsWith(`${old}|`)) renders.delete(key);
    for (const [address, held] of [...addresses]) if (held.doc === old) { addresses.delete(address); total -= address.length * 2 + 128; }
  }
}
// Each held download read, by its handle: the document its bytes made, so a handle reads that content or nothing (the last 64).
const heldContent = new Map();
// What each document read came from (its address or the held download), kept past its bytes (the last 64), so an expired
// handle can say how to read the same thing again.
const origins = new Map();
const noteOrigin = (doc, facts) => { origins.delete(doc); origins.set(doc, { source: facts.source, url: facts.url ?? null, name: facts.name ?? null });
  while (origins.size > 64) origins.delete(origins.keys().next().value); };
function expired(doc) {
  const origin = origins.get(doc);
  const recover = origin?.source === 'session' && origin.url ? { op: 'readDocument', url: origin.url } : null;
  const how = recover ? 'read its address again (recover; if the document there has changed since, that is another document)'
    : origin?.source === 'download' ? 'read the download while it is held ({"op":"readDocument"}), or repeat the act that downloaded it'
      : 'read it again by its url or link';
  return refuse(`document ${doc} is no longer kept in this session's memory: ${how}`, { code: 'document_expired', ...(recover ? { recover } : {}) });
}
export function forgetDocuments() { renders.clear(); documents.clear(); addresses.clear(); origins.clear(); heldContent.clear(); }
export const documentMemory = () => ({ documents: documents.size, bytes: [...documents.values()].reduce((sum, entry) => sum + entry.bytes.length, 0) + aliasBytes(), addresses: addresses.size });

// ---- the page's links, read in APC's isolated world (the owner's eval) ----

export const LINKS_SOURCE = `return (function(){
  const out = [], seen = new Set();
  const say = el => (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title')
    || (el.querySelector && el.querySelector('img[alt]') ? el.querySelector('img[alt]').alt : '') || '').replace(/\\s+/g, ' ').trim();
  const add = (words, href) => { if (!/^https?:/i.test(href || '') || out.length >= 3000) return; const key = words + '\\n' + href;
    if (!seen.has(key)) { seen.add(key); out.push([words.slice(0, 300), href.slice(0, 4096)]); } };
  for (const el of document.querySelectorAll('a[href], area[href]')) add(say(el), el.href);
  for (const el of document.querySelectorAll('embed[src], object[data], iframe[src]')) {
    add(el.getAttribute('title') || el.getAttribute('aria-label') || el.getAttribute('name') || '', el.src || el['data']);
  }
  return JSON.stringify(out);
})()`;
export const TYPE_SOURCE = 'return document.contentType';

const fold = words => `${words}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
const noHash = address => { try { const url = new URL(address); url.hash = ''; return url.href; } catch { return null; } };

export function chooseLink(links, words) {
  const want = fold(words);
  const exact = links.filter(([text]) => fold(text) === want);
  const within = exact.length ? exact : links.filter(([text]) => fold(text).includes(want));
  const byDocument = new Map();
  for (const [text, href] of within) if (!byDocument.has(noHash(href))) byDocument.set(noHash(href), { text, href });
  const hrefs = [...byDocument.values()];
  if (hrefs.length === 1) return { href: hrefs[0].href };
  if (hrefs.length > 1) return { several: hrefs.slice(0, 6) };
  const documents = links.filter(([, href]) => /\.pdf(?:$|[?#])/iu.test(href)).slice(0, 6).map(([text, href]) => ({ text, href }));
  return { none: true, documents };
}

const nameOf = (address, disposition) => {
  const given = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/iu.exec(disposition ?? '');
  if (given) { try { return decodeURIComponent(given[1]).slice(0, 180); } catch { return given[1].slice(0, 180); } }
  try { return decodeURIComponent(new URL(address).pathname.split('/').filter(Boolean).at(-1) ?? '').slice(0, 180) || null; } catch { return null; }
};

// ---- the op ----

const refuse = (error, extra = {}) => ({ ok: false, error, ...extra });

function validate(command) {
  const has = key => command[key] !== undefined && command[key] !== null;
  if (has('url') && (typeof command.url !== 'string' || !command.url.trim() || command.url.length > 4096)) return 'url takes the document\'s address (at most 4096 characters)';
  if (has('link') && (typeof command.link !== 'string' || !command.link.trim() || command.link.length > 300)) return 'link takes the words of a link as describe lists it (at most 300 characters)';
  if (has('url') && has('link')) return 'give url or link, not both';
  if (has('doc') && (typeof command.doc !== 'string' || !/^[0-9a-f]{12}$/u.test(command.doc))) return 'doc takes the document id a readDocument reply gave';
  if (has('doc') && (has('url') || has('link'))) return 'doc names a document already read: give it without url or link';
  if (has('from') && !(Number.isSafeInteger(command.from) && command.from >= 0)) return 'from is the character offset a reply gave as its next call (more, next)';
  if (has('render') && !(typeof command.render === 'string' && /^[0-9a-f]{12}$/u.test(command.render))) return 'render names the read a reply\'s next call continues (more, next)';
  if (has('limit') && !(Number.isSafeInteger(command.limit) && command.limit >= 1)) return `limit counts characters (${DOCUMENT_LIMITS.minCharacters} to ${DOCUMENT_LIMITS.maxCharacters})`;
  if (has('boxes') && typeof command.boxes !== 'boolean') return 'boxes takes true or false';
  if (has('ocr') && typeof command.ocr !== 'boolean') return 'ocr takes true or false (true: the pages named are read by the scan reader)';
  if (has('ocr') && has('pageImage')) return 'ocr reads pages with the scan reader: give it with pages, not with pageImage';
  if (has('held') && !(typeof command.held === 'string' && /^[0-9a-f]{16}$/u.test(command.held))) return 'held takes the download handle a receipt\'s readDocument call gave';
  if (has('held') && (has('url') || has('link') || has('doc'))) return 'held names one held download: give it without url, link or doc';
  if (has('pageImage') && !(Number.isSafeInteger(command.pageImage) && command.pageImage >= 1)) return 'pageImage takes one page\'s number (its picture)';
  if (has('pageImage') && ['pages', 'from', 'limit', 'boxes'].some(has)) return 'pageImage gives one page\'s picture: give it with doc (or url, link) and path? only';
  if (has('path') && !has('pageImage')) return 'path is where a page\'s picture is written (with pageImage)';
  if (has('path') && (typeof command.path !== 'string' || !command.path.startsWith('/') || !/\.png$/iu.test(command.path))) return 'path takes an absolute file path ending in .png';
  const range = parsePageRange(command.pages);
  if (range.error) return range.error;
  return null;
}

// The pages one call parses: those the range names, in order, at most maxPagesPerCall of them (the document's length is
// not known before its parse; pages past its end are none).
function wantedPages(ranges, cap = DOCUMENT_LIMITS.maxPagesPerCall) {
  const pages = [];
  for (const [first, last] of [...ranges].sort((a, b) => a[0] - b[0])) {
    for (let page = Math.max(first, (pages.at(-1) ?? 0) + 1); page <= last && pages.length < cap; page += 1) pages.push(page);
    if (pages.length >= cap) break;
  }
  return pages;
}
function pagesAfter(ranges, lastParsed, total) {
  const after = [];
  for (const [first, last] of ranges) for (let page = Math.max(first, lastParsed + 1); page <= Math.min(last, total); page += 1) after.push(page);
  return [...new Set(after)].sort((a, b) => a - b);
}

// ---- DOCREAD0108 (tier 3): the pages a local model reads ----

const NOT_READ = "so this page's words were not read; its picture is offered.";
// Which of the parsed pages go to the scan reader, and what came back: models (a page's model as the scan reader read it),
// notes (why a page that would have been read was not: said on the page, with its picture), stop (a scan the deadline or
// a crash ended: its page, tier 1's own code and words), through (the last page this call answers for), read (how many).
// DOCREAD0108 (TIER3-REVIEW-RULINGS F6): a cursor into a read's text (`from`) belongs to the READ it was cut from. Each
// read has an id, and a cursor cut from a read a model had a part in carries that id (`render`), so two cursors that look
// alike are never confused: it is answered by that read alone, and when that read is gone or was replaced it is told it
// expired, never served from other text and never read again under it. A cursor with no id is a digital read's, whose
// text is the same on every reading: any kept digital read of it serves, or the document is parsed again, as in 0.10.7.
// A read that was cut short or that met a passing refusal (another scan in the slot, memory short) answers its own
// cursors only: a fresh call reads again.
// (`touched`: a scan was attempted for the read, or the scan tier cut its page range, whatever came of it.)
const involved = render => Boolean(render.ocr) || render.own === true || render.touched === true;
function heldRender(render, command) {
  if (!render) return null;
  if (command.render !== undefined) return render.id === command.render ? render : null;
  if (command.from > 0) return involved(render) ? null : render;
  // (a lane-on call never re-serves a read whose pages the layout held tables on: the lane is consulted
  // under this call's own conditions — the same discipline as a read a scan or the lane had a part in)
  if (render.own === true || (process.env.APC_NEMOTRON_LANE === '1' && (render.tablesHeld ?? 0) > 0)) return null;
  return render;
}
const cursorExpired = (command, doc, extra = {}) => ({ ok: false, error: 'this continuation expired (the read it was cut from is no longer held); read again', code: 'continuation_expired',
  ...(doc ? { document: { doc, ...extra } } : {}),
  more: { next: { op: 'readDocument', ...(doc ? { doc } : command.url !== undefined ? { url: command.url } : {}), ...(command.pages !== undefined ? { pages: command.pages } : {}),
    ...(command.limit !== undefined ? { limit: command.limit } : {}), ...(command.boxes === true ? { boxes: true } : {}), ...(command.ocr === true ? { ocr: true } : {}) } } });
async function scanPages({ parsed, bytes, facts, forced, timeLeft, journal }) {
  // (`transient`: a page was not read for a reason that can be gone by the next call: another scan held the slot, memory
  // was short. Such a read is not kept as the document's read.)
  const out = { models: new Map(), notes: new Map(), stop: null, through: Infinity, read: 0, kit: null, transient: false, launches: 0,
    // SCANREASONS01015 (0.10.15 item 5c): each page not read carries one class of the closed list (src/apc-document-scan.mjs
    // scanReasonOf); `notStarted`: the class of a reader that could not start at all (the reply is then no ok with no words).
    reasons: new Map(), notStarted: null };
  const note = (page, said, reason) => { out.notes.set(page, said); out.reasons.set(page, reason); };
  const candidates = parsed.pages.filter(page => forced || scanTrigger(page) === 'auto');
  if (candidates.length === 0) return out;
  const { SCAN_DPI, SCAN_LIMITS, scanReasonOf } = out.kit = await loadScanKit();
  const host = await import('./apc-document-scan-host.mjs');
  const not = await host.scanReadiness();
  if (not) {
    // (A platform with no scan reader in this release answers as it did, its pages cut where they were; an explicit
    // request is told.)
    const reason = scanReasonOf(not);
    if (not.code !== 'unsupported' || forced) for (const page of candidates) note(page.page, not.said, reason);
    if (reason === 'module_missing' || reason === 'no_memory') out.notStarted = reason;
    // (Memory short, the model not installed, or its installation damaged: all can be gone by the next call, an install in
    // between included. Such a read is not kept as the document's: a fresh request asks again. A platform with no scan
    // reader answers the same every time.)
    out.transient = not.code !== 'unsupported';
    return out;
  }
  // ONE deadline for the whole call (REV2e): the wait for the slot, every page's process, its start and its reading.
  const deadlineAt = Date.now() + timeLeft() - 1_500;
  let session = null, launches = 0;
  try {
    // Each scanned page is read by a process of its own. A call starts at most SCAN_LIMITS.pagesPerCall of them, counted
    // as they are STARTED (a page refused for its size or for memory starts none and uses none): the call's pages end
    // before the first page that would need one more. What ends one page's process decides what happens next: memory
    // (not enough to start, or the OS stopped it at its limit) is that page's alone, said on it with its picture, and
    // the next page is read; the deadline or any other end stops the call's scans at that page, the pages read kept.
    for (const page of candidates) {
      // The pixels the model would be given, bounded before anything is drawn: an image's own (checked as it came in), a
      // PDF page's at the scan reader's resolution from its size as the parser gave it, unrounded (a size a hair over a
      // pixel line must not round down under it). A size that is not a finite positive number bounds nothing.
      const [wide, high] = Array.isArray(page.exact) ? page.exact : [page.width, page.height];
      const pixels = facts.image ? facts.image.width * facts.image.height
        : Number.isFinite(wide) && Number.isFinite(high) && wide > 0 && high > 0 ? Math.ceil((wide / 72) * SCAN_DPI) * Math.ceil((high / 72) * SCAN_DPI) : Infinity;
      if (!(pixels <= SCAN_LIMITS.maxPixels)) {
        note(page.page, Number.isFinite(pixels) ? `Page ${page.page} is too large to read as a scan (${(pixels / 1e6).toFixed(1)} megapixels at the scan reader's resolution; it reads up to ${SCAN_LIMITS.maxPixels / 1e6}), ${NOT_READ}`
          : `Page ${page.page} gives no usable size, so it is not drawn for the scan reader, ${NOT_READ}`, 'decode');
        continue;
      }
      if (launches >= SCAN_LIMITS.pagesPerCall) { out.through = page.page - 1; break; }
      if (session === null) {
        session = await host.openScan({ deadlineAt, note: row => { try { journal?.({ ok: false, ...row }); } catch { /* the reply stands */ } } });
        if (session.unavailable) {
          const { code, said } = session.unavailable;
          session = null;
          const reason = scanReasonOf({ code, said });
          for (const rest of candidates) if (!out.models.has(rest.page) && !out.notes.has(rest.page)) note(rest.page, said, reason);
          if (reason === 'module_missing' && out.read === 0) out.notStarted = reason;
          out.transient = code === 'busy' || code === 'recovering';
          break;
        }
      }
      // (An explicit request on a page the library would not send to its model, a digital one, is read from its picture:
      // an explicit request is always the model's read.)
      const got = await session.page({ bytes, page: facts.image ? null : page.page, picture: forced && !facts.image && page.needsOcr !== true,
        size: { width: page.width, height: page.height } });
      // (A page that was answered "not enough memory now", or for which nothing could be prepared, started no process.)
      if (got.launched ?? !(got.memory || got.setup || got.install)) { launches += 1; out.launches = launches; }
      if (got.ok) {
        const read = got.result;
        if (read?.missing || !read?.model) { note(page.page, `The scan reader returned nothing for this page, ${NOT_READ}`, 'decode'); continue; }
        out.models.set(page.page, { ...read.model, page: page.page, ...(page.label ? { label: page.label } : {}) });
        out.read += 1;
      } else if (got.memory) { note(page.page, got.memory, 'no_memory'); out.transient = true; if (out.read === 0) out.notStarted ??= 'no_memory'; }
      else if (got.oom) note(page.page, `The scan reader ran out of memory while reading this page and was stopped (a scan may use ${Math.round(SCAN_LIMITS.memBytes / (1024 * 1024))} MiB here), ${NOT_READ}`, 'no_memory');
      else if (got.limits || got.setup || got.install) {
        // (The host refused to start the reader, this process could not prepare for it, or the model's installation stopped
        // checking out between pages: no second try this call. The last can be mended by an install: a fresh call reads again.)
        const reason = scanReasonOf(got);
        for (const rest of candidates) if (!out.models.has(rest.page) && !out.notes.has(rest.page)) note(rest.page, got.limits ?? got.setup ?? got.install, reason);
        if (got.install) out.transient = true;
        if ((got.limits || got.setup) && out.read === 0) out.notStarted = reason;
        break;
      } else if (got.stop) { out.stop = { page: page.page, code: got.stop, message: `${got.message ?? ''}`, reason: scanReasonOf(got) }; break; }
      else {
        const why = `${got.refused?.message ?? 'no answer'}`.slice(0, 200);
        if (got.refused?.code === 'parser_binding') {
          for (const rest of candidates) if (!out.models.has(rest.page) && !out.notes.has(rest.page)) note(rest.page, `The scan reader cannot be used here: ${why}; ${NOT_READ}`, 'module_missing');
          if (out.read === 0) out.notStarted = 'module_missing';
          break;
        }
        note(page.page, `The scan reader failed on this page (${why}), ${NOT_READ}`, scanReasonOf(got));
      }
    }
  } finally {
    // (Every page's process gone, its folder removed, the slot free: waited for up to the call's deadline. A stop that is
    // still being cleaned up then goes on being cleaned up, holding the slot, after this call has answered.)
    if (session) await Promise.race([session.close(), new Promise(resolve => { setTimeout(resolve, Math.max(0, deadlineAt + 1_000 - Date.now())).unref?.(); })]);
  }
  if (out.stop !== null) out.through = Math.min(out.through, out.stop.page - 1);
  return out;
}

// A page the model read, as the reply gives it on every slice of it (REV2 part 7): that a model read it, the median of
// its lines' own scores with how many were scored, the sentence at every score, its picture every time (first under the
// line, or with no score). How a page was read is said of the PAGE and nothing finer: a page the model read is marked so
// whole, with the warning, also where words of its own text layer stand among the model's lines. Where the model
// recognized nothing, that is said and the page's own text stands as the text reader gave it.
function scanReadPage({ SCAN_LIMITS, SCAN_WORDS, medianLineConfidence }, layout, model, source, doc) {
  const picture = { op: 'readDocument', doc, pageImage: model.page };
  const worded = item => `${item.text ?? ''}`.trim() !== '';
  const lines = (model.items ?? []).filter(item => item.ocr === true && worded(item));
  const noLayer = (source.items ?? []).some(worded) ? {} : { noTextLayer: true };
  if (lines.length === 0) {
    const { page, ...own } = renderPage(layoutPage(source));
    return { page: model.page, read: 'ocr', picture, ...own, medianLineConfidence: null, scoredLines: 0, ocrYield: 'none', warning: SCAN_WORDS.warning };
  }
  // (Read as a page with words: what is said of a page that is mostly an image is tier 1's, and not this page's.)
  const read = renderPage({ ...layout, needsOcr: false });
  const { median, scored } = medianLineConfidence(lines);
  const low = median === null || median < SCAN_LIMITS.lowConfidence;
  const notes = [median !== null && low ? SCAN_WORDS.low : null, read.note ?? null].filter(Boolean);
  return { page: model.page, ...(read.label ? { label: read.label } : {}), read: 'ocr', ...(low ? { picture } : {}), text: read.text,
    ...(read.tables ? { tables: read.tables } : {}), ...(read.uncertain ? { uncertain: true } : {}),
    medianLineConfidence: median === null ? null : Math.round(median * 10_000) / 10_000, scoredLines: scored, ...(median !== null && low ? { lowConfidence: true } : {}),
    ...(notes.length ? { note: notes.join('; ') } : {}), warning: SCAN_WORDS.warning, ...(low ? {} : { picture }), ...noLayer };
}

// ---- the Nemotron complement lane (Phase C, DESIGN-B as amended by Gate A) ----
// A SECOND picture reader, never a replacement: consulted only where the owner asked for it and the
// page's own answer is already whole, for pages the bundled reader's own layout says hold a table (a
// kind:'table' block whose FIRST row names >= 2 columns; routing seat 7 Dec 06:01Z — chart axis and
// legend grids never trigger). It only ADDS: structured table cells, semantic classes and a reading
// order, marked as a second reader's, with the honesty sentence on the warning (its values are not
// checked against the page's own text; the picture is where they can be). Every fallback is the
// bundled reader's answer standing whole with a laneNote (a reason of the closed list, what would
// help). The lane is OFF — and the reply byte-identical to the bundled reader's own — unless
// APC_NEMOTRON_LANE names it and readiness passes on this host. One session for the whole call, one
// page at a time, the sidecar warm across pages; the session's slot, deadline and proof discipline are
// the lane host's own (src/apc-document-nemotron-host.mjs).
async function nemotronLane({ pages, models, sources, scans, facts, bytes, doc, timeLeft, journal }) {
  // (a cheap local gate — is there a table block anywhere in this read's models — keeps the lane host
  // unloaded for the reads that could never hold one; the RULE itself is the host's own, never a copy)
  const cheap = models.filter(model => (model?.blocks ?? []).some(block => block?.kind === 'table')).length;
  // (read at call time: the call's environment may name the lane per call. With the lane OFF the host
  // is never even imported — nothing of the lane loads into an opt-out call; the refusal marker this
  // returns is the cheap superset (any table-shaped block, chart grids included), which can only make
  // a later lane-on call read again, never skip one — the host's own rule runs with the lane on only)
  if (process.env.APC_NEMOTRON_LANE !== '1') return { consulted: 0, held: cheap };
  if (cheap === 0) return { consulted: 0, held: 0 };
  const host = await import('./apc-document-nemotron-host.mjs');
  const held = pages.map((page, at) => at)
    .filter(at => scans.models.has(sources[at].page) && host.nemotronHoldsTable(models[at]));
  if (held.length === 0) return { consulted: 0, held: 0 };
  const not = host.nemotronReadiness({ env: process.env });
  if (not !== null) return { consulted: 0, held: held.length };
  const deadlineAt = Date.now() + timeLeft() - 1_500;
  const note = row => { try { journal({ ok: false, ...row }); } catch { /* the reply stands */ } };
  const session = await host.openNemotron({ deadlineAt, note, env: process.env });
  if (session.unavailable) {
    note({ why: 'nemotron_unavailable', code: session.unavailable.code, said: session.unavailable.said });
    return { consulted: 0 };
  }
  const stem = facts?.name ? path.parse(facts.name).name : doc;
  let consulted = 0, ms = 0;
  try {
    for (const at of held) {
      const page = pages[at];
      consulted += 1;
      const t0 = Date.now();
      const answer = await session.page({
        name: facts?.image || sources[at].page === 1 ? stem : `${stem}-${sources[at].page}`,
        bytes,
        page: facts?.image ? null : sources[at].page,
        size: { width: sources[at].width, height: sources[at].height },
        oursTextChars: `${page.text ?? ''}`.length,
        deadlineAt,
      });
      ms += Date.now() - t0;
      if (answer.ok === true) {
        page.tableReader = 'nemotron-parse-2.0';
        page.tableCells = answer.result.tables;
        page.laneBlocks = answer.result.blocks.map((block, order) => ({ class: block.class, order }));
        page.warning = page.warning ? `${page.warning} ${host.NEMOTRON_HONESTY}` : host.NEMOTRON_HONESTY;
      } else {
        page.laneNote = { reason: answer.reason, next: host.NEMOTRON_NEXT[answer.reason] ?? null, said: answer.said };
      }
    }
  } finally {
    // (the sidecar's process gone, its folder removed, the slot free: waited for to the call's deadline)
    await Promise.race([session.close(), new Promise(resolve => { setTimeout(resolve, Math.max(0, deadlineAt + 1_000 - Date.now())).unref?.(); })]);
  }
  return { consulted, ms };
}

// The scan tier's seam: hooks.ocr() -> {serverUrl, headers?, language?} | null. The parser sends the pages its needs-OCR
// check flags to that HTTP OCR server itself (src/apc-document-parse-child.mjs parserConfig). No hook is given in tier 1.
// hooks: held() -> {path, bytes, suggestedFilename, url, fromAct} | null; request({url, maximumBytes, referer}) ->
// {status, url, contentType, disposition, bytes | error:'too-large', size}; evalPage(source) -> the owner's eval reply;
// address() -> the page's address; journal(row); parse(bytes, options) (default: the parser's process); timeLeft() -> ms.
export async function readDocumentOp(command, hooks) {
  const problem = validate(command);
  if (problem) return refuse(`${problem}; ${SHAPE}`);
  const t0 = Date.now();
  const ranges = parsePageRange(command.pages).ranges;
  const pagesKey = rangeText(wantedPages(ranges));
  const limit = Math.min(DOCUMENT_LIMITS.maxCharacters, Math.max(DOCUMENT_LIMITS.minCharacters, command.limit ?? DOCUMENT_LIMITS.defaultCharacters));
  const journal = row => { try { hooks.journal?.({ ...row, ms: Date.now() - t0 }); } catch { /* the reply stands */ } };

  // DOCREAD0108: a read's pages are kept by document, pages AND mode (an explicit scan read is never answered from an
  // ordinary read's pages, nor the other way), and one deadline holds for the whole call, the text reader's time included.
  const mode = command.ocr === true ? 'ocr' : 'auto';
  const renderKey = id => `${id}|${pagesKey}|${mode}`;
  const timeLeft = () => (hooks.timeLeft ? hooks.timeLeft() : t0 + 25_000 - Date.now());
  let doc = command.doc ?? null, render = doc ? heldRender(renders.get(renderKey(doc)), command) : null, bytes = null, facts = null;
  if (doc && !render) {
    if (!documents.has(doc)) return expired(doc);
    ({ bytes, facts } = documents.get(doc));
  }
  if (!doc) {
    const got = await documentBytes(command, hooks);
    if (got.error) { journal({ ok: false, why: got.why ?? 'source' }); return refuse(got.error, got.extra ?? {}); }
    ({ bytes, facts } = got);
    const kind = sniffDocument(bytes);
    // DOCREAD0108: a one-frame PNG or JPEG is a document of one page (a scan). What it declares is read from its header
    // here, in the parent, before any process is given it: its frames, its kind, its pixels against the bound. (The
    // library refuses no size itself: it draws anything smaller and reads that.)
    const kit = kind.kind === 'image' ? await loadScanKit() : null;
    const image = kit ? kit.imagePixelsFromHeader(bytes) : null;
    if (image && image.frames > 1) {
      journal({ ok: false, why: 'image_frames', source: facts.source });
      return refuse(kit.SCAN_WORDS.frames, { code: 'image_frames' });
    }
    if (image && ['png', 'jpeg'].includes(image.format) && image.width * image.height > kit.SCAN_LIMITS.maxPixels) {
      journal({ ok: false, why: 'image_too_large', source: facts.source });
      return refuse(`an image of ${image.width} by ${image.height} pixels (${(image.width * image.height / 1e6).toFixed(1)} megapixels) is too large to read: readDocument reads images up to ${kit.SCAN_LIMITS.maxPixels / 1e6} megapixels (see it with image or screenshot)`,
        { code: 'image_too_large' });
    }
    if (kind.kind !== 'pdf' && !(image && ['png', 'jpeg'].includes(image.format))) {
      journal({ ok: false, why: kind.kind, source: facts.source });
      const answered = facts.source === 'session' ? `the address answered HTTP ${facts.status ?? 200} with ` : facts.name ? `${facts.name} is ` : 'this is ';
      const type = facts.contentType ? ` (${facts.contentType.split(';')[0]})` : '';
      // (An image of another kind, or one whose header could not be read: said as what it is; the op reads PNG and JPEG.)
      if (kind.kind === 'image') return refuse(`${answered}an image readDocument does not read${type}: it reads PDF documents and one-frame PNG and JPEG images (see it with image or screenshot)`, { code: 'not_a_pdf' });
      return refuse(`${answered}${kind.said}${type}; readDocument reads PDF documents and one-frame PNG and JPEG images`,
        { code: kind.kind === 'page' ? 'not_the_document' : 'not_a_pdf' });
    }
    if (image) facts = { ...facts, image: { format: image.format, width: image.width, height: image.height } };
    doc = createHash('sha256').update(bytes).digest('hex').slice(0, 12);
    // A download's handle is bound to the content it was first read as: any other bytes under it are not that download.
    if (facts.held) {
      const bound = heldContent.get(facts.held);
      if (bound && bound !== doc) {
        journal({ ok: false, why: 'download_replaced', source: facts.source });
        return refuse('the download that call names is no longer held (the file held under its handle is not the one it read before); repeat the act that downloaded it to read it again', { code: 'download_replaced' });
      }
      heldContent.delete(facts.held);
      heldContent.set(facts.held, doc);
      while (heldContent.size > 64) heldContent.delete(heldContent.keys().next().value);
    }
    keepDocument(doc, bytes, facts);
    noteOrigin(doc, facts);
    // Each address keeps what its own answer said of it (its name, address and type with its validators): a later 304 for
    // it reports that, never another address's answer for the same bytes.
    if (facts.address) keepAddress(facts.address, { doc, ...(facts.etag ? { etag: facts.etag } : {}), ...(facts.lastModified ? { lastModified: facts.lastModified } : {}),
      name: facts.name ?? null, url: facts.url ?? null, contentType: facts.contentType ?? '' });
    fitMemory(doc);
    render = heldRender(renders.get(renderKey(doc)), command);
  }
  if (command.pageImage !== undefined) return pagePicture(command, hooks, { doc, bytes, facts, journal });
  // (F6) A cursor this process cut from a read a model had a part in, whose read is gone or replaced: expired, said so.
  if (!render && command.render !== undefined) {
    journal({ ok: false, why: 'continuation_expired' });
    return cursorExpired(command, doc);
  }
  const fresh = !render;
  let lane = null;
  if (!render) {
    const wanted = wantedPages(ranges);
    let parsed;
    try {
      parsed = await (hooks.parse ?? parseDocument)(bytes, { targetPages: rangeText(wanted), maxPages: DOCUMENT_LIMITS.maxPagesPerCall,
        timeoutMs: Math.max(2_000, Math.min(20_000, (hooks.timeLeft?.() ?? 25_000) - 1_500)), ocr: hooks.ocr?.() ?? null });
    } catch (error) {
      if (error?.code === 'locked') {
        journal({ ok: false, why: 'locked', source: facts.source, bytes: bytes.length });
        return refuse('the PDF is locked: it asks for a password to open, and readDocument opens no locked document', { code: 'locked', document: { doc, ...publicFacts(facts, bytes) } });
      }
      const said = error?.code === 'parse_timeout'
        ? 'the document took too long to parse and was stopped; ask for fewer pages (pages)'
          : error?.code === 'parser_unavailable' ? `the document parser is not installed for this platform (${process.platform}-${process.arch})`
            : `the ${facts?.image ? 'image' : 'PDF'} could not be read: ${`${error?.message ?? error}`.slice(0, 200)}`;
      journal({ ok: false, why: error?.code ?? 'parse_failed', source: facts.source, bytes: bytes.length });
      return refuse(said, { code: error?.code ?? 'parse_failed', document: { doc, ...publicFacts(facts, bytes) } });
    }
    // DOCREAD0108 (tier 3): the pages a local model reads (a scan with no words of its own; every page named, on an
    // explicit request), at most SCAN_LIMITS.pagesPerCall of them a call: the call's pages end before the next one, and a
    // scan that was stopped (the deadline, a crash) ends them before it, with the pages already read kept.
    const forced = command.ocr === true;
    const scans = await scanPages({ parsed, bytes, facts, forced, timeLeft, journal });
    const said = scans.stop === null ? null : scans.stop.code === 'parse_timeout'
      ? 'the document took too long to parse and was stopped; ask for fewer pages (pages)' : `the ${facts.image ? 'image' : 'PDF'} could not be read: ${scans.stop.message.slice(0, 200)}`;
    const sources = parsed.pages.filter(page => page.page <= scans.through);
    // SCANREASONS01015: each page the scan reader did not read is said in the failure log with its class.
    const scanNext = (reason, words = '') => scans.kit?.scanNextFor?.(reason, words) ?? null;
    for (const [page, reason] of scans.reasons) journal({ ok: false, why: 'scan_not_read', page, reason, source: facts.source });
    if (scans.stop !== null && sources.length === 0) {
      journal({ ok: false, why: scans.stop.code, source: facts.source, bytes: bytes.length, ocr: true, ...(scans.stop.reason ? { reason: scans.stop.reason } : {}) });
      // (Stopped at the first page this call would have answered for, a lone image included: nothing is returned, and the
      // way on is still given: the same read again.)
      return refuse(said, { code: scans.stop.code, ...(scans.stop.reason ? { reason: scans.stop.reason, nextStep: scanNext(scans.stop.reason, scans.stop.message) } : {}),
        document: { doc, ...publicFacts(facts, bytes) },
        more: { next: { op: 'readDocument', doc, ...(command.pages !== undefined ? { pages: command.pages } : {}), ...(command.limit !== undefined ? { limit: command.limit } : {}),
          ...(command.boxes === true ? { boxes: true } : {}), ...(forced ? { ocr: true } : {}) } } });
    }
    if (scans.stop !== null) journal({ ok: false, why: scans.stop.code, page: scans.stop.page, partial: true, source: facts.source, bytes: bytes.length, ocr: true,
      ...(scans.stop.reason ? { reason: scans.stop.reason } : {}) });
    const models = sources.map(page => scans.models.get(page.page) ?? page);
    const laid = linkTables(models.map(layoutPage));
    const pages = laid.map((layout, at) => (scans.models.has(layout.page) ? scanReadPage(scans.kit, layout, models[at], sources[at], doc)
      : scans.notes.has(layout.page) ? { ...renderPage(layout), scanNote: scans.notes.get(layout.page),
        ...(scans.reasons.has(layout.page) ? { scanFailure: { reason: scans.reasons.get(layout.page), next: scanNext(scans.reasons.get(layout.page), scans.notes.get(layout.page)) } } : {}),
        picture: { op: 'readDocument', doc, pageImage: layout.page } }
        : !forced && scanTrigger(sources[at]) === 'offer' ? { ...renderPage(layout), reasons: [...(sources[at].reasons ?? [])], ocr: { op: 'readDocument', doc, pages: `${layout.page}`, ocr: true } }
          : renderPage(layout)));
    // SCANREASONS01015 (the owner's rule: never a reply that makes an agent believe something false): a scan reader that could
    // not START at all (a part it loads missing, no memory to start it) and pages that hold no words then: no ok with empty
    // text. The reply says why, what would help, and offers each page's picture.
    if (scans.notStarted !== null && scans.read === 0 && pages.length > 0 && pages.every(page => !`${page.text ?? ''}`.trim())) {
      journal({ ok: false, why: 'scan_not_started', reason: scans.notStarted, source: facts.source, bytes: bytes.length, ocr: true });
      const first = pages.find(page => page.scanNote)?.scanNote ?? `The scan reader could not start, ${NOT_READ}`;
      return refuse(first, { code: 'scan_not_started', reason: scans.notStarted, nextStep: scanNext(scans.notStarted, first),
        document: { doc, ...publicFacts(facts, bytes) },
        pictures: pages.map(page => ({ page: page.page, picture: { op: 'readDocument', doc, pageImage: page.page } })) });
    }
    const boxes = new Map(models.map(page => [page.page, { size: [page.width, page.height], ...pageBoxes(page) }]));
    // (the complement lane: consulted for the pages the layout holds a table on, after each page's own
    // answer is whole — it only adds, and every fallback is the bundled reader's own answer)
    lane = await nemotronLane({ pages, models, sources, scans, facts, bytes, doc, timeLeft, journal });
    render = { doc, total: parsed.totalPages, pages, boxes, facts, bytes: bytes.length, parseMs: parsed.parseMs,
      pageErrors: [...(parsed.pageErrors ?? []), ...(scans.stop !== null ? [{ page: scans.stop.page, code: scans.stop.code, message: said,
        // SCANREASONS01015 round 2 (the verify's must-fix 1): a stop after some pages were read says why and what next, and
        // which pages it left unread (the stopped one and those after it in this call).
        ...(scans.stop.reason ? { reason: scans.stop.reason, next: scanNext(scans.stop.reason, scans.stop.message) } : {}),
        missingPages: wanted.filter(page => page >= scans.stop.page).slice(0, 64) }] : [])],
      ...(Number.isFinite(scans.through) ? { through: scans.through } : {}), ...(scans.read > 0 ? { ocr: scans.read } : {}) };
    // (A read a stop cut short, or one that met a passing refusal, is kept for ITS OWN continuation only: a cursor into
    // text this call already gave (`from`) finishes that text from what was read, never from a second reading of the
    // page. A fresh call reads again.)
    render.id = randomUUID().replaceAll('-', '').slice(0, 12);
    // (A read the lane had a part in is its own too: a fresh call reads again, so the lane is consulted
    // under that call's own conditions — the same discipline as a scan's — never served from cache.)
    if (scans.stop !== null || scans.transient || lane.consulted > 0) render.own = true;
    if (scans.launches > 0 || scans.notes.size > 0 || Number.isFinite(scans.through)) render.touched = true;
    // (how many of this read's pages the layout held a lane table on — the private marker a lane-on
    // fresh call reads to refuse this render's re-serving)
    if (lane.held > 0) render.tablesHeld = lane.held;
    remember(renderKey(doc), render);
  }
  // (F6) A cursor this process never handed out (or forgot), asking into a read a model has just made: that text is not
  // the text the cursor was cut from, so it is not served under it.
  if (fresh && command.from > 0 && involved(render)) {
    journal({ ok: false, why: 'continuation_expired' });
    return cursorExpired(command, doc);
  }
  // What is left after this call's pages, and whether its range names any page at all: this call's, never a cached read's.
  const after = pagesAfter(ranges, render.through ?? wantedPages(ranges).at(-1) ?? 0, render.total);
  if (ranges.every(([first]) => first > render.total)) return refuse(`the document has ${render.total} page${render.total === 1 ? '' : 's'}; pages ${command.pages} names none of them`, { document: { doc, ...publicFacts(facts ?? documents.get(doc)?.facts ?? render.facts, render.bytes), pages: render.total } });
  const window = documentWindow(render.pages, { from: command.from ?? 0, limit });
  let boxBudget = DOCUMENT_LIMITS.boxesPerReply, boxesCut = false;
  const pages = window.pages.map(page => {
    const offered = page.noTextLayer || page.mostlyImage || page.uncertain ? { ...page, picture: { op: 'readDocument', doc, pageImage: page.page } } : page;
    if (command.boxes !== true) return offered;
    const held = render.boxes.get(page.page);
    const boxes = held ? held.boxes.slice(0, Math.max(0, boxBudget)) : [];
    boxBudget -= boxes.length;
    if (held && (held.cut || boxes.length < held.boxes.length)) boxesCut = true;
    return { ...offered, size: held?.size, boxes };
  });
  const noText = render.pages.filter(page => page.noTextLayer).map(page => page.page);
  const mostlyImage = render.pages.filter(page => page.mostlyImage).map(page => page.page);
  const keep = { ...(command.pages !== undefined ? { pages: command.pages } : {}), ...(command.limit !== undefined ? { limit: command.limit } : {}),
    ...(command.boxes === true ? { boxes: true } : {}), ...(command.ocr === true ? { ocr: true } : {}) };
  const more = window.next !== null
    ? { characters: window.characters, next: { op: 'readDocument', doc, from: window.next, ...keep, ...(involved(render) ? { render: render.id } : {}) } }
    : after.length > 0
      ? { pages: rangeText(after), next: { op: 'readDocument', doc, ...keep, pages: rangeText(after) } }
      : null;
  journal({ ok: true, source: (facts ?? render.facts).source, bytes: render.bytes, pages: window.pages.length, of: render.total,
    parseMs: render.parseMs ?? null, tables: render.pages.reduce((sum, page) => sum + (page.tables ?? 0), 0), noText: noText.length,
    ...(command.doc ? { continued: true } : {}), ...(render.ocr ? { ocr: render.ocr } : {}),
    // (the lane's cost on the pages it was consulted for; nothing on a read that consulted none)
    ...(lane?.consulted ? { lane: { ms: lane.ms, pages: lane.consulted } } : {}) });
  return { ok: true,
    document: { doc, ...publicFacts(facts ?? documents.get(doc)?.facts ?? render.facts, render.bytes), pages: render.total },
    returned: rangeText([...new Set(window.pages.map(page => page.page))]),
    pages,
    ...(render.pageErrors.length || window.pages.some(page => page.cut) ? { partial: true } : {}),
    ...(noText.length ? { noTextLayer: noText } : {}),
    ...(mostlyImage.length ? { mostlyImage } : {}),
    ...(render.pageErrors.length ? { pageErrors: render.pageErrors } : {}),
    ...(boxesCut ? { boxesCut: true } : {}),
    ...(more ? { more } : {}) };
}

const publicFacts = (facts, bytes) => ({ ...(facts.name ? { name: facts.name } : {}), source: facts.source, ...(facts.memory ? { kept: true } : {}),
  ...(facts.url ? { url: facts.url } : {}), bytes: typeof bytes === 'number' ? bytes : bytes.length });

// EDGE-NAV K5: whether the page itself is a PDF document the browser shows (its type, or a .pdf path).
async function shownDocument(address, hooks) {
  const typed = await hooks.evalPage(TYPE_SOURCE).catch(() => null);
  const type = typed?.ok ? `${typed.result?.result ?? ''}` : '';
  return /^application\/pdf/iu.test(type) || /\.pdf$/iu.test((() => { try { return new URL(address).pathname; } catch { return ''; } })());
}

// The document's bytes, from the first source that has them.
async function documentBytes(command, hooks) {
  let address = null;
  try { address = (await hooks.address?.()) ?? null; } catch { address = null; }
  const held = await hooks.held?.();
  // A receipt's call names its own download: that file, or a plain refusal when another has replaced it (never the newer one).
  if (command.held !== undefined) {
    if (!held || held.token !== command.held) {
      const now = held?.token ? ` (${held.suggestedFilename ?? 'another file'} arrived after it: {"op":"readDocument","held":"${held.token}"} reads that one)` : '';
      return { error: `the download that call names is no longer held${now}; repeat the act that downloaded it to read it again`, why: 'download_replaced', extra: { code: 'download_replaced' } };
    }
    return heldBytes(held);
  }
  let target = null;
  if (typeof command.link === 'string') {
    const read = await hooks.evalPage(LINKS_SOURCE);
    let links = [];
    try { links = read?.ok ? JSON.parse(read.result?.result ?? '[]') : null; } catch { links = null; }
    if (!Array.isArray(links)) return { error: `the page's links could not be read${read?.error ? `: ${`${read.error}`.slice(0, 160)}` : ''}; give the document's url`, why: 'links' };
    const chosen = chooseLink(links, command.link);
    if (chosen.several) return { error: `several links say ${JSON.stringify(command.link)}: send the one you mean`, why: 'several',
      extra: { code: 'several_links', candidates: chosen.several.map(link => ({ ...link, read: { op: 'readDocument', url: link.href } })) } };
    if (chosen.none) return { error: `no link on the page says ${JSON.stringify(command.link)}`, extra: chosen.documents.length ? { documents: chosen.documents } : {}, why: 'no_link' };
    target = chosen.href;
  } else if (typeof command.url === 'string') {
    try { target = new URL(command.url.trim(), address ?? undefined).href; } catch { return { error: `url ${JSON.stringify(command.url.slice(0, 200))} is not an address`, why: 'url' }; }
    if (!/^https?:$/u.test(new URL(target).protocol)) return { error: 'url takes an http or https address', why: 'url' };
  }
  // EDGE-NAV K6: with nothing named, a download held from before is not read in place of the PDF the page shows: it is
  // named, with the call that reads it. (K5 below: the shown document itself is never requested again by itself.)
  // `refetch: true` is the explicit way to request the shown address again (a form's answer still never is).
  const notHeldWords = other => `the page shows a document APC does not hold (the browser shows it, and did not hand it over as a download)${other}. readDocument with refetch:true requests the address again, which a one-time document may refuse or answer differently`;
  const notHeld = other => ({ error: notHeldWords(other), why: 'not_held', extra: { code: 'document_not_held', next: { op: 'readDocument', refetch: true } } });
  if (target === null && command.refetch !== true && held && address && !(held.url && noHash(held.url) === noHash(address))
    && await shownDocument(address, hooks)) {
    return notHeld(held.token ? `; ${held.suggestedFilename ?? 'another file'} is held from an earlier download: {"op":"readDocument","held":"${held.token}"} reads that one` : '');
  }
  if (target === null && command.refetch === true) {
    // (Asked for explicitly: the shown document's address, requested again below as a named url would be.)
    if (!(address && await shownDocument(address, hooks))) return { error: 'refetch requests the page\'s own document again, and the page is not a document: name its link (link) or its address (url)', why: 'none' };
    target = address;
  }
  const pageOwn = target === null;
  // The document the session already holds, when it is the one asked for (or none is named): captured, never fetched again.
  if (held && (target === null || (held.url && noHash(held.url) === noHash(target)))) return heldBytes(held);
  // How this tab's pages came (the browser's own history): an address a form's submission brought is never sent again,
  // named or not; the page's own document is fetched again only when the history says it came otherwise.
  let navigation = null;
  try { navigation = (await hooks.navigation?.()) ?? null; } catch { navigation = null; }
  const formMade = new Set((navigation?.formUrls ?? []).map(noHash));
  const notCaptured = { error: 'the page shows a PDF that a form\'s submission produced, and the browser did not hand it over as a download: APC does not send the form again. To read it, repeat the act that sends the form (its download is then held) and call readDocument; if it is a plain address, give it as url',
    why: 'not_captured', extra: { code: 'not_captured' } };
  if (target === null) {
    // No document held and none named: the page itself, when it is a PDF the browser shows.
    const typed = address ? await hooks.evalPage(TYPE_SOURCE).catch(() => null) : null;
    const type = typed?.ok ? `${typed.result?.result ?? ''}` : '';
    const pdfAddress = address && (/^application\/pdf/iu.test(type) || /\.pdf$/iu.test((() => { try { return new URL(address).pathname; } catch { return ''; } })()));
    if (!pdfAddress) return { error: 'no document is held and the page is not one: name its link (link) or its address (url)', why: 'none' };
    target = address;
  }
  // H8: a file:// address (a page link, or the page's own address) into the broker's own files, or a folder holding
  // them, is never requested; any other address reads as before. The refuse list loads only for a file:// address:
  // the reader's own imports stay node built-ins and its layout.
  if (/^(?:view-source:|jar:)*file:/iu.test(String(target ?? '').trim())) {
    const { FILE_GATE_UNAVAILABLE_WORDS, fileLoadRefusal } = await import('./browser-file-gate.mjs');
    const refusal = fileLoadRefusal(target);
    if (refusal === 'gate') return { error: FILE_GATE_UNAVAILABLE_WORDS, why: 'url' };
    if (refusal) return { error: 'readDocument cannot read that address', why: 'url' };
  }
  // The page's own document, named by its address or not: fetched again only when the history says how it came and that
  // was not a form's submission (with no history, APC cannot tell, and asks nothing).
  if (address && noHash(target) === noHash(address)) {
    if (navigation?.transition === 'form_submit' || formMade.has(noHash(address))) return notCaptured;
    if (!navigation?.transition) {
      return { error: 'APC cannot tell how the page came (the browser\'s history did not answer), so it does not fetch it again: repeat the act that brought it (its download is then held), or read a plain link to it by its url from another page',
        why: 'not_known', extra: { code: 'not_captured' } };
    }
  }
  if (formMade.has(noHash(target))) return notCaptured;
  // EDGE-NAV K5: the page's own document, nothing named: never requested again by itself (a one-time document would be
  // spent, or differ); the reply names the explicit way. A local file (file:) is read again as before: reading it asks no
  // server for anything (the builder's choice, named in BUILD-EDGE-NAV-RESULT.md).
  if (pageOwn && command.refetch !== true && !/^file:$/iu.test((() => { try { return new URL(target).protocol; } catch { return ''; } })())) return notHeld('');
  let referer;
  try {
    const page = address ? new URL(address) : null, to = new URL(target);
    referer = page && /^https?:$/u.test(page.protocol) ? (page.origin === to.origin ? noHash(address) : `${page.origin}/`) : undefined;
  } catch { referer = undefined; }
  // An address this session read before is asked again with what its answer said of itself (ETag, Last-Modified): an
  // answer of 304 keeps the bytes already held; any other answer is read as it comes (changed bytes: another document).
  const known = addresses.get(noHash(target));
  const kept = known && documents.has(known.doc) ? documents.get(known.doc) : null;
  const headers = kept ? { ...(known.etag ? { 'if-none-match': known.etag } : {}), ...(known.lastModified ? { 'if-modified-since': known.lastModified } : {}) } : {};
  // (A fragment, #page=2, is never part of a request.)
  // (A redirect to an address a form's submission brought is never followed: avoid.)
  const got = await hooks.request({ url: noHash(target), maximumBytes: DOCUMENT_LIMITS.maxBytes, avoid: [...formMade].filter(Boolean),
    ...(referer ? { referer } : {}), ...(Object.keys(headers).length ? { headers } : {}) });
  if (got.error === 'avoided') return notCaptured;
  if (got.status === 304 && kept) {
    // What this request was answered for: this address's own name and type, from its own last answer.
    return { bytes: kept.bytes, facts: { source: 'session', status: 304, name: known.name ?? nameOf(got.url ?? target, got.disposition), url: got.url ?? target,
      contentType: known.contentType ?? '', address: noHash(target), memory: true,
      ...(known.etag ? { etag: known.etag } : {}), ...(known.lastModified ? { lastModified: known.lastModified } : {}) } };
  }
  if (got.error === 'too-large') return { error: `the document at that address is ${mib(got.size)}; ${CAP_WORDS}`, why: 'too_large' };
  if (got.error === 'partial') return { error: 'the address answered only a part of the document; readDocument reads a whole one', why: 'partial' };
  if (!(got.status >= 200 && got.status < 300) || !got.bytes) {
    return { error: `the document's address answered HTTP ${got.status}${got.status === 401 || got.status === 403 ? ' (the session\'s cookies were sent with it)' : ''}`, why: `http_${got.status}` };
  }
  return { bytes: got.bytes, facts: { source: 'session', status: got.status, name: nameOf(got.url ?? target, got.disposition), url: got.url ?? target, contentType: got.contentType ?? '',
    address: noHash(target), ...(got.etag ? { etag: got.etag } : {}), ...(got.lastModified ? { lastModified: got.lastModified } : {}) } };
}

function heldBytes(held) {
  if (held.bytes > DOCUMENT_LIMITS.maxBytes) return { error: `${held.suggestedFilename ?? 'the held download'} is ${mib(held.bytes)}; ${CAP_WORDS}`, why: 'too_large' };
  // (DOCREAD0108) ONE open, and never more than the cap read from it: the file is sized through the descriptor it is read
  // by, read to its end or to one byte past the cap, and what was read is what is checked. A file that grew or was
  // swapped between a look at its name and its reading cannot pass the cap that way.
  let bytes, fd = null;
  try {
    // (no link followed, and never a wait on a pipe that was put in the file's place)
    fd = openSync(held.path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
    const seen = fstatSync(fd);
    if (!seen.isFile()) return { error: 'the held download is not a regular file; repeat the act that downloaded it', why: 'held' };
    if (seen.size > DOCUMENT_LIMITS.maxBytes) return { error: `the held download is over ${DOCUMENT_LIMITS.maxBytes / MiB} MiB; ${CAP_WORDS}`, why: 'too_large' };
    // (Read to its end or to one byte past the cap, whatever size it was said to have: the bytes read are what is judged.)
    let room = Buffer.allocUnsafe(Math.min(Math.max(seen.size, 0), DOCUMENT_LIMITS.maxBytes) + 1), got = 0;
    while (got <= DOCUMENT_LIMITS.maxBytes) {
      const more = readSync(fd, room, got, room.length - got, null);
      if (more === 0) break;
      got += more;
      if (got === room.length && got <= DOCUMENT_LIMITS.maxBytes) { const wider = Buffer.allocUnsafe(Math.min(DOCUMENT_LIMITS.maxBytes + 1, Math.max(room.length * 2, 65_536))); room.copy(wider, 0, 0, got); room = wider; }
    }
    if (got > DOCUMENT_LIMITS.maxBytes) return { error: `the held download is over ${DOCUMENT_LIMITS.maxBytes / MiB} MiB; ${CAP_WORDS}`, why: 'too_large' };
    bytes = room.subarray(0, got);
  } catch { return { error: 'the held download changed while it was read (a newer download replaced it); call readDocument again', why: 'held' }; }
  finally { if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } } }
  return { bytes, facts: { source: 'download', name: held.suggestedFilename ?? null, url: held.url ?? null, held: held.token ?? null } };
}

// One page as a picture for the agent's own sight (a page with no text layer above all), in the image op's own answer:
// inline (the owner's APC_PICTURE_INLINE) as `op: "image"` with contentType and base64, so the owner's picture handling
// applies to it unchanged; else a new PNG file (path, or one under the session's state) with path and bytes. The answer
// says plainly what APC can vouch for: a page with no text layer has no words of its own, so an answer read from its
// picture is the reader's, and APC cannot check it.
async function pagePicture(command, hooks, { doc, bytes, facts, journal }) {
  if (!bytes) {
    if (!documents.has(doc)) return expired(doc);
    ({ bytes, facts } = documents.get(doc));
  }
  const page = command.pageImage;
  // (DOCREAD0108) A document that IS one picture gives that picture itself, as it came (its own bytes and type), where it
  // is within what a picture answer may carry inline: nothing is drawn again, and no parser is asked.
  if (facts?.image && page === 1 && (hooks.picture ?? {}).inline === true && ['png', 'jpeg'].includes(facts.image.format)
    && bytes.length <= PICTURE_MAX_BYTES) {
    journal({ ok: true, picture: true, page, bytes: bytes.length, textLayer: false, source: facts.source, inline: true });
    return { ok: true, op: 'image', contentType: `image/${facts.image.format}`, width: facts.image.width, height: facts.image.height,
      image: `page 1 of ${facts.name ?? 'the document'}`, page: 1, pages: 1, textLayer: false,
      said: 'page 1 image delivered; the image has no text layer of its own, so an answer read from it is not checked by APC',
      document: { doc, ...publicFacts(facts, bytes) }, base64: Buffer.from(bytes.buffer ?? bytes, bytes.byteOffset ?? 0, bytes.byteLength ?? bytes.length).toString('base64') };
  }
  const draw = hooks.render ?? renderDocumentPage;
  const timeoutMs = Math.max(2_000, Math.min(15_000, (hooks.timeLeft?.() ?? 20_000) - 1_500));
  let drawn;
  try {
    drawn = await draw(bytes, { page, maxSide: PICTURE_MAX_SIDE, timeoutMs });
    if (!drawn.missing && !drawn.tooLarge && drawn.png.length > PICTURE_MAX_BYTES) drawn = await draw(bytes, { page, maxSide: Math.floor(PICTURE_MAX_SIDE / 2), timeoutMs });
  } catch (error) {
    journal({ ok: false, picture: true, why: error?.code ?? 'render_failed' });
    return refuse(`page ${page} could not be drawn: ${`${error?.message ?? error}`.slice(0, 200)}`);
  }
  if (drawn.missing) return refuse(`the document has ${drawn.totalPages} page${drawn.totalPages === 1 ? '' : 's'}; page ${page} is not one of them`);
  if (drawn.tooLarge) return refuse(`page ${page} is too large to draw within ${PICTURE_MAX_SIDE} pixels a side${drawn.width ? ` (${drawn.width} by ${drawn.height} at the least resolution)` : ''}`, { code: 'picture_too_large' });
  const png = Buffer.from(drawn.png.buffer ?? drawn.png, drawn.png.byteOffset ?? 0, drawn.png.byteLength ?? drawn.png.length);
  if (png.length > PICTURE_MAX_BYTES) return refuse(`page ${page}'s picture is over ${PICTURE_MAX_BYTES / MiB} MiB even at half resolution`);
  const textLayer = drawn.textChars > 0;
  // A page whose table is not certain says so with its picture too: worked out from the page itself (the drawing's own read
  // of it), never from which reads this process still keeps.
  const own = drawn.model ? renderPage(layoutPage(drawn.model)) : null;
  const uncertain = own ? own.uncertain === true
    : [...renders].some(([key, held]) => key.startsWith(`${doc}|`) && held.pages.some(entry => entry.page === page && entry.uncertain));
  const said = uncertain
    ? `page ${page} image delivered; this page's table could not be read cell by cell, so APC cannot verify a value read from it or from the image`
    : !textLayer
    ? `page ${page} image delivered; APC has no extracted text for this page, so an answer read from the image is not checked by APC`
    : drawn.textChars < 80
      ? `page ${page} image delivered; APC's extracted text for this page is ${drawn.textChars} characters (readDocument gives them); anything else read from the image is not checked by APC`
      : `page ${page} image delivered; APC also has this page's extracted text (readDocument gives it), which an answer can quote`;
  const about = { image: `page ${page} of ${facts.name ?? 'the document'}`, page, pages: drawn.totalPages, textLayer, said };
  const picture = hooks.picture ?? {};
  if (picture.inline === true) {
    journal({ ok: true, picture: true, page, bytes: png.length, textLayer, source: facts.source, inline: true });
    return { ok: true, op: 'image', contentType: 'image/png', width: drawn.width, height: drawn.height, ...about, document: { doc, ...publicFacts(facts, bytes) },
      base64: png.toString('base64') };
  }
  // Where it goes: the caller's path, checked by the download guard; else the session's state, else (when the guard refuses
  // that place: a development checkout's work folder is the engine's tree) a folder of this user's own under the system's
  // temporary directory. Never over another file.
  const name = `document-${doc}-page-${page}-${Date.now()}.png`;
  const places = command.path ? [command.path]
    : [picture.directory ? path.join(picture.directory, name) : null, path.join(picture.fallbackDirectory ?? path.join(tmpdir(), 'apc-document-pictures'), name)].filter(Boolean);
  let target = null, refused = null;
  // (DOWNLOADPLACES01431: a place the engine chose is judged by the engine-default check when the owner gives one; the
  //  agent's own path by the download guard.)
  const check = !command.path && typeof picture.defaultGuard === 'function' ? picture.defaultGuard : picture.guard;
  for (const place of places) {
    try { check?.(place); target = place; break; } catch (error) { refused = error; }
  }
  if (!target) return refuse(`the picture has no place the download guard accepts: ${`${refused?.message ?? 'no place'}`.slice(0, 160)}; give path (an absolute path ending in .png, outside the engine's tree)`);
  try {
    if (!command.path) mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    writeFileSync(target, png, { flag: 'wx', mode: 0o600 });
  } catch (error) {
    return refuse(error?.code === 'EEXIST' ? 'the target file exists; name a new file' : `the picture could not be written: ${`${error?.message ?? error}`.slice(0, 160)}`);
  }
  journal({ ok: true, picture: true, page, bytes: png.length, textLayer, source: facts.source });
  return { ok: true, path: target, bytes: png.length, width: drawn.width, height: drawn.height, ...about, document: { doc, ...publicFacts(facts, bytes) } };
}
