// Mapped sites: a read whose answer is a PDF, as text the map's tests can look at (`document` in a map). This module
// finds the PDF in the answer and has it read by the document parser the engine ships
// (src/apc-document-parse-child.mjs: a process of its own, no OCR, no network, nothing written). It is loaded only when
// a map asks for a document.
//
// Each document gets a parser process for itself, ended as soon as the text is there or the time is up. The process
// readDocument keeps (src/apc-document-read.mjs) is not shared: ending that one would end another caller's reading, and
// a document that hangs it would take this read along.
//
// Everything that is not plainly a whole PDF with text is an error with a fixed word as `code`. No word, byte or parser
// message of a document is ever in an error.
import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { DOCUMENT_LIMITS } from './apc-document-layout.mjs';
import { READER_ENV_OVERRIDES, sniffDocument } from './apc-document-read.mjs';

const CHILD = fileURLToPath(new URL('./apc-document-parse-child.mjs', import.meta.url));
const stop = code => Object.assign(new Error(code), { code });
// Line breaks and spaces inside base64 mean nothing, and neither does a byte-order mark before it (\s holds it too).
const squeeze = text => text.replace(/\s+/gu, '');

function fromBase64(value) {
  let text = squeeze(value);
  // A JSON string as the whole answer: one pair of double quotes, its escapes (\/ above all) undone.
  if (text.startsWith('"')) { try { text = squeeze(`${JSON.parse(text)}`); } catch { throw stop('document_bad_base64'); } }
  if (text.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(text)) throw stop('document_bad_base64');
  return Buffer.from(text, 'base64');
}

/** The PDF's bytes in an answer (`view`, as the runtime sees it), by the map's `document`. The content type says nothing here. */
export function documentBytes(spec, view, valueAt) {
  if (view.truncated) throw stop('too_large');
  let bytes = view.body;
  if (spec.from === 'json') {
    const value = valueAt(view.json(), spec.path);
    if (typeof value !== 'string' || !value) throw stop('document_missing');
    bytes = fromBase64(value);
  } else if (spec.encoding === 'base64') bytes = fromBase64(view.text());
  if (bytes.length > DOCUMENT_LIMITS.maxBytes) throw stop('too_large');
  if (sniffDocument(bytes).kind !== 'pdf') throw stop('document_not_pdf');
  // A PDF ends with this mark. One cut short can still be opened by a forgiving reader, with a part of its pages.
  if (!bytes.subarray(-1024).includes('%%EOF')) throw stop('document_cut_off');
  return bytes;
}

function parse(bytes, timeoutMs) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, APC_DOCUMENT_PARSER_PROCESS: '1' };
    for (const name of READER_ENV_OVERRIDES) delete env[name];
    const child = fork(CHILD, [], { serialization: 'advanced', stdio: ['ignore', 'ignore', 'ignore', 'ipc'], execArgv: ['--max-old-space-size=768'], env });
    const end = (settle, value) => { clearTimeout(timer); try { child.kill('SIGKILL'); } catch { /* gone */ } settle(value); };
    const timer = setTimeout(() => end(reject, stop('document_timeout')), timeoutMs);
    const lost = () => end(reject, stop('document_parser_stopped'));
    child.on('error', lost);
    child.on('exit', lost);
    child.on('message', message => {
      if (message?.type !== 'result') return;
      if (message.ok) end(resolve, message.result);
      else end(reject, stop({ locked: 'document_locked', parse_failed: 'document_damaged' }[message.code] ?? 'document_parser_stopped'));
    });
    child.send({ type: 'parse', id: 1, bytes, maxPages: DOCUMENT_LIMITS.maxPagesPerCall }, error => { if (error) lost(); });
  });
}

// A page's runs of text as lines: top to bottom, each left to right, one space between two runs. The parser has already
// put together what stands together (a word set in several runs or fonts is one run here).
function pageText(page) {
  const lines = [];
  const runs = (page.items ?? []).filter(run => `${run.text ?? ''}`.trim()).sort((a, b) => a.y - b.y || a.x - b.x);
  for (const run of runs) {
    const line = lines.at(-1);
    if (line && Math.abs(run.y - line.y) <= Math.max(2, 0.5 * Math.min(run.height, line.height))) line.runs.push(run);
    else lines.push({ y: run.y, height: run.height, runs: [run] });
  }
  return lines.map(line => line.runs.sort((a, b) => a.x - b.x).map(run => run.text.trim()).join(' ')).join('\n');
}

/** A PDF's own text: { pages, text }, an empty line between two pages. */
export async function documentText(bytes, { timeoutMs }) {
  const parsed = await parse(bytes, timeoutMs);
  if (parsed.totalPages > DOCUMENT_LIMITS.maxPagesPerCall) throw stop('document_too_many_pages');
  // (A page the parser could not read: what it says is not known, so the document as a whole is not.)
  if (parsed.pageErrors?.length || parsed.pages.length !== parsed.totalPages) throw stop('document_damaged');
  const text = parsed.pages.map(pageText).filter(Boolean).join('\n\n');
  if (!text) throw stop('document_no_text');
  return { pages: parsed.totalPages, text };
}
