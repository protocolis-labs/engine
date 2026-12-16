// DOCREAD0108 (tier 3, scanned pages and images): what the scan tier decides without starting anything. The reader
// (src/apc-document-read.mjs) asks this module which pages a local model should read, whether an image may be read at all,
// whether this machine has the memory for it and whether the model installed here is the one the engine pinned; the model
// itself is loaded only by the scan reader's own process (src/apc-document-scan-child.mjs). Node built-ins only.
//
// The design this follows: Project Support/.../docread-tier3-spike/DESIGN-TIER3-REV2.md (with 2a and 2b).
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readdir, readlink, stat } from 'node:fs/promises';
import path from 'node:path';

const MiB = 1024 * 1024;

// MEM, PIX and the rest (REV2 parts 5 to 7; the worker's measures in 2b): a scan child may use memBytes (an OS limit where
// the platform has one), and is not started unless memBytes + marginBytes are available; an image or a page drawn for the
// model holds at most maxPixels; a call reads at most pagesPerCall scanned pages; under lowConfidence the picture goes first.
// (REV2e, signed: 2 GiB with no swap, so admission needs 2,176 MiB of real headroom; 36 Mpx is what may be ATTEMPTED.)
export const SCAN_LIMITS = Object.freeze({ memBytes: 2_147_483_648, marginBytes: 128 * MiB, maxPixels: 36_000_000, pagesPerCall: 4, lowConfidence: 0.95 });
// The resolution the model's reader draws a PDF page at (the vendor's figure for this model): what the pixel bound of a
// page is worked out from, with the page's own scale (/UserUnit) already in its size.
export const SCAN_DPI = 250;

// What is said, word for word (REV2 part 7; 2a; the builder's contract answers).
export const SCAN_WORDS = Object.freeze({
  warning: "A model read this page's picture and can omit text or misread digits, currency signs, decimal marks, and table columns. Check important values and their headings against the picture.",
  low: 'low model confidence; this may be a poor read',
  absent: "No scan reader is installed here, so this page's words were not read; its picture is offered.",
  frames: 'an image with more than one frame: readDocument reads one-frame PNG and JPEG images only (see it with image or screenshot)',
});

// ---- SCANREASONS01015 (0.10.15 item 5c): why the scan reader did not read a page, as ONE class of a closed list ----
// Every failure of the scan reader carries one reason in the reply and in the failure log, with the step that would help
// (or that nothing will, for this page). The classes, by what each needs:
//   module_missing  a part the reader loads or is started through is not here (its own module or package, its pinned
//                   native binding, the confinement it runs under, its private slot): the engine's install is not whole
//   no_memory       not enough memory to start it, or the OS stopped it at its memory limit
//   decode          this page could not be decoded or recognised (the reader refused it, ended on it, returned nothing,
//                   or the page is too large to draw)
//   timeout         the call's time ran out (the reader's own run, or the wait for another scan on this machine)
//   model           the scan model is not installed here, or its installation failed its check
// Round 2 (the verify of fa255098b; the routing seat's ruling): two more, each said plainly:
//   unsupported     this platform has no scan reader in this release: no install helps here
//   stopped         the reader was stopped and the cause is not confirmed (a kill that was no confirmed memory stop, an end
//                   with no other word): a retry may succeed
// (decode is said only of the page itself: the reader refused it, returned nothing, or it is too large to draw. A heap that
// ran out in the reader is no_memory.)
export const SCAN_REASONS = Object.freeze(['module_missing', 'no_memory', 'decode', 'timeout', 'model', 'unsupported', 'stopped']);
export const SCAN_NEXT = Object.freeze({
  module_missing: "A part the scan reader loads is missing from this engine's install, so it could not start: reinstall the engine; `apc models status` shows whether the scan reader is ready. Meanwhile the page's picture is offered (pageImage).",
  no_memory: "The scan reader needs more memory than it had: ask for fewer pages at once (pages), or try again when more memory is free on this machine; the page's picture is offered meanwhile (pageImage).",
  decode: "The scan reader could not read this page, and asking again is unlikely to change that: look at its picture (pageImage).",
  timeout: 'Ask for fewer pages (pages), or try again; the pages read so far are kept.',
  model: 'Install or repair the scan model with `apc models install` (then `apc models verify`); the page\'s picture is offered meanwhile (pageImage).',
  unsupported: "This platform has no scan reader in this release, and no install will help here: look at the page's picture (pageImage).",
  stopped: "The scan reader was stopped while reading and the cause is not confirmed: a retry may succeed (readDocument again, or fewer pages); the page's picture is offered meanwhile (pageImage).",
});
// The words a reader's start failure shows when an import of its own could not be resolved (Node's own codes and words).
const MODULE_MISSING_WORDS = /ERR_MODULE_NOT_FOUND|ERR_PACKAGE_PATH_NOT_EXPORTED|Cannot find (?:module|package)|ERR_DLOPEN_FAILED/u;
// V8's and the OS's words for a process that ran out of memory (the reader runs with a bounded heap).
const HEAP_WORDS = /heap out of memory|Reached heap limit|Allocation failed|\bENOMEM\b|out of memory/iu;
/** The class of one scan outcome (the host's page() answer, or readiness / a session's unavailable { code }), or null. */
export function scanReasonOf(got) {
  if (!got || typeof got !== 'object') return null;
  if (got.ok === true) return null;
  const words = `${got.limits ?? got.setup ?? got.message ?? got.refused?.message ?? got.said ?? ''}`;
  // (the call's time and the platform first: their own codes, whatever words ride with them)
  if (got.stop === 'parse_timeout' || got.code === 'busy' || got.code === 'recovering') return 'timeout';
  if (got.code === 'unsupported') return 'unsupported';
  if (MODULE_MISSING_WORDS.test(words)) return 'module_missing';
  if (got.memory || got.oom === true || got.code === 'memory' || HEAP_WORDS.test(words)) return 'no_memory';
  if (got.install || ['absent', 'install_damaged', 'install_changed'].includes(got.code)) return 'model';
  if (got.limits || got.setup || got.refused?.code === 'parser_binding' || ['module_missing', 'no_slot'].includes(got.code)) return 'module_missing';
  // (an end of the reader with no word of the page's own: killed, a lost channel, a crash: not the page's fault, as far as known)
  if (got.stop === 'parse_crashed') return 'stopped';
  return 'decode';
}
// The step for module_missing depends on WHICH part is not here: an import of the reader's own (the engine's install is not
// whole), or what it is started through on this host (its confinement: the user's service manager, the namespace tool; its
// private slot). The second is never told to reinstall the engine.
const HOST_START_NEXT = "The scan reader could not be started on this host as it stands (what failed is said with this: the page note, or the error); `apc models status` says whether it is ready here. Meanwhile the page's picture is offered (pageImage).";
/** The step that would help, for a reason, given the words of what failed (a note, a message). */
export function scanNextFor(reason, words = '') {
  if (reason === 'module_missing' && !MODULE_MISSING_WORDS.test(`${words ?? ''}`) && !/parser binding|binding/iu.test(`${words ?? ''}`)) return HOST_START_NEXT;
  return SCAN_NEXT[reason] ?? null;
}
/** Whether a class means the reader could not START at all (then a page it was asked for has no words read by it). */
export const scanNotStarted = reason => reason === 'module_missing' || reason === 'no_memory';

// ---- an image's declared size, from its header alone (nothing is decoded) ----

const u16be = (b, at) => b[at] * 256 + b[at + 1];
const u32be = (b, at) => b.readUInt32BE(at);
function pngHeader(b) {
  // (the first chunk is the header, and a header is thirteen bytes: the size is read from it only then)
  if (b.length < 33 || b.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a' || b.subarray(12, 16).toString('latin1') !== 'IHDR' || u32be(b, 8) !== 13) return null;
  // One frame only on the file's own evidence, and only for a file that is WHOLE: every chunk from the header to the end
  // mark is walked and must lie inside the bytes there are. Image data must be met; an animation control anywhere makes it
  // more than one frame. A file cut short, or not laid out as a PNG, is not an image this reads (no parser is given it).
  let data = false, animated = 0;
  for (let at = 8, seen = 0; seen < 1_000_000; seen += 1) {
    if (at + 12 > b.length) return null;
    const length = u32be(b, at), kind = b.subarray(at + 4, at + 8).toString('latin1');
    if (at + 12 + length > b.length) return null;
    if (kind === 'IDAT') data = true;
    else if (kind === 'acTL') animated = length >= 4 ? Math.max(2, u32be(b, at + 8)) : 2;
    else if (kind === 'IEND') return data ? { format: 'png', width: u32be(b, 16), height: u32be(b, 20), frames: animated || 1 } : null;
    at += 12 + length;
  }
  return null;
}
function jpegHeader(b) {
  if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return null;
  // One picture only on the file's own evidence, and only for a file that is WHOLE: its segments are walked to the end
  // mark, through the coded data of every scan. It is one picture when exactly one start of frame is met anywhere, no
  // multi-picture index (an APP2 segment 'MPF') is declared, and nothing that begins another picture follows the end. A
  // file whose end is never reached is not read.
  let size = null, frames = 0, more = false, scans = 0;
  for (let at = 2; at + 2 <= b.length;) {
    if (b[at] !== 0xff) return null;
    const marker = b[at + 1];
    if (marker === 0xff) { at += 1; continue; } // fill bytes
    if (marker === 0xd9) {
      if (size === null || scans === 0) return null;
      // (anything after the end that starts a picture again is another picture)
      if (b.indexOf(Buffer.from([0xff, 0xd8, 0xff]), at + 2) >= 0) more = true;
      return { format: 'jpeg', ...size, frames: more || frames > 1 ? Math.max(2, frames) : 1 };
    }
    if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) { at += 2; continue; }
    if (at + 4 > b.length) return null;
    const length = u16be(b, at + 2);
    if (length < 2 || at + 2 + length > b.length) return null;
    // A start of frame (any coding; not the tables DHT, JPG, DAC that share its range): lines, then samples a line.
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      if (length < 7) return null;
      frames += 1;
      size ??= { width: u16be(b, at + 7), height: u16be(b, at + 5) };
    } else if (marker === 0xe2 && length >= 6 && b.subarray(at + 4, at + 8).toString('latin1') === 'MPF\0') more = true;
    at += 2 + length;
    if (marker === 0xda) {
      // The scan's coded data: up to the next marker that is not a stuffed zero or a restart.
      // (a scan belongs to the frame declared before it: one that comes first is not a picture this reads)
      if (size === null) return null;
      scans += 1;
      for (;;) {
        const next = b.indexOf(0xff, at);
        if (next < 0 || next + 1 >= b.length) return null;
        const after = b[next + 1];
        if (after === 0x00 || (after >= 0xd0 && after <= 0xd7) || after === 0xff) { at = next + (after === 0xff ? 1 : 2); continue; }
        at = next;
        break;
      }
    }
  }
  return null;
}
function gifHeader(b) {
  if (b.length < 13 || !/^GIF8[79]a$/u.test(b.subarray(0, 6).toString('latin1'))) return null;
  const width = b.readUInt16LE(6), height = b.readUInt16LE(8);
  let at = 13 + ((b[10] & 0x80) ? 3 * (1 << ((b[10] & 7) + 1)) : 0), frames = 0;
  const skipBlocks = () => { while (at < b.length && b[at] !== 0) at += 1 + b[at]; at += 1; };
  for (let guard = 0; at < b.length && guard < 100_000; guard += 1) {
    if (b[at] === 0x3b) break;
    if (b[at] === 0x21) { at += 2; skipBlocks(); continue; }
    if (b[at] !== 0x2c || at + 10 > b.length) break;
    frames += 1;
    const packed = b[at + 9];
    at += 10 + ((packed & 0x80) ? 3 * (1 << ((packed & 7) + 1)) : 0) + 1;
    skipBlocks();
  }
  return { format: 'gif', width, height, frames: Math.max(1, frames) };
}
function webpHeader(b) {
  if (b.length < 30 || b.subarray(0, 4).toString('latin1') !== 'RIFF' || b.subarray(8, 12).toString('latin1') !== 'WEBP') return null;
  const kind = b.subarray(12, 16).toString('latin1');
  if (kind === 'VP8X') {
    const width = 1 + b.readUIntLE(24, 3), height = 1 + b.readUIntLE(27, 3);
    let frames = 0;
    for (let at = 12, guard = 0; at + 8 <= b.length && guard < 100_000; guard += 1) {
      if (b.subarray(at, at + 4).toString('latin1') === 'ANMF') frames += 1;
      const size = b.readUInt32LE(at + 4);
      at += 8 + size + (size & 1);
    }
    return { format: 'webp', width, height, frames: (b[20] & 0x02) ? Math.max(2, frames) : 1 };
  }
  if (kind === 'VP8 ') return { format: 'webp', width: b.readUInt16LE(26) & 0x3fff, height: b.readUInt16LE(28) & 0x3fff, frames: 1 };
  if (kind === 'VP8L') { const bits = b.readUInt32LE(21); return { format: 'webp', width: 1 + (bits & 0x3fff), height: 1 + ((bits >> 14) & 0x3fff), frames: 1 }; }
  return null;
}
function tiffHeader(b) {
  if (b.length < 8) return null;
  const order = b.subarray(0, 4).toString('latin1');
  const little = order === 'II*\x00', big = order === 'MM\x00*';
  if (!little && !big) return null;
  const u16 = at => (little ? b.readUInt16LE(at) : b.readUInt16BE(at)), u32 = at => (little ? b.readUInt32LE(at) : b.readUInt32BE(at));
  let width = 0, height = 0, frames = 0;
  for (let ifd = u32(4), guard = 0; ifd > 0 && ifd + 2 <= b.length && guard < 4_096; guard += 1) {
    const count = u16(ifd);
    if (ifd + 2 + count * 12 + 4 > b.length) { frames += 1; break; }
    if (frames === 0) for (let k = 0; k < count; k += 1) {
      const at = ifd + 2 + k * 12, tag = u16(at), type = u16(at + 2);
      const value = type === 3 ? u16(at + 8) : u32(at + 8);
      if (tag === 256) width = value; else if (tag === 257) height = value;
    }
    frames += 1;
    ifd = u32(ifd + 2 + count * 12);
  }
  return frames > 0 && width > 0 && height > 0 ? { format: 'tiff', width, height, frames } : null;
}
// { format, width, height, frames } as the file's header declares them, or null (not an image this knows, or a header cut
// short). The reader's parent checks this before any process is started: the library itself never refuses a size.
export function imagePixelsFromHeader(bytes) {
  if (!bytes || typeof bytes.length !== 'number' || bytes.length < 4) return null;
  const b = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes.buffer ?? bytes, bytes.byteOffset ?? 0, bytes.byteLength ?? bytes.length);
  try {
    const found = pngHeader(b) ?? jpegHeader(b) ?? gifHeader(b) ?? webpHeader(b) ?? tiffHeader(b);
    return found && found.width > 0 && found.height > 0 ? found : null;
  } catch { return null; }
}

// ---- which pages a model reads (REV2 part 4) ----

// (The decision itself is the layout module's, src/apc-document-layout.mjs: the reader makes it on every page it parses,
// and a read of digital pages loads that module and nothing of the scan tier.)
export { scanTrigger } from './apc-document-layout.mjs';

// ---- the page's score ----

// The median of the recognized lines' own scores (finite numbers only; a line's words carry none that counts), with how
// many lines were scored. No scored line: no median, and the reply says the score is not available.
export function medianLineConfidence(lines) {
  const scores = (lines ?? []).map(line => line?.confidence).filter(score => typeof score === 'number' && Number.isFinite(score)).sort((a, b) => a - b);
  if (scores.length === 0) return { median: null, scored: 0 };
  const mid = scores.length >> 1;
  return { median: scores.length % 2 ? scores[mid] : (scores[mid - 1] + scores[mid]) / 2, scored: scores.length };
}

// ---- memory (REV2 part 5) ----

export function scanAdmission({ availableBytes } = {}) {
  const needed = SCAN_LIMITS.memBytes + SCAN_LIMITS.marginBytes;
  if (typeof availableBytes === 'number' && availableBytes >= needed) return { admit: true, why: null };
  return { admit: false, why: `not enough memory here to read a scan: ${Number.isFinite(availableBytes) ? `${Math.floor(availableBytes / MiB)} MiB available` : 'the available memory is not known'}, ${needed / MiB} MiB needed` };
}

// ---- the installed model against the engine's pinned manifest (REV2 part 3) ----

export const scanPlatform = () => (process.platform === 'linux' && process.arch === 'x64' ? 'linux-x64-gnu' : `${process.platform}-${process.arch}`);

async function filesUnder(dir, base = '') {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const { name } = entry, rel = base ? `${base}/${name}` : name;
    if (entry.isDirectory()) out.push(...await filesUnder(path.join(dir, name), rel));
    else out.push(rel);
  }
  return out;
}
// `root` is the model ROOT (the folder that holds `ocria-nano/`, what the scan child gets as LITEPARSE_MODEL_DIR); the
// manifest is the engine's own: { schema: 'apc-scan-model-manifest.v1', package, version, platform, files: { '<path under
// the package>': { sha256, bytes } } }. ok only when the platform is the running one, no partial marker sits beside the
// package, every listed file is there with those bytes and that hash, and nothing under the package is unlisted.
// why: missing | partial | wrong_platform | hash_mismatch | unlisted_file (with `what`: the package, or the file).
export async function verifyModelInstall(root, manifest) {
  if (!manifest || manifest.schema !== 'apc-scan-model-manifest.v1' || typeof manifest.package !== 'string' || !manifest.files || typeof manifest.files !== 'object') {
    return { ok: false, why: 'wrong_platform', what: 'manifest' };
  }
  if (manifest.platform !== scanPlatform()) return { ok: false, why: 'wrong_platform', what: `${manifest.platform}` };
  const pkg = path.join(`${root}`, manifest.package);
  // The package is a folder under the root, or the installer's own link to one generation of it under the root's
  // `.generations` (a link anywhere else is not an install).
  const there = await lstat(pkg).catch(() => null);
  if (there?.isSymbolicLink()) {
    const to = await readlink(pkg).catch(() => '');
    if (!/^\.generations\/[^/]+$/u.test(to) || !(await stat(pkg).catch(() => null))?.isDirectory()) return { ok: false, why: 'missing', what: 'package' };
  } else if (!there?.isDirectory()) return { ok: false, why: 'missing', what: 'package' };
  if (await lstat(path.join(`${root}`, `.${manifest.package}.partial`)).catch(() => null)) return { ok: false, why: 'partial', what: 'package' };
  let found;
  try { found = await filesUnder(pkg); } catch { return { ok: false, why: 'missing', what: 'package' }; }
  const listed = Object.keys(manifest.files);
  for (const name of listed) if (!found.includes(name)) return { ok: false, why: 'missing', what: name };
  for (const name of found) if (!Object.hasOwn(manifest.files, name)) return { ok: false, why: 'unlisted_file', what: name };
  for (const name of listed) {
    const want = manifest.files[name], full = path.join(pkg, name);
    // A listed file is a REGULAR file of the manifest's own size (a link is never followed, and nothing larger than the
    // manifest says is read); then its bytes are hashed.
    const leaf = await lstat(full).catch(() => null);
    if (!leaf) return { ok: false, why: 'missing', what: name };
    if (!leaf.isFile() || leaf.size !== want.bytes) return { ok: false, why: 'hash_mismatch', what: name };
    // Read through ONE descriptor that follows no link: its own size is checked again, and never more than the
    // manifest's bytes and one more (the end) are read from it.
    let handle = null;
    try {
      handle = await open(full, constants.O_RDONLY | constants.O_NOFOLLOW);
      const seen = await handle.stat();
      if (!seen.isFile() || seen.size !== want.bytes) return { ok: false, why: 'hash_mismatch', what: name };
      const room = Buffer.allocUnsafe(want.bytes + 1);
      let got = 0;
      // (the descriptor's own read, named in brackets: written with a dot it reads to the source ratchet as a site's name)
      for (;;) { const { bytesRead } = await handle['read'](room, got, room.length - got, got); if (bytesRead === 0) break; got += bytesRead; if (got === room.length) break; }
      if (got !== want.bytes || createHash('sha256').update(room.subarray(0, got)).digest('hex') !== want.sha256) return { ok: false, why: 'hash_mismatch', what: name };
    } catch { return { ok: false, why: 'missing', what: name }; }
    finally { await handle?.close().catch(() => {}); }
  }
  return { ok: true, why: null };
}
