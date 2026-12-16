// The Nemotron complement lane's host (Phase C, DESIGN-B as amended by Gate A). A SECOND reader that
// never replaces the bundled one: consulted only for pages the bundled reader's own layout says hold
// a table (its table block's first row naming >= 2 columns), it ADDS structured table cells, semantic
// classes and a reading order behind a repetition/length guard, and every failure falls back to the
// bundled reader's answer with a reason from the 0.10.15 closed list (NEMOTRON_REASONS, the tree's own
// SCAN_REASONS — one list, not two). The lane is OFF unless the platform is linux-x64, the pinned
// component is installed and a working CUDA context is present; off means the reply is byte-identical
// to the bundled reader's own. The child (src/apc-document-nemotron-sidecar.py in the component's own
// venv) is kept warm across pages — a GPU model cannot be reloaded per page — and is confined like the
// scan reader: a cgroup v2 scope of its own with MEM and no swap, in a new user and network namespace,
// killed from here at the page deadline and released when idle, so the GPU is never held by a lane that
// is not working. Mirrors apc-document-scan-host.mjs's slot, deadline and proof discipline throughout.
import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCAN_REASONS } from './apc-document-scan.mjs';
import { readerPlatform } from './apc-document-pins.mjs';
import { isHosted } from './apc-hosted.mjs';
import { renderDocumentPage } from './apc-document-read.mjs';
import { vendorManifest, manifestBytesOf, componentStrays, withoutInheritedPython } from './apc-document-nemotron-install.mjs';

const SIDECAR = fileURLToPath(new URL('./apc-document-nemotron-sidecar.py', import.meta.url));
// Where the sidecar script is read from: the engine's own file, unless a staged run names another
// (a test seam with the same shape as the component root's). A missing script is NOT INSTALLED —
// reason 'model', never a retry-may-succeed 'stopped' (verify round 2, MUST-FIX 2).
const sidecarOf = env => (env.APC_NEMOTRON_SIDECAR ? path.resolve(env.APC_NEMOTRON_SIDECAR) : SIDECAR);
const GiB = 1024 * 1024 * 1024;
const NOT_KEPT = "the page's own text stands as the bundled reader read it, and its picture is offered (pageImage)";

// What the lane is bounded by, as one frozen record (DESIGN-B Q1/Q2 as measured in A3): the admission
// floor for free VRAM (never evicting what another holder has), the host-side MemoryMax of the sidecar's
// scope (torch's CUDA context costs host RAM the CPU reader does not), the warm-child idle expiry after
// which the sidecar ends and the GPU is released, and the guard's bounds.
export const NEMOTRON_LIMITS = Object.freeze({
  vramFreeMiB: 3_072,                    // admission floor (A3: ~2.5 GiB peak reserved, proposal)
  memBytes: 6 * GiB,                     // host MemoryMax of the sidecar's scope (DESIGN-B Q1, 6 GiB proposal)
  idleMs: 120_000,                       // warm-child idle expiry; the child ends and the GPU is released
  maxSide: 2_200,                        // the longer side of a PDF page drawn for the lane
  lineBytes: 2 * 1_048_576,              // one stdout line's bound (a flood without a newline never grows the host; NB3)
  guard: Object.freeze({
    blockFactor: 1,                      // a block's text longer than the page's own text (x this) is dropped
    ngramWords: 8,                       // a repeated word n-gram of this many words ...
    ngramRepeats: 8,                     // ... appearing more than this many times is dropped
  }),
});

// ONE list, not two (routing seat, 7 Dec 05:49Z): the lane's reasons are the tree's own closed list.
export const NEMOTRON_REASONS = SCAN_REASONS;

// What is said and what would help, in the closed list's own discipline, named for what failed here:
// the SECOND reader (never the bundled one — its answer stands), with the page's own text and picture.
const SAID = Object.freeze({
  unsupported: `This platform has no second table reader in this release, and no install will help here; ${NOT_KEPT}`,
  hosted: `A second table reader is not available on a hosted engine; ${NOT_KEPT}`,
  model: `The second table reader's model component is not installed here; install the optional component and read this page again; ${NOT_KEPT}`,
  module_missing: `The second table reader could not be started on this host as it stands (what failed is said with this note); ${NOT_KEPT}`,
  no_memory: `The second table reader needs more graphics memory than was free here (it never takes another process's share); ${NOT_KEPT}`,
  decode: `The second table reader's answer for this page did not hold together as a reading of the page, and asking again is unlikely to change that; ${NOT_KEPT}`,
  timeout: `The call's time ran out before the second table reader answered this page; ${NOT_KEPT}`,
  stopped: `The second table reader was stopped while reading this page and the cause is not confirmed; a retry may succeed; ${NOT_KEPT}`,
  busy: `Another use of the second table reader is running on this machine and did not finish within this call's time; ${NOT_KEPT}`,
});
// The step that would help, for a reason (the `next` of a page's laneNote).
export const NEMOTRON_NEXT = Object.freeze({
  module_missing: "The second table reader could not be started on this host as it stands (what failed is said with this page's note); the page's own text stands, and its picture is offered (pageImage).",
  no_memory: 'Try again when more graphics memory is free on this machine; the second table reader never takes another process\'s share, and the page\'s own text stands meanwhile (pageImage).',
  decode: 'Asking the second table reader again is unlikely to change this page; the page\'s own text stands as the bundled reader read it (pageImage).',
  timeout: 'Ask again, or for fewer pages; the page\'s own text stands as the bundled reader read it (pageImage).',
  model: 'Install the second table reader\'s optional component, then read this page again; the page\'s own text stands as the bundled reader read it (pageImage).',
  unsupported: 'No install will help here: the page\'s own text stands as the bundled reader read it (pageImage).',
  stopped: 'A retry may succeed (readDocument again); the page\'s own text stands as the bundled reader read it (pageImage).',
});
// The honesty sentence a lane page's warning carries: values a second picture reader produced are not
// checked against the page's own text; the picture is where they can be.
export const NEMOTRON_HONESTY = "The table cells and reading order came from a second picture reader (nemotron-parse-2.0) and are not checked against the page's own text; check them against the picture.";

// ---- where the component is, and whether it is the pinned one ----

// The component (venv + weights + manifest.json) lives where the state's other models do, or where
// APC_NEMOTRON_ROOT names it; test seams (a stub dir or a staged probe) stand in for it wherever the
// GPU itself is not what is being tested.
export function nemotronComponentRoot(env = process.env) {
  if (env.APC_NEMOTRON_ROOT) return path.resolve(env.APC_NEMOTRON_ROOT);
  const state = env.APC_STATE_ROOT ?? env.EXP239_STATE_ROOT ?? path.join(env.HOME || os.homedir(), '.local', 'share', 'apc');
  return path.join(state, 'models', 'nemotron');
}
// The manifest as the pin, structurally (readiness's gate in the call's path): the installed
// manifest.json must BE the engine's word — the pin's own files as the engine serializes them
// (round 3, ruling 1b: one set of pinned bytes, whatever the route; the scan set's own read check).
// The engine's pin is read where the installer reads it (vendorManifest, env-aware, the staged seam
// included), so a component whose manifest is not the engine's is refused here whatever its files
// say of themselves — and a missing file or a wrong size is refused against the PIN's list, never
// the folder's own. The venv is not of the pin: it is of this machine, checked further on.
function componentStructure(root, pin) {
  let manifest;
  try { manifest = fs.readFileSync(path.join(root, 'manifest.json')); } catch { return { why: 'manifest' }; }
  if (pin === null) return { why: 'pin' };
  if (!manifest.equals(manifestBytesOf(pin.files))) return { why: 'foreign' };
  for (const file of pin.files) {
    let seen;
    try { seen = fs.statSync(path.join(root, file.path)); } catch { return { why: 'missing', what: file.path }; }
    if (!seen.isFile() || Number(file.bytes) !== seen.size) return { why: 'size', what: file.path };
  }
  // (round 4, must-fix 1a: the stray walk over the pin's own two trees — a .pyc planted in a __pycache__
  // beside the pinned sources or a shadow module the pin never named refuses here, exactly as a foreign
  // manifest does: the component is not this engine's pinned one, whatever its manifest says)
  const strays = componentStrays(root, pin.files);
  if (strays.length > 0) return { why: 'stray', what: strays[0] };
  return { files: pin.files };
}
// The full pin (every file's sha256), checked once per process for a given set of files — their
// sizes, times and inodes; any change among them is hashed again before the model is used. (The scan
// reader's own discipline.) The venv is not pinned: it is of this machine, checked by the probe.
let verifiedComponent = null;
const fileSignature = (root, pin) => {
  // (round 4, (a′): the scan reader's own discipline — dev and ctimeNs join the key, and mtime is read at
  // nanosecond precision. ctime cannot be set back from user space, so an in-place, same-size edit with
  // mtime restored still changes the signature and the file is re-hashed; the cache never trusts mtime
  // alone. {bigint: true} is what exposes mtimeNs/ctimeNs — Node's default stat rounds mtime to a float.)
  try {
    return [fs.statSync(path.join(root, 'manifest.json'), { bigint: true }), ...pin.files.map(file => fs.statSync(path.join(root, file.path), { bigint: true }))]
      .map(seen => `${seen.dev}:${seen.ino}:${seen.size}:${seen.mtimeNs}:${seen.ctimeNs}`).join('|');
  } catch { return null; }
};
const hashFile = file => new Promise((resolve, reject) => {
  const hash = createHash('sha256'), stream = fs.createReadStream(file);
  stream.on('data', chunk => hash.update(chunk));
  stream.on('error', reject);
  stream.on('end', () => resolve(hash.digest('hex')));
});
async function componentVerify(root, pin) {
  for (const file of pin.files) {
    const full = path.join(root, file.path);
    let seen;
    try { seen = fs.statSync(full); } catch { return { why: 'missing', what: file.path }; }
    if (!seen.isFile() || Number(file.bytes) !== seen.size) return { why: 'size', what: file.path };
    if (await hashFile(full) !== file.sha256) return { why: 'hash', what: file.path };
  }
  return { files: pin.files };
}
async function componentNow(env) {
  const root = nemotronComponentRoot(env);
  const pin = vendorManifest(env);
  let manifest;
  try { manifest = fs.readFileSync(path.join(root, 'manifest.json')); } catch { return { why: 'manifest' }; }
  if (pin === null) return { why: 'pin' };
  if (!manifest.equals(manifestBytesOf(pin.files))) return { why: 'foreign' };
  // (round 4, must-fix 1a: the stray walk runs on EVERY call, OUTSIDE the cache below — the signature
  // keys on the pin's own files, so a stray that appears beside them would not move it)
  const strays = componentStrays(root, pin.files);
  if (strays.length > 0) return { why: 'stray', what: strays[0] };
  const signature = fileSignature(root, pin);
  if (signature !== null && verifiedComponent?.signature === signature) return verifiedComponent.state;
  const state = await componentVerify(root, pin);
  if (signature !== null) verifiedComponent = { signature, state };
  return state;
}

// ---- the CUDA truth, probed through the component's own venv (never nvidia-smi: NVML may fail while
// CUDA works; the driver API is what the model itself uses). Bounded, and NEVER cached across calls:
// the admission re-reads the free figure every time it is consulted — before a cold load and before
// each page only while the sidecar is not yet warm (round 3, ruling 2: the lane's own memory is its
// own) — so a GPU another holder has filled is seen filled (and one low reading refuses that page
// alone — the lane never latches off for the process; verify round 2, MUST-FIX 4). ----
const PROBE_CODE = 'import torch, json; print(json.dumps({"avail": torch.cuda.is_available(), "free": (torch.cuda.mem_get_info()[0]//2**20) if torch.cuda.is_available() else 0}))';
// Round 5 (the verify of af2eda76d, MUST-FIX: a PYTHONPATH in the engine's own environment reached the probe and the
// sidecar, and a sitecustomize.py on it ran in each). Every Python the lane runs starts ISOLATED (-I: no PYTHON* variable,
// no user site, no script folder on sys.path) with no inherited PYTHON* variable in its environment either. -I also
// ignores the variables the lane sets itself, so what they did rides as flags: -B for PYTHONDONTWRITEBYTECODE, -u for
// PYTHONUNBUFFERED, -X pycache_prefix for PYTHONPYCACHEPREFIX (round 4, must-fix 1b: a planted .pyc is never read).
const PYTHON_ISOLATED = Object.freeze(['-I', '-B']);
export { withoutInheritedPython };
// Round 6 (the verify of d841d59b9): the probe (unconfined, with network) and the sidecar get a MINIMAL environment, not the
// engine's with names taken out: what a Python and CUDA need to start, and nothing else. LD_LIBRARY_PATH is left out for
// correctness too: the probe must answer about the CUDA the sidecar will use. NVIDIA_* and CUDA_* pass where set (device
// selection, driver capabilities). The sidecar also keeps XDG_RUNTIME_DIR: systemd-run --user reaches the user manager
// through it. The lane's own variables are added on top by the caller.
const LANE_ENV_NAMES = Object.freeze(['PATH', 'HOME', 'LANG', 'TMPDIR', 'CUDA_VISIBLE_DEVICES', 'CUDA_DEVICE_ORDER']);
export const laneEnv = (env, { sidecar = false } = {}) => Object.fromEntries(Object.entries(env).filter(([name, value]) => typeof value === 'string'
  && (LANE_ENV_NAMES.includes(name) || /^(?:NVIDIA|CUDA)_/u.test(name) || (sidecar && name === 'XDG_RUNTIME_DIR'))));
function probeCuda(env = process.env) {
  if (env.APC_NEMOTRON_PROBE === 'no-cuda') return { avail: false, staged: true };
  if (env.APC_NEMOTRON_PROBE === 'nvml-only') return { avail: true, freeMiB: null, staged: true };
  // (a stub run stands in for the GPU too: no python is spawned anywhere in it)
  if (env.APC_NEMOTRON_STUB_DIR) return { avail: true, freeMiB: null, staged: true };
  const python = path.join(nemotronComponentRoot(env), 'venv', 'bin', 'python');
  try {
    const out = execFileSync(python, [...PYTHON_ISOLATED, '-c', PROBE_CODE], { encoding: 'utf8', timeout: 30_000, killSignal: 'SIGKILL',
      env: laneEnv(process.env) });
    const seen = JSON.parse(out.trim().split('\n').at(-1));
    return { avail: seen.avail === true, freeMiB: Number.isFinite(seen.free) ? Number(seen.free) : 0 };
  } catch { return { avail: false, freeMiB: 0 }; }
}
// The free-VRAM figure for admission: the staged seam where there is one, the probe's where the lane
// really runs, and nothing at all in a stub run (no GPU is involved there).
function vramFreeMiB(env = process.env) {
  const staged = Number(env.APC_NEMOTRON_VRAM_FREE_MIB);
  if (Number.isFinite(staged)) return staged;
  if (env.APC_NEMOTRON_STUB_DIR || env.APC_NEMOTRON_PROBE) return null;
  const seen = probeCuda(env);
  return seen.avail ? (seen.freeMiB ?? 0) : 0;
}

// ---- how the sidecar's process is confined (the scan reader's own discipline) ----
const SCAN_SLICE = 'app.slice', CGROUP = '/sys/fs/cgroup';
const laneUnit = () => `apc-nemotron-${crypto.randomUUID()}.scope`;
const userManager = () => { const uid = typeof process.getuid === 'function' ? process.getuid() : -1; return `/user.slice/user-${uid}.slice/user@${uid}.service`; };
const sliceDir = () => path.join(CGROUP, userManager(), SCAN_SLICE);
// linux-x64-gnu: a cgroup v2 scope of its own with MEM and no swap (systemd-run --user, no root) in the
// user manager's app.slice, inside a new user and network namespace. Every word of it execs in place, so
// the scope holds the sidecar's one process. Any other platform: no lane child here.
export function nemotronConfinement(platform = readerPlatform(), unit = null) {
  if (platform === 'linux-x64-gnu') return ['systemd-run', '--user', '--scope', '--quiet', `--slice=${SCAN_SLICE}`, ...(unit ? ['--unit', unit] : []),
    '-p', `MemoryMax=${NEMOTRON_LIMITS.memBytes}`, '-p', 'MemorySwapMax=0', 'unshare', '-Un'];
  return null;
}

// ---- readiness: why the lane may not run here at all, as { code, said, reason } with a reason of the
// closed list; null when it may. Order: the platform, hosted, the component's pin, the driver's own
// files, then one bounded CUDA probe (the answer cached for the process's life). ----
export function nemotronReadiness({ env = process.env, stateRoot = null, platform = readerPlatform() } = {}) {
  if (nemotronConfinement(platform) === null) return { code: 'unsupported', reason: 'unsupported', said: SAID.unsupported };
  // (round 7, §5.1: the holder alone answers whether this process is hosted; the switch is never read here, not even from a
  //  per-call env. Hosted gets nothing: unsupported, said plainly, before any folder, probe or process.)
  if (isHosted()) return { code: 'unsupported', reason: 'unsupported', said: SAID.hosted };
  // (the engine's own script, in every mode: a packaged install without it is an install that lacks
  // the lane, said as not-installed before anything is spawned — never a retry-may-succeed stop)
  if (!fs.existsSync(sidecarOf(env))) {
    return { code: 'model', reason: 'model', said: `The second table reader is not installed in this engine (its sidecar script, ${path.basename(sidecarOf(env))}, is not present); ${SAID.model}` };
  }
  // (test mode: a stub dir or a staged probe stands in for the component and the driver both)
  const testing = Boolean(env.APC_NEMOTRON_STUB_DIR || env.APC_NEMOTRON_PROBE);
  if (!testing) {
    const root = stateRoot ? path.join(path.resolve(stateRoot), 'models', 'nemotron') : nemotronComponentRoot(env);
    const structure = componentStructure(root, vendorManifest(env));
    if (!structure.files) {
      const why = structure.why === 'manifest' ? 'is not installed here'
        : structure.why === 'foreign' ? `is not this engine's pinned component (its manifest is not the engine's)`
        : structure.why === 'pin' ? `is not this engine's pinned component (this engine pins no vendor manifest)`
        : structure.why === 'stray' ? `is not this engine's pinned component (it holds ${structure.what}, which this engine never pinned)`
        : structure.why === 'missing' ? `is incomplete (${structure.what} is missing)` : `failed its pin (${structure.what})`;
      return { code: 'model', reason: 'model', said: `The second table reader's model component ${why}; ${SAID.model}` };
    }
    // (the venv is of this machine, not of the manifest: its absence is an install that was never
    // finished, said as not-installed — not a CUDA that would not initialize)
    if (!fs.existsSync(path.join(root, 'venv', 'bin', 'python'))) {
      return { code: 'model', reason: 'model', said: `The second table reader's model component is not installed here (its own Python environment is absent); ${SAID.model}` };
    }
    if (!fs.existsSync('/proc/driver/nvidia/version') && !fs.existsSync('/dev/nvidiactl')) {
      return { code: 'module_missing', reason: 'module_missing', said: `The second table reader could not be started on this host as it stands (no NVIDIA driver is present for CUDA to initialize); ${SAID.module_missing}` };
    }
  }
  const probe = probeCuda(env);
  if (!probe.avail) return { code: 'module_missing', reason: 'module_missing', said: `The second table reader could not be started on this host as it stands (CUDA would not initialize in its own environment); ${SAID.module_missing}` };
  return null;
}

// ---- the lane's own trigger: a page HOLDS A TABLE iff the bundled reader's own layout says so — a
// kind:'table' block whose FIRST row names >= 2 columns (>= 2 non-empty cells; routing seat 7 Dec
// 06:01Z). Chart axis/legend grids (first row of 1 non-empty cell) never trigger. ----
const nonEmptyCells = row => (row ?? []).filter(cell => `${cell ?? ''}`.trim() !== '').length;
export const nemotronHoldsTable = model => (model?.blocks ?? []).some(block => block.kind === 'table' && nonEmptyCells(block.rows?.[0]) >= 2);

// ---- the guard (Gate A point 3): the whole lane answer for a page is dropped — the bundled reader's
// own answer stands, with a decode note — when a block's text is longer than the page's own text, or a
// word n-gram repeats past the bound. a-02 (the two-column repetition catastrophe, CER 6.45) is the
// reference fixture: on the pinned set every good page's largest block is at most 0.87x its page's own
// text and repeats no 8-gram more than twice, while a-02's largest block is 7.3x and one 8-gram 33x. ----
export function nemotronGuard(result, { pageTextChars = 0 } = {}) {
  const blocks = result?.blocks ?? [];
  const bound = Math.max(0, pageTextChars) * NEMOTRON_LIMITS.guard.blockFactor;
  for (const block of blocks) if ((block?.text?.length ?? 0) > bound) return { keep: false, reason: 'decode', said: SAID.decode };
  const n = NEMOTRON_LIMITS.guard.ngramWords, cap = NEMOTRON_LIMITS.guard.ngramRepeats;
  const counts = new Map();
  for (const block of blocks) {
    const words = `${block?.text ?? ''}`.split(/\s+/u).filter(word => word !== '');
    for (let at = 0; at + n <= words.length; at += 1) {
      const key = words.slice(at, at + n).join(' ');
      const seen = (counts.get(key) ?? 0) + 1;
      if (seen > cap) return { keep: false, reason: 'decode', said: SAID.decode };
      counts.set(key, seen);
    }
  }
  return { keep: true };
}

// ---- the sidecar's answer as the lane's result: structured cells from the table blocks' HTML (one
// entry per <table> element, the first row the header), the classes as they came, the blocks in the
// reader's own order. The cells come back AS READ, exactly as page.text carries the document's own
// values: the bundled reader label-masks no document text, and neither does the lane (routing-seat
// ruling (a), round 2: no second, partial masking implementation — the DELIVERY scrub of typed and
// vault values is the only masking over the reply, and it already walks every field of it). ----
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
const cellText = html => `${html ?? ''}`
  .replace(/<br\s*\/?>/giu, ' ')
  .replace(/<[^>]*>/gu, '')
  .replace(/&(#x?[0-9a-f]+|[a-z]+);/giu, (whole, name) => {
    if (name[0] === '#') return String.fromCodePoint(/^x/i.test(name[1]) ? parseInt(name.slice(2), 16) : Number(name.slice(1)));
    return ENTITIES[name.toLowerCase()] ?? whole;
  })
  .replace(/\s+/gu, ' ').trim();
const tablesOf = (classes, textsHtml) => {
  const out = [];
  for (let at = 0; at < classes.length; at += 1) {
    if (classes[at] !== 'Table') continue;
    for (const table of `${textsHtml?.[at] ?? ''}`.matchAll(/<table\b[^>]*>([\s\S]*?)<\/table>/giu)) {
      const rows = [...`${table[1]}`.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/giu)]
        .map(row => [...`${row[1]}`.matchAll(/<t[hd]\b[^>]*>([\s\S]*?)<\/t[hd]>/giu)].map(cell => cellText(cell[1])));
      if (rows.length > 0) out.push({ header: rows[0], rows: rows.slice(1) });
    }
  }
  return out;
};
// The stored sidecar answer ({ classes, texts_md, texts_html, ... }), from a stub file or the live child
// alike, as the lane's result: { tables, classes, order, blocks }.
export function laneResultOf(raw) {
  const classes = Array.isArray(raw?.classes) ? raw.classes.map(value => `${value}`) : [];
  const texts = Array.isArray(raw?.texts_md) ? raw.texts_md.map(value => `${value}`) : [];
  const html = Array.isArray(raw?.texts_html) ? raw.texts_html : [];
  const count = Math.min(classes.length, texts.length);
  return { tables: tablesOf(classes.slice(0, count), html), classes: classes.slice(0, count), order: Array.from({ length: count }, (_, at) => at), blocks: texts.slice(0, count).map((text, at) => ({ class: classes[at], text })) };
}

// ---- one lane at a time, across every caller of this user (the scan reader's slot discipline, in a
// folder of its own under /run/user/<uid>) ----
const SLOT_RECORD_MAX = 2_048, LAUNCH_GRACE_MS = 5_000;
const EXCLUSIVE = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
const readText = file => { try { return fs.readFileSync(file, 'utf8'); } catch (error) { return error?.code === 'ENOENT' ? null : undefined; } };
const sleep = ms => new Promise(resolve => { setTimeout(resolve, ms); });
const deferred = () => { let settle; const promise = new Promise(resolve => { settle = resolve; }); return { promise, settle }; };
function slotFolder() {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid === null) return { why: 'this platform names no user' };
  let base = null;
  try { if (fs.statSync(`/run/user/${uid}`).isDirectory()) base = `/run/user/${uid}`; } catch { /* no runtime folder */ }
  if (base === null && process.platform === 'darwin' && !isHosted()) { try { base = path.join(os.userInfo().homedir, 'Library', 'Caches'); } catch { base = null; } }
  if (!base) return { why: 'no private per-user folder is known here' };
  const dir = path.join(base, 'apc-nemotron-slot');
  try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (error) { if (error?.code !== 'EEXIST') return { why: `its folder could not be made (${error?.code ?? 'error'})` }; }
  try {
    const seen = fs.lstatSync(dir);
    if (!seen.isDirectory() || seen.uid !== uid || (seen.mode & 0o777) !== 0o700) return { why: 'its folder is not a private folder of this user' };
  } catch (error) { return { why: `its folder could not be checked (${error?.code ?? 'error'})` }; }
  return { dir, file: path.join(dir, 'slot') };
}
const startOf = pid => {
  if (!Number.isSafeInteger(pid) || pid <= 0) return Promise.resolve(null);
  if (process.platform === 'linux') {
    const stat = readText(`/proc/${pid}/stat`);
    return Promise.resolve(typeof stat === 'string' ? stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] ?? null : null);
  }
  return new Promise(resolve => { execFile('/bin/ps', ['-o', 'lstart=', '-p', `${pid}`], { encoding: 'utf8', timeout: 2_000 }, (error, out) => resolve(error ? null : `${out}`.trim() || null)); });
};
async function processNow(pid, born) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return 'gone';
  if (process.platform === 'linux') { const seen = readText(`/proc/${pid}/stat`); if (seen === null) return 'gone'; if (seen === undefined) return 'unknown'; }
  else { try { process.kill(pid, 0); } catch (error) { if (error?.code === 'ESRCH') return 'gone'; } }
  if (born == null) return 'unknown';
  const now = await startOf(pid);
  return now === null ? 'unknown' : now === born ? 'same' : 'other';
}
let ownBorn;
const recordText = fields => JSON.stringify({ id: fields.id, pid: process.pid, born: ownBorn ?? null, unit: fields.unit ?? null, pending: fields.pending ?? null, temp: fields.temp ?? null, child: fields.child ?? null });
function readSlot(file) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) { return error?.code === 'ENOENT' ? { none: true } : { bad: `${error?.code ?? 'unreadable'}` }; }
  try {
    const seen = fs.fstatSync(fd);
    if (!seen.isFile() || seen.size > SLOT_RECORD_MAX) return { bad: 'not a record' };
    const room = Buffer.alloc(SLOT_RECORD_MAX), got = fs.readSync(fd, room, 0, SLOT_RECORD_MAX, 0);
    let record = null;
    try { const parsed = JSON.parse(room.subarray(0, got).toString('utf8')); if (parsed && typeof parsed === 'object' && typeof parsed.id === 'string') record = parsed; } catch { /* its maker's first instant */ }
    return { record, id: record?.id ?? `file${seen.ino}` };
  } catch (error) { return { bad: `${error?.code ?? 'unreadable'}` }; }
  finally { try { fs.closeSync(fd); } catch { /* closed */ } }
}
const holderDead = async seen => {
  if (seen.record === null) return false;
  const now = await processNow(seen.record.pid, seen.record.born);
  return now === 'gone' || now === 'other';
};
// `systemctl --user ...`, bounded (the scan reader's own helper).
function userCtl(args, ms) {
  return new Promise(resolve => {
    let out = '', err = '', done = false, child;
    const end = value => { if (done) return; done = true; clearTimeout(timer); resolve({ out, err: err.trim().split('\n').at(-1).slice(0, 160), ...value }); };
    const timer = setTimeout(() => { try { child?.kill('SIGKILL'); } catch { /* gone */ } end({ timedOut: true, code: null }); }, Math.max(1, ms));
    try { child = spawn('systemctl', ['--user', ...args], { stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (error) { end({ code: null, failed: `${error?.code ?? error?.message ?? error}` }); return; }
    child.stdout.on('data', chunk => { out = `${out}${chunk}`.slice(0, 8_192); });
    child.stderr.on('data', chunk => { err = `${err}${chunk}`.slice(-2_000); });
    child.on('error', error => end({ code: null, failed: `${error?.code ?? error}` }));
    child.on('close', code => end({ code }));
  });
}
async function scopeEnd(unit, ms) {
  const got = await userCtl(['show', unit, '-p', 'Result,LoadState,ActiveState'], ms);
  if (got.timedOut) return { said: 'the question to the service manager about the sidecar\'s scope timed out' };
  if (got.code !== 0) return { said: `the scope lookup failed (systemctl show: ${got.failed ?? `exit ${got.code}`}${got.err ? `, ${got.err}` : ''})` };
  const fields = Object.fromEntries(got.out.split('\n').map(line => /^([A-Za-z]+)=(.*)$/u.exec(line)).filter(Boolean).map(found => [found[1], found[2]]));
  if (!['Result', 'LoadState', 'ActiveState'].every(key => typeof fields[key] === 'string' && fields[key] !== '')) return { said: 'the scope lookup\'s answer was malformed' };
  return { fields, said: `the sidecar's scope ended with Result=${fields.Result} (${fields.LoadState}, ${fields.ActiveState})` };
}
const scopeState = dir => {
  let said;
  try { said = fs.readFileSync(path.join(dir, 'cgroup.events'), 'utf8'); }
  catch (error) {
    if (error?.code !== 'ENOENT') return 'unknown';
    try { fs.statSync(dir); return 'unknown'; } catch (inner) { return inner?.code === 'ENOENT' ? 'gone' : 'unknown'; }
  }
  return /^populated 1$/mu.test(said) ? 'populated' : /^populated 0$/mu.test(said) ? 'empty' : 'unknown';
};
const scopePopulated = dir => { const state = scopeState(dir); return state !== 'gone' && state !== 'empty'; };
// What a dead holder left, cleaned up to the end before anything is released: its sidecar's process
// gone (signalled only through the manager, only in a scope it was seen in), a failed scope of its own
// reset, its folder removed.
async function reconcile(record, note = () => {}) {
  if (!record) return;
  const { temp, child } = record, owned = typeof record.unit === 'string', unit = record.unit ?? record.pending;
  const scoped = process.platform === 'linux' && typeof unit === 'string' && /^apc-nemotron-[0-9a-f-]{36}\.scope$/u.test(unit);
  const dir = scoped ? path.join(sliceDir(), unit) : null;
  const folder = typeof temp === 'string' && path.isAbsolute(temp) && path.basename(temp).startsWith('apc-nemotron-') ? temp : null;
  if (record.pending != null && child == null && folder !== null && !(scoped && scopeState(dir) !== 'gone')) {
    const until = Date.now() + LAUNCH_GRACE_MS;
    while (Date.now() < until && fs.existsSync(folder)) await sleep(50);
  }
  for (let round = 0; ; round += 1) {
    const populated = scoped && scopePopulated(dir);
    const sidecar = child && Number.isSafeInteger(child.pid) ? await processNow(child.pid, child.born) : 'gone';
    if (!populated && sidecar !== 'same' && sidecar !== 'unknown') break;
    if (populated && owned && round % 200 === 0) await userCtl(['kill', '--signal=SIGKILL', unit], 5_000);
    await sleep(scoped ? 25 : 250);
  }
  if (scoped && owned) {
    const after = await userCtl(['show', unit, '-p', 'Result,LoadState,ActiveState'], 5_000);
    if (after.code === 0 && /^LoadState=loaded$/mu.test(after.out) && /^ActiveState=failed$/mu.test(after.out)) {
      const reset = await userCtl(['reset-failed', unit], 5_000);
      if (reset.code !== 0) note({ why: 'nemotron_cleanup', unit, said: `the reset of a stopped sidecar's failed scope did not succeed (${reset.timedOut ? 'timed out' : reset.failed ?? `exit ${reset.code}`})` });
    }
  }
  if (folder) { try { fs.rmSync(folder, { recursive: true, force: true }); } catch { /* gone */ } }
}
function claimName(dir, name, text) {
  const claim = path.join(dir, `.claim-${crypto.randomUUID()}`);
  let fd, made = false;
  try {
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.length > SLOT_RECORD_MAX) throw Object.assign(new Error('the record is longer than a record may be'), { code: 'record_too_long' });
    fd = fs.openSync(claim, EXCLUSIVE, 0o600);
    made = true;
    if (fs.writeSync(fd, bytes, 0, bytes.length, 0) !== bytes.length) throw Object.assign(new Error('the record was not written whole'), { code: 'record_cut' });
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    try { fs.linkSync(claim, name); return true; }
    catch (error) { if (error?.code === 'EEXIST') return false; throw error; }
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } }
    if (made) { try { fs.unlinkSync(claim); } catch { /* gone */ } }
  }
}
async function takeOver(slot, dead, note = () => {}) {
  const named = chain => path.join(slot.dir, `takeover-${chain.length <= 150 ? chain : crypto.createHash('sha256').update(chain).digest('hex')}`);
  const names = [];
  let chain = dead.id;
  for (;;) {
    const token = named(chain);
    names.push(token);
    let won;
    try { won = claimName(slot.dir, token, recordText({ id: crypto.randomUUID() })); }
    catch (error) { return { failed: `its takeover could not be recorded (${error?.code ?? 'error'})` }; }
    if (!won) {
      const other = readSlot(token);
      if (other.none) return false;
      if (other.bad || !(await holderDead(other))) return 'other';
      chain = `${chain}-${other.id}`;
      continue;
    }
    let freed = false, failed = null;
    try {
      const again = readSlot(slot.file);
      if (!again.none && !again.bad && again.id === dead.id) {
        await reconcile(again.record ?? dead.record, note);
        const last = readSlot(slot.file);
        if (!last.none && !last.bad && last.id === dead.id) { fs.unlinkSync(slot.file); freed = true; }
      } else if (again.none) freed = true;
    } catch (error) { failed = `${error?.code ?? error?.message ?? 'error'}`.slice(0, 80); }
    finally { for (const name of names.reverse()) { try { fs.unlinkSync(name); } catch { /* gone */ } } }
    return failed === null ? freed : { failed };
  }
}
const recovering = new Map(), aliveSeen = new Map();
async function trySlot(slot, until, note = () => {}) {
  const id = crypto.randomUUID();
  const within = promise => {
    let timer;
    const bound = new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, until - Date.now()), undefined); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
  };
  if (ownBorn == null) ownBorn = await within(startOf(process.pid)) ?? null;
  let taken;
  try { taken = claimName(slot.dir, slot.file, recordText({ id })); }
  catch (error) { return { error: `it could not be taken (${error?.code ?? 'error'})` }; }
  if (taken) return { held: { id } };
  const seen = readSlot(slot.file);
  if (seen.bad) return { error: `what stands there is not a slot record (${seen.bad})` };
  if (seen.none) return { busy: true, freed: true };
  const alive = aliveSeen.get(slot.file);
  if (alive && alive.id === seen.id && Date.now() < alive.until) return { busy: true };
  let entry = recovering.get(slot.file);
  if (!entry) {
    entry = { dead: false, work: null };
    entry.work = (async () => {
      if (!(await holderDead(seen))) { aliveSeen.set(slot.file, { id: seen.id, until: Date.now() + 1_000 }); return 'live'; }
      entry.dead = true;
      return takeOver(slot, seen, note);
    })().catch(error => ({ failed: `${error?.code ?? error?.message ?? 'error'}`.slice(0, 80) })).finally(() => { if (recovering.get(slot.file) === entry) recovering.delete(slot.file); });
    recovering.set(slot.file, entry);
  }
  const done = await within(entry.work);
  if (done === undefined) return { busy: true, recovering: entry.dead };
  if (done === 'live') return { busy: true };
  if (done !== null && typeof done === 'object') return { error: `its recovery from a sidecar that stopped failed (${done.failed})` };
  if (done === 'other') return { busy: true, recovering: true };
  return { busy: true, freed: true };
}
function publishRecord(slot, fields) {
  const fresh = path.join(slot.dir, `.record-${fields.id}-${crypto.randomBytes(4).toString('hex')}`);
  try {
    const text = recordText(fields);
    if (Buffer.byteLength(text, 'utf8') > SLOT_RECORD_MAX) return false;
    fs.writeFileSync(fresh, text, { mode: 0o600 });
    fs.renameSync(fresh, slot.file);
    return true;
  } catch { try { fs.unlinkSync(fresh); } catch { /* not made */ } return false; }
}

// ---- the lane for one call: one session, one page at a time, the sidecar warm across pages ----
// page({ name, bytes, page, size, oursTextChars, deadlineAt }) -> { ok: true, launched, laneMs, result }
//   | { ok: false, launched, stop?, code?, reason, said } with a reason of the closed list. close()
//   resolves with the slot free. The stub seams (STUB_DIR / STUB_LOG / STUB_CRASH) answer pages without
//   python or GPU, exactly as the stored sidecar outputs would.
export async function openNemotron({ deadlineAt, note = () => {}, env = process.env } = {}) {
  const say = row => { try { note(row); } catch { /* the reply stands */ } };
  if (nemotronConfinement(readerPlatform()) === null) return { unavailable: { code: 'unsupported', reason: 'unsupported', said: SAID.unsupported } };
  // (round 7: hosted gets nothing, at this entry too: no slot, folder, probe or process)
  if (isHosted()) return { unavailable: { code: 'unsupported', reason: 'unsupported', said: SAID.hosted } };
  const slot = slotFolder();
  if (!slot.file) return { unavailable: { code: 'no_slot', reason: 'module_missing', said: `The second table reader has no slot to take on this host (${slot.why}); ${SAID.module_missing}` } };
  // (the component's full pin, once per process for a given set of files; a changed file refuses before
  // load — and round 3, ruling 1b: a component whose manifest is not the engine's word is not this
  // engine's component at all, refused before anything is spawned)
  if (!env.APC_NEMOTRON_STUB_DIR && !env.APC_NEMOTRON_PROBE) {
    const state = await componentNow(env);
    if (!state.files) {
      const detail = state.why === 'manifest' ? 'no manifest'
        : state.why === 'foreign' ? `its manifest is not the engine's`
        : state.why === 'pin' ? 'this engine pins no vendor manifest'
        : state.why === 'stray' ? `it holds ${state.what}, which this engine never pinned`
        : `${state.what} ${state.why}`;
      const lead = (state.why === 'foreign' || state.why === 'pin' || state.why === 'stray') ? `is not this engine's pinned component` : 'failed its pin';
      return { unavailable: { code: 'model', reason: 'model', said: `The second table reader's model component ${lead} (${detail}); ${SAID.model}` } };
    }
  }
  let held = null;
  for (let again = 0; ; ) {
    const tried = await trySlot(slot, deadlineAt - 500, say);
    if (tried.held) { held = tried.held; break; }
    if (tried.freed && again < 3) { again += 1; continue; }
    again = 0;
    if (tried.error) return { unavailable: { code: 'no_slot', reason: 'module_missing', said: `The second table reader's slot could not be taken here (${tried.error}); ${SAID.module_missing}` } };
    if (Date.now() + 500 >= deadlineAt) return tried.recovering
      ? { unavailable: { code: 'recovering', reason: 'timeout', said: `The second table reader's slot is being recovered from a sidecar that stopped, and was not free within this call's time; ${SAID.busy}` } }
      : { unavailable: { code: 'busy', reason: 'timeout', said: SAID.busy } };
    await sleep(40);
  }
  const fields = { id: held.id, unit: null, pending: null, temp: null, child: null };
  const mark = extra => {
    // (a close in flight owns the record's end: once it has begun, no later mark — a restart branch, a
    // watch tick, a startOf callback — re-publishes the slot file, so nothing can re-create the record
    // that release() is about to unlink. The run-1 anomaly's signature, closed: verify round 2, NB 9)
    if (state.closing !== null) return false;
    Object.assign(fields, extra);
    return publishRecord(slot, fields);
  };
  const release = () => {
    const seen = readSlot(slot.file);
    if (!seen.none && !seen.bad && seen.id === held.id) { try { fs.unlinkSync(slot.file); } catch { /* gone */ } }
  };
  // (the warm sidecar's whole state: `live` its process, `ready` whether it has said its model is
  // loaded, `dead` whether it has ended, `pending` the page whose answer is on its way)
  const state = { env, slot, mark, say, deadlineAt, closed: false, closing: null, busy: Promise.resolve(),
    temp: null, live: null, dead: false, ready: false, pending: null, idle: null, watch: null,
    exited: null, exitInfo: null, exitResolve: null, judged: null, stderr: '', line: '', seq: 0, unit: null, groupDir: null, owned: false };
  const page = ask => {
    const run = state.busy.then(() => lanePage(state, ask ?? {}));
    state.busy = run.then(() => { }, () => { });
    return run;
  };
  const close = () => {
    state.closed = true;
    return state.closing ??= (async () => {
      clearTimeout(state.idle);
      const live = state.live;
      if (live) {
        try { live.kill('SIGKILL'); } catch { /* gone */ }
        await Promise.race([state.exited ?? Promise.resolve(), sleep(2_000)]);
      }
      clearInterval(state.watch);
      if (state.unit && state.owned) { try { await Promise.race([scopeDrained(state), sleep(5_000)]); } catch { /* said */ } }
      if (state.temp) { try { fs.rmSync(state.temp, { recursive: true, force: true }); } catch { /* gone */ } state.temp = null; }
      // (the record's terminal clear is close's own word, written directly: mark refuses once closing
      // has begun, and this clear is what it would have said)
      publishRecord(slot, { ...fields, unit: null, pending: null, temp: null, child: null });
      release();
    })();
  };
  return { page, close };
}
// The scope's own word on whether anything of the sidecar is left in it, waited for to the end.
const scopeDrained = async state => {
  const dir = path.join(sliceDir(), state.unit);
  for (let round = 0; scopePopulated(dir); round += 1) {
    if (round % 200 === 0) await userCtl(['kill', '--signal=SIGKILL', state.unit], 5_000);
    await sleep(25);
  }
};

// One page, through the stub seams or the live sidecar.
async function lanePage(state, ask) {
  const deadlineAt = Number.isFinite(ask.deadlineAt) ? ask.deadlineAt : state.deadlineAt;
  if (state.closed) return { ok: false, launched: false, stop: 'parse_timeout', reason: 'timeout', said: SAID.timeout };
  if (Date.now() + 250 > deadlineAt) return { ok: false, launched: false, stop: 'parse_timeout', reason: 'timeout', said: SAID.timeout };
  // (admission before anything is consulted: free VRAM below the floor refuses the page, and nothing
  // else on this machine is touched for it. The floor guards LOADING — round 3, ruling 2: the lane's
  // own memory is its own. The figure is read before a cold load and before each page only while the
  // sidecar is not yet warm; a warm sidecar's later pages of the same call are admitted (they take no
  // new memory), and an idle-released sidecar — ready false again — has its next call read again. So
  // the refusal fires only while the lane itself holds nothing, and the no_memory words, which say the
  // lane never takes another process's share, are never said about the lane's own share.)
  const free = state.ready ? null : vramFreeMiB(state.env);
  if (free !== null && free < NEMOTRON_LIMITS.vramFreeMiB) return { ok: false, launched: false, code: 'memory', reason: 'no_memory', said: SAID.no_memory };
  const t0 = Date.now();
  // (the page's own picture is drawn BEFORE anything is dispatched — the plumbing the stub and the
  // live sidecar both share: renderDocumentPage answers { png, width, height, missing?, tooLarge? },
  // never a Buffer, and a page that cannot be drawn refuses BEFORE the sidecar is cold-loaded, so a
  // failing render never spends the GPU for nothing. Verify round 2, MUST-FIX 3.)
  let picture = ask.bytes;
  if (ask.page != null) {
    let drawn;
    try { drawn = await renderDocumentPage(ask.bytes, { page: ask.page, maxSide: NEMOTRON_LIMITS.maxSide, timeoutMs: Math.max(2_000, Math.min(15_000, deadlineAt - Date.now())) }); }
    catch (error) { return { ok: false, launched: false, reason: 'decode', said: `The second table reader could not be given this page's picture (${`${error?.code ?? error?.message}`.slice(0, 160)}); ${SAID.decode}` }; }
    if (drawn?.missing) return { ok: false, launched: false, reason: 'decode', said: `The second table reader could not be given this page's picture (the document has ${drawn.totalPages ?? 'an unknown number of'} page${drawn.totalPages === 1 ? '' : 's'}; page ${ask.page} is not one of them); ${SAID.decode}` };
    if (drawn?.tooLarge) return { ok: false, launched: false, reason: 'decode', said: `The second table reader could not be given this page's picture (the page is too large to draw within ${NEMOTRON_LIMITS.maxSide} pixels a side); ${SAID.decode}` };
    const png = drawn?.png;
    if (!png || (png.byteLength ?? png.length ?? 0) === 0) return { ok: false, launched: false, reason: 'decode', said: `The second table reader could not be given this page's picture (nothing was drawn for page ${ask.page}); ${SAID.decode}` };
    picture = Buffer.from(png.buffer ?? png, png.byteOffset ?? 0, png.byteLength ?? png.length);
  }
  if (state.env.APC_NEMOTRON_STUB_DIR) return stubPage(state, path.resolve(state.env.APC_NEMOTRON_STUB_DIR), ask, picture, t0);
  return livePage(state, ask, picture, t0, deadlineAt);
}

// The stub: the stored sidecar output for the page, no python, no GPU. The stub replaces the
// GENERATION, never the plumbing: a PDF page's picture has already been drawn by the engine before
// this answers, and the log row says so (prepared, with the drawn bytes) — a stubbed row that passes
// without the picture being prepared is the M3 branch silently not running.
async function stubPage(state, stubDir, ask, picture, t0) {
  const log = state.env.APC_NEMOTRON_STUB_LOG;
  if (log) { try { fs.appendFileSync(log, `${JSON.stringify({ name: ask.name, event: 'consulted', ...(ask.page != null ? { prepared: true, pngBytes: picture.length } : {}) })}\n`); } catch { /* the reply stands */ } }
  if (state.env.APC_NEMOTRON_STUB_CRASH === '1') return { ok: false, launched: true, stop: 'parse_crashed', reason: 'stopped', said: SAID.stopped };
  let raw = null;
  try { raw = JSON.parse(fs.readFileSync(path.join(stubDir, `${ask.name}.json`), 'utf8')); } catch { /* no stored answer */ }
  if (raw === null) return { ok: false, launched: true, reason: 'decode', said: `The second table reader returned nothing for this page; ${SAID.decode}` };
  const result = laneResultOf(raw);
  const guard = nemotronGuard(result, { pageTextChars: ask.oursTextChars ?? 0 });
  if (!guard.keep) return { ok: false, launched: true, reason: guard.reason, said: guard.said };
  return { ok: true, launched: true, laneMs: Date.now() - t0, result };
}

// ---- the live sidecar: confined, proven, warm ----
const inScope = state => {
  if (!state.live?.pid || state.groupDir === null) return false;
  const own = /^0::(.*)$/mu.exec(readText(`/proc/${state.live.pid}/cgroup`) ?? '')?.[1];
  return typeof own === 'string' && path.join(CGROUP, own) === state.groupDir;
};
const confinementGap = state => {
  if (!state.owned || !inScope(state)) return 'it was not seen in its own scope';
  const bound = (readText(path.join(state.groupDir, 'memory.max')) ?? '').trim(), swap = (readText(path.join(state.groupDir, 'memory.swap.max')) ?? '').trim();
  if (!/^\d+$/u.test(bound) || Number(bound) > NEMOTRON_LIMITS.memBytes) return 'its memory limit is not in force';
  if (swap !== '0') return 'its swap is not shut off';
  return null;
};
const idleMsOf = env => { const staged = Number(env.APC_NEMOTRON_IDLE_MS); return Number.isFinite(staged) && staged > 0 ? staged : NEMOTRON_LIMITS.idleMs; };
const reasonOfRefusal = said => (typeof said?.reason === 'string' && NEMOTRON_REASONS.includes(said.reason) ? said.reason : 'decode');
const stoppedSaid = (state, code, signal) => `${SAID.stopped} (it ended: ${signal ?? (state.exitInfo?.error ? state.exitInfo.error.code ?? 'error' : `exit ${code ?? state.exitInfo?.code ?? 0}`)}${state.stderr.trim() ? `: ${state.stderr.trim().split('\n').at(-1).slice(0, 200)}` : ''})`;
// Whether an ended sidecar was stopped at its memory limit: the manager's word for ITS scope, asked
// once, bounded (the scan reader's judging).
async function judgedEnd(state) {
  if (state.judged !== null) return state.judged;
  const asking = (async () => {
    if (!state.unit || !state.owned) return null;
    const answer = await scopeEnd(state.unit, 5_000);
    if (answer.fields?.Result === 'oom-kill' && answer.fields.LoadState === 'loaded') return { answer: { ok: false, launched: true, reason: 'no_memory',
      // (NB5: an OOM kill of the SIDE CAR'S OWN SCOPE is the machine's memory, not the graphics memory
      // the floor protects — the words say which, so the note is not a wrong statement about the GPU)
      said: `The second table reader was stopped by its own memory limit here (about 6 GiB of the machine's memory, not the graphics memory another process may be holding); ${NOT_KEPT}` } };
    state.say({ why: 'nemotron_lookup', unit: state.unit, said: answer.said });
    return null;
  })().catch(() => null);
  return state.judged = asking;
}
// (the wrapper's own diagnostic, with or without the path it was run by: W5's unshare says '/usr/bin/unshare: ...')
const WRAPPER_SAID = /^(?:(?:\S*\/)?(?:systemd-run|unshare): |Failed to (?:start|create|connect|allocate))/u;
// Starts (or restarts) the sidecar and resolves once its model is loaded and its confinement PROVEN;
// not a byte of any page goes before that (F8). Resolves { live } or { error: the refusal answer }.
async function ensureSidecar(state, deadlineAt) {
  if (state.live && !state.dead && state.ready) return { live: state.live };
  await endSidecar(state);
  // (a close that landed during the await ends this attempt: nothing is restarted and no slot record
  // is re-published — the run-1 signature, closed)
  if (state.closed) return { error: { ok: false, launched: false, stop: 'parse_timeout', reason: 'timeout', said: SAID.timeout } };
  const linux = readerPlatform() === 'linux-x64-gnu';
  const unit = laneUnit();
  state.unit = unit;
  state.groupDir = linux ? path.join(sliceDir(), unit) : null;
  state.owned = false;
  state.judged = null;
  try { state.temp ??= fs.mkdtempSync(path.join(os.tmpdir(), 'apc-nemotron-')); }
  catch (error) { return { error: { ok: false, launched: false, reason: 'module_missing', said: `The second table reader's working folder could not be made here (${`${error?.code ?? error?.message}`.slice(0, 120)}); ${SAID.module_missing}` } }; }
  if (!state.mark({ unit: null, pending: linux ? unit : true, temp: state.temp, child: null })) {
    try { fs.rmSync(state.temp, { recursive: true, force: true }); } catch { /* gone */ }
    state.temp = null;
    return { error: { ok: false, launched: false, reason: 'module_missing', said: `The second table reader's recovery record could not be written here; ${SAID.module_missing}` } };
  }
  const root = nemotronComponentRoot(state.env);
  const python = path.join(root, 'venv', 'bin', 'python');
  const script = sidecarOf(state.env);
  // (round 6: the minimal environment (laneEnv), so no APC_*, PYTHON*, LD_* or other engine variable reaches the child; the
  //  lane's own are set below, and the PYTHON* among them carried as flags too, round 5)
  const childEnv = laneEnv(process.env, { sidecar: true });
  Object.assign(childEnv, { APC_NEMOTRON_WEIGHTS: path.join(root, 'weights'), APC_NEMOTRON_IDLE_MS: String(idleMsOf(state.env)),
    // (the component's own hub cache carries the one repo the model's code names by id — its vision
    // tower's class code, no weights of its own; the modules cache is this session's temp, so nothing
    // of a run is left in the user's caches)
    HF_HUB_CACHE: path.join(root, 'hub'), HF_MODULES_CACHE: path.join(state.temp, 'hf-modules'),
    // (nothing Python compiles is written into the component: unmanifested .pyc that the next run
    // would execute instead of the pinned bytes is never made — verify round 2, MUST-FIX 5. Round 4,
    // must-fix 1b: PYTHONDONTWRITEBYTECODE only stops WRITING — the pyc LOOKUP tree moves under the
    // session temp too, so a .pyc planted in a __pycache__ beside the pinned sources is never READ)
    HF_HUB_OFFLINE: '1', TRANSFORMERS_OFFLINE: '1', PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1',
    PYTHONPYCACHEPREFIX: path.join(state.temp, 'pycache'), TMPDIR: state.temp });
  let live = null;
  if (!fs.existsSync(script)) {
    state.exitInfo = null;
    return { error: { ok: false, launched: false, reason: 'model', said: `The second table reader is not installed in this engine (its sidecar script, ${path.basename(script)}, is not present); ${SAID.model}` } };
  }
  try {
    const [command, ...wrap] = nemotronConfinement(readerPlatform(), unit);
    live = state.live = spawn(command, [...wrap, python, ...PYTHON_ISOLATED, '-u', '-X', `pycache_prefix=${childEnv.PYTHONPYCACHEPREFIX}`, script],
      { env: childEnv, stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (error) {
    state.exitInfo = { error };
    return { error: { ok: false, launched: false, reason: 'module_missing', said: `The second table reader could not be started under its limits on this host (${`${error?.code ?? error?.message}`.slice(0, 120)}); ${SAID.module_missing}` } };
  }
  state.dead = false;
  state.ready = false;
  state.exitInfo = null;
  state.stderr = '';
  state.line = '';
  state.say({ why: 'nemotron_spawned', pid: live.pid, unit });
  if (live.pid && !state.mark({ ...(linux ? {} : { pending: null }), child: { pid: live.pid, born: null } })) {
    try { live.kill('SIGKILL'); } catch { /* gone */ }
    return { error: { ok: false, launched: false, reason: 'module_missing', said: `The second table reader's recovery record could not be written here; ${SAID.module_missing}` } };
  }
  const identity = startOf(live.pid).then(born => (state.exitInfo === null ? state.mark({ child: { pid: live.pid, born } }) : false), () => false);
  // (the scope is watched from the first instant; only a process SEEN in it makes the scope this
  // attempt's own — and its confinement is said, proven or not, as soon as it is known)
  clearInterval(state.watch);
  state.watch = setInterval(() => {
    if (state.live !== live || state.exitInfo !== null) { clearInterval(state.watch); return; }
    if (state.owned || !inScope(state)) return;
    state.owned = true;
    state.mark({ unit, pending: null });
    const gap = confinementGap(state);
    state.say(gap === null
      ? { why: 'nemotron_confinement', unit, pid: live.pid, said: `confinement proven: the sidecar is in its own scope (${unit}), its memory bound in force at ${NEMOTRON_LIMITS.memBytes} bytes and its swap at zero` }
      : { why: 'nemotron_confinement', unit, pid: live.pid, said: `confinement not proven (${gap}); the sidecar is stopped before any page is sent` });
  }, 15);
  state.watch.unref?.();
  live.stderr?.on('data', chunk => { state.stderr = `${state.stderr}${chunk}`.slice(-2_000); });
  const load = deferred();
  state.exited = new Promise(resolve => { state.exitResolve = resolve; });
  live.on('error', error => {
    if (state.live !== live || state.exitInfo !== null) return;
    state.exitInfo = { error };
    state.exitResolve?.();
    clearInterval(state.watch);
    if (!live.pid) {
      load.settle({ ok: false, launched: false, reason: 'module_missing', said: `The second table reader could not be started under its limits on this host (${error?.code ?? 'spawn failed'}); ${SAID.module_missing}` });
      return;
    }
    try { live.kill('SIGKILL'); } catch { /* gone */ }
    load.settle({ ok: false, launched: true, stop: 'parse_crashed', reason: 'stopped', said: `The second table reader stopped answering (its channel failed: ${error?.code ?? 'error'}); ${SAID.stopped}` });
  });
  live.on('exit', (code, signal) => {
    if (state.live !== live) return;
    state.exitInfo = { code, signal };
    // (round 4, must-fix 2: a dead sidecar is not a warm one — ready resets with dead, so the next
    // page's admission re-reads free VRAM before the cold replacement load is spawned. wasReady is
    // captured FIRST: the death classification below keeps the meaning it had at the moment the
    // child died, so a warm crash is not reclassified a start failure.)
    const wasReady = state.ready;
    state.dead = true;
    state.ready = false;
    clearInterval(state.watch);
    state.exitResolve?.();
    const pending = state.pending;
    state.pending = null;
    const wrapper = state.stderr.split('\n').map(line => line.trim()).filter(line => WRAPPER_SAID.test(line)).at(-1);
    const notStarted = live.pid != null && !wasReady && signal === null && code != null && code !== 0 && Boolean(wrapper);
    if (notStarted) {
      const answer = { ok: false, launched: false, reason: 'module_missing', said: `The second table reader could not be started under its limits on this host (${wrapper.slice(0, 160)}); ${SAID.module_missing}` };
      if (pending) { clearTimeout(pending.timer); pending.settle(answer); } else load.settle(answer);
      return;
    }
    // (the script itself could not be opened by the component's Python: the cause is CONFIRMED in this
    // line, and no retry changes it — the component is broken as installed, so the answer is the model
    // reason's own repair, never the stopped reason's "a retry may succeed")
    const scriptOpen = !wasReady && signal === null && code != null && code !== 0
      ? state.stderr.split('\n').map(line => line.trim()).map(line => /can't open file '([^']*)': \[Errno 2\]/u.exec(line)).find(Boolean)
      : null;
    if (scriptOpen) {
      const answer = { ok: false, launched: true, stop: 'parse_crashed', reason: 'model',
        said: `The second table reader's component is broken as installed (its Python cannot open its sidecar script, ${scriptOpen[1].slice(0, 160)}); that will not change on a retry; reinstall the optional component (apc models install nemotron) and read this page again; ${NOT_KEPT}` };
      if (pending) { clearTimeout(pending.timer); pending.settle(answer); } else load.settle(answer);
      return;
    }
    const crash = () => ({ ok: false, launched: true, stop: 'parse_crashed', reason: 'stopped', said: stoppedSaid(state, code, signal) });
    if (pending) {
      clearTimeout(pending.timer);
      void judgedEnd(state).then(answer => pending.settle(answer?.answer ?? crash()));
    } else if (!wasReady) {
      void judgedEnd(state).then(answer => load.settle(answer?.answer ?? crash()));
    }
  });
  const onLine = line => {
    let said = null;
    try { said = JSON.parse(line); } catch { return; }
    if (said?.type === 'ready' && !state.ready) {
      state.ready = true;
      load.settle({ live });
      return;
    }
    if (said?.type === 'result' && state.pending && said.id === state.pending.id) {
      const pending = state.pending;
      state.pending = null;
      clearTimeout(pending.timer);
      if (said.ok === true) pending.settle({ ok: true, launched: true, laneMs: Date.now() - pending.t0, result: laneResultOf(said.result) });
      else pending.settle({ ok: false, launched: true, reason: reasonOfRefusal(said), said: `The second table reader failed on this page (${`${said?.error ?? said?.code ?? 'no answer'}`.slice(0, 200)}); ${SAID[reasonOfRefusal(said)] ?? SAID.decode}` });
    }
  };
  live.stdout?.on('data', chunk => {
    state.line = `${state.line}${chunk}`;
    // (NB3, the verifier's own suggestion: a line that grows past the bound without ever ending is not a
    // reading of a page this engine will accept — the child is killed, the page (or the load) is answered
    // decode, and the host's own memory never grows with a chatty or compromised sidecar's output)
    if (state.line.length > NEMOTRON_LIMITS.lineBytes) {
      state.line = '';
      state.dead = true;
      // (round 4, must-fix 2: the same reset as the exit handler — a killed sidecar is not a warm
      // one, so the next page's admission re-reads free VRAM before the cold replacement load)
      state.ready = false;
      try { live.kill('SIGKILL'); } catch { /* gone */ }
      const flood = { ok: false, launched: true, stop: 'parse_crashed', reason: 'decode',
        said: `The second table reader's answer for this page did not hold together as a reading of the page (its channel overflowed the line bound); ${NOT_KEPT}` };
      if (state.pending) { const pending = state.pending; state.pending = null; clearTimeout(pending.timer); pending.settle(flood); }
      else load.settle(flood);
      return;
    }
    for (;;) {
      const at = state.line.indexOf('\n');
      if (at < 0) break;
      const line = state.line.slice(0, at);
      state.line = state.line.slice(at + 1);
      if (line.trim() !== '') onLine(line);
    }
  });
  // (the model load, bounded by the call's time; one that does not answer in it is stopped)
  const loadTimer = setTimeout(() => {
    if (state.ready || state.exitInfo !== null) return;
    state.dead = true; state.ready = false;
    load.settle({ ok: false, launched: true, stop: 'parse_timeout', reason: 'timeout', said: SAID.timeout });
    try { live.kill('SIGKILL'); } catch { /* gone */ }
  }, Math.max(0, deadlineAt - Date.now()));
  loadTimer.unref?.();
  const answer = await load.promise;
  clearTimeout(loadTimer);
  if (answer.ok === false) return { error: answer };
  // (F8: not a byte of a page goes to a sidecar whose confinement is not PROVEN — in its own scope
  // now, its memory bound in force at or under the ceiling, its swap at zero)
  const unproven = confinementGap(state);
  if (unproven !== null) {
    state.say({ why: 'nemotron_confinement', unit, said: `the sidecar was stopped: its confinement could not be proven (${unproven})` });
    await endSidecar(state);
    return { error: { ok: false, launched: true, reason: 'module_missing', said: `The second table reader could not be started under its limits on this host (${unproven}); ${SAID.module_missing}` } };
  }
  void identity;
  return { live };
}
async function endSidecar(state) {
  clearTimeout(state.idle);
  const live = state.live;
  if (live) {
    try { live.kill('SIGKILL'); } catch { /* gone */ }
    await Promise.race([state.exited ?? Promise.resolve(), sleep(2_000)]);
  }
  clearInterval(state.watch);
  state.live = null;
  state.dead = true;
  state.ready = false;
  state.pending = null;
}
// The live page: the sidecar ensured (warm where it can be), the page's picture written, one line asked
// and one answer awaited under the page's deadline (a stall is SIGKILLed from here and the GPU freed).
async function livePage(state, ask, picture, t0, deadlineAt) {
  // (the page's picture was drawn by the caller, before this cold-loads anything: the live path and
  // the stub path share that plumbing, and a page that could not be drawn never reaches here)
  const ensured = await ensureSidecar(state, deadlineAt);
  if (ensured.error) return ensured.error;
  state.seq += 1;
  const file = path.join(state.temp, `page-${state.seq}.png`);
  try { fs.writeFileSync(file, picture); } catch (error) { return { ok: false, launched: true, reason: 'decode', said: `The second table reader could not be given this page's picture (${error?.code ?? 'write failed'}); ${SAID.decode}` }; }
  const settled = deferred();
  const timer = setTimeout(() => {
    if (state.pending?.settle === settled.settle) state.pending = null;
    state.dead = true; state.ready = false;
    clearInterval(state.watch);
    settled.settle({ ok: false, launched: true, stop: 'parse_timeout', reason: 'timeout', said: SAID.timeout });
    try { state.live?.kill('SIGKILL'); } catch { /* gone */ }
  }, Math.max(0, deadlineAt - Date.now()));
  timer.unref?.();
  state.pending = { id: state.seq, t0, timer, settle: settled.settle };
  try { state.live.stdin.write(`${JSON.stringify({ type: 'page', id: state.seq, image: file })}\n`); }
  catch (error) {
    clearTimeout(timer);
    state.pending = null;
    return { ok: false, launched: true, stop: 'parse_crashed', reason: 'stopped', said: `The second table reader stopped answering (its channel failed: ${error?.code ?? 'closed'}); ${SAID.stopped}` };
  }
  const answer = await settled.promise;
  // (the child stays warm for the next page: it ends by its own idle when no page comes, and the GPU is
  // released then — this timer is the same release from this side)
  clearTimeout(state.idle);
  state.idle = setTimeout(() => { state.dead = true; state.ready = false; try { state.live?.kill('SIGKILL'); } catch { /* gone */ } }, idleMsOf(state.env));
  state.idle.unref?.();
  try { fs.unlinkSync(file); } catch { /* gone */ }
  if (answer.ok === true) {
    const guard = nemotronGuard(answer.result, { pageTextChars: ask.oursTextChars ?? 0 });
    if (!guard.keep) return { ok: false, launched: true, reason: guard.reason, said: guard.said };
  }
  return answer;
}
