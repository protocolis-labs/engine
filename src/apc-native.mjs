// NATIVE (Rust conversion step 1, 29 Nov 2026; plan: Project Support/.../engine-0105-2026-11-17/RUST-CONVERSION-PLAN.md):
// the engine's prebuilt Rust binary, shipped inside the npm package and checked against pinned hashes before it is run.
// A CHECK TOOL, never on a call's path (step 1b, 29 Nov 2026): on darwin-arm64 and linux-x64 the platform packet's
// bin.apc is the binary itself, covered like every package file by the verified tarball; this module checks an installed
// copy (`node src/apc-native.mjs check`). It asks the binary only its own flags, --apc-rs-version and --apc-rs-selfcheck:
// every other invocation of the binary is handed over to src/apc.mjs.
//
// The package carries, under vendor/bin/:
//   apc-rs.json                one manifest (schema apc-native.v1) pinning, per platform, the binary's path, that it is
//                              a regular file, its bytes, its sha256, its mode, its target triple and its build id
//   <platform dir>/apc-rs      the binary itself (darwin-arm64/, linux-x64/)
// The platform is the engine's own (readerPlatform: darwin-arm64, linux-x64-gnu, linux-x64-musl, ...), the same name the
// model sets use. A platform the manifest does not name has no binary and says so; a binary whose bytes are not the
// pinned ones is never run.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { readerPlatform } from './apc-document-pins.mjs';

const PACKAGE_ROOT = path.resolve(import.meta.dirname, '..');
export const NATIVE_DIR = path.join(PACKAGE_ROOT, 'vendor', 'bin');
const MANIFEST = 'apc-rs.json', CHUNK = 1 << 20, MAX_MANIFEST = 65_536;
const READ_FLAGS = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;
const said = error => `${error?.code ?? error?.message ?? error}`.slice(0, 200);
const fault = (code, message) => Object.assign(new Error(message), { code });

export const nativePlatform = () => readerPlatform();

// ---- the manifest ----

const pathParts = value => (typeof value === 'string' && !/[\\\0]/u.test(value) ? value.split('/') : [null]);
const normalPath = value => { const parts = pathParts(value); return parts.length > 0 && parts.every(part => part && part !== '.' && part !== '..'); };
// { binary, version, release, toolchain, platforms: Map(platform -> pin) }; throws native_manifest_missing | _invalid.
export function readNativeManifest({ dir = NATIVE_DIR } = {}) {
  let text;
  try {
    const seen = fs.lstatSync(path.join(dir, MANIFEST));
    if (!seen.isFile() || seen.size > MAX_MANIFEST) throw fault('native_manifest_invalid', `vendor/bin/${MANIFEST} is not a small regular file`);
    text = fs.readFileSync(path.join(dir, MANIFEST), 'utf8');
  } catch (error) {
    if (error?.code === 'native_manifest_invalid') throw error;
    throw fault('native_manifest_missing', `this engine ships no native binary manifest (vendor/bin/${MANIFEST}: ${said(error)})`);
  }
  let doc;
  try { doc = JSON.parse(text); } catch { throw fault('native_manifest_invalid', `vendor/bin/${MANIFEST} is not JSON`); }
  if (doc?.schema !== 'apc-native.v1' || typeof doc.binary !== 'string' || !/^[a-z][a-z0-9-]{0,40}$/u.test(doc.binary) || !doc.platforms || typeof doc.platforms !== 'object')
    throw fault('native_manifest_invalid', `vendor/bin/${MANIFEST} is not an apc-native.v1 manifest`);
  const platforms = new Map();
  for (const [platform, pin] of Object.entries(doc.platforms)) {
    const mode = /^0[0-7]{3}$/u.test(`${pin?.mode}`) ? Number.parseInt(pin.mode, 8) : null;
    if (!normalPath(pin?.path) || pin.type !== 'file' || !Number.isSafeInteger(pin.bytes) || pin.bytes <= 0 || !/^[0-9a-f]{64}$/u.test(`${pin.sha256}`)
      || mode === null || (mode & 0o100) === 0 || (mode & 0o022) !== 0 || typeof pin.target !== 'string' || typeof pin.build !== 'string')
      throw fault('native_manifest_invalid', `vendor/bin/${MANIFEST} pins an entry this engine does not accept: ${`${platform}`.slice(0, 60)}`);
    platforms.set(platform, { platform, path: pin.path, bytes: pin.bytes, sha256: pin.sha256, mode, target: pin.target, build: pin.build });
  }
  return { binary: doc.binary, version: `${doc.version}`, release: `${doc.release}`, toolchain: `${doc.toolchain}`, platforms };
}

// ---- verification ----

// null when the file at `full` is the pinned one; else what it is instead. Read through ONE descriptor that follows no
// link (the binary itself must not be a link), at most the pinned bytes and one more. The mode is the installer's, not
// the pin's: npm keeps the executable bits and applies the user's umask (Ubuntu's 002 gives 0775, measured on W5 29 Nov),
// so it must be executable by its owner and writable by no one outside the owner and the file's group.
async function binaryFault(full, pin) {
  const { handle, why } = await openVerified(full, pin);
  await handle?.close().catch(() => {});
  return why;
}
// The same check, keeping the descriptor it hashed through: { handle, why: null } when the file is the pinned one (the
// caller closes the handle), else { handle: null, why }.
async function openVerified(full, pin) {
  let handle = null, keep = false;
  try {
    handle = await fs.promises.open(full, READ_FLAGS);
    const why = await descriptorFault(handle, pin);
    keep = why === null;
    return keep ? { handle, why } : { handle: null, why };
  } catch (error) {
    return { handle: null, why: error?.code === 'ENOENT' ? 'missing' : error?.code === 'ELOOP' ? 'is a symbolic link' : `cannot be read (${said(error)})` };
  } finally { if (!keep) await handle?.close().catch(() => {}); }
}
async function descriptorFault(handle, pin) {
  const seen = await handle.stat();
  if (!seen.isFile()) return 'is not a regular file';
  if (seen.size !== pin.bytes) return `is ${seen.size} bytes, not the pinned ${pin.bytes}`;
  if ((seen.mode & 0o100) === 0) return `has mode ${(seen.mode & 0o777).toString(8)}: its owner cannot run it`;
  if ((seen.mode & 0o002) !== 0) return `has mode ${(seen.mode & 0o777).toString(8)}: anyone can change it`;
  const hash = createHash('sha256'), room = Buffer.allocUnsafe(Math.min(CHUNK, pin.bytes + 1));
  let got = 0;
  for (;;) {
    const { bytesRead } = await handle['read'](room, 0, room.length, got);
    if (bytesRead === 0) break;
    got += bytesRead;
    if (got > pin.bytes) return 'is longer than its pin';
    hash.update(room.subarray(0, bytesRead));
  }
  if (got !== pin.bytes) return 'is shorter than its pin';
  return hash.digest('hex') === pin.sha256 ? null : 'does not have the pinned sha256';
}
// What was verified, by file identity: a later look in the same process rehashes only when the file changed.
const verified = new Map();
const identityOf = seen => `${seen.dev}:${seen.ino}:${seen.size}:${seen.mtimeNs}:${seen.ctimeNs}:${seen.mode}`;
function identityAt(full) { try { return identityOf(fs.lstatSync(full, { bigint: true })); } catch { return null; } }

// { binary, platform, state: 'ready' | 'missing' | 'damaged' | 'unsupported', path, pin, why }. Never throws.
export async function resolveNative({ dir = NATIVE_DIR, platform = nativePlatform(), rehash = false } = {}) {
  let manifest;
  try { manifest = readNativeManifest({ dir }); }
  catch (error) { return { binary: 'apc-rs', platform, state: error.code === 'native_manifest_missing' ? 'missing' : 'damaged', path: null, pin: null, why: error.message }; }
  const row = { binary: manifest.binary, platform };
  const pin = manifest.platforms.get(platform) ?? null;
  if (pin === null) return { ...row, state: 'unsupported', path: null, pin: null, why: `this release ships no ${manifest.binary} binary for ${platform} (it ships ${[...manifest.platforms.keys()].join(', ') || 'none'})` };
  const full = path.join(dir, ...pin.path.split('/')), key = `${full}|${pin.sha256}`, before = identityAt(full);
  if (!rehash && before !== null && verified.get(key) === before) return { ...row, state: 'ready', path: full, pin, why: null };
  verified.delete(key);
  const why = await binaryFault(full, pin);
  if (why === 'missing') return { ...row, state: 'missing', path: null, pin, why: `the ${manifest.binary} binary for ${platform} is missing from this engine (vendor/bin/${pin.path})` };
  if (why !== null) return { ...row, state: 'damaged', path: null, pin, why: `the ${manifest.binary} binary for ${platform} (vendor/bin/${pin.path}) ${why}; it is not run` };
  // (remembered only when the file did not change while it was hashed)
  const after = identityAt(full);
  if (after !== null && after === before) verified.set(key, after);
  return { ...row, state: 'ready', path: full, pin, why: null };
}

// The verified binary's path, or an Error with code native_unsupported | native_missing | native_damaged and one
// sentence saying why.
export async function nativeBinary(options = {}) {
  const found = await resolveNative(options);
  if (found.state === 'ready') return found;
  throw fault(`native_${found.state}`, found.why);
}

// Runs the verified binary with `args`: { status, signal, stdout, stderr, error }. Throws as nativeBinary does.
// On Linux what runs is the very file that was hashed: it is hashed again through one descriptor, and executed through
// that descriptor (/proc/<this pid>/fd/<fd>), so a file put in its place after the check is never the one run. (Elsewhere
// it runs by path after the check: no such descriptor path exists.)
export async function runNative(args, { timeout = 10_000, env = process.env, ...options } = {}) {
  const found = await nativeBinary(options);
  const run = file => spawnSync(file, args, { argv0: found.path, encoding: 'utf8', timeout, env, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 20 });
  let ran;
  if (process.platform === 'linux') {
    const { handle, why } = await openVerified(found.path, found.pin);
    if (handle === null) throw fault('native_damaged', `the ${found.binary} binary for ${found.platform} (vendor/bin/${found.pin.path}) ${why}; it is not run`);
    try { ran = run(`/proc/${process.pid}/fd/${handle.fd}`); } finally { await handle.close().catch(() => {}); }
  } else ran = run(found.path);
  return { status: ran.status, signal: ran.signal, stdout: ran.stdout ?? '', stderr: ran.stderr ?? '', error: ran.error ? said(ran.error) : null };
}

// The whole check: resolved and verified, `--apc-rs-version` and `--apc-rs-selfcheck` answer, and what the binary says of itself is what
// the manifest pins (version, target, build id). { ok, platform, state, path, sha256, version, selfcheck, why }.
export async function checkNative(options = {}) {
  const found = await resolveNative(options);
  const base = { ok: false, binary: found.binary, platform: found.platform, state: found.state, path: found.path, sha256: found.pin?.sha256 ?? null };
  if (found.state !== 'ready') return { ...base, why: found.why };
  const { version: pinnedVersion } = readNativeManifest(options);
  const version = await runNative(['--apc-rs-version'], options), check = await runNative(['--apc-rs-selfcheck'], options);
  if (version.status !== 0 || check.status !== 0) return { ...base, why: `the binary did not answer (--apc-rs-version: ${version.status ?? version.signal ?? version.error}, --apc-rs-selfcheck: ${check.status ?? check.signal ?? check.error})` };
  let selfcheck = null;
  try { selfcheck = JSON.parse(check.stdout); } catch { return { ...base, version: version.stdout.trim(), why: 'selfcheck did not print JSON' }; }
  const wrong = [
    version.stdout.trim() !== `${found.binary} ${pinnedVersion}` && `--apc-rs-version says ${JSON.stringify(version.stdout.trim().slice(0, 80))}`,
    selfcheck?.ok !== true && 'selfcheck is not ok',
    selfcheck?.version !== pinnedVersion && `selfcheck version ${selfcheck?.version}`,
    selfcheck?.target !== found.pin.target && `target ${selfcheck?.target}, not the pinned ${found.pin.target}`,
    selfcheck?.build !== found.pin.build && `build ${selfcheck?.build}, not the pinned ${found.pin.build}`,
  ].filter(Boolean);
  return { ...base, ok: wrong.length === 0, version: version.stdout.trim(), selfcheck, ...(wrong.length ? { why: wrong.join('; ') } : {}) };
}

// ---- node src/apc-native.mjs check [--json] (the installed-package smoke) ----

async function main(argv) {
  if (argv[0] !== 'check' || argv.length > 2 || (argv.length === 2 && argv[1] !== '--json')) { process.stderr.write('usage: node src/apc-native.mjs check [--json]\n'); return 2; }
  const report = await checkNative();
  if (argv[1] === '--json') process.stdout.write(`${JSON.stringify(report)}\n`);
  else process.stdout.write(`${report.binary} ${report.platform}: ${report.ok ? `ok (${report.version}, ${report.selfcheck.target}, build ${report.selfcheck.build})` : `${report.state}: ${report.why}`}\n`);
  return report.ok ? 0 : 1;
}
const invoked = (() => { try { return process.argv[1] && pathToFileURL(fs.realpathSync(process.argv[1])).href === pathToFileURL(fs.realpathSync(import.meta.filename)).href; } catch { return false; } })();
if (invoked) process.exitCode = await main(process.argv.slice(2));
