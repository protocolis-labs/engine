// DOCREAD0108 (tier 3) / MODELS0108: the scan model's installer, kept as the alias it was. The scan model is one SET of the
// engine's model bundle now (apc models install puts every set in the engine's store, offline); this file keeps its own
// flags for a model that is to live in a folder NAMED for it:
//
//   node src/apc-document-scan-install.mjs --from <a folder holding ocria-nano/> [--root <folder>]
//
//   --root, else APC_SCAN_MODEL_ROOT: the files are checked against this release's pins in a staging folder beside the
//     target and published there in one rename (the scan reader uses that folder while the variable names it);
//   neither: the folder is installed as the scan set of the engine's store, as `apc models install` would.
// Nothing is fetched (the retired --pull is refused): the engine never downloads or repairs a model.
import { randomBytes } from 'node:crypto';
import { constants, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCAN_MODEL_MANIFESTS, readerPlatform } from './apc-document-pins.mjs';
import { verifyModelInstall } from './apc-document-scan.mjs';
import { installSets, sourceMembership } from './apc-models.mjs';

const said = state => (state.why === 'missing' ? `${state.what === 'package' ? 'the model folder' : state.what} is missing`
  : state.why === 'hash_mismatch' ? `the hash of ${state.what} does not match this release's`
    : state.why === 'unlisted_file' ? `${state.what} is not one of the model's files` : `${state.why}`);

// Resolves { ok: true, root, files } or { ok: false, error }. Nothing is left in place unless every file checked out.
export async function installScanModel({ from = null, root = process.env.APC_SCAN_MODEL_ROOT || null, platform = readerPlatform() } = {}) {
  const manifest = SCAN_MODEL_MANIFESTS[platform];
  if (!manifest) return { ok: false, error: `this release has no scan reader for ${platform}` };
  if (!from) return { ok: false, error: 'give --from <a folder holding ocria-nano/>' };
  const name = manifest.package;
  if (!root) {
    // No folder named: the engine's own store, as one set of the bundle.
    const holds = existsSync(path.join(from, name)) ? from : path.basename(path.resolve(from)) === name ? path.dirname(path.resolve(from)) : null;
    if (holds === null) return { ok: false, error: `${from} holds no ${name}/ model` };
    const report = await installSets({ from: holds, flat: true, sets: ['scan'] });
    const row = report.sets[0];
    if (!report.ok || !row?.generation) return { ok: false, error: `the model was not installed: ${row?.error ?? row?.why ?? report.error ?? 'the scan set is not complete'}` };
    // (`root`: where the checked files are, a path as with --root: the selected generation's folder in the store. A
    // publication the file system did not confirm as durable is said with it, never hidden behind a plain success.)
    return { ok: true, root: row.dir, files: Object.keys(manifest.files).length, ...(row.unconfirmed ? { unconfirmed: row.why } : {}) };
  }
  mkdirSync(root, { recursive: true });
  // Beside the target, so the move into place is a rename on one file system.
  const staging = mkdtempSync(path.join(root, '.staging-'));
  const drop = () => { try { rmSync(staging, { recursive: true, force: true }); } catch { /* gone */ } };
  try {
    const source = existsSync(path.join(from, name)) ? path.join(from, name) : from;
    if (!existsSync(path.join(source, 'manifest.json'))) return { ok: false, error: `${from} holds no ${name}/ model` };
    // (The source is taken only as it is: exactly the pinned files, each a regular file of its own; no link is followed
    // and nothing else in it is copied or ignored. Its bytes are checked below, in the staging folder.)
    const wanted = new Set(Object.keys(manifest.files));
    const fault = sourceMembership(source, wanted);
    if (fault !== null) return { ok: false, error: `the model was not installed: ${fault}` };
    for (const rel of wanted) {
      const to = path.join(staging, name, rel);
      mkdirSync(path.dirname(to), { recursive: true });
      copyFileSync(path.join(source, rel), to, constants.COPYFILE_EXCL);
    }
    const checked = await verifyModelInstall(staging, manifest);
    if (!checked.ok) return { ok: false, error: `the model was not installed: ${said(checked)}` };
    // Into place, without ever taking the working install away first. The checked files become one more GENERATION
    // under the root (never changed again), and the package's name is a link to a generation: publishing is ONE rename
    // of a fresh link onto that name. If it fails, the name still points where it did, and the new generation is removed.
    const target = path.join(root, name), tag = randomBytes(6).toString('hex');
    const generations = path.join(root, '.generations'), generation = path.join(generations, `${name}-${tag}`), fresh = path.join(root, `.${name}.next-${tag}`);
    const before = (() => { try { return lstatSync(target); } catch { return null; } })();
    mkdirSync(generations, { recursive: true });
    renameSync(path.join(staging, name), generation);
    let legacy = null;
    try {
      symlinkSync(path.join('.generations', path.basename(generation)), fresh);
      // (An install made by hand, or by an earlier release, is a real folder under the name: it is set aside as a
      // generation of its own first, and put back if the publish fails.)
      if (before && !before.isSymbolicLink()) { legacy = path.join(generations, `${name}-earlier-${tag}`); renameSync(target, legacy); }
      renameSync(fresh, target);
    } catch (error) {
      if (legacy && !existsSync(target)) { try { renameSync(legacy, target); } catch { /* said below */ } }
      for (const left of [fresh, generation]) { try { rmSync(left, { recursive: true, force: true }); } catch { /* gone */ } }
      return { ok: false, error: `the model was checked but could not be put in place (${`${error?.code ?? error?.message ?? error}`.slice(0, 120)}); the install that was there is unchanged` };
    }
    // (What the name pointed at before is NOT removed: it may be a folder someone placed or shares. Old generations stay
    // until a collector that knows who owns them exists.)
    // An install that an earlier release left unfinished marked the root; the model now in place was checked whole, so that
    // mark no longer says anything true and would only keep the reader from using it.
    try { rmSync(path.join(root, `.${name}.partial`), { force: true }); } catch { /* the check below says so */ }
    const placed = await verifyModelInstall(root, manifest);
    if (!placed.ok) return { ok: false, error: `the model was moved into place but does not check out there: ${said(placed)}` };
    return { ok: true, root, files: Object.keys(manifest.files).length };
  } finally { drop(); }
}

// (Run as a program, through any path to this file: a link to it, or a folder reached through one, such as macOS's
// /var -> /private/var or an npm bin link. Both sides resolved, as apc-private-transfer-client.mjs does.)
const runAsProgram = () => {
  if (!process.argv[1]) return false;
  try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; }
};
if (runAsProgram()) {
  const args = process.argv.slice(2), value = flag => { const at = args.indexOf(flag); return at >= 0 ? args[at + 1] : null; };
  if (args.includes('--pull')) {
    console.error('--pull is retired: this release installs its models offline. usage: --from <a folder holding ocria-nano/> [--root <folder>], or: apc models install');
    process.exitCode = 2;
  } else {
    const result = await installScanModel({ from: value('--from'), ...(value('--root') ? { root: value('--root') } : {}) });
    if (result.ok) {
      console.log(`scan model installed: ${result.files} files checked, at ${result.root}`);
      if (result.unconfirmed) console.error(`warning: ${result.unconfirmed}`);
    }
    else { console.error(result.error); process.exitCode = 1; }
  }
}
