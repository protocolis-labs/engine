// Where the Firefox launch finds Camoufox, and how camoufox-js is told. Loaded by
// the Firefox kernel the first time it needs Camoufox; it never imports
// camoufox-js, setup, a downloader or a ZIP parser itself.
import nodeFs from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import manifest from './apc-release-manifest.mjs';
import { camoufoxDir, previousCamoufoxDir } from './apc-paths.mjs';
import { camoufoxVersion, installedGeoip, installedReceiptMatches } from './apc-install-receipt.mjs';

/** macOS: while the configured directory holds no valid install, the previous
 * (Caches) directory is used in place when its install is valid by its receipt,
 * or, holding no receipt at all (camoufox-js fetched it), when its version.json
 * is the pinned Camoufox version. Anything else there is ignored. Nothing is moved. */
export function camoufoxDirInUse(d, previous) {
  if (previous === null || installedReceiptMatches(d)) return d.paths.camoufoxDir;
  const old = { ...d, paths: { ...d.paths, camoufoxDir: previous } };
  if (installedReceiptMatches(old)) return previous;
  const receiptless = !d.fs.existsSync(d.join(previous, 'digest-receipt.json'));
  return receiptless && camoufoxVersion(old) === d.manifest.camoufox.version ? previous : d.paths.camoufoxDir;
}

/**
 * Read-only: { dir, geoip, tell }. `dir` is the directory in use, `geoip` what
 * its receipt records (installedGeoip), and `tell` the CAMOUFOX_INSTALL_DIR
 * camoufox-js must be given, or null where its own default already is `dir`
 * (Linux, Windows, a Caches install used in place) or an override is set.
 */
export function camoufoxLaunchState({ env = process.env, platform = process.platform, arch = process.arch,
  home = homedir, fs = nodeFs, manifest: pin = manifest } = {}) {
  const join = (platform === 'win32' ? path.win32 : path.posix).join;
  const configured = camoufoxDir({ env, platform, home });
  const previous = previousCamoufoxDir({ directory: configured, platform, env, home });
  const d = { env, platform, arch, fs, join, manifest: pin, paths: { camoufoxDir: configured } };
  const dir = camoufoxDirInUse(d, previous);
  return { dir, geoip: installedGeoip({ ...d, paths: { camoufoxDir: dir } }),
    tell: previous !== null && dir !== previous ? dir : null };
}

/**
 * Run before camoufox-js is first imported. camoufox-js 0.12.0 reads
 * CAMOUFOX_INSTALL_DIR once, at import (dist/pkgman.js INSTALL_DIR; the GeoIP
 * file of dist/locale.js is built from it), and otherwise uses its own default,
 * which on macOS is Caches. So `tell` is put in `env` (process.env at launch).
 * An override is never rewritten. Returns the state.
 */
export function prepareCamoufoxLaunch(options = {}) {
  const env = options.env ?? process.env;
  const state = camoufoxLaunchState({ ...options, env });
  if (state.tell !== null) env.CAMOUFOX_INSTALL_DIR = state.tell;
  return state;
}
