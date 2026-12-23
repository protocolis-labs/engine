// Bring what 1.0.18 and older saved inside the package over to the per-user folder (src/engine-home.mjs).
//
// npm moves the old package aside (a hidden sibling, .engine-XXXXXXXX), unpacks the new one, runs its install script, and
// only then deletes the old one. The install script is therefore the last moment those files exist. They are copied, never
// moved: if npm goes back to the old version, that version still has them. What the new place already has always wins.
import { constants, cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync } from 'node:fs';
import path from 'node:path';
import { ENGINE_PACKAGE_ROOT, engineHome, keepsWorkInside } from './engine-home.mjs';

// What a person would miss. Models and browsers are downloaded again; logs of ended sessions stay behind.
const KEPT = Object.freeze(['chrome-profile', 'warm-session-state', 'labels', 'identity-kernel', 'site-map', 'site-memory',
  'capability-store', 'wall-profile-store', 'signed-in-sites.json', 'signed-in-sites.open']);
// Chrome's own caches inside a profile: it makes them again.
const CACHES = new Set(['component_crx_cache', 'Code Cache', 'GPUCache', 'GraphiteDawnCache', 'DawnGraphiteCache', 'DawnWebGPUCache', 'ShaderCache', 'GrShaderCache', 'Cache']);
const directory = file => { try { return lstatSync(file).isDirectory(); } catch { return false; } };
const nameOf = root => { try { return JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')).name; } catch { return null; } };

/** The older copies npm has set aside beside this package that hold saved data, newest first. */
export function setAsidePackages(packageRoot = ENGINE_PACKAGE_ROOT) {
  const parent = path.dirname(packageRoot), base = path.basename(packageRoot), name = nameOf(packageRoot);
  if (name === null) return [];
  let names = []; try { names = readdirSync(parent); } catch { return []; }
  return names.filter(entry => entry.startsWith(`.${base}-`)).map(entry => path.join(parent, entry))
    .filter(root => directory(root) && nameOf(root) === name && directory(path.join(root, 'work')))
    .sort((a, b) => lstatSync(path.join(b, 'work')).mtimeMs - lstatSync(path.join(a, 'work')).mtimeMs);
}

/** Copies what is missing. {copied, kept, failed}: names only. Never throws. */
export function rescueSavedData({ packageRoot = ENGINE_PACKAGE_ROOT, target = null, env = process.env } = {}) {
  const report = { copied: [], kept: [], failed: [] };
  try {
    if (keepsWorkInside({ packageRoot })) return report;
    const home = target ?? engineHome({ packageRoot, env });
    for (const old of setAsidePackages(packageRoot)) {
      const work = path.join(old, 'work');
      for (const name of KEPT) {
        const from = path.join(work, name), to = path.join(home, name);
        let found; try { found = lstatSync(from); } catch { continue; }
        if (!found.isDirectory() && !found.isFile()) continue;
        if (existsSync(to)) { report.kept.push(name); continue; }
        const part = `${to}.arriving-${process.pid}`;
        try {
          mkdirSync(home, { recursive: true, mode: 0o700 });
          // Links and sockets are left out: a profile's own are the lock of the browser that had it open.
          cpSync(from, part, { recursive: true, preserveTimestamps: true, mode: constants.COPYFILE_FICLONE, errorOnExist: true, force: false,
            filter: source => { const entry = lstatSync(source); return (entry.isDirectory() || entry.isFile()) && !(entry.isDirectory() && CACHES.has(path.basename(source))); } });
          renameSync(part, to);
          report.copied.push(name);
        } catch { report.failed.push(name); try { rmSync(part, { recursive: true, force: true }); } catch { /* left for the person */ } }
      }
    }
  } catch { report.failed.push('saved data'); }
  return report;
}
