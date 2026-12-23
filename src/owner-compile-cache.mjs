// COLDSTART (0.10.3): the session owner keeps V8's compiled code of the engine's own modules between starts.
//
// Every owner start compiled the same ~450 modules (about 10 MB of source) before it could launch its browser:
// 0.57-0.61 s of module loading on a fast Mac. Node's compile cache keeps the compiled code on disk, keyed by each
// file's path and checked against its content before use, so a changed file is compiled again; measured on the
// same graph, 0.57-0.61 s -> 0.41-0.45 s from the second start on.
//
// The cache is the engine's own (in its state folder, src/engine-home.mjs) and private: created 0700, and not
// used at all when that directory is not this user's or is open to anyone else, so nothing another account wrote
// is ever loaded as code. Any failure leaves the owner compiling as before.
import module from 'node:module';
import { lstatSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';

export const OWNER_COMPILE_CACHE_DIRECTORY = path.join(engineHome(), 'node-compile-cache');

/** 'enabled' | 'refused' (the directory is not private to this user) | 'failed' | 'unavailable' (no such Node API). */
export function enableOwnerCompileCache(directory = OWNER_COMPILE_CACHE_DIRECTORY) {
  if (typeof module.enableCompileCache !== 'function') return 'unavailable';
  try {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const found = lstatSync(directory);
    const ownUser = typeof process.getuid !== 'function' || found.uid === process.getuid();
    const privateMode = process.platform === 'win32' || (found.mode & 0o077) === 0;
    if (!found.isDirectory() || !ownUser || !privateMode) return 'refused';
    const { status } = module.enableCompileCache(directory);
    const { ENABLED, ALREADY_ENABLED } = module.constants.compileCacheStatus;
    return status === ENABLED || status === ALREADY_ENABLED ? 'enabled' : 'failed';
  } catch {
    return 'failed';
  }
}
