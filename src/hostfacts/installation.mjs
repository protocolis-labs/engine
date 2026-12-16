// Read-only installation gate. Setup owns this directory: create it only when
// publishing a receipt, and remove it after removing the last receipt.
import * as fs from 'node:fs';
import path from 'node:path';
import { hostfactsDir } from './paths.mjs';

export const INSTALLATION_MARKER = 'apc-hostfacts-v1';
export function installationDirectory(options = {}) {
  const p = options.platform === 'win32' ? path.win32 : path;
  return p.join(hostfactsDir(options), '.installed');
}
export function installationReceiptPath(host, options = {}) {
  if (!['claude-code', 'codex', 'opencode', 'hermes'].includes(host)) throw Error('Unknown host');
  const p = options.platform === 'win32' ? path.win32 : path;
  return p.join(installationDirectory(options), `${host}.json`);
}

// One directory stat per filesystem/directory per process, including negatives.
// A running client does not acquire installation authority midway through a call.
const probes = new WeakMap();
export function hostfactsInstalled(options = {}) {
  const fsApi = options.fsApi ?? fs, directory = installationDirectory(options);
  let cache = probes.get(fsApi);
  if (!cache) probes.set(fsApi, cache = new Map());
  if (!cache.has(directory)) {
    let installed = false;
    try {
      installed = fsApi.statSync(directory).isDirectory()
        && ['claude-code', 'codex', 'opencode', 'hermes'].some(host => readInstallationReceipt(host, options));
    } catch {}
    cache.set(directory, installed);
  }
  return cache.get(directory);
}

// Writers recheck their own receipt for every event; uninstall takes effect even
// in long-lived plugin processes. Never inspect facts to infer installation.
export function readInstallationReceipt(host, options = {}) {
  const fsApi = options.fsApi ?? fs;
  try {
    const file = installationReceiptPath(host, options), stat = fsApi.lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 4096) return null;
    const value = JSON.parse(fsApi.readFileSync(file, 'utf8'));
    const p = options.platform === 'win32' ? path.win32 : path;
    return value && Object.keys(value).length === 2 && value.marker === INSTALLATION_MARKER
      && typeof value.configPath === 'string' && p.isAbsolute(value.configPath) ? value : null;
  } catch { return null; }
}
