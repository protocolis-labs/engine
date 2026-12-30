// Per-user desktop entry management for `apc desktop`.
// Entries are deliberately owned by a marker and never replace another launcher.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const MENU_MARKER = 'X-Protocolis-Managed=true';
const MENU_STATE = 'desktop-menu.json';
const ICON_NAME = 'protocolis.png';
const PACKAGE_ROOT = path.resolve(import.meta.dirname, '..');

function homeOf(home) { return home ?? process.env.HOME ?? os.homedir(); }

export function desktopMenuPaths({ platform = process.platform, home, env = process.env } = {}) {
  const root = homeOf(home);
  if (platform === 'win32') {
    const appData = env.APPDATA ?? path.join(root, 'AppData', 'Roaming');
    const entry = path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Protocolis.lnk');
    const state = path.join(root, 'AppData', 'Roaming', 'Protocolis');
    return { platform, entry, marker: `${entry}.protocolis-managed`, icon: null, state: path.join(state, MENU_STATE), bootstrap: path.join(state, 'protocolis-launcher.mjs'), helper: path.join(state, 'protocolis-update-helper.mjs'), config: path.join(state, 'protocolis-launcher.json') };
  }
  if (platform === 'darwin') {
    const state = path.join(root, 'Library', 'Application Support', 'Protocolis');
    return { platform, entry: path.join(root, 'Applications', 'Protocolis (APC Engine).app'), marker: path.join(root, 'Applications', 'Protocolis (APC Engine).app', 'Contents', 'Info.plist'), icon: null, state: path.join(state, MENU_STATE), bootstrap: path.join(state, 'protocolis-launcher.mjs'), helper: path.join(state, 'protocolis-update-helper.mjs'), config: path.join(state, 'protocolis-launcher.json') };
  }
  const state = path.join(root, '.config', 'apc');
  const data = env.XDG_DATA_HOME ?? path.join(root, '.local', 'share');
  return { platform: 'linux', entry: path.join(data, 'applications', 'protocolis.desktop'), marker: null, icon: path.join(data, 'icons', ICON_NAME), state: path.join(state, MENU_STATE), bootstrap: path.join(state, 'protocolis-launcher.mjs'), helper: path.join(state, 'protocolis-update-helper.mjs'), config: path.join(state, 'protocolis-launcher.json') };
}

function managed(text) { return typeof text === 'string' && text.includes(MENU_MARKER); }
function safeRead(file, fs = {}) {
  try { return (fs.readFileSync ?? readFileSync)(file, 'utf8'); } catch { return null; }
}
function safeBytes(file, fs = {}) {
  try { return Buffer.from((fs.readFileSync ?? readFileSync)(file)); } catch { return null; }
}
function digest(file, fs = {}) { const bytes = safeBytes(file, fs); return bytes ? createHash('sha256').update(bytes).digest('hex') : null; }
function shellQuote(value) { return `"${String(value).replaceAll('\\', '\\\\').replaceAll('%', '%%').replaceAll('$', '\\$').replaceAll('`', '\\`').replaceAll('"', '\\"')}"`; }
function scriptQuote(value) { return `'${String(value).replaceAll("'", "'\\''")}'`; }

export function desktopLaunch({ packageRoot = PACKAGE_ROOT, platform = process.platform, nodePath = process.execPath } = {}) {
  // The package directory itself is stable across global npm updates. Never route through a versioned bin link;
  // Windows Node cannot execute a .cmd file, and a menu's PATH is not the install's PATH.
  return { nodePath, apcPath: path.join(packageRoot, 'src', 'apc.mjs') };
}
function mkdir(dir, fs = {}) { (fs.mkdirSync ?? mkdirSync)(dir, { recursive: true, mode: 0o700 }); }
function write(file, text, fs = {}) { (fs.writeFileSync ?? writeFileSync)(file, text, { encoding: 'utf8', mode: 0o700 }); }

export function desktopMenuEnabled({ paths = desktopMenuPaths(), fs = {} } = {}) {
  const text = safeRead(paths.state, fs);
  if (!text) return true;
  try {
    const state = JSON.parse(text);
    if (state.enabled === false) return false;
    const exists = (fs.existsSync ?? existsSync)(paths.entry);
    return exists || state.created !== true;
  } catch { return true; }
}

function saveState(paths, enabled, fs, extra = {}) {
  mkdir(path.dirname(paths.state), fs);
  write(paths.state, JSON.stringify({ schema: 'protocolis-desktop-menu.v1', enabled, managed: true, created: enabled, ...extra }) + '\n', fs);
}

function refuseForeign(paths, fs) {
  const text = safeRead(paths.entry, fs);
  const markerText = paths.marker ? safeRead(paths.marker, fs) : null;
  if (text !== null && !managed(text) && !(paths.platform === 'win32' && managed(markerText))) return { ok: false, reason: 'foreign_entry', entry: paths.entry };
  const entryExists = (fs.existsSync ?? existsSync)(paths.entry);
  if (!entryExists) return null;
  if (paths.platform === 'win32') {
    const marker = markerText;
    const expected = marker?.match(/sha256=([a-f0-9]{64})/u)?.[1];
    if (marker === null || !expected || expected !== digest(paths.entry, fs)) return { ok: false, reason: 'foreign_entry', entry: paths.entry };
  } else {
    const marker = paths.marker ? safeRead(paths.marker, fs) : text;
    if (!managed(marker)) return { ok: false, reason: 'foreign_entry', entry: paths.entry };
  }
  return null;
}

function linuxEntry(paths, icon, launch, iconDigest = null) {
  return `[Desktop Entry]\n${MENU_MARKER}\n${iconDigest ? `X-Protocolis-Icon-SHA256=${iconDigest}\\n` : ''}Type=Application\nName=Protocolis\nComment=Open the Protocolis desktop app\nExec=${shellQuote(launch.nodePath)} ${shellQuote(launch.apcPath)} desktop\nIcon=${icon}\nTerminal=false\nCategories=Utility;\nStartupNotify=true\n`;
}

function macBundle(paths, launch) {
  return {
    info: `<?xml version="1.0" encoding="UTF-8"?>\n<!-- ${MENU_MARKER} -->\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>co.protocolis.desktop</string><key>CFBundleName</key><string>Protocolis</string><key>CFBundleExecutable</key><string>Protocolis</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>\n`,
    executable: `#!/bin/sh\nexec ${scriptQuote(launch.nodePath)} ${scriptQuote(launch.apcPath)} desktop\n`,
  };
}

function installBootstrap(paths, launch, packageRoot, fs = {}) {
  if (!paths.bootstrap) return launch;
  mkdir(path.dirname(paths.state), fs);
  write(paths.config, JSON.stringify({ packageRoot, nodePath: launch.nodePath }) + '\n', fs);
  const helper = path.join(packageRoot, 'tools', 'update', 'helper.mjs');
  try { (fs.copyFileSync ?? copyFileSync)(helper, paths.helper); } catch {}
  const source = `#!/usr/bin/env node\nimport { existsSync, readFileSync } from 'node:fs';\nimport { spawn, spawnSync } from 'node:child_process';\nimport path from 'node:path';\nimport { fileURLToPath } from 'node:url';\nconst dir = path.dirname(fileURLToPath(import.meta.url));\nconst config = JSON.parse(readFileSync(path.join(dir, 'protocolis-launcher.json'), 'utf8'));\nconst entry = path.join(config.packageRoot, 'src', 'apc.mjs');\nconst journal = config.packageRoot + '.update-journal.json';\nconst helper = path.join(dir, 'protocolis-update-helper.mjs');\nif (!existsSync(entry) && existsSync(journal) && existsSync(helper)) spawnSync(config.nodePath, [helper, journal], { stdio: 'inherit' });\nif (!existsSync(entry)) { process.stderr.write('Protocolis cannot start: its package is missing and no update repair is available.\\n'); process.exit(2); }\nconst child = spawn(config.nodePath, [entry, 'desktop'], { detached: true, stdio: 'ignore', windowsHide: true }); child.unref();\n`;
  write(paths.bootstrap, source, fs);
  return { ...launch, apcPath: paths.bootstrap };
}

function installWindows(paths, launch, fs = {}) {
  // WScript creates a real .lnk with a full stable command and the Node belonging to this installation.
  const script = `$w=New-Object -ComObject WScript.Shell;$s=$w.CreateShortcut('${paths.entry.replaceAll("'", "''")}');$s.TargetPath='${launch.nodePath.replaceAll("'", "''")}';$s.Arguments='"${launch.apcPath.replaceAll("'", "''")}" desktop';$s.WorkingDirectory='';$s.WindowStyle=7;$s.Save()`;
  try {
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { stdio: 'ignore', windowsHide: true });
    const sum = digest(paths.entry, fs);
    write(paths.marker, `${MENU_MARKER}\nsha256=${sum ?? ''}\n`, fs);
    return { ok: true, entry: paths.entry, action: 'installed' };
  }
  catch { return { ok: false, reason: 'shortcut_creation_failed', entry: paths.entry }; }
}

export function installDesktopMenu({ platform = process.platform, home, paths = desktopMenuPaths({ platform, home }), packageRoot = PACKAGE_ROOT, nodePath = process.execPath, env = process.env, fs = {} } = {}) {
  const foreign = refuseForeign(paths, fs); if (foreign) return foreign;
  const launch = desktopLaunch({ packageRoot, platform, nodePath });
  if (!(fs.existsSync ?? existsSync)(launch.nodePath) || !(fs.existsSync ?? existsSync)(launch.apcPath)) return { ok: false, reason: 'launcher_missing', entry: paths.entry };
  const menuLaunch = installBootstrap(paths, launch, packageRoot, fs);
  const existing = platform === 'darwin'
    ? safeRead(path.join(paths.entry, 'Contents', 'MacOS', 'Protocolis'), fs)
    : safeRead(paths.entry, fs) ?? safeRead(paths.marker, fs);
  if (existing && managed(existing) && platform !== 'win32') {
    const expected = platform === 'linux' ? linuxEntry(paths, paths.icon, menuLaunch, digest(paths.icon, fs)) : macBundle(paths, menuLaunch).executable;
    if (existing.includes(platform === 'linux' ? `Exec=${shellQuote(menuLaunch.nodePath)} ${shellQuote(menuLaunch.apcPath)} desktop` : expected)) return { ok: true, entry: paths.entry, action: 'unchanged', announced: false };
  }
  if (platform === 'win32' && safeRead(paths.marker, fs)?.includes(MENU_MARKER) && digest(paths.entry, fs)) return { ok: true, entry: paths.entry, action: 'unchanged', announced: false };
  mkdir(path.dirname(paths.entry), fs);
  if (platform === 'win32') { const result = installWindows(paths, menuLaunch, fs); if (result.ok) saveState(paths, true, fs); return result; }
  if (platform === 'darwin') {
    const bundle = macBundle(paths, menuLaunch); const macos = path.join(paths.entry, 'Contents', 'MacOS');
    mkdir(macos, fs); write(path.join(paths.entry, 'Contents', 'Info.plist'), bundle.info, fs); write(path.join(macos, 'Protocolis'), bundle.executable, fs);
    try { (fs.chmodSync ?? chmodSync)(path.join(macos, 'Protocolis'), 0o755); } catch {}
  } else {
    mkdir(path.dirname(paths.icon), fs);
    const source = path.join(packageRoot, 'apps', 'protocolis-ui', 'dist', 'icons', 'android-chrome-192x192.png');
    try { (fs.copyFileSync ?? copyFileSync)(source, paths.icon); } catch { /* an icon is optional on a minimal package */ }
    write(paths.entry, linuxEntry(paths, paths.icon, menuLaunch, digest(paths.icon, fs)), fs);
  }
  saveState(paths, true, fs);
  return { ok: true, entry: paths.entry, action: 'installed', remove: `apc desktop --menu off` };
}

export function removeDesktopMenu({ platform = process.platform, home, paths = desktopMenuPaths({ platform, home }), fs = {} } = {}) {
  const foreign = refuseForeign(paths, fs); if (foreign) return foreign;
  const text = safeRead(paths.entry, fs);
  const owned = platform === 'darwin' ? managed(safeRead(paths.marker, fs)) : platform === 'win32' ? managed(safeRead(paths.marker, fs)) : managed(text);
  if (owned || text !== null || platform === 'darwin') { try { (fs.rmSync ?? rmSync)(paths.entry, { recursive: true, force: true }); } catch {} }
  if (paths.marker && platform === 'win32' && owned) { try { (fs.rmSync ?? rmSync)(paths.marker, { force: true }); } catch {} }
  if (paths.icon && owned) {
    const expectedIcon = text?.match(/^X-Protocolis-Icon-SHA256=([a-f0-9]{64})$/mu)?.[1];
    if (expectedIcon && expectedIcon === digest(paths.icon, fs)) { try { (fs.rmSync ?? rmSync)(paths.icon, { force: true }); } catch {} }
  }
  saveState(paths, false, fs);
  return { ok: true, entry: paths.entry, action: 'removed' };
}

export function configureDesktopMenu(action, options = {}) {
  if (action === 'on') return installDesktopMenu(options);
  if (action === 'off') return removeDesktopMenu(options);
  return { ok: false, reason: 'invalid_menu_action' };
}
