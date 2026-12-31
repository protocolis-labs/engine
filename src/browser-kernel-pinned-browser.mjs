// Pinned Chrome for Testing: where the engine's browser binary lives under
// work/browser-kernel-b0 on EVERY host platform, not just macOS. One
// resolver replaces hard-coded macOS app-bundle paths so the owner and the
// compiler's stealth lane locate the same pinned build on Linux and Windows.
// Pure path arithmetic (the existence check is injectable): results are
// computed with the TARGET platform's path rules, so they are testable from
// any host.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

// Chrome for Testing archive folder and binary, per `${platform}-${arch}`
// (the names in known-good-versions-with-downloads.json).
export const CHROME_FOR_TESTING_TARGETS = Object.freeze({
  'darwin-arm64': Object.freeze({ folder: 'chrome-mac-arm64',
    binary: Object.freeze(['Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing']) }),
  'darwin-x64': Object.freeze({ folder: 'chrome-mac-x64',
    binary: Object.freeze(['Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing']) }),
  'linux-x64': Object.freeze({ folder: 'chrome-linux64', binary: Object.freeze(['chrome']) }),
  'linux-arm64': Object.freeze({ folder: 'chrome-linux-arm64', binary: Object.freeze(['chrome']) }),
  'win32-x64': Object.freeze({ folder: 'chrome-win64', binary: Object.freeze(['chrome.exe']) }),
  'win32-ia32': Object.freeze({ folder: 'chrome-win32', binary: Object.freeze(['chrome.exe']) }),
});

// Every layout the pinned build is kept in, most specific first: the
// archive extracted into a same-named folder (this repository's
// convention), a plain extraction, and the extracted/ staging folder.
export function pinnedChromeCandidates({ root, platform = process.platform, arch = process.arch } = {}) {
  const target = CHROME_FOR_TESTING_TARGETS[`${platform}-${arch}`];
  if (!target || typeof root !== 'string' || root.length === 0) return [];
  const join = (platform === 'win32' ? path.win32 : path.posix).join;
  return [
    join(root, target.folder, target.folder, ...target.binary),
    join(root, target.folder, ...target.binary),
    join(root, 'chrome', 'extracted', target.folder, ...target.binary),
  ];
}

// The first candidate that exists, else the canonical expected location (so
// a launch failure names the path an operator should populate); null when
// Chrome for Testing publishes no build for this platform.
export function resolvePinnedChromeExecutable({ root, platform = process.platform, arch = process.arch,
  exists = existsSync } = {}) {
  const candidates = pinnedChromeCandidates({ root, platform, arch });
  return candidates.find(candidate => exists(candidate)) ?? candidates[0] ?? null;
}

const CHROME_VERSION = /^\d{1,4}\.\d{1,5}\.\d{1,6}\.\d{1,6}$/u;

// The version of a Chrome binary, read from the binary's own metadata — never
// from a constant and never by asking a page: the macOS bundle's Info.plist,
// the version-named sibling directory Windows builds keep their DLLs in, and
// `--version` elsewhere. null when it cannot be read.
export function readChromeExecutableVersion(executablePath, {
  platform = process.platform, readFile = readFileSync, readDirectory = readdirSync, run = execFileSync, stderr = 'pipe', timeoutMs = 5_000,
} = {}) {
  if (typeof executablePath !== 'string' || executablePath.length === 0) return null;
  try {
    if (platform === 'darwin') {
      const bundle = /^(.*?\.app)\/Contents\/MacOS\/[^/]+$/u.exec(executablePath)?.[1];
      if (!bundle) return null;
      const plist = readFile(`${bundle}/Contents/Info.plist`, 'utf8');
      const version = /<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)<\/string>/u.exec(plist)?.[1];
      return CHROME_VERSION.test(version ?? '') ? version : null;
    }
    if (platform === 'win32') {
      const found = readDirectory(path.win32.dirname(executablePath)).map(name => /^(\d{1,4}\.\d{1,5}\.\d{1,6}\.\d{1,6})(?:\.manifest)?$/u.exec(name)?.[1]).find(Boolean);
      return found ?? null;
    }
    const output = `${run(executablePath, ['--version'], { encoding: 'utf8', timeout: timeoutMs,
      // Explicit stderr prevents the synchronous probe from echoing into the caller.
      stdio: ['ignore', 'pipe', typeof stderr === 'function' ? stderr(executablePath) : stderr] })}`;
    const version = /(\d{1,4}\.\d{1,5}\.\d{1,6}\.\d{1,6})/u.exec(output)?.[1];
    return version ?? null;
  } catch {
    return null;
  }
}

const majorOf = version => (CHROME_VERSION.test(`${version ?? ''}`) ? Number(`${version}`.split('.')[0]) : null);

// How many whole majors `running` is behind `reference` (negative when ahead);
// null when either is not a Chrome version.
export function majorsBehind(running, reference) {
  const [from, to] = [majorOf(running), majorOf(reference)];
  return from === null || to === null ? null : to - from;
}

// Where each platform installs Google Chrome STABLE (other channels install
// under their own names: "Google Chrome Beta.app", chrome-beta, "Chrome Beta").
export function hostStableChromeCandidates(platform, env) {
  if (platform === 'darwin') {
    return ['/Applications', ...(env.HOME ? [path.posix.join(env.HOME, 'Applications')] : [])]
      .map(base => path.posix.join(base, 'Google Chrome.app', 'Contents', 'MacOS', 'Google Chrome'));
  }
  if (platform === 'win32') {
    return [env.PROGRAMFILES, env['PROGRAMFILES(X86)'], env.LOCALAPPDATA].filter(Boolean)
      .map(base => path.win32.join(base, 'Google', 'Chrome', 'Application', 'chrome.exe'));
  }
  return ['/opt/google/chrome/chrome'];
}

// A macOS bundle's identifier tells the stable channel (com.google.Chrome)
// from Beta, Dev and Canary.
function isStableChannel(executablePath, platform, readFile) {
  if (platform !== 'darwin') return true;
  try {
    const bundle = /^(.*?\.app)\/Contents\/MacOS\/[^/]+$/u.exec(executablePath)?.[1];
    const plist = readFile(`${bundle}/Contents/Info.plist`, 'utf8');
    return /<key>CFBundleIdentifier<\/key>\s*<string>com\.google\.Chrome<\/string>/u.test(plist);
  } catch {
    return false;
  }
}

/**
 * The Chrome the engine runs, and why:
 *  - `env`: EXP239_EXECUTABLE, when set, always;
 *  - `host_stable`: the host's own Google Chrome stable, when its major is at
 *    least the pin's — current, branded (the brand list a person's Chrome
 *    carries, natively, in every realm) and the same version as the person's
 *    own browser;
 *  - `pinned`: the Chrome for Testing build under `root`.
 * `version` is read from the chosen binary's own metadata (null if it cannot
 * be). Every host interaction is injectable.
 */
export function resolveEngineChromeExecutable({
  root, env = process.env, platform = process.platform, arch = process.arch,
  exists = existsSync, readFile = readFileSync, readDirectory = readdirSync, run = execFileSync, stderr = 'pipe',
} = {}) {
  const readers = { platform, readFile, readDirectory, run, stderr };
  if (typeof env.EXP239_EXECUTABLE === 'string' && env.EXP239_EXECUTABLE.length > 0) {
    return { executablePath: env.EXP239_EXECUTABLE,
      version: readChromeExecutableVersion(env.EXP239_EXECUTABLE, readers), source: 'env' };
  }
  const pinnedPath = resolvePinnedChromeExecutable({ root, platform, arch, exists });
  const pinned = { executablePath: pinnedPath,
    version: pinnedPath !== null && exists(pinnedPath) ? readChromeExecutableVersion(pinnedPath, readers) : null,
    source: 'pinned' };
  for (const candidate of hostStableChromeCandidates(platform, env)) {
    if (!exists(candidate) || !isStableChannel(candidate, platform, readFile)) continue;
    const version = readChromeExecutableVersion(candidate, readers);
    if (version === null) continue;
    if (pinned.version === null || majorOf(version) >= majorOf(pinned.version)) {
      return { executablePath: candidate, version, source: 'host_stable' };
    }
  }
  return pinned;
}
