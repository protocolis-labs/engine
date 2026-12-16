// Host profile — what machine the engine is ACTUALLY running on, detected once
// and handed to every kernel, so the identity a browser presents can never
// contradict the machine underneath it.
//
// A wall does not only read what a browser claims; it reads what the machine
// cannot hide. The TCP/IP stack has an operating-system fingerprint of its own,
// so a browser claiming Windows from a Mac is a contradiction a wall can see
// without running a line of script. The Chrome kernel presented macOS on every
// host; the Firefox kernel rolled a random device on every launch — Windows one
// time, a Mac the next — and on this Mac it passed one wall as "Windows" and was
// stopped by a stricter one. Both come from the same missing fact: which host
// is this.
//
// The OWNER calls detectHostProfile() and passes the result to the kernels, so
// the kernels themselves still never query the host. Every field is either
// read from the host or derived from something that was.
import { cpus, arch as osArch, platform as osPlatform, release as osRelease, totalmem } from 'node:os';
import { readFileSync } from 'node:fs';

export const HOST_PROFILE_SCHEMA = 'apc-browser-kernel-host-profile.v1';

// The frozen OS tokens Chrome's reduced User-Agent uses. They are deliberately
// coarse — every Mac says 10_15_7, even on Apple Silicon and macOS 26 — because
// that is what a real Chrome on that OS sends.
const OS_FACTS = Object.freeze({
  macos: Object.freeze({
    uaToken: 'Macintosh; Intel Mac OS X 10_15_7', chPlatform: 'macOS', navigatorPlatform: 'MacIntel',
    firefoxOs: 'macos',
  }),
  windows: Object.freeze({
    uaToken: 'Windows NT 10.0; Win64; x64', chPlatform: 'Windows', navigatorPlatform: 'Win32',
    firefoxOs: 'windows',
  }),
  linux: Object.freeze({
    uaToken: 'X11; Linux x86_64', chPlatform: 'Linux', navigatorPlatform: 'Linux x86_64',
    firefoxOs: 'linux',
  }),
});

function osFamily(platform) {
  if (platform === 'darwin') return 'macos';
  if (platform === 'win32') return 'windows';
  return 'linux';
}

// The macOS product version (e.g. "26.2"), read from the system's own record.
// Darwin's kernel release is only a fallback: Apple renumbered at Darwin 25
// (macOS 26), so no fixed offset is right for every release.
function macosVersion(readSystemVersion, release) {
  try {
    const plist = readSystemVersion();
    const match = /<key>ProductVersion<\/key>\s*<string>([0-9.]+)<\/string>/u.exec(plist);
    if (match) return match[1];
  } catch { /* fall back to the kernel release */ }
  const darwin = Number.parseInt(`${release}`.split('.')[0], 10);
  if (!Number.isSafeInteger(darwin)) return '0.0';
  return darwin >= 25 ? `${darwin + 1}.0` : `${darwin - 9}.0`;
}

// The User-Agent Client Hints platformVersion is always major.minor.patch.
const threePart = version => {
  const parts = `${version}`.split('.').map(part => Number.parseInt(part, 10))
    .filter(part => Number.isSafeInteger(part) && part >= 0);
  while (parts.length < 3) parts.push(0);
  return parts.slice(0, 3).join('.');
};

function preferredLanguages(env) {
  const raw = `${env.LC_ALL ?? env.LC_MESSAGES ?? env.LANG ?? ''}`.split('.')[0].replace('_', '-');
  const primary = /^[a-z]{2,3}-[A-Z]{2}$/u.test(raw) ? raw : 'en-US';
  const base = primary.split('-')[0];
  return Object.freeze(base === primary ? [primary] : [primary, base]);
}

/**
 * Detect the host. Every input is injectable so the mapping is testable for
 * hosts other than the one running the test.
 */
export function detectHostProfile({
  platform = osPlatform(), release = osRelease(), arch = osArch(),
  cores = cpus().length, memoryBytes = totalmem(), env = process.env,
  timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone,
  readSystemVersion = () => readFileSync('/System/Library/CoreServices/SystemVersion.plist', 'utf8'),
} = {}) {
  const os = osFamily(platform);
  const facts = OS_FACTS[os];
  const osVersion = os === 'macos' ? macosVersion(readSystemVersion, release) : `${release}`;
  return Object.freeze({
    schema: HOST_PROFILE_SCHEMA,
    os,
    osVersion,
    platformVersion: threePart(osVersion),
    // Client Hints architecture vocabulary: 'arm' or 'x86'.
    architecture: arch === 'arm64' || arch === 'arm' ? 'arm' : 'x86',
    bitness: arch === 'ia32' || arch === 'arm' ? '32' : '64',
    uaToken: facts.uaToken,
    chPlatform: facts.chPlatform,
    navigatorPlatform: facts.navigatorPlatform,
    firefoxOs: facts.firefoxOs,
    hardwareConcurrency: Number.isSafeInteger(cores) && cores > 0 ? cores : 8,
    memoryGiB: Math.max(1, Math.round(memoryBytes / (1024 ** 3))),
    timeZone: typeof timeZone === 'string' && timeZone.length > 0 ? timeZone : 'UTC',
    languages: preferredLanguages(env),
  });
}

/** The reduced Chrome User-Agent for this host and a given Chrome major. */
export function chromeUserAgentFor(profile, major) {
  return `Mozilla/5.0 (${profile.uaToken}) AppleWebKit/537.36 (KHTML, like Gecko) `
    + `Chrome/${major}.0.0.0 Safari/537.36`;
}

/**
 * Attested hardware facts for a caller's surface profile, read from the host
 * the way detectHostProfile reads it. The caller attests these to the kernel;
 * the kernel never queries the host. A hardcoded 8/8 makes every install claim
 * the same hardware while the host's own navigator.deviceMemory (which no CDP
 * override can reach) says otherwise — the record and the surface must agree.
 *
 * hardwareConcurrency is presented by the kernel, so it is shaped: the host's
 * cores floored to a power of two within the surface contract's 2..16.
 *
 * deviceMemory is never presented: a page reads the browser's own value, so
 * this is computed as Chrome computes it (Blink's ApproximatedDeviceMemory):
 * the physical memory in MiB rounded to the NEAREST power of two, a tie going
 * down, then clamped to the desktop limits 2..32 GiB (Chrome 147+,
 * kUpdatedDeviceMemoryLimitsFor2026, on by default; the cap was 8 before).
 * The profile carries whole GiB (memoryGiB, rounded), so only a host within
 * half a GiB above 3, 6, 12 or 24 GiB reads one step lower here than in Chrome.
 */
export function surfaceHardwareFor(profile) {
  const cores = Number.isSafeInteger(profile?.hardwareConcurrency) && profile.hardwareConcurrency > 0
    ? profile.hardwareConcurrency : 2;
  const memoryMiB = (Number.isSafeInteger(profile?.memoryGiB) && profile.memoryGiB > 0 ? profile.memoryGiB : 2) * 1024;
  const lower = 2 ** Math.floor(Math.log2(memoryMiB));
  const nearestMiB = memoryMiB - lower <= 2 * lower - memoryMiB ? lower : 2 * lower;
  return Object.freeze({
    hardwareConcurrency: Math.max(2, Math.min(16, 2 ** Math.floor(Math.log2(cores)))),
    deviceMemory: Math.max(2, Math.min(32, nearestMiB / 1024)),
  });
}
