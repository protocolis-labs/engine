import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import process from 'node:process';

import { canonicalJson } from './canonical-json.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const ROOTS = Object.freeze([
  '/', '/opt', '/opt/apc', '/opt/apc/browser-kernel', '/opt/apc/browser-kernel/chrome-linux',
  '/opt/apc/browser-kernel/node_modules', '/opt/apc/browser-kernel/node_modules/playwright-core',
]);
const PACKAGE_JSON = '/opt/apc/browser-kernel/node_modules/playwright-core/package.json';
const MAX_PACKAGE_BYTES = 65_536;
const MAX_VERSION_OUTPUT_BYTES = 512;
// A bounded1MiB block avoids thousands of guest/host scheduling round trips
// during each full463MB Chromium hash. Both complete passes remain mandatory.
const FILE_DIGEST_BLOCK_BYTES = 1_024 * 1_024;

export const BROWSER_KERNEL_ARM_RELEASE = Object.freeze({
  schema: 'apc-browser-kernel-arm-release.v1',
  platform: 'linux-arm64',
  playwrightCoreVersion: '1.60.0',
  chromiumRevision: '1223',
  catalogVersion: '148.0.7778.96',
  runtimeVersion: '148.0.7778.0',
  archive: Object.freeze({
    bytes: 194706293,
    sha256: '3f7fd102f646dad864a987de04782e238e98a3d38543a1c8be0129b96706a283',
  }),
  executable: Object.freeze({
    path: '/opt/apc/browser-kernel/chrome-linux/chrome',
    sha256: 'd19375a2d9c29a8fe5e53ecd18409ab011dfd2b294a635dc7d113fa81dc96285',
  }),
  sandbox: Object.freeze({
    path: '/opt/apc/browser-kernel/chrome-linux/chrome_sandbox',
    sha256: 'e88a98ebceee447a8f9edadcb4ec6ac6b0d242dbb5c74fce7dcb442b30cb2564',
  }),
});

export const BROWSER_KERNEL_ARM_RELEASE_SHA256 = createHash('sha256')
  .update(`APC-BROWSER-KERNEL-ARM-RELEASE-V1\0${canonicalJson(BROWSER_KERNEL_ARM_RELEASE)}`)
  .digest('hex');

export class BrowserKernelArmReleaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelArmReleaseError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelArmReleaseError(code, message);
}

function snapshot(stat, { directory = false, sandbox = false } = {}) {
  if ((!directory && !stat.isFile()) || (directory && !stat.isDirectory())
    || stat.isSymbolicLink() || stat.uid !== 0 || stat.gid !== 0 || (!directory && stat.nlink !== 1)
    || !Number.isFinite(stat.mtimeMs) || !Number.isFinite(stat.ctimeMs)
    || (directory && (stat.mode & 0o022) !== 0)
    || (!directory && (stat.mode & 0o022) !== 0)
    || (sandbox && (stat.mode & 0o7777) !== 0o4755)) {
    fail('browser_kernel_arm_release_filesystem_invalid', 'ARM browser release filesystem is invalid');
  }
  return Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), mode: stat.mode,
    uid: stat.uid, gid: stat.gid, nlink: stat.nlink, size: stat.size,
    mtimeMs: stat.mtimeMs, ctimeMs: stat.ctimeMs });
}

function equalSnapshot(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

async function safeSnapshot(path, options) {
  let stat;
  try { stat = await lstat(path); } catch {
    fail('browser_kernel_arm_release_filesystem_invalid', 'ARM browser release filesystem is unavailable');
  }
  return snapshot(stat, options);
}

async function digestFile(path, expected, options = {}) {
  let handle;
  try { handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW); } catch {
    fail('browser_kernel_arm_release_filesystem_invalid', 'ARM browser release file is unavailable');
  }
  try {
    const before = snapshot(await handle.stat(), options);
    const hash = createHash('sha256');
    const chunk = Buffer.allocUnsafe(FILE_DIGEST_BLOCK_BYTES);
    try {
      let position = 0;
      for (;;) {
        const { bytesRead } = await handle.read(chunk, 0, chunk.length, position);
        if (bytesRead === 0) break;
        hash.update(chunk.subarray(0, bytesRead));
        position += bytesRead;
      }
    } finally {
      chunk.fill(0);
    }
    const after = snapshot(await handle.stat(), options);
    if (!equalSnapshot(before, after) || hash.digest('hex') !== expected) {
      fail('browser_kernel_arm_release_drift', 'ARM browser release file changed or differs from its pin');
    }
    return before;
  } finally {
    await handle?.close();
  }
}

async function packageVersion() {
  let handle;
  try { handle = await open(PACKAGE_JSON, constants.O_RDONLY | constants.O_NOFOLLOW); } catch {
    fail('browser_kernel_arm_release_package_invalid', 'ARM Playwright package is unavailable');
  }
  let bytes;
  try {
    const before = snapshot(await handle.stat());
    if (before.size < 2 || before.size > MAX_PACKAGE_BYTES) {
      fail('browser_kernel_arm_release_package_invalid', 'ARM Playwright package is invalid');
    }
    bytes = Buffer.allocUnsafe(before.size);
    const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
    if (bytesRead !== bytes.length || !equalSnapshot(before, snapshot(await handle.stat()))) {
      fail('browser_kernel_arm_release_drift', 'ARM Playwright package changed during validation');
    }
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
    if (!value || typeof value !== 'object' || Array.isArray(value)
      || value.name !== 'playwright-core' || value.version !== BROWSER_KERNEL_ARM_RELEASE.playwrightCoreVersion) {
      fail('browser_kernel_arm_release_package_invalid', 'ARM Playwright package is invalid');
    }
  } catch (error) {
    if (error instanceof BrowserKernelArmReleaseError) throw error;
    fail('browser_kernel_arm_release_package_invalid', 'ARM Playwright package is invalid');
  } finally {
    bytes?.fill(0);
    await handle?.close();
  }
}

function runtimeVersion() {
  return new Promise((resolve, reject) => {
    execFile(BROWSER_KERNEL_ARM_RELEASE.executable.path, ['--version'], {
      shell: false, timeout: 3_000, maxBuffer: MAX_VERSION_OUTPUT_BYTES, windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error) reject(error);
      else resolve({ stdout, stderr });
    });
  });
}

export async function readBrowserKernelArmReleaseRuntime() {
  if (process.platform !== 'linux' || process.arch !== 'arm64') {
    fail('browser_kernel_arm_release_platform_invalid', 'ARM browser release platform is invalid');
  }
  const roots = [];
  for (const path of ROOTS) roots.push(await safeSnapshot(path, { directory: true }));
  const packageBefore = await safeSnapshot(PACKAGE_JSON);
  await packageVersion();
  const executableBefore = await digestFile(BROWSER_KERNEL_ARM_RELEASE.executable.path,
    BROWSER_KERNEL_ARM_RELEASE.executable.sha256);
  const sandboxBefore = await digestFile(BROWSER_KERNEL_ARM_RELEASE.sandbox.path,
    BROWSER_KERNEL_ARM_RELEASE.sandbox.sha256, { sandbox: true });
  try {
    const result = await runtimeVersion();
    // Exact measured output of this SHA-pinned ARM build includes one space
    // before LF (native build attempt E); do not replace it with the catalog version.
    if (result.stderr !== '' || result.stdout !== `Chromium ${BROWSER_KERNEL_ARM_RELEASE.runtimeVersion} \n`) {
      fail('browser_kernel_arm_release_runtime_invalid', 'ARM browser runtime version is invalid');
    }
  } catch (error) {
    if (error instanceof BrowserKernelArmReleaseError) throw error;
    fail('browser_kernel_arm_release_runtime_invalid', 'ARM browser runtime version is unavailable');
  }
  const rootsAfter = [];
  for (const path of ROOTS) rootsAfter.push(await safeSnapshot(path, { directory: true }));
  const packageAfter = await safeSnapshot(PACKAGE_JSON);
  const executableAfter = await digestFile(BROWSER_KERNEL_ARM_RELEASE.executable.path,
    BROWSER_KERNEL_ARM_RELEASE.executable.sha256);
  const sandboxAfter = await digestFile(BROWSER_KERNEL_ARM_RELEASE.sandbox.path,
    BROWSER_KERNEL_ARM_RELEASE.sandbox.sha256, { sandbox: true });
  if (roots.some((item, index) => !equalSnapshot(item, rootsAfter[index]))
    || !equalSnapshot(packageBefore, packageAfter)
    || !equalSnapshot(executableBefore, executableAfter)
    || !equalSnapshot(sandboxBefore, sandboxAfter)) {
    fail('browser_kernel_arm_release_drift', 'ARM browser release changed during validation');
  }
  return Object.freeze({ release: BROWSER_KERNEL_ARM_RELEASE,
    releaseSha256: BROWSER_KERNEL_ARM_RELEASE_SHA256 });
}
