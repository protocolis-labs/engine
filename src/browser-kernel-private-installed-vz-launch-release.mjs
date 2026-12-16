// Fixed admission reader for the installed macOS VZ host launcher.  It does
// not spawn the launcher, select a VM, or grant broker/credential authority.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import process from 'node:process';

import { canonicalJson } from './canonical-json.mjs';

const MANIFEST = '/opt/apc/host/release.json';
const LAUNCHER = '/opt/apc/host/bin/apc-vz-host-launcher';
const DIRECTORIES = Object.freeze(['/', '/opt', '/opt/apc', '/opt/apc/host', '/opt/apc/host/bin']);
const ACL_PATHS = Object.freeze([...DIRECTORIES, MANIFEST, LAUNCHER]);
const MAX_MANIFEST = 16 * 1024;
const MAX_LAUNCHER = 16 * 1024 * 1024;
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0o400000) | (constants.O_CLOEXEC ?? 0);
const SHA256 = /^[a-f0-9]{64}$/u;
const PERMISSIONS = /^[d-][r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]$/u;
const ACL_ENV = Object.freeze({ LC_ALL: 'C', LANG: 'C', PATH: '/usr/bin:/bin:/usr/sbin:/sbin' });
const ACL_OPTIONS = Object.freeze({
  encoding: 'utf8', env: ACL_ENV, shell: false, timeout: 3_000, maxBuffer: 16 * 1024,
  stdio: ['ignore', 'pipe', 'pipe'],
});
const ROOT_KEYS = Object.freeze(['schema', 'deploymentSha256', 'hostCodeUniqueBase64', 'artifacts']);
const ARTIFACT_KEYS = Object.freeze(['base', 'seed', 'runtime', 'verity', 'relay', 'host', 'launcher']);
const ITEM_KEYS = Object.freeze(['path', 'sha256', 'bytes']);

export class BrowserKernelPrivateInstalledVZLaunchReleaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledVZLaunchReleaseError';
    this.code = code;
  }
}

function fail(suffix, message) {
  throw new BrowserKernelPrivateInstalledVZLaunchReleaseError(
    `browser_kernel_private_installed_vz_launch_release_${suffix}`, message);
}

const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('invalid', 'release manifest has an invalid object');
  }
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) {
    fail('invalid', 'release manifest has an invalid field set');
  }
  for (const key of actual) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !Object.hasOwn(field, 'value') || !field.enumerable || field.get || field.set) {
      fail('invalid', 'release manifest has an accessor field');
    }
  }
  return value;
}

function snapshot(stat, path, { directory = false, maximum = MAX_LAUNCHER, executable = false } = {}) {
  if (!stat || !['uid', 'gid', 'mode', 'size', 'nlink', 'dev', 'ino'].every(key => Number.isSafeInteger(stat[key]))
    || stat.uid !== 0 || stat.dev < 0 || stat.ino < 1 || stat.size < 0
    || !Number.isFinite(stat.mtimeMs) || !Number.isFinite(stat.ctimeMs)
    || typeof stat.isDirectory !== 'function' || typeof stat.isFile !== 'function'
    || typeof stat.isSymbolicLink !== 'function' || stat.isSymbolicLink()
    || (directory
      ? !stat.isDirectory() || (stat.mode & 0o022) !== 0
      : !stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > maximum
        || (stat.mode & 0o222) !== 0 || ((stat.mode & 0o111) !== 0) !== executable)) {
    fail('unsafe', `${path} is not a root-owned immutable ${directory ? 'directory' : 'file'}`);
  }
  return Object.freeze(Object.fromEntries(['dev', 'ino', 'uid', 'gid', 'mode', 'size', 'nlink', 'mtimeMs', 'ctimeMs']
    .map(key => [key, stat[key]])));
}

function same(left, right) {
  return Object.keys(left).every(key => left[key] === right[key]);
}

function checkedPaths() {
  const directories = DIRECTORIES.map(path => Object.freeze({
    path, options: Object.freeze({ directory: true }), stat: snapshot(lstatSync(path), path, { directory: true }),
  }));
  return Object.freeze({
    directories: Object.freeze(directories),
    manifest: Object.freeze({ path: MANIFEST, options: Object.freeze({ maximum: MAX_MANIFEST, executable: false }),
      stat: snapshot(lstatSync(MANIFEST), MANIFEST, { maximum: MAX_MANIFEST, executable: false }) }),
    launcher: Object.freeze({ path: LAUNCHER, options: Object.freeze({ maximum: MAX_LAUNCHER, executable: true }),
      stat: snapshot(lstatSync(LAUNCHER), LAUNCHER, { maximum: MAX_LAUNCHER, executable: true }) }),
  });
}

function assertCurrent(paths) {
  for (const item of [...paths.directories, paths.manifest, paths.launcher]) {
    if (!same(item.stat, snapshot(lstatSync(item.path), item.path, item.options))) {
      fail('drift', `${item.path} changed during release verification`);
    }
  }
}

function readExact(item, expected, retainBytes = false) {
  if (expected !== null && item.stat.size !== expected.bytes) {
    fail('detached', `${item.path} size differs from its manifest pin`);
  }
  if (!same(item.stat, snapshot(lstatSync(item.path), item.path, item.options))) {
    fail('drift', `${item.path} changed before descriptor verification`);
  }
  const bytes = Buffer.alloc(item.stat.size);
  let descriptor;
  let returned = false;
  try {
    descriptor = openSync(item.path, OPEN_FLAGS);
    if (!same(item.stat, snapshot(fstatSync(descriptor), item.path, item.options))) {
      fail('drift', `${item.path} descriptor differs from its path`);
    }
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (!Number.isSafeInteger(count) || count < 1 || count > bytes.length - offset) {
        fail('drift', `${item.path} could not be read exactly`);
      }
      offset += count;
    }
    if (!same(item.stat, snapshot(fstatSync(descriptor), item.path, item.options))
      || !same(item.stat, snapshot(lstatSync(item.path), item.path, item.options))) {
      fail('drift', `${item.path} changed during descriptor verification`);
    }
    const sha256 = digest(bytes);
    if (expected !== null && sha256 !== expected.sha256) {
      fail('detached', `${item.path} digest differs from its manifest pin`);
    }
    returned = retainBytes;
    return Object.freeze({ sha256, bytes: retainBytes ? bytes : null });
  } finally {
    try {
      if (descriptor !== undefined) closeSync(descriptor);
    } finally {
      if (!returned) bytes.fill(0);
    }
  }
}

function canonicalBase64(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 88) return false;
  let decoded;
  try { decoded = Buffer.from(value, 'base64'); } catch { return false; }
  return decoded.length >= 1 && decoded.length <= 64 && decoded.toString('base64') === value;
}

function artifact(value, role, path, maximum, sectorAligned) {
  exact(value, ITEM_KEYS);
  if (value.path !== path || typeof value.sha256 !== 'string' || !SHA256.test(value.sha256)
    || !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > maximum
    || sectorAligned && value.bytes % 512 !== 0) {
    fail('invalid', `${role} artifact pin is invalid`);
  }
  return Object.freeze({ path: value.path, sha256: value.sha256, bytes: value.bytes });
}

function manifestFrom(bytes) {
  let text;
  let value;
  try {
    // ignoreBOM:true leaves a BOM in the decoded string so JSON rejects it.
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    value = JSON.parse(text);
    exact(value, ROOT_KEYS);
    const canonical = canonicalJson(value);
    if (text !== canonical && text !== `${canonical}\n`) fail('invalid', 'release manifest is not canonical UTF-8 JSON');
  } catch (error) {
    if (error instanceof BrowserKernelPrivateInstalledVZLaunchReleaseError) throw error;
    fail('invalid', 'release manifest is not canonical UTF-8 JSON');
  }
  if (value.schema !== 'apc-vz-host-release.v2' || typeof value.deploymentSha256 !== 'string'
    || !SHA256.test(value.deploymentSha256) || !canonicalBase64(value.hostCodeUniqueBase64)) {
    fail('invalid', 'release manifest has invalid fixed identity fields');
  }
  exact(value.artifacts, ARTIFACT_KEYS);
  const root = `/opt/apc/host/releases/${value.deploymentSha256}`;
  const artifacts = Object.freeze({
    base: artifact(value.artifacts.base, 'base', `${root}/host-base.raw`, 64 * 1024 * 1024 * 1024, true),
    seed: artifact(value.artifacts.seed, 'seed', `${root}/seed.img`, 16 * 1024 * 1024, true),
    runtime: artifact(value.artifacts.runtime, 'runtime', `${root}/apc-root.raw`, 16 * 1024 * 1024 * 1024, true),
    verity: artifact(value.artifacts.verity, 'verity', `${root}/apc-root.verity`, 1024 * 1024 * 1024, true),
    relay: artifact(value.artifacts.relay, 'relay', `${root}/browser-kernel-broker-stream-relay`, 16 * 1024 * 1024, false),
    host: artifact(value.artifacts.host, 'host', `${root}/apc-vz-host-process`, 16 * 1024 * 1024, false),
    launcher: artifact(value.artifacts.launcher, 'launcher', LAUNCHER, MAX_LAUNCHER, false),
  });
  if (new Set(Object.values(artifacts).map(item => item.path)).size !== ARTIFACT_KEYS.length) {
    fail('invalid', 'release manifest has duplicate artifact paths');
  }
  return Object.freeze({ deploymentSha256: value.deploymentSha256, hostCodeUniqueBase64: value.hostCodeUniqueBase64,
    launcher: artifacts.launcher });
}

function aclLine(path, directory) {
  const result = spawnSync('/bin/ls', ['-ledn', '--', path], ACL_OPTIONS);
  if (!result || result.status !== 0 || result.signal !== null || result.error !== undefined
    || typeof result.stdout !== 'string' || typeof result.stderr !== 'string' || result.stderr !== '') {
    fail('unsafe', `${path} ACL observation failed`);
  }
  const { stdout } = result;
  const body = stdout.endsWith('\n') ? stdout.slice(0, -1) : '';
  if (!stdout.endsWith('\n') || stdout.length < 2 || stdout.indexOf('\n') !== stdout.length - 1
    || /[\x00-\x1f\x7f]/u.test(body)) {
    fail('unsafe', `${path} ACL observation is not one canonical line`);
  }
  const fields = body.split(/ +/u);
  // @ marks xattrs (including normal build provenance), not an ACL. It takes
  // precedence over + when both exist, but -e still prints every ACL entry;
  // the one-line check above rejects those entries without stripping xattrs.
  const permissions = fields[0]?.endsWith('@') ? fields[0].slice(0, -1) : fields[0];
  if (fields.length < 2 || permissions.length !== 10 || !PERMISSIONS.test(permissions)
    || permissions[0] !== (directory ? 'd' : '-') || fields.at(-1) !== path) {
    fail('unsafe', `${path} ACL observation is not a plain permission record`);
  }
}

function observeAcls() {
  for (const path of ACL_PATHS) aclLine(path, DIRECTORIES.includes(path));
}

// The production selector deliberately accepts no caller paths, manifests, or options.
export function readBrowserKernelPrivateInstalledVZLaunchRelease() {
  if (arguments.length !== 0) fail('invalid', 'installed VZ launch release accepts no caller input');
  if (process.platform !== 'darwin' || process.arch !== 'arm64') {
    fail('platform', 'installed VZ launch release requires Darwin arm64');
  }
  const paths = checkedPaths();
  const manifestRead = readExact(paths.manifest, null, true);
  let parsed;
  try {
    parsed = manifestFrom(manifestRead.bytes);
  } finally {
    manifestRead.bytes.fill(0);
  }
  assertCurrent(paths);
  observeAcls();
  assertCurrent(paths);
  const launcher = readExact(paths.launcher, parsed.launcher, false);
  assertCurrent(paths);
  return Object.freeze({
    deploymentSha256: parsed.deploymentSha256,
    hostCodeUniqueBase64: parsed.hostCodeUniqueBase64,
    launcherPath: LAUNCHER,
    launcherSha256: launcher.sha256,
    manifestSha256: manifestRead.sha256,
  });
}
