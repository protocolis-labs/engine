// Build-stage consistency only. Recorded commands and Go build metadata are
// declarations, not reproducible-build, installed-image, or runtime attestation.
// This module neither writes a package nor executes a compiler or candidate.
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { browserKernelPrivateNativeUpstreamBuildSpec } from './browser-kernel-private-native-upstream-build-spec.mjs';
import {
  browserKernelPrivateBrokerBridgeNativeBuildSpec,
  browserKernelPrivateGuardianNativeBuildSpec,
} from './browser-kernel-private-native-build-spec.mjs';
import { readBrowserKernelPrivateGuardianProductReleaseExpectations } from './browser-kernel-private-product-release-expectations.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WORK = resolve(ROOT, 'work');
const SPEC = browserKernelPrivateNativeUpstreamBuildSpec();
const CODE = 'browser_kernel_private_native_upstream_package_invalid';
const SHA = /^[a-f0-9]{64}$/u;
const MAX_SOURCE = 4 * 1024 * 1024;
const MAX_BINARY = 64 * 1024 * 1024;
const RESEARCH = Object.freeze([
  'research/experiments/exp11-reactive-safe-probing/controllers/common/core.mjs',
  'research/experiments/exp11-reactive-safe-probing/posthoc/controllers/proof-voi-equivalence/proof-voi-equivalence.mjs',
]);
const INPUT_HASHES = Object.freeze({
  'build.mjs': 'builderSha256', 'go.mod': 'goModSha256', 'go.sum': 'goSumSha256',
  'main.go': 'helperSourceSha256', 'main_test.go': 'helperTestSha256',
});
const utf8 = bytes => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => canonicalJson(a) === canonicalJson(b);
const fail = () => { throw Object.assign(new Error('native upstream package inputs are detached or invalid'), { code: CODE }); };
const below = (root, path) => { const part = relative(root, path); return part !== '' && !part.startsWith('..') && !isAbsolute(part); };
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype || !same(Object.keys(value).sort(), [...keys].sort())) fail();
}
function stat(path, directory = false) {
  const value = lstatSync(path);
  if (value.isSymbolicLink() || (directory ? !value.isDirectory() : !value.isFile())
    || !Number.isSafeInteger(value.size) || value.size < 0 || !Number.isFinite(value.mtimeMs)
    || !Number.isFinite(value.ctimeMs)) fail();
  return Object.fromEntries(['dev', 'ino', 'mode', 'size', 'mtimeMs', 'ctimeMs'].map(key => [key, value[key]]));
}
function directory(path, state) {
  if (realpathSync(path) !== path) fail();
  const value = stat(path, true);
  const prior = state.directories.get(path);
  if (prior && !same(prior, value)) fail();
  state.directories.set(path, value);
}
function parents(path, root, state) {
  if (!below(root, path)) fail();
  for (let current = dirname(path); ; current = dirname(current)) {
    directory(current, state);
    if (current === root) break;
  }
}
function read(path, maximum, state, root = ROOT, minimum = 1) {
  parents(path, root, state);
  const before = stat(path);
  if (before.size < minimum || before.size > maximum) fail();
  const bytes = Buffer.alloc(before.size);
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const descriptor = fstatSync(fd);
    if (!descriptor.isFile() || !same(before, Object.fromEntries(Object.keys(before).map(key => [key, descriptor[key]])))) fail();
    let at = 0;
    while (at < bytes.length) {
      const count = readSync(fd, bytes, at, bytes.length - at, at);
      if (!Number.isSafeInteger(count) || count < 1 || count > bytes.length - at) fail();
      at += count;
    }
    const after = fstatSync(fd);
    if (!same(before, Object.fromEntries(Object.keys(before).map(key => [key, after[key]])))
      || !same(before, stat(path))) fail();
    state.files.set(path, before);
    return bytes;
  } catch (error) { bytes.fill(0); throw error; }
  finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch (error) { bytes.fill(0); throw error; }
    }
  }
}
function json(bytes, format) {
  const text = utf8(bytes), value = JSON.parse(text);
  const expected = format === 'canonical' ? canonicalJson(value)
    : JSON.stringify(value, null, format === 'go' ? '\t' : undefined);
  if (text !== expected && text !== `${expected}\n`) fail();
  return value;
}
function inputPath(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || path !== resolve(path)
    || !below(WORK, path) || realpathSync(path) !== path) fail();
  return path;
}
function sourceInventory(state) {
  directory(resolve(ROOT, 'src'), state);
  directory(resolve(ROOT, 'src/native/browser-kernel-guardian'), state);
  const modules = [];
  for (const entry of readdirSync(resolve(ROOT, 'src'), { withFileTypes: true })) {
    if (!entry.name.endsWith('.mjs')) continue;
    if (!entry.isFile() || entry.isSymbolicLink() || entry.name.includes('\\') || entry.name.includes('\0')
      || `src/${entry.name}`.length > 1024) fail();
    modules.push(`src/${entry.name}`);
  }
  const guardian = [];
  const guardianEntries = readdirSync(resolve(ROOT, 'src/native/browser-kernel-guardian'), { withFileTypes: true });
  if (guardianEntries.length < 1 || guardianEntries.length > 128) fail();
  for (const entry of guardianEntries) {
    if (!entry.isFile() || entry.isSymbolicLink() || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*\.go$/u.test(entry.name)) fail();
    if (!entry.name.endsWith('_test.go')) guardian.push(`src/native/browser-kernel-guardian/${entry.name}`);
  }
  if (modules.length === 0 || guardian.length === 0 || guardian.length > 128) fail();
  const addon = browserKernelPrivateGuardianNativeBuildSpec().artifacts
    .flatMap(item => [item.sourcePath, ...(item.sourceDependencies ?? [])]);
  const bridge = browserKernelPrivateBrokerBridgeNativeBuildSpec().artifacts
    .flatMap(item => [item.sourcePath, ...(item.sourceDependencies ?? [])]);
  const paths = [...modules, ...guardian, ...addon, ...bridge, ...SPEC.sourcePaths, ...RESEARCH, 'package.json', 'package-lock.json'].sort();
  if (paths.length > 2048 || new Set(paths).size !== paths.length) fail();
  return paths;
}
function checkSourceRelease(manifest, state) {
  exact(manifest, ['schema', 'files', 'sourceIdentity']);
  if (manifest.schema !== 'apc-browser-kernel-product-source-release.v1'
    || !Array.isArray(manifest.files) || manifest.files.length > 2048) fail();
  const paths = sourceInventory(state);
  if (!same(manifest.files.map(file => file.path), paths)) fail();
  const helpers = new Map();
  let total = 0;
  try {
    for (const entry of manifest.files) {
      exact(entry, ['path', 'bytes', 'sha256']);
      if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 1 || entry.bytes > MAX_SOURCE
        || typeof entry.sha256 !== 'string' || !SHA.test(entry.sha256)) fail();
      total += entry.bytes;
      if (total > MAX_BINARY) fail();
      const bytes = read(resolve(ROOT, entry.path), MAX_SOURCE, state);
      if (bytes.length !== entry.bytes || hash(bytes) !== entry.sha256) { bytes.fill(0); fail(); }
      if (SPEC.sourcePaths.includes(entry.path)) helpers.set(basename(entry.path), bytes);
      else bytes.fill(0);
    }
    const expected = { ...readBrowserKernelPrivateGuardianProductReleaseExpectations(),
      apcSourceReleaseSha256: hash(`APC-BROWSER-KERNEL-PRODUCT-RELEASE-V1\0${canonicalJson(manifest.files)}`) };
    if (!same(manifest.sourceIdentity, expected)) fail();
    return { helpers, paths, sourceReleaseSha256: expected.apcSourceReleaseSha256 };
  } catch (error) { for (const bytes of helpers.values()) bytes.fill(0); throw error; }
}
function checkReceipt(receipt, binaryPath, binary, helpers, state) {
  const keys = ['schema', 'module', 'selectedModuleDir', 'stagedModuleDir', 'stagedModuleSelection',
    'originalTreeSha256', 'stageTreeSha256', 'originalTransportSha256', 'patchedTransportSha256',
    ...Object.values(INPUT_HASHES), 'goExecutableSha256', 'generatedSha256', 'overlaySha256', 'modfileSha256',
    'sumfileSha256', 'packageInputInventory', 'outputSha256', 'goVersion', 'goExecutable', 'targetGOOS',
    'targetGOARCH', 'integrityVersion', 'goflags', 'gowork', 'gotoolchain', 'overlay', 'generated', 'modfile',
    'sumfile', 'output', 'commands'];
  exact(receipt, keys);
  for (const key of keys.filter(key => key.endsWith('Sha256'))) if (typeof receipt[key] !== 'string' || !SHA.test(receipt[key])) fail();
  if (receipt.schema !== 'apc-browser-kernel-upstream-overlay-build.v1' || receipt.module !== SPEC.module
    || receipt.integrityVersion !== SPEC.integrityVersion || receipt.output !== binaryPath
    || receipt.outputSha256 !== hash(binary) || receipt.targetGOOS !== SPEC.targetGOOS
    || receipt.targetGOARCH !== SPEC.targetGOARCH || receipt.originalTransportSha256 !== SPEC.originalTransportSha256
    || receipt.patchedTransportSha256 !== SPEC.patchedTransportSha256
    || receipt.generatedSha256 !== SPEC.patchedTransportSha256
    || receipt.goflags !== SPEC.goflags || receipt.gowork !== SPEC.gowork || receipt.gotoolchain !== SPEC.gotoolchain
    || !/^go version go1\.26\.5 (darwin|linux)\/(arm64|amd64)$/u.test(receipt.goVersion)
    || receipt.originalTreeSha256 !== receipt.stageTreeSha256) fail();
  for (const [name, key] of Object.entries(INPUT_HASHES)) if (receipt[key] !== hash(helpers.get(name))) fail();
  const stage = resolve(dirname(binaryPath), 'xnet-overlay');
  for (const [key, name] of Object.entries({ stagedModuleDir: 'xnet', generated: 'transport.go',
    overlay: 'overlay.json', modfile: 'apc-overlay.mod', sumfile: 'apc-overlay.sum' })) {
    if (receipt[key] !== resolve(stage, name)) fail();
  }
  const selected = receipt.stagedModuleSelection;
  if (!same(selected, { Path: 'golang.org/x/net', Version: 'v0.59.0',
    Replace: { Path: receipt.stagedModuleDir, Dir: receipt.stagedModuleDir,
      GoMod: `${receipt.stagedModuleDir}/go.mod`, GoVersion: '1.26.0' },
    Dir: receipt.stagedModuleDir, GoMod: `${receipt.stagedModuleDir}/go.mod`, GoVersion: '1.26.0' })) fail();
  const inventory = { GoFiles: ['main.go'], TestGoFiles: ['main_test.go'], XTestGoFiles: [], CgoFiles: [],
    CFiles: [], CXXFiles: [], MFiles: [], HFiles: [], FFiles: [], SFiles: [], SwigFiles: [], SwigCXXFiles: [], SysoFiles: [], EmbedFiles: [] };
  if (!same(receipt.packageInputInventory, inventory)) fail();
  const temporary = [];
  try {
    const keep = path => { const bytes = read(path, MAX_SOURCE, state); temporary.push(bytes); return bytes; };
    const generated = keep(receipt.generated), overlay = keep(receipt.overlay);
    const modfile = keep(receipt.modfile), sumfile = keep(receipt.sumfile);
    if (hash(generated) !== receipt.generatedSha256 || hash(overlay) !== receipt.overlaySha256
      || hash(modfile) !== receipt.modfileSha256 || hash(sumfile) !== receipt.sumfileSha256
      || !sumfile.equals(helpers.get('go.sum'))
      || utf8(modfile) !== `${utf8(helpers.get('go.mod')).trim()}\n\nreplace golang.org/x/net => ${JSON.stringify(receipt.stagedModuleDir)}\n`
      || !same(json(overlay, 'compact'), { Replace: { [`${receipt.stagedModuleDir}/http2/transport.go`]: receipt.generated } })) fail();
  } finally { for (const bytes of temporary) bytes.fill(0); }
  // Verify the original staged module tree used by the overlay. No old cache
  // or receipt-selected original module directory is opened.
  const entries = [];
  let total = 0, directories = 0, sawOriginalTransport = false;
  function tree(path, depth = 0) {
    if (++directories > 1024 || depth > 32) fail();
    directory(path, state);
    for (const entry of readdirSync(path, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) fail();
      const child = resolve(path, entry.name);
      if (entry.isDirectory()) tree(child, depth + 1);
      else if (entry.isFile()) {
        const bytes = read(child, MAX_SOURCE, state, ROOT, 0);
        total += bytes.length;
        if (total > 64 * 1024 * 1024 || entries.length >= 4096) { bytes.fill(0); fail(); }
        const digest = hash(bytes); bytes.fill(0);
        if (child === `${receipt.stagedModuleDir}/http2/transport.go`) {
          if (digest !== SPEC.originalTransportSha256) fail();
          sawOriginalTransport = true;
        }
        entries.push([relative(receipt.stagedModuleDir, child), digest]);
      } else fail();
    }
  }
  tree(receipt.stagedModuleDir);
  entries.sort((a, b) => a[0].localeCompare(b[0])); // Exact original builder tree domain.
  if (!sawOriginalTransport || hash(JSON.stringify(entries)) !== receipt.stageTreeSha256) fail();
  if (typeof receipt.goExecutable !== 'string' || !isAbsolute(receipt.goExecutable)
    || basename(receipt.goExecutable) !== 'go') fail();
  const toolchainPath = realpathSync(receipt.goExecutable);
  const toolchain = read(toolchainPath, MAX_BINARY, state, dirname(toolchainPath));
  try { if (hash(toolchain) !== receipt.goExecutableSha256) fail(); } finally { toolchain.fill(0); }
  if (!Array.isArray(receipt.commands) || receipt.commands.length < 9 || receipt.commands.length > 11) fail();
  const args = ['-modfile', receipt.modfile, '-overlay', receipt.overlay];
  const expected = [
    ['version'], ['env', 'GOMODCACHE'], ['list', '-m', '-json', 'golang.org/x/net'], ['mod', 'verify'],
    ['env', 'GOOS', 'GOARCH'], ['list', ...args, '-m', '-json', 'golang.org/x/net'], ['list', ...args, '-json', '.'],
    ...(receipt.commands.length === 11 ? [['vet', '-trimpath', ...args, './...'], ['test', '-trimpath', ...args, './...']] : []),
    ['build', ...SPEC.buildFlags, ...args, '-o', binaryPath, '.'], ['list', ...args, '-json', '.'],
  ];
  if (expected.length !== receipt.commands.length) fail();
  receipt.commands.forEach((command, index) => {
    exact(command, ['argv', 'exitCode', 'stdout', 'stderr']);
    if (!same(command.argv, [receipt.goExecutable, ...expected[index]]) || command.exitCode !== 0
      || typeof command.stdout !== 'string' || typeof command.stderr !== 'string') fail();
  });
  if (receipt.commands[0].stdout.trim() !== receipt.goVersion
    || receipt.commands[4].stdout.trim() !== `${SPEC.targetGOOS}\n${SPEC.targetGOARCH}`) fail();
  const cache = receipt.commands[1].stdout.trim();
  const originalSelection = JSON.parse(receipt.commands[2].stdout);
  if (!isAbsolute(cache) || cache !== resolve(cache) || receipt.selectedModuleDir !== resolve(cache, SPEC.module)
    || originalSelection.Path !== 'golang.org/x/net' || originalSelection.Version !== 'v0.59.0'
    || originalSelection.Dir !== receipt.selectedModuleDir || originalSelection.Replace
    || receipt.commands[3].stdout.trim() !== 'all modules verified'
    || !same(JSON.parse(receipt.commands[5].stdout), selected)) fail();
  for (const index of [6, receipt.commands.length - 1]) {
    const pkg = JSON.parse(receipt.commands[index].stdout);
    if (pkg.Dir !== resolve(ROOT, 'src/native/browser-kernel-upstream')
      || pkg.ImportPath !== 'apc.local/browser-kernel-upstream'
      || !same(pkg.Module, { Path: pkg.ImportPath, Main: true, Dir: pkg.Dir, GoMod: receipt.modfile, GoVersion: '1.26.0' })
      || !same(Object.fromEntries(Object.keys(inventory).map(key => [key, pkg[key] ?? []])), inventory)) fail();
  }
}
function embeddedBuildInfo(binary) {
  if (binary.length < 64 || binary.readUInt32BE(0) !== 0x7f454c46 || binary[4] !== 2 || binary[5] !== 1
    || binary[6] !== 1 || ![0, 3].includes(binary[7]) || binary[8] !== 0 || binary.readUInt16LE(16) !== 2
    || binary.readUInt16LE(18) !== 183 || binary.readUInt32LE(20) !== 1 || binary.readUInt16LE(52) !== 64
    || binary.readUInt16LE(54) !== 56 || binary.readUInt16LE(58) !== 64) fail();
  const offset = binary.readBigUInt64LE(32), count = binary.readUInt16LE(56), entry = binary.readBigUInt64LE(24);
  if (offset < 64n || count < 1 || count > 128 || offset + BigInt(count * 56) > BigInt(binary.length)) fail();
  let entryValid = false;
  const loads = [];
  for (let index = 0; index < count; index++) {
    const at = Number(offset) + index * 56, type = binary.readUInt32LE(at), flags = binary.readUInt32LE(at + 4);
    const start = binary.readBigUInt64LE(at + 8), address = binary.readBigUInt64LE(at + 16);
    const length = binary.readBigUInt64LE(at + 32), memory = binary.readBigUInt64LE(at + 40);
    if (type === 2 || type === 3 || start + length > BigInt(binary.length)
      || type === 1 && (memory < length || address + memory > 0xffffffffffffffffn)) fail();
    if (type === 1) {
      loads.push({ start, length });
      if ((flags & 1) && entry >= address && entry < address + length) entryValid = true;
    }
  }
  if (!entryValid) fail();
  const sections = binary.readBigUInt64LE(40), sectionCount = binary.readUInt16LE(60), namesIndex = binary.readUInt16LE(62);
  if (sections < 64n || sectionCount < 1 || sectionCount > 1024 || namesIndex >= sectionCount
    || sections + BigInt(sectionCount * 64) > BigInt(binary.length)) fail();
  const section = index => {
    const at = Number(sections) + index * 64, start = binary.readBigUInt64LE(at + 24), length = binary.readBigUInt64LE(at + 32);
    if (start + length > BigInt(binary.length) && binary.readUInt32LE(at + 4) !== 8) fail();
    return { at, start, length };
  };
  const names = section(namesIndex);
  if (binary.readUInt32LE(names.at + 4) !== 3 || names.length > 65536n) fail();
  const strings = binary.subarray(Number(names.start), Number(names.start + names.length));
  let data = null;
  for (let index = 0; index < sectionCount; index++) {
    const current = section(index), nameAt = binary.readUInt32LE(current.at), end = strings.indexOf(0, nameAt);
    if (nameAt >= strings.length || end < nameAt) fail();
    if (!strings.subarray(nameAt, end).equals(Buffer.from('.go.buildinfo'))) continue;
    if (data || current.length < 32n || current.length > 65536n || binary.readUInt32LE(current.at + 4) !== 1
      || !loads.some(load => current.start >= load.start && current.start + current.length <= load.start + load.length)) fail();
    data = binary.subarray(Number(current.start), Number(current.start + current.length));
  }
  const magic = Buffer.from('ff20476f206275696c64696e663a', 'hex');
  if (!data || !data.subarray(0, 14).equals(magic) || data[14] !== 8 || data[15] !== 2
    || data.subarray(16, 32).some(byte => byte !== 0)) fail();
  let cursor = 32;
  function string() {
    let length = 0, shift = 0, byte;
    do {
      if (cursor >= data.length || shift > 21) fail();
      byte = data[cursor++]; length += (byte & 127) * 2 ** shift; shift += 7;
    } while (byte & 128);
    if (shift > 7 && byte === 0 || length > 65536 || cursor + length > data.length) fail();
    const result = data.subarray(cursor, cursor + length); cursor += length;
    return result;
  }
  const GoVersion = utf8(string()), wrapped = string();
  if (wrapped.length < 32 || !wrapped.subarray(0, 16).equals(Buffer.from('3077af0c9274080241e1c107e6d618e6', 'hex'))
    || !wrapped.subarray(-16).equals(Buffer.from('f932433186182072008242104116d8f2', 'hex'))) fail();
  const text = utf8(wrapped.subarray(16, -16));
  if (!text.endsWith('\n')) fail();
  const result = { GoVersion, Path: '', Main: null, Deps: [], Settings: [] };
  let prior = null;
  for (const line of text.split('\n')) {
    if (line === '') continue;
    const parts = line.split('\t');
    if (parts[0] === 'path') { if (result.Path || parts.length !== 2) fail(); result.Path = parts[1]; }
    else if (['mod', 'dep', '=>'].includes(parts[0])) {
      if (parts.length < 3 || parts.length > 4 || !parts[1] || !parts[2]) fail();
      const module = { Path: parts[1], Version: parts[2], ...(parts[3] ? { Sum: parts[3] } : {}) };
      if (parts[0] === 'mod') { if (result.Main) fail(); result.Main = module; prior = module; }
      else if (parts[0] === 'dep') { result.Deps.push(module); prior = module; }
      else { if (!prior || prior.Replace) fail(); prior.Replace = module; prior = null; }
    } else if (parts[0] === 'build') {
      if (parts.length !== 2 || !/^[A-Za-z0-9_.-]+=[^\r\n\t"\\]*$/u.test(parts[1])) fail();
      const at = parts[1].indexOf('='); result.Settings.push({ Key: parts[1].slice(0, at), Value: parts[1].slice(at + 1) });
    } else fail();
  }
  return result;
}
function checkBuildInfo(info, embedded, receipt, helpers) {
  exact(info, ['GoVersion', 'Path', 'Main', 'Deps', 'Settings']);
  if (!same(info, embedded) || info.GoVersion !== SPEC.goVersion || info.Path !== 'apc.local/browser-kernel-upstream'
    || !same(info.Main, { Path: info.Path, Version: '(devel)' })) fail();
  const mod = utf8(helpers.get('go.mod'));
  if (!mod.startsWith(`module ${info.Path}\n`) || /^(?:replace|exclude|toolchain)\s/mu.test(mod)) fail();
  const required = [...mod.matchAll(/^[ \t]*(\S+)[ \t]+(v\S+)(?:[ \t]+\/\/ indirect)?[ \t]*$/gmu)].map(match => [match[1], match[2]]).sort();
  if (!same(info.Deps.map(dep => [dep.Path, dep.Version]), required)) fail();
  const sums = new Set(utf8(helpers.get('go.sum')).trim().split('\n'));
  for (const dep of info.Deps) {
    if (dep.Path === 'golang.org/x/net') {
      if (!same(dep, { Path: 'golang.org/x/net', Version: 'v0.59.0', Replace: { Path: receipt.stagedModuleDir, Version: '(devel)' } })) fail();
    } else if (!same(Object.keys(dep).sort(), ['Path', 'Sum', 'Version']) || !sums.has(`${dep.Path} ${dep.Version} ${dep.Sum}`)) fail();
  }
  const settings = Object.fromEntries(info.Settings.map(item => { exact(item, ['Key', 'Value']); return [item.Key, item.Value]; }));
  if (Object.keys(settings).length !== info.Settings.length) fail();
  const requiredSettings = { '-buildmode': 'exe', '-compiler': 'gc', '-trimpath': 'true',
    CGO_ENABLED: SPEC.cgoEnabled, GOARCH: SPEC.targetGOARCH, GOOS: SPEC.targetGOOS, GOARM64: 'v8.0' };
  if (Object.entries(requiredSettings).some(([key, value]) => settings[key] !== value)) fail();
  const vcs = ['vcs', 'vcs.revision', 'vcs.time', 'vcs.modified'];
  if (Object.keys(settings).some(key => !Object.hasOwn(requiredSettings, key) && !vcs.includes(key))) fail();
  if (vcs.some(key => Object.hasOwn(settings, key)) && (settings.vcs !== 'git'
    || !/^[a-f0-9]{40}$/u.test(settings['vcs.revision']) || !['true', 'false'].includes(settings['vcs.modified'])
    || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(settings['vcs.time']))) fail();
}

export async function createBrowserKernelPrivateNativeUpstreamPackageManifest(input) {
  if (arguments.length !== 1) fail();
  const paths = snapshotBrowserKernelExactRecord(input,
    ['binaryPath', 'buildReceiptPath', 'buildInfoPath', 'sourceReleasePath'], { fail, code: CODE, field: 'build package inputs' });
  const state = { files: new Map(), directories: new Map() };
  const retained = [];
  let source;
  try {
    for (const path of Object.values(paths)) inputPath(path);
    const readKeep = (path, maximum) => { const bytes = read(path, maximum, state); retained.push(bytes); return bytes; };
    const manifest = json(readKeep(paths.sourceReleasePath, 1024 * 1024), 'canonical');
    source = checkSourceRelease(manifest, state);
    const binary = readKeep(paths.binaryPath, MAX_BINARY);
    const receipt = json(readKeep(paths.buildReceiptPath, 1024 * 1024), 'compact');
    const info = json(readKeep(paths.buildInfoPath, 65536), 'go');
    checkReceipt(receipt, paths.binaryPath, binary, source.helpers, state);
    checkBuildInfo(info, embeddedBuildInfo(binary), receipt, source.helpers);
    if (!same(source.paths, sourceInventory(state))) fail();
    for (const [path, value] of state.files) if (!same(value, stat(path))) fail();
    for (const [path, value] of state.directories) if (!same(value, stat(path, true))) fail();
    const sources = SPEC.sourcePaths.map(path => Object.freeze({ path, bytes: source.helpers.get(basename(path)).length,
      sha256: hash(source.helpers.get(basename(path))) }));
    return Object.freeze({ schema: 'apc-private-native-upstream-release.v1', sourceReleaseSha256: source.sourceReleaseSha256,
      buildSpec: SPEC, sources: Object.freeze(sources), artifact: Object.freeze({ bytes: binary.length, sha256: hash(binary) }) });
  } catch (error) {
    if (error?.code === CODE) throw error;
    fail();
  } finally {
    for (const bytes of retained) bytes.fill(0);
    for (const bytes of source?.helpers.values() ?? []) bytes.fill(0);
  }
}
