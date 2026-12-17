import fs, { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setupDependencies, supportedNode, resolveChrome, windowsTar, system32, lookupExecutable,
  privilegeLevel, appArmorRestricted } from './apc-setup.mjs';
import { camoufoxVersion, addonVersion, installedReceiptMatches, installedGeoip } from './apc-install-receipt.mjs';
import { solverModelStatus } from './challenge-solver-models.mjs';
import { solverStateRoot } from './challenge-solver-setup.mjs';

// Native bindings can abort the process, so even a successful require must happen
// outside doctor. createRequire anchors module lookup to this absolute module URL,
// independent of the user's current directory. SQLite opens its lazy binding too.
function checkNative(d, name) {
  const script = `const nativeRequire = require('node:module').createRequire(${JSON.stringify(import.meta.url)});` +
    `const loaded = nativeRequire(${JSON.stringify(name)});` +
    (name === 'better-sqlite3' ? "new loaded(':memory:').close();" : '');
  d.exec(process.execPath, ['--input-type=commonjs', '-e', script], {
    encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL', windowsHide: true,
    shell: false, env: d.env, stdio: ['ignore', 'pipe', 'pipe'],
  });
}

// 0.10.15 item 5d, the deploy-time lock check (ruled late Nov: "the deploy-time lock check goes in the installed-engine
// doctor (not every start)", after the scan reader failed on a host where three packages were not installed as the lock said).
// Packages the lock names that a correct install may lack, each with why. Everything else missing is named.
export const EXPECTED_LOCK_ABSENCES = Object.freeze({
  'impit-linux-x64-musl': 'optional musl build of impit; a glibc install may skip it (its lock entry names no libc)',
  'tls-impersonate': 'optional TLS fingerprint helper; npm skips it where its native build fails, and APC runs without it',
  'ua-parser-js': 'a link to the engine\'s own vendor/ua-os-shim, not a registry package; some installs do not create the link',
});
// npm's own rule for os/cpu/libc lists: a "!name" excludes, any plain name restricts to those listed.
const lockListAllows = (list, value) => {
  if (!Array.isArray(list) || list.length === 0) return true;
  if (list.includes(`!${value}`)) return false;
  const only = list.filter(item => !String(item).startsWith('!'));
  return only.length === 0 || only.includes(value);
};
const hostLibc = () => {
  if (process.platform !== 'linux') return null;
  try { return process.report.getReport().header.glibcVersionRuntime ? 'glibc' : 'musl'; } catch { return null; }
};
const MAX_NAMED = 12;
/**
 * Read-only and offline: compares <engineRoot>/node_modules with <engineRoot>/package-lock.json (name, version, and the
 * integrity npm's hidden lockfile node_modules/.package-lock.json records). Expected absences: an optional package built for
 * another system (npm skips it), a dev package (a production install omits them), and EXPECTED_LOCK_ABSENCES.
 */
export function lockDrift(engineRoot) {
  const read = file => JSON.parse(fs.readFileSync(path.join(engineRoot, file), 'utf8'));
  let lock;
  try { lock = read('package-lock.json'); }
  catch (error) { return { state: error.code === 'ENOENT' ? 'no-lock' : 'unreadable', differ: [], expected: 0, checked: 0 }; }
  let hidden = {};
  try { hidden = read(path.join('node_modules', '.package-lock.json')).packages ?? {}; } catch { /* no installed integrity to compare */ }
  const libc = hostLibc();
  const differ = [];
  let expected = 0, checked = 0;
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    const at = key.lastIndexOf('node_modules/');
    if (at < 0 || !entry || typeof entry !== 'object') continue;
    const name = key.slice(at + 'node_modules/'.length);
    checked += 1;
    const absentOk = Object.hasOwn(EXPECTED_LOCK_ABSENCES, name) || entry.dev === true
      || (entry.optional === true && !(lockListAllows(entry.os, process.platform) && lockListAllows(entry.cpu, process.arch)
        && (libc === null || lockListAllows(entry.libc, libc))));
    if (entry.link === true) {
      let present = false;
      try { fs.lstatSync(path.join(engineRoot, key)); present = true; } catch { /* absent */ }
      if (!present) { if (absentOk) expected += 1; else differ.push(`${name} missing`); }
      continue;
    }
    let installed;
    try { installed = JSON.parse(fs.readFileSync(path.join(engineRoot, key, 'package.json'), 'utf8')).version; }
    catch {
      if (absentOk) expected += 1; else differ.push(`${name} missing`);
      continue;
    }
    if (entry.version && installed !== entry.version) { differ.push(`${name} version ${installed} != ${entry.version}`); continue; }
    const recorded = hidden[key]?.integrity;
    if (recorded && entry.integrity && recorded !== entry.integrity) differ.push(`${name} integrity differs`);
  }
  return { state: 'read', differ, expected, checked };
}

// Read-only: all machine interactions use the injected dependencies shared with setup.
export function doctorApc(options = {}) {
  const d = setupDependencies(options), checks = [];
  const add = (name, pass, detail, remedy, severity = 'error') =>
    checks.push({ name, pass, severity, detail, remedy: pass ? null : remedy });
  add('node', supportedNode(d.nodeVersion), d.nodeVersion, 'Install user-level Node 22.19.0 or newer.');
  let privilege = 'unknown';
  try { privilege = privilegeLevel(d); } catch { /* Report unknown as a warning. */ }
  const profilePaths = `state: ${d.paths.stateRoot}; browser: ${d.paths.browserCacheDir}; Camoufox: ${d.paths.camoufoxDir}; settings: ${d.paths.settingsFile}`;
  const privilegeDetail = privilege === 'unknown' ? 'unable to establish current privilege level'
    : privilege === 'high' ? `Windows High integrity; using profile paths: ${profilePaths}`
      : privilege === 'normal' ? 'normal user' : `${privilege} user`;
  add('user', privilege === 'normal', privilegeDetail, privilege === 'unknown'
    ? 'Check Windows System32 whoami.exe access to establish the current privilege level.'
    : privilege === 'high' ? 'Confirm these are the intended profile paths.' : 'Run APC as a normal user.',
  ['high', 'unknown'].includes(privilege) ? 'warning' : 'error');
  if (d.platform !== 'win32') {
    let prefix = d.npmPrefix;
    // npm writes a debug log under ~/.npm/_logs for every run; a read-only check leaves none (logs-max 0).
    try { prefix ??= String(d.exec('npm', ['prefix', '--global'], { encoding: 'utf8', shell: false, timeout: 5000,
      env: { ...d.env, npm_config_logs_max: '0' } })).trim(); }
    catch { /* The advisory below reports an unavailable prefix. */ }
    let writable = false;
    try {
      if (!prefix) throw Error('prefix unavailable');
      for (const directory of [d.join(prefix, 'lib', 'node_modules'), d.join(prefix, 'bin')]) {
        d.fs.accessSync(directory, constants.W_OK);
      }
      writable = true;
    } catch { /* Ownership of the prefix itself does not determine writability. */ }
    add('npm-prefix', writable, writable ? 'global npm module and binary directories are writable'
      : 'global npm module or binary directory is unavailable or not writable',
    'Use a user-owned npm prefix; reinstall without sudo.', 'warning');
  }
  const sourceBuild = d.platform === 'darwin' && d.arch === 'x64' || d.platform === 'win32' && d.arch === 'arm64';
  const tools = d.platform === 'darwin' ? [['xcode-select', ['-p']]]
    : d.platform === 'win32' ? [['python', ['--version']]]
      : [['cc', ['--version']], ['make', ['--version']], ['python3', ['--version']]];
  const fix = d.platform === 'darwin' ? 'Install Xcode Command Line Tools with xcode-select --install.'
    : d.platform === 'win32' ? 'Install Visual Studio Build Tools with C++ and Python.'
      : 'Install a C/C++ toolchain, make, python3 and unzip.';
  let buildToolsReady = true;
  for (const [command, args] of tools) {
    let pass = true;
    try {
      const executable = d.platform === 'win32'
        ? lookupExecutable(command, { env: d.env, platform: d.platform, existsSync: d.fs.existsSync.bind(d.fs) }) : command;
      if (!executable) throw Error(`${command} unavailable on PATH`);
      d.exec(executable, args, { encoding: 'utf8', shell: false, timeout: 5000, windowsHide: true });
    }
    catch { pass = false; buildToolsReady = false; }
    add('build-tool:' + command, pass, command, fix, sourceBuild ? 'error' : 'warning');
  }
  if (d.platform === 'win32') {
    let compiler = false;
    try {
      const root = d.env['ProgramFiles(x86)'] ?? d.env['PROGRAMFILES(X86)'] ?? d.env.ProgramFiles ?? d.env.PROGRAMFILES;
      if (!root || !path.win32.isAbsolute(root)) throw Error('Absolute Program Files path unavailable');
      const command = d.join(root, 'Microsoft Visual Studio', 'Installer', 'vswhere.exe');
      compiler = !!String(d.exec(command, ['-latest', '-products', '*', '-requires',
        'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath'],
      { encoding: 'utf8', shell: false, timeout: 5000, windowsHide: true })).trim();
    } catch { /* vswhere works outside the Developer shell too. */ }
    buildToolsReady &&= compiler;
    add('build-tool:visual-studio', compiler, 'Visual Studio C++ Build Tools discovered with vswhere', fix, sourceBuild ? 'error' : 'warning');
    let extractor = false;
    try { d.exec(windowsTar(d), ['--version'], { encoding: 'utf8', shell: false, timeout: 5000, windowsHide: true }); extractor = true; }
    catch { /* Do not fall back to an unrelated tar on PATH. */ }
    add('extractor:tar', extractor, 'Windows System32 archive extractor', 'Use Windows 10 1803 or newer with System32 tar.exe available.');
  }
  if (d.platform !== 'win32') {
    let extractor = false;
    try { d.exec('unzip', ['-v'], { encoding: 'utf8', shell: false, timeout: 5000 }); extractor = true; } catch {}
    add('extractor:unzip', extractor, 'ZIP archive extractor', 'Install unzip, then run apc setup.');
  }
  // SIGNINLANE01419 (VERIFY-2f91dc8af 4): impit is the account browser's native module (camoufox-js imports it when it
  // loads). A copy installed for another system (the owner's Linux PC held the Mac's) is named here, not left to the lane.
  for (const name of ['argon2', 'better-sqlite3', 'impit']) {
    let loaded = false, failure = '';
    try { checkNative(d, name); loaded = true; }
    // One line: a native child's own error can run to dozens of lines (impit's did); the first that says something is enough.
    catch (error) {
      const said = `${error.code ?? error.signal ?? error.message ?? 'child failed'}`.split('\n').map(line => line.trim())
        .find(line => line && !/^(?:Error:|Command failed:)?\s*$/u.test(line)) ?? 'child failed';
      failure = ` (${said.slice(0, 160)})`;
    }
    add(name, loaded && (name !== 'argon2' || !sourceBuild || buildToolsReady),
      `${name} native dependency ${loaded ? 'loads' : 'failed to load' + failure}${name === 'argon2' && sourceBuild ? `; source-build tools ${buildToolsReady ? 'available' : 'missing'}` : ''}`,
      `Reinstall APC dependencies for this Node version and platform (npm ci in the engine folder). ${sourceBuild ? fix : ''}`.trim());
  }
  // 0.10.15 item 5d: the installed packages match the engine's lock (names only; never installs or fixes anything).
  const engineRoot = options.engineRoot ?? fileURLToPath(new URL('..', import.meta.url));
  const drift = lockDrift(engineRoot);
  if (drift.state === 'read') {
    const shown = drift.differ.slice(0, MAX_NAMED).join('; ') + (drift.differ.length > MAX_NAMED ? `; and ${drift.differ.length - MAX_NAMED} more` : '');
    add('package-lock', drift.differ.length === 0, drift.differ.length === 0
      ? `${drift.checked - drift.expected} locked packages installed as package-lock.json says${drift.expected ? ` (${drift.expected} absent as expected for this system)` : ''}`
      : `${drift.differ.length} of ${drift.checked} locked packages differ from package-lock.json: ${shown}`,
    `Reinstall the engine's packages as its lock says: npm ci in ${engineRoot}`);
  } else {
    // An npm-packed install carries no package-lock.json: nothing to compare, said plainly.
    add('package-lock', drift.state === 'no-lock', drift.state === 'no-lock'
      ? `no package-lock.json in ${engineRoot}; nothing to compare` : `package-lock.json in ${engineRoot} could not be read`,
    `Restore the engine's package-lock.json, then npm ci in ${engineRoot}`, 'warning');
  }
  const chrome = resolveChrome(d);
  // SIGNINLANE01419 seal fix: a pinned-folder Chrome at or above the pin's major passes, as a host Chrome does (setup keeps it).
  const chromeMatches = !!chrome?.version && Number(chrome.version.split('.')[0]) >= Number(d.manifest.chrome.version.split('.')[0]);
  add('chrome', chromeMatches,
    `measured with ${d.manifest.measured.chrome}; yours is ${chrome?.version ?? 'missing'}`, 'Run apc setup or install supported host Chrome.');
  const installedCamoufox = camoufoxVersion(d);
  add('camoufox', installedCamoufox === d.manifest.camoufox.version,
    `installed ${installedCamoufox ?? 'missing'}; pinned ${d.manifest.camoufox.version}`, 'Run apc setup.');
  if (d.manifest.ubo.enabled !== false) {
    const installedAddon = addonVersion(d);
    add('ubo', installedAddon === d.manifest.ubo.version,
      `installed ${installedAddon ?? 'missing'}; pinned ${d.manifest.ubo.version}`, 'Run apc setup.');
  }
  const receiptMatches = installedReceiptMatches(d);
  add('install-receipt', receiptMatches, receiptMatches ? 'complete Camoufox asset digest receipt matches the release pin'
    : 'Camoufox asset digest receipt or installed assets are missing or differ from the release pin', 'Run apc setup.');
  // H6: installed without GeoIP (no verifiable copy at setup): a warning, never a failure.
  if (installedGeoip(d) === 'absent') {
    // SIGNINLANE01419 (a reviewer 14:45Z): network location off, said in plain words with why.
    add('geoip', false, 'Network location is off: GeoIP is not installed (setup could not fetch its pinned, verifiable copy), '
      + 'so Firefox devices take no location data from their network address',
      'The next apc setup retries GeoIP alone.', 'warning');
  }
  // SOLVERINSTALL01431: the challenge solver's models, which apc setup installs into the state root the owner reads.
  // A warning, never a failure: without them a challenge is handed to the person as before.
  let solver = { available: false, reason: 'state_root_unreadable' };
  try { solver = (d.solverModelStatus ?? solverModelStatus)({ stateRoot: d.paths.solverStateRoot ?? solverStateRoot({ env: d.env, settingsFile: d.paths.settingsFile }) }); }
  catch { /* reported as unreadable */ }
  add('solver-models', solver.available === true, solver.available === true ? `installed at ${solver.storeRoot}${solver.models?.clip ? ` (classifier ${solver.models.grid ?? solver.models.clip}${solver.models.grid ? `, check-kind ${solver.models.clip}` : ''})` : ''}`
    : `not available (${solver.reason})`, 'Run apc setup to install the solver models.', 'warning');
  // ENTRYHINTS1112 (the Advisor's healing term 3): how many sites are excluded from outside lookups because the person
  // may be signed in to them after an unclean end. A COUNT, never a host name: those hosts are the sites the person is
  // signed in to. A warning, never a failure. Read through an injected reader (d.entryPrivacyStatus) so the doctor's
  // own tests see a healthy machine and nothing reads a profile; with Entry hints off the reader touches nothing.
  // There is deliberately NO default reader here. The rebuilt list lives in the owner's memory; a doctor that guessed at
  // it from disk would report a healthy zero it cannot know. Without the injected reader the row says it could not look.
  let privacy = null;
  if (typeof d.entryPrivacyStatus === 'function') {
    try { privacy = d.entryPrivacyStatus({ settingsFile: d.paths.settingsFile }); } catch { privacy = { known: false, excluded: 0, detail: 'unreadable' }; }
  }
  if (privacy === null) add('entry-privacy', true, 'not checked here (run from the engine\'s own status)', null, 'warning');
  else add('entry-privacy', privacy.known === true, privacy.known === true
    ? (privacy.excluded > 0 ? `${privacy.excluded} site${privacy.excluded === 1 ? '' : 's'} excluded from outside lookups as possibly signed in; a sign-out clears each one` : 'no site is excluded as possibly signed in')
    : `sign-in list unknown after an unclean close${privacy.detail ? ` (${privacy.detail})` : ''}: outside lookups are off for every site until a sign-in is seen`,
  'Sign in to a site so the list is known again, or turn on "Rebuild sign-in list" in Engine settings.', 'warning');
  if (d.platform === 'linux') {
    let libraries = false;
    try { libraries = !!chrome?.executable && !/not found/.test(String(d.exec('ldd', [chrome.executable], { encoding: 'utf8', shell: false, timeout: 5000 }))); }
    catch { /* Report the fix without altering the sandbox. */ }
    add('linux-libraries', libraries, 'dynamic libraries', 'Run npx playwright install-deps chromium.');
    const restricted = appArmorRestricted(d, chrome);
    add('apparmor', !restricted, restricted ? 'Ubuntu restricts user namespaces for the selected browser' : 'selected browser has no detected AppArmor restriction',
      'Use a supported Chrome AppArmor profile that permits user namespaces, or ask the administrator to configure that profile.');
  }
  if (d.platform === 'win32') {
    let enabled = false;
    try { enabled = /LongPathsEnabled\s+REG_DWORD\s+0x1/i.test(String(d.exec(system32(d, 'reg.exe'), ['query',
      'HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem', '/v', 'LongPathsEnabled'], { encoding: 'utf8', shell: false, timeout: 5000, windowsHide: true }))); }
    catch { /* No registry edit is performed. */ }
    add('long-paths', enabled, 'Windows LongPathsEnabled', 'Ask the administrator to enable Windows long paths.');
  }
  return { schema: 'apc-doctor.v1', pass: checks.every(check => check.pass || check.severity === 'warning'), checks };
}
export const renderDoctor = (report, { json = false } = {}) => json ? JSON.stringify(report) : report.checks.map(check =>
  `${check.pass ? 'OK' : check.severity === 'warning' ? 'WARN' : 'FIX'} ${check.name}: ${check.detail}${check.remedy ? '\n  ' + check.remedy : ''}`).join('\n');

// H1 will route only the buyer command here; research-doctor keeps its existing handler.
export function doctorCommand(args = [], options = {}) {
  if (args.some(argument => argument !== '--json') || args.length > 1) {
    const error = Error('Usage: apc doctor [--json]');
    error.code = 'usage_error'; error.exitCode = 2; throw error;
  }
  const report = doctorApc(options);
  return { report, output: renderDoctor(report, { json: args.includes('--json') }), exitCode: report.pass ? 0 : 1 };
}
