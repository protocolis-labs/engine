import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { userInfo } from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const R3_BROWSER_SUPERVISOR_INIT_SCHEMA =
  'apc-no-auth-read-r3-browser-supervisor-init.v1';
export const R3_BROWSER_SUPERVISOR_READY_SCHEMA =
  'apc-no-auth-read-r3-browser-supervisor-ready.v1';
export const R3_BROWSER_SUPERVISOR_CLEANUP_SCHEMA =
  'apc-no-auth-read-r3-browser-supervisor-cleanup.v1';

const SHA256 = /^[a-f0-9]{64}$/u;
const SOURCE_PATH = realpathSync(fileURLToPath(import.meta.url));
const SOURCE_PROCESS_CWD = realpathSync(process.cwd());
const REQUIRE = createRequire(import.meta.url);
const PLAYWRIGHT_PACKAGE_PATH = REQUIRE.resolve('playwright-core/package.json');
const PLAYWRIGHT_PACKAGE_ROOT = realpathSync(path.dirname(PLAYWRIGHT_PACKAGE_PATH));
const PINNED_PLAYWRIGHT_VERSION = '1.60.0';
const PINNED_PLAYWRIGHT_TREE_SHA256 =
  '15611af2020bbc1e102e66700bfda22cfc72da1af938fea4c9c8d933be9cfa10';
const PINNED_BROWSER_EXECUTABLE_SHA256 =
  '2447c7bdea8e8ad38b52594f1ba53e18821c05445e8a07ad1cf3b0f23931d89d';
const PINNED_BROWSER_EXECUTABLE_PATH = path.join(
  SOURCE_PROCESS_CWD,
  'work/browser-kernel-b0/chrome-mac-arm64/chrome-mac-arm64',
  'Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
);
const STATE_ROOT = path.join(
  userInfo().homedir, '.local', 'state', 'uwc', 'r3-source-owned',
  'exp207-browser-kernel', 'browser-supervisor',
);
const INIT_TIMEOUT_MS = 5_000;
const BROWSER_LIFETIME_MS = 45_000;
const GRACEFUL_CLOSE_MS = process.env.NODE_TEST_CONTEXT ? 50 : 3_000;
const FORCE_CLOSE_MS = process.env.NODE_TEST_CONTEXT ? 500 : 5_000;
const LAUNCH_CLEANUP_MS = 12_000;
const PROCESS_GROUP_OBSERVATION_ATTEMPTS = process.env.NODE_TEST_CONTEXT ? 4 : 21;
const PROCESS_GROUP_OBSERVATION_INTERVAL_MS = process.env.NODE_TEST_CONTEXT ? 25 : 50;
const SUPERVISOR_NOW = Date.now.bind(Date);
const SUPERVISOR_SET_TIMEOUT = globalThis.setTimeout.bind(globalThis);
const SUPERVISOR_CLEAR_TIMEOUT = globalThis.clearTimeout.bind(globalThis);

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value).sort().map(key =>
    `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function directoryTreeSha256(rootPath) {
  const entries = [];
  const visit = (directory, relativeDirectory = '') => {
    for (const name of readdirSync(directory).sort()) {
      const absolute = path.join(directory, name);
      const relative = path.posix.join(relativeDirectory, name);
      const metadata = lstatSync(absolute);
      if (metadata.isSymbolicLink()) throw new Error('playwright tree contains a symbolic link');
      if (metadata.isDirectory()) visit(absolute, relative);
      else if (metadata.isFile()) {
        entries.push({
          path: relative, bytes: metadata.size,
          sha256: sha256(readFileSync(absolute)),
        });
      } else throw new Error('playwright tree contains an unsupported entry');
    }
  };
  visit(rootPath);
  return domainDigest('APC-PLAYWRIGHT-CORE-INSTALLED-TREE-V1', entries);
}

function exact(value, keys, label) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    throw new Error(`${label} has an invalid fixed shape`);
  }
  return value;
}

function checkedDigest(value, label) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    throw new Error(`${label} is not a lowercase SHA-256 digest`);
  }
  return value;
}

function statePaths(runtimeIdentitySha256) {
  return {
    root: STATE_ROOT,
    launchMarkerPath: path.join(STATE_ROOT, `${runtimeIdentitySha256}.launch.json`),
    processMarkerPath: path.join(STATE_ROOT, `${runtimeIdentitySha256}.process.json`),
    cleanupReceiptPath: path.join(STATE_ROOT, `${runtimeIdentitySha256}.cleanup.json`),
    temporaryRoot: path.join(STATE_ROOT, `${runtimeIdentitySha256}.tmp`),
  };
}

function processTable() {
  const output = execFileSync(
    '/bin/ps', ['-axo', 'pid=,ppid=,pgid=,lstart=,command='],
    { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 2_000 },
  );
  if (output.trim() === '') return [];
  const seenPids = new Set();
  return output.trimEnd().split('\n').map(line => {
    const match = line.match(/^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.{24})\s+(.*)$/u);
    if (!match) throw new Error('browser process observation row is malformed');
    const row = {
      pid: Number(match[1]),
      ppid: Number(match[2]),
      pgid: Number(match[3]),
      startedAt: match[4],
      command: match[5],
    };
    if (!Number.isSafeInteger(row.pid) || row.pid < 1
      || !Number.isSafeInteger(row.ppid) || row.ppid < 0
      || !Number.isSafeInteger(row.pgid) || row.pgid < 1
      || row.startedAt.length !== 24 || row.command.length < 1
      || seenPids.has(row.pid)) {
      throw new Error('browser process observation row is invalid');
    }
    seenPids.add(row.pid);
    return row;
  });
}

function processIdentity(row) {
  return domainDigest('APC-R3-BROWSER-SUPERVISOR-PROCESS-IDENTITY-V1', row);
}

function stableProcessIdentity(row) {
  return domainDigest('APC-R3-BROWSER-SUPERVISOR-STABLE-PROCESS-IDENTITY-V1', {
    pid: row.pid,
    startedAt: row.startedAt,
    command: row.command,
  });
}

function descendantRows(rows, rootPid) {
  const childrenByParent = new Map();
  for (const row of rows) {
    const children = childrenByParent.get(row.ppid) ?? [];
    children.push(row);
    childrenByParent.set(row.ppid, children);
  }
  for (const children of childrenByParent.values()) {
    children.sort((left, right) => left.pid - right.pid);
  }
  const descendants = [];
  const visited = new Set([rootPid]);
  const pending = [rootPid];
  while (pending.length > 0) {
    const parentPid = pending.shift();
    for (const child of childrenByParent.get(parentPid) ?? []) {
      if (visited.has(child.pid)) {
        throw new Error('browser process observation contains an ancestry cycle');
      }
      visited.add(child.pid);
      descendants.push(child);
      pending.push(child.pid);
    }
  }
  return descendants;
}

function containmentTokenSha256() {
  if (activePaths === null || runtimeIdentitySha256 === null) {
    throw new Error('browser containment token is unavailable');
  }
  return domainDigest('APC-R3-BROWSER-SUPERVISOR-CONTAINMENT-TOKEN-V1', {
    runtimeIdentitySha256,
    temporaryRoot: activePaths.temporaryRoot,
  });
}

function rememberBrowserProcesses(rows, marker, { requireRoot }) {
  const root = rows.find(row => row.pid === marker.browserRootPid);
  if (root && processIdentity(root) !== marker.browserRootIdentitySha256) {
    return { resolved: true, identityMismatch: true };
  }
  if (requireRoot && !root) return { resolved: false, identityMismatch: false };
  const candidates = new Map();
  if (root) {
    const ancestry = descendantRows(rows, marker.browserRootPid);
    if (ancestry.some(row => !row.command.includes(activePaths.temporaryRoot))) {
      return { resolved: true, identityMismatch: true };
    }
    for (const row of ancestry) {
      candidates.set(row.pid, row);
    }
  }
  for (const row of rows) {
    if (row.pid !== marker.browserRootPid
      && row.command.includes(activePaths.temporaryRoot)) {
      candidates.set(row.pid, row);
    }
  }
  for (const row of candidates.values()) {
    const identity = stableProcessIdentity(row);
    const prior = browserTrackedDescendants.get(row.pid);
    if (prior !== undefined && prior !== identity) {
      return { resolved: true, identityMismatch: true };
    }
    browserTrackedDescendants.set(row.pid, identity);
  }
  return { resolved: true, identityMismatch: false };
}

function trackedDescendantReceipt() {
  const identities = [...browserTrackedDescendants.entries()]
    .sort(([left], [right]) => left - right)
    .map(([pid, identitySha256]) => ({ pid, identitySha256 }));
  return {
    browserTrackedDescendantCount: identities.length,
    browserTrackedDescendantSetSha256: domainDigest(
      'APC-R3-BROWSER-SUPERVISOR-TRACKED-DESCENDANTS-V1', identities,
    ),
  };
}

async function observeLaunchedBrowserProcess(pid) {
  for (let index = 0; index < PROCESS_GROUP_OBSERVATION_ATTEMPTS; index += 1) {
    const rows = processTable();
    const row = rows.find(candidate => candidate.pid === pid);
    if (row) {
      if (row.pgid !== pid) {
        throw new Error('browser root is not the observed detached process-group leader');
      }
      if (row.ppid !== process.pid) {
        throw new Error('browser root is not a direct child of its source-owned supervisor');
      }
      if (!row.command.includes(activePaths.temporaryRoot)) {
        throw new Error('browser root lacks its unique source-owned containment token');
      }
      const marker = {
        schema: 'apc-no-auth-read-r3-browser-supervisor-process.v1',
        runtimeIdentitySha256,
        cleanupNonceSha256,
        supervisorSourceSha256,
        browserRootPid: row.pid,
        browserRootParentPid: row.ppid,
        browserProcessGroupId: row.pgid,
        browserRootIdentitySha256: processIdentity(row),
        browserContainmentTokenSha256: containmentTokenSha256(),
        observedAtMs: SUPERVISOR_NOW(),
        candidateOnly: true,
        grantsAuthority: false,
        browserAuthority: false,
      };
      const initialTree = rememberBrowserProcesses(rows, marker, { requireRoot: true });
      if (!initialTree.resolved || initialTree.identityMismatch) {
        throw new Error('browser descendant ancestry was not observed at launch');
      }
      return marker;
    }
    if (index + 1 < PROCESS_GROUP_OBSERVATION_ATTEMPTS) {
      await new Promise(resolve => SUPERVISOR_SET_TIMEOUT(
        resolve, PROCESS_GROUP_OBSERVATION_INTERVAL_MS,
      ));
    }
  }
  throw new Error('browser root was not visible to bounded process observation');
}

async function observeBrowserProcessTreeGone(preCloseObservation) {
  if (browserProcessMarker === null) {
    return {
      browserProcessGroupGone: !browserLaunchAttempted,
      browserDescendantProcessesGone: !browserLaunchAttempted,
      browserProcessObservationResolved: !browserLaunchAttempted,
      browserProcessIdentityMismatch: false,
    };
  }
  let lastBrowserProcessGroupGone = false;
  let lastBrowserDescendantProcessesGone = false;
  let everyBrowserProcessGroupObservationClear = true;
  let everyBrowserDescendantObservationClear = true;
  for (let index = 0; index < PROCESS_GROUP_OBSERVATION_ATTEMPTS; index += 1) {
    let rows;
    try { rows = processTable(); } catch {
      return {
        browserProcessGroupGone: false,
        browserDescendantProcessesGone: false,
        browserProcessObservationResolved: false,
        browserProcessIdentityMismatch: false,
      };
    }
    const root = rows.find(row => row.pid === browserProcessMarker.browserRootPid);
    const liveRootMismatch = root
      && processIdentity(root) !== browserProcessMarker.browserRootIdentitySha256;
    const currentTree = rememberBrowserProcesses(
      rows, browserProcessMarker, { requireRoot: false },
    );
    let descendantIdentityMismatch = currentTree.identityMismatch;
    let liveTrackedDescendant = false;
    for (const [pid, identitySha256] of browserTrackedDescendants) {
      const row = rows.find(candidate => candidate.pid === pid);
      if (!row) continue;
      if (stableProcessIdentity(row) !== identitySha256) {
        descendantIdentityMismatch = true;
      } else {
        liveTrackedDescendant = true;
      }
    }
    const identityMismatch = preCloseObservation.identityMismatch
      || liveRootMismatch || descendantIdentityMismatch;
    if (identityMismatch) {
      return {
        browserProcessGroupGone: false,
        browserDescendantProcessesGone: false,
        browserProcessObservationResolved: true,
        browserProcessIdentityMismatch: true,
      };
    }
    const browserProcessGroupGone = !rows.some(
      row => row.pgid === browserProcessMarker.browserProcessGroupId,
    );
    const browserDescendantProcessesGone = !liveTrackedDescendant;
    lastBrowserProcessGroupGone = browserProcessGroupGone;
    lastBrowserDescendantProcessesGone = browserDescendantProcessesGone;
    everyBrowserProcessGroupObservationClear = everyBrowserProcessGroupObservationClear
      && browserProcessGroupGone;
    everyBrowserDescendantObservationClear = everyBrowserDescendantObservationClear
      && browserDescendantProcessesGone;
    if (index + 1 < PROCESS_GROUP_OBSERVATION_ATTEMPTS) {
      await new Promise(resolve => SUPERVISOR_SET_TIMEOUT(
        resolve, PROCESS_GROUP_OBSERVATION_INTERVAL_MS,
      ));
    }
  }
  return {
    browserProcessGroupGone: everyBrowserProcessGroupObservationClear
      && lastBrowserProcessGroupGone,
    browserDescendantProcessesGone: everyBrowserDescendantObservationClear
      && lastBrowserDescendantProcessesGone,
    browserProcessObservationResolved: preCloseObservation.resolved,
    browserProcessIdentityMismatch: false,
  };
}

function ensureStateRoot() {
  mkdirSync(STATE_ROOT, { recursive: true, mode: 0o700 });
  chmodSync(STATE_ROOT, 0o700);
  const metadata = lstatSync(STATE_ROOT);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()
    || (metadata.mode & 0o077) !== 0) {
    throw new Error('browser supervisor state root is not a private directory');
  }
}

function writeExclusiveDurable(filePath, value) {
  const temporaryPath = path.join(
    path.dirname(filePath),
    `.${path.basename(filePath)}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`,
  );
  let descriptor;
  try {
    descriptor = openSync(temporaryPath, 'wx', 0o600);
    writeFileSync(descriptor, `${canonicalJson(value)}\n`);
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;
    linkSync(temporaryPath, filePath);
    const directoryDescriptor = openSync(path.dirname(filePath), 'r');
    try { fsyncSync(directoryDescriptor); } finally { closeSync(directoryDescriptor); }
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
    try { unlinkSync(temporaryPath); } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }
}

function settleWithin(promise, timeoutMs, label) {
  let timeout;
  return Promise.race([
    Promise.resolve(promise),
    new Promise((resolve, reject) => {
      timeout = SUPERVISOR_SET_TIMEOUT(
        () => reject(new Error(`${label} timed out`)), timeoutMs,
      );
    }),
  ]).finally(() => SUPERVISOR_CLEAR_TIMEOUT(timeout));
}

function send(message) {
  if (typeof process.send !== 'function' || !process.connected) return Promise.resolve(false);
  return new Promise(resolve => {
    process.send(message, error => resolve(error == null));
  });
}

let browserServer = null;
let browserProcess = null;
let browserLaunchAttempted = false;
let browserProcessMarker = null;
let browserProcessMarkerDurable = false;
const browserTrackedDescendants = new Map();
let activePaths = null;
let cleanupPromise = null;
let cleanupNonceSha256 = null;
let initialized = false;
let initializationPromise = null;
let lifetimeTimer = null;
let launchPromise = null;
let launchSettled = true;
let profileArtifactCount = 0;
let runtimeIdentitySha256 = null;
let supervisorSourceSha256 = sha256(readFileSync(SOURCE_PATH));

async function cleanup(reason) {
  if (cleanupPromise !== null) return cleanupPromise;
  cleanupPromise = (async () => {
    if (lifetimeTimer !== null) SUPERVISOR_CLEAR_TIMEOUT(lifetimeTimer);
    let browserServerCloseResolved = browserServer === null;
    let browserServerKillInvoked = false;
    let browserServerKillResolved = false;
    if (launchPromise !== null && browserServer === null) {
      try { await settleWithin(launchPromise, LAUNCH_CLEANUP_MS, 'browser launch'); } catch {}
    }
    let preCloseObservation = {
      resolved: !browserLaunchAttempted,
      identityMismatch: false,
    };
    if (browserProcessMarker !== null) {
      try {
        preCloseObservation = rememberBrowserProcesses(
          processTable(), browserProcessMarker, { requireRoot: true },
        );
      } catch {
        preCloseObservation = { resolved: false, identityMismatch: false };
      }
    }
    if (browserServer !== null) {
      try {
        await settleWithin(browserServer.close(), GRACEFUL_CLOSE_MS, 'browser server close');
        browserServerCloseResolved = true;
      } catch {
        browserServerKillInvoked = true;
        try {
          await settleWithin(browserServer.kill(), FORCE_CLOSE_MS, 'browser server kill');
          browserServerKillResolved = true;
        } catch {}
      }
    }
    const browserProcessStarted = browserProcess !== null;
    const browserProcessExited = launchSettled && (browserProcessStarted
      ? browserProcess.exitCode !== null || browserProcess.signalCode !== null
      : !browserLaunchAttempted);
    let processObservation = await observeBrowserProcessTreeGone(preCloseObservation);
    const paths = activePaths;
    let temporaryRootRemoved = paths === null;
    if (paths !== null && launchSettled
      && processObservation.browserProcessObservationResolved
      && processObservation.browserProcessGroupGone
      && processObservation.browserDescendantProcessesGone
      && !processObservation.browserProcessIdentityMismatch) {
      try {
        if (existsSync(paths.temporaryRoot)) {
          const resolvedRoot = realpathSync(paths.temporaryRoot);
          if (resolvedRoot !== paths.temporaryRoot
            || path.dirname(resolvedRoot) !== paths.root) {
            throw new Error('browser supervisor temporary root changed identity');
          }
          rmSync(paths.temporaryRoot, { recursive: true, force: true });
        }
        temporaryRootRemoved = !existsSync(paths.temporaryRoot);
      } catch {}
    }
    if (temporaryRootRemoved && browserProcessMarker !== null) {
      processObservation = await observeBrowserProcessTreeGone(preCloseObservation);
    }
    const descendantReceipt = trackedDescendantReceipt();
    const browserProcessMarkerSha256 = browserProcessMarker === null
      ? null
      : domainDigest('APC-R3-BROWSER-SUPERVISOR-PROCESS-MARKER-V1', browserProcessMarker);
    const cleanupStatus = browserProcessExited
      && processObservation.browserProcessObservationResolved
      && processObservation.browserProcessGroupGone
      && processObservation.browserDescendantProcessesGone
      && !processObservation.browserProcessIdentityMismatch
      && temporaryRootRemoved
      && (browserProcessStarted ? browserProcessMarkerDurable : !browserLaunchAttempted)
      ? 'clean' : 'failed';
    const receipt = {
      schema: R3_BROWSER_SUPERVISOR_CLEANUP_SCHEMA,
      runtimeIdentitySha256,
      cleanupNonceSha256,
      supervisorSourceSha256,
      reason,
      browserLaunchAttempted,
      browserProcessStarted,
      browserProcessExited,
      browserProcessGroupGone: processObservation.browserProcessGroupGone,
      browserDescendantProcessesGone:
        processObservation.browserDescendantProcessesGone,
      browserProcessObservationResolved:
        processObservation.browserProcessObservationResolved,
      browserProcessIdentityMismatch: processObservation.browserProcessIdentityMismatch,
      browserProcessMarkerSha256,
      ...descendantReceipt,
      browserServerCloseResolved,
      browserServerKillInvoked,
      browserServerKillResolved,
      profileArtifactCount,
      temporaryRootRemoved,
      cleanupStatus,
      completedAtMs: SUPERVISOR_NOW(),
      candidateOnly: true,
      grantsAuthority: false,
      browserAuthority: false,
    };
    if (paths !== null && cleanupNonceSha256 !== null) {
      try { writeExclusiveDurable(paths.cleanupReceiptPath, receipt); } catch {
        receipt.cleanupStatus = 'failed';
      }
    }
    await send({
      schema: 'apc-no-auth-read-r3-browser-supervisor-cleanup-message.v1', receipt,
    });
    return receipt;
  })();
  return cleanupPromise;
}

async function initialize(message) {
  if (initialized) throw new Error('browser supervisor was already initialized');
  initialized = true;
  exact(message, [
    'cleanupNonceSha256', 'runtimeIdentitySha256', 'schema',
    'supervisorSourceSha256',
  ], 'browser supervisor init');
  if (message.schema !== R3_BROWSER_SUPERVISOR_INIT_SCHEMA) {
    throw new Error('browser supervisor init schema is invalid');
  }
  runtimeIdentitySha256 = checkedDigest(
    message.runtimeIdentitySha256, 'runtime identity',
  );
  cleanupNonceSha256 = checkedDigest(message.cleanupNonceSha256, 'cleanup nonce');
  if (checkedDigest(message.supervisorSourceSha256, 'supervisor source')
    !== supervisorSourceSha256) {
    throw new Error('browser supervisor source differs from its source-owner pin');
  }
  ensureStateRoot();
  const paths = statePaths(runtimeIdentitySha256);
  activePaths = paths;
  if (existsSync(paths.launchMarkerPath) || existsSync(paths.processMarkerPath)
    || existsSync(paths.cleanupReceiptPath) || existsSync(paths.temporaryRoot)) {
    throw new Error('browser supervisor runtime identity was already consumed');
  }
  mkdirSync(paths.temporaryRoot, { mode: 0o700 });
  chmodSync(paths.temporaryRoot, 0o700);
  writeExclusiveDurable(paths.launchMarkerPath, {
    schema: 'apc-no-auth-read-r3-browser-supervisor-launch.v1',
    runtimeIdentitySha256,
    cleanupNonceSha256,
    supervisorSourceSha256,
    supervisorPid: process.pid,
    startedAtMs: SUPERVISOR_NOW(),
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
  process.env.TMPDIR = paths.temporaryRoot;
  const packageJson = JSON.parse(readFileSync(PLAYWRIGHT_PACKAGE_PATH, 'utf8'));
  if (packageJson.version !== PINNED_PLAYWRIGHT_VERSION
    || directoryTreeSha256(PLAYWRIGHT_PACKAGE_ROOT) !== PINNED_PLAYWRIGHT_TREE_SHA256
    || !statSync(PINNED_BROWSER_EXECUTABLE_PATH).isFile()
    || lstatSync(PINNED_BROWSER_EXECUTABLE_PATH).isSymbolicLink()
    || sha256(readFileSync(PINNED_BROWSER_EXECUTABLE_PATH))
      !== PINNED_BROWSER_EXECUTABLE_SHA256) {
    throw new Error('browser supervisor runtime pins differ');
  }
  const { chromium } = await import('playwright-core');
  browserLaunchAttempted = true;
  launchSettled = false;
  launchPromise = chromium.launchServer({
    executablePath: PINNED_BROWSER_EXECUTABLE_PATH,
    headless: true,
    chromiumSandbox: true,
    host: '127.0.0.1',
    port: 0,
    timeout: 10_000,
    handleSIGHUP: true,
    handleSIGINT: true,
    handleSIGTERM: true,
    ignoreDefaultArgs: ['--enable-unsafe-swiftshader'],
    args: [
      '--disable-background-networking', '--disable-breakpad',
      '--disable-component-update', '--disable-default-apps', '--disable-sync',
      '--metrics-recording-only', '--no-first-run',
    ],
  }).then(server => {
    browserServer = server;
    browserProcess = server.process();
    return server;
  }).finally(() => { launchSettled = true; });
  browserServer = await launchPromise;
  browserProcessMarker = await observeLaunchedBrowserProcess(browserProcess.pid);
  writeExclusiveDurable(paths.processMarkerPath, browserProcessMarker);
  browserProcessMarkerDurable = true;
  profileArtifactCount = readdirSync(paths.temporaryRoot)
    .filter(name => name.startsWith('playwright_chromiumdev_profile-')).length;
  if (profileArtifactCount < 1 || !browserProcess?.pid) {
    throw new Error('browser supervisor did not observe its owned process and profile');
  }
  lifetimeTimer = SUPERVISOR_SET_TIMEOUT(() => {
    cleanup('lifetime_deadline').finally(() => process.exitCode = 1);
  }, BROWSER_LIFETIME_MS);
  const endpoint = new URL(browserServer.wsEndpoint());
  if (endpoint.protocol !== 'ws:' || endpoint.hostname !== '127.0.0.1'
    || endpoint.username !== '' || endpoint.password !== '') {
    throw new Error('browser supervisor endpoint escaped numeric loopback');
  }
  await send({
    schema: R3_BROWSER_SUPERVISOR_READY_SCHEMA,
    runtimeIdentitySha256,
    cleanupNonceSha256,
    supervisorSourceSha256,
    endpoint: endpoint.href,
    profileArtifactCount,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

async function initializeTestFixture(message) {
  if (!process.env.NODE_TEST_CONTEXT || initialized) {
    throw new Error('browser supervisor test fixture is unavailable');
  }
  initialized = true;
  exact(message, [
    'cleanupNonceSha256', 'runtimeIdentitySha256', 'schema',
    'supervisorSourceSha256', 'testRoot', 'testScenario',
  ], 'browser supervisor test init');
  if (message.schema !== 'apc-no-auth-read-r3-browser-supervisor-test-init.v1') {
    throw new Error('browser supervisor test init schema is invalid');
  }
  runtimeIdentitySha256 = checkedDigest(
    message.runtimeIdentitySha256, 'runtime identity',
  );
  cleanupNonceSha256 = checkedDigest(message.cleanupNonceSha256, 'cleanup nonce');
  if (checkedDigest(message.supervisorSourceSha256, 'supervisor source')
    !== supervisorSourceSha256) {
    throw new Error('browser supervisor source differs from its test pin');
  }
  if (typeof message.testRoot !== 'string' || !path.isAbsolute(message.testRoot)) {
    throw new Error('browser supervisor test root must be absolute');
  }
  if (!new Set([
    'forced_cleanup', 'late_escaped_descendant', 'orphan_descendant',
    'partial_launch_rejection',
  ]).has(message.testScenario)) {
    throw new Error('browser supervisor test scenario is invalid');
  }
  const testRoot = realpathSync(message.testRoot);
  const testContainmentRoot = realpathSync(path.resolve(
    SOURCE_PROCESS_CWD, 'work', 'r3-supervisor-tests',
  ));
  if (!testRoot.startsWith(`${testContainmentRoot}${path.sep}`)) {
    throw new Error('browser supervisor test root escaped disposable work');
  }
  const rootMetadata = lstatSync(testRoot);
  if (!rootMetadata.isDirectory() || rootMetadata.isSymbolicLink()) {
    throw new Error('browser supervisor test root changed identity');
  }
  activePaths = {
    root: testRoot,
    launchMarkerPath: path.join(testRoot, `${runtimeIdentitySha256}.launch.json`),
    processMarkerPath: path.join(testRoot, `${runtimeIdentitySha256}.process.json`),
    cleanupReceiptPath: path.join(testRoot, `${runtimeIdentitySha256}.cleanup.json`),
    temporaryRoot: path.join(testRoot, `${runtimeIdentitySha256}.tmp`),
  };
  mkdirSync(activePaths.temporaryRoot, { mode: 0o700 });
  writeFileSync(path.join(activePaths.temporaryRoot, 'playwright_chromiumdev_profile-fixture'),
    'test-only profile artifact\n', { mode: 0o600 });
  profileArtifactCount = 1;
  writeExclusiveDurable(activePaths.launchMarkerPath, {
    schema: 'apc-no-auth-read-r3-browser-supervisor-launch.v1',
    runtimeIdentitySha256,
    cleanupNonceSha256,
    supervisorSourceSha256,
    supervisorPid: process.pid,
    startedAtMs: SUPERVISOR_NOW(),
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
  if (message.testScenario === 'partial_launch_rejection') {
    browserLaunchAttempted = true;
    throw new Error('test-only partial launch rejection');
  }
  const orphanFixtureSource = [
    "const { spawn } = require('node:child_process');",
    "const child = spawn(process.execPath,",
    "  ['-e', 'setInterval(() => {}, 1000)', process.argv[1]],",
    "  { detached: true, stdio: 'ignore' });",
    'child.unref();',
    "process.stdout.write(`${child.pid}\\n`);",
    'setInterval(() => {}, 1000);',
  ].join('\n');
  const lateEscapedIntermediateSource = [
    "const { spawn } = require('node:child_process');",
    "const { writeFileSync } = require('node:fs');",
    'setTimeout(() => {',
    '  const token = process.env.APC_TEST_CONTAINMENT_TOKEN;',
    '  const pidPath = process.env.APC_TEST_DESCENDANT_PID_PATH;',
    "  const child = spawn(process.execPath,",
    "    ['-e', 'setInterval(() => {}, 1000)', token],",
    "    { detached: true, stdio: 'ignore' });",
    '  child.unref();',
    "  writeFileSync(pidPath, `${child.pid}\\n`, { mode: 0o600 });",
    '  process.exit(0);',
    '}, 60);',
    'setInterval(() => {}, 1000);',
  ].join('\n');
  const lateEscapedFixtureSource = [
    "const { spawn } = require('node:child_process');",
    `const intermediateSource = ${JSON.stringify(lateEscapedIntermediateSource)};`,
    "process.on('SIGTERM', () => {",
    "  const child = spawn(process.execPath,",
    "    ['-e', intermediateSource],",
    "    { detached: true, stdio: 'ignore', env: {",
    "      ...process.env, APC_TEST_CONTAINMENT_TOKEN: process.argv[1],",
    "      APC_TEST_DESCENDANT_PID_PATH: process.argv[2],",
    '    } });',
    '  child.unref();',
    '  process.exit(0);',
    '});',
    'setInterval(() => {}, 1000);',
  ].join('\n');
  const lateDescendantPidPath = path.join(
    activePaths.root, `${runtimeIdentitySha256}.late-descendant.pid`,
  );
  browserLaunchAttempted = true;
  const fixtureArguments = message.testScenario === 'orphan_descendant'
    ? ['-e', orphanFixtureSource, activePaths.temporaryRoot]
    : message.testScenario === 'late_escaped_descendant'
      ? ['-e', lateEscapedFixtureSource, activePaths.temporaryRoot,
        lateDescendantPidPath]
      : ['-e', 'setInterval(() => {}, 1000)', activePaths.temporaryRoot];
  browserProcess = spawn(process.execPath, fixtureArguments, {
    detached: true,
    env: {
      HOME: userInfo().homedir,
      PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
      LANG: 'C', LC_ALL: 'C',
    },
    stdio: message.testScenario === 'orphan_descendant'
      ? ['ignore', 'pipe', 'ignore'] : 'ignore',
  });
  if (!browserProcess.pid) throw new Error('browser supervisor fixture did not start');
  const fixtureExit = new Promise(resolve => browserProcess.once('exit', resolve));
  browserProcessMarker = await observeLaunchedBrowserProcess(browserProcess.pid);
  writeExclusiveDurable(activePaths.processMarkerPath, browserProcessMarker);
  browserProcessMarkerDurable = true;
  let fixtureDescendantPid = null;
  let fixtureDescendantProcessGroupId = null;
  if (message.testScenario === 'orphan_descendant') {
    fixtureDescendantPid = await settleWithin(new Promise((resolve, reject) => {
      let value = '';
      browserProcess.stdout.setEncoding('utf8');
      browserProcess.stdout.on('data', chunk => {
        value += chunk;
        const newline = value.indexOf('\n');
        if (newline < 0) return;
        const line = value.slice(0, newline);
        if (!/^\d+$/u.test(line)) return;
        const pid = Number(line);
        if (!Number.isSafeInteger(pid) || pid < 1) {
          reject(new Error('browser supervisor descendant pid is invalid'));
          return;
        }
        resolve(pid);
      });
      browserProcess.stdout.once('error', reject);
    }), 1_000, 'browser supervisor descendant fixture');
    const descendantObservation = await settleWithin((async () => {
      for (let index = 0; index < PROCESS_GROUP_OBSERVATION_ATTEMPTS; index += 1) {
        const rows = processTable();
        const row = rows.find(candidate => candidate.pid === fixtureDescendantPid);
        if (row && row.ppid === browserProcess.pid && row.pgid === row.pid) return row;
        if (index + 1 < PROCESS_GROUP_OBSERVATION_ATTEMPTS) {
          await new Promise(resolve => SUPERVISOR_SET_TIMEOUT(
            resolve, PROCESS_GROUP_OBSERVATION_INTERVAL_MS,
          ));
        }
      }
      throw new Error('escaped browser descendant was not observed');
    })(), 1_000, 'escaped browser descendant observation');
    fixtureDescendantProcessGroupId = descendantObservation.pgid;
    const descendantTree = rememberBrowserProcesses(
      processTable(), browserProcessMarker, { requireRoot: true },
    );
    if (!descendantTree.resolved || descendantTree.identityMismatch) {
      throw new Error('escaped browser descendant ancestry was not bound');
    }
  }
  browserServer = {
    close: new Set(['late_escaped_descendant', 'orphan_descendant'])
      .has(message.testScenario)
      ? async () => {
        if (browserProcess.exitCode === null && browserProcess.signalCode === null) {
          browserProcess.kill('SIGTERM');
        }
        await fixtureExit;
      }
      : () => new Promise(() => {}),
    kill: async () => {
      if (browserProcess.exitCode === null && browserProcess.signalCode === null) {
        browserProcess.kill('SIGKILL');
      }
      await fixtureExit;
    },
  };
  launchSettled = true;
  lifetimeTimer = SUPERVISOR_SET_TIMEOUT(() => {
    cleanup('lifetime_deadline').finally(() => process.exitCode = 1);
  }, BROWSER_LIFETIME_MS);
  await send({
    schema: 'apc-no-auth-read-r3-browser-supervisor-test-ready.v1',
    fixturePid: browserProcess.pid,
    fixtureDescendantPid,
    fixtureDescendantProcessGroupId,
    lateDescendantPidPath: message.testScenario === 'late_escaped_descendant'
      ? lateDescendantPidPath : null,
    runtimeIdentitySha256,
    cleanupNonceSha256,
    supervisorSourceSha256,
  });
}

if (typeof process.send === 'function') {
  const initTimer = SUPERVISOR_SET_TIMEOUT(() => {
    initialized = true;
    cleanup('init_deadline').finally(() => {
      process.exitCode = 1;
      if (process.connected) process.disconnect();
    });
  }, INIT_TIMEOUT_MS);
  process.once('message', message => {
    SUPERVISOR_CLEAR_TIMEOUT(initTimer);
    initializationPromise = process.env.NODE_TEST_CONTEXT
      && message?.schema === 'apc-no-auth-read-r3-browser-supervisor-test-init.v1'
      ? initializeTestFixture(message)
      : initialize(message);
    initializationPromise.catch(async error => {
      const receipt = await cleanup('launch_failure');
      await send({
        schema: 'apc-no-auth-read-r3-browser-supervisor-failure.v1',
        errorCodeSha256: sha256(error?.code ?? error?.name ?? 'error'),
        receipt,
      });
      process.exitCode = 1;
    });
  });
  process.on('disconnect', () => {
    Promise.resolve(initializationPromise).catch(() => {}).finally(() =>
      cleanup('owner_disconnect').finally(() => process.exitCode = 1));
  });
  process.on('message', message => {
    if (message?.schema === 'apc-no-auth-read-r3-browser-supervisor-shutdown.v1') {
      Promise.resolve(initializationPromise).catch(() => {}).finally(() =>
        cleanup('source_owner_request').finally(() => process.exitCode = 0));
    }
  });
  process.on('uncaughtException', () => {
    cleanup('uncaught_exception').finally(() => process.exitCode = 1);
  });
  process.on('unhandledRejection', () => {
    cleanup('unhandled_rejection').finally(() => process.exitCode = 1);
  });
}
