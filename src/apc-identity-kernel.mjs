import { signInStep, maskAddress, nextActionForStep } from './pure/signin-step.mjs';
import { createActionNoticeSession } from './browser-page-action-notice.mjs';
import { closeOverlays, overlayOffer, showEvidence } from './browser-page-overlays.mjs';
import { readTaskLook } from './task-look-read.mjs';
import { adaptLook } from './task-look-adapter.mjs';
import { searchTaskAnswer } from './task-answer-search.mjs';
import { CONSENT_ACCEPT_LABEL, CONSENT_CONTAINER_SELECTORS, consentButtonInPage } from './pure/consent-dialog.mjs';
import { clearDownloadFiles, createDownloadSlot, suggestedDownloadFilename } from './browser-download-slot.mjs';
import { surfaceOptionsFromPolicy } from './browser-page-surface-options.mjs';
import { describeOptions } from './apc-describe-options.mjs';
import { publicUrl } from './apc-receipt-projection.mjs';
import { createAccountTabs } from './apc-account-tabs.mjs';
import { captureImage, imageFileRenderAwait, imageHeldRead, imageSceneHold } from './browser-page-image.mjs';
// The identity kernel — APC's detached, non-visual owner of account sessions
// (research/APC_IDENTITY_DURABILITY_REVIEW_2026-09-22.md, which revises the
// commission in research/APC_IDENTITY_KERNEL_COMMISSION.md).
//
// One daemon process owns ONE native, persistent Firefox profile per account,
// launched lazily. A profile holds the provider session and every relying-site
// session earned with that account — cookies, localStorage, IndexedDB — in the
// browser that earned them; nothing is ever copied between accounts or kernels.
// Owners connect over a private Unix socket and reconnect after they restart:
// they never own a browser's lifetime. The daemon runs its own instance of the
// engine's tunnel, so its network path outlives every owner too.
//
// Each profile presents a device made under the Firefox kernel's rules
// (src/browser-kernel-firefox-lane.mjs): generated once for this host, saved
// beside the profile before the first launch, restored exactly on every launch.
// Operations that change an account's pages or storage run one at a time per
// account; different accounts never wait for each other.
//
// Durability: the profile persists natively while it runs. Firefox keeps no
// session cookies on disk, so they are checkpointed while the profile runs (after
// every operation on the account, every minute, before every close), and every
// launch, after a clean stop or not, restores the checkpointed session cookies the
// profile's own store does not hold: the store's own, newer cookie always wins
// (PROVIDERKEEP1112; the reasoning is in src/apc-identity-profile.mjs).
//
// What leaves the socket is metadata: cookie names and expiry, never values;
// no credential, selector or filled value in any answer or error.
//
// One exception is deliberate (ACCTEVAL, 23 Oct 2026): `eval` on an account's
// page runs the caller's JavaScript inside that signed-in page, where it can
// read the page's non-httpOnly cookies and its storage — the trade for being
// able to inspect and drive a controlled editor the page actions cannot name.
// The owner judged eval a legitimate tool there; the person turns it off with
// engine.accountLane.eval = "off" (src/apc-settings.mjs), a blind fill pauses
// it on that page until it navigates (apc-broker-blind-fill-guard), and its
// answers and errors are the Chrome lane's: a script's own error message, a
// value's JSON, never a selector or a filled value of APC's.
import { createHash, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import {
  chmodSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeSync,
} from 'node:fs';
import { connect as connectSocket, createServer } from 'node:net';
import { open as openFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { createAccountViews } from './apc-account-view.mjs'; // LIVEVIEW1112 fix 4
import { startViewEndpoint, viewSocketPathOf } from './apc-view-endpoint.mjs'; // LIVEVIEW1112 fix 4
import { resolveEngineChromeExecutable } from './browser-kernel-pinned-browser.mjs'; // LIVEVIEW1112 fix 4
import { readWindowConsentSettings } from './apc-window-consent.mjs'; // LIVEVIEW1112 fix 4
import { resolveUserDisplay } from './apc-user-display.mjs'; // LIVEVIEW1112 fix 4
import { isHosted as viewLaneHosted } from './apc-hosted.mjs'; // LIVEVIEW1112 fix 4 (hosted: no account view)
import { tmpdir } from 'node:os';

import {
  camoufoxLauncher, FIREFOX_KERNEL_LANE_SCHEMA, firefoxDeviceForVersion, firefoxPersistentLaunchSpec,
  prepareFirefoxDevice, readFirefoxPage,
} from './browser-kernel-firefox-lane.mjs';
import { detectHostProfile } from './browser-kernel-host-profile.mjs';
import {
  createStateWriter, readStateOrQuarantine, removeStaleStateTemps, writeStateAtomic,
} from './browser-kernel-state-store.mjs';

import { readProviderAccount, validGitHubAccount } from './apc-provider-account.mjs';
import { classifyWallText, isWallTitle } from './browser-kernel-wall-vocabulary.mjs';
import { accountWallLine, wordsShowOwnWay } from './pure/person-can-solve.mjs';
import { challengeFrameSeen, frameElementSignal, frameElementsInDocument } from './pure/challenge-frame.mjs';
import {
  activateByLabel, attachByLabel, captureDownload, checkByLabel, describePage, dragByLabel, extractItems, fillByLabel, findText, hoverByLabel, PageSurfaceActionError,
  visibleTextInPage, framesText,
  pressKey, scrollPage, watchDownloads,
  submitComposer,
} from './browser-page-surface-actions.mjs';
import { ACCOUNT_LANE_EVAL_SETTING, loadApcSettings, loadEngineSettings, readAccountLaneEval } from './apc-settings.mjs';
import { prepareEvalSource } from './apc-eval-source.mjs';
import { verificationDescribeOptions } from './verification-checkbox-describe.mjs';
import { assertBrokerSite, brokerSite, sameBrokerSite } from './apc-broker-site.mjs';
import { pinPrivateBrokerTarget, discoverPrivateBrokerSources, pinPrivateBrokerDocument } from './apc-broker-browser-port.mjs';
import { captureRecipient, sealCapture, privateCaptureRefusal } from './apc-broker-sealed-capture.mjs';
import { brokerPolicyRevision, createAccountBrokerTargets, createAccountBrokerSources } from './apc-broker-account-port.mjs';
import { pinPersonalAutofill } from './apc-broker-autofill-port.mjs';
import { createBlindFillGuard } from './apc-broker-blind-fill-guard.mjs';
import { inspectSignInSurface } from './apc-signin-surface.mjs';
import { readSignedInLanding, landingProbeFacts, holderAccountEvidence, observeLandingProbes, landingMarkerSelectors } from './apc-connect-landing.mjs';
import { applySignInAction } from './apc-signin-action.mjs';
import { PROVIDER_EVIDENCE, providerEvidenceDestinations, providerSignInUrl } from './apc-provider-evidence.mjs';
import { describeIdentityChallenge, identityChallengeSurface, submitIdentityChallenge } from './apc-identity-challenge.mjs';
import { createIdentityPasskeys } from './apc-identity-passkeys.mjs';
import { camoufoxLaunchState } from './apc-camoufox-launch.mjs';
import { enterOwnScope } from './apc-daemon-scope.mjs';
import { isHosted } from './apc-hosted.mjs';
import { accountSolveRound, solveAccountWall, solverModelsFor, meetStandingAccountWall, accountSolverArmedFromSettings } from './apc-identity-challenge-solve.mjs';
import { accountPressWithin, tickAccountWidget } from './apc-identity-widget-tick.mjs';
import { focusedElementSelectorInDocument } from './apc-signin-fields.mjs';
import { accountChallengeView } from './apc-identity-challenge-view.mjs';
import { PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE, pathRefused } from './apc-protected-paths.mjs';
import { assertAgentDownloadPath, DOWNLOAD_PLACE_REFUSED } from './apc-download-write.mjs';
import { SOLVER_POLICY } from './pure/challenge-solver.mjs';

export const APC_IDENTITY_KERNEL_SCHEMA = 'apc-identity-kernel.v1';
import { SHUTDOWN_SCHEMA, writePrivateFile, removeFile, readCheckpoint, cookiesToRestore, checkpointText, withCarried } from './apc-identity-profile.mjs';
import { rememberDeviceSetting, tickDeviceTrust } from './apc-identity-device-trust.mjs';
import { createIdentityLife } from './pure/identity-life.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const delay = ms => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));
// PROVIDERKEEP1112 part D (D10): the engine's step verbs, the file the session lane's advance reads (its override too),
// read once; unreadable: none, so advance presses nothing and says so.
let stepVerbs = null;
// The step verbs that only move between steps; every other one (submit, finish, book, get quote...) commits.
const STEP_ONLY_VERBS = new Set(['continue', 'next', 'review', 'review request']);
function activationVerbs() {
  if (stepVerbs !== null) return stepVerbs;
  try {
    const parsed = JSON.parse(readFileSync(process.env.APC_ACTIVATION_VERBS_FILE ?? new URL('../research/activation-verbs.v1.json', import.meta.url), 'utf8'));
    stepVerbs = new Set(parsed?.schema === 'apc-activation-verbs.v1' && Array.isArray(parsed.phrases)
      ? parsed.phrases.filter(phrase => typeof phrase === 'string' && phrase.length > 0 && phrase.length <= 64).map(phrase => phrase.toLowerCase()) : []);
  } catch { stepVerbs = new Set(); }
  return stepVerbs;
}
const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

const DEFAULT_TIMEOUT_MS = 45_000;
const MAX_TIMEOUT_MS = 300_000;
// The longest the daemon's shutdown waits for its passkey environments.
export const IDENTITY_PASSKEY_DISPOSE_MS = 3_000;
const LAUNCH_TIMEOUT_MS = 60_000;
const CLOSE_TIMEOUT_MS = 5_000;
// LIVEVIEW1112 fix 4 (ruling 182, for accounts): the operations that never read or work an account's page. They
// answer as before while a person has it; every other operation that names the account is refused then.
const ACCOUNT_VIEW_FREE_OPS = Object.freeze(new Set(['status', 'register', 'checkpoint', 'close', 'forget', 'releaseProfile', 'shutdown']));
// PROVIDERKEEP1112 B1: a running profile's session is checkpointed after every operation on its account, and at least
// this often while it runs (written only when it changed).
const CHECKPOINT_EVERY_MS = 60_000;
const STEP_TIMEOUT_MS = 15_000;
const EVIDENCE_TIMEOUT_MS = 10_000;
const ORIGIN_WAIT_MS = 5_000; // a popup or redirect has this long to reach a fill's approved origin
const LOOK_MS = 5_000; // one look at a page's words, bounded
const VIEW_REREAD_MS = 5_000; // LIVEVIEW1112 fix 4: the provider re-read when a person's control ends, in all
const HOLD_POLL_MS = 3_000;
const START_WAIT_MS = 15_000;
const START_LOCK_STALE_MS = 30_000;
const REQUEST_MEMORY = 64; // login requestIds remembered, so a retry never signs in twice
const LOG_ROTATE_BYTES = 1_048_576;
const DEFAULT_IDENTITY = 'default';
const KNOWN_STATES = new Set(['registered', 'active', 'authenticated', 'challenge', 'blocked']);
// GOOGLESIGNIN1212 (the Verifier's hold 3): a completed identifier step credits a password-only page only within the SAME
// connect transaction the caller names, and for the same account; no transaction named, no credit.
export function identifierStepCredits(step, { transactionId, account } = {}) {
  const transaction = typeof transactionId === 'string' && transactionId.length > 0 && transactionId.length <= 128 ? transactionId : null;
  return Boolean(step && transaction !== null && step.transactionId === transaction
    && typeof account === 'string' && typeof step.account === 'string' && step.account.toLowerCase() === account.toLowerCase());
}
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

export class IdentityKernelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'IdentityKernelError';
    this.code = code;
  }
}

function fail(code, message) { throw new IdentityKernelError(code, message); }

// --- paths ---------------------------------------------------------------------
// The owner's rule (<EXP239_STATE_ROOT or engine/work>/identity-kernel), so the
// owner, the broker's panel and any other client find the same daemon.
function stateRootFor(options = {}) {
  if (options.stateRoot ?? process.env.APC_IDENTITY_STATE_ROOT) {
    return path.resolve(options.stateRoot ?? process.env.APC_IDENTITY_STATE_ROOT);
  }
  const engineState = process.env.EXP239_STATE_ROOT ?? resolveLegacyApcPaths({
    packageRoot: path.join(import.meta.dirname, '..'),
    settings: () => ({ engine: { stateRoot: loadEngineSettings().engine.stateRoot } }),
  }).engineStateRoot;
  return path.resolve(options.stateRoot ?? process.env.APC_IDENTITY_STATE_ROOT ?? path.join(engineState, 'identity-kernel'));
}

// The ENGINE stateRoot (not the identity kernel's own), where the session owner's challenge solver keeps its local model store:
// the same resolution stateRootFor makes before it appends identity-kernel.
function engineStateRoot() {
  return path.resolve(process.env.EXP239_STATE_ROOT ?? process.env.APC_STATE_ROOT ?? resolveLegacyApcPaths({
    packageRoot: path.join(import.meta.dirname, '..'),
    settings: () => ({ engine: { stateRoot: loadEngineSettings().engine.stateRoot } }),
  }).engineStateRoot);
}

// KERNELRELEASE01419 (routing seat 3 Dec 15:46Z): the release this engine is on disk: the package version, and the commit
// from APC_ENGINE_COMMIT, an ENGINE_COMMIT stamp, or the checkout's HEAD (the failure log's build identity, read the same way,
// synchronously). The kernel records it when it starts; a starter compares it with what is installed now.
const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const COMMIT = /^[0-9a-f]{7,64}$/u;
export function engineRelease({ root = PACKAGE_ROOT, env = process.env } = {}) {
  let version = null;
  try { const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')); if (typeof pkg.version === 'string') version = pkg.version; } catch { /* none */ }
  const done = commit => Object.freeze({ version, commit: COMMIT.test(`${commit ?? ''}`.trim()) ? `${commit}`.trim() : null });
  if (typeof env?.APC_ENGINE_COMMIT === 'string' && env.APC_ENGINE_COMMIT.trim()) return done(env.APC_ENGINE_COMMIT);
  try { return done(readFileSync(path.join(root, 'ENGINE_COMMIT'), 'utf8')); } catch { /* no stamp */ }
  try {
    const dotGit = path.join(root, '.git');
    const git = statSync(dotGit).isDirectory() ? dotGit
      : path.resolve(root, readFileSync(dotGit, 'utf8').trim().replace(/^gitdir:\s*/u, ''));
    const head = readFileSync(path.join(git, 'HEAD'), 'utf8').trim();
    if (!head.startsWith('ref: ')) return done(head);
    const ref = head.slice(5);
    if (!/^refs\/[A-Za-z0-9._/-]+$/u.test(ref) || ref.includes('..')) return done(null);
    let common = git;
    try { common = path.resolve(git, readFileSync(path.join(git, 'commondir'), 'utf8').trim()); } catch { /* not a linked worktree */ }
    for (const directory of [git, common]) {
      try { return done(readFileSync(path.join(directory, ref), 'utf8')); } catch { /* packed */ }
      try {
        const line = readFileSync(path.join(directory, 'packed-refs'), 'utf8').split('\n').find(row => row.endsWith(` ${ref}`));
        if (line) return done(line.split(' ')[0]);
      } catch { /* none */ }
    }
  } catch { /* not a checkout */ }
  return done(null);
}

/**
 * keep: the running kernel is the installed release. restart: another release, or one too old to say (it is stopped
 * cleanly; the next start serves the installed one). finish_first: another release while an account is mid sign-in (a
 * challenge, or a person's step pending): it is kept until that ends, and the reply says so.
 */
export function kernelReleaseAction({ live, installed, rootOfPid = kernelInstallRootOfPid }) {
  const running = live?.release && typeof live.release === 'object' ? live.release : null;
  // VERIFY-d87d0404c 2: two installs sharing one state root (a candidate worktree beside the person's engine) never
  // restart each other: only the SAME install folder, now on another release, is replaced. A kernel too old to report its
  // folder is judged by the folder its process runs from, where that can be read; unreadable, it is replaced (as before).
  const runningRoot = running ? running.root ?? null : (Number.isSafeInteger(live?.kernelPid) ? rootOfPid(live.kernelPid) : null);
  if (runningRoot && installed?.root && runningRoot !== installed.root) return 'keep';
  if (running && running.version === installed?.version && running.commit === installed?.commit) return 'keep';
  // VERIFY-d87d0404c 1: mid sign-in is a person's pending step, or a challenge whose browser is not known to be stopped (a
  // leftover challenge on a stopped browser, as in the owner's registry, no longer pins the old kernel).
  const busy = (Array.isArray(live?.identities) ? live.identities : [])
    .some(row => row?.humanStep || (row?.state === 'challenge' && row?.browser !== 'stopped'));
  return busy ? 'finish_first' : 'restart';
}

// The install folder this code runs from (its realpath), reported with the release.
export function engineInstallRoot() {
  try { return realpathSync(PACKAGE_ROOT); } catch { return PACKAGE_ROOT; }
}

/** The install folder a running identity kernel's process was started from: its own command line names this file. Linux
 * (/proc) only; elsewhere, or for a process that is not an identity kernel, null. */
export function kernelInstallRootOfPid(pid) {
  if (process.platform !== 'linux' || !Number.isSafeInteger(pid) || pid <= 0) return null;
  try {
    const args = readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0');
    const file = args.find(arg => /[\\/]src[\\/]apc-identity-kernel\.mjs$/u.test(arg));
    if (!file || !args.includes('--serve')) return null;
    const root = path.resolve(path.dirname(file), '..');
    try { return realpathSync(root); } catch { return root; }
  } catch { return null; }
}
export const OLDER_KERNEL_BUSY = 'The account browser\'s kernel runs an older release than the one installed; an account is mid sign-in, '
  + 'so it is kept until that sign-in ends, and the next call after it starts the installed release.';
export const identityKernelPaths = options => pathsFor(options);

function pathsFor(options = {}) {
  const stateRoot = stateRootFor(options);
  // Darwin silently truncates AF_UNIX paths beyond sun_path. Keep existing
  // short paths compatible; only the IPC address moves for long state roots.
  let socketPath = path.join(stateRoot, 'identity.sock');
  if (Buffer.byteLength(socketPath) > 100) {
    const name = `apc-identities-${process.getuid?.() ?? 'user'}`;
    const leaf = `${sha256(stateRoot).slice(0, 24)}.sock`;
    socketPath = path.join(tmpdir(), name, leaf);
    if (Buffer.byteLength(socketPath) > 100) socketPath = path.join('/tmp', name, leaf);
  }
  return Object.freeze({
    stateRoot,
    socketPath,
    statusPath: path.join(stateRoot, 'kernel.json'),
    lockPath: path.join(stateRoot, 'start.lock'),
    logPath: path.join(stateRoot, 'kernel.log'),
    registryPath: path.join(stateRoot, 'identities.json'),
    identitiesRoot: path.join(stateRoot, 'identities'),
  });
}

// Everything one account owns, beside its native profile: the device it
// presents, the marker saying how its browser last stopped, and — only between
// a clean close and the next launch — its session-cookie checkpoint.
function filesFor(paths, id) {
  const directory = path.join(paths.identitiesRoot, id);
  return Object.freeze({
    directory,
    devicePath: path.join(directory, 'device.json'),
    profileDir: path.join(directory, 'profile'),
    shutdownPath: path.join(directory, 'shutdown.json'),
    checkpointPath: path.join(directory, 'checkpoint.json'),
    leasePath: path.join(directory, 'custody.json'),
  });
}

function privateDirectory(directory) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  try { chmodSync(directory, 0o700); } catch { /* the owner's own directory */ }
}

// A private file written whole or not at all, with no backup beside it: an
// older copy of a checkpoint is exactly what must never come back.
// --- input -----------------------------------------------------------------------
function identityId(value) {
  if (typeof value !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(value)) {
    fail('identity_id_invalid', 'identityId must be a bounded identifier');
  }
  return value;
}

function timeoutFor(value) {
  return Number.isSafeInteger(value) && value >= 1_000 && value <= MAX_TIMEOUT_MS ? value : DEFAULT_TIMEOUT_MS;
}

function parsedUrl(value) {
  try { return new URL(value); } catch { return null; }
}

function originOf(value) {
  const parsed = parsedUrl(value);
  return parsed === null || !['http:', 'https:'].includes(parsed.protocol) ? null : parsed.origin;
}

const redactUrls = text => `${text ?? ''}`.replace(/\bhttps?:\/\/[^\s"'<>)]+/giu, url => {
  const origin = originOf(url);
  return origin === null ? '<url>' : `${origin}/…`;
});

function validateRegister(command) {
  const id = identityId(command.identityId);
  for (const key of ['provider', 'accountId', 'label', 'displayName']) {
    if (command[key] !== undefined && (typeof command[key] !== 'string' || command[key].length === 0
      || command[key].length > 256)) {
      fail('identity_metadata_invalid', `${key} must be bounded text`);
    }
  }
  if (command.profileKind !== undefined && !['browser', 'api'].includes(command.profileKind)) {
    fail('identity_metadata_invalid', 'profileKind must be browser or api');
  }
  return id;
}

function validateRequestId(value) {
  if (value === undefined) return null;
  if (typeof value !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/u.test(value)) {
    fail('identity_request_invalid', 'requestId must be a bounded token');
  }
  return value;
}

function validateEvidence(expected) {
  if (expected === undefined) return null;
  if (!isPlainObject(expected) || typeof expected.selector !== 'string' || expected.selector.length === 0
    || expected.selector.length > 1_024) {
    fail('identity_expected_auth_invalid', 'expectedAuthenticated requires one bounded selector');
  }
  return expected;
}

// --- a sign-in page's state, from its own words -------------------------------------
// Challenge CLASSES, never site names. `blocked` is a definitive refusal; a
// pending second factor names what the person must do.
const BLOCKED = /this browser or app may not be secure|couldn.t sign you in|sign.?in (?:was |has been )?blocked|account (?:has been |is )?(?:locked|disabled|suspended)|too many (?:failed )?(?:attempts|tries)/iu;
function signInVerdict(text) {
  const head = `${text ?? ''}`.normalize('NFKC').slice(0, 12_000);
  if (BLOCKED.test(head)) return Object.freeze({ state: 'blocked', pendingAction: null });
  const step = describeIdentityChallenge(head);
  return Object.freeze(step ? { state: 'challenge', pendingAction: step.kind } : { state: 'active', pendingAction: null });
}

// --- errors that may leave the socket ----------------------------------------------------
function safeError(error) {
  if (error instanceof IdentityKernelError) return { code: error.code, message: error.message.slice(0, 180) };
  if (typeof error?.code === 'string' && /^firefox_lane_[a-z_]+$/u.test(error.code)) {
    return { code: error.code, message: redactUrls(error.message).slice(0, 180) };
  }
  // A driver's own wording can name a selector, a URL or a value: none leave.
  return { code: 'identity_operation_failed', message: 'identity browser operation failed' };
}

function maskedCookies(cookies) {
  return Object.freeze((cookies ?? []).map(cookie => Object.freeze({
    name: `${cookie.name ?? ''}`.slice(0, 128), domain: `${cookie.domain ?? ''}`.slice(0, 200),
    path: `${cookie.path ?? '/'}`.slice(0, 200), expires: Number.isFinite(cookie.expires) ? cookie.expires : -1,
    httpOnly: cookie.httpOnly === true, secure: cookie.secure === true,
    sameSite: ['Strict', 'Lax', 'None'].includes(cookie.sameSite) ? cookie.sameSite : 'Lax',
  })));
}

// A session cookie as the browser takes it back: a __Host- cookie may carry no
// Domain attribute, so it goes in by URL.
// Race a driver call against a bound; the abandoned call can never surface
// later as an unhandled rejection.
function bounded(work, ms, onTimeout) {
  const settled = Promise.resolve(work);
  settled.catch(() => {});
  let timer = null;
  const expired = new Promise((_, reject) => { timer = setTimeout(() => reject(onTimeout()), Math.max(0, ms)); });
  return Promise.race([settled, expired]).finally(() => clearTimeout(timer));
}

const look = page => bounded(Promise.resolve().then(() => page.evaluate(visibleTextInPage, { scope: 'body', limit: 16_384 })),
  LOOK_MS, () => new Error('the page did not answer'));

// A reply-only snapshot: the same masked body text as the Firefox lane, plus
// the bounded frame-owner projection, in one document evaluation. A known
// navigate/observe snapshot already has the title and words.
const accountChallengeSnapshot = new Function(`return function accountChallengeSnapshot(known) {
  return { title: known ? null : document.title.slice(0, 200),
    text: known ? null : (${visibleTextInPage})({ scope: 'body', limit: 2000 }),
    elements: (${frameElementsInDocument})() };
}`)();

function frameChallengeKey(elements) {
  const sources = (Array.isArray(elements) ? elements : [])
    .filter(row => frameElementSignal(row) !== null)
    .map(row => `${row.source || row.title || row.name || 'frame'}`)
    .sort();
  return sources.length ? `frame:${sources.join('|')}` : 'frame';
}

async function accountChallengeStanding(page, { known, deadlineAtMs } = {}) {
  const until = Math.min(deadlineAtMs ?? Infinity, Date.now() + 500);
  if (until <= Date.now()) return null;
  const snap = await bounded(page.evaluate(accountChallengeSnapshot, !!known), until - Date.now(), () => null).catch(() => null);
  if (!snap && !known) return null;
  if (isWallTitle(known?.title ?? snap?.title ?? '')) return { kind: 'challenge', by: 'title', key: 'page' };
  const words = classifyWallText(known?.text ?? snap?.text ?? '', { requireNoForm: false, maxChars: Infinity, scanChars: 2000 });
  if (words.kind) return { kind: words.kind, by: 'wording', key: 'page' };
  const elements = snap?.elements;
  if (!Array.isArray(elements) || elements.length === 0) return null;
  if (challengeFrameSeen({ elements })) return { kind: 'challenge', by: 'challenge_frame', key: frameChallengeKey(elements) };
  if (Date.now() >= until) return null;
  const read = await bounded(framesText(page, until), until - Date.now(), () => null).catch(() => null);
  return challengeFrameSeen({ read }) ? { kind: 'challenge', by: 'challenge_frame', key: 'frame:read' } : null;
}

const pageIsOpen = page => page !== null && page !== undefined && page.isClosed?.() !== true;

// --- eval on an account's page (ACCTEVAL) ------------------------------------------
// The Chrome lane's eval (owner.mjs `case 'eval'`; the runtime's
// pageEvaluateBounded), ported with the same bounds and answer shapes: one
// expression or a body of statements that ends with return (`autoreturn`
// supplies the return of a body's last expression), 4 KiB of source, 10 s,
// run as an async function in the page, its value under a key made for this
// call so nothing the script returns passes for APC's word, 128 KiB of JSON.
// Errors say the shape; a script's own error message is quoted as the Chrome
// lane quotes it, cut at 160 characters.
const EVAL_SHAPE = '{"op":"eval","source":"return document.title"}';
const EVAL_SOURCE_MAX = 4_096;
const EVAL_RESULT_MAX_BYTES = 131_072;
const EVAL_MS = 10_000;
const EVAL_NO_VALUE = `eval ran but returned no value: what it did has already happened or begun, so sending it again would do it twice; to read a value, send a separate program that only reads, and end with return <value> (${EVAL_SHAPE})`;
const EVAL_DEADLINE = 'the page did not answer before its deadline';
async function evaluateInPage(page, command, deadlineAtMs) {
  const given = typeof command.source === 'string' ? command.source
    : typeof command.expression === 'string' ? command.expression : null;
  if (given === null || given.trim().length === 0) return { ok: false, error: `eval needs its JavaScript as source: ${EVAL_SHAPE}` };
  if (given.length > EVAL_SOURCE_MAX) return { ok: false, error: `eval's source is at most ${EVAL_SOURCE_MAX} characters: ${EVAL_SHAPE}` };
  const AsyncFunction = (async () => {}).constructor;
  let source = given, autoReturnOffset;
  try { new AsyncFunction(`"use strict"; return (${given}\n);`); source = `return (${given}\n);`; } catch { /* statements */ }
  if (source === given && command.autoreturn === true) {
    const prepared = await prepareEvalSource(given, { maxLength: EVAL_SOURCE_MAX });
    source = prepared.source;
    autoReturnOffset = prepared.autoReturnOffset;
  }
  const key = `apc-${randomUUID()}`;
  const instrument = Number.isSafeInteger(autoReturnOffset) && autoReturnOffset >= 0
    && source.slice(autoReturnOffset, autoReturnOffset + 8) === 'return (';
  const marker = `__apcTail_${randomUUID().replaceAll('-', '')}`;
  const evaluated = instrument ? `${source.slice(0, autoReturnOffset + 8)}${marker} = true, ${source.slice(autoReturnOffset + 8)}` : source;
  let program;
  try {
    program = new Function(`"use strict";\nlet ${marker} = false;\nreturn (async function(){\n${evaluated}\n})().then(__apcValue => {\n`
      + 'const __apcNot = value => (typeof Node !== "undefined" && value instanceof Node) ? "a page element"'
      + ' : typeof value === "function" ? "a function" : null;\n'
      + 'const __apcFirst = list => { for (const item of list) { const said = __apcNot(item); if (said !== null) return said; } return null; };\n'
      + 'const __apcSaid = __apcNot(__apcValue) ?? (Array.isArray(__apcValue) ? __apcFirst(__apcValue) : null);\n'
      + `return __apcSaid !== null ? { ${JSON.stringify(key)}: { notPlain: __apcSaid } }`
      + ` : { ${JSON.stringify(key)}: { value: __apcValue === undefined ? null : __apcValue, returned: __apcValue !== undefined, autoReturned: ${marker} } };\n});`);
  } catch (error) {
    // The script does not compile: its own message, as the Chrome lane says it.
    return { ok: false, error: `page evaluation failed: ${redactUrls(String(error?.message ?? error)).slice(0, 160)}` };
  }
  const until = Math.min(deadlineAtMs, Date.now() + EVAL_MS);
  let raw;
  try {
    raw = await bounded(Promise.resolve().then(() => page.evaluate(program)), Math.max(1, until - Date.now()),
      () => Object.assign(new Error(EVAL_DEADLINE), { evalDeadline: true }));
  } catch (error) {
    // A script still running when its bound ran out is not stopped by the
    // bound: the page is kept, and what it does later it may still do.
    if (error?.evalDeadline === true) {
      return { ok: false, error: EVAL_DEADLINE, unfinished: true,
        next: 'the script may still be running in the page and may yet act: reload the page to stop it, or look before acting' };
    }
    // (The script's own error, as the Chrome lane quotes it — with any address in it masked, as every
    // other error that leaves this socket is.)
    return { ok: false, error: `page evaluation failed: ${redactUrls(String(error?.message ?? error)).slice(0, 160)}` };
  }
  const envelope = raw !== null && typeof raw === 'object' ? raw[key] : undefined;
  if (envelope && typeof envelope.notPlain === 'string') {
    return { ok: false, error: `eval returned ${envelope.notPlain}, which is not plain data: return its text or values, e.g. return el.textContent` };
  }
  if (!envelope || envelope.returned !== true) return { ok: false, ran: true, error: EVAL_NO_VALUE };
  let text, serialized;
  try { text = JSON.stringify(envelope.value); serialized = JSON.parse(text ?? 'null'); }
  catch { return { ok: false, error: 'eval returned a page element, a function or a cycle, which is not plain data: return its text or values, e.g. return el.textContent' }; }
  if (Buffer.byteLength(text ?? 'null', 'utf8') > EVAL_RESULT_MAX_BYTES) {
    return { ok: false, error: `eval's answer is over ${EVAL_RESULT_MAX_BYTES / 1024} KiB of JSON: return less (a slice of the list, the fields needed)` };
  }
  return { ok: true, result: Object.freeze({ schema: 'apc-browser-kernel-page-eval.v1', result: serialized, candidateOnly: true }) };
}

// --- the kernel --------------------------------------------------------------------
// SIGNINLANE01419 (b): the account lane's own browser is installed by `apc setup`. With none where the launch looks, the
// lane says so, with the command, before it makes a device or starts a browser: camoufox-js's own words about a missing
// install leave the socket only as "identity browser operation failed", which an agent cannot tell from a site's refusal
// (3 Dec 2026, the Linux PC: every account stayed needs_sign_in, and the owner was asked to approve again each session).
// Any installed version launches as before (doctor judges the version and the receipt); only no install at all is said.
export function accountBrowserMissing({ state = camoufoxLaunchState(), exists = existsSync } = {}) {
  if (!state || typeof state.dir !== 'string' || state.dir === '') return null;
  if (exists(path.join(state.dir, 'version.json'))) return null;
  return new IdentityKernelError('account_browser_not_installed',
    `The account browser (Camoufox) is not installed in ${state.dir}. Run apc setup once, then try again.`.slice(0, 180));
}

// SIGNINLANE01419 D1 (a reviewer 14:27Z): the account lane installs its own browser the first time it finds none: the
// same setupApc, once, under setup's own lock, in the background (unattended: pinned versions only, and none of the
// process's signals). A call meanwhile starts nothing and sends nothing to any site. A failed install is said with its
// cause, and "installing" is said again only with a new attempt behind it, after ACCOUNT_BROWSER_RETRY_MS. Hosted, the
// image carries the browser: nothing is downloaded at request time, the refusal stands. (In practice the hosted op table
// refuses every identity op, 10.6 hosted_account_refused, and the daemon is spawned after the switch has left the
// environment, so isHosted() is false in it: this check is a second line, not the guard. VERIFY-2f91dc8af 3.)
export const ACCOUNT_BROWSER_RETRY_MS = 60_000;
export const NETWORK_LOCATION_OFF = 'Network location is off: GeoIP is not installed (its pinned copy could not be fetched, and an '
  + 'automatic install takes only pinned versions), so this account\'s browser takes no location from its network address. '
  + 'apc setup can add it.';
const INSTALLING = 'The account browser (Camoufox, about 0.7 GB to download) is being installed: a one-time install, about 1 to 3 minutes. Call again in a minute.';
// The cause, whole words only, short enough that the reply (at most 180 characters) keeps its last sentence.
const causeOf = error => {
  const text = `${error?.message ?? error ?? 'unknown'}`.replace(/https?:\/\/\S+/gu, '').replace(/^Setup failed:\s*/iu, '')
    .replace(/\s+(?:at|from)\s*$/u, '').replace(/\s+/gu, ' ').trim();
  if (text.length <= 100) return text || 'unknown';
  return `${text.slice(0, 100).replace(/\s+\S*$/u, '')}...`;
};

// The install runs in its own process (`apc internal account-browser-install`): setup stays off the hosted import path,
// its signal handling stays its own, and the kernel only waits for its exit. Its last stderr line is the cause on failure.
const ENGINE_CLI_FILE = fileURLToPath(new URL('./apc.mjs', import.meta.url));
export function accountBrowserInstall({ run = spawn, entry = ENGINE_CLI_FILE, log = () => {} } = {}) {
  return new Promise((resolve, reject) => {
    let tail = '';
    const child = run(process.execPath, [entry, 'internal', 'account-browser-install'], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
    child.stderr?.on('data', chunk => {
      tail = `${tail}${chunk}`.slice(-2_000);
      for (const line of `${chunk}`.split('\n')) if (line.trim()) log(`APC account browser install: ${line.trim().slice(0, 200)}`);
    });
    child.once('error', reject);
    // The CLI says a failure as one JSON line (uwc-error.v1): its message is the cause; any other last line is said as it is.
    const said = line => { try { const parsed = JSON.parse(line); return typeof parsed?.message === 'string' ? parsed.message : line; } catch { return line; } };
    child.once('exit', (code, signal) => {
      if (code === 0) { resolve(); return; }
      const last = tail.trim().split('\n').filter(Boolean).pop();
      reject(new Error(last ? said(last) : `the install stopped (${signal ?? `exit ${code}`})`));
    });
  });
}

export function createAccountBrowserInstaller({ check = () => accountBrowserMissing(), install = accountBrowserInstall,
  hosted = isHosted, now = Date.now, log = () => {} } = {}) {
  let running = null, failed = null;
  return function ensureAccountBrowser() {
    const missing = check();
    if (!missing) { failed = null; return null; }
    if (hosted()) return missing;
    if (running) return new IdentityKernelError('account_browser_installing', INSTALLING);
    if (failed && now() - failed.at <= ACCOUNT_BROWSER_RETRY_MS) {
      return new IdentityKernelError('account_browser_not_installed',
        `Account browser not installed: its one-time install failed (${failed.cause}). Run apc setup.`);
    }
    failed = null;
    log('APC account browser: not installed; the one-time install starts');
    let started;
    try { started = Promise.resolve(install({ log })); } catch (error) { started = Promise.reject(error); }
    running = started.then(() => { running = null; log('APC account browser: installed'); },
      error => { running = null; failed = { cause: causeOf(error), at: now() }; log(`APC account browser: install failed (${failed.cause})`); });
    return new IdentityKernelError('account_browser_installing', INSTALLING);
  };
}

// A native module of the account browser that does not load on this system (VERIFY-2f91dc8af 4: the owner's PC held the
// Mac's impit), said by name with its remedy; camoufox-js's own words would leave as "identity browser operation failed".
const NATIVE_MISSING = /^\s*([a-z0-9@/._-]+) couldn['’]t load native bindings/iu;
function nativeMissing(error) {
  const match = NATIVE_MISSING.exec(`${error?.message ?? ''}`);
  if (!match) return error;
  return new IdentityKernelError('account_browser_dependency_missing',
    `The account browser cannot start: its native module ${match[1].slice(0, 30)} does not load on this system. Reinstall the engine's packages (npm ci), then try again.`);
}

export function installCheckedLauncher(launcher, check) {
  const ready = () => { const missing = check?.(); if (missing) throw missing; };
  return Object.freeze({
    createIdentity: async input => { ready(); try { return await launcher.createIdentity(input); } catch (error) { throw nativeMissing(error); } },
    launchPersistent: async spec => { ready(); try { return await launcher.launchPersistent(spec); } catch (error) { throw nativeMissing(error); } },
  });
}

/**
 * The identity kernel, in-process. serve() puts it on its private socket (the
 * daemon does that); handle(command) runs one command directly. Seams: a
 * `launcher` in the Firefox kernel's shape — createIdentity(input) and
 * launchPersistent(spec) → BrowserContext — and a `tunnelFactory`.
 * `loopbackFixtures` is for tests only: loopback https origins only, their
 * self-signed certificates accepted, devices made without the egress lookup.
 */
export function createIdentityKernel(options = {}) {
  const paths = pathsFor(options);
  const fixtures = options.loopbackFixtures === true;
  // A launcher handed in (tests, fixtures) is used as it is; the engine's own Camoufox is checked for first.
  // Asked again at the start of every launch, before any device is made (launchIdentity): the Firefox lane reads the
  // install once per process, so it must first look after the install, never during it.
  const accountBrowserReady = options.accountBrowserCheck ?? (options.launcher ? null
    : createAccountBrowserInstaller({ log: line => { try { process.stderr.write(`${line}\n`); } catch { /* never fails an op */ } } }));
  const baseLauncher = options.launcher ?? installCheckedLauncher(camoufoxLauncher, accountBrowserReady);
  // a reviewer 14:45Z: installed without GeoIP, the first reply after the browser starts says network location is off.
  const networkLocation = options.networkLocation
    ?? (options.launcher ? () => 'on' : () => (camoufoxLaunchState().geoip === 'absent' ? 'off' : 'on'));
  let networkLocationSaid = false;
  let pendingWarning = null;
  // PROVIDERKEEP1112 part D, D09 (the Advisor's condition 2): the identity of the account page task evidence is read
  // from, minted here and never read from the page: the account, this kernel's own launch (a tab number reused after a
  // restart never equals the old one), the tab, and a counter raised on every main-frame commit of that tab (reload,
  // back and forward included).
  const kernelLaunchId = randomUUID();
  const pageTabs = new WeakMap(), pageCommits = new WeakMap(), metChallenges = new WeakMap();
  let tabCounter = 0;
  function watchCommits(page) {
    if (!page || pageCommits.has(page)) return;
    const state = { commit: 0, pending: false };
    pageCommits.set(page, state);
    pageTabs.set(page, ++tabCounter);
    try {
      page.on('request', request => {
        try { if (request.isNavigationRequest() && request.frame() === page.mainFrame()) state.pending = true; } catch { /* not ours */ }
      });
      page.on('framenavigated', frame => { if (frame === page.mainFrame()) { state.commit += 1; state.pending = false; } });
      page.on('requestfailed', request => {
        try { if (request.isNavigationRequest() && request.frame() === page.mainFrame()) state.pending = false; } catch { /* not ours */ }
      });
    } catch { /* a page without events keeps commit 0 */ }
  }
  const pageIdentity = (id, page) => {
    watchCommits(page);
    const state = pageCommits.get(page);
    return { account: profileId(id), launch: kernelLaunchId, tab: pageTabs.get(page), commit: state.commit, navigationPending: state.pending, url: publicUrl(page.url()) };
  };
  // PROVIDERKEEP1112 B3: engine.signIn.rememberDevice, read at each second-step page (a test hands in its own).
  const rememberDevice = typeof options.rememberDevice === 'function' ? options.rememberDevice
    : () => rememberDeviceSetting(() => loadEngineSettings().engine);
  const launcher = fixtures ? Object.freeze({
    createIdentity: input => baseLauncher.createIdentity({ ...input, geoip: false }),
    launchPersistent: spec => baseLauncher.launchPersistent(spec),
  }) : baseLauncher;
  const tunnelFactory = options.tunnelFactory
    ?? (async () => (await import('./public-stealth-interaction.mjs')).startTunnelProxy());
  const hostProfile = options.hostProfile;
  const kernelPid = options.kernelPid ?? process.pid;
  // KERNELRELEASE01419: the release this kernel's code is, as it starts (reported in status).
  const release = options.release ?? Object.freeze({ ...engineRelease(), root: engineInstallRoot() });
  const log = options.log ?? (line => { try { process.stderr.write(`${line}\n`); } catch { /* never fails an op */ } });
  const launchTimeoutMs = options.launchTimeoutMs ?? LAUNCH_TIMEOUT_MS;
  const identities = new Map(); // id -> stored row
  const identityDisplayNames = new Map(); // recorded evidence metadata, outside identity presentation
  const entries = new Map(); // id -> the live browser of that account
  let pendingTabClaims = 0;
  const tabs = createAccountTabs({ fail, log, closeTimeoutMs: CLOSE_TIMEOUT_MS,
    idleMs: () => loadEngineSettings(engineSettingsOptions).engine.claimIdleMs ?? 300_000,
    onActivity: id => entries.get(profileId(id))?.life?.touch(),
    // Conservative fence for a cookie change outside the broker's own login
    // and control events. No cookie material or fingerprint leaves this process.
    sessionKey: async (entry, id, origin) => {
      const cookies = await bounded(entry.context.cookies([origin, ...providerOriginsFor(id)]), CLOSE_TIMEOUT_MS,
        () => new IdentityKernelError('identity_tab_unverified', 'account session could not be checked'));
      return sha256(JSON.stringify(cookies.map(c => JSON.stringify([c.domain, c.path, c.name, c.value])).sort()));
    } });
  const actionNotices = new WeakMap(); // origin cooldowns belong to this account session
  const downloadSlots = new WeakMap(); // one held file per live account, never shared with Chrome
  function downloadSlot(entry) {
    if (!downloadSlots.has(entry)) {
      const slot = createDownloadSlot(path.join(entry.files.directory, 'downloads'));
      downloadSlots.set(entry, slot);
      entry.context.once?.('close', () => slot.close());
    }
    return downloadSlots.get(entry);
  }
  async function keepDownloads(entry, watcher, result, deadlineAtMs) {
    watcher.close();
    const { events } = watcher;
    if (events.length === 0) return result;
    const latest = events.at(-1);
    const keeping = downloadSlot(entry).hold(latest, { deadlineAtMs: deadlineAtMs - 250 })
      .catch(error => ({ received: true, saved: false, held: false, error: String(error?.message ?? error).slice(0, 160) }));
    const suggestedFilename = suggestedDownloadFilename(latest);
    // An unsolicited download must not hold the act hostage to a stalled
    // transfer. Retention continues under the same deadline in the background.
    const receipt = await bounded(keeping, Math.max(1, Math.min(1_000, deadlineAtMs - Date.now() - 250)),
      () => null).catch(() => null) ?? { received: true, saved: false, held: false, pending: true, suggestedFilename };
    for (const earlier of events.slice(0, -1)) {
      Promise.resolve().then(() => earlier.cancel?.()).then(() => earlier.delete?.()).catch(() => {});
    }
    // The explicit save keeps its receipt; the latest file is still held.
    return result.download ? result : { ...result, download: { ...receipt,
      ...(events.length > 1 ? { others: events.length - 1 } : {}) } };
  }
  const chains = new Map(); // id -> the tail of that account's queue
  const loads = new Map(); // id -> { total, logins } queued or running
  const requests = new Map(); // login requestId -> { identityId, promise }
  const verifiedProviders = new Map(); // profile -> current provider account evidence, metadata only
  const humanSteps = new Map(); // ephemeral, account/page-bound challenges; never persisted
  const egressRefreshed = new Set();
  const registry = createStateWriter(paths.registryPath, {
    onError: error => log(`IDENTITY registry not saved (${`${error?.message ?? error}`.slice(0, 120)})`) });
  let initialized = null;
  let tunnel = null;
  let tunnelStarting = null;
  let server = null;
  let startedAt = null;
  let closing = null;
  const accountBrokerSources = createAccountBrokerSources({ run,
    getPage: id => {
      const entry = entries.get(profileId(id));
      return !entry || hasProfileLease(id) ? null : activePage(entry);
    },
    discoverSources: discoverPrivateBrokerSources,
  });
  const identityFillGuards = new Map(); // exact pages, including still-open popup openers
  function fillGuard(id, boundPage) {
    const entry = entries.get(profileId(id));
    const page = boundPage ?? (entry ? activePage(entry) : null);
    if (!page) fail('identity_page_absent', 'no account page is open');
    if (!identityFillGuards.has(page)) {
      const guard = createBlindFillGuard({ pinDocument: () => pinPrivateBrokerDocument(page), currentUrl: () => page.url() });
      identityFillGuards.set(page, guard);
      page.once?.('close', () => { identityFillGuards.delete(page); void guard.dispose(); });
    }
    return identityFillGuards.get(page);
  }
  const accountBrokerTargets = createAccountBrokerTargets({ run,
    beforeWrite: async (id, { secret = true } = {}) => {
      const guard = fillGuard(id), context = await guard.prepare({ op: 'brokerPrivateFill' });
      return { guard, context, secret };
    },
    afterWrite: async (_id, token, result) => {
      await token.guard.after({ ...result, filled: result.ok },
        { writeStarted: result.ok, secret: token.secret, context: token.context });
    },
    getPage: id => {
      const entry = entries.get(profileId(id));
      return !entry || hasProfileLease(id) ? null : activePage(entry);
    },
    pinTarget: pinPrivateBrokerTarget,
    pinAutofill: pinPersonalAutofill,
    readPolicy: () => brokerPolicyRevision(loadApcSettings(options.brokerSettingsOptions)),
  });

  function initialize() {
    initialized ??= (async () => {
      privateDirectory(paths.stateRoot);
      privateDirectory(paths.identitiesRoot);
      removeStaleStateTemps(paths.stateRoot);
      const { value } = readStateOrQuarantine(paths.registryPath, { log });
      for (const row of Array.isArray(value?.identities) ? value.identities : []) {
        if (isPlainObject(row) && typeof row.id === 'string' && /^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(row.id)) {
          identities.set(row.id, storedRow(row));
          if (typeof row.displayName === 'string' && row.displayName.trim() && row.displayName.length <= 256) {
            identityDisplayNames.set(row.id, row.displayName);
          }
        }
      }
    })();
    return initialized;
  }

  function storedRow(row) {
    return {
      id: row.id,
      ...(row.profileIdentityId ? { profileIdentityId: row.profileIdentityId, accountName: row.accountName } : {}),
      provider: typeof row.provider === 'string' ? row.provider : null,
      accountId: typeof row.accountId === 'string' ? row.accountId : null,
      accountKind: ['personal', 'work_school'].includes(row.accountKind) ? row.accountKind : null,
      label: typeof row.label === 'string' ? row.label : null,
      ...(['browser', 'api'].includes(row.profileKind) ? { profileKind: row.profileKind } : {}),
      state: KNOWN_STATES.has(row.state) ? row.state : 'registered',
      ...(row.idle === 'keep' || (Number.isSafeInteger(row.idle) && row.idle > 0) ? { idle: row.idle } : {}),
      pendingAction: typeof row.pendingAction === 'string' ? row.pendingAction : null,
      lastVerifiedAt: typeof row.lastVerifiedAt === 'string' ? row.lastVerifiedAt : null,
      lastOrigin: typeof row.lastOrigin === 'string' ? row.lastOrigin : null,
      lastSignInAt: typeof row.lastSignInAt === 'string' ? row.lastSignInAt : null,
      fingerprintHash: typeof row.fingerprintHash === 'string' ? row.fingerprintHash : null,
      lastShutdown: ['clean', 'interrupted'].includes(row.lastShutdown) ? row.lastShutdown : null,
      // GOOGLESIGNIN1212 T7: the account the person was last asked to sign in, and when a check last found it signed out.
      ...(typeof row.signInAccount === 'string' && row.signInAccount.length <= 512 ? { signInAccount: row.signInAccount } : {}),
      ...(typeof row.signedOutAt === 'string' ? { signedOutAt: row.signedOutAt } : {}),
    };
  }

  // The public face of an account: "profile exists", "browser running" and
  // "authenticated at this origin" are separate facts, and none implies another.
  function profileId(id) {
    const row = identities.get(id);
    if (!row?.profileIdentityId) return id;
    const source = identities.get(row.profileIdentityId);
    if (!source || source.profileIdentityId || source.id === id) {
      fail('identity_profile_link_invalid', 'the linked account profile is unavailable');
    }
    return source.id;
  }

  function publicRow(id) {
    const row = identities.get(id), root = profileId(id), source = identities.get(root);
    const step = humanSteps.get(id), entry = entries.get(root);
    const pendingCode = step && entry && !step.consumed && step.expiresAt > Date.now()
      && step.kind === 'enter_code' && step.canSubmitCode && activePage(entry) === step.page;
    // (GOOGLESIGNIN1212: the account name kept for a release's re-read stays inside the kernel; no reply carries it.)
    const { signInAccount: _kept, idle: _idle, ...shown } = row ?? {};
    const accountTabs = tabs.list(entry, id);
    const life = entry?.life?.status() ?? {
      opened: null, lastActivityAt: null,
      idle: { limit: 'not running', source: row?.idle === 'keep' ? 'this identity (keep)' : 'the default', timeLeft: 'not running', milliseconds: row?.idle === 'keep' ? null : null },
      deadline: { at: 'unknown', source: 'not running', timeLeft: 'not running' },
    };
    return Object.freeze({ ...shown,
      ...(accountTabs.length ? { accountTabs } : {}),
      ...(pendingCode ? { humanStep: { id: step.id, kind: step.kind, status: 'waiting',
        canSubmitCode: true, expiresAt: new Date(step.expiresAt).toISOString() } } : {}),
      ...(row?.profileIdentityId ? { fingerprintHash: source?.fingerprintHash ?? null,
        lastShutdown: source?.lastShutdown ?? null } : {}),
      browser: hasProfileLease(id) ? 'external' : entries.has(root) ? 'running' : 'stopped', kernelPid,
      // GOOGLESIGNIN1212 part 1: one state for Broker > Accounts. Signed in on this computer; needs you (a step only the
      // person can take); signed out (a check found it signed out); not verified (never checked, or the check could not
      // tell): "unverified" and "signed out" stay apart.
      setUp: row?.state === 'authenticated' ? 'signed_in' : (row?.state === 'challenge' || row?.state === 'blocked' || pendingCode) ? 'needs_you'
        : typeof row?.signedOutAt === 'string' ? 'signed_out' : 'not_verified',
      idle: life.idle, deadline: life.deadline, idleTime: life.lastActivityAt ? Math.max(0, Date.now() - life.lastActivityAt) : null,
      pinned: row?.idle === 'keep',
      ...accountViews.row(id) }); // LIVEVIEW1112 fix 4: its view, and how its last release went
  }

  async function providerAccountFor(id, page) {
    const account = await readProviderAccount(page);
    if (!account) {
      if (page && originOf(page.url()) === 'https://github.com') {
        const root = profileId(id);
        if (verifiedProviders.delete(root)) tabs.revoke(entries.get(root));
        for (const row of identities.values()) if (row.profileIdentityId === root) {
          updateRow(row.id, { state: 'active', pendingAction: null, lastVerifiedAt: null, lastOrigin: null });
        }
      }
      return {};
    }
    const proof = { ...account, verifiedAt: new Date().toISOString() };
    const root = profileId(id);
    const previous = verifiedProviders.get(root);
    if (previous && (previous.provider !== proof.provider || previous.account !== proof.account)) tabs.revoke(entries.get(root));
    verifiedProviders.set(root, proof);
    for (const row of identities.values()) {
      if (row.profileIdentityId !== root || row.provider !== proof.provider) continue;
      const matches = row.accountName?.toLowerCase() === proof.account.toLowerCase();
      updateRow(row.id, matches ? { state: 'authenticated', pendingAction: null,
        lastVerifiedAt: proof.verifiedAt, lastOrigin: proof.origin }
        : { state: 'active', pendingAction: null, lastVerifiedAt: null, lastOrigin: null });
    }
    return { providerAccount: proof };
  }

  async function verifyLinkedAccount(id, entry) {
    const row = identities.get(id);
    if (!row?.profileIdentityId) return;
    const page = await entry.context.newPage();
    try {
      await readFirefoxPage(page, { url: 'https://github.com/', timeoutMs: 15_000, device: entry.device });
      const { providerAccount: proof } = await providerAccountFor(id, page);
      if (!proof || proof.account.toLowerCase() !== row.accountName.toLowerCase()) {
        updateRow(id, { state: 'active', pendingAction: null, lastVerifiedAt: null, lastOrigin: null });
        fail('identity_linked_account_unverified', 'sign in to the linked account in its source profile before using it');
      }
    } finally { await page.close().catch(() => {}); }
  }

  function updateRow(id, changes) {
    identities.set(id, storedRow({ ...identities.get(id), ...changes }));
    saveRegistry();
    return publicRow(id);
  }

  function saveRegistry() {
    return registry.save(() => `${JSON.stringify({ schema: APC_IDENTITY_KERNEL_SCHEMA,
      savedAt: new Date().toISOString(), identities: [...identities.values()].map(row => identityDisplayNames.has(row.id)
        ? { ...row, displayName: identityDisplayNames.get(row.id) } : row) }, null, 2)}\n`);
  }

  function refuseWhileClosing() {
    if (closing !== null) fail('identity_kernel_closing', 'the identity kernel is shutting down');
  }

  // One queue per account. `login` marks a queued sign-in, so a second one that
  // would submit credentials is refused instead of queued behind the first.
  // A group of independent tab actions may overlap. Profile operations (including
  // opening a new page) are barriers, and cookie checkpoints are always ordered.
  const tabGroups = new Map();
  function run(id, { login = false, free = false, tab = false } = {}, work) {
    id = profileId(id); // linked provider accounts share custody and one queue
    // LIVEVIEW1112 fix 4 (A2, A3): a person who has asked for the account's page, or has it, closes this queue. An
    // operation that arrives then is answered at once; one that was waiting is answered at his press and never runs;
    // the one running finishes. `free`: the operations that never work the page (close, forget, the session's save).
    const held = free ? null : accountViews.admit(id);
    if (held !== null && held.refusal !== null) return Promise.resolve(held.refusal);
    const load = loads.get(id) ?? { total: 0, logins: 0 };
    load.total += 1;
    if (login) load.logins += 1;
    loads.set(id, load);
    // PROVIDERKEEP1112 B1 (the Benchmark seat's hold on 9b94a490e): what the operation left in the account's browser (a
    // sign-in step's cookies, a sign-out's absence) is checkpointed BEFORE the operation answers. A success is never
    // reported ahead of its saved session, so a crash right after the reply cannot bring a signed-out session back. The
    // commit is bounded (one cookie listing); when it fails, the reply says the session state is not saved yet.
    let since = null;
    const prior = chains.get(id) ?? Promise.resolve();
    const group = tab ? tabGroups.get(id) ?? { start: prior, saved: Promise.resolve() } : null;
    if (group) tabGroups.set(id, group); else tabGroups.delete(id);
    const save = () => {
      const write = () => checkpointLive(id, 'operation', since);
      if (!group) return write();
      group.saved = group.saved.then(write, write);
      return group.saved;
    };
    const result = (group?.start ?? prior).then(() => {
      if (held !== null && !held.begin()) return held.answer;
      if (login) tabs.revoke(entries.get(id));
      since = Date.now();
      if (!free) touchIdentity(entries.get(id));
      return work();
    }).then(
      async value => {
        // A sign-in that went through is the session now: what an earlier start could not restore is no longer carried.
        if (login && value?.authenticated === true) { const live = entries.get(id); if (live) live.carried = []; }
        if (!free) touchIdentity(entries.get(id));
        return withSessionSaved(value, await save());
      },
      async error => { if (!free) touchIdentity(entries.get(id)); await save(); throw error; });
    const done = result.then(() => {}, () => {});
    // The operation's own count ends with the operation (what "a sign-in is still running" asks about).
    done.then(() => {
      load.total -= 1;
      if (login) load.logins -= 1;
      if (load.total === 0 && loads.get(id) === load) loads.delete(id);
    });
    const tail = group ? Promise.all([prior, done]).then(() => {}) : done;
    chains.set(id, tail);
    done.then(() => held?.end());
    tail.then(() => {
      if (chains.get(id) === tail) { chains.delete(id); tabGroups.delete(id); }
    });
    return held === null ? result : Promise.race([held.refused, result]);
  }

  function registered(id) {
    if (!identities.has(id)) fail('identity_not_registered', 'identity must be registered before use');
    return id;
  }

  function checkedUrl(value, field = 'url') {
    const parsed = parsedUrl(value);
    if (parsed === null || parsed.protocol !== 'https:' || parsed.username || parsed.password) {
      fail('identity_url_invalid', `${field} must be an exact https URL`);
    }
    if (fixtures && !LOOPBACK_HOSTS.has(parsed.hostname)) {
      fail('identity_url_invalid', `${field} must be a loopback fixture origin in fixture mode`);
    }
    return parsed;
  }

  function checkedOrigin(value, field) {
    const parsed = checkedUrl(value, field);
    if (parsed.pathname !== '/' || parsed.search || parsed.hash) fail('identity_origin_invalid', `${field} must be an origin`);
    return parsed.origin;
  }

  // Positive evidence of a sign-in: one selector, at one origin when given —
  // checked before anything runs, never after the steps did.
  function checkedEvidence(expected) {
    const checked = validateEvidence(expected);
    if (checked?.origin !== undefined) checkedOrigin(checked.origin, 'expectedAuthenticated.origin');
    return checked;
  }

  function validateSteps(steps) {
    if (!Array.isArray(steps) || steps.length > 24) fail('identity_steps_invalid', 'steps must be a bounded array');
    let credential = false;
    for (const step of steps) {
      if (!isPlainObject(step)) fail('identity_steps_invalid', 'each step must be an object');
      if (step.fill) {
        const { fill } = step;
        if (typeof fill.selector !== 'string' || fill.selector.length === 0 || fill.selector.length > 1_024
          || typeof fill.value !== 'string' || fill.value.length > 8_192) {
          fail('identity_steps_invalid', 'fill requires a bounded selector and value');
        }
        checkedOrigin(fill.expectedOrigin, 'fill.expectedOrigin');
        if (fill.transient !== undefined && fill.transient !== true) fail('identity_steps_invalid', 'transient must be true when given');
        if (fill.transient !== true) credential = true;
      } else if (step.click) {
        if (typeof step.click.selector !== 'string' || step.click.selector.length === 0 || step.click.selector.length > 1_024) {
          fail('identity_steps_invalid', 'click requires one bounded selector');
        }
      } else if (step.wait !== undefined) {
        if (!Number.isSafeInteger(step.wait) || step.wait < 0 || step.wait > 30_000) fail('identity_steps_invalid', 'wait is out of bounds');
      } else if (step.holdFor !== undefined) {
        if (!Number.isSafeInteger(step.holdFor) || step.holdFor < 1_000 || step.holdFor > 300_000) {
          fail('identity_steps_invalid', 'holdFor is out of bounds');
        }
      } else fail('identity_steps_invalid', 'unknown login step');
    }
    return { credential };
  }

  // --- the tunnel and the browsers ---------------------------------------------------
  function ensureTunnel() {
    if (tunnel !== null) return Promise.resolve(tunnel);
    tunnelStarting ??= Promise.resolve().then(() => tunnelFactory()).then(started => {
      tunnel = started;
      return started;
    }).finally(() => { tunnelStarting = null; });
    return tunnelStarting;
  }
  // A page an account is sent to is never refused by its tunnel's host
  // policy, whatever op sends it there (navigate, read, sign-in).
  async function allowTarget(url) {
    try { (await ensureTunnel()).allow?.(new URL(url).hostname); } catch { /* the load reports its own failure */ }
  }

  // How the account's browser last stopped, and the checkpoint that clean stop
  // left. A checkpoint is read once: consumed by this launch, or discarded as
  // stale because the stop was not clean.
  // A launch that outlives its bound is closed the moment it arrives, never adopted.
  function launchWithin(spec) {
    let abandoned = false;
    const launching = Promise.resolve().then(() => launcher.launchPersistent(spec));
    launching.then(context => { if (abandoned) context?.close?.().catch?.(() => {}); }, () => {});
    return bounded(launching, launchTimeoutMs,
      () => new IdentityKernelError('identity_launch_failed', `the account's browser did not start within ${launchTimeoutMs} ms`))
      .catch(error => { abandoned = true; throw error; });
  }

  async function launchIdentity(id) {
    if (accountBrowserReady) { const missing = accountBrowserReady(); if (missing) throw missing; }
    if (!networkLocationSaid) {
      let off = false;
      try { off = networkLocation() === 'off'; } catch { off = false; }
      if (off) { networkLocationSaid = true; pendingWarning = NETWORK_LOCATION_OFF; }
    }
    const files = filesFor(paths, profileId(id));
    privateDirectory(files.directory);
    privateDirectory(files.profileDir);
    clearDownloadFiles(path.join(files.directory, 'downloads'));
    const proxy = await ensureTunnel();
    let { device, host } = await prepareFirefoxDevice({ devicePath: files.devicePath, hostProfile,
      proxyServer: proxy.url, launcher, refreshed: egressRefreshed });
    const contextOptions = fixtures ? { ignoreHTTPSErrors: true } : undefined;
    let context = null;
    for (let pass = 1; pass <= 2; pass += 1) {
      const spec = firefoxPersistentLaunchSpec(device, { hostProfile: host, proxyServer: proxy.url,
        userDataDir: files.profileDir, contextOptions });
      for (let attempt = 0; ; attempt += 1) {
        try { context = await launchWithin(spec); break; }
        catch (error) {
          // Camoufox can return just after a clean close, while Firefox is still
          // releasing the profile lock. Reopen waits briefly for that close
          // boundary; it never removes a lock or starts a second context.
          if (attempt >= 2 || !/already running|profile.*(?:lock|in use)/iu.test(`${error?.message ?? error}`)) throw error;
          await delay(250 * (attempt + 1));
        }
      }
      if (!context || typeof context.newPage !== 'function') {
        fail('identity_launch_failed', 'the launcher returned no persistent browser context');
      }
      let version = null;
      try { version = context.browser?.()?.version?.() ?? null; } catch { /* unreadable: nothing changes */ }
      const presenting = firefoxDeviceForVersion(device, version);
      if (presenting === device || pass === 2) break;
      // An upgraded browser: the same device, presenting the version it runs.
      await bounded(context.close(), CLOSE_TIMEOUT_MS, () => null).catch(() => {});
      device = presenting;
      writeStateAtomic(files.devicePath, `${JSON.stringify(device, null, 2)}\n`, { durable: true });
      log(`IDENTITY ${id} device ${device.fingerprintHash} now presents Firefox ${device.browserMajor}`);
    }
    let lastShutdown;
    let cookies;
    let savedAt;
    try {
      ({ lastShutdown, cookies, savedAt } = readCheckpoint(files, device, log));
      writePrivateFile(files.shutdownPath, `${JSON.stringify({ schema: SHUTDOWN_SCHEMA, state: 'running',
        pid: process.pid, since: new Date().toISOString() })}\n`);
    } catch (error) {
      // A browser whose stop could not be tracked is not kept running.
      await bounded(context.close(), CLOSE_TIMEOUT_MS, () => null).catch(() => {});
      throw error;
    }
    // PROVIDERKEEP1112 B1: whatever the last stop was, the checkpoint's session cookies the profile's own store does not
    // hold are restored; the store's own cookie always wins.
    const checkpointed = cookies.length;
    // What could not be restored is carried in every checkpoint until it restores or a sign-in replaces the session: a
    // restore the browser refused (or a store that could not be listed) never empties the last good checkpoint.
    let carried = [];
    if (cookies.length > 0) {
      let native = null;
      try { native = await bounded(context.cookies(), CLOSE_TIMEOUT_MS, () => new Error('deadline')); } catch { native = null; }
      if (native === null) { carried = cookies; cookies = []; } else cookies = cookiesToRestore(cookies, native);
    }
    let restored = 0;
    if (cookies.length > 0) {
      try {
        await bounded(context.addCookies(cookies), CLOSE_TIMEOUT_MS, () => new Error('deadline'));
        restored = cookies.length;
      } catch {
        for (const cookie of cookies) {
          try { await bounded(context.addCookies([cookie]), CLOSE_TIMEOUT_MS, () => new Error('deadline')); restored += 1; }
          catch { carried.push(cookie); }
        }
      }
    }
    const entry = { id, context, device, files, signIn: null, closing: false, checkpointSha: null, carried,
      openedAt: Date.now(), life: null, closePromise: null };
    context.on?.('page', page => { adoptPopup(entry, page); watchCommits(page); });
    for (const existing of context.pages?.() ?? []) watchCommits(existing);
    // Firefox can display a PDF without emitting a download. Watch the
    // account's main documents and popups, also across direct navigate.
    context.on?.('response', response => {
      const request = response.request();
      if (!request.isNavigationRequest()) return;
      const headers = response.headers();
      if (response.status() < 200 || response.status() >= 300
        || !/^application\/pdf(?:\s*;|$)/iu.test(headers['content-type'] ?? '')
        || /^attachment(?:\s*;|$)/iu.test(headers['content-disposition'] ?? '')) return;
      let frame;
      try { frame = request.frame(); }
      catch {
        // A popup's initial response can precede creation of its frame.
        // It still belongs to this account; never offer an older file for it.
        downloadSlots.get(entry)?.clear();
        return;
      }
      const page = frame.page();
      // The slot is account-wide. Do not wait for asynchronous popup adoption
      // before invalidating it for the popup's initial PDF response.
      if (!tabs.owns(page) && frame === page.mainFrame()) downloadSlots.get(entry)?.clear();
    });
    context.on?.('close', () => {
      if (entries.get(profileId(id)) !== entry) return;
      tabs.revoke(entry);
      entries.delete(id);
      // LIVEVIEW1112 fix 4 (A12): the lease ends before anything else; with no browser left its save is a failed one.
      accountViews.end(id, 'browser_lost').catch(() => {});
      if (!entry.closing) {
        lostAt.set(profileId(id), Date.now());
        log(`IDENTITY ${id} browser stopped unexpectedly; its next launch merges its last checkpoint`);
      }
    });
    if (closing !== null) {
      await bounded(context.close(), CLOSE_TIMEOUT_MS, () => null).catch(() => {});
      fail('identity_kernel_closing', 'the identity kernel is shutting down');
    }
    entries.set(id, entry);
    entry.life = createIdentityLife({
      readEngine: () => loadEngineSettings(engineSettingsOptions).engine,
      openedAt: entry.openedAt,
      override: identities.get(id)?.idle,
      readBusy: () => identityBusy(entry),
      clock: options.identityLifeClock,
      // Identity cleanup is deliberately coarse: settings changes take effect on the next tick,
      // without opening a per-browser settings-file read every second.
      pollMs: options.identityLifePollMs ?? 30_000,
      onClose: async () => {
        if (entries.get(entry.id) !== entry || identityBusy(entry)) {
          entry.life.closeFailed();
          return;
        }
        const closed = await closeEntry(entry, { lifecycle: false });
        if (closed) entry.life.closeSucceeded();
        else entry.life.closeFailed();
      },
      onError: error => log(`IDENTITY ${entry.id} idle monitor ${error.code ?? 'failed'}`),
    });
    const row = identities.get(id);
    // A pending second factor lived on a page of the previous browser: it went
    // with it, and nothing is pending on this one yet.
    updateRow(id, { fingerprintHash: device.fingerprintHash, lastShutdown,
      ...(row.state === 'registered' || row.state === 'challenge' ? { state: 'active', pendingAction: null } : {}) });
    log(`IDENTITY ${id} browser up as device ${device.fingerprintHash} (last stop: ${lastShutdown ?? 'first launch'};`
      + ` ${restored} of ${cookies.length} session cookies restored`
      + `${checkpointed > cookies.length ? `, ${checkpointed - cookies.length} already held by the profile` : ''}`
      + `${savedAt && lastShutdown !== 'clean' ? `, checkpoint of ${savedAt}` : ''}`
      + `${carried.length ? `; ${carried.length} not restored, kept in the checkpoint to try again` : ''})`);
    // The merged store is the checkpoint from now on: the one read is replaced, never laid again over a newer store.
    await checkpointEntry(entry, 'launch');
    armCheckpoints();
    return entry;
  }

  async function open(id) {
    refuseWhileClosing();
    refuseProfileLease(id);
    const root = profileId(id);
    const live = entries.get(root);
    if (live?.closing) await live.closePromise?.catch(() => {});
    const entry = entries.get(root) ?? await launchIdentity(root);
    await verifyLinkedAccount(id, entry);
    return entry;
  }

  // PROVIDERKEEP1112 B1: a running profile's session cookies, checkpointed. Written only when they changed; never while
  // the profile is closing (the close writes its own) or after it stopped. A failure costs only this checkpoint: the
  // previous one stands.
  // Answers 'written', 'unchanged' (both: saved), 'none' (the kernel itself closed the profile: its close saved it) or
  // 'failed'. A profile that went away without the kernel closing it (a browser that disconnected) is 'failed': the
  // session it held is not known to be saved (the Benchmark seat's hold on 0a8c7fa2e).
  async function checkpointEntry(entry, reason) {
    if (entries.get(entry.id) !== entry || entry.closing) return entry.closing ? 'none' : 'failed';
    try {
      const cookies = await bounded(entry.context.cookies(), CLOSE_TIMEOUT_MS, () => new Error('deadline'));
      if (entries.get(entry.id) !== entry || entry.closing) return entry.closing ? 'none' : 'failed';
      const text = checkpointText(entry.device, withCarried(cookies, entry.carried), reason);
      const same = sha256(JSON.stringify(JSON.parse(text).cookies));
      if (same === entry.checkpointSha) return 'unchanged';
      writePrivateFile(entry.files.checkpointPath, text);
      entry.checkpointSha = same;
      return 'written';
    } catch {
      // Only a close the kernel made itself has nothing left to save here; a disconnect, or a listing that failed, is
      // not saved.
      return entry.closing ? 'none' : 'failed';
    }
  }
  // When each account's browser last went away without the kernel closing it.
  const lostAt = new Map();
  // `since`: when the operation began. No running profile is fine only when none was lost since then (the operation
  // closed it itself, or there was none): a browser that disconnected during or after the operation is not saved.
  function checkpointLive(id, reason, since = null) {
    const entry = entries.get(profileId(id));
    if (entry !== undefined) return checkpointEntry(entry, reason);
    return Promise.resolve(since !== null && (lostAt.get(profileId(id)) ?? -1) >= since ? 'failed' : 'none');
  }
  const SESSION_NOT_SAVED = 'the account\'s session after this operation could not be saved yet; a restart before the next save may bring back what this operation changed in it (a sign-out among them)';
  // A save that failed is not a success, all the way through the caller (the broker advances a sign-in only on ok).
  function withSessionSaved(value, saved) {
    if (saved !== 'failed' || value === null || typeof value !== 'object' || Array.isArray(value)) return value;
    // GOOGLESIGNIN1212 Gate (2) / P14 (Verifier + a reviewer): a verified relying-site sign-in STILL reports success when
    // the checkpoint write fails, with the save failure visibly surfaced alongside it (never a flat failure).
    if (value.siteSignedIn === true && value.authenticated === true) {
      return { ...value, ok: true, sessionSaved: false, checkpointStatus: 'failed',
        checkpointWarning: 'session_not_saved', checkpointError: 'session_not_saved', warning: SESSION_NOT_SAVED };
    }
    return { ...value, ok: false, code: 'session_not_saved', sessionSaved: false, error: SESSION_NOT_SAVED,
      next: 'observe the account (observe with its identityId) once more before going on: its session is saved on the next answer that says nothing of it' };
  }
  // Every minute while any profile runs, each one's checkpoint, inside its account's queue (never during an operation).
  let checkpointTimer = null;
  function armCheckpoints() {
    if (checkpointTimer !== null) return;
    checkpointTimer = setInterval(() => {
      if (closing !== null) return;
      for (const id of entries.keys()) run(id, { free: true }, () => null);
    }, CHECKPOINT_EVERY_MS);
    checkpointTimer.unref?.();
  }

  // A clean close: checkpoint the session cookies Firefox will not keep, close
  // the profile (which flushes it), and only then record the stop as clean.
  async function closeEntry(entry, options = {}) {
    if (entry.closePromise) return entry.closePromise;
    const work = closeEntryNow(entry, options);
    entry.closePromise = work;
    try { return await work; } finally { if (entry.closePromise === work) entry.closePromise = null; }
  }
  async function closeEntryNow(entry, { checkpoint = true, requireCheckpoint = false, lifecycle = true } = {}) {
    if (lifecycle) entry.life?.stop();
    entry.closing = true;
    let text = null;
    if (checkpoint) {
      try {
        const cookies = await bounded(entry.context.cookies(), CLOSE_TIMEOUT_MS, () => new Error('deadline'));
        text = checkpointText(entry.device, withCarried(cookies, entry.carried), 'close');
        writePrivateFile(entry.files.checkpointPath, text);
      } catch {
        if (requireCheckpoint) { entry.closing = false; return false; }
        // PROVIDERKEEP1112: the browser did not list its cookies; the last running checkpoint stands (it is never older
        // than the last finished operation), and the stop is recorded as not clean.
        text = null;
      }
    }
    const closed = await bounded(Promise.resolve().then(() => entry.context.close()), CLOSE_TIMEOUT_MS,
      () => new Error('deadline')).then(() => true, () => false);
    if (!closed) {
      if (text !== null) log(`IDENTITY ${entry.id} browser did not close within ${CLOSE_TIMEOUT_MS} ms; its checkpoint of this moment stands`);
      // The context is still live: retain ownership so later commands cannot
      // launch another browser on this native profile. A future close event is
      // then recorded as an unexpected stop in the ordinary way.
      entry.closing = false;
      return false;
    }
    if (entries.get(entry.id) === entry) entries.delete(entry.id);
    if (!checkpoint) return true;
    if (text === null) {
      // Closed, but with no checkpoint of this moment: recorded as not clean, so the next launch merges the last running
      // checkpoint (the earlier code removed it and recorded a clean stop, and the session was lost).
      try { writePrivateFile(entry.files.shutdownPath, `${JSON.stringify({ schema: SHUTDOWN_SCHEMA, state: 'closed_unchecked', at: new Date().toISOString() })}\n`); }
      catch { /* unrecorded: counts as interrupted all the same */ }
      return true;
    }
    try {
      writePrivateFile(entry.files.shutdownPath, `${JSON.stringify({ schema: SHUTDOWN_SCHEMA, state: 'clean',
        at: new Date().toISOString(), checkpoint: text === null ? null : sha256(text) })}\n`);
      return true;
    } catch (error) {
      // Unrecorded, the stop counts as interrupted: the checkpoint is never used.
      log(`IDENTITY ${entry.id} clean stop not recorded (${`${error?.message ?? error}`.slice(0, 120)})`);
      return false;
    }
  }

  // Generic exclusive custody for a local client. The kernel never launches
  // a visible browser. A durable lease blocks every open/forget across restarts;
  // neither a deadline nor a dead client silently makes a profile safe to reuse.
  function readProfileLease(file) {
    try { return readFileSync(file, 'utf8'); }
    catch (error) {
      if (error?.code === 'ENOENT') return null;
      fail('identity_custody_unreadable', 'profile custody could not be read; its profile was preserved');
    }
  }
  function hasProfileLease(id) {
    try { return readProfileLease(filesFor(paths, profileId(id)).leasePath) !== null; }
    catch { return true; } // status remains available; unreadable custody is occupied
  }
  function refuseProfileLease(id) {
    if (hasProfileLease(id)) fail('identity_profile_in_use', 'the account profile is held by another local client');
  }
  function checkedLease(command) {
    if (typeof command.leaseId !== 'string' || !/^[a-f0-9-]{36}$/u.test(command.leaseId)
      || !Number.isSafeInteger(command.holderPid) || command.holderPid <= 0) {
      fail('identity_custody_invalid', 'profile custody requires a local holder and lease');
    }
  }
  async function acquireProfile(command) {
    const id = registered(identityId(command.identityId));
    checkedLease(command);
    if (id === DEFAULT_IDENTITY) fail('identity_account_required', 'profile custody needs an account identity');
    return run(id, {}, async () => {
      const files = filesFor(paths, profileId(id));
      tabs.guard(entries.get(profileId(id)));
      const existing = readProfileLease(files.leasePath);
      if (existing !== null) {
        let lease;
        try { lease = JSON.parse(existing); } catch { /* invalid custody remains closed */ }
        if (lease?.leaseId !== command.leaseId || lease?.holderPid !== command.holderPid) refuseProfileLease(id);
        return { ok: true, leaseId: lease.leaseId, identity: publicRow(id), files, spec: lease.spec };
      }
      try { process.kill(command.holderPid, 0); } catch { fail('identity_custody_invalid', 'the local holder is not running'); }
      const entry = await open(id);
      const spec = firefoxPersistentLaunchSpec(entry.device, { hostProfile,
        proxyServer: (await ensureTunnel()).url, userDataDir: files.profileDir,
        ...(fixtures ? { contextOptions: { ignoreHTTPSErrors: true } } : {}) });
      if (!await closeEntry(entry, { requireCheckpoint: true })) {
        fail('identity_close_failed', 'the account browser could not be checkpointed and closed; its profile was preserved');
      }
      verifiedProviders.delete(profileId(id));
      humanSteps.delete(id);
      writePrivateFile(files.leasePath, `${JSON.stringify({ leaseId: command.leaseId,
        holderPid: command.holderPid, createdAt: new Date().toISOString(), spec })}\n`);
      // GOOGLESIGNIN1212 T7 (the Advisor's answer): handing the profile to the person's window does not unverify it. The
      // verification it had stands until a later check says otherwise (re-verified on Done/release); clearing it here
      // made every account the person had signed in look as if it never was.
      updateRow(id, { lastShutdown: 'clean', pendingAction: null });
      return { ok: true, leaseId: command.leaseId, identity: publicRow(id), files, spec };
    });
  }
  async function releaseProfile(command) {
    const id = registered(identityId(command.identityId));
    checkedLease(command);
    return run(id, {}, async () => {
      const files = filesFor(paths, profileId(id)), text = readProfileLease(files.leasePath);
      if (text === null) return { ok: true, released: true, identity: publicRow(id) };
      let lease;
      try { lease = JSON.parse(text); } catch { /* refuse unreadable custody */ }
      if (lease?.leaseId !== command.leaseId || lease?.holderPid !== command.holderPid || command.closed !== true) {
        fail('identity_custody_invalid', 'only the holder may release a closed profile');
      }
      // The holder only sends this after its native context has closed. No
      // checkpoint values cross IPC; both owners use the same private files.
      unlinkSync(files.leasePath);
      return { ok: true, released: true, identity: publicRow(id) };
    });
  }

  // --- pages ---------------------------------------------------------------------------
  // The sign-in page is the account's continuation: it survives between calls
  // (and owner restarts) until a sign-in navigates it. A popup it opens joins
  // it, so steps follow the provider's popup and come back when it closes.
  function adoptPopup(entry, page) {
    const signIn = entry.signIn;
    if (signIn === null) return;
    const openedAt = Date.now();
    const press = entry.connectPress;
    const afterPress = press && !tabs.has(entry) && openedAt >= press.at && openedAt - press.at <= 10_000;
    // Mark the candidate synchronously: opener() is asynchronous and the next inspect must not replay the root button.
    if (afterPress) entry.pendingPopup = page;
    Promise.resolve().then(() => page.opener?.()).then(async opener => {
      if (entry.signIn !== signIn) return;
      if (opener && (opener === signIn.root || signIn.popups.includes(opener))) {
        if (!signIn.popups.includes(page)) signIn.popups.push(page);
        signIn.focus = null;
        if (entry.pendingPopup === page) entry.pendingPopup = null;
        return;
      }
      // GOOGLESIGNIN1212 a reviewer (P09): follow a new tab opened without an opener link (`rel=noopener`) when it opened
      // AFTER a provider button press in this transaction (within 10 s) and lands on an expected provider origin.
      if (!afterPress || opener || tabs.owns(page)) return;
      // Opener-less candidates become working pages only after a matching provider origin is observed.
      const waitUntil = Math.min(Date.now() + 6_000, press.at + 10_000);
      while (Date.now() < waitUntil && pageIsOpen(page) && entry.signIn === signIn && !tabs.owns(page)) {
        const orig = originOf(page.url());
        if (orig && press.providerOrigins.includes(orig)) {
          if (!signIn.popups.includes(page)) signIn.popups.push(page);
          signIn.focus = null;
          entry.sawProviderOrigin = true;
          if (entry.pendingPopup === page) entry.pendingPopup = null;
          return;
        }
        entry.pendingPopup = page;
        await delay(50);
      }
      // It did not become the provider's page: not part of this sign-in.
      const at = signIn.popups.indexOf(page);
      if (at >= 0) signIn.popups.splice(at, 1);
      if (signIn.focus === page) signIn.focus = null;
      if (entry.pendingPopup === page) entry.pendingPopup = null;
    }).catch(() => {});
  }

  function signInPages(entry) {
    const signIn = entry.signIn;
    if (signIn === null) return [];
    return [...signIn.popups].reverse().concat([signIn.root]).filter(pageIsOpen);
  }

  // PROVIDERKEEP1112 part D (row D06): closePopup puts the working page back on the closed pop-up's opener (`focus`); a
  // pop-up opened after that is the working page again.
  const activePage = entry => {
    const pages = signInPages(entry), focus = entry.signIn?.focus;
    return focus && pages.includes(focus) ? focus : pages[0] ?? null;
  };
  // LIVEVIEW1112 fix 4: the live views of this kernel's accounts (src/apc-account-view.mjs). One per account browser:
  // linked provider accounts share it. The viewer is the engine's own Chrome with a profile of its own under `views`;
  // window consent is today's rule (ruling 190). `viewHooks` and `liveViewFactory` are a test's own, handed to this
  // constructor in code: the daemon passes neither, and nothing read from a request or the environment sets them.
  const viewsDirectory = path.join(paths.stateRoot, 'views');
  let viewDoor = null;
  const accountViews = createAccountViews({ stateDirectory: viewsDirectory,
    viewerExecutable: typeof options.viewerExecutable === 'function' ? options.viewerExecutable
      : () => options.viewerExecutable ?? resolveEngineChromeExecutable({ root: path.join(engineHome(), 'browser-kernel-b0') }).executablePath,
    resolveDisplay: options.resolveDisplay ?? resolveUserDisplay,
    consentSetting: typeof options.windowConsent === 'function' ? options.windowConsent
      : () => { try { return readWindowConsentSettings(options.engineSettingsOptions?.filePath ? { filePath: options.engineSettingsOptions.filePath } : {}).setting === 'auto' ? 'auto' : 'ask'; } catch { return 'ask'; } },
    hosted: () => viewLaneHosted(), kernelPid,
    groupOf: id => (identities.has(id) ? profileId(id) : null),
    browserOf: group => (hasProfileLease(group) ? 'external' : entries.has(group) ? 'running' : 'stopped'),
    pageOf: group => { const entry = entries.get(group); return entry === undefined || entry.closing ? null : activePage(entry); },
    // The release (A6): the provider account on the page as it is now, so a sign-in finished by hand is the row's
    // state; then the session's checkpoint (PROVIDERKEEP1112 part B), committed before the lease is released.
    // Invalidate at the grant, even if the person closes the root and no
    // page remains for the release's best-effort authentication reread.
    onControl: group => {
      entries.get(group)?.life?.touch();
      tabs.revoke(entries.get(group));
    },
    onView: id => entries.get(profileId(id))?.life?.touch(),
    reread: (group, page) => rereadAfterControl(group, page),
    save: async group => { const entry = entries.get(group); return entry === undefined ? 'none' : checkpointEntry(entry, 'view-release'); },
    journal: (op, fields) => log(`IDENTITY ${op} ${JSON.stringify(fields)}`),
    hooks: options.viewHooks ?? {},
    ...(options.liveViewFactory ? { liveViewFactory: options.liveViewFactory } : {}) });

  // A person watching, a live operation, a claimed account tab, profile custody,
  // or a download still in flight keeps the identity browser open. A passive
  // watch does not count as activity, so abandoned views can still close later.
  function identityBusy(entry) {
    if (!entry || entries.get(entry.id) !== entry) return false;
    if ((loads.get(entry.id)?.total ?? 0) > 0) return true;
    if (tabs.has(entry)) return true;
    if (hasProfileLease(entry.id)) return true;
    if (accountViews.row(entry.id).view === 'control') return true;
    return downloadSlots.get(entry)?.busy?.() === true;
  }

  function touchIdentity(entry) {
    entry?.life?.touch();
    try {
      const origin = originOf(activePage(entry)?.url?.() ?? '');
      if (origin) entry?.life?.visit(origin);
    } catch { /* page may close while activity is being recorded */ }
  }
  // Passkeys (D-526): each account browser's WebAuthn environment, driven by
  // the owner's `passkey` commands (src/apc-identity-passkeys.mjs).
  const identityPasskeys = createIdentityPasskeys({
    entryOf: id => {
      const entry = entries.get(profileId(id));
      return !entry || hasProfileLease(id) ? null : entry;
    },
    pageOf: entry => activePage(entry),
    log,
  });

  async function freshSignIn(entry) {
    tabs.revoke(entry);
    entry.connectStarting = false;
    for (const id of humanSteps.keys()) if (profileId(id) === entry.id) humanSteps.delete(id);
    for (const popup of entry.signIn?.popups ?? []) if (pageIsOpen(popup)) popup.close().catch(() => {});
    const blank = entry.context.pages().find(page => pageIsOpen(page) && page.url() === 'about:blank'
      && !tabs.owns(page) && page !== entry.signIn?.root);
    const root = pageIsOpen(entry.signIn?.root) ? entry.signIn.root : blank ?? await entry.context.newPage();
    entry.signIn = { root, popups: [] };
    return root;
  }

  async function pageAtOrigin(entry, origin) {
    const deadlineAt = Date.now() + ORIGIN_WAIT_MS;
    for (;;) {
      const found = signInPages(entry).find(page => originOf(page.url()) === origin);
      if (found) return found;
      if (Date.now() >= deadlineAt) return null;
      await delay(100);
    }
  }

  // Positive evidence, and the page it was seen on: a sign-in is verified — and
  // has landed — where its evidence is, not on a provider popup still closing.
  // A redirect back to the site may still be on its way: a page of this sign-in
  // has the evidence's bound to reach its origin, and it counts only there.
  async function evidence(entry, expected, waitMs = EVIDENCE_TIMEOUT_MS) {
    if (expected === null) return { authenticated: false, origin: null, page: null };
    const origin = expected.origin === undefined ? null : checkedOrigin(expected.origin, 'expectedAuthenticated.origin');
    const deadlineAt = Date.now() + waitMs;
    const at = () => (origin === null ? activePage(entry)
      : signInPages(entry).find(p => originOf(p.url()) === origin) ?? null);
    let page = at();
    while (page === null && Date.now() < deadlineAt) {
      await delay(100);
      page = at();
    }
    if (page === null) return { authenticated: false, origin, page: null };
    const found = await page.waitForSelector(expected.selector, { state: 'attached',
      timeout: Math.max(1, deadlineAt - Date.now()) }).then(() => true, () => false);
    const authenticated = found && pageIsOpen(page) && (origin === null || originOf(page.url()) === origin);
    return { authenticated, origin: origin ?? originOf(page.url()), page };
  }

  function recordVerdict(id, { verdict, origin, authenticated, checked, signedOut = false }) {
    const row = identities.get(id);
    let state;
    if (authenticated) state = 'authenticated';
    else if (verdict.state !== 'active') state = verdict.state;
    // Positive evidence that was asked for and not found ends an old verdict;
    // otherwise an earlier verification still stands, scoped to its origin.
    else state = row.state === 'authenticated' && !checked ? 'authenticated' : 'active';
    const now = new Date().toISOString();
    const accountKind = authenticated ? PROVIDER_EVIDENCE[row.provider]?.find(target => target.expectedAuthenticated.origin === origin)?.accountKind : null;
    // GOOGLESIGNIN1212 T7: "signed out" is a check that asked for this account's evidence and did not find it; it is not
    // the same as never checked ("not verified"). A later verification clears it.
    // (Only evidence of sign-out, a provider sign-in form where the account page should be, says it; a missing marker alone
    // does not: the a reviewer advisor's review 1, finding 6.)
    signedOut = signedOut === true && !authenticated && state === 'active';
    if (signedOut || (row.state === 'authenticated') !== (state === 'authenticated')) tabs.revoke(entries.get(profileId(id)));
    return updateRow(id, {
      ...(accountKind ? { accountKind } : {}),
      state, pendingAction: state === 'challenge' ? verdict.pendingAction : null,
      ...(authenticated || state === 'challenge' || state === 'blocked' ? { lastOrigin: origin } : {}),
      ...(authenticated ? { lastVerifiedAt: now, signedOutAt: null } : {}),
      ...(signedOut ? { signedOutAt: now } : {}),
    });
  }

  // --- operations ------------------------------------------------------------------------
  async function register(command) {
    const id = validateRegister(command);
    const existing = identities.get(id);
    for (const key of ['provider', 'accountId']) {
      if (existing?.[key] && command[key] !== undefined && command[key] !== existing[key]) {
        fail('identity_account_mismatch', 'an identity stays bound to the account it was registered for');
      }
    }
    const link = command.profileIdentityId ?? existing?.profileIdentityId;
    if (link) {
      const source = registered(identityId(link));
      if (profileId(source) !== source || source === id || !identities.get(source).accountId
        || (command.provider ?? existing?.provider) !== 'github'
        || !validGitHubAccount(command.accountName ?? existing?.accountName)) {
        fail('identity_profile_link_invalid', 'linked GitHub accounts require an existing source profile and account name');
      }
      if (existing && (existing.profileIdentityId !== source
        || (command.accountName && command.accountName.toLowerCase() !== existing.accountName?.toLowerCase()))) {
        fail('identity_account_mismatch', 'an account cannot be rebound to a different native profile');
      }
    }
    const proof = link ? verifiedProviders.get(link) : null;
    const accountName = command.accountName ?? existing?.accountName;
    const verified = proof?.provider === 'github' && entries.has(link) && !hasProfileLease(link) && Date.now() - Date.parse(proof.verifiedAt) < 30_000
      && proof.account.toLowerCase() === accountName?.toLowerCase();
    identities.set(id, storedRow({ ...(existing ?? { state: 'registered' }), id,
      ...(link ? { profileIdentityId: link, accountName } : {}),
      ...(verified ? { state: 'authenticated', pendingAction: null, lastOrigin: proof.origin, lastVerifiedAt: proof.verifiedAt } : {}),
      ...(command.provider !== undefined ? { provider: command.provider } : {}),
      ...(command.accountId !== undefined ? { accountId: command.accountId } : {}),
      ...(command.label !== undefined ? { label: command.label } : {}),
      ...(command.profileKind !== undefined ? { profileKind: command.profileKind } : {}) }));
    if (command.displayName !== undefined) identityDisplayNames.set(id, command.displayName);
    else identityDisplayNames.delete(id);
    await saveRegistry();
    return { ok: true, identity: publicRow(id) };
  }

  // A read that names no account, or names the accountless default profile
  // (as the broker bridge does), reads there; it is registered on first use.
  function readerFor(command) {
    if (command.identityId === undefined || command.identityId === DEFAULT_IDENTITY) {
      if (!identities.has(DEFAULT_IDENTITY)) {
        identities.set(DEFAULT_IDENTITY, storedRow({ id: DEFAULT_IDENTITY, label: 'Default reading profile' }));
        saveRegistry();
      }
      return DEFAULT_IDENTITY;
    }
    return registered(identityId(command.identityId));
  }

  async function connect(command) {
    const id = registered(identityId(command.identityId));
    return run(id, {}, async () => {
      await open(id);
      return { ok: true, identity: publicRow(id) };
    });
  }

  // A read opens a page of its own on the account's profile and closes it (and
  // what it opened) when it ends: the account's sign-in page is never moved.
  async function read(command) {
    const id = readerFor(command);
    const target = checkedUrl(command.url).href;
    const expected = checkedEvidence(command.expectedAuthenticated);
    return run(id, {}, async () => {
      await allowTarget(target);
      const entry = await open(id);
      const opened = [];
      const onPage = page => opened.push(page);
      entry.context.on?.('page', onPage);
      const page = await entry.context.newPage();
      try {
        const outcome = await readFirefoxPage(page, { url: target, timeoutMs: timeoutFor(command.timeoutMs),
          device: entry.device });
        let authenticated = null;
        if (expected !== null) {
          const origin = expected.origin === undefined ? originOf(page.url())
            : checkedOrigin(expected.origin, 'expectedAuthenticated.origin');
          authenticated = originOf(page.url()) === origin && await page.waitForSelector(expected.selector,
            { state: 'attached', timeout: EVIDENCE_TIMEOUT_MS }).then(() => true, () => false);
          recordVerdict(id, { verdict: { state: 'active', pendingAction: null }, origin, authenticated,
            checked: true });
        }
        // Where the read landed keeps no query or fragment: a provider's
        // redirect back to a site carries its codes there.
        // This read ran on a page of its own and closed it: the account's page
        // (what its sign-in, describe and actions act on) did not move. Both
        // are named, so an agent never takes one for the other.
        const accountPage = activePage(entry);
        return { ok: true, identityId: id, ...outcome, ...await providerAccountFor(id, page), finalUrl: publicUrl(outcome.finalUrl),
          page: { role: 'isolated_read', url: publicUrl(outcome.finalUrl) },
          accountPage: accountPage === null ? null : publicUrl(accountPage.url()),
          ...(authenticated === null ? {} : { authenticated }) };
      } finally {
        entry.context.off?.('page', onPage);
        for (const popup of opened) {
          const opener = await bounded(Promise.resolve().then(() => popup.opener?.()), 1_000, () => null).catch(() => null);
          if (opener === page) popup.close().catch(() => {});
        }
        await bounded(page.close({ runBeforeUnload: false }), CLOSE_TIMEOUT_MS, () => null).catch(() => {});
      }
    });
  }

  function providerOriginsFor(id) {
    const known = {
      google: ['https://accounts.google.com'],
      microsoft: ['https://login.microsoftonline.com', 'https://login.live.com', 'https://login.windows.net'],
      github: ['https://github.com'], apple: ['https://appleid.apple.com', 'https://idmsa.apple.com'],
    };
    return fixtures && Array.isArray(options.fixtureProviderOrigins)
      ? options.fixtureProviderOrigins.map(value => checkedOrigin(value, 'fixtureProviderOrigins'))
      : known[identities.get(id).provider] ?? [];
  }

  async function humanStepFor(id, page, text, authenticated = false) {
    const described = authenticated ? null : describeIdentityChallenge(text);
    if (page === null || described === null || BLOCKED.test(`${text ?? ''}`)) {
      humanSteps.delete(id); return {};
    }
    const surface = await bounded(page.evaluate(identityChallengeSurface, {}), LOOK_MS,
      () => new Error('challenge inspection timed out')).catch(() => null);
    // A moving page is observed again; never answer a number from an earlier page.
    if (!surface || JSON.stringify(describeIdentityChallenge(surface.text)) !== JSON.stringify(described)) {
      humanSteps.delete(id); return {};
    }
    let current = humanSteps.get(id);
    const fingerprint = sha256(surface.snapshot);
    if (!current || current.page !== page || current.fingerprint !== fingerprint || current.expiresAt <= Date.now()) {
      current = { id: randomUUID(), page, fingerprint, snapshot: surface.snapshot,
        kind: described.kind, origin: surface.origin, expiresAt: Date.now() + 5 * 60_000, consumed: false };
      humanSteps.set(id, current);
    }
    current.canSubmitCode = described.kind === 'enter_code' && surface.canRespond === true
      && (providerOriginsFor(id).includes(current.origin) || current.origin === entries.get(profileId(id))?.relyingOrigin);
    return { humanStep: { id: current.id, identityId: id, ...described, origin: current.origin,
      expiresAt: new Date(current.expiresAt).toISOString(), status: current.consumed ? 'submitted' : 'waiting',
      canSubmitCode: !current.consumed && current.canSubmitCode } };
  }

  async function respondToChallenge(command) {
    const id = registered(identityId(command.identityId));
    const requestId = validateRequestId(command.requestId);
    if (requestId === null) fail('identity_request_invalid', 'a challenge response requires requestId');
    if (typeof command.challengeId !== 'string' || command.challengeId.length > 64
      || typeof command.code !== 'string' || !/^\d{4,10}$/u.test(command.code)) {
      fail('identity_challenge_invalid', 'a challenge response requires its id and transient MFA digits');
    }
    checkedEvidence(command.expectedAuthenticated);
    const earlier = requests.get(requestId);
    if (earlier) {
      if (earlier.identityId !== id || earlier.challengeId !== command.challengeId) {
        fail('identity_request_conflict', 'that requestId belongs to another account or challenge');
      }
      return earlier.promise;
    }
    const promise = run(id, { login: true }, async () => {
      const current = humanSteps.get(id), entry = entries.get(profileId(id));
      if (!current || !entry || current.id !== command.challengeId || current.consumed
        || current.expiresAt <= Date.now() || activePage(entry) !== current.page) {
        fail('identity_challenge_stale', 'observe the current sign-in before supplying a code');
      }
      const allowedOrigins = [...providerOriginsFor(id), ...(entry.relyingOrigin ? [entry.relyingOrigin] : [])];
      if (current.kind !== 'enter_code' || !allowedOrigins.includes(current.origin)) {
        fail('identity_challenge_not_code', 'this challenge does not accept a code at the selected provider or relying site');
      }
      // Consume before touching the provider. An uncertain result is observed,
      // never silently retried with a new submission.
      current.consumed = true;
      const result = await bounded(submitIdentityChallenge(current.page, {
        snapshot: current.snapshot, origin: current.origin, code: command.code,
      }), LOOK_MS, () => new IdentityKernelError('identity_challenge_outcome_unknown', 'observe before continuing; code submission outcome is unknown'));
      if (result.reason === 'sign_in_action_outcome_unknown') {
        fail('identity_challenge_outcome_unknown', 'observe before continuing; code submission outcome is unknown');
      }
      if (!result.ok) fail('identity_challenge_stale', 'the challenge changed; observe it before continuing');
      await delay(400);
      return { ...await observe({ identityId: id, expectedAuthenticated: command.expectedAuthenticated }), requestId };
    }).finally(() => { command.code = ''; });
    requests.set(requestId, { identityId: id, challengeId: command.challengeId, promise });
    promise.catch(() => {});
    while (requests.size > REQUEST_MEMORY) requests.delete(requests.keys().next().value);
    return promise;
  }

  // A bot wall on the account's page, looked at and never touched: many walls
  // clear on their own once the browser has been watched for a while (a
  // passive check). Wait for that, bounded, re-reading through the one standing
  // predicate (accountChallengeStanding: title, wording, and challenge_frame).
  async function dwellOnWall(page, kind, patienceMs) {
    const startedAtMs = Date.now();
    let current = kind;
    while (current !== null && Date.now() - startedAtMs < patienceMs) {
      await delay(Math.min(750, Math.max(0, patienceMs - (Date.now() - startedAtMs))));
      const seen = await accountChallengeStanding(page).catch(() => ({ kind: current }));
      current = seen ? seen.kind : null;
      if (current === 'block') break;
    }
    return Object.freeze({ kind, cleared: current === null, waitedMs: Date.now() - startedAtMs,
      ...(current === 'block' ? { now: 'block' } : {}) });
  }

  // CAPTCHASOLVE1112 Part 5 (DESIGN.md 3.2-3.6, D6, a reviewer, T5, rows 5.1-5.13): one meeting function for all four reply
  // edges (navigate, after_action, describe, observe).
  //  - Unarmed (autoSolve off or passive gate): NO dwell, NO tick, NO port; keeps Part A's exact reply shape.
  //  - Once per challenge (row 5.3): remembered by (mainFrame commit, challengeKey). A navigation or a new frame
  //    (e.g. a checkbox escalating to a puzzle frame) has a new key and is met again.
  //  - Time bounds (row 5.10, Advisor 10:27Z point 2): widget tick gates on its own >= 6 s budget; solver loop gates
  //    on >= 20 s (18 s attempt + 2 s margin). With <= 5 s left neither starts; the reply says a challenge stands.
  //  - Tick before solve (D6, T3a, rows 5.5/5.7/5.9): if no puzzle region is already showing, ticks one verification
  //    checkbox carrying T5's guards + regionCredential; if a puzzle stands after (or was already showing), runs
  //    solveAccountWall with stillWalled = accountChallengeStanding (G3, row 5.6). No port issued when local models
  //    are unavailable.
  const SOLVE_MIN_BUDGET_MS = SOLVER_POLICY.attemptBudgetMs + 2_000;
  const TICK_MIN_BUDGET_MS = 6_000;
  const pageCommitOf = page => { watchCommits(page); return pageCommits.get(page)?.commit ?? 0; };
  const challengeMemoryFor = page => {
    let seen = metChallenges.get(page);
    if (!seen) { seen = new Map(); metChallenges.set(page, seen); }
    return seen;
  };
  const journalPort = entry => log(`IDENTITY challenge-port ${JSON.stringify(entry)}`);

  async function inspectChallengeRegion(page) {
    try {
      const view = accountChallengeView(page);
      const raw = await view.discover();
      if (!raw) return { found: false, credential: false, solvable: false };
      if (raw.credential !== false) return { found: true, credential: true, solvable: false };
      const solvable = (Array.isArray(raw.cells) && raw.cells.length >= 4) || raw.slider !== null;
      return { found: true, credential: false, solvable };
    } catch { return { found: false, credential: true, solvable: false }; }
  }

  async function meetAccountChallenge(page, at, { known, deadlineAtMs, patienceMs, ownWay = false, alreadyDwelled = null } = {}, priorNext) {
    const standing = await accountChallengeStanding(page, { known, deadlineAtMs }).catch(() => null);
    if (!standing) return {};
    const { kind, by, key: initialKey } = standing;
    log(`IDENTITY challenge-seen ${JSON.stringify({ at, by })}`);
    const appendLine = (wallObj, lineObj) => {
      const nextLine = lineObj?.next ?? null;
      return { wall: wallObj, ...(nextLine ? { next: priorNext ? `${priorNext} ${nextLine}` : nextLine } : {}) };
    };
    const armed = accountSolverArmedFromSettings(loadEngineSettings, process.env);
    // Row 5.4: unarmed (autoSolve off or passive mode) — no dwell, no tick, no port; exact Part A reply bytes.
    if (!armed || kind === 'block') {
      const wall = Object.freeze({ kind, by, at });
      return appendLine(wall, accountWallLine({ kind, cleared: false }, { ownWay }));
    }
    const commit = pageCommitOf(page);
    const memory = challengeMemoryFor(page);
    const memKey = `${commit}:${initialKey}`;
    // Row 5.3: already met and exhausted on this navigation + challenge key — no second attempt; say the person line.
    if (memory.get(memKey) === true) {
      const wall = Object.freeze({ kind, by, at, cleared: false, waitedMs: 0 });
      return appendLine(wall, accountWallLine(wall, { ownWay }));
    }
    const now = Date.now();
    const effectiveDeadline = Number.isFinite(deadlineAtMs) ? deadlineAtMs
      : now + (Number.isSafeInteger(patienceMs) ? patienceMs : 3_000) + SOLVER_POLICY.maxAttempts * SOLVER_POLICY.attemptBudgetMs + 5_000;
    const leftBefore = effectiveDeadline - now;
    // Row 5.10: if not even the tick's budget fits (<= 5 s left), start no attempt; say a challenge stands.
    if (leftBefore < TICK_MIN_BUDGET_MS) {
      const wall = Object.freeze({ kind, by, at, cleared: false, waitedMs: 0 });
      return appendLine(wall, accountWallLine(wall, { ownWay }));
    }

    // Brief dwell first (navigate keeps its own patience; after_action/describe/observe at most 3 s, bounded so the
    // solver keeps its room). If models aren't available AND no verification checkbox stands, skip the 3 s dwell so
    // Part A detection rows stay fast and issue no port!
    const models = (() => { try { return solverModelsFor(engineStateRoot()); } catch { return null; } })();
    const modelsAvailable = models?.status?.()?.available === true;
    const dwellCap = Number.isSafeInteger(patienceMs) ? patienceMs : Math.min(3_000, Math.max(0, leftBefore - SOLVE_MIN_BUDGET_MS));
    let waitedMs = 0;
    let cleared = false;
    let currentKind = kind;
    let currentKey = initialKey;
    if (alreadyDwelled) {
      waitedMs = alreadyDwelled.waitedMs;
      cleared = alreadyDwelled.cleared;
      if (alreadyDwelled.now === 'block') currentKind = 'block';
    } else if (dwellCap > 0 && (at === 'navigate' || modelsAvailable || by === 'challenge_frame')) {
      const dwelled = await dwellOnWall(page, kind, dwellCap);
      waitedMs = dwelled.waitedMs;
      cleared = dwelled.cleared;
      if (dwelled.now === 'block') currentKind = 'block';
    }
    if (cleared || currentKind === 'block') {
      const wall = Object.freeze({ kind: currentKind, by, at, cleared, waitedMs });
      return appendLine(wall, cleared ? {} : accountWallLine(wall, { ownWay }));
    }

    // Journal safe meeting line (DESIGN.md 3.6) only when we actually enter an active meeting (tick or solver).
    let metLogged = false;
    const logMet = () => { if (!metLogged) { metLogged = true; journalPort({ op: 'met', at, by }); } };

    // Step 1 (D6, T3a, row 5.5, row 5.9): inspect the challenge region first. If a credential field sits inside or
    // overlaps the frame (row 5.9), refuse outright: no click, no port. Otherwise, if no solvable puzzle region is
    // already showing, try one guarded verification-box tick.
    let regionInfo = await inspectChallengeRegion(page);
    if (regionInfo.credential === true) {
      memory.set(memKey, true);
      const wall = Object.freeze({ kind, by, at, cleared: false, waitedMs });
      return appendLine(wall, accountWallLine(wall, { ownWay }));
    }
    let ticked = false;
    if (effectiveDeadline - Date.now() >= TICK_MIN_BUDGET_MS && !regionInfo.solvable) {
      const tickRes = await tickAccountWidget(page, {
        wait: true,
        deadlineAtMs: Math.min(effectiveDeadline, Date.now() + 5_000),
        journal: journalPort,
      }).catch(() => null);
      if (tickRes !== null) {
        if (tickRes.refused === 'credential') {
          // Row 5.9: credential refusal emits no port and no click.
          memory.set(memKey, true);
          const wall = Object.freeze({ kind, by, at, cleared: false, waitedMs });
          return appendLine(wall, accountWallLine(wall, { ownWay }));
        }
        logMet();
        if (tickRes.performed === true) {
          ticked = true;
          // Give the page a brief moment to either clear or open the puzzle frame.
          const afterTickUntil = Math.min(effectiveDeadline, Date.now() + 2_000);
          while (Date.now() < afterTickUntil) {
            const check = await accountChallengeStanding(page).catch(() => null);
            if (!check) { cleared = true; break; }
            if (check.key !== currentKey) { currentKey = check.key; break; }
            regionInfo = await inspectChallengeRegion(page);
            if (regionInfo.solvable || regionInfo.credential) break;
            await delay(150);
          }
          if (cleared) {
            const wall = Object.freeze({ kind, by, at, cleared: true, waitedMs });
            return { wall };
          }
          regionInfo = await inspectChallengeRegion(page);
          if (regionInfo.credential === true) {
            memory.set(`${pageCommitOf(page)}:${currentKey}`, true);
            const wall = Object.freeze({ kind, by, at, cleared: false, waitedMs });
            return appendLine(wall, accountWallLine(wall, { ownWay }));
          }
        }
      }
    }

    // Step 2: run the narrowed-port solver loop ONLY if models are available, a solvable non-credential challenge frame
    // stands (row 5.9: no port when credential refused), AND at least one full attempt + 2 s fits!
    const leftForSolve = effectiveDeadline - Date.now();
    if (!modelsAvailable || !regionInfo.solvable || leftForSolve < SOLVE_MIN_BUDGET_MS) {
      // Only mark exhausted if a tick was tried and failed without opening a new challenge key (if a new puzzle frame
      // opened with too little time left, leave the new key unmarked so the next describe meets it!).
      if (ticked && currentKey === initialKey) memory.set(memKey, true);
      const wall = Object.freeze({ kind, by, at, cleared: false, waitedMs });
      return appendLine(wall, accountWallLine(wall, { ownWay }));
    }

    logMet();
    const maxAttempts = Math.min(SOLVER_POLICY.maxAttempts, Math.max(1, Math.floor((leftForSolve - 2_000) / SOLVER_POLICY.attemptBudgetMs)));
    const baseWall = Object.freeze({ kind, by, at, cleared: false, waitedMs });
    const met = await meetStandingAccountWall({
      wall: baseWall,
      readSettings: loadEngineSettings,
      env: process.env,
      modelsFor: () => models,
      personLine: standingNow => accountWallLine(standingNow, { ownWay }),
      run: boundModels => solveAccountWall({
        page, view: accountChallengeView(page), origin: originOf(page.url()),
        solveRound: ({ ports, deadlineAtMs: roundDeadline }) => accountSolveRound({ ports, models: boundModels, deadlineAtMs: roundDeadline }),
        // G3 (row 5.6): stillWalled uses the one standing predicate (title, wording, AND challenge_frame).
        stillWalled: async () => (await accountChallengeStanding(page).catch(() => ({ kind: 'challenge' }))) !== null,
        journal: journalPort,
        attempts: maxAttempts,
        deadlineAtMs: effectiveDeadline - 1_500,
      }),
    });
    if (met.wall?.cleared !== true) {
      memory.set(`${pageCommitOf(page)}:${currentKey}`, true);
      memory.set(memKey, true);
    }
    return appendLine(met.wall, met.line);
  }

  // Backward-compatible wrapper used by reply edges.
  async function wallForReply(page, at, options, priorNext) {
    return meetAccountChallenge(page, at, options, priorNext);
  }

  // Open (or move) the account's sign-in page to `url` and look at it.
  async function navigate(command) {
    // GOOGLESIGNIN1212 (the Advisor's (d)): any navigation of the account ends its sign-in transaction's identifier evidence.
    try { const navigated = identityId(command.identityId); if (identities.has(navigated)) identifierSteps.delete(navigated); } catch { /* validated below */ }
    const id = registered(identityId(command.identityId));
    const target = checkedUrl(command.url).href;
    return run(id, {}, async () => {
      // The site the account is sent to is never refused by its tunnel.
      try { (await ensureTunnel()).allow?.(new URL(target).hostname); } catch { /* the launch reports its own failure */ }
      const entry = await open(id);
      const page = await freshSignIn(entry);
      trackRequests(page);
      let outcome = await readFirefoxPage(page, { url: target, timeoutMs: timeoutFor(command.timeoutMs),
        device: entry.device });
      const patienceMs = Number.isSafeInteger(command.wallPatienceMs)
        ? Math.min(Math.max(command.wallPatienceMs, 0), 45_000) : 15_000;
      const wallOwnWay = wordsShowOwnWay(outcome.text);
      let wall = null;
      let wallLine = null;
      if (outcome.challengePresent === true || outcome.wallKind === 'challenge') {
        // Row 5.15 (and 5.4 on navigate): navigate's patient wait runs WHATEVER the solver switch says (waiting is not
        // solving). When it clears during the wait, or when unarmed (autoSolve off or passive gate), the reply keeps the
        // seal's exact wall shape `{ kind, cleared, waitedMs }` and delivers the page behind a self-clearing wall.
        const dwelled = await dwellOnWall(page, outcome.wallKind ?? 'challenge', patienceMs);
        if (dwelled.cleared || dwelled.now === 'block' || !accountSolverArmedFromSettings(loadEngineSettings, process.env)) {
          wall = dwelled;
          wallLine = accountWallLine(wall, { ownWay: wallOwnWay });
        } else {
          const navMet = await meetAccountChallenge(page, 'navigate', {
            known: outcome, patienceMs, ownWay: wallOwnWay, alreadyDwelled: dwelled,
            deadlineAtMs: Date.now() + SOLVER_POLICY.maxAttempts * SOLVER_POLICY.attemptBudgetMs + 5_000,
          });
          wall = navMet.wall ?? dwelled;
          wallLine = navMet.next ? { next: navMet.next } : accountWallLine(wall, { ownWay: wallOwnWay });
        }
        if (wall.cleared === true) {
          outcome = await readFirefoxPage(page, { timeoutMs: 10_000, device: entry.device }).catch(() => outcome);
        }
      } else if (outcome.wallKind === 'block') {
        wall = Object.freeze({ kind: 'block', cleared: false, waitedMs: 0 });
      } else {
        // CAPTCHASOLVE1112 Part 5 (G2, row 5.12): frame challenge present at load on an ordinary-word page.
        const navMet = await meetAccountChallenge(page, 'navigate', {
          known: outcome, patienceMs, ownWay: wallOwnWay,
          deadlineAtMs: Date.now() + patienceMs + SOLVER_POLICY.maxAttempts * SOLVER_POLICY.attemptBudgetMs + 5_000,
        });
        if (navMet.wall) {
          wall = navMet.wall;
          wallLine = navMet.next ? { next: navMet.next } : {};
          if (wall.cleared === true) {
            outcome = await readFirefoxPage(page, { timeoutMs: 10_000, device: entry.device }).catch(() => outcome);
          }
        }
      }
      const verdict = signInVerdict(outcome.text);
      const identity = recordVerdict(id, { verdict, origin: originOf(page.url()), authenticated: false, checked: false });
      return { ok: true, identity, landedOn: publicUrl(page.url()), title: outcome.title, page: await pageView(page, outcome.title),
        ...(wall !== null ? { wall } : {}),
        challenge: verdict.state === 'challenge', blocked: verdict.state === 'blocked',
        pendingAction: verdict.pendingAction, schema: FIREFOX_KERNEL_LANE_SCHEMA,
        ...await humanStepFor(id, page, outcome.text),
        // H7 rule 3 (19 Nov 2026): a challenge the lane's own wait left standing says the one line (ask the person about
        // the window; nothing opens); a hard block says plainly that the site blocked it. No wall: nothing added.
        ...(wallLine ?? accountWallLine(wall, { ownWay: wallOwnWay })) };
    });
  }

  // Look at the account's sign-in page where it stands — no navigation, no
  // queue, no launch: a pending second factor is watched, never disturbed.
  // OAUTH16 part 2: the account's working page's full address, for the owner's identity hand-off launcher only (the
  // window must open where the page is, query included); the owner never puts it in a reply. No navigation, no read.
  function currentAddress(command) {
    const id = registered(identityId(command.identityId));
    const entry = entries.get(profileId(id));
    const page = entry === undefined || hasProfileLease(id) ? null : activePage(entry);
    const url = page === null ? null : page.url();
    return { ok: true, url: url && url !== 'about:blank' ? url : null };
  }

  // H7 (20 Nov 2026): the account page's frame ELEMENTS as its own document has them (title, aria-label, name, the src's
  // host and path, whether shown), for the owner's identity hand-off only, as currentAddress is: one read of the page's own
  // document, no frame entered, no navigation, no queue. A cross-origin frame's own document is in neither the text nor
  // the describe read on this lane; its element is.
  async function frameOwners(command) {
    const id = registered(identityId(command.identityId));
    const entry = entries.get(profileId(id));
    const page = entry === undefined || hasProfileLease(id) ? null : activePage(entry);
    if (page === null) return { ok: true, frames: [] };
    const frames = await bounded(Promise.resolve().then(() => page.evaluate(frameElementsInDocument)), 2_000, () => null).catch(() => null);
    return { ok: true, frames: Array.isArray(frames) ? frames.slice(0, 32) : [] };
  }

  // PROVIDERKEEP1112 B1: observe is how a sign-in the person finished (a phone approval) is first seen; what it sees is
  // saved before it answers, like an operation's result.
  async function observe(command) {
    const since = Date.now();
    const reply = await observeNow(command);
    return withSessionSaved(reply, await checkpointLive(identityId(command.identityId), 'observe', since));
  }
  async function observeNow(command) {
    const id = registered(identityId(command.identityId));
    const expected = checkedEvidence(command.expectedAuthenticated);
    const entry = entries.get(profileId(id));
    let page = entry === undefined ? null : activePage(entry);
    if (page === null) {
      return { ok: true, identity: publicRow(id), running: entry !== undefined, page: null };
    }
    // A provider's pop-up closes itself when its sign-in is done, at times while it is being read here. The account's page
    // is then the one still open: read that, in the same time. Only a look, and no sign that the sign-in worked.
    const readUntil = Date.now() + Math.min(timeoutFor(command.timeoutMs), 15_000);
    const readOpenPage = async until => {
      for (;;) {
        let outcome = null, failure = null;
        try {
          outcome = await readFirefoxPage(page, { timeoutMs: Math.max(1, until - Date.now()), device: entry.device });
        } catch (error) { failure = error; }
        const next = pageIsOpen(page) ? null : activePage(entry);
        if (next === null) { if (failure !== null) throw failure; return outcome; }
        // Pop-ups that keep opening and closing never hold the look past its time.
        if (Date.now() >= until) throw failure ?? new IdentityKernelError('firefox_lane_deadline', 'the account\'s pages kept closing while they were read');
        page = next;
      }
    };
    let outcome = await readOpenPage(readUntil);
    const linked = identities.get(id);
    if (linked.profileIdentityId) {
      const { providerAccount: proof } = await providerAccountFor(id, page);
      if (!proof || proof.account.toLowerCase() !== linked.accountName.toLowerCase()) {
        return { ok: true, identity: publicRow(id), running: true, page: publicUrl(page.url()), landedOn: publicUrl(page.url()),
          title: outcome.title, authenticated: false, challenge: false, blocked: false,
          pendingAction: 'linked_account_verification_required' };
      }
    }
    const seen = await evidence(entry, expected);
    // Closed while the evidence was awaited: the answer is about the page that is open now, in its own words.
    if (!pageIsOpen(page) && activePage(entry) !== null) { page = activePage(entry); outcome = await readOpenPage(Math.max(readUntil, Date.now() + 1_000)); }
    const verdict = signInVerdict(outcome.text);
    const authenticated = seen.authenticated;
    const identity = recordVerdict(id, { verdict, origin: authenticated ? seen.origin : originOf(page.url()),
      authenticated, checked: expected !== null });
    // Where the sign-in landed, by the rule a sign-in answers it: the page its
    // evidence was found on, else the account's working page.
    const landed = authenticated && pageIsOpen(seen.page) ? seen.page : page;
    return { ok: true, identity, ...await providerAccountFor(id, page), running: true, page: publicUrl(page.url()),
      landedOn: publicUrl(landed.url()), title: outcome.title,
      // Authentication is a positive check or none: unasked, it is not false.
      authenticated: expected === null ? null : authenticated,
      authentication: expected === null ? 'not_checked' : authenticated ? 'verified' : 'failed',
      challenge: !authenticated && verdict.state === 'challenge', blocked: !authenticated && verdict.state === 'blocked', pendingAction: authenticated ? null : verdict.pendingAction,
      ...await humanStepFor(id, page, outcome.text, authenticated),
      ...await wallForReply(page, 'observe', { known: outcome, deadlineAtMs: Date.now() + Math.min(timeoutFor(command.timeoutMs), 90_000) }) };
  }

  // --- the account's page, driven like any other ---------------------------------------
  // After a sign-in the continuation IS the account's working page: the relying
  // site landed there. An agent describes it, fills, checks and activates its
  // controls, and reads it in place — through the same page actions the Chrome
  // kernel uses (browser-page-surface-actions), so an account session speaks
  // the protocol every other page speaks. Every answer names the page it acted
  // on. Plain values only: password fields and vault references are refused,
  // and sign-in keeps its credential lane.
  const PAGE_ACTIONS = new Set(['describe', 'fill', 'check', 'click', 'text', 'upload', 'submit', 'press', 'hover', 'drag', 'scroll',
    'find', 'extract', 'network', 'screenshot', 'image', 'eval', 'download',
    // PROVIDERKEEP1112 part D (a reviewer's order, 15:08Z): what a task needs after a provider sign-in, first lifts.
    'back', 'forward', 'waitFor', 'dismiss', 'dismissConsent', 'closePopup', 'settle', 'search', 'advance']);
  // (The refusal names the actions from the set itself, so it cannot go stale.)
  const PAGE_ACTION_WORDS = (words => `${words.slice(0, -1).join(', ')} or ${words.at(-1)}`)([...PAGE_ACTIONS]);
  // ACCTEVAL: eval's switch is the person's (engine.accountLane.eval), read at
  // each call from the settings file the owner and the panel share.
  const engineSettingsOptions = options.engineSettingsOptions ?? options.brokerSettingsOptions ?? {};
  async function pageView(page, knownTitle = undefined) {
    const title = knownTitle !== undefined ? knownTitle : typeof page.title === 'function'
      ? await bounded(Promise.resolve().then(() => page.title()), 1_000, () => null).catch(() => null) : null;
    return Object.freeze({ role: 'account', url: publicUrl(page.url()), title: title ?? null });
  }
  // The requests an action starts (documents, fetches, XHRs) — only those:
  // a page's own background polling or streams begun before it are not its.
  // The requests an account page has in flight, watched from before each
  // navigation of it (a fetch its load starts included): readiness's network
  // evidence for describe. A request older than the horizon (a long poll) is
  // not waited on.
  const pageRequests = new WeakMap();
  function trackRequests(page) {
    if (pageRequests.has(page) || typeof page?.on !== 'function') return pageRequests.get(page) ?? null;
    const inflight = new Map();
    const started = request => {
      const type = typeof request?.resourceType === 'function' ? request.resourceType() : '';
      if (type === 'document' || type === 'fetch' || type === 'xhr') inflight.set(request, Date.now());
    };
    const ended = request => inflight.delete(request);
    page.on('request', started);
    page.on('requestfinished', ended);
    page.on('requestfailed', ended);
    // The page's data calls, for `network`: newest last, bounded, since the
    // page's last navigation.
    const calls = [];
    const tracker = { inflight, calls, navigatedAt: Date.now() };
    page.on('response', response => {
      try {
        const request = response.request();
        const type = request.resourceType();
        // IMAGE27: the shown document's image responses (main-frame requests; the final response under every URL of
        // its redirect chain, 256 kept; every image URL counted, 4,096 at most — one loaded twice is ambiguous), bodies
        // read only for an original; a store per committed document (below).
        if (type === 'image') {
          if (request.frame() !== page.mainFrame()) return;
          const status = response.status();
          if (status >= 300 && status < 400) return;
          const store = tracker.images ??= { responses: new Map(), counts: new Map(), held: new Set(), overflow: false };
          // Kept by URL without a fragment (Firefox's response URL keeps the one the page wrote; the image op asks without it).
          const bare = url => `${url}`.replace(/#.*$/su, '');
          const urls = [bare(response.url())];
          for (let from = request.redirectedFrom(), hops = 0; from && hops < 64; from = from.redirectedFrom(), hops += 1) urls.push(bare(from.url()));
          // 256 RESPONSES kept (every URL of a chain names the same one); the oldest response's aliases go first.
          if (store.held.size >= 256) { const oldest = store.held.values().next().value; store.held.delete(oldest); for (const [url, kept] of store.responses) if (kept === oldest) store.responses.delete(url); }
          store.held.add(response);
          for (const url of urls) {
            if (store.counts.size >= 4096 && !store.counts.has(url)) { store.overflow = true; continue; }
            store.counts.set(url, (store.counts.get(url) ?? 0) + 1);
            store.responses.set(url, response);
          }
          return;
        }
        if (type !== 'fetch' && type !== 'xhr') return;
        calls.push({ at: Date.now(), method: request.method(), url: response.url().slice(0, 300), status: response.status(),
          type: `${response.headers()['content-type'] ?? ''}`.split(';')[0].slice(0, 64), response });
        if (calls.length > 48) calls.shift();
      } catch { /* a call that cannot be read is not listed */ }
    });
    page.on('framenavigated', frame => { if (frame === page.mainFrame()) tracker.navigatedAt = Date.now(); });
    // IMAGE27: a document the main frame committed (the driver's own word: newDocument) starts an empty image store;
    // a pushState, a hash change, a 204 or an attachment keeps it.
    page.mainFrame()._channel?.on('navigated', event => { if (event.newDocument && !event.error) tracker.images = { responses: new Map(), counts: new Map(), held: new Set(), overflow: false }; });
    pageRequests.set(page, tracker);
    return tracker;
  }
  // Quiet as describe needs it: no request of the page in flight (younger
  // than 4 s), held for 300 ms observed within this call, before the bound.
  async function requestsQuiet(page, deadlineAtMs) {
    const tracker = trackRequests(page);
    if (tracker === null) return { settled: false };
    let quietSince = null;
    for (;;) {
      const now = Date.now();
      const busy = [...tracker.inflight.values()].some(startedAt => now - startedAt < 4_000);
      quietSince = busy ? null : quietSince ?? now;
      if (quietSince !== null && now - quietSince >= 300) return { settled: true };
      if (now >= deadlineAtMs) return { settled: false };
      await new Promise(resolve => setTimeout(resolve, Math.min(50, Math.max(1, deadlineAtMs - now))));
    }
  }

  function requestsSince(page) {
    const inflight = new Set();
    let seen = 0;
    const started = request => {
      const type = typeof request?.resourceType === 'function' ? request.resourceType() : '';
      if (type === 'document' || type === 'fetch' || type === 'xhr') {
        inflight.add(request);
        seen += 1;
      }
    };
    const ended = request => inflight.delete(request);
    const on = typeof page?.on === 'function';
    if (on) {
      page.on('request', started);
      page.on('requestfinished', ended);
      page.on('requestfailed', ended);
    }
    return {
      inflight,
      get seen() { return seen; },
      stop() {
        if (!on) return;
        page.off('request', started);
        page.off('requestfinished', ended);
        page.off('requestfailed', ended);
      },
    };
  }
  // After an action: the navigation it started, if any, a short quiet window,
  // then the requests it started (a client-side navigation moves the url only
  // once its request answers) and a quiet window after them — each bounded, so
  // a page that never quiets costs only its bound. Firefox reports a request
  // a few hundred milliseconds after it starts, later on a busy machine: when
  // none has been reported by the end of the first quiet window, one is
  // waited for 400 ms more.
  async function settleAfter(page, requests = null, boundMs = 4_000) {
    const until = Date.now() + boundMs;
    // The page's own wait stops itself at the bound: a page that never quiets
    // (a ticker) keeps no observer and no pending evaluation behind.
    const quiet = () => {
      const stopMs = Math.max(1, until - Date.now());
      return bounded(page.evaluate(({ quietMs, stopMs: bound }) => new Promise(resolve => {
        let timer = null;
        const observer = new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(done, quietMs); });
        function done() { observer.disconnect(); clearTimeout(timer); clearTimeout(stop); resolve(true); }
        const stop = setTimeout(done, bound);
        timer = setTimeout(done, quietMs);
        observer.observe(document, { subtree: true, childList: true, characterData: true });
      }), { quietMs: 400, stopMs }), stopMs + 250, () => null).catch(() => {});
    };
    await delay(150);
    await page.waitForLoadState('domcontentloaded', { timeout: Math.max(1, until - Date.now()) }).catch(() => {});
    await quiet();
    if (requests === null) return;
    if (requests.seen === 0) {
      const lateBy = Math.min(until, Date.now() + 400);
      while (requests.seen === 0 && Date.now() < lateBy) await delay(50);
    }
    if (requests.inflight.size === 0) return;
    const drainBy = Math.min(until, Date.now() + 2_500);
    while (requests.inflight.size > 0 && Date.now() < drainBy) await delay(50);
    await page.waitForLoadState('domcontentloaded', { timeout: Math.max(1, until - Date.now()) }).catch(() => {});
    await quiet();
  }
  // Only the exact claimed page is eligible. Never navigate the sign-in root,
  // resume its provider transaction, or infer authentication from a tab claim.
  async function tabOp(command) {
    const id = registered(identityId(command.identityId));
    if (id === DEFAULT_IDENTITY) fail('identity_account_required', 'choose a registered account');
    const { action } = command;
    if (action === 'list') return { ok: true, identityId: id, tabs: tabs.list(entries.get(profileId(id)), id) };
    const target = ['claim', 'navigate'].includes(action) ? checkedUrl(command.url) : null;
    if (target && providerOriginsFor(id).includes(target.origin)) fail('identity_tab_provider', 'use the account sign-in flow, not a tab');
    if (!['claim', 'release', 'close', 'status', 'navigate', 'describe', 'text', 'find', 'click', 'check', 'fill', 'press',
      'submit', 'hover', 'scroll', 'waitFor', 'settle', 'search', 'back', 'forward'].includes(action)) {
      fail('identity_tab_action_invalid', 'unsupported tab action');
    }
    // Include queue wait, profile launch and newPage in the shutdown fence.
    const claim = action === 'claim';
    if (claim) pendingTabClaims++;
    try {
      return await run(id, { tab: !claim }, async () => {
        refuseProfileLease(id);
        const entry = claim ? await open(id) : entries.get(profileId(id));
        return tabs.use(entry, command, target?.origin, async page => {
          if (!target) return pageOp(command, page);
          await allowTarget(target.href);
          trackRequests(page);
          await readFirefoxPage(page, { url: target.href, timeoutMs: timeoutFor(command.timeoutMs), device: entry.device });
          return { ok: true, page: { role: 'account_tab', url: publicUrl(page.url()) } };
        });
      });
    } finally { if (claim) pendingTabClaims--; }
  }
  async function pageOp(command, boundPage = null) {
    const id = registered(identityId(command.identityId));
    const action = command.action;
    if (!PAGE_ACTIONS.has(action)) fail('identity_page_action_invalid', `page action must be ${PAGE_ACTION_WORDS}`);
    if (action === 'eval' && readAccountLaneEval(engineSettingsOptions) === 'off') {
      fail('identity_page_eval_off', `eval on the account lane is off: the setting ${ACCOUNT_LANE_EVAL_SETTING} is "off"; the person sets it to "on" to allow it`);
    }
    const actOnPage = async () => {
      const entry = entries.get(profileId(id));
      // Saving already held bytes needs no live document or page gesture.
      if (action === 'download') {
        // INTEG36: DLHOLD29's save is asynchronous (it may wait out a superseded window and copies off the event loop).
        return { ...(entry ? await downloadSlot(entry).save(command.path)
          : { ok: false, error: 'there is no held download' }), identityId: id };
      }
      const page = boundPage ?? (entry === undefined ? null : activePage(entry));
      if (page === null || page.url() === 'about:blank') {
        return { ok: false, code: 'identity_page_absent', identity: publicRow(id),
          error: 'this account has no open page: navigate it (navigate with its identityId) first' };
      }
      const guardedOp = ({ click: 'clickPhrase', upload: 'dispatch' })[command.action] ?? command.action;
      const refused = await fillGuard(id, page).before({ op: guardedOp });
      if (refused) return refused;
      const downloadWait = Number.isSafeInteger(command.download?.timeoutMs)
        ? Math.min(Math.max(command.download.timeoutMs, 1_000), 120_000) : 30_000;
      const operationMs = action === 'click' && command.download
        ? Math.min(110_000, Math.max(timeoutFor(command.timeoutMs), downloadWait + 15_000))
        : Math.min(timeoutFor(command.timeoutMs), 90_000);
      const deadlineAtMs = Date.now() + operationMs;
      // The gesture's surface reader accepts at most 60 s; the surrounding
      // explicit capture may keep waiting for the export after that gesture.
      const gestureDeadlineAtMs = Math.min(deadlineAtMs, Date.now() + 60_000);
      const startedAtMs = Date.now();
      const surfaceOptions = surfaceOptionsFromPolicy(command);
      let result;
      let challengeEdge = action === 'describe' ? 'describe' : null;
      try {
        // A wall still standing is said so beside the model (describePage).
        if (action === 'describe') {
          if (command.query !== undefined && command.query !== null && typeof command.query !== 'string') {
            fail('identity_page_input_invalid', 'query must be words');
          }
          trackRequests(page);
          result = { ok: true, model: await describePage(page, { surfaceOptions, deadlineAtMs: gestureDeadlineAtMs,
            ...verificationDescribeOptions(),
            ...describeOptions(command),
            waitForReadiness: bound => requestsQuiet(page, bound) }) };
        }
        else if (action === 'network') {
          const tracker = trackRequests(page);
          const since = command.since === undefined || command.since === 'navigation' ? tracker?.navigatedAt ?? 0
            : Number.isSafeInteger(command.since) ? command.since : 0;
          const recent = (tracker?.calls ?? []).filter(call => call.at >= since
            && (typeof command.contains !== 'string' || call.url.toLowerCase().includes(command.contains.toLowerCase())))
            .slice(-Math.min(Number.isSafeInteger(command.limit) ? command.limit : 30, 48));
          const calls = [];
          for (const call of recent) {
            let address = call.url;
            try { const url = new URL(call.url); address = `${url.origin}${url.pathname}${url.search}`.slice(0, 200); } catch { /* as seen */ }
            // A body is read only when it is small, no stream, and time
            // remains — never the start of an oversized one; one read per
            // answer.
            let body;
            if (command.body === true) {
              const headers = call.response.headers?.() ?? {};
              const size = Number(headers['content-length'] ?? NaN);
              const type = `${headers['content-type'] ?? ''}`.toLowerCase();
              const left = deadlineAtMs - Date.now();
              if (Number.isFinite(size) && size > 262_144 || left <= 0
                || /^(?:text\/event-stream|multipart\/|application\/octet-stream)/u.test(type)) body = null;
              else {
                call.bodyRead ??= Promise.resolve().then(() => call.response.text())
                  .then(text => (Buffer.byteLength(`${text}`, 'utf8') > 262_144 ? null : `${text}`.slice(0, 2_000))).catch(() => null);
                body = await bounded(call.bodyRead, Math.min(1_000, left), () => null).catch(() => null);
              }
            }
            calls.push({ method: call.method, url: address, status: call.status, type: call.type, ...(body !== undefined ? { body } : {}) });
          }
          result = { ok: true, calls, count: calls.length };
        }
        else if (action === 'screenshot') {
          // To the path asked (a new file in a directory that exists), else
          // one under the kernel's state.
          // IMAGE27: `bytes: true` (the owner's inline route) answers the picture's bytes, nothing written.
          const inline = command.bytes === true;
          const target = inline ? null : typeof command.path === 'string' ? command.path : path.join(paths.stateRoot, `screenshot-${Date.now()}.png`);
          if (!inline && !path.isAbsolute(target)) fail('identity_page_input_invalid', 'screenshot needs an absolute file path');
          if (!inline && existsSync(target)) fail('identity_page_input_invalid', 'screenshot will not write over an existing file');
          if (!inline && !existsSync(path.dirname(target))) fail('identity_page_input_invalid', 'screenshot needs a directory that exists');
          // DOWNLOADPLACES01431 (ruling 1): a path the agent gives goes through the download guard; the kernel's own default
          // (in its state) does not. A broker path keeps H6's own refusal below (no path, no reason).
          if (!inline && typeof command.path === 'string' && !pathRefused(target)) {
            try { assertAgentDownloadPath(target); } catch (error) {
              if (error?.code === PATH_REFUSED_CODE) fail(PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE);
              fail(error?.code === DOWNLOAD_PLACE_REFUSED ? DOWNLOAD_PLACE_REFUSED : 'identity_page_input_invalid', `${error?.message ?? error}`.replace(/^download /u, 'screenshot '));
            }
          }
          // H6: never into the broker's own folders or onto its files (no path, no reason).
          if (!inline && pathRefused(target)) fail(PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE);
          const picture = await bounded(page.screenshot({ ...(inline ? {} : { path: target }), type: !inline && target.toLowerCase().endsWith('.jpg') ? 'jpeg' : 'png',
            caret: 'initial', animations: 'allow', scale: 'css' }), Math.max(1, deadlineAtMs - Date.now()), () => new Error('the page did not answer'));
          const view = page.viewportSize?.() ?? null;
          if (inline && Buffer.byteLength(picture) > 8 * 1024 * 1024) fail('identity_page_input_invalid', `the picture is over 8 MiB (${Buffer.byteLength(picture)} bytes)`);
          result = inline ? { ok: true, base64: Buffer.from(picture).toString('base64'), contentType: 'image/png', ...(view ? { width: view.width, height: view.height } : {}) }
            : { ok: true, path: target, ...(view ? { width: view.width, height: view.height } : {}) };
        }
        else if (action === 'image') {
          // IMAGE27 (27 Oct 2026): one picture of the account's page by its
          // words, as the Chrome lane's image op takes it (the same module,
          // src/browser-page-image.mjs; this page offers no protocol
          // session, so the driver's clipped screenshot takes it). To the
          // path asked, else one under the kernel's state.
          if (command.words !== undefined && (typeof command.words !== 'string' || command.words.length > 256)) {
            fail('identity_page_input_invalid', "image takes words: the image's words as describe lists them (up to 256 characters)");
          }
          if (command.pick !== undefined && !(Number.isSafeInteger(command.pick) && command.pick >= 0)) {
            fail('identity_page_input_invalid', 'image takes pick: a zero-based choice among the images the words name');
          }
          if (command.original !== undefined && typeof command.original !== 'boolean') {
            fail('identity_page_input_invalid', "image takes original: true for the image's own file as the page loaded it");
          }
          // IMAGE27: `bytes: true` (the owner's inline route) answers the picture's bytes, nothing written.
          const inline = command.bytes === true;
          const target = inline ? null : typeof command.path === 'string' ? command.path : path.join(paths.stateRoot, `image-${Date.now()}.png`);
          if (!inline && !path.isAbsolute(target)) fail('identity_page_input_invalid', 'image needs an absolute file path');
          // The page read once, in camoufox's isolated world (this lane's own read; the page's script never sees it),
          // the scene and its elements held by one driver handle: never a driver locator.
          let holder = null;
          const taken = await captureImage({ page, ...(typeof command.words === 'string' ? { words: command.words } : {}),
            ...(command.pick !== undefined ? { pick: command.pick } : {}), path: target, pathGiven: typeof command.path === 'string', stateRoot: paths.stateRoot, bytes: inline, deadlineAtMs,
            ...(command.original === true ? { original: true, extensionByType: typeof command.path !== 'string' } : {}),
            responseFor: url => {
              const store = trackRequests(page)?.images;
              if (!store) return null;
              if (store.overflow) return { overflow: true };
              if ((store.counts.get(url) ?? 0) > 1) return { ambiguous: true };
              const found = store.responses.get(url);
              return found ? { response: found } : null;
            },
            openScene: async ({ checkKey }) => {
              holder = await page.evaluateHandle(imageSceneHold, { limit: 64, checkKey });
              // The scene read bounded by the op's deadline: a read that never settles leaves no holder behind.
              let raw;
              try { raw = await bounded(holder.evaluate(held => held.scene), Math.max(1, deadlineAtMs - Date.now()), () => new Error('the page did not answer its images')); }
              catch (error) { await holder.dispose().catch(() => {}); throw error; }
              return { raw, readPinned: (key, argument) => holder.evaluate(imageHeldRead, { key, ...argument }),
                renderFile: argument => holder.evaluate(imageFileRenderAwait, argument).then(rendered => rendered?.dataUrl ?? null),
                release: () => holder.dispose().catch(() => {}) };
            },
            fail: (kind, message) => { if (kind === 'input') fail('identity_page_input_invalid', message); throw new Error(message); } });
          result = taken.picked === true
            ? { ok: true, ...(inline ? { base64: taken.bytes.toString('base64'), contentType: taken.contentType } : { path: taken.path, bytes: statSync(taken.path).size }),
              width: taken.width, height: taken.height, image: taken.image, pick: taken.pick,
              ...(taken.original !== undefined ? { original: taken.original } : {}), ...(!inline && taken.contentType ? { contentType: taken.contentType } : {}),
              ...(taken.why ? { why: taken.why } : {}), ...(taken.scrolled === true ? { scrolled: true } : {}), ...(taken.others ? { others: [...taken.others] } : {}), of: taken.of }
            : { ok: false, error: taken.error, ...(taken.image ? { image: taken.image } : {}), ...(taken.scrolled === true ? { scrolled: true } : {}),
              ...(taken.inView === false ? { inView: false } : {}), ...(taken.available?.length ? { available: [...taken.available] } : {}) };
        }
        else if (action === 'extract') {
          const records = await extractItems(page, { surfaceOptions, deadlineAtMs, links: command.links === true,
            ...(typeof command.what === 'string' ? { what: command.what } : {}),
            ...(Number.isSafeInteger(command.limit) ? { limit: command.limit } : {}),
            ...(command.fields !== undefined ? { fields: command.fields } : {}),
            ...(command.sort !== undefined ? { sort: command.sort } : {}),
            ...(Number.isSafeInteger(command.budget) ? { budget: command.budget } : {}),
            ...(command.keys === true ? { keys: true } : {}),
            // COUNT33 (FC-0298): the conditions, applied by the reader to every item it looks at (refused if malformed).
            ...(command.where !== undefined ? { where: command.where } : {}), ...(command.has !== undefined ? { has: command.has } : {}),
            ...(command.like && typeof command.like === 'object' ? { like: command.like } : {}),
            ...(typeof command.carry === 'string' ? { carry: command.carry } : {}) });
          result = { ok: true, ...records };
        }
        else if (action === 'eval') {
          result = await evaluateInPage(page, command, deadlineAtMs);
          // The audit line (kernel.log, 0600): which account, which origin, which program (its hash,
          // never its text), and how it ended — so what an agent read through eval can be answered later.
          const given = typeof command.source === 'string' ? command.source : typeof command.expression === 'string' ? command.expression : '';
          log(`IDENTITY ${id} eval on ${originOf(page.url()) ?? 'about:blank'} program ${sha256(given).slice(0, 16)}: ${result.ok ? 'answered' : result.unfinished ? 'unfinished' : result.ran ? 'ran, no value' : 'refused'}`);
        }
        else if (action === 'find') {
          const found = await findText(page, { surfaceOptions, text: command.text, deadlineAtMs,
            ...(Number.isSafeInteger(command.around) ? { around: command.around } : {}) });
          result = { ok: true, ...found };
        }
        // PROVIDERKEEP1112 part D: the browser's Back or Forward, one step through the account tab's history, answered as
        // the session lane answers it (moved, the page it landed on; nothing to go to: moved false).
        else if (action === 'back' || action === 'forward') {
          const before = page.url();
          const step = action === 'back' ? () => page.goBack({ waitUntil: 'domcontentloaded', timeout: Math.max(1, Math.min(15_000, deadlineAtMs - Date.now())) })
            : () => page.goForward({ waitUntil: 'domcontentloaded', timeout: Math.max(1, Math.min(15_000, deadlineAtMs - Date.now())) });
          let response, unfinished = false;
          try { response = await step(); } catch { unfinished = true; }
          // The account tab's history begins with a blank page no operation can act on: Back onto it is nothing to go
          // back to, and the tab is put forward again onto the page it left.
          if (page.url() === 'about:blank' && before !== 'about:blank') {
            await page.goForward({ waitUntil: 'domcontentloaded', timeout: Math.max(1, Math.min(15_000, deadlineAtMs - Date.now())) }).catch(() => null);
            response = null; unfinished = false;
          }
          const after = page.url();
          const moved = after !== 'about:blank' && (response != null || after !== before);
          result = moved ? { ok: true, moved: true, page: { url: publicUrl(after) } }
            : { ok: false, moved: false, ...(unfinished
              ? { unfinished: true, error: `the ${action} step had not landed when the bound ran out (it may still): look before acting` }
              : { error: `nothing to go ${action} to in this account tab's history` }) };
        }
        // PROVIDERKEEP1112 part D: wait (bounded) until the account's page shows a text, or with gone: true no longer does,
        // as the session lane's waitFor; a look that fails is unknown, never proof that the words are gone.
        else if (action === 'waitFor') {
          const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
          const wanted = squash(command.text);
          if (wanted.length === 0 || wanted.length > 200) fail('identity_page_input_invalid', 'waitFor requires text (at most 200 characters)');
          const timeoutMs = Number.isSafeInteger(command.timeoutMs) ? Math.min(Math.max(command.timeoutMs, 100), 60_000) : 10_000;
          const gone = command.gone === true;
          const startedAt = Date.now(), until = Math.min(deadlineAtMs, startedAt + timeoutMs);
          let present = null, line = null;
          for (;;) {
            const left = Math.max(1, Math.min(3_000, until - Date.now()));
            const read = await bounded(Promise.resolve().then(() => page.evaluate(visibleTextInPage, { scope: 'body', limit: 200_000 })), left, () => null).catch(() => null);
            const framed = read === null ? '' : await framesText(page, Math.min(until, Date.now() + 1_000)).catch(() => '');
            if (read === null) present = null;
            else {
              const lines = `${read}\n${framed}`.split('\n');
              const hit = lines.find(row => squash(row).includes(wanted));
              present = hit !== undefined || squash(`${read} ${framed}`).includes(wanted);
              line = hit === undefined ? null : hit.trim().slice(0, 300);
            }
            if (present !== null && (gone ? !present : present)) break;
            if (Date.now() + 200 >= until) break;
            await delay(200);
          }
          const met = present !== null && (gone ? !present : present);
          result = { ok: met, met, waitedMs: Date.now() - startedAt, ...(present === null ? { unknown: true } : {}),
            ...(met && !gone && line ? { line } : {}) };
        }
        // PROVIDERKEEP1112 part D, lift 2: close what blocks the account's page as the session lane's dismiss does (the shared
        // overlay closer: a layer's own close, Escape, its backdrop; a consent tool's privacy-preserving answer). ok only
        // when nothing blocks the page after and the whole page was seen.
        else if (action === 'dismiss') {
          const closing = await closeOverlays(page, { bars: true, deadlineAtMs: Math.max(Date.now() + 1, deadlineAtMs - 500) }, {
            readDocument: (fn, argument, until) => bounded(Promise.resolve().then(() => page.evaluate(fn, argument)),
              Math.max(1, Math.min(Number.isFinite(until) ? until : deadlineAtMs, deadlineAtMs) - Date.now()), () => null).catch(() => null),
            documentStamp: () => null });
          const blocking = closing.stillCovering ?? closing.remaining ?? (closing.overlays ?? []).find(layer => layer.modal || layer.covering) ?? null;
          const unseen = closing.unknown === true || closing.complete === false;
          result = { ok: blocking === null && !unseen && !closing.navigated, closed: blocking || unseen ? [] : closing.closed ?? [],
            ...(blocking ? { unconfirmed: true, blocking: overlayOffer(blocking), error: 'a covering layer remains after the bounded close attempts: look before trying again' } : {}),
            ...(unseen && blocking === null ? { unconfirmed: true, error: 'the page could not be looked at whole: look before acting' } : {}) };
        }
        // The session lane's dismissConsent: the consent banner's accept button, inside a consent container.
        else if (action === 'dismissConsent') {
          // CONSENTFIX1112's containers (the known consent tools among them) and accept words, shared with the session lane.
          const acceptLabel = CONSENT_ACCEPT_LABEL;
          // Every container's buttons (a selector list takes ` button` on each part; on the last alone it matches the containers).
          const buttons = page.locator([...CONSENT_CONTAINER_SELECTORS.map(part => `${part} button`), '[role~="dialog"] button'].join(', '));
          const count = Math.min(16, await buttons.count().catch(() => 0));
          let matched = null, cleared = false;
          for (let index = 0; index < count && matched === null; index += 1) {
            const button = buttons.nth(index);
            try {
              if (!await button.isVisible()) continue;
              const words = `${await button.innerText({ timeout: 500 }).catch(() => '')} ${await button.getAttribute('aria-label').catch(() => null) ?? ''}`.trim();
              if (!acceptLabel.test(words)) continue;
              // (CONSENTFIX1112) a dialog's button counts only on the dialog's own consent signal (src/pure/consent-dialog.mjs).
              const consent = await button.evaluate(consentButtonInPage).catch(() => false);
              if (consent !== true) continue;
              await button.click({ timeout: Math.max(1, Math.min(5_000, deadlineAtMs - Date.now())) });
              matched = words.slice(0, 64);
              // Row D05: the reply says what was observed after the press, not only that it was pressed.
              cleared = await bounded(Promise.resolve().then(async () => {
                for (let tries = 0; tries < 10; tries += 1) {
                  if (await button.isVisible().catch(() => false) !== true) return true;
                  await delay(100);
                }
                return false;
              }), Math.max(1, Math.min(2_000, deadlineAtMs - Date.now())), () => false).catch(() => false);
            } catch { /* the next one */ }
          }
          result = { ok: true, dismissed: matched !== null && cleared, ...(matched ? { matchedLabel: matched, cleared } : {}) };
        }
        // PROVIDERKEEP1112 part D (row D10): a multistep form's one step control (Next, Continue... by the engine's own
        // step verbs, research/activation-verbs.v1.json, as the session lane's advance), pressed once. The reply says the
        // step it reached (its heading), or the page's own validation that held it, or that no step control shows (the
        // form's last step), or the several controls it would not choose between.
        else if (action === 'advance') {
          const verbs = activationVerbs();
          const phrase = locator => locator.evaluate(el => [el.getAttribute('aria-label'), el.getAttribute('title'), el.textContent, el.getAttribute('value')]
            .filter(Boolean).join(' ')).then(raw => `${raw ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase()).catch(() => '');
          // Row 5.14 (F26): search the main frame and every same-origin child frame so a form step inside a same-origin
          // child frame is found with its own driver frame (and its nested cross-site grandchild box is ticked).
          const mainOrigin = originOf(page.url());
          const stepFrames = page.frames().filter(f => {
            try { return !f.isDetached() && (f === page.mainFrame() || (mainOrigin !== null && originOf(f.url()) === mainOrigin)); }
            catch { return false; }
          });
          const matches = [];
          for (const frame of stepFrames) {
            const controls = frame.locator('button, [role~="button"], input[type="submit"], input[type="button"], a[href]:not([href^="javascript:"]):not([href^="#"])');
            const count = Math.min(48, await controls.count().catch(() => 0));
            for (let index = 0; index < count; index += 1) {
              const control = controls.nth(index);
              if (await control.isVisible().catch(() => false) !== true || await control.isEnabled().catch(() => true) !== true) continue;
              const words = await phrase(control);
              if (verbs.has(words)) {
                const shown = await control.evaluate(el => `${el.innerText || el.getAttribute('value') || el.getAttribute('aria-label') || ''}`.replace(/\s+/gu, ' ').trim()).catch(() => words);
                matches.push({ control, frame, words, shown, commits: !STEP_ONLY_VERBS.has(words) });
              }
            }
          }
          // On a signed-in account a control that commits (Submit, Finish, Book, Get quote...) is the form's last step: it is
          // named, never pressed by advance (the agent presses it with clickPhrase when the task means it).
          const committing = matches.filter(row => row.commits);
          matches.splice(0, matches.length, ...matches.filter(row => !row.commits));
          const stepOf = () => page.evaluate(() => {
            const heading = [...document.querySelectorAll('h1, h2, h3, legend, [role="heading"]')].find(el => el.getClientRects().length > 0);
            return `${heading?.innerText ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, 120);
          }).catch(() => '');
          if (matches.length === 0) {
            result = { ok: false, advanced: false, end: true, step: await stepOf(),
              ...(committing.length ? { lastControl: committing.map(row => row.words).slice(0, 2) } : {}),
              error: committing.length ? `this is the form's last step: its control (${committing[0].words}) commits, and advance never presses it; nothing was pressed`
                : 'no step control (Next, Continue...) shows: this is the form\'s last step, or it has none; nothing was pressed',
              // (The Leader, 18:41Z: advance refuses to commit only IMPLICITLY; the control is pressed by this one explicit call.)
              ...(committing.length ? { next: JSON.stringify({ ...(boundPage ? { op: 'identityTab', action: 'click', tabId: command.tabId } : { op: 'clickPhrase' }), phrase: committing[0].shown, identityId: id }) } : {}) };
          } else if (matches.length > 1) {
            result = { ok: false, advanced: false, matched: matches.length, candidatePhrases: matches.map(row => row.words).slice(0, 4),
              error: 'several step controls show; nothing was pressed', next: 'clickPhrase the one the task needs' };
          } else {
            const frameStepOf = async () => {
              const top = await stepOf();
              if (matches[0].frame === page.mainFrame()) return top;
              const sub = await matches[0].frame.evaluate(() => {
                const heading = [...document.querySelectorAll('h1, h2, h3, legend, [role="heading"]')].find(el => el.getClientRects().length > 0);
                return `${heading?.innerText ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, 120);
              }).catch(() => '');
              return `${top}|${matches[0].frame.url?.() ?? ''}|${sub}`;
            };
            // CAPTCHASOLVE1112 Part 5 (row 5.14 / F26): tick the box in the step control's own container when armed
            // (with confirmation wait); unarmed ticks nothing and reports an unticked box beside the control.
            const stepWithin = await accountPressWithin(matches[0].control);
            const stepArmed = accountSolverArmedFromSettings(loadEngineSettings, process.env);
            // Row 5.4: unarmed stays byte-identical to the base (no tick, no new reply field).
            const stepConfirm = stepArmed
              ? await tickAccountWidget(page, { within: stepWithin, wait: true, deadlineAtMs: Math.min(deadlineAtMs, Date.now() + 8_000), journal: journalPort })
              : null;
            const before = `${page.url()}|${await frameStepOf()}`;
            await matches[0].control.click({ timeout: Math.max(1, Math.min(5_000, deadlineAtMs - Date.now())) });
            if (stepArmed) challengeEdge = 'after_action';
            const until = Math.min(deadlineAtMs, Date.now() + 5_000);
            let after = before;
            while (Date.now() < until) { await delay(150); after = `${page.url()}|${await frameStepOf()}`; if (after !== before) break; }
            await requestsQuiet(page, Math.min(deadlineAtMs, Date.now() + 2_000));
            const confirmField = stepConfirm ? { formConfirmation: { performed: stepConfirm.performed === true, confirmed: stepConfirm.confirmed === true } } : {};
            if (after !== before) result = { ok: true, advanced: true, phrase: matches[0].words, step: await stepOf(), ...confirmField };
            else {
              const blocker = await matches[0].frame.evaluate(() => [...document.querySelectorAll('[role="alert"], [aria-live="assertive"], .error, .invalid-feedback, [aria-invalid="true"]')]
                .filter(el => el.getClientRects().length > 0).map(el => (el.matches('[aria-invalid="true"]') ? el.validationMessage || el.getAttribute('aria-errormessage') || '' : el.innerText))
                .map(text => `${text ?? ''}`.replace(/\s+/gu, ' ').trim()).filter(Boolean).slice(0, 3)).catch(() => []);
              result = { ok: false, advanced: false, phrase: matches[0].words, step: await stepOf(), ...confirmField, ...(blocker.length ? { blocker } : {}),
                error: blocker.length ? 'the step did not move: the page holds it (see blocker)' : 'the step did not move after its control was pressed: look before pressing again' };
            }
          }
        }
        // PROVIDERKEEP1112 part D (row D07): the page's own search, on the account's page. The search box is found by its
        // shape (type=search, role=searchbox, or a name, id, label or placeholder about searching), narrowed by `label` when
        // given; with none shown, the page's own search opener (a control named Search) is pressed once and the box looked
        // for again. Exactly one box: the words are typed and Enter pressed once, and the results page is answered. None,
        // or several without a label: nothing is typed, and the reply says what to do.
        else if (action === 'search') {
          const text = `${command.text ?? ''}`;
          if (!text.trim() || text.length > 500) fail('identity_page_input_invalid', 'search requires text (at most 500 characters)');
          const label = typeof command.label === 'string' && command.label.trim() ? command.label.trim().toLowerCase() : null;
          const findBoxes = () => page.evaluate(wanted => {
            const visible = el => { const r = el.getBoundingClientRect(); const st = getComputedStyle(el); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none'; };
            const words = el => [el.getAttribute('aria-label'), el.getAttribute('placeholder'), el.getAttribute('title'), el.name, el.id,
              ...[...(el.labels ?? [])].map(l => l.innerText)].filter(Boolean).join(' ').replace(/\s+/gu, ' ').trim();
            const boxes = [...document.querySelectorAll('input, [role="searchbox"]')].filter(el => visible(el) && !el.disabled && !el.readOnly
              && (el.matches('[role="searchbox"], input[type="search"]') || (el.matches('input:not([type]), input[type="text"]') && /search|query|\bq\b|find/iu.test(words(el)))));
            const named = wanted === null ? boxes : boxes.filter(el => words(el).toLowerCase().includes(wanted));
            document.querySelectorAll('[data-apc-search]').forEach(el => el.removeAttribute('data-apc-search'));
            named.forEach((el, i) => el.setAttribute('data-apc-search', String(i)));
            return named.map(el => words(el).slice(0, 80));
          }, label);
          let boxes = await findBoxes(), via = 'field';
          if (boxes.length === 0) {
            const opener = page.locator('button, [role="button"], a[href="#"], a:not([href])').filter({ hasText: /^\s*search\s*$/iu });
            const byName = page.locator('button[aria-label="Search" i], [role="button"][aria-label="Search" i]');
            const target = await opener.count() === 1 ? opener : await byName.count() === 1 ? byName : null;
            if (target) {
              await target.first().click({ timeout: Math.max(1, Math.min(5_000, deadlineAtMs - Date.now())) }).catch(() => null);
              await delay(300);
              boxes = await findBoxes(); via = 'opener';
            }
          }
          if (boxes.length === 0) {
            result = { ok: false, code: 'search_field_not_found', error: 'no search box shows on this page, and no search opener revealed one; nothing was typed',
              next: 'describe the page (describe with its identityId) for its search, or navigate to the site\'s search page' };
          } else if (boxes.length > 1) {
            result = { ok: false, code: 'search_field_ambiguous', candidates: boxes, error: `${boxes.length} search boxes show; nothing was typed`,
              next: `search again with label set to one of: ${boxes.map(words => JSON.stringify(words)).join(', ')}` };
          } else {
            const box = page.locator('[data-apc-search="0"]');
            const before = page.url();
            await box.fill(text, { timeout: Math.max(1, Math.min(5_000, deadlineAtMs - Date.now())) });
            await box.press('Enter', { timeout: Math.max(1, Math.min(5_000, deadlineAtMs - Date.now())) });
            const until = Math.min(deadlineAtMs, Date.now() + 10_000);
            while (page.url() === before && Date.now() < until) await delay(100);
            await page.waitForLoadState('domcontentloaded', { timeout: Math.max(1, until - Date.now()) }).catch(() => null);
            await requestsQuiet(page, Math.min(until, Date.now() + 3_000));
            result = { ok: true, searched: true, via, ...(label ? { label: boxes[0] } : {}), moved: page.url() !== before, page: { url: publicUrl(page.url()) } };
          }
          await page.evaluate(() => document.querySelectorAll('[data-apc-search]').forEach(el => el.removeAttribute('data-apc-search'))).catch(() => null);
        }
        // PROVIDERKEEP1112 part D (row D08): wait, bounded (ms, 3 s by default, at most 30 s), until the account's page is
        // quiet: its document complete, nothing changing in what it shows and no request at work, for a short spell. The
        // reply says which it was: settled (observed quiet) or the bound ran out (settled false, reason 'bound').
        else if (action === 'settle') {
          const ceiling = Math.min(30_000, Math.max(100, Number.isSafeInteger(command.ms) ? command.ms : 3_000));
          const quietMs = Math.min(500, Math.max(100, Math.floor(ceiling / 6)));
          const startedAt = Date.now(), until = Math.min(deadlineAtMs, startedAt + ceiling);
          const tracker = trackRequests(page);
          const shown = () => `${document.readyState}|${document.getElementsByTagName('*').length}|${(document.body?.innerText ?? '').length}|${(document.body?.innerText ?? '').slice(-400)}`;
          let last = null, quietSince = null, settled = false;
          for (;;) {
            const look = await bounded(Promise.resolve().then(() => page.evaluate(shown)), Math.max(1, Math.min(1_000, until - Date.now())), () => null).catch(() => null);
            const busy = tracker !== null && [...tracker.inflight.values()].some(at => Date.now() - at < 4_000);
            if (look !== null && look === last && look.startsWith('complete|') && !busy) {
              quietSince ??= Date.now();
              if (Date.now() - quietSince >= quietMs) { settled = true; break; }
            } else quietSince = null;
            last = look;
            if (Date.now() + 50 >= until) break;
            await delay(Math.min(100, Math.max(1, until - Date.now())));
          }
          result = { ok: true, settled, waitedMs: Date.now() - startedAt, ...(settled ? {} : { reason: 'bound' }) };
        }
        // A pop-up the account's sign-in opened (w1 the oldest), closed; the working page returns to the one that opened it.
        else if (action === 'closePopup') {
          const open = () => (entry.signIn?.popups ?? []).filter(pageIsOpen);
          const listed = () => open().map((popup, index) => ({ window: `w${index + 1}`, url: publicUrl(popup.url()) }));
          const named = /^w([1-9]\d{0,3})$/u.exec(typeof command.popup === 'string' ? command.popup : '');
          const target = named ? open()[Number(named[1]) - 1] : undefined;
          if (target === undefined) {
            const popups = listed();
            result = { ok: false, code: 'popup_unknown', error: `no pop-up ${typeof command.popup === 'string' ? command.popup.slice(0, 40) : String(command.popup)} is open on this account's page; closePopup takes the id of one`,
              popups, next: popups.length > 0 ? `the account's pop-ups: ${popups.map(row => row.window).join(', ')}` : 'no pop-up is open' };
          } else {
            const opener = await bounded(Promise.resolve().then(() => target.opener?.()), 1_000, () => null).catch(() => null);
            await bounded(Promise.resolve().then(() => target.close({ runBeforeUnload: false })), 5_000, () => null).catch(() => null);
            const closeConfirmed = !pageIsOpen(target);
            if (entry.signIn && pageIsOpen(opener)) entry.signIn.focus = opener;
            result = { ok: true, closed: command.popup, closeConfirmed, popups: listed(), page: { url: publicUrl(activePage(entry)?.url() ?? '') } };
          }
        }
        else if (action === 'text') {
          const limit = Number.isSafeInteger(command.limit) && command.limit > 0 ? Math.min(command.limit, 64_000) : 16_000;
          // What a person reads, as every lane reads it (shadow roots, icons in
          // table cells as [word]).
          const read = await bounded(Promise.resolve().then(() => page.evaluate(visibleTextInPage, { scope: 'body', limit })),
            Math.max(1, deadlineAtMs - Date.now()), () => null).catch(() => null);
          // Its frames' text after its own, each under its name.
          const framed = await framesText(page, Math.min(deadlineAtMs, Date.now() + 2_000)).catch(() => '');
          if (read === null) return { ok: false, code: 'identity_page_text_unavailable', secretExposed: false };
          const own = `${read}`;
          result = { ok: true, text: `${own}${framed ? `${own.trim() ? '\n' : ''}${framed}` : ''}`.slice(0, limit) };
        } else {
          const pick = { ...(Number.isSafeInteger(command.pick) ? { pick: command.pick } : {}),
            ...(typeof command.within === 'string' ? { within: command.within } : {}) };
          // POSITION (0.10.5 row 5): a click's `at`, a drag's `path`, and `of`, as the front door admitted them: the
          // shared page actions point inside the surface the phrase names (browser-page-position), on this lane too.
          const position = { ...(action === 'click' && command.at !== undefined ? { at: command.at } : {}),
            ...(action === 'drag' && Array.isArray(command.path) ? { path: command.path } : {}),
            ...((action === 'click' && command.at !== undefined) || (action === 'drag' && Array.isArray(command.path))
              ? { ...(command.of !== undefined ? { of: command.of } : {}) } : {}) };
          const act = () => (action === 'fill'
            ? fillByLabel(page, { surfaceOptions, label: command.label, value: command.value, group: command.group,
              typeOnly: command.typeOnly === true, deadlineAtMs: gestureDeadlineAtMs, ...pick })
            : action === 'check'
              ? checkByLabel(page, { surfaceOptions, phrase: command.phrase, group: command.group, checked: command.checked, deadlineAtMs: gestureDeadlineAtMs, ...pick })
              : action === 'upload'
                ? attachByLabel(page, { surfaceOptions, label: command.label, phrase: command.phrase, paths: command.paths, path: command.path,
                  viaPhrase: command.viaPhrase, pick: command.pick, drop: command.drop, deadlineAtMs: gestureDeadlineAtMs })
                : action === 'submit'
                  ? submitComposer(page, { surfaceOptions, label: command.label, value: command.value, group: command.group,
                    awaitReply: command.awaitReply === true, replyTimeoutMs: command.replyTimeoutMs, deadlineAtMs: gestureDeadlineAtMs })
                  : action === 'press'
                    ? pressKey(page, { surfaceOptions, key: command.key, label: command.label, pick: command.pick, within: command.within, deadlineAtMs: Math.min(deadlineAtMs, Date.now() + 60_000) }, {
                      beforePress: command.key === 'Enter' && typeof accountSolverArmedFromSettings === 'function' && accountSolverArmedFromSettings(loadEngineSettings, process.env)
                        ? async (target, until) => {
                          let within = target ? await accountPressWithin(target) : null;
                          if (within === null) {
                            const f = await page.evaluate(focusedElementSelectorInDocument).catch(() => null);
                            if (f?.selector) within = { frame: page.mainFrame(), selector: f.selector, sendsNothing: false, isTextInput: false, strictControl: true };
                          }
                          const res = await tickAccountWidget(page, { within, wait: true, deadlineAtMs: Math.min(until, Date.now() + 8_000), journal: journalPort });
                          return res?.performed === true;
                        } : undefined,
                    })
                  : action === 'hover'
                    ? hoverByLabel(page, { surfaceOptions, phrase: command.phrase, deadlineAtMs: gestureDeadlineAtMs, ...pick })
                  : action === 'drag'
                    ? dragByLabel(page, { phrase: command.phrase, to: command.to, deadlineAtMs: gestureDeadlineAtMs, ...pick,
                      ...(Number.isSafeInteger(command.toPick) ? { toPick: command.toPick } : {}), ...position })
                  : action === 'scroll'
                    ? scrollPage(page, { surfaceOptions, ...(typeof command.to === 'string' ? { to: command.to } : {}),
                      ...(Number.isSafeInteger(command.times) ? { times: command.times } : {}), deadlineAtMs: gestureDeadlineAtMs })
                    : activateByLabel(page, { surfaceOptions, phrase: command.phrase, deadlineAtMs: gestureDeadlineAtMs, ...pick,
                      ...(command.pressRoles === 'navigation' ? { pressRoles: 'navigation' } : {}),
                      ...(action === 'click' ? { missDetail: true, accountCommitHandoff: true } : {}), ...position,
                      // CAPTCHASOLVE1112 Part 5 (row 5.14 + Advisor 10:27Z point 1 wait rule): when armed, tick the
                      // verification box in the pressed control's own container before clicking, waiting for the widget's
                      // answer except on controls known to send nothing (link with href, checkbox/radio/toggle, text input).
                      ...(action === 'click' && typeof accountSolverArmedFromSettings === 'function' && accountSolverArmedFromSettings(loadEngineSettings, process.env) ? {
                        beforePress: async (target, until) => {
                          const within = await accountPressWithin(target);
                          if (within?.isTextInput === true) return;
                          await tickAccountWidget(page, {
                            within, wait: within ? within.sendsNothing !== true : true,
                            deadlineAtMs: Math.min(until, Date.now() + 8_000), journal: journalPort,
                          });
                        },
                      } : {}) }));
          // ok is the action's own outcome, as the Chrome lane says it: a
          // submit is ok when it was sent, not when its control was pressed.
          const OUTCOME = { fill: 'filled', check: 'toggled', upload: 'attached', submit: 'sent', press: 'pressed',
            click: 'activated', hover: 'hovered', drag: 'dropped', scroll: 'moved' };
          // (A position's input delivered: POSITION, 0.10.5 row 5; its `ok` is its own, said only when the surface changed.)
          const actedOn = done => done[OUTCOME[action]] === true || (action === 'upload' && done.dispatched === true)
            || (Object.keys(position).length > 0 && done.delivered === true);
          // Listen before each wall-reporting gesture. A field change can load
          // a challenge frame just as a click can start a navigation.
          const requests = ['click', 'press', 'submit', 'check', 'drag', 'fill', 'upload'].includes(action) ? requestsSince(page) : null;
          const downloads = watchDownloads(page);
          // A dialog the action makes the page open is answered as the caller
          // asked (dialog: accept | dismiss | { accept, text }), else safely
          // (an alert's only button, never a confirm's OK), and said.
          const dialogs = [];
          const policy = command.dialog === 'accept' ? { accept: true } : command.dialog === 'dismiss' ? { accept: false }
            : command.dialog && typeof command.dialog === 'object' && typeof command.dialog.accept === 'boolean'
              ? { accept: command.dialog.accept, text: typeof command.dialog.text === 'string' ? command.dialog.text.slice(0, 1_000) : undefined }
              : null;
          const onDialog = dialog => {
            const type = `${dialog.type?.() ?? 'alert'}`;
            const accept = policy !== null ? policy.accept : (type === 'alert' || type === 'beforeunload');
            const text = accept && type === 'prompt' ? `${policy?.text ?? dialog.defaultValue?.() ?? ''}` : undefined;
            dialogs.push({ type, message: `${dialog.message?.() ?? ''}`.slice(0, 500), answered: accept ? 'accepted' : 'dismissed',
              ...(text !== undefined ? { text: text.slice(0, 200) } : {}) });
            Promise.resolve().then(() => (accept ? dialog.accept(text) : dialog.dismiss())).catch(() => {});
          };
          const listens = typeof page.on === 'function';
          if (listens) page.on('dialog', onDialog);
          let noticeToken = null;
          let notices = actionNotices.get(entry);
          if (!notices) { notices = createActionNoticeSession(); actionNotices.set(entry, notices); }
          try {
            // A notice never decides whether an act runs, and never takes an
            // act's answer away: one that cannot begin or finish leaves the
            // act and its answer as they were (an act that ran is never
            // re-answered as failed: the agent would repeat it).
            noticeToken = await notices.begin(page, command, { deadlineAtMs }).catch(() => null);
            if (noticeToken?.refused) result = { ok: false, refused: 'rate_limited', retryAfterMs: noticeToken.retryAfterMs };
            else {
              let done;
              if (action === 'click' && command.download) {
                const captured = await captureDownload(page, { ...command.download, deadlineAtMs }, act);
                done = captured.download ? { ...captured.acted, download: captured.download } : captured.acted;
              } else done = await act();
              if (requests !== null && actedOn(done)) {
                await settleAfter(page, requests);
                challengeEdge = 'after_action';
              }
              const answer = { ok: actedOn(done), ...done, ...(dialogs.length > 0 ? { dialogs } : {}) };
              result = await notices.finish(noticeToken, answer).catch(() => answer);
              if (!boundPage) result = await keepDownloads(entry, downloads, result, deadlineAtMs);
            }
          } catch (error) {
            // A delivered download survives even if the act's readback failed.
            if (!boundPage) await keepDownloads(entry, downloads, {}, deadlineAtMs).catch(() => {});
            throw error;
          } finally {
            downloads.close();
            await notices.cancel(noticeToken).catch(() => {});
            requests?.stop();
            if (listens) page.off('dialog', onDialog);
          }
        }
      } catch (error) {
        if (error instanceof PageSurfaceActionError) fail(`identity_${error.code}`, error.message);
        throw error;
      }
      // The page may have moved (a click that navigated, a popup that closed):
      // the answer names where the account's page is now.
      const now = boundPage ?? activePage(entry) ?? page;
      if (boundPage && !pageIsOpen(now)) return { ...result, identityId: id, closed: true };
      const notice = challengeEdge ? await wallForReply(now, challengeEdge, { deadlineAtMs }, result.next) : {};
      const view = await pageView(now);
      return { ...result, ...notice, identityId: id, page: boundPage ? { ...view, role: 'account_tab' } : view,
        actionMs: Date.now() - startedAtMs };
    };
    return boundPage ? actOnPage() : run(id, {}, actOnPage);
  }

  // CONNECT27: the same start and evidence policy serves private broker
  // continuation and the automatic login loop. Fixture rewrites are confined
  // to explicitly enabled loopback kernels, never accepted from a command.
  const connectTimeout = value => Number.isSafeInteger(value) && value > 0
    ? Math.min(value, MAX_TIMEOUT_MS) : DEFAULT_TIMEOUT_MS;
  function connectStartUrl(provider) {
    const target = providerSignInUrl(provider);
    if (!target) fail('identity_no_continuation', 'no sign-in is open; give a url or register a supported provider so connect starts its sign-in');
    if (fixtures && options.fixtureProviderOrigins?.length) {
      return new URL(new URL(target).pathname, checkedOrigin(options.fixtureProviderOrigins[0], 'fixtureProviderOrigins')).href;
    }
    return target;
  }
  // LIVEVIEW1112 fix 4 (A6): the account name the last sign-in of this identity was asked for, in memory only. A release
  // of the person's control re-reads the provider account by the same exact-account evidence; with no name, it awards
  // nothing (an account application's signed-in control alone never verifies an account).
  const identifierSteps = new Map();   // GOOGLESIGNIN1212 finding 3 / hold 3: id -> { account, transactionId } of a completed identifier step
  const signInAccounts = new Map();
  // GOOGLESIGNIN1212 T7: the account is also kept on the account's own row (the private identities file), so a release in
  // a fresh kernel still re-reads the account the person was asked to sign in (it answered no_account_name before).
  const noteSignInAccount = (id, account) => {
    if (typeof account !== 'string' || account.trim() === '' || account.length > 512) return;
    if (signInAccountOf(id) !== account) tabs.revoke(entries.get(profileId(id)));
    signInAccounts.set(id, account);
    try { if (identities.get(id)?.signInAccount !== account) updateRow(id, { signInAccount: account }); } catch { /* the in-memory note still serves */ }
  };
  const signInAccountOf = id => signInAccounts.get(id) ?? (typeof identities.get(id)?.signInAccount === 'string' ? identities.get(id).signInAccount : undefined);
  async function rereadAfterControl(group, page) {
    const entry = entries.get(group);
    // PROVIDERKEEP1112 part D, D09 row 7 (a reviewer's ruling (a), 11 Dec 20:13Z): the person had this browser's pages, so
    // what an agent read of them before is old from this moment (the session lane's row 08): every page's commit counter
    // moves, and a finish or verify reference from before the person's control never matches again.
    if (entry !== undefined) for (const held of signInPages(entry)) { watchCommits(held); const state = pageCommits.get(held); if (state) state.commit += 1; }
    if (entry === undefined || entry.closing) return { reread: 'no_browser' };
    const deadline = Date.now() + VIEW_REREAD_MS;
    let verified = false, named = false;
    const verifiedIds = [];   // GOOGLESIGNIN1212 finding 4: the identities whose OWN chosen account this read verified
    for (const row of [...identities.values()].filter(item => item.id === group || profileId(item.id) === group)) {
      if (row.profileIdentityId) continue; // a linked account is read from the page below, by its own name
      const account = signInAccountOf(row.id);
      if (account === undefined) continue;
      named = true;
      const seen = await verifyConnectMarkers(row.id, entry, { account }, deadline).catch(() => ({ reply: null }));
      verified ||= seen.reply?.authenticated === true;
      if (seen.reply?.authenticated === true) verifiedIds.push(row.id);
      // GOOGLESIGNIN1212 finding 6: after the person's control, the row says what this read shows NOW. Evidence of sign-out
      // (the page the person left is the provider's own sign-in form) is "signed out"; anything less (an inconclusive read,
      // a different account's page) is "not verified". The history (lastVerifiedAt) is kept either way; current state, not
      // that timestamp, orders the chooser. (verifyConnectMarkers itself stays main's, byte for byte: IDENTOK34.)
      if (seen.reply?.authenticated !== true) {
        const signedOutHere = page !== null && pageIsOpen(page) && providerOriginsFor(row.id).includes(originOf(page.url()))
          && await bounded(page.evaluate(() => [...document.querySelectorAll('input[type="password"],input[type="email"],input[autocomplete="username"]')]
            .some(el => el.getClientRects().length > 0)), 1_000, () => false).catch(() => false);
        try {
          if (signedOutHere === true) recordVerdict(row.id, { verdict: { state: 'active' }, origin: null, authenticated: false, checked: true, signedOut: true });
          else if (identities.get(row.id)?.state === 'authenticated' || typeof identities.get(row.id)?.signedOutAt === 'string') updateRow(row.id, { state: 'active', pendingAction: null, signedOutAt: null });
        } catch { /* the receipt still says it */ }
      }
    }
    const linked = page === null || !pageIsOpen(page) ? {} : await providerAccountFor(group, page).catch(() => ({}));
    // A linked account counts only when the handle or address read is ITS name (a GitHub reader names whoever is signed in).
    for (const row of identities.values()) if (row.profileIdentityId === group && identities.get(row.id)?.state === 'authenticated' && linked.providerAccount) verifiedIds.push(row.id);
    return { reread: verified || linked.providerAccount ? 'authenticated' : named ? 'not_authenticated' : 'no_account_name', verifiedIds };
  }
  function connectDestinations(id, account) {
    return providerEvidenceDestinations(identities.get(id).provider, { account }).map(destination => {
      if (!fixtures || !options.fixtureProviderOrigins?.length) return destination;
      const origin = checkedOrigin(options.fixtureProviderOrigins[0], 'fixtureProviderOrigins');
      return { ...destination, url: `${origin}/connect27/evidence/${identities.get(id).provider}/${destination.accountKind ?? 'default'}`,
        expectedAuthenticated: destination.expectedAuthenticated && { ...destination.expectedAuthenticated, origin } };
    });
  }
  async function startConnectPage(id, entry, command, deadline) {
    let page = activePage(entry);
    // A blank OAuth popup is an open sign-in, not permission to restart it.
    if (!page || (command.url !== undefined && (page.url() === 'about:blank' || command.navigate === true))) {
      const target = checkedUrl(command.url ?? connectStartUrl(identities.get(id).provider)).href;
      page = await freshSignIn(entry);
      entry.connectStarting = true;
      entry.relyingOrigin = typeof command.siteOrigin === 'string' && command.siteOrigin ? command.siteOrigin : null;
      entry.sawRelyingLoginForm = false;
      entry.sawRelyingEntryUrl = null;
      entry.sawRelyingCommit = undefined;
      entry.sawProviderOrigin = false;
      entry.sawCallbackReturn = false;
      entry.connectPress = null;
      entry.connectTransition = null; // pending transitions belong to this attempt, never an explicit new entry
      entry.entryOpened = false;
      entry.pendingPopup = null;
      await allowTarget(target);
      await bounded(readFirefoxPage(page, { url: target, timeoutMs: Math.max(1, deadline - Date.now()), device: entry.device }),
        Math.max(1, deadline - Date.now()), () => new IdentityKernelError('identity_connect_timeout', 'sign-in is still loading; describe this account page before continuing'));
    }
    return page;
  }
  async function settleConnectSurface(id, entry, command, deadline, providerOrigins, completedCredentials = false) {
    const until = Math.min(deadline, Date.now() + 15_000);
    const callerExpected = checkedEvidence(command.expectedAuthenticated);
    const waitEvidence = callerExpected !== null ? [callerExpected] : command.verifyProvider === false ? []
      : connectDestinations(id, command.account).map(target => target.expectedAuthenticated).filter(Boolean);
    let surface = { kind: 'unknown' }, page = activePage(entry), stable = null;
    do {
      // a reviewer (P09): the press opened a popup which is not yet the provider's page: give it the press's window instead of
      // re-reading the root page (which still shows the provider control).
      if (entry.pendingPopup && pageIsOpen(entry.pendingPopup) && Date.now() - (entry.connectPress?.at ?? 0) < 6_000) {
        await delay(100);
        continue;
      }
      page = activePage(entry);
      if (!page) return { page, surface: { kind: 'unknown', reason: 'sign_in_page_closed' } };
      try {
        surface = await bounded(inspectSignInSurface(page, { provider: identities.get(id).provider,
          account: command.account, providerOrigins, savedAccountProfile: command.savedAccountProfile === true && !!identities.get(id).accountId }),
        Math.max(1, Math.min(LOOK_MS, until - Date.now())), () => new Error('inspection timed out'));
        const prior = entry.connectTransition;
        const unchanged = prior?.page === page && prior.url === page.url()
          && JSON.stringify(prior.surface) === JSON.stringify(surface);
        // A client-side submit can leave the old classified form visible
        // briefly. Wait for its transition without ever submitting it twice.
        const popupReturning = prior?.surface?.kind === 'basic_consent' && prior.page !== page
          && entry.relyingOrigin === originOf(page.url()) && surface.kind === 'provider';
        if (prior && !unchanged && !popupReturning) entry.connectTransition = null;
        if (popupReturning) surface = { kind: 'unknown', reason: 'site_sign_in_pending' };
        if (!unchanged && !popupReturning && (surface.kind !== 'unknown' || surface.reason === 'account_mismatch')) return { page, surface };
        // The end of sign-in need not be a provider evidence page. Once a
        // non-sign-in document has settled, verification is a separate step.
        // Blank popups and loading shells still get the redirect bound.
        if (!unchanged && surface.kind === 'unknown' && page.url() !== 'about:blank'
          && (!entry.connectStarting || completedCredentials)) {
          const ready = await bounded(page.evaluate(() => {
            const text = (document.body?.innerText ?? '').trim();
            return document.readyState !== 'loading' && !!text
              && !document.querySelector('[aria-busy="true"], [role="progressbar"]')
              && !/^(?:(?:still )?loading|please wait|redirecting|signing (?:you )?in)[.\s…!]*$/iu.test(text)
              ? text.slice(0, 1000) : null;
          }), Math.max(1, Math.min(LOOK_MS, until - Date.now())), () => null);
          const settleMs = providerOrigins.includes(originOf(page.url())) ? 1_200 : 450;
          const key = ready && `${page.url()}\n${ready}`;
          if (key && stable?.key === key && Date.now() - stable.since >= settleMs) return { page, surface };
          if (!key || stable?.key !== key) stable = key ? { key, since: Date.now() } : null;
        }
        // An exact marker can end that short settle immediately.
        for (const expected of waitEvidence) {
          if ((expected.origin === undefined || originOf(page.url()) === expected.origin)
            && await page.waitForSelector(expected.selector, { state: 'attached', timeout: Math.max(1, Math.min(200, until - Date.now())) }).then(() => true, () => false)) {
            return { page, surface };
          }
        }
      } catch { /* a client redirect destroys its old execution context */ }
      if (Date.now() >= until) break;
      await delay(Math.min(150, until - Date.now()));
    } while (Date.now() < until);
    return { page: activePage(entry) ?? page, surface };
  }
  // GOOGLESIGNIN1212 Gate (1) (T1, P11, P13, P14): strict positive relying-site verification.
  // Only positive signed-in UI on the correct, settled site can succeed. Callback/form disappearance are not evidence.
  async function verifyRelyingSiteSignedIn(page, {
    relyingOrigin, account = null, deadline = Date.now() + 5_000,
  } = {}) {
    // A form disappearing, an unknown page, a completed callback or elapsed time cannot prove authentication.
    // The relying page can update just after the popup closes: boundedly re-read for positive, settled site evidence.
    const until = Math.min(deadline, Date.now() + 5_000);
    let reason = 'site_sign_in_pending';
    do {
      if (!page || !pageIsOpen(page) || !relyingOrigin) return { siteSignedIn: false, reason: 'no_relying_page' };
      if (originOf(page.url()) !== relyingOrigin) return { siteSignedIn: false, reason: 'wrong_origin' };
      const remaining = Math.max(1, Math.min(LOOK_MS, until - Date.now()));
      const read = await bounded(page.evaluate(({ account }) => {
        const visible = el => {
          if (!el || el.getClientRects().length === 0 || el.closest('[inert]')) return false;
          for (let at = el; at; at = at.parentElement) {
            const st = getComputedStyle(at);
            if (st.visibility === 'hidden' || st.display === 'none' || st.opacity === '0') return false;
          }
          return true;
        };
        const text = (document.body?.innerText ?? '').normalize('NFKC').slice(0, 12000);
        const hasPassword = [...document.querySelectorAll('input[type="password"]')].some(visible);
        const hasLoginForm = hasPassword || [...document.querySelectorAll('form')].some(f => visible(f)
          && /\b(?:sign[ -]?in|log[ -]?in)\b/iu.test(f.innerText ?? '')
          && [...f.querySelectorAll('input[type="email"],input[name*="user" i],input[name*="email" i],input[autocomplete="username"]')].some(visible));
        const controls = [...document.querySelectorAll('button,a,[role="button"],[role="link"],[data-authenticated],[data-signed-in]')].filter(visible);
        const markerEls = controls.filter(el => {
          if (el.getAttribute('data-authenticated') === 'true' || el.getAttribute('data-signed-in') === 'true') return true;
          const lbl = (el.getAttribute('aria-label') || el.innerText || '').trim();
          return /^(?:sign[ -]?out|log[ -]?out|logout)$/iu.test(lbl);
        });
        const rootAuth = document.documentElement.getAttribute('data-authenticated') === 'true'
          || document.body?.getAttribute('data-authenticated') === 'true'
          || document.body?.getAttribute('data-signed-in') === 'true';
        const hasSignedInMarker = rootAuth || markerEls.length > 0;
        const rejected = /couldn'?t (?:log|sign) you in|sign[ -]?in failed|unable to (?:sign|log) you in|authentication failed|login failed|we couldn'?t verify your account/iu.test(text);
        const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu;
        const wanted = typeof account === 'string' && account.includes('@') ? account.trim().toLowerCase() : null;
        const accountEls = [...document.querySelectorAll('[data-email],[data-account],[data-user-email],[data-authenticated],[data-signed-in],header,nav,h1,h2')]
          .filter(el => el === document.body || el === document.documentElement || visible(el));
        const markerEmails = [...new Set(accountEls.flatMap(el => [
          el.getAttribute('data-email') ?? '', el.getAttribute('data-account') ?? '', el.getAttribute('data-user-email') ?? '',
          el.getAttribute('aria-label') ?? '', ...(el.matches('h1,h2,[data-email],[data-account]') ? [el.innerText ?? ''] : []),
        ]).flatMap(s => s.match(EMAIL_RE) ?? []).map(e => e.toLowerCase()))];
        const allEmails = [...new Set((text.match(EMAIL_RE) ?? []).map(e => e.toLowerCase()))];
        const activeEmails = markerEmails.length > 0 ? markerEmails : allEmails;
        const wrongAccount = Boolean(wanted && activeEmails.length > 0 && activeEmails.some(e => e !== wanted));
        // Words that say the person is NOT in: a cancelled or refused sign-in, a signed-out notice. Whatever else the
        // page shows, these refuse (a provider's round trip that the site did not take ends on such a page).
        const signedOutWords = /(?:sign[ -]?in|authentication|login) (?:was |has been )?cancell?ed|\b(?:signed|logged) out\b|not (?:signed|logged) in|please (?:sign|log) in again|session (?:has )?expired/iu.test(text);
        // The page's own sign-in words in a heading or a button: a page still ABOUT signing in has not given its form away
        // ("Welcome back. Please sign in to continue." is one).
        const signInWords = [...document.querySelectorAll('h1,h2,h3,[role="heading"],button,[role="button"],a')].filter(visible)
          .some(el => /\b(?:sign[ -]?in|log[ -]?in)\b/iu.test((el.innerText || el.getAttribute('aria-label') || '').trim()));
        // A page that asks to continue / verify / confirm a sign-in it describes is still the sign-in's own page.
        const stillDescribesSignIn = /\b(?:to continue|continue to|verify (?:it'?s you|your account|your identity)|confirm (?:your identity|it'?s you))\b/iu.test(text)
          && /\b(?:sign[ -]?in|log[ -]?in|account)\b/iu.test(text);
        const busy = document.readyState === 'loading'
          || [...document.querySelectorAll('[aria-busy="true"],[role="progressbar"]')].some(visible)
          || /^(?:(?:still )?loading|please wait|redirecting|signing (?:you )?in)[.\s…!]*$/iu.test(text.trim());
        return { hasLoginForm, hasSignedInMarker, rejected, signedOutWords, signInWords, stillDescribesSignIn, wrongAccount, busy };
      }, { account }), remaining, () => null).catch(() => null);
      if (read?.wrongAccount) return { siteSignedIn: false, reason: 'account_mismatch' };
      if (read?.rejected || read?.signedOutWords) return { siteSignedIn: false, reason: 'site_did_not_accept' };
      if (read?.hasSignedInMarker && !read.hasLoginForm && !read.busy && !read.stillDescribesSignIn) {
        return { siteSignedIn: true, by: 'site_marker' };
      }
      reason = read && !read.busy && (read.hasLoginForm || read.signInWords || read.stillDescribesSignIn)
        ? 'site_did_not_accept' : 'site_sign_in_pending';
      if (Date.now() >= until) break;
      await delay(Math.min(150, until - Date.now()));
    } while (Date.now() < until);
    return { siteSignedIn: false, reason };
  }

  async function connectStop(id, page, surface, deadline = Date.now() + LOOK_MS, { providerOrigins = null, relyingOrigin = null, requestId = null } = {}) {
    const remaining = () => Math.max(1, Math.min(LOOK_MS, deadline - Date.now()));
    const location = parsedUrl(page?.url() ?? '');
    const details = page ? await bounded(page.evaluate(() => {
      const headings = [...document.querySelectorAll('h1,h2,[role="heading"]')];
      const heading = headings.find(el => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden');
      return { title: document.title.slice(0, 300), heading: (heading?.innerText ?? '').trim().slice(0, 500) };
    }), remaining(), () => null).catch(() => null) : null;
    const looked = page ? await bounded(look(page), remaining(), () => '').catch(() => '') : '';
    const human = page ? await bounded(humanStepFor(id, page, looked), remaining(), () => null).catch(() => null) ?? {} : {};
    const stoppedAt = { origin: location?.origin ?? null, path: location?.pathname ?? null,
      title: details?.title ?? null, heading: details?.heading ?? null };
    const challengeId = human.humanStep?.canSubmitCode ? human.humanStep.id : undefined;
    // GOOGLESIGNIN1212 part 4 / Gate (5, 7) / T11 / T13 / T14 / T17 / F6:
    const step = signInStep({
      origin: stoppedAt.origin, path: stoppedAt.path, text: looked,
      humanStepKind: human.humanStep?.kind, surfaceKind: surface?.kind, surfaceReason: surface?.reason,
      providerOrigins: providerOrigins ?? providerOriginsFor(id),
      relyingOrigin,
      consentItems: surface?.consent?.items ?? null,
    });
    const consentInfo = surface?.consent ?? step.consent ?? null;
    const relyingSite = relyingOrigin ? (() => { try { return new URL(relyingOrigin).hostname; } catch { return relyingOrigin; } })() : null;
    const hasCodeInput = surface?.hasCodeInput === true || human.humanStep?.kind === 'enter_code';
    const next = nextActionForStep({
      stepKind: step.kind, identityId: id, challengeId, humanStep: human.humanStep ?? null,
      hasCodeInput, consent: consentInfo, relyingSite, requestId,
    });
    try {
      log(JSON.stringify({
        at: new Date().toISOString(), op: 'identityConnect', identity: id,
        stop: step.loggable, title: maskAddress(stoppedAt.title), heading: maskAddress(stoppedAt.heading),
      }));
    } catch { /* the log never fails an op */ }
    return {
      stoppedAt, next, ...human,
      pendingAction: step.kind, stepKind: step.kind, needsPerson: step.needsPerson,
      ...(hasCodeInput ? { hasCodeInput: true } : {}),
      ...(consentInfo ? { consent: consentInfo } : {}),
      ...(challengeId ? { challengeId } : {}),
    };
  }
  // Explicit caller evidence has exactly main's meaning. A provider probe
  // must neither override its absence nor revoke its success.
  async function callerConnectEvidence(id, entry, expected, waitMs) {
    const seen = await evidence(entry, expected, waitMs);
    if (!seen.authenticated) return null;
    const identity = recordVerdict(id, { verdict: { state: 'active', pendingAction: null },
      origin: seen.origin, authenticated: true, checked: true });
    return { ok: true, identity, ...await providerAccountFor(id, seen.page),
      authenticated: true, authentication: 'verified', pendingAction: null,
      landedOn: publicUrl(seen.page?.url() ?? '') };
  }
  async function verifyConnect(id, entry, command, deadline) {
    const probes = observeLandingProbes(entry);
    let main;
    try { main = await verifyConnectMarkers(id, probes.entry, command, deadline); }
    catch (error) { await probes.finish(); throw error; }
    if (main.reply || checkedEvidence(command.expectedAuthenticated) !== null || command.verifyProvider === false
      || Date.now() >= deadline) { await probes.finish(); return main; }
    const page = activePage(entry), url = page?.url();
    const markerSelectors = landingMarkerSelectors(connectDestinations(id, command.account)
      .filter(target => target.expectedAuthenticated).map(target => target.expectedAuthenticated.selector));
    const signInOrigins = providerOriginsFor(id).filter(origin => command.savedCredentialSite === undefined
      || sameBrokerSite(command.savedCredentialSite, origin));
    const providerOrigins = [...signInOrigins, ...connectDestinations(id, command.account).map(target => originOf(target.url))];
    let probeConflict = markerSelectors.some(marker => marker === null);
    try {
      // Only after main failed, inspect its existing pages for contradictory
      // exact-account markers. Success never evaluates this reader.
      await probes.finish(async probe => {
        if (probeConflict) return;
        const facts = await bounded(probe.evaluate(landingProbeFacts, { markerSelectors }),
          Math.max(1, Math.min(LOOK_MS, deadline - Date.now())), () => null).catch(() => null);
        if (!facts || facts.origin !== originOf(probe.url())) { probeConflict = true; return; }
        probeConflict ||= holderAccountEvidence({ probeAccounts: facts.probeAccounts }, { account: command.account }).conflict;
      });
      if (probeConflict || !page || !providerOrigins.includes(originOf(url)) || Date.now() >= deadline) return main;
      const verified = await bounded(readSignedInLanding(page, { provider: identities.get(id).provider,
        account: command.account, displayName: identityDisplayNames.get(id), origin: originOf(url), signInOrigins, providerOrigins,
        markerSelectors,
        savedAccountProfile: command.savedAccountProfile === true && !!identities.get(id).accountId }),
      Math.max(1, Math.min(LOOK_MS, deadline - Date.now())), () => false);
      if (!verified || page !== activePage(entry) || page.url() !== url) return main;
      const identity = recordVerdict(id, { verdict: { state: 'active', pendingAction: null },
        origin: originOf(url), authenticated: true, checked: true });
      return { checked: true, reply: { ok: true, identity, authenticated: true,
        authentication: 'verified', pendingAction: null, landedOn: publicUrl(url) } };
    } catch { await probes.finish(); return main; }
  }
  async function verifyConnectMarkers(id, entry, command, deadline) {
    if (checkedEvidence(command.expectedAuthenticated) !== null || command.verifyProvider === false) return { reply: null, checked: false };
    const destinations = connectDestinations(id, command.account).filter(target => target.expectedAuthenticated);
    let completedChecks = 0;
    // These isolated observations never move or discard a pending account
    // page. Each read and evidence wait shares the command's remaining budget.
    for (let index = 0; index < destinations.length; index += 1) {
      if (Date.now() >= deadline) break;
      const destination = destinations[index], expected = destination.expectedAuthenticated;
      const target = checkedUrl(destination.url).href;
      const page = await entry.context.newPage();
      // Reserve an equal opportunity for the remaining account destinations.
      const probeDeadline = Date.now() + Math.floor((deadline - Date.now()) / (destinations.length - index));
      try {
        await allowTarget(target);
        const budget = Math.max(1, probeDeadline - Date.now());
        await bounded(readFirefoxPage(page, { url: target, timeoutMs: budget, device: entry.device }), budget,
          () => new Error('provider evidence timed out'));
        const evidenceDeadline = Date.now() + EVIDENCE_TIMEOUT_MS;
        const until = Math.min(probeDeadline, evidenceDeadline);
        let verified = false;
        // The account app can still be bouncing through its sign-in origin or
        // rendering its account header after the initial read settles.
        do {
          if (originOf(page.url()) === expected.origin) {
            verified = await page.waitForSelector(expected.selector, { state: 'attached',
              timeout: Math.max(1, Math.min(200, until - Date.now())) }).then(() => true, () => false);
            if (verified && originOf(page.url()) === expected.origin) break;
            verified = false;
          }
          if (Date.now() < until) await delay(Math.min(100, until - Date.now()));
        } while (Date.now() < until);
        if (!verified) {
          if (Date.now() >= evidenceDeadline) completedChecks += 1;
          continue;
        }
        recordVerdict(id, { verdict: { state: 'active', pendingAction: null }, origin: expected.origin, authenticated: true, checked: true });
        const identity = updateRow(id, { accountKind: destination.accountKind ?? null });
        return { checked: true, reply: { ok: true, identity, authenticated: true, authentication: 'verified', pendingAction: null,
          accountKind: identity.accountKind, landedOn: publicUrl(page.url()),
          accountPage: publicUrl(activePage(entry)?.url() ?? '') } };
      } catch { /* absence or an unsupported layout is not authentication */ }
      finally { await page.close({ runBeforeUnload: false }).catch(() => {}); }
    }
    return { reply: null, checked: destinations.length > 0 && completedChecks === destinations.length };
  }
  async function privateConnectVerify(command) {
    const id = registered(identityId(command.identityId));
    noteSignInAccount(id, command.account);
    return run(id, {}, async () => {
      const entry = await open(id), deadline = Date.now() + connectTimeout(command.timeoutMs);
      const expected = checkedEvidence(command.expectedAuthenticated);
      const check = expected === null ? await verifyConnect(id, entry, command, deadline)
        : { checked: true, reply: await callerConnectEvidence(id, entry, expected, Math.max(1, Math.min(EVIDENCE_TIMEOUT_MS, deadline - Date.now()))) };
      if (check.reply) return check.reply;
      const page = activePage(entry);
      recordVerdict(id, { verdict: { state: 'active', pendingAction: null }, origin: originOf(page?.url() ?? ''),
        authenticated: false, checked: check.checked });
      return { ok: true, identity: publicRow(id), authenticated: false, authentication: 'failed', pendingAction: 'unrecognised_page',
        ...await connectStop(id, page, { kind: 'unknown' }, deadline) };
    });
  }
  const connectPlans = new Map();
  // PROVIDERKEEP1112 B3: at a provider's second step, its own "don't ask again on this device" is ticked before the
  // person approves, when engine.signIn.rememberDevice allows it; the approval itself stays the person's.
  async function rememberAtSecondStep(id, page, deadline) {
    let allowed = false;
    try { allowed = rememberDevice() === true; } catch { allowed = false; }
    if (!allowed) return { ticked: false, reason: 'setting_off' };
    if (!page) return { ticked: false, reason: 'no_page' };
    const result = await tickDeviceTrust(page, { providerOrigins: providerOriginsFor(id),
      timeoutMs: Math.max(1, Math.min(3_000, deadline - Date.now())) });
    log(`IDENTITY ${id} second step: remember this device ${result.ticked ? 'ticked' : `not ticked (${result.reason})`}`);
    return result;
  }

  // PROVIDERKEEP1112: the account's session saved now, through the account's queue, as after any operation. For a caller
  // that changed the session outside an operation (LIVEVIEW1112: the person's hand-finished sign-in, at the release of
  // control). Answers { ok: true, identityId, running } once saved (running: false when no browser runs and none was
  // lost: nothing to save); otherwise ok: false, code session_not_saved.
  async function checkpointOp(command) {
    const id = registered(identityId(command.identityId));
    // GOOGLESIGNIN1212 T7: `save: true` writes the account's session checkpoint now (part B's rule), so Broker's Done
    // reports a set-up only once what the person did is saved; the answer says whether it was.
    if (command.save === true) {
      return run(id, {}, async () => {
        const entry = entries.get(profileId(id));
        const saved = entry === undefined || entry.closing ? 'none' : await checkpointEntry(entry, 'broker-done').catch(() => 'failed');
        return { ok: true, identityId: id, running: entry !== undefined, saved, sessionSaved: saved === 'written' || saved === 'unchanged' };
      });
    }
    return run(id, { free: true }, async () => ({ ok: true, identityId: id, running: entries.has(profileId(id)) }));
  }

  // PROVIDERKEEP1112 part D, D09: the task reads finish and verify make, on the account's own page, each answered with
  // the identity it was read under (the owner's adapter makes the revision from it, so evidence from another account,
  // another lane, a navigation or a kernel restart never matches). The passive reads answer under the person's hold;
  // showing evidence (it scrolls) and closing a layer say person_in_control. A secret box's value never comes back
  // (ACCOUNT33): an extract here never takes `near`/`nearFilled`.
  const TASK_READS = new Set(['revision', 'look', 'find', 'evidence', 'extract', 'close']);
  async function taskRead(command) {
    const id = registered(identityId(command.identityId));
    const kind = command.kind;
    if (!TASK_READS.has(kind)) fail('identity_command_invalid', `taskRead kind is one of ${[...TASK_READS].join(', ')}`);
    const input = isPlainObject(command.input) ? command.input : {};
    if ((kind === 'evidence' || kind === 'close') && hasProfileLease(id)) {
      return { ok: false, code: 'person_in_control', error: 'the person holds this account\'s page: showing evidence (it scrolls) waits for them' };
    }
    return run(id, {}, async () => {
      const entry = entries.get(profileId(id));
      const page = entry === undefined ? null : activePage(entry);
      if (page === null || page.url() === 'about:blank') return { ok: false, code: 'identity_page_absent', identity: null };
      const identity = pageIdentity(id, page);
      if (kind === 'revision') return { ok: true, identity };
      const deadlineAtMs = Math.min(Date.now() + 15_000, Number.isFinite(input.deadlineAtMs) ? input.deadlineAtMs : Infinity);
      const within = (work, until) => bounded(Promise.resolve().then(work), Math.max(1, Math.min(Number.isFinite(until) ? until : deadlineAtMs, deadlineAtMs) - Date.now()),
        () => new Error('read deadline'));
      // A reader is a function, or (the vendored aria engine's install) a function's source: a source is called with its
      // argument, as the session runtime's reader calls it (evaluating it as an expression would only define it).
      const invoke = (target, fn, args) => (typeof fn === 'string'
        ? target.evaluate(`(${fn})(${JSON.stringify(args ?? null)})`) : target.evaluate(fn, args));
      const read = (fn, args, until) => within(() => invoke(page, fn, args), until);
      const frames = () => page.frames().filter(frame => frame !== page.mainFrame() && !frame.isDetached());
      const frameBox = frame => within(async () => {
        const element = await frame.frameElement();
        const box = await element.boundingBox();
        return box && box.width > 0 && box.height > 0 ? box : null;
      }).catch(() => null);
      const frameVisible = frame => within(async () => (await frame.frameElement()).isVisible()).catch(() => null);
      const readFrame = (frame, fn, args) => within(() => invoke(frame, fn, args));
      let result;
      if (kind === 'look') {
        const { deadlineAtMs: _ignored, ...asked } = input;
        result = adaptLook(await readTaskLook(asked, { read, frameReader: () => ({ readFrame, frameBox, frameVisible }), frames,
          // The look's revision in the session runtime's shape (url, documentGeneration; the look adds its digest), with the
          // minted identity as the document generation: a look from another account, tab, commit or launch never matches.
          revision: () => {
            const minted = pageIdentity(id, page);
            return minted.navigationPending ? null : { url: minted.url, documentGeneration: `${minted.account}:${minted.launch}:${minted.tab}:${minted.commit}`,
              navigationPending: false };
          }, deadlineAtMs }));
      } else if (kind === 'find') {
        result = await searchTaskAnswer(input.text, { read, frames: frames(), readFrame, frameBox, frameVisible, deadlineAtMs });
      } else if (kind === 'extract') {
        const { near: _near, nearFilled: _nearFilled, deadlineAtMs: _d, ...asked } = input;
        result = await extractItems(page, { ...asked, surfaceOptions: surfaceOptionsFromPolicy(asked), deadlineAtMs }, { readDocument: (fn, argument, until) => read(fn, argument, until) });
      } else if (kind === 'evidence') {
        // Main document only for now: evidence drawn inside a frame is reported unread, never shown as seen.
        const { deadlineAtMs: _d, ...asked } = input;
        result = await showEvidence(page, { ...asked, deadlineAtMs }, { readDocument: (fn, argument, until) => read(fn, argument, until), frames: null });
      } else {
        const { deadlineAtMs: _d, ...asked } = input;
        result = await closeOverlays(page, { ...asked, deadlineAtMs }, { readDocument: (fn, argument, until) => read(fn, argument, until).catch(() => null), documentStamp: () => null });
      }
      const after = pageIdentity(id, page);
      return { ok: true, identity, after, result };
    });
  }

  async function privateConnectInspect(command) {
    const id = registered(identityId(command.identityId));
    noteSignInAccount(id, command.account);   // GOOGLESIGNIN1212 T7: the release re-reads this account
    if (typeof command.url === 'string' || command.navigate === true) identifierSteps.delete(id);   // a new transaction starts
    return run(id, {}, async () => {
      const deadline = Date.now() + connectTimeout(command.timeoutMs);
      if (command.stopOnly === true || command.submit === false) {
        const entry = entries.get(profileId(id));
        const page = entry ? activePage(entry) : null;
        if (command.submit === false) {
          if (!page) return { ok: true, submitted: false, authenticated: false,
            stepKind: 'submit_disabled', pendingAction: 'submit_disabled' };
          const providerOrigins = providerOriginsFor(id);
          const relyingOrigin = command.siteOrigin ?? entry.relyingOrigin ?? null;
          const surface = await bounded(inspectSignInSurface(page, { provider: identities.get(id).provider,
            account: command.account, providerOrigins, relyingOrigin }), Math.max(1, deadline - Date.now()), () => null).catch(() => null);
          const stopped = await connectStop(id, page, surface ?? { kind: 'unknown' }, deadline, { providerOrigins, relyingOrigin });
          return { ok: true, submitted: false, authenticated: false, identity: publicRow(id),
            ...stopped, pendingAction: stopped.stepKind };
        }
        return { ok: true, identity: publicRow(id), authenticated: false, pendingAction: 'unrecognised_page',
          ...await connectStop(id, page, { kind: 'unknown' }, deadline) };
      }
      const entry = await open(id);
      const provider = identities.get(id).provider;
      try { await startConnectPage(id, entry, command, deadline); }
      catch (error) {
        if (error.code !== 'identity_connect_timeout') throw error;
        return { ok: true, identity: publicRow(id), authenticated: false, authentication: 'failed', pendingAction: 'loading',
          ...await connectStop(id, activePage(entry), { kind: 'unknown' }, deadline) };
      }
      const expected = checkedEvidence(command.expectedAuthenticated);
      const callerVerified = expected === null ? null
        : await callerConnectEvidence(id, entry, expected, Math.min(200, Math.max(1, deadline - Date.now())));
      if (callerVerified) return callerVerified;
      const providerOrigins = providerOriginsFor(id).filter(origin => command.savedCredentialSite === undefined
        || sameBrokerSite(command.savedCredentialSite, origin));
      const relyingOrigin = typeof command.siteOrigin === 'string' && command.siteOrigin ? command.siteOrigin : (entry.relyingOrigin ?? null);
      if (relyingOrigin) entry.relyingOrigin = relyingOrigin;
      // T4 (a reviewer 7): a relying entry that cannot be reopened in the account profile is a named stop, never a
      // standalone provider success.
      if (command.entryUnrecoverable === true) {
        const stopped = await connectStop(id, activePage(entry), { kind: 'unknown', reason: 'entry_not_recoverable' }, deadline, { providerOrigins, relyingOrigin });
        return { ok: true, authenticated: false, ...(relyingOrigin ? { siteSignedIn: false } : {}), authentication: 'failed',
          challenge: false, blocked: false, identity: publicRow(id), landedOn: publicUrl(activePage(entry)?.url() ?? ''),
          ...stopped, pendingAction: 'entry_not_recoverable' };
      }
      let { page, surface } = await settleConnectSurface(id, entry, command, deadline, providerOrigins);
      // T4 (a reviewer review 7): a relying page whose sign-in lives behind ONE visible "Sign in" opener has a recoverable
      // entry: open it once (a trusted press on that one control) and read again. Only when there is no such opener,
      // several, or it would not open, is the entry not recoverable.
      if (command.submit !== false && relyingOrigin !== null && surface.kind === 'unknown'
        && ['entry_not_recoverable', 'provider_button_not_found'].includes(surface.reason)
        && !entry.entryOpened && page && originOf(page.url()) === relyingOrigin) {
        entry.entryOpened = true;
        const until = Math.min(deadline, Date.now() + 4_000);
        const opened = await bounded((async () => {
          const opener = await page.evaluate(() => {
            const visible = el => {
              if (!el || el.getClientRects().length === 0 || el.closest('[inert]')) return false;
              for (let at = el; at; at = at.parentElement) {
                const st = getComputedStyle(at);
                if (st.visibility === 'hidden' || st.display === 'none' || st.opacity === '0') return false;
              }
              return true;
            };
            const label = el => (el.getAttribute('aria-label') || el.innerText || el.value || '').trim().replace(/\s+/gu, ' ');
            const rows = [...document.querySelectorAll('button,a,[role="button"],[role="link"]')]
              .filter(el => visible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true' && /^sign[ -]?in$/iu.test(label(el)));
            if (rows.length !== 1) return null;
            const parts = [];
            for (let el = rows[0]; el && el.nodeType === 1; el = el.parentElement) {
              const tag = el.tagName.toLowerCase();
              const siblings = el.parentElement ? [...el.parentElement.children].filter(row => row.tagName === el.tagName) : [el];
              parts.unshift(`${tag}:nth-of-type(${siblings.indexOf(el) + 1})`);
              const candidate = parts.join(' > ');
              if (document.querySelectorAll(candidate).length === 1) return candidate;
            }
            return null;
          }).catch(() => null);
          if (!opener) return false;
          await page.locator(opener).click({ timeout: Math.max(1, until - Date.now()) });
          return true;
        })(), Math.max(1, until - Date.now()), () => false).catch(() => false);
        if (opened) {
          const again = await settleConnectSurface(id, entry, command, deadline, providerOrigins);
          if (again.page) { page = again.page; surface = again.surface; }
        }
      }
      if (page) {
        const curOrig = originOf(page.url());
        if (providerOrigins.includes(curOrig)) {
          entry.sawProviderOrigin = true;
        } else if (relyingOrigin && curOrig === relyingOrigin) {
          // Witness the actual relying-site form before any provider press. A press alone never proves a form existed.
          if (surface.kind === 'provider' && !entry.sawRelyingLoginForm) {
            entry.sawRelyingLoginForm = await bounded(page.evaluate(() => {
              const visible = el => {
                if (!el || !el.getClientRects().length || el.closest('[inert]')) return false;
                for (let at = el; at; at = at.parentElement) {
                  const st = getComputedStyle(at);
                  if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
                }
                return true;
              };
              return [...document.querySelectorAll('input[type="password"]')].some(visible)
                || [...document.querySelectorAll('form')].some(f => visible(f)
                  && /\b(?:sign[ -]?in|log[ -]?in)\b/iu.test(f.innerText ?? '')
                  && [...f.querySelectorAll('input[type="email"],input[name*="user" i],input[name*="email" i],input[autocomplete="username"]')].some(visible));
            }), Math.max(1, Math.min(LOOK_MS, deadline - Date.now())), () => false).catch(() => false);
          }
          // The site took the provider's callback back: a new document on the relying origin after the provider was visited.
          if (entry.sawProviderOrigin === true && entry.sawRelyingLoginForm === true
            && (page.url() !== entry.sawRelyingEntryUrl || (entry.sawRelyingCommit !== undefined && pageCommitOf(page) > entry.sawRelyingCommit))) {
            entry.sawCallbackReturn = true;
          }
        }
      }
      if (!['credentials', 'provider', 'account', 'continue', 'persist', 'basic_consent'].includes(surface.kind)) {
        let checked = expected !== null;
        let providerAccountVerified = null;
        if (relyingOrigin !== null) {
          if (expected !== null) {
            const callerRep = await callerConnectEvidence(id, entry, expected, Math.max(1, Math.min(EVIDENCE_TIMEOUT_MS, deadline - Date.now())));
            if (callerRep) {
              const saveStatus = await checkpointEntry(entry, 'site-signin').catch(() => 'failed');
              const saved = saveStatus === 'written' || saveStatus === 'unchanged';
              return { ...callerRep, siteSignedIn: true, sessionSaved: saved, checkpointStatus: saveStatus,
                ...(saved ? {} : { checkpointWarning: 'session_not_saved', checkpointError: 'session_not_saved', warning: SESSION_NOT_SAVED }) };
            }
          } else if (surface.kind === 'unknown' && surface.reason !== 'account_mismatch' && surface.reason !== 'site_second_step'
            && surface.reason !== 'sign_in_method') {
            const siteRes = await verifyRelyingSiteSignedIn(page, {
              relyingOrigin, account: command.account,
              deadline,
            });
            if (siteRes.siteSignedIn === true) {
              const saveStatus = await checkpointEntry(entry, 'site-signin').catch(() => 'failed');
              const saved = saveStatus === 'written' || saveStatus === 'unchanged';
              const identity = recordVerdict(id, { verdict: { state: 'active', pendingAction: null },
                origin: relyingOrigin, authenticated: true, checked: true });
              return {
                ok: true, identity, authenticated: true, siteSignedIn: true, siteVerifiedBy: siteRes.by,
                authentication: 'verified', pendingAction: null, sessionSaved: saved, checkpointStatus: saveStatus,
                ...(saved ? {} : { checkpointWarning: 'session_not_saved', checkpointError: 'session_not_saved', warning: SESSION_NOT_SAVED }),
                landedOn: publicUrl(page.url()), accountPage: publicUrl(page.url()),
              };
            }
            // Before any provider visit, preserve the reader's specific missing-entry/control diagnosis.
            // Once the provider flow has run, the site's still-unverified result names the pending/refused return.
            if (siteRes.reason === 'account_mismatch' || (entry.sawProviderOrigin === true
              && ['site_did_not_accept', 'site_sign_in_pending'].includes(siteRes.reason))) {
              surface.reason = siteRes.reason;
            }
          }
          if (command.verifyProvider !== false && surface.kind === 'unknown' && surface.reason !== 'account_mismatch') {
            const prov = await verifyConnectMarkers(id, entry, command, Math.min(deadline, Date.now() + 4_000)).catch(() => ({ reply: null }));
            providerAccountVerified = prov?.reply?.authenticated === true;
          }
        } else if (surface.kind === 'unknown' && surface.reason !== 'account_mismatch') {
          const check = expected === null ? await verifyConnect(id, entry, command, deadline)
            : { checked: true, reply: await callerConnectEvidence(id, entry, expected, Math.max(1, Math.min(EVIDENCE_TIMEOUT_MS, deadline - Date.now()))) };
          checked = check.checked;
          if (check.reply) return check.reply;
        }
        const stopInfo = await connectStop(id, page, surface, deadline, { providerOrigins, relyingOrigin });
        const pendingAction = surface.kind === 'consent' ? 'consent' : stopInfo.stepKind;
        const deviceTrust = (surface.kind === 'challenge' || pendingAction === 'mfa' || pendingAction === 'site_second_step')
          ? await rememberAtSecondStep(id, page, deadline) : null;
        const identity = recordVerdict(id, { verdict: { state: ['challenge', 'consent', 'decision'].includes(surface.kind) || ['mfa', 'site_second_step', 'sign_in_method', 'consent_more_than_sign_in'].includes(pendingAction) ? 'challenge'
          : surface.kind === 'blocked' ? 'blocked' : 'active', pendingAction }, origin: originOf(page?.url() ?? ''), authenticated: false, checked });
        return { ok: true, authenticated: false, ...(relyingOrigin ? { siteSignedIn: false } : {}),
          ...(providerAccountVerified !== null ? { providerAccountVerified } : {}),
          authentication: 'failed',
          challenge: ['challenge', 'consent', 'decision'].includes(surface.kind) || ['mfa', 'site_second_step', 'sign_in_method', 'consent_more_than_sign_in'].includes(pendingAction),
          blocked: surface.kind === 'blocked' || ['browser_refused', 'password_rejected', 'locked'].includes(pendingAction),
          identity, landedOn: publicUrl(page?.url() ?? ''),
          ...(deviceTrust ? { rememberDevice: deviceTrust } : {}),
          ...stopInfo, pendingAction };
      }
      if (command.submit === false) {
        return { ok: true, authenticated: false, submitted: false, pendingAction: 'submit_disabled', stepKind: 'submit_disabled',
          surface, identity: publicRow(id), landedOn: publicUrl(page?.url() ?? '') };
      }
      // GOOGLESIGNIN1212 (the a reviewer advisor's review 1, finding 3): a password-only page gets a credential plan only when
      // the page shows the selected account, or this account's identifier step was completed in this same transaction.
      if (surface.kind === 'credentials' && surface.passwordSelector && !surface.usernameSelector) {
        // (The Verifier's hold 3: keyed to the connect TRANSACTION the caller names, never to the identity and a time.)
        const sameTransaction = identifierStepCredits(identifierSteps.get(id), command);
        if (surface.accountShown !== true && !sameTransaction) {
          const identity = recordVerdict(id, { verdict: { state: 'active', pendingAction: 'account_unconfirmed' }, origin: originOf(page?.url() ?? ''), authenticated: false, checked: false });
          return { ok: true, authenticated: false, authentication: 'failed', identity, landedOn: publicUrl(page?.url() ?? ''),
            ...await connectStop(id, page, { kind: 'unknown', reason: 'account_unconfirmed' }, deadline), pendingAction: 'account_unconfirmed', stepKind: 'account_unconfirmed' };
        }
      }
      for (const [key, value] of connectPlans) if (value.expiresAt < Date.now()) connectPlans.delete(key);
      if (connectPlans.size >= 128) fail('identity_request_capacity', 'too many sign-in plans');
      const planId = randomUUID();
      connectPlans.set(planId, { id, page, url: page.url(), surface, provider, account: command.account, providerOrigins,
        transactionId: typeof command.transactionId === 'string' && command.transactionId.length <= 128 ? command.transactionId : null,
        savedAccountProfile: command.savedAccountProfile === true && !!identities.get(id).accountId, expiresAt: Date.now() + 180_000 });
      return { ok: true, planId, surface };
    });
  }
  async function privateConnectAdvance(command) {
    const id = registered(identityId(command.identityId));
    return run(id, {}, async () => {
      const deadline = Date.now() + connectTimeout(command.timeoutMs);
      const remaining = () => Math.max(1, Math.min(LOOK_MS, deadline - Date.now()));
      const plan = connectPlans.get(command.planId);
      if (!plan || plan.id !== id || plan.expiresAt < Date.now()
        || plan.page !== activePage(entries.get(profileId(id)))) fail('identity_plan_changed', 'sign-in plan changed or expired');
      connectPlans.delete(command.planId); // an ambiguous click is never replayed
      const refused = await fillGuard(id).before({ op: 'submit' });
      if (refused) return refused;
      const surface = await bounded(inspectSignInSurface(plan.page, plan), remaining(),
        () => new IdentityKernelError('identity_plan_changed', 'sign-in inspection timed out'));
      if (JSON.stringify(surface) !== JSON.stringify(plan.surface)) fail('identity_plan_changed', 'sign-in page changed');
      const entryNow = entries.get(profileId(id));
      tabs.revoke(entryNow);
      if (surface.kind === 'provider') {
        // Capture the entry document BEFORE the press: the click may synchronously navigate it.
        entryNow.sawRelyingEntryUrl = plan.url;
        entryNow.sawRelyingCommit = pageCommitOf(plan.page);
        entryNow.connectPress = { at: Date.now(), providerOrigins: plan.providerOrigins };
        // Attach a synchronous main-frame navigation witness so even an instant provider-to-callback redirect records
        // BOTH `sawProviderOrigin` AND `sawCallbackReturn` positively (Gate 1 / P14)!
        if (!plan.page.__apcCallbackWatched) {
          plan.page.__apcCallbackWatched = true;
          plan.page.on?.('framenavigated', frame => {
            if (frame !== plan.page.mainFrame()) return;
            const o = originOf(frame.url());
            if (!o) return;
            if (entryNow.connectPress?.providerOrigins?.includes(o)) {
              entryNow.sawProviderOrigin = true;
            } else if (entryNow.sawProviderOrigin === true && entryNow.relyingOrigin && o === entryNow.relyingOrigin
              && frame.url() !== entryNow.sawRelyingEntryUrl) {
              entryNow.sawCallbackReturn = true;
            }
          });
        }
      }
      const action = await bounded(applySignInAction(plan.page, surface, { ...plan, filledByBroker: true }), remaining(),
        () => new IdentityKernelError('identity_operation_failed', 'sign-in action outcome is unknown; observe before continuing'));
      if (!action.ok) {
        if (surface.kind === 'provider') entryNow.connectPress = null;
        return { ok: false, code: 'identity_plan_changed', reason: action.reason,
          ...(action.reason === 'sign_in_action_outcome_unknown' ? { outcome: 'unknown', retrySafe: false } : {}) };
      }
      if (['credentials', 'persist', 'basic_consent'].includes(surface.kind)) entryNow.connectStarting = false;
      entryNow.connectTransition = { page: plan.page, url: plan.url, surface: plan.surface };
      // GOOGLESIGNIN1212 finding 3: this account's identifier step is done in this transaction (a password-only page that
      // follows may be filled for it, and for no other account).
      if (surface.kind === 'credentials' && surface.usernameSelector && typeof plan.account === 'string' && plan.transactionId) identifierSteps.set(id, { account: plan.account, transactionId: plan.transactionId });
      return { ok: true, advanced: true };
    });
  }

  async function automaticSignIn(id, command, requestId) {
    const entry = await open(id);
    const provider = identities.get(id).provider;
    const providerOrigins = providerOriginsFor(id).filter(origin => command.savedCredentialSite === undefined
      || sameBrokerSite(command.savedCredentialSite, origin));
    const expected = checkedEvidence(command.expectedAuthenticated);
    const deadline = Date.now() + Math.min(connectTimeout(command.timeoutMs), 60_000);
    let page;
    try { page = await startConnectPage(id, entry, command, deadline); }
    catch (error) {
      if (error.code !== 'identity_connect_timeout') throw error;
      return { ok: true, identity: publicRow(id), authenticated: false, authentication: 'failed', pendingAction: 'loading',
        requestId, trace: [], ...await connectStop(id, activePage(entry), { kind: 'unknown' }, deadline) };
    }
    const performed = new Set(), trace = [];
    let completedCredentials = false, checked = expected !== null;
    let pendingAction = 'sign_in_needs_attention', authenticated = false, blocked = false, landed = page, lastSurface = { kind: 'unknown' };
    let deviceTrust = null;
    for (let round = 0; round < 12 && Date.now() < deadline; round += 1) {
      const seen = await evidence(entry, expected, Math.max(1, Math.min(200, deadline - Date.now())));
      if (seen.authenticated) { authenticated = true; pendingAction = null; landed = seen.page; break; }
      page = activePage(entry);
      if (page === null) { pendingAction = 'sign_in_page_closed'; break; }
      landed = page;
      if (command.savedCredentialSite !== undefined && providerOriginsFor(id).includes(originOf(page.url()))) {
        assertBrokerSite(command.savedCredentialSite, page.url(), true);
      }
      const settled = await settleConnectSurface(id, entry, command, deadline, providerOrigins, completedCredentials);
      const surface = lastSurface = settled.surface;
      page = landed = settled.page ?? page;
      if (surface.kind === 'blocked') { blocked = true; pendingAction = null; break; }
      if (surface.kind === 'consent') { pendingAction = 'consent'; break; }
      if (surface.kind === 'challenge') {
        pendingAction = 'mfa';
        deviceTrust = await rememberAtSecondStep(id, page, deadline);
        break;
      }
      if (surface.kind === 'decision') { pendingAction = surface.reason; break; }
      if (surface.kind === 'unknown') {
        pendingAction = surface.reason ?? 'unrecognised_page';
        if (surface.reason !== 'account_mismatch') {
          if (expected !== null) {
            const seen = await evidence(entry, expected, Math.max(1, Math.min(EVIDENCE_TIMEOUT_MS, deadline - Date.now())));
            if (seen.authenticated) { authenticated = true; pendingAction = null; landed = seen.page; break; }
          } else {
            const check = await verifyConnect(id, entry, command, deadline);
            checked = check.checked;
            if (check.reply) return { ...check.reply, trace, requestId };
          }
        }
        break;
      }
      const signature = JSON.stringify([page.url(), surface]);
      if (performed.has(signature)) {
        // Submission can finish after the next observation. Wait without ever
        // submitting the same form twice. The existing round/deadline bounds apply.
        await delay(Math.max(0, Math.min(350, deadline - Date.now())));
        continue;
      }
      const action = await bounded(applySignInAction(page, surface, { provider, account: command.account,
        ...command.credentials, providerOrigins, savedAccountProfile: command.savedAccountProfile === true && !!identities.get(id).accountId }), Math.max(1, Math.min(LOOK_MS, deadline - Date.now())),
      () => new IdentityKernelError('identity_operation_failed', 'sign-in action outcome is unknown; observe before continuing'));
      if (!action.ok) { pendingAction = action.reason; break; }
      if (['credentials', 'persist'].includes(surface.kind)) {
        completedCredentials = true; entry.connectStarting = false;
      }
      performed.add(signature);
      trace.push(...action.trace);
      await delay(Math.max(0, Math.min(400, deadline - Date.now())));
    }
    const verdict = { state: blocked ? 'blocked' : (['mfa', 'consent'].includes(pendingAction) || lastSurface.kind === 'decision') ? 'challenge' : 'active', pendingAction };
    const identity = recordVerdict(id, { verdict, origin: originOf(landed?.url() ?? ''), authenticated, checked });
    updateRow(id, { lastSignInAt: new Date().toISOString() });
    return { ok: true, identity, ...await providerAccountFor(id, landed),
      authenticated, authentication: authenticated ? 'verified' : 'failed',
      blocked, challenge: verdict.state === 'challenge',
      pendingAction, trace, landedOn: publicUrl(landed?.url() ?? ''), requestId,
      ...(deviceTrust ? { rememberDevice: deviceTrust } : {}),
      ...(authenticated ? {} : await connectStop(id, landed, lastSurface, deadline)) };
  }

  async function signIn(id, command, { steps, requestId }) {
    const entry = await open(id);
    const timeoutMs = timeoutFor(command.timeoutMs);
    let page = await startConnectPage(id, entry, command, Date.now() + timeoutMs);
    const trace = [];
    for (const step of steps) {
      if (step.fill) {
        const origin = checkedOrigin(step.fill.expectedOrigin, 'fill.expectedOrigin');
        const target = await pageAtOrigin(entry, origin);
        if (target === null) fail('identity_origin_mismatch', 'no page of this sign-in is at the approved fill origin');
        await target.fill(step.fill.selector, step.fill.value, { timeout: Math.min(STEP_TIMEOUT_MS, timeoutMs) });
        trace.push('fill');
      } else if (step.click) {
        const refused = await fillGuard(id).before({ op: 'submit' });
        if (refused) return refused;
        const target = activePage(entry);
        if (target === null) fail('identity_page_closed', 'the sign-in page closed');
        await target.click(step.click.selector, { timeout: Math.min(STEP_TIMEOUT_MS, timeoutMs) });
        trace.push('click');
      } else if (step.wait !== undefined) {
        await delay(step.wait);
        trace.push('wait');
      } else if (step.holdFor !== undefined) {
        // Wait on the person (a phone approval): look every few seconds until
        // the page leaves its challenge, the page closes, or the hold ends.
        const until = Date.now() + step.holdFor;
        while (Date.now() < until) {
          await delay(Math.min(HOLD_POLL_MS, until - Date.now()));
          const current = activePage(entry);
          if (current === null) break;
          const text = await look(current).catch(() => null);
          if (text !== null && signInVerdict(text).state !== 'challenge') break;
        }
        trace.push('hold');
      }
    }
    const expected = checkedEvidence(command.expectedAuthenticated);
    const seen = await evidence(entry, expected);
    const authenticated = seen.authenticated;
    const landed = authenticated && pageIsOpen(seen.page) ? seen.page : activePage(entry);
    const text = landed === null ? '' : await look(landed).catch(() => '');
    const verdict = signInVerdict(text);
    const identity = recordVerdict(id, { verdict, origin: authenticated ? seen.origin : originOf(landed?.url() ?? ''),
      authenticated, checked: expected !== null });
    updateRow(id, { lastSignInAt: new Date().toISOString() });
    // No page text, selector, filled value or vault reference is answered.
    return { ok: true, identity: publicRow(id), ...await providerAccountFor(id, landed), trace, landedOn: publicUrl(landed?.url() ?? ''),
      // Authentication is a positive check or none: unasked, it is not false.
      authenticated: expected === null ? null : authenticated,
      authentication: expected === null ? 'not_checked' : authenticated ? 'verified' : 'failed',
      challenge: identity.state === 'challenge', blocked: identity.state === 'blocked',
      pendingAction: identity.pendingAction, ...(requestId === null ? {} : { requestId }),
      ...await humanStepFor(id, landed, text, authenticated) };
  }

  // A sign-in with a requestId runs once: a caller that lost the answer (its
  // socket timed out while the provider was still deciding) gets the same
  // outcome again instead of submitting its credentials a second time.
  async function login(command) {
    const id = registered(identityId(command.identityId));
    if (id === DEFAULT_IDENTITY || identities.get(id).accountId === null) {
      fail('identity_account_required', 'a sign-in needs an account identity');
    }
    const requestId = validateRequestId(command.requestId);
    const steps = command.steps ?? [];
    let { credential } = validateSteps(steps);
    noteSignInAccount(id, command.account);
    if (command.automatic === true) {
      if (steps.length) fail('identity_steps_invalid', 'automatic sign-in does not accept manual steps');
      if (!isPlainObject(command.credentials) || Object.keys(command.credentials).some(key => !['username', 'password'].includes(key))
        || Object.values(command.credentials).some(value => value !== null && (typeof value !== 'string' || value.length > 8192))
        || (command.account != null && (typeof command.account !== 'string' || command.account.length > 512))) {
        fail('identity_steps_invalid', 'automatic sign-in requires bounded saved credentials');
      }
      if (command.savedCredentialSite !== undefined && (brokerSite(command.savedCredentialSite) === null
        || brokerSite(command.savedCredentialSite) !== command.savedCredentialSite)) {
        fail('identity_steps_invalid', 'saved credential site must be canonical');
      }
      credential = true;
    }
    checkedEvidence(command.expectedAuthenticated);
    if (command.url !== undefined) checkedUrl(command.url);
    if (requestId !== null && requests.has(requestId)) {
      const earlier = requests.get(requestId);
      if (earlier.identityId !== id || earlier.challengeId) fail('identity_request_conflict', 'that requestId belongs to another account or operation');
      return earlier.promise;
    }
    if (credential && (loads.get(profileId(id))?.logins ?? 0) > 0) {
      fail('identity_login_in_progress', 'a sign-in for this account is still running; observe it, or retry with its requestId');
    }
    refuseWhileClosing();
    const promise = run(id, { login: true }, () => command.automatic === true
      ? automaticSignIn(id, command, requestId).finally(() => {
        for (const key of Object.keys(command.credentials)) command.credentials[key] = null;
      }) : signIn(id, command, { steps, requestId }));
    if (requestId !== null) {
      requests.set(requestId, { identityId: id, promise });
      promise.catch(() => {});
      while (requests.size > REQUEST_MEMORY) requests.delete(requests.keys().next().value);
    }
    return promise;
  }

  async function cookieView(command) {
    const id = registered(identityId(command.identityId));
    const entry = entries.get(profileId(id));
    if (entry === undefined) return { ok: true, identityId: id, running: false, cookies: [] };
    const cookies = await bounded(entry.context.cookies(), CLOSE_TIMEOUT_MS,
      () => new IdentityKernelError('identity_operation_failed', 'the browser did not list its cookies'));
    return { ok: true, identityId: id, running: true, cookies: maskedCookies(cookies) };
  }

  async function closeIdentity(command) {
    const id = registered(identityId(command.identityId));
    return run(id, { free: true }, async () => {
      refuseProfileLease(id);
      tabs.guard(entries.get(profileId(id)));
      // LIVEVIEW1112 fix 4 (A12): a person watching or in control loses the view first, with its reason, and what he
      // did by hand is saved while the browser is still there.
      await accountViews.end(id, 'session_ended');
      humanSteps.delete(id);
      const entry = entries.get(profileId(id));
      const closed = entry === undefined ? false : await closeEntry(entry);
      if (closed) updateRow(profileId(id), { lastShutdown: 'clean' });
      return { ok: true, identity: publicRow(id), closed };
    });
  }

  async function pinIdentity(command) {
    const id = registered(identityId(command.identityId));
    if (command.idle !== undefined && !['keep', 'default', null].includes(command.idle)) {
      fail('identity_idle_invalid', 'idle must be keep, default or null');
    }
    const root = profileId(id);
    return run(root, { free: true }, async () => {
      const pinned = command.idle === undefined || command.idle === 'keep';
      updateRow(root, pinned ? { idle: 'keep' } : { idle: undefined });
      const entry = entries.get(root);
      if (entry?.life) entry.life.setIdle(pinned ? null : undefined);
      return { ok: true, identity: publicRow(id), pinned };
    });
  }

  // Forget one account's browser session — explicitly, and only that one: its
  // profile, its checkpoint and its verdicts go; the vault is not touched. The
  // device stays (a known device signing in again) unless `device: true`.
  async function forget(command) {
    const id = registered(identityId(command.identityId));
    if (command.device !== undefined && typeof command.device !== 'boolean') {
      fail('identity_command_invalid', 'device must be a boolean when given');
    }
    return run(id, { free: true }, async () => {
      if (identities.get(id)?.profileIdentityId || [...identities.values()].some(row => row.profileIdentityId === id)) {
        fail('identity_shared_profile', 'this profile holds linked accounts; a shared-session reset must be explicitly coordinated');
      }
      refuseProfileLease(id);
      tabs.guard(entries.get(profileId(id)));
      await accountViews.end(id, 'session_ended'); // LIVEVIEW1112 fix 4 (A12): the view first
      humanSteps.delete(id);
      signInAccounts.delete(id);
      const entry = entries.get(profileId(id));
      // Deleting a native profile while its browser is still alive would let a
      // later launch create a second account state beside the first one. Keep
      // every file intact until the browser has actually closed.
      if (entry !== undefined) {
        const closed = await closeEntry(entry, { checkpoint: false });
        if (!closed) fail('identity_close_failed', 'the account browser did not close; its profile was preserved');
      }
      const files = filesFor(paths, profileId(id));
      clearDownloadFiles(path.join(files.directory, 'downloads'));
      rmSync(files.profileDir, { recursive: true, force: true });
      // PROVIDERKEEP1112 (the Advisor): a reset leaves a checkpoint that holds nothing (a tombstone), written durably or
      // the reset fails. A checkpoint file a silent delete left behind can never lay the old account's session into the
      // fresh profile.
      writePrivateFile(files.checkpointPath, checkpointText({ fingerprintHash: identities.get(id)?.fingerprintHash ?? 'reset' }, [], 'reset'));
      removeFile(files.shutdownPath);
      if (command.device === true) {
        for (const name of [files.devicePath, `${files.devicePath}.bak`]) removeFile(name);
      }
      for (const [requestId, earlier] of requests) if (earlier.identityId === id) requests.delete(requestId);
      const identity = updateRow(id, { state: 'registered', pendingAction: null, lastVerifiedAt: null,
        lastOrigin: null, lastSignInAt: null, lastShutdown: null,
        ...(command.device === true ? { fingerprintHash: null } : {}) });
      return { ok: true, identity, forgotten: true, deviceKept: command.device !== true };
    });
  }

  function status() {
    return { ok: true, schema: APC_IDENTITY_KERNEL_SCHEMA, online: true, kernelPid, startedAt, release,
      ...(options.ownScope ? { ownScope: options.ownScope } : {}),
      tunnel: tunnel === null ? null : { url: tunnel.url },
      identities: [...identities.keys()].map(publicRow) };
  }

  async function privateCapture(command) {
    const id = registered(identityId(command.identityId));
    const recipient = captureRecipient(command.recipient, command.binding, {
      identityId: id, origin: command.source?.origin, selector: command.source?.selector, mode: command.mode ?? 'field',
    });
    return run(id, {}, async () => {
      const entry = entries.get(profileId(id));
      const page = entry === undefined ? null : activePage(entry);
      if (page === null) fail('identity_page_absent', 'the selected account has no open page');
      let target;
      try {
        target = await pinPrivateBrokerTarget(page, command.source);
        recipient.validate();
        const value = await target.read({ mode: command.mode ?? 'field' });
        return { ok: true, sealed: sealCapture(value, recipient), secretExposed: false };
      } catch (error) {
        // Never serialize driver exceptions, page strings or private values.
        return { ok: false, ...privateCaptureRefusal(error) };
      } finally { await target?.dispose(); }
    });
  }

  // The first reply after a warning arose carries it, once (a reviewer 14:45Z: network location off).
  async function handle(command) {
    const reply = await handleOp(command);
    if (pendingWarning === null || !isPlainObject(reply)) return reply;
    const warning = pendingWarning;
    pendingWarning = null;
    return { ...reply, warnings: [...(Array.isArray(reply.warnings) ? reply.warnings : []), warning] };
  }

  async function handleOp(command) {
    await initialize();
    if (!isPlainObject(command) || typeof command.op !== 'string') fail('identity_command_invalid', 'command op is required');
    if (command.op !== 'status' && command.op !== 'shutdown') refuseWhileClosing();
    // LIVEVIEW1112 fix 4 (A2): while a person has asked for an account's page or has it, every operation that reads or
    // works that page is answered at once and touches nothing. The ones that never touch a page answer as before.
    if (!ACCOUNT_VIEW_FREE_OPS.has(command.op) && typeof command.identityId === 'string' && identities.has(command.identityId)) {
      const held = accountViews.refusalFor(command.identityId);
      if (held !== null) return held;
    }
    switch (command.op) {
      case 'status': return status();
      case 'register': return register(command);
      case 'connect': return connect(command);
      case 'navigate': return navigate(command);
      case 'read': return read(command);
      case 'observe': return observe(command);
      case 'currentAddress': return currentAddress(command);
      case 'frameOwners': return frameOwners(command);
      case 'tab': return tabOp(command);
      case 'page': return pageOp(command);
      case 'checkpoint': return checkpointOp(command);
      case 'taskRead': return taskRead(command);
      case 'privateCapture': return privateCapture(command);
      case 'privateSourceDiscover':
      case 'privateSourceRead':
      case 'privateSourceDispose':
        return accountBrokerSources.handle({ ...command, identityId: registered(identityId(command.identityId)) });
      case 'privateTargetPin':
      case 'privateAutofillPin':
      case 'privateTargetValidate':
      case 'privateTargetReview':
      case 'privateTargetReviewValidate':
      case 'privateTargetWrite':
      case 'privateTargetDispose':
        return accountBrokerTargets.handle({ ...command, identityId: registered(identityId(command.identityId)) });
      case 'privateConnectInspect': return privateConnectInspect(command);
      case 'privateConnectAdvance': return privateConnectAdvance(command);
      case 'privateConnectVerify': return privateConnectVerify(command);
      case 'login': return login(command);
      case 'connectAccount': return login({ ...command, automatic: true });
      case 'respondToChallenge': return respondToChallenge(command);
      case 'passkey':
        // Its refusals are fixed words (no page text): their codes may leave.
        return identityPasskeys.handle(registered(identityId(command.identityId)), command).catch(error => {
          if (typeof error?.code === 'string' && /^(?:broker_passkey|broker_review|identity)_[a-z_]+$/u.test(error.code)
            && !(error instanceof IdentityKernelError)) throw new IdentityKernelError(error.code, `${error.message}`.slice(0, 120));
          throw error;
        });
      case 'cookies': return cookieView(command);
      case 'acquireProfile': return acquireProfile(command);
      case 'releaseProfile': return releaseProfile(command);
      case 'close': return closeIdentity(command);
      case 'forget': return forget(command);
      case 'pin': return pinIdentity(command);
      case 'shutdown':
        if (pendingTabClaims) fail('identity_tabs_busy', 'an account tab is being claimed');
        for (const entry of entries.values()) tabs.guard(entry);
        return shutdown();
      default: fail('identity_command_invalid', 'unknown identity command');
    }
  }

  function shutdown() {
    if (checkpointTimer !== null) { clearInterval(checkpointTimer); checkpointTimer = null; }
    closing ??= (async () => {
      // The passkey environments first, bounded (D-526 review): a Marionette
      // that does not answer cannot hold the shutdown; the browsers close next.
      // LIVEVIEW1112 fix 4 (A12): every view ends first (its lease, its reason, its save), and the door closes.
      await accountViews.endAll('session_ended').catch(() => {});
      await Promise.resolve().then(() => viewDoor?.close()).catch(() => {});
      viewDoor = null;
      await identityPasskeys.dispose({ withinMs: IDENTITY_PASSKEY_DISPOSE_MS });
      await accountBrokerTargets.dispose();
      await Promise.allSettled([...identityFillGuards.values()].map(guard => guard.dispose()));
      connectPlans.clear();
      await accountBrokerSources.dispose();
      await Promise.all([...entries.values()].map(async entry => {
        if (await closeEntry(entry)) {
          identities.set(entry.id, storedRow({ ...identities.get(entry.id), lastShutdown: 'clean' }));
        }
      }));
      await saveRegistry();
      await Promise.resolve().then(() => tunnel?.close?.()).catch(() => {});
      tunnel = null;
      // Closing the listener stops admission; its callback would wait for the
      // socket this very answer travels on, so it is not awaited.
      try { server?.close(); } catch { /* already closed */ }
      if (server !== null) {
        removeFile(paths.socketPath);
        removeFile(paths.statusPath);
      }
      options.onShutdown?.();
      return { ok: true, closing: true };
    })();
    return closing;
  }

  async function serve() {
    await initialize();
    const socketDirectory = path.dirname(paths.socketPath);
    if (socketDirectory !== paths.stateRoot) {
      mkdirSync(socketDirectory, { recursive: true, mode: 0o700 });
      const directory = lstatSync(socketDirectory);
      if (!directory.isDirectory() || directory.isSymbolicLink()
        || (process.getuid && directory.uid !== process.getuid())) {
        fail('identity_socket_directory_invalid', 'identity socket directory must be owned by this user');
      }
      chmodSync(socketDirectory, 0o700);
    }
    // One daemon per state root: a live one keeps its socket.
    const live = await socketRequest(paths.socketPath, { op: 'status' }, 1_000).catch(() => null);
    if (live?.ok === true) fail('identity_kernel_running', `an identity kernel already serves ${paths.socketPath}`);
    removeFile(paths.socketPath);
    await ensureTunnel();
    startedAt = new Date().toISOString();
    server = createServer(socket => {
      socket.setEncoding('utf8');
      socket.on('error', () => { /* a client that vanishes is not a kernel fault */ });
      let buffer = '';
      socket.on('data', chunk => {
        buffer += chunk;
        if (buffer.length > 131_072) { socket.destroy(); return; }
        let index;
        while ((index = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, index);
          buffer = buffer.slice(index + 1);
          if (!line.trim()) continue;
          let command = null;
          try { command = JSON.parse(line); } catch { /* answered below */ }
          const correlation = isPlainObject(command) && command.id !== undefined ? { id: command.id } : {};
          Promise.resolve().then(() => (command === null ? fail('identity_command_invalid', 'command is not JSON')
            : handle(command)))
            .then(response => response, error => ({ ok: false, error: safeError(error) }))
            .then(response => {
              if (!socket.destroyed) socket.write(`${JSON.stringify({ ...response, ...correlation })}\n`);
            });
        }
      });
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(paths.socketPath, () => { server.off('error', reject); resolve(); });
    });
    chmodSync(paths.socketPath, 0o600);
    // LIVEVIEW1112 fix 4 (A10; ruling 191): the operator's door for account views, beside the kernel's socket and 0600
    // like it. It speaks start, stop and state, and the kernel's operation socket has no word for any of them.
    if (!viewLaneHosted()) {
      mkdirSync(viewsDirectory, { recursive: true, mode: 0o700 }); chmodSync(viewsDirectory, 0o700);
      viewDoor = await startViewEndpoint({ socketPath: viewSocketPathOf(paths.socketPath), accounts: true, handle: request => accountViews.handle(request) });
    }
    writeStateAtomic(paths.statusPath, `${JSON.stringify({ schema: APC_IDENTITY_KERNEL_SCHEMA,
      socketPath: paths.socketPath, kernelPid, startedAt }, null, 2)}\n`);
    return { socketPath: paths.socketPath, kernelPid };
  }

  return Object.freeze({ initialize, handle, serve, shutdown, status, paths,
    // LIVEVIEW1112 fix 4: the operator's view door, for a kernel that is not served on a socket (fixtures).
    view: request => accountViews.handle(request) });
}

// --- clients ---------------------------------------------------------------------------
function socketRequest(socketPath, command, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = connectSocket(socketPath);
    const finish = (settle, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      settle(value);
    };
    const timer = setTimeout(() => finish(reject,
      new IdentityKernelError('identity_socket_timeout', 'identity kernel did not respond')), timeoutMs);
    let buffer = '';
    socket.setEncoding('utf8');
    socket.once('connect', () => socket.write(`${JSON.stringify(command)}\n`));
    socket.on('data', chunk => {
      buffer += chunk;
      const lineEnd = buffer.indexOf('\n');
      if (lineEnd < 0) return;
      try { finish(resolve, JSON.parse(buffer.slice(0, lineEnd))); }
      catch { finish(reject, new IdentityKernelError('identity_socket_protocol_invalid', 'identity kernel returned invalid JSON')); }
    });
    socket.once('error', error => finish(reject, error));
  });
}

async function liveStatus(options = {}) {
  const response = await socketRequest(pathsFor(options).socketPath, { op: 'status' },
    Math.min(timeoutFor(options.timeoutMs), 5_000));
  if (response?.ok !== true) throw new IdentityKernelError('identity_kernel_unavailable', 'identity kernel is not serving');
  return response;
}

async function acquireStartLock(lockPath) {
  try {
    const descriptor = openSync(lockPath, 'wx', 0o600);
    writeSync(descriptor, `${process.pid}\n`);
    return descriptor;
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
    try {
      if (Date.now() - statSync(lockPath).mtimeMs > START_LOCK_STALE_MS) removeFile(lockPath);
    } catch { /* a contender owns the race */ }
    return null;
  }
}

// The daemon never needs the vault: a passphrase in the starter's environment
// stays out of its long-lived process.
const DAEMON_ENV_DENY = new Set(['APC_BROKER_PASSPHRASE', 'APC_BROKER_KEYFILE', 'APC_BROKER_VAULT']);

function spawnDaemon(paths) {
  try {
    if (statSync(paths.logPath).size > LOG_ROTATE_BYTES) renameSync(paths.logPath, `${paths.logPath}.1`);
  } catch { /* no log yet */ }
  const logDescriptor = openSync(paths.logPath, 'a', 0o600);
  try {
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !DAEMON_ENV_DENY.has(key)));
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', fileURLToPath(import.meta.url),
      '--serve'], { detached: true, stdio: ['ignore', logDescriptor, logDescriptor],
      // Its tunnel's host lookups run on Node's thread pool, four threads
      // unless the process starts with more: 64, unless set.
      env: { UV_THREADPOOL_SIZE: '64', ...env, APC_IDENTITY_STATE_ROOT: paths.stateRoot } });
    child.unref();
    return child.pid;
  } finally {
    closeSync(logDescriptor);
  }
}

// DAEMONSCOPE01419: a kernel that could not move into a systemd scope of its own on Linux (no user bus, busctl failed)
// lives in its starter's control group and stops when that scope or terminal ends: said plainly, so a caller knows its
// signed-in account browsers close with it.
export const KERNEL_NOT_OWN_SCOPE = 'The identity kernel runs inside the control group of the command that started it (no systemd user '
  + 'manager answered), so it stops when that command\'s scope or terminal ends; signed-in account browsers close with it.';
const withScopeNotice = live => (live?.ownScope && live.ownScope.scoped === false && ['no_user_bus', 'busctl_failed', 'not_moved'].includes(live.ownScope.reason)
  ? { live, notice: KERNEL_NOT_OWN_SCOPE } : { live });

// Start the daemon when none answers. The start lock is held until one does,
// so two starters never race two daemons onto one state root.
async function ensureIdentityKernel(options = {}) {
  const paths = pathsFor(options);
  privateDirectory(paths.stateRoot);
  const start = options.spawnDaemon ?? spawnDaemon;
  // KERNELRELEASE01419: a running kernel of another release is stopped cleanly (its own shutdown: browsers closed, the
  // registry saved) and the installed one started, unless an account is mid sign-in there (kept; the reply says so).
  const installed = options.installedRelease ?? { ...engineRelease(), root: engineInstallRoot() };
  try {
    const live = await liveStatus(options);
    const action = kernelReleaseAction({ live, installed });
    if (action === 'keep') return withScopeNotice(live);
    // A graphical link must never restart a live kernel or interrupt its account browsers.
    if (options.noRestart === true) return { restartRequired: true };
    if (action === 'finish_first') return { live, notice: OLDER_KERNEL_BUSY };
    await socketRequest(paths.socketPath, { op: 'shutdown' }, 30_000).catch(() => null);
    const goneBy = Date.now() + 10_000;
    for (;;) {
      try { await liveStatus({ ...options, timeoutMs: 1_000 }); } catch { break; }
      if (Date.now() >= goneBy) return { live, notice: 'The account browser\'s kernel runs an older release and did not stop when asked; it serves this call.' };
      await delay(100);
    }
  } catch { /* none answers: start or wait below */ }
  const deadlineAt = Date.now() + START_WAIT_MS;
  let lock = null;
  try {
    while (lock === null && Date.now() < deadlineAt) {
      lock = await acquireStartLock(paths.lockPath);
      if (lock !== null) break;
      try { return withScopeNotice(await liveStatus(options)); } catch { await delay(100); }
    }
    if (lock === null) fail('identity_kernel_unavailable', 'identity kernel did not start');
    try { return withScopeNotice(await liveStatus(options)); } catch { await start(paths); }
    while (Date.now() < deadlineAt) {
      try { return withScopeNotice(await liveStatus(options)); } catch { await delay(75); }
    }
    fail('identity_kernel_unavailable', 'identity kernel did not start');
  } finally {
    if (lock !== null) {
      try { closeSync(lock); } catch { /* closed */ }
      removeFile(paths.lockPath);
    }
  }
}

/**
 * Send one command to the identity kernel, starting it when none is running.
 * The daemon outlives the caller. timeoutMs bounds the wait for the answer;
 * a caller that times out on a sign-in retries with the same requestId.
 */
export async function identityKernelRequest(command, options = {}) {
  if (!isPlainObject(command)) fail('identity_command_invalid', 'command is required');
  // The account browsers are one shared process with a tunnel of its own, started by whoever asked first: a session held
  // to public addresses (APC_DESTINATIONS_PUBLIC_ONLY=1, public-stealth-interaction.mjs) never sends its work there.
  if (process.env.APC_DESTINATIONS_PUBLIC_ONLY === '1') {
    fail('identity_public_only', 'account browsers are not available in a session limited to public addresses');
  }
  const ensured = await ensureIdentityKernel(options);
  if (ensured?.restartRequired) fail('identity_kernel_unavailable', 'Registration needs the current kernel.');
  const reply = await socketRequest(pathsFor(options).socketPath, command, timeoutFor(options.timeoutMs));
  return ensured?.notice && isPlainObject(reply)
    ? { ...reply, warnings: [...(Array.isArray(reply.warnings) ? reply.warnings : []), ensured.notice] } : reply;
}

// A person closes an existing account page without starting a daemon.
export async function shutdownExistingIdentityKernel(options = {}) {
  const socket = pathsFor(options).socketPath;
  const stat = lstatSync(socket);
  if (!stat.isSocket() || (typeof process.getuid === 'function' && stat.uid !== process.getuid()))
    throw new Error('The account browser socket is not owned by this user.');
  return socketRequest(socket, { op: 'shutdown' }, 30_000);
}

export async function closeIdentityPage(identityId, options = {}) {
  return socketRequest(pathsFor(options).socketPath, { op: 'close', identityId }, timeoutFor(options.timeoutMs));
}

/**
 * Passive status for a panel: it never starts a daemon, launches a browser,
 * navigates, or writes a file (an unreadable registry is flagged as unavailable
 * and is left for the kernel to recover).
 */
export async function readIdentityKernelStatus(options = {}) {
  if (options.passive === true) {
    // Reserve time for the bounded registry fallback even if a socket hangs.
    const deadline = Date.now() + 300;
    const validDocument = document => {
      if (!isPlainObject(document) || !Array.isArray(document.identities)
        || (document.schema !== undefined && document.schema !== APC_IDENTITY_KERNEL_SCHEMA)) return false;
      const ids = new Set();
      for (const row of document.identities) {
        if (!isPlainObject(row) || typeof row.id !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(row.id)
          || ids.has(row.id)) return false;
        ids.add(row.id);
      }
      return true;
    };
    try {
      const response = await socketRequest(pathsFor(options).socketPath, { op: 'status' }, 150);
      if (response?.ok === true && response.unavailable !== true && validDocument(response)) return response;
    } catch { /* use the on-disk snapshot */ }
    const unavailable = () => Object.freeze({ schema: APC_IDENTITY_KERNEL_SCHEMA,
      online: false, kernelPid: null, unavailable: true, identities: [] });
    const read = async () => {
      let file;
      try {
        file = await openFile(pathsFor(options).registryPath, 'r');
        const stat = await file.stat();
        if (!stat.isFile() || stat.size > 1024 * 1024 || Date.now() >= deadline) return unavailable();
        // fs.promises handle reads keep the allocation capped even if a writer
        // grows the file after stat; never read an unbounded registry into memory.
        const buffer = Buffer.alloc(1024 * 1024 + 1);
        let length = 0;
        while (length < buffer.length) {
          if (Date.now() >= deadline) return unavailable();
          const { bytesRead } = await file.read(buffer, length, buffer.length - length, length);
          if (!bytesRead) break;
          length += bytesRead;
        }
        if (length > 1024 * 1024 || Date.now() >= deadline) return unavailable();
        const document = JSON.parse(buffer.subarray(0, length).toString('utf8'));
        if (!validDocument(document)) return unavailable();
        return Object.freeze({ schema: APC_IDENTITY_KERNEL_SCHEMA, online: false, kernelPid: null,
          identities: document.identities.map(({ humanStep, ...row }) => Object.freeze({ ...row, browser: 'stopped', kernelPid: null })) });
      } catch (error) {
        if (error?.code === 'ENOENT') return Object.freeze({ schema: APC_IDENTITY_KERNEL_SCHEMA, online: false, kernelPid: null, identities: [] });
        return unavailable();
      } finally { if (file) await file.close().catch(() => {}); }
    };
    let timer;
    try {
      return await Promise.race([read(), new Promise(resolve => { timer = setTimeout(() => resolve(unavailable()), Math.max(0, deadline - Date.now())); })]);
    } finally { clearTimeout(timer); }
  }
  try {
    return await liveStatus(options);
  } catch {
    let document = null, unavailable = false;
    try {
      document = JSON.parse(readFileSync(pathsFor(options).registryPath, 'utf8'));
      if (!isPlainObject(document) || !Array.isArray(document.identities)
        || (document.schema !== undefined && document.schema !== APC_IDENTITY_KERNEL_SCHEMA)) unavailable = true;
      else {
        const ids = new Set();
        for (const row of document.identities) {
          if (!isPlainObject(row) || typeof row.id !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(row.id)
            || ids.has(row.id)) { unavailable = true; break; }
          ids.add(row.id);
        }
      }
    } catch (error) { if (error?.code !== 'ENOENT') unavailable = true; }
    return Object.freeze({ schema: APC_IDENTITY_KERNEL_SCHEMA, online: false, kernelPid: null,
      ...(unavailable ? { unavailable: true } : {}),
      identities: (Array.isArray(document?.identities) ? document.identities : []).filter(isPlainObject)
        .map(row => Object.freeze({ ...row, browser: 'stopped', kernelPid: null })) });
  }
}

// --- the daemon ------------------------------------------------------------------------
if (process.argv[1] === fileURLToPath(import.meta.url) && process.argv.includes('--serve')) {
  // The daemon is its own owner: it detects the host and hands it to every
  // profile. APC_IDENTITY_LOOPBACK_FIXTURES=1 is for tests only (see
  // createIdentityKernel); it is never set in production.
  let exiting = false;
  // DAEMONSCOPE01419: first, out of the starter's control group (Linux with a systemd user manager; elsewhere nothing).
  const ownScope = enterOwnScope({ kind: 'identity-kernel', key: process.env.APC_IDENTITY_STATE_ROOT ?? '' });
  const kernel = createIdentityKernel({ hostProfile: detectHostProfile(), ownScope,
    loopbackFixtures: process.env.APC_IDENTITY_LOOPBACK_FIXTURES === '1',
    onShutdown: () => { exiting = true; setTimeout(() => process.exit(0), 100); } });
  const stop = code => {
    if (exiting) return;
    exiting = true;
    const hard = setTimeout(() => process.exit(code), 20_000);
    hard.unref?.();
    Promise.resolve(kernel.shutdown()).catch(() => {}).then(() => process.exit(code));
  };
  process.on('SIGTERM', () => stop(0));
  process.on('SIGINT', () => stop(0));
  process.on('SIGHUP', () => stop(0));
  process.on('uncaughtException', error => {
    process.stderr.write(`IDENTITY fatal: ${String(error?.stack ?? error).slice(0, 600)}\n`);
    stop(1);
  });
  try {
    await kernel.serve();
    process.stderr.write(`IDENTITY kernel ${process.pid} serving ${kernel.paths.socketPath}\n`);
  } catch (error) {
    process.stderr.write(`IDENTITY kernel did not start: ${String(error?.message ?? error).slice(0, 200)}\n`);
    process.exit(error?.code === 'identity_kernel_running' ? 0 : 1);
  }
}
