// Per-origin wall profiles — the capability-cache idea extended from
// "what to fill" to "how to get in". A wall profile records what a live
// encounter PROVED on ONE KERNEL: the challenge class observed, whether the
// wall cleared or stood on that kernel, which tool cleared it, and how long
// clearing took. Chrome standing and Firefox clearing are separate facts about
// the same origin, so records are keyed (origin, kernel) and never merged
// across kernels. Dispatchers warm-start from them, but live evidence always
// outranks the record — a profile advises, it never overrides what the
// surface shows now. Records are challenge CLASSES and tool ids, never site
// names or wall-vendor identities.
//
// What a record may teach is bounded, so one bad encounter cannot pin an
// origin: 'stood' counts only after two observations and only while recent,
// and a kernel's advice ages out.
import { createHash } from 'node:crypto';

export const WALL_PROFILE_SCHEMA = 'apc-origin-wall-profile.v2';
const LEGACY_SCHEMA = 'apc-origin-wall-profile.v1';

export class BrowserKernelWallProfileError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelWallProfileError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelWallProfileError(code, message);
}

const ORIGIN = /^https:\/\/[a-z0-9.-]+(?::[0-9]+)?$/u;
export const WALL_PROFILE_KERNELS = Object.freeze(['chrome', 'firefox']);
const KERNELS = new Set(WALL_PROFILE_KERNELS);
const CHALLENGE_CLASSES = new Set(['scored_challenge', 'interactive_challenge', 'captcha']);
const OUTCOMES = new Set(['cleared', 'stood']);

// How long a record is allowed to steer anything. Unvalidated constants,
// proposed in the plan's open questions: a stood record counts for 7 days and
// needs 2 observations; a kernel's advice counts for 7 days; a cleared record
// (which only ever grants the whole loop) counts for 30.
export const STOOD_MIN_OBSERVATIONS = 2;
export const STOOD_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1_000;
export const ADVICE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1_000;
export const CLEARED_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1_000;
// Time-to-clear samples kept per record (the most recent).
export const CLEAR_SAMPLES_KEPT = 16;

function boundedText(value, limit) {
  if (typeof value !== 'string') return null;
  const normalized = value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  return normalized.length === 0 ? null : normalized.slice(0, limit);
}

const clearSample = value => (Number.isSafeInteger(value) && value >= 0 && value <= 600_000 ? value : null);

/**
 * Build one wall-profile record from a live encounter on one kernel. Only
 * proven facts: the class observed, whether the wall cleared or stood on that
 * kernel, the tool that did the clearing, and how long it took (`clearMs`,
 * from the wall's arrival to the verdict). Opinions, guesses and vendor names
 * are refused at the boundary. `clearedByKernel` is accepted for the older
 * call shape and must agree with `kernel`.
 */
export function buildWallProfile({
  origin, kernel, challengeClass, outcome, clearedByKernel, clearedByTool, observedAtMs, clearMs,
}) {
  if (arguments.length !== 1) fail('wall_profile_input_invalid', 'one exact profile input is required');
  if (!ORIGIN.test(origin ?? '')) fail('wall_profile_origin_invalid', 'profile origin must be one canonical https origin');
  const recordKernel = kernel ?? clearedByKernel;
  if (!KERNELS.has(recordKernel)) fail('wall_profile_kernel_invalid', 'a profile names the kernel it is about');
  if (clearedByKernel !== undefined && clearedByKernel !== recordKernel) {
    fail('wall_profile_kernel_invalid', 'a record is about one kernel');
  }
  if (!CHALLENGE_CLASSES.has(challengeClass)) fail('wall_profile_class_invalid', 'profile requires a challenge class');
  if (!OUTCOMES.has(outcome)) fail('wall_profile_outcome_invalid', 'profile outcome must be cleared or stood');
  if (!Number.isSafeInteger(observedAtMs) || observedAtMs < 1) fail('wall_profile_time_invalid', 'profile requires an observation timestamp');
  if (outcome === 'cleared') {
    if (boundedText(clearedByTool, 64) === null) fail('wall_profile_tool_invalid', 'a cleared profile names its clearing tool');
  } else if (clearedByTool !== undefined || clearMs !== undefined) {
    fail('wall_profile_stood_invalid', 'a stood profile names no clearing tool or clear time');
  }
  const sample = clearMs === undefined ? null : clearSample(clearMs);
  if (clearMs !== undefined && sample === null) fail('wall_profile_time_invalid', 'a clear time is bounded milliseconds');
  return sealed({
    schema: WALL_PROFILE_SCHEMA,
    origin,
    kernel: recordKernel,
    challengeClass,
    outcome,
    ...(outcome === 'cleared' ? { clearedByKernel: recordKernel, clearedByTool: boundedText(clearedByTool, 64) } : {}),
    observedAtMs,
    observations: 1,
    consecutiveContradictions: 0,
    clearTimesMs: sample === null ? [] : [sample],
  });
}

function sealed(record) {
  const body = { ...record, clearTimesMs: Object.freeze([...record.clearTimesMs]) };
  return Object.freeze({ ...body, profileDigest: wallProfileDigest(body) });
}

// A cleared profile survives isolated contradictions: behavioral walls
// are volatile, and one walled minute must not erase a proven route (the
// next visit would pay the full cold chain again). N CONSECUTIVE
// contradictions flip the record — a real regression is still adopted
// promptly, while single-sample noise is absorbed.
const CONTRADICTION_THRESHOLD = 2;

/**
 * Merge a new observation into a stored profile of the SAME kernel. Same class
 * and outcome refresh the timestamp and count. A contradicting observation
 * increments the consecutive-contradiction counter — at the threshold it
 * replaces the record (live wins, promptly), below it the proven profile
 * stands and only the counter moves. Confirmations reset the counter. Clear
 * times accumulate across all of it, bounded.
 */
export function mergeWallProfile(previous, next) {
  if (previous === null || previous === undefined) return next;
  if (previous.kernel !== next.kernel || previous.origin !== next.origin) {
    fail('wall_profile_kernel_invalid', 'records of different origins or kernels are separate facts');
  }
  const clearTimesMs = [...(previous.clearTimesMs ?? []), ...(next.clearTimesMs ?? [])].slice(-CLEAR_SAMPLES_KEPT);
  const sameRoute = next.challengeClass === previous.challengeClass && next.outcome === previous.outcome;
  if (sameRoute) {
    return sealed({
      ...previous,
      observedAtMs: next.observedAtMs,
      observations: Math.min(1_000, previous.observations + 1),
      consecutiveContradictions: 0,
      clearTimesMs,
    });
  }
  // Discovery asymmetry: a stood record has no route to protect, so a newly
  // PROVEN clearing route is adopted on first sight — the next visit
  // warm-starts from it instead of re-paying discovery. Smoothing exists to
  // protect proven routes from noise, never to delay learning.
  if (previous.outcome === 'stood' && next.outcome === 'cleared') return sealed({ ...next, clearTimesMs });
  const prior = Number.isSafeInteger(previous.consecutiveContradictions)
    && previous.consecutiveContradictions >= 0 ? previous.consecutiveContradictions : 0;
  if (prior + 1 >= CONTRADICTION_THRESHOLD) return sealed({ ...next, clearTimesMs });
  return sealed({
    ...previous,
    consecutiveContradictions: prior + 1,
    observedAtMs: next.observedAtMs,
    clearTimesMs,
  });
}

/**
 * Validate a stored record on read. Shape, vocabulary and digest — a
 * hand-edited or corrupted profile refuses rather than advising. A record
 * written before records were keyed by kernel (v1) reads as the kernel that
 * wrote it: the one it names when cleared, the Chrome chain when it stood.
 */
export function readWallProfile(value) {
  if (!value || typeof value !== 'object') fail('wall_profile_read_invalid', 'a stored profile must be a record');
  if (value.schema === LEGACY_SCHEMA) return readLegacy(value);
  if (value.schema !== WALL_PROFILE_SCHEMA) fail('wall_profile_read_invalid', 'profile schema is invalid');
  const samples = Array.isArray(value.clearTimesMs) ? value.clearTimesMs : [];
  if (samples.length > CLEAR_SAMPLES_KEPT || samples.some(sample => clearSample(sample) === null)) {
    fail('wall_profile_read_invalid', 'clear times are invalid');
  }
  const rebuilt = buildWallProfile({
    origin: value.origin, kernel: value.kernel, challengeClass: value.challengeClass, outcome: value.outcome,
    ...(value.outcome === 'cleared' ? { clearedByTool: value.clearedByTool } : {}),
    observedAtMs: value.observedAtMs,
  });
  const record = {
    ...rebuilt,
    observations: Number.isSafeInteger(value.observations) && value.observations >= 1
      ? Math.min(1_000, value.observations) : 1,
    consecutiveContradictions: Number.isSafeInteger(value.consecutiveContradictions)
      && value.consecutiveContradictions >= 0 && value.consecutiveContradictions < CONTRADICTION_THRESHOLD
      ? value.consecutiveContradictions : 0,
    clearTimesMs: [...samples],
  };
  delete record.profileDigest;
  const sealedRecord = sealed(record);
  if (value.profileDigest !== sealedRecord.profileDigest) {
    fail('wall_profile_read_invalid', 'profile digest does not match its contents');
  }
  return sealedRecord;
}

function readLegacy(value) {
  const observations = Number.isSafeInteger(value.observations) && value.observations >= 1
    ? Math.min(1_000, value.observations) : 1;
  const digest = createHash('sha256').update(`APC-ORIGIN-WALL-PROFILE-V1\u0000${
    [value.schema, value.origin, value.challengeClass, value.outcome,
      value.clearedByKernel ?? 'none', value.clearedByTool ?? 'none',
      `${value.observedAtMs}`, `${observations}`].join('\u0000')
  }`).digest('hex');
  if (value.profileDigest !== digest) fail('wall_profile_read_invalid', 'profile digest does not match its contents');
  const rebuilt = buildWallProfile({
    origin: value.origin,
    kernel: value.outcome === 'cleared' ? value.clearedByKernel : 'chrome',
    challengeClass: value.challengeClass, outcome: value.outcome,
    ...(value.outcome === 'cleared' ? { clearedByTool: value.clearedByTool } : {}),
    observedAtMs: value.observedAtMs,
  });
  const record = { ...rebuilt, observations,
    consecutiveContradictions: Number.isSafeInteger(value.consecutiveContradictions)
      && value.consecutiveContradictions >= 0 && value.consecutiveContradictions < CONTRADICTION_THRESHOLD
      ? value.consecutiveContradictions : 0 };
  delete record.profileDigest;
  return sealed(record);
}

/**
 * What a record may teach right now: 'cleared', 'stood' or null (a first
 * visit), with the reason when it teaches nothing. One stood encounter is not
 * a pattern, and no record steers forever.
 */
export function wallHistoryFor(profile, nowMs) {
  if (profile === null || profile === undefined) return Object.freeze({ history: null, reason: 'no_record' });
  const age = nowMs - profile.observedAtMs;
  if (profile.outcome === 'stood') {
    if (profile.observations < STOOD_MIN_OBSERVATIONS) return Object.freeze({ history: null, reason: 'stood_once' });
    if (age > STOOD_MAX_AGE_MS) return Object.freeze({ history: null, reason: 'stood_aged_out' });
    return Object.freeze({ history: 'stood', reason: 'stood_repeatedly' });
  }
  if (age > CLEARED_MAX_AGE_MS) return Object.freeze({ history: null, reason: 'cleared_aged_out' });
  return Object.freeze({ history: 'cleared', reason: 'cleared_before' });
}

/**
 * The routing advice the per-kernel records give a gate on `taskKernel`.
 *   readThrough — for a READ-purpose gate only: the other kernel to read
 *     through first, when it cleared this origin recently and the task's own
 *     kernel has not. A task that must continue in its own browser never gives
 *     up its own window on this advice.
 *   recommendedKernel — for an owner that can route a whole flow: the kernel
 *     this origin accepts when the evidence says it rejects the task's own.
 */
export function kernelAdviceFor(records, { taskKernel, purpose, nowMs }) {
  const own = records?.[taskKernel] ?? null;
  const fresh = record => record !== null && record !== undefined && record.outcome === 'cleared'
    && nowMs - record.observedAtMs <= ADVICE_MAX_AGE_MS;
  const ownHistory = wallHistoryFor(own, nowMs).history;
  let other = null;
  for (const kernel of WALL_PROFILE_KERNELS) {
    if (kernel !== taskKernel && fresh(records?.[kernel] ?? null)) other = kernel;
  }
  const ownCleared = ownHistory === 'cleared';
  return Object.freeze({
    readThrough: purpose === 'read' && other !== null && !ownCleared ? other : null,
    recommendedKernel: other !== null && ownHistory === 'stood' ? other : null,
  });
}

/**
 * The older advice call: when an interactive wall previously cleared on the
 * firefox kernel, name it. Kept for callers of the one-record shape.
 */
export function preferredKernelFor(profile, challengeClass) {
  if (profile === null || profile === undefined) return null;
  if (profile.challengeClass !== challengeClass || profile.outcome !== 'cleared') return null;
  // Scored challenges clear on chrome in place; only interactive classes
  // justify a kernel preference.
  if (challengeClass !== 'interactive_challenge') return null;
  return profile.kernel === 'firefox' ? 'firefox' : null;
}

function wallProfileDigest(record) {
  return createHash('sha256').update(`APC-ORIGIN-WALL-PROFILE-V2\u0000${
    [record.schema, record.origin, record.kernel, record.challengeClass, record.outcome,
      record.clearedByTool ?? 'none', `${record.observedAtMs}`, `${record.observations ?? 1}`,
      `${record.consecutiveContradictions ?? 0}`, (record.clearTimesMs ?? []).join(',')].join('\u0000')
  }`).digest('hex');
}
