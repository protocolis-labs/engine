// CHALLENGEGEN21: JSON-only rules. No clock, IO, site identity or text.
export const CHALLENGE_LESSONS_SCHEMA = 'apc-challenge-lessons.v1';
export const LESSON_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1_000;
export const LESSON_ENCOUNTERS_KEPT = 32;
const kernels = ['chrome', 'firefox'];
const classes = ['scored_challenge', 'interactive_challenge'];
const tools = ['challenge-patience', 'wall-dwell-reentry', 'root-first-rearrival',
  'widget-activation', 'sustained-gesture-hold', 'alternate-kernel'];
const validShape = shape => typeof shape === 'string'
  && /^challenge-v1:(scored_challenge|interactive_challenge):h[01]:w[01]:d[01]$/u.test(shape);
const validTime = value => Number.isSafeInteger(value) && value >= 0 && value <= 600_000;
const check = (condition, message) => { if (!condition) throw new Error(`challenge_lesson_invalid: ${message}`); };

// The classification and three structural facts already available at FIRST
// sight. Outcome-based reclassification must never move the learning key.
export function challengeShapeKey({ challengeClass, holdControlRegistered, widgetControlRegistered, demand } = {}) {
  if (!classes.includes(challengeClass)) return null;
  return `challenge-v1:${challengeClass}:h${holdControlRegistered === true ? 1 : 0}`
    + `:w${widgetControlRegistered === true ? 1 : 0}:d${demand === true ? 1 : 0}`;
}

function encounter(value) {
  check(value && ['cleared', 'stood'].includes(value.outcome), 'outcome');
  check(Number.isSafeInteger(value.observedAtMs) && value.observedAtMs > 0, 'timestamp');
  const cleared = value.outcome === 'cleared';
  check(cleared ? tools.includes(value.clearedByTool) : value.clearedByTool == null, 'clearing tool');
  check(cleared ? value.clearMs == null || validTime(value.clearMs) : value.clearMs == null, 'clear time');
  return { observedAtMs: value.observedAtMs, outcome: value.outcome,
    clearedByTool: cleared ? value.clearedByTool : null, clearMs: cleared ? value.clearMs ?? null : null };
}
const recent = (rows, nowMs) => rows.filter(row => row.observedAtMs <= nowMs
  && nowMs - row.observedAtMs <= LESSON_MAX_AGE_MS)
  .sort((a, b) => a.observedAtMs - b.observedAtMs).slice(-LESSON_ENCOUNTERS_KEPT);

// Rebuild every object from its allowlisted fields, including on reads. No
// caller-supplied metadata can be carried into a later write.
export function readChallengeLessons(value, { kernel, nowMs }) {
  check(kernels.includes(kernel) && Number.isSafeInteger(nowMs) && nowMs > 0, 'read context');
  if (value == null) return { schema: CHALLENGE_LESSONS_SCHEMA, kernel, lessons: [] };
  check(value.schema === CHALLENGE_LESSONS_SCHEMA && value.kernel === kernel, 'schema or kernel');
  check(Array.isArray(value.lessons) && value.lessons.length <= 16, 'shapes');
  const seen = new Set();
  const lessons = [];
  for (const lesson of value.lessons) {
    check(validShape(lesson?.shape) && !seen.has(lesson.shape), 'shape');
    seen.add(lesson.shape);
    check(Array.isArray(lesson.encounters) && lesson.encounters.length <= LESSON_ENCOUNTERS_KEPT, 'encounters');
    const encounters = recent(lesson.encounters.map(encounter), nowMs);
    if (encounters.length) lessons.push({ shape: lesson.shape, encounters });
  }
  return { schema: CHALLENGE_LESSONS_SCHEMA, kernel, lessons: lessons.sort((a, b) => a.shape < b.shape ? -1 : 1) };
}

export function mergeChallengeLesson(previous, { kernel, shape, ...fields }, nowMs) {
  check(validShape(shape), 'shape');
  const record = readChallengeLessons(previous, { kernel, nowMs });
  const next = encounter(fields);
  let lesson = record.lessons.find(row => row.shape === shape);
  if (!lesson) { lesson = { shape, encounters: [] }; record.lessons.push(lesson); }
  lesson.encounters = recent([...lesson.encounters, next], nowMs);
  return readChallengeLessons(record, { kernel, nowMs });
}

export function challengeLessonFor(records, { shape, taskKernel, purpose, nowMs }) {
  const rows = kernel => readChallengeLessons(records?.[kernel], { kernel, nowMs })
    .lessons.find(lesson => lesson.shape === shape)?.encounters ?? [];
  const own = rows(taskKernel);
  const otherKernel = kernels.find(kernel => kernel !== taskKernel);
  const other = rows(otherKernel);
  const stood = own.filter(row => row.outcome === 'stood').length;
  const advised = stood >= 2 && stood * 2 >= own.length
    && other.filter(row => row.outcome === 'cleared').length >= 2;
  return { clearTimesMs: own.filter(row => row.outcome === 'cleared' && row.clearMs !== null).map(row => row.clearMs),
    encounters: own.length, otherEncounters: other.length,
    readThrough: advised && purpose === 'read' ? otherKernel : null,
    recommendedKernel: advised ? otherKernel : null };
}

const samples = values => (Array.isArray(values) ? values : []).filter(validTime);
const sized = (values, factor, floor, ceiling) => {
  const sorted = [...values].sort((a, b) => a - b);
  return Math.min(ceiling, Math.max(floor, Math.round(sorted[Math.ceil(sorted.length * 0.95) - 1] * factor)));
};
export function firstVisitChallengeBudget({ machineClearTimesMs, calibration: c }) {
  const machine = samples(machineClearTimesMs);
  // Main's first visit is computed without consulting any shape history.
  const first = machine.length >= c.machineMinSamples ? {
    patienceWindowMs: sized(machine, c.factor, c.unknownFloorMs, c.unknownCeilingMs), dwellBudget: 2, source: 'machine_clear_times',
  } : { patienceWindowMs: c.coldWindowMs, dwellBudget: 2, source: 'cold_default' };
  return first;
}

export function lessonClearingTool(toolsRun) {
  return [...toolsRun].reverse().find(tool => tools.includes(tool) && tool !== 'alternate-kernel') ?? 'challenge-patience';
}

// Shared by own, collected and deferred evidence, for lessons AND site records.
// A positive clearance proves itself even under a cap. A failure must be a
// complete, uncapped encounter; an error/block/deadline is not that proof.
export function challengeEvidenceEligible({ outcome, suspended = false, passive = false,
  capped = false, complete = false, error = false, hardBlock = false, settledBy = null } = {}) {
  if (suspended || error || hardBlock) return false;
  if (outcome === 'cleared') return true;
  return outcome === 'stood' && !passive && !capped && complete && settledBy !== 'deadline';
}
