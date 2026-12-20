import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { projectTaskDoneReport } from './task-report.mjs';
import { taskDoneBenchmarkRecord } from './task-done-records.mjs';

/**
 * Offline policy for 3B's optional second attempt.
 *
 * Input is taskReport v1 augmented by the host with `answered` (boolean) and
 * `endReason` (string): the owner cannot observe the model's final answer or
 * the host's step/time cap. `values` are indexed observations only. The command reads one JSON
 * object from stdin and writes one JSON object to stdout:
 *
 *   node src/task-attempts.mjs needs    < task-report.json
 *   node src/task-attempts.mjs diagnose < task-report.json
 *   node src/task-attempts.mjs rate     < task-report.json
 *   node src/task-attempts.mjs select   < {"first":...,"second":...}
 *
 * `finalLook.complete` says the final read completed; `evidenceComplete` says
 * V1--V3 evidence (condition reads and proven-list refs) is available.  A
 * complete fresh value read can trigger a retry even while evidenceComplete is
 * false, but only evidenceComplete reports are eligible to claim a strong
 * final-page rating.
 */
export const TASK_ATTEMPTS_SCHEMA = 'apc-task-attempts.v1';

const list = value => Array.isArray(value) ? value : [];
const text = value => typeof value === 'string' ? value : '';
const affirmative = value => value === true;
const finalLook = report => report?.finalLook && typeof report.finalLook === 'object' ? report.finalLook : null;
const sameRevision = report => {
  const look = finalLook(report);
  return !!look && look.complete === true && typeof report?.revision === 'string' && report.revision.length > 0
    && look.revision === report.revision;
};
const freshValues = report => sameRevision(report) ? list(finalLook(report).values) : [];
const validConditions = look => Array.isArray(look?.conditions) && look.conditions.every(condition =>
  condition && /^c[1-9]\d*$/u.test(text(condition.id))
  && ['firm', 'advisory', 'proposed'].includes(condition.strength)
  && ['held', 'contradicted', 'set', 'open', 'n/a'].includes(condition.status))
  && new Set(look.conditions.map(condition => condition.id)).size === look.conditions.length;
const firmConditions = report => sameRevision(report) && finalLook(report).evidenceComplete === true && validConditions(finalLook(report))
  ? list(finalLook(report).conditions).filter(condition => condition?.strength === 'firm') : [];
const endedByLimit = reason => /(?:step[ _-]*(?:cap|limit)|time[ _-]*(?:cap|limit|out))/iu.test(text(reason));
const isBlocked = report => affirmative(report?.blocked) || /^blocked(?:$|\s*[:_-])/iu.test(text(report?.endReason).trim())
  || finalLook(report)?.wall?.walled === true || finalLook(report)?.wall?.hardBlock === true;

function known(value, allowed, fallback) {
  const normalized = text(value).toLowerCase().replace(/[_-]/gu, ' ').trim();
  return allowed.includes(normalized) ? normalized : fallback;
}

function diagnosisEnd(reason) {
  if (endedByLimit(reason)) return /time/iu.test(text(reason)) ? 'time limit' : 'step cap';
  return known(reason, ['stopped', 'ended', 'error', 'interrupted'], 'ended');
}

function utf8Limit(value, maximum = 600) {
  let result = '';
  for (const character of value) {
    if (Buffer.byteLength(result + character, 'utf8') > maximum) break;
    result += character;
  }
  return result;
}

/** True only for an authorized, evidence-based retry trigger. */
export function needsSecondAttempt(report = {}) {
  if (!report || typeof report !== 'object' || isBlocked(report) || affirmative(report.sent)
    || report.writeInputs?.delivered > 0 || report.writeInputs?.uncertain > 0) return false;
  if (report.answered !== true || endedByLimit(report.endReason) || report.verifiedOnFinalRevision !== true) return true;
  // An unavailable final read is unknown, not a new retry reason. Only
  // fresh evidence can establish the remaining value/condition triggers.
  if (!sameRevision(report)) return false;
  const values = freshValues(report);
  if (!values.length) return true;
  if (values.some(value => value?.found !== true || value?.shown !== true)) return true;
  return firmConditions(report).some(condition => condition?.status === 'contradicted');
}

/**
 * Creates a bounded, deterministic prompt supplement.  It uses no answer,
 * URL, judge output, condition wording, or hotspot target wording.
 */
export function diagnoseAttempt(report = {}) {
  const parts = [`Previous attempt: ${diagnosisEnd(report?.endReason)}.`];
  if (report?.answered !== true) parts.push('No answer was returned.');
  if (report?.verifiedOnFinalRevision !== true) parts.push('Final revision was not verified.');
  for (const condition of firmConditions(report)) {
    const kind = known(condition.kind, ['facet', 'toggle', 'range', 'sort', 'pick', 'date', 'location', 'count', 'show', 'act'], 'condition');
    const status = condition.status === 'held' ? 'held' : condition.status === 'contradicted' ? 'contradicted' : 'not held';
    const reason = known(condition.reasonCode, ['panels unopened', 'selected not applied', 'not found', 'not offered', 'ambiguous', 'wrong direction', 'dropped after apply', 'left site', 'form not sent', 'unproven unit'], '');
    parts.push(`${condition.id} ${kind}: ${status}${reason ? ` (${reason})` : ''}.`);
  }
  const values = freshValues(report);
  if (values.length) {
    const found = values.filter(value => value?.found === true).length;
    const shown = values.filter(value => value?.shown === true).length;
    if (found !== values.length) parts.push(`Values: ${values.length - found} of ${values.length} not found.`);
    if (shown !== values.length) parts.push(`Values: ${values.length - shown} of ${values.length} not shown.`);
  }
  for (const hotspot of list(report?.noEffectHotspots)) {
    const count = Number.isFinite(hotspot?.count) && hotspot.count > 0 ? Math.floor(hotspot.count) : 0;
    if (count >= 3) parts.push(`No-effect ${known(hotspot.op, ['refine', 'fill', 'check', 'finish', 'click', 'search', 'verify'], 'act')} (${count}).`);
  }
  return utf8Limit(parts.join(' '));
}

/** Rates only observations from the exact final revision, never ledger history. */
export function rateAttempt(report = {}) {
  const taskDoneReport=report?.taskDoneReport===undefined?null:projectTaskDoneReport(report.taskDoneReport);
  const look = finalLook(report);
  const exact = sameRevision(report);
  const verifiable = exact && look?.evidenceComplete === true && validConditions(look) && Array.isArray(look.values);
  const values = exact ? list(look.values) : [];
  const conditions = verifiable ? list(look.conditions).filter(condition => condition?.strength === 'firm') : [];
  const ids = (status) => [...new Set(conditions.filter(condition => condition.status === status)
    .map(condition => condition.id))].sort();
  const held = ids('held');
  const contradicted = ids('contradicted');
  const count = predicate => values.filter(predicate).length;
  const fraction = value => values.length ? value / values.length : 0;
  const found = count(value => value?.found === true);
  const shown = count(value => value?.shown === true);
  const proven = verifiable ? count(value => value?.inProvenList === true) : 0;
  const wordsGrounded = verifiable ? count(value => value?.wordsGrounded === true) : 0;
  return Object.freeze({
    schema: TASK_ATTEMPTS_SCHEMA,
    ...(taskDoneReport?{taskDone:taskDoneReport.lastDone?taskDoneBenchmarkRecord(taskDoneReport.lastDone):null}:{}),
    verifiable,
    answered: report?.answered === true && !isBlocked(report),
    held,
    contradicted,
    values: Object.freeze({ total: values.length, found, shown, proven, wordsGrounded,
      foundFraction: fraction(found), shownFraction: fraction(shown), provenFraction: fraction(proven), wordsGroundedFraction: fraction(wordsGrounded) }),
  });
}

const superset = (left, right) => right.every(value => left.includes(value));
const atLeast = (left, right) => left >= right;

function dominates(left, right) {
  const l = left.values, r = right.values;
  // An unverifiable candidate has unknown held/contradicted sets and cannot
  // replace a verifiable result. Against unknown proof, a candidate must
  // hold a condition without a firm contradiction before improving that
  // dimension, while preserving every independently observed value.
  if (!left.verifiable && right.verifiable) return false;
  const conditionsNoWorse = right.verifiable && left.verifiable
    ? superset(left.held, right.held) && superset(right.contradicted, left.contradicted)
    : left.verifiable && left.held.length > 0 && left.contradicted.length === 0;
  const noWorse = atLeast(Number(left.answered), Number(right.answered)) && conditionsNoWorse
    && atLeast(l.total, r.total)
    && atLeast(l.foundFraction, r.foundFraction) && atLeast(l.shownFraction, r.shownFraction)
    && atLeast(l.provenFraction, r.provenFraction) && atLeast(l.wordsGroundedFraction, r.wordsGroundedFraction);
  const conditionBetter = left.verifiable && (!right.verifiable || left.held.length > right.held.length || left.contradicted.length < right.contradicted.length);
  const better = left.answered > right.answered || conditionBetter
    || l.foundFraction > r.foundFraction || l.shownFraction > r.shownFraction
    || l.provenFraction > r.provenFraction || l.wordsGroundedFraction > r.wordsGroundedFraction;
  return noWorse && better;
}

/** Selects attempt 2 only when its final-page evidence strictly Pareto-dominates. */
export function selectAttempt(first = {}, second = {}) {
  const firstRating = rateAttempt(first);
  const secondRating = rateAttempt(second);
  const allValuesFoundAndShown = secondRating.values.total > 0
    && secondRating.values.found === secondRating.values.total && secondRating.values.shown === secondRating.values.total;
  const selected = secondRating.answered && allValuesFoundAndShown && dominates(secondRating, firstRating) ? 2 : 1;
  return Object.freeze({ schema: TASK_ATTEMPTS_SCHEMA, selected, first: firstRating, second: secondRating });
}

export function runTaskAttemptsCli(argv = process.argv.slice(2), input = '') {
  const command = argv[0];
  const parsed = JSON.parse(input);
  if (!['needs', 'diagnose', 'rate', 'select'].includes(command) || argv.length !== 1) {
    throw new Error('usage: task-attempts.mjs <needs|diagnose|rate|select> < task-report.json');
  }
  for (const report of command === 'select' ? [parsed?.first, parsed?.second] : [parsed]) {
    if (!report || typeof report.answered !== 'boolean' || typeof report.endReason !== 'string') {
      throw new TypeError('taskReport requires host fields: answered (boolean), endReason (string)');
    }
  }
  if (command === 'needs') return { needsSecondAttempt: needsSecondAttempt(parsed) };
  if (command === 'diagnose') return { diagnosis: diagnoseAttempt(parsed) };
  if (command === 'rate') return rateAttempt(parsed);
  if (command === 'select') return selectAttempt(parsed?.first, parsed?.second);
  throw new Error('usage: task-attempts.mjs <needs|diagnose|rate|select> < task-report.json');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    process.stdout.write(`${JSON.stringify(runTaskAttemptsCli(process.argv.slice(2), readFileSync(0, 'utf8')))}\n`);
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 64;
  }
}
