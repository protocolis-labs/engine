// The surface reader keeps this sidecar outside the delivered model.
export { freshnessFactsOf, freshnessFieldOf, retainFreshnessFacts } from './browser-kernel-surface-model.mjs';
import { freshnessFieldOf } from './browser-kernel-surface-model.mjs';

const outcomeSidecars = new WeakMap();
const flags = ['wrongValue', 'explicitExpiry', 'genericRejection', 'success'];
const id = value => typeof value === 'string' && /^[1-9][0-9]{0,15}$/u.test(value)
  && Number.isSafeInteger(Number(value));
export function freshnessSubmissionOf(raw) {
  try {
    const observation = raw?.observation, submission = raw?.submission;
    if (!observation || !submission || !Number.isSafeInteger(observation.fieldIndex)
      || observation.fieldIndex < 0 || observation.fieldIndex >= 400) return null;
    const observed = freshnessFieldOf({fields: new Array(observation.fieldIndex + 1), _freshness: observation}, observation.fieldIndex);
    if (!observed || submission.document !== observed.document || submission.control !== observation.control
      || !id(submission.form) || !id(submission.submitter)
      || !Number.isSafeInteger(submission.count) || submission.count < 0
      || !Number.isSafeInteger(submission.seen) || submission.seen < 0 || submission.seen > 2048
      || !submission.before || Object.keys(submission.before).length !== flags.length
      || flags.some(key => typeof submission.before[key] !== 'boolean')
      || Object.keys(submission).some(key => !['document','control','form','submitter','count','before','seen'].includes(key))) return null;
    return Object.freeze({observed, submission: Object.freeze({document: submission.document,
      control: submission.control, form: submission.form, submitter: submission.submitter,
      count: submission.count, seen: submission.seen, before: Object.freeze({...submission.before})})});
  } catch { return null; }
}
// The raw optional field is removed before shownLines can reach any other consumer.
export function retainFreshnessOutcome(target, raw) {
  try {
    if (!target || typeof target !== 'object' || !raw || typeof raw !== 'object'
      || raw.correlated !== true || Object.keys(raw).length !== flags.length + 1
      || flags.some(key => typeof raw[key] !== 'boolean')) return target;
    outcomeSidecars.set(target, Object.freeze({correlated:true,
      ...Object.fromEntries(flags.map(key => [key,raw[key]]))}));
  } catch { /* Optional evidence cannot change the original observation. */ }
  return target;
}
export const freshnessOutcomeOf = result => outcomeSidecars.get(result) ?? null;
// The closed answers of the read-only submission state; anything else is unknown.
const submissionStates = new Set(['not_submitted', 'waiting', 'answered', 'changed', 'unknown']);
export const freshnessSubmissionStateOf = raw => submissionStates.has(raw) ? raw : 'unknown';
// The answer read: a closed word, and with "answered" exactly the outcome sidecar's shape. Anything else is unknown.
export function freshnessAnswerOf(raw) {
  try {
    const word = submissionStates.has(raw?.state) ? raw.state : 'unknown';
    if (word !== 'answered') return Object.freeze({state: Object.keys(raw ?? {}).length === 1 ? word : 'unknown', outcome: null});
    const outcome = raw.outcome;
    if (Object.keys(raw).length !== 2 || !outcome || typeof outcome !== 'object' || outcome.correlated !== true
      || Object.keys(outcome).length !== flags.length + 1 || flags.some(key => typeof outcome[key] !== 'boolean')
      || flags.filter(key => outcome[key]).length !== 1) return Object.freeze({state: 'unknown', outcome: null});
    return Object.freeze({state: 'answered', outcome: Object.freeze({correlated: true,
      ...Object.fromEntries(flags.map(key => [key, outcome[key]]))})});
  } catch { return Object.freeze({state: 'unknown', outcome: null}); }
}
