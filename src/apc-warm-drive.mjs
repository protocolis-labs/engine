// Only the private owner selects and binds a route. The drive reserves ordinary
// gear steps and sends ordinal requests; operands never enter its transport.
import { validWarmDriveCandidate } from './apc-warm-drive-transport.mjs';
import { fullLookAvailable } from './pure/look-skip.mjs';

const stops = new Set(['write', 'offsite', 'access', 'timeout', 'session', 'coverage', 'changed',
  'uncertain', 'recorded_write', 'unproved', 'completed']);
const count = n => Number.isSafeInteger(n) && n >= 0;
const exact = (object, keys) => object && typeof object === 'object' && !Array.isArray(object)
  && Object.keys(object).length === keys.length && keys.every(key => Object.hasOwn(object, key));

// B3 rule set 3 (strict): `observed` is the owner's closed word for the one stop after an input that the visit goes on
// from: 'write' (the input did what its recording did, and then another site received a write or was asked for a
// document: the input is confirmed, the recording retired). Every other difference after an input is unresolved and
// ends the drive.
const OBSERVED = { write: 'A write to another site was observed after an input it sent; the route stopped there.',
  // rule set 4 (prototype): the input landed exactly as recorded, and the page it landed on then wrote something its recording did not.
  landing_write: 'The page it landed on wrote something its recording did not; the route stopped there.',
  // (attack 4, finding 1) the landing wrote only to the places its recording names: tolerated, and still told. The one word
  // that can ride on any stop.
  recorded_write: 'Until the route ended, the page it landed on wrote only to addresses it wrote to when it was recorded; what it sent there was not compared, and what it wrote later was not watched.' };
function readOutcome(value, run, planLength, dispatch) {
  const { steps, possibleInputs, acknowledged, acknowledgedInputs } = dispatch;
  // (freeze finding 1) a receipt that carries the key carries one of the closed words; `observed: null` is not a receipt.
  const told = !!value && Object.hasOwn(value, 'observed'), observed = told ? value.observed : null;
  if (!(exact(value, ['run', 'matched', 'inputs', 'confirmed', 'stop', 'duringStep', 'unresolved'])
      || exact(value, ['run', 'matched', 'inputs', 'confirmed', 'stop', 'duringStep', 'unresolved', 'observed']))
      || told && (typeof observed !== 'string' || !Object.hasOwn(OBSERVED, observed) || value.inputs < 1 || observed !== 'recorded_write' && value.stop !== 'changed')
      || value.run !== run || !stops.has(value.stop) || typeof value.unresolved !== 'boolean' || typeof value.duringStep !== 'boolean'
      || !count(value.matched) || value.matched < acknowledged || value.matched > steps || !count(value.inputs) || value.inputs > Math.min(4, possibleInputs)
      || !count(value.confirmed) || value.confirmed < acknowledgedInputs || value.confirmed > Math.min(value.inputs, value.matched)
      || value.stop === 'completed' && value.matched !== planLength
      || !value.unresolved && (value.inputs !== value.confirmed || value.stop === 'uncertain')) return null;
  const { run: _run, ...receipt } = value;
  return { ...receipt, observed };
}

export function wholeWarmLook(result) {
  return !!result && result.exit === 0 && !result.revoked && !result.driveStopped && result.replies?.length === 2
    && fullLookAvailable({ replies: result.replies, requireIdentity: true }).fresh === true;
}

// Rule set 10: what a find the route sent itself returned (the owner's projection of its reply: the words sought, whether
// and how often they were found, the lines). Kept apart from the receipt; the drive hands it over only after a route that
// sent an input, inside the quote of the start page.
const FOUND_KEYS = new Set(['op', 'text', 'ok', 'found', 'matches', 'complete', 'hits', 'omitted', 'hidden', 'hiddenTruncated', 'scope', 'under', 'count']);
const validFound = value => !!value && typeof value === 'object' && !Array.isArray(value) && value.op === 'find' && value.ok === true
  && typeof value.text === 'string' && Object.keys(value).every(key => FOUND_KEYS.has(key));

export function createWarmDrive({ task, deadlineAtMs = Infinity, clock = Date.now } = {}) {
  let spent = false, handback = null;
  const found = [];
  async function consider(candidate, { send, reserveStep }) {
    if (spent || !validWarmDriveCandidate(candidate) || typeof task !== 'string' || !task
        || typeof send !== 'function' || typeof reserveStep !== 'function') return null;
    spent = true;
    // B3 (prototype): the offer is taken within 5 s of its selection; the admitted run then has 30 s (real pages load in
    // seconds), inside the drive's own deadline.
    const start = clock(), offerEnd = Math.min(candidate.selectedAtMs + 5000, deadlineAtMs);
    if (candidate.selectedAtMs > start || start >= offerEnd) return { refused: true };
    let end = offerEnd;
    async function one(kind, command) {
      // A read-only close can settle after the selection window, within the original drive deadline.
      const until = kind === 'handback' ? Math.min(deadlineAtMs, clock() + 2000) : end;
      const timeoutMs = until - clock();
      if (timeoutMs <= 0) return null;
      let timer;
      try {
        const timeout = new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs); });
        const result = await Promise.race([send([command], { warmRouteKind: kind, timeoutMs }), timeout]);
        return clock() < until && result?.exit === 0 && !result.driveStopped && !result.revoked && result.replies?.length === 1
          ? result.replies[0] : null;
      } catch { return null; }
      finally { clearTimeout(timer); }
    }

    const admitted = await one('admit', { op: 'warmRoute', id: candidate.id, nonce: candidate.nonce, deadlineAtMs: end });
    if (admitted?.ok === false && admitted.acted === false) return { refused: true };
    end = Math.min(clock() + 30_000, deadlineAtMs);
    let receipt = null, missingInputReply = false;
    if (admitted?.ok === true && typeof admitted.run === 'string' && admitted.run.length > 0 && admitted.run.length <= 128) {
      const run = admitted.run;
      const plan = admitted.steps;
      const valid = Array.isArray(plan) && plan.length > 0 && plan.length <= 32 && plan.some(step => step?.input === true)
        && plan.every((step, i) => exact(step, ['k', 'input']) && step.k === i + 1 && typeof step.input === 'boolean');
      const dispatch = { steps: 0, possibleInputs: 0, acknowledged: 0, acknowledgedInputs: 0 };
      if (valid) for (const { k, input } of plan) {
        if (clock() >= end || !reserveStep()) break;
        dispatch.steps++;
        if (input) dispatch.possibleInputs++;
        const reply = await one('step', { op: 'warmRoute', run, k });
        if (reply?.ok !== true) {
          const refusal = reply?.acted === false && ['warm_route_stopped', 'warm_route_unavailable'].includes(reply.code);
          missingInputReply = input && !refusal;
          break;
        }
        dispatch.acknowledged++;
        if (input) dispatch.acknowledgedInputs++;
        else if (validFound(reply.found) && found.length < 4) found.push(reply.found);
      }
      const reply = await one('handback', { op: 'warmRoute', run, handback: true,
        ...(missingInputReply ? { unresolved: true } : {}) });
      if (valid && reply?.ok === true) receipt = readOutcome(reply.receipt, run, plan.length, dispatch);
    }
    const unresolved = missingInputReply || receipt?.unresolved !== false;
    const line = unresolved ? 'Recorded route outcome could not be verified.'
      : `Recorded route matched ${receipt.matched} step${receipt.matched === 1 ? '' : 's'}.`
        + (receipt.observed ? ` ${OBSERVED[receipt.observed]}` : '');
    handback = { line, receipt, unresolved };
    return handback;
  }
  return { consider, spent: () => spent, handback: () => handback, found: () => found.map(reply => structuredClone(reply)), withinDeadline: () => clock() < deadlineAtMs };
}

export function warmRouteFields(drive, value = drive?.handback()) {
  return value ? { warmRoute: value } : {};
}
