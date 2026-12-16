// Owner-only, one receipt per operation. Nothing here binds the operation to a task goal.
import { ACT_RECORD_OPS, actCheckHolds, actOutcome, actPairing, actRefusedBeforeInput, actSettledLanding } from './act-record.mjs';
import { FAILURE_READING } from './failure-facts.mjs';

const acts = new Set([...ACT_RECORD_OPS, 'refine', 'navigate']);
const gesture = op => op === 'clickPhrase' || op === 'drag';
const isBoolean = value => typeof value === 'boolean';
const count = value => Number.isSafeInteger(value) && value >= 0;
const delivered = witness => isBoolean(witness) ? witness : witness?.inputDelivered;

function confirmation(reply) {
  const confirm = reply.confirm;
  if (!confirm || typeof confirm !== 'object') return null;
  if (confirm.met === false) return 'not_observed';
  if (confirm.met === true && reply.confirmed === true && reply.ok === true && !reply.refused && !reply.unconfirmed) return 'confirmed';
  return 'unknown';
}

/** The owner may pass a boolean input counter witness or {inputDelivered, refusedBeforeInput, askedChecked, landedAsAsked}.
 * Only a known pre-execution exit may supply refusedBeforeInput. An absent or zero counter alone proves no refusal.
 */
export function journalActFlags(op, reply, inputWitness) {
  if (!acts.has(op)) return null;
  reply ??= {};
  const out = {};
  const bool = key => { if (isBoolean(reply[key])) out[key] = reply[key]; };
  if (op === 'clickPhrase') {
    bool('activated');
    bool('changed');
    bool('unconfirmed');
    if (FAILURE_READING.includes(reply.effect?.reading)) out.effectReading = reply.effect.reading;
  }
  if (op === 'press') bool('pressed');
  if (op === 'submit') {
    bool('sent');
    if (reply.navigating === true || reply.loading === true) bool('activated');
  }
  if (op === 'press' || op === 'submit') {
    bool('navigating');
    bool('loading');
  }
  if (op === 'drag') {
    bool('dragged');
    bool('dropped');
    bool('moved');
    bool('reached');
    const evidence = reply.grid?.evidence;
    if (evidence === 'settled' || evidence === 'partial' || evidence === 'evidence_lost') out.evidence = evidence;
    const identity = reply.grid?.identity;
    if (identity === 'replaced' || identity === 'retained' || identity === 'ambiguous') out.identity = identity;
    if (count(reply.matched)) out.matched = reply.matched;
    if (count(reply.targets)) out.toMatched = reply.targets;
    if (reply.unconfirmed === 'evidence_lost') out.unconfirmed = 'evidence_lost';
    else bool('unconfirmed');
  }
  if (gesture(op) && (isBoolean(reply.delivered) || reply.code === 'no_change' || reply.code === 'change_unread')) {
    bool('delivered');
    if (isBoolean(reply.changed) || reply.changed === null) out.changed = reply.changed;
    if (reply.code === 'no_change' || reply.code === 'change_unread') out.code = reply.code;
  }
  const input = delivered(inputWitness);
  if (isBoolean(input)) out.inputDelivered = input;
  if (op === 'check') {
    if (reply.checked === null) out.checked = null;
    else bool('checked');
    if (isBoolean(inputWitness?.askedChecked)) out.askedChecked = inputWitness.askedChecked;
    if (input === false && actCheckHolds(reply, inputWitness) && !reply.refused && !reply.unconfirmed
      && reply.acted !== true && reply.acted !== 'unknown' && !reply.activated && !reply.via && !reply.confirmedBy) out.alreadySet = true;
  }
  if (op === 'refine' && Array.isArray(reply.criteria) && actOutcome(op, reply, inputWitness) === 'state') {
    // A group may have been opened just to read its standing choices. Only
    // the criterion's own value-setting or commit evidence can establish a change.
    let alreadySet = true;
    for (const criterion of reply.criteria) {
      const applied = criterion?.status === 'applied' || criterion?.status === 'inside';
      const committed = Array.isArray(criterion?.by) && (criterion.by.includes('commit') || criterion.by.includes('submit'));
      const tookSteps = count(criterion?.steps) && criterion.steps > 0;
      if (applied && (criterion.reapplied === true || committed || (criterion.already !== true && tookSteps))) {
        alreadySet = false;
        break;
      }
      if (criterion?.already !== true && !(criterion?.status === 'already_applied' && criterion.already === undefined)) {
        alreadySet = undefined;
      }
    }
    if (isBoolean(alreadySet)) out.alreadySet = alreadySet;
  }
  if (op === 'fill') bool('filled');
  if (op === 'navigate' && actSettledLanding(reply) && isBoolean(inputWitness?.landedAsAsked)) out.landedAsAsked = inputWitness.landedAsAsked;
  if (actRefusedBeforeInput(op, reply, inputWitness)) out.refusedBeforeInput = true;
  const settlement = confirmation(reply);
  if (settlement !== null) {
    out.confirmation = settlement;
    if (isBoolean(reply.confirm.heldBefore)) out.heldBefore = reply.confirm.heldBefore;
  }
  return Object.keys(out).length ? out : null;
}

// Use the same predicate pairing as the learning writer, including a learned read that left the reply unchanged.
export function journalActOutcome(op, reply, witness, command) {
  const learned = reply?.[Symbol.for('apc.learnedConfirm')];
  const pairing = command?.confirm !== undefined || learned?.learned === 'bound'
    ? actPairing(command, reply, { learned }) : null;
  return actOutcome(op, reply, witness, pairing);
}

// Use the two URLs already held by navigate, before either can be scrubbed for display.
// An unresolved relative address has no reliable origin at this point.
export function journalNavigationMatch(asked, landed) {
  if (typeof asked !== 'string' || typeof landed !== 'string') return undefined;
  try {
    const from = new URL(asked), to = new URL(landed);
    if (!['http:', 'https:'].includes(from.protocol) || !['http:', 'https:'].includes(to.protocol)) return undefined;
    return from.href === to.href;
  } catch { return undefined; }
}
