// Replay past a send the agent did itself (send-continuation.spec.md; owner's word, 17 Oct 2026). APC never performs
// a send. JSON in and out, no I/O; tests/vectors/send-continuation.vectors.json is the contract.

export const SEND_BARRIERS = 8;
export const SHAPE_VERSIONS = Object.freeze([5, 6]);
// The acts a send can be: the agent repeats them and their receipt confirms them. A barrier on any other op is terminal.
export const SEND_ACTS = Object.freeze(['submit', 'press', 'clickPhrase', 'dismiss', 'dismissConsent', 'fill', 'search', 'refine',
  'check', 'back', 'forward']);

const index = v => Number.isSafeInteger(v) && v >= 1;
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const word = v => typeof v === 'string' && /^[A-Za-z]{1,32}$/u.test(v);
const act = v => v === null || word(v);
const send = (kind, bound, op) => kind === 'consequential' && bound === true && SEND_ACTS.includes(op);
const flags = (v, keys) => object(v) && keys.every(key => typeof v[key] === 'boolean');

function records({ kind, bound, act: op, ordinal }) {
  if (typeof kind !== 'string' || typeof bound !== 'boolean' || !act(op) || !index(ordinal)) return { error: 'bad_input' };
  return { continues: send(kind, bound, op) && ordinal < SEND_BARRIERS };
}

function offers({ kind, bound, act: op, k, steps }) {
  if (typeof kind !== 'string' || typeof bound !== 'boolean' || !act(op) || !index(k) || !index(steps) || k > steps) return { error: 'bad_input' };
  return { continues: send(kind, bound, op) && k < steps };
}

const ordered = (ks, steps) => ks.every((k, i) => k <= steps && (i === 0 || k > ks[i - 1]));
function shape({ version, steps, barriers }) {
  if (!index(steps) || !Array.isArray(barriers) || barriers.some(b => !object(b) || !index(b.k) || typeof b.kind !== 'string'
    || typeof b.bound !== 'boolean' || !act(b.act))) return { error: 'bad_input' };
  if (!SHAPE_VERSIONS.includes(version)) return { ok: false, why: 'version' };
  if (!ordered(barriers.map(b => b.k), steps)) return { ok: false, why: 'indices' };
  if (version === 5) return barriers.length > 1 || (barriers.length === 1 && barriers[0].k !== steps)
    ? { ok: false, why: 'barrier_position' } : { ok: true };
  if (barriers.length > SEND_BARRIERS) return { ok: false, why: 'barrier_bound' };
  if (barriers.some(b => b.k < steps && !send(b.kind, b.bound, b.act))) return { ok: false, why: 'barrier_position' };
  return { ok: true };
}

function version({ steps, barriers }) {
  if (!index(steps) || !Array.isArray(barriers) || !barriers.every(index) || !ordered(barriers, steps)) return { error: 'bad_input' };
  return { version: barriers.some(k => k < steps) ? 6 : 5 };
}

const revision = v => object(v) && [v.kernelEpoch, v.documentGeneration].every(n => n === undefined || Number.isSafeInteger(n))
  && (v.navigationPending === undefined || typeof v.navigationPending === 'boolean')
  && (v.writes === undefined || v.writes === null || Number.isSafeInteger(v.writes));
const replaced = (from, to) => ['kernelEpoch', 'documentGeneration'].some(key => from?.[key] !== undefined && from[key] !== to?.[key]);
const ends = 'the procedure ends there; navigate to its start page to begin again';

function resume({ k, steps, handed, agent, page }) {
  if (!index(k) || !index(steps) || k > steps || !word(handed) || !(agent === null || object(agent)) || !object(page)
    || !revision(page.handback) || !revision(page.now) || !(page.before === null || revision(page.before))
    || !(page.after === null || revision(page.after))) return { error: 'bad_input' };
  const refuse = (saw, fix, final = true) => ({ ok: false, saw, final, fix });
  if (k === steps) return refuse('no_continuation', `step ${k} is yours to do (send, secret or your step); the procedure ends there`);
  if (agent === null) return refuse('no_step', `step ${k} is yours to do: issue the handed-back ${handed} yourself, exactly as given; `
    + `then replay with from ${k + 1} and lookFirst true continues from step ${k + 1}`, false);
  if (!['acting', 'done'].includes(agent.stage) || !word(agent.op) || typeof agent.same !== 'boolean' || !(agent.later === null || word(agent.later))
    || agent.stage === 'done' && (![true, false, 'unknown'].includes(agent.acted)
      || !flags(agent, ['ok', 'confirmed', 'opened', 'blocked', 'recovered']))) return { error: 'bad_input' };
  if (!agent.same) return refuse('different_act', agent.op === handed
    ? `your ${agent.op} was not step ${k}'s handed-back ${handed} (its words or values differ): ${ends}`
    : `you did ${agent.op}, not step ${k}'s handed-back ${handed}: ${ends}`);
  const unseen = refuse('page_unknown', `the page before your step ${k} was not observed: ${ends}`);
  if (page.before === null) return unseen;
  if (replaced(page.handback, page.before)) return refuse('page_replaced', `the page was replaced before your step ${k}: ${ends}`);
  if (page.handback.writes !== undefined && page.handback.writes !== null) {
    if (page.before.writes === undefined || page.before.writes === null) return unseen;
    if (page.before.writes !== page.handback.writes) return refuse('page_wrote', `the page wrote between the hand-back and your step ${k}: ${ends}`);
  }
  const mine = `your step ${k} (${handed})`;
  if (agent.stage === 'acting' || page.after === null) return refuse('outcome_unknown', `${mine} has no confirmed outcome: ${ends}`);
  if (agent.acted === 'unknown') return refuse('outcome_unknown', `${mine} may or may not have acted: ${ends}`);
  if (agent.acted !== true) return refuse('not_acted', `${mine} did not act: ${ends}`);
  if (!agent.ok || !agent.confirmed) return refuse('unconfirmed', `${mine} acted without a confirmed result: ${ends}`);
  if (agent.opened) return refuse('window', `${mine} opened another window: ${ends}`);
  if (agent.blocked) return refuse('wall', `a wall or block met ${mine}: ${ends}`);
  if (agent.recovered || page.before.kernelEpoch !== undefined && page.before.kernelEpoch !== page.after.kernelEpoch) {
    return refuse('page_replaced', `the page was replaced during your step ${k}: ${ends}`);
  }
  if (agent.later !== null) return refuse('later_act', `${agent.later} acted after your step ${k}: ${ends}`);
  if (page.after.kernelEpoch !== undefined && page.after.kernelEpoch !== page.now.kernelEpoch
    || page.after.navigationPending !== true && replaced(page.after, page.now)) return refuse('page_replaced', `the page was replaced after your step ${k}: ${ends}`);
  return { ok: true, from: k + 1, lookFirst: true };
}

const CONFIRMS = { submit: 'sent', press: 'pressed', clickPhrase: 'activated', dismiss: 'layerGone', dismissConsent: 'layerGone',
  fill: 'filled', search: 'searched', refine: 'held' };
function confirmed({ act: op, receipt }) {
  if (!word(op) || !flags(receipt, ['ok', 'sent', 'activated', 'pressed', 'layerGone', 'filled', 'searched', 'held'])
    || ![true, false, null].includes(receipt.checked) || ![true, false, null].includes(receipt.wanted)) return { error: 'bad_input' };
  if (!receipt.ok) return { confirmed: false };
  if (op === 'check') return { confirmed: receipt.checked !== null && (receipt.wanted === null || receipt.checked === receipt.wanted) };
  if (['navigate', 'back', 'forward'].includes(op)) return { confirmed: true };
  return { confirmed: Object.hasOwn(CONFIRMS, op) && receipt[CONFIRMS[op]] };
}

export function sendContinuation(input) {
  switch (input?.op) {
    case 'records': return records(input);
    case 'offers': return offers(input);
    case 'shape': return shape(input);
    case 'version': return version(input);
    case 'resume': return resume(input);
    case 'confirmed': return confirmed(input);
    case 'bounds': return { barriers: SEND_BARRIERS, versions: [...SHAPE_VERSIONS], acts: [...SEND_ACTS] };
    default: return { error: 'unknown_op' };
  }
}
