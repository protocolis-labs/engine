import { NEEDLE_SOURCES } from './failure-address.mjs';
import vocabulary from './failure-vocabulary.json' with {type:'json'};
export const FAILURE_CONTROL_OPS = Object.freeze(['hello','taskReport','ping','sessions','claim','release','close']);
const READ_OPS = ['describe','read','extract','find','scan','document','network','readData','responses','localStorage','frameworkState','embeddedState','ariaRegion','observe','waitFor','verify','help','status','journal','capability','artifacts','profile','text'];
const ACT_OPS = ['clickPhrase','fill','check','submit','press','search','refine','navigate','back','forward','hover','drag','upload','scroll','eval','dispatch','runFlow','advance','dismiss','dismissConsent','click'];
const NO_EVIDENCE = ['nothing','unreadable','none','unchanged','no_effect'];
const nameOf = op => Object.hasOwn(NEEDLE_SOURCES, op) || vocabulary.opAliases.includes(op) ? op : 'unknown';
const familyOf = op => op === 'click' ? 'clickPhrase' : op === 'text' ? 'read' : op;
const number = n => typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : 0;
const clone = state => state ? JSON.parse(JSON.stringify(state)) : { call:0, turn:0, step:0, tally:{rows:[],calls:0,turns:0,control:0} };
const argsDelta = (before = [], after = [], vocabulary = [], beforeDigests = {}, afterDigests = {}) => {
  const allowed = Array.isArray(vocabulary) ? vocabulary : [...(vocabulary.parameters ?? []),...(vocabulary.aliases ?? [])];
  const changed = [...new Set([...before,...after])].filter(k => !before.includes(k) || !after.includes(k) || Object.hasOwn(beforeDigests,k) && Object.hasOwn(afterDigests,k) && beforeDigests[k] !== afterDigests[k]);
  return { keys:changed.filter(k => allowed.includes(k)).sort(), other:changed.filter(k => !allowed.includes(k)).length };
};
const nextOf = (last, ev) => ({ op:nameOf(ev.op), sameOp:last.op === nameOf(ev.op), sameArgs:last.argsDigest === ev.argsDigest,
  sameTarget:!!last.targetDigest && last.targetDigest === ev.targetDigest,
  argsDelta:argsDelta(last.argsKeys, ev.argsKeys, ev.vocabulary, last.argDigests, ev.argDigests) });
function closeChain(state, ev, how, count) {
  const chain = state.chain, next = nextOf(chain.last, ev);
  return { kind:'close', of:chain.of, how, next, path:chain.path,
    cost:{ calls:chain.calls.length, turns:chain.turns.length, ops:chain.ops, engineMs:chain.engineMs,
      wallMs:Math.max(0, number(ev.invocationAt ?? number(ev.at) - number(ev.engineMs)) - chain.startAt), replyBytes:chain.replyBytes,
      help:chain.help, eval:chain.eval, retries:chain.retries }, recoveryNext:chain.recoveryNext ?? next };
}
function tally(state, ev, op, newCall, newTurn) {
  state.tally ??= {rows:[],calls:0,turns:0,control:0};
  const lane = ev.lane === 'account' ? 'account' : 'chrome';
  const tier = ['light','standard','strong','unknown'].includes(ev.tier) ? ev.tier : 'unknown';
  const site = typeof ev.site === 'string' ? ev.site : null;
  let row = state.tally.rows.find(r => r.op === op && r.lane === lane && r.tier === tier && r.site === site);
  if (!row) { row = {op,lane,tier,site,n:0,fail:0,quiet:0}; state.tally.rows.push(row); }
  row.n++; if (ev.ok === false) row.fail++; if (ev.cls?.quiet === true || ev.quiet === true) row.quiet++;
  if (newCall) state.tally.calls++; if (newTurn) state.tally.turns++;
}
/** JSON state and event in; immutable next state and derived/close bodies out.
 * The caller owns timestamps, argument/target digests, ids and final record ids.
 */
export function stepChain(previous, ev = {}) {
  const state = clone(previous), emit = [];
  if (ev.end === true) {
    if (state.chain) emit.push(closeChain(state, {at:ev.at,op:'unknown'}, 'abandoned', false));
    delete state.chain; return {state,emit};
  }
  const op = nameOf(ev.op);
  if (FAILURE_CONTROL_OPS.includes(op)) { state.tally.control++; return {state,emit}; }
  const at = number(ev.at), invocation = typeof ev.invocationId === 'string' && ev.invocationId ? ev.invocationId : null;
  const newCall = invocation === null || invocation !== state.invocation;
  const arrival = number(ev.invocationAt ?? at);
  const newTurn = newCall && (state.call === 0 || arrival - number(state.arrival) > 1000);
  if (newCall) { state.call++; state.step = 0; state.invocation = invocation; state.arrival = arrival; }
  else state.step++;
  if (newTurn) state.turn++;
  tally(state, ev, op, newCall, newTurn);
  const isAct = ACT_OPS.includes(op), isRead = READ_OPS.includes(op);
  const navPress = op === 'press' && /^(?:Arrow(?:Up|Down|Left|Right)|PageUp|PageDown|Home|End|Tab|Shift\+Tab)$/u.test(ev.key ?? ev.args?.key ?? '');
  const exempt = op === 'scroll' || navPress;
  const last = state.last;
  if (!exempt && last && last.ok === true && last.isAct && !last.exempt && last.noEvidence && last.docGen === ev.docGen
    && last.landed === 'none' && typeof ev.argsDigest === 'string' && last.argsDigest === ev.argsDigest && last.op === op) {
    emit.push({kind:'sequence',seq:{kind:'retry_after_ok',prevOp:last.op,prevOk:true,sameDoc:true,readsSinceAct:0},op,call:state.call,turn:state.turn,step:state.step});
  }
  if (isRead && typeof ev.argsDigest === 'string') {
    const digest = `${op}:${ev.argsDigest}`;
    if (state.read?.digest === digest && state.read.docGen === ev.docGen) state.read.n++;
    else state.read = {digest,docGen:ev.docGen,n:1,emitted:false};
    if (state.read.n === 3 && !state.read.emitted) {
      state.read.emitted = true;
      emit.push({kind:'sequence',seq:{kind:'look_loop',prevOp:last?.op ?? op,prevOk:last?.ok === true,sameDoc:true,readsSinceAct:state.read.n},op,call:state.call,turn:state.turn,step:state.step});
    }
  } else if (isAct || !isRead) delete state.read;
  const failure = !!ev.cls || ev.failure === true || ev.ok === false || emit.some(e => e.kind === 'sequence');
  const targetSame = state.chain && !!ev.targetDigest && state.chain.origin.targetDigest === ev.targetDigest;
  const origin = state.chain?.origin;
  const sameFamily = origin && familyOf(origin.op) === familyOf(op);
  const targetlessSameOp = origin && !origin.targetDigest && !ev.targetDigest && origin.op === op;
  const resolved = state.chain && ev.ok === true && sameFamily && (targetSame || targetlessSameOp) && !failure;
  const movedOn = state.chain && ev.ok === true && isAct && !resolved && !failure;
  if (state.chain && (movedOn || op === 'finish' && ev.ok === true)) {
    emit.push(closeChain(state, ev, op === 'finish' ? 'finished' : 'moved_on', false)); delete state.chain;
  }
  if (!state.chain && failure) state.chain = { of:[],startAt:at,origin:{op,targetDigest:ev.targetDigest},calls:[],turns:[],ops:0,engineMs:0,replyBytes:0,help:0,eval:0,retries:0,path:[],last:{op,argsDigest:ev.argsDigest,targetDigest:ev.targetDigest,argsKeys:ev.argsKeys ?? [],argDigests:ev.argDigests ?? {}} };
  if (state.chain) {
    const c = state.chain;
    if (typeof ev.id === 'string' && failure && !c.of.includes(ev.id)) c.of.push(ev.id);
    if (!c.calls.includes(state.call)) c.calls.push(state.call);
    if (!c.turns.includes(state.turn)) c.turns.push(state.turn);
    c.ops++; c.engineMs += number(ev.engineMs ?? ev.timing?.durationMs); c.replyBytes += number(ev.bytes);
    if (op === 'help') c.help++; if (op === 'eval') c.eval++;
    if (c.ops > 1 && c.last.op === op && c.last.argsDigest === ev.argsDigest) c.retries++;
    if (c.ops === 2) c.recoveryNext = nextOf(c.last, ev);
    c.path.push(`${op}${ev.ok === false ? '-' : '+'}`);
    const closeNext = nextOf(c.last,ev);
    c.last = {op,argsDigest:ev.argsDigest,targetDigest:ev.targetDigest,argsKeys:ev.argsKeys ?? [],argDigests:ev.argDigests ?? {}};
    if (resolved || c.calls.length >= 8 || at - c.startAt >= 600000) {
      const closed = closeChain(state, ev, resolved ? 'resolved' : 'capped', true); closed.next = closeNext; emit.push(closed); delete state.chain;
    }
  }
  state.last = {op,isAct,exempt,ok:ev.ok === true,argsDigest:ev.argsDigest,docGen:ev.docGen,
    noEvidence:NO_EVIDENCE.includes(ev.effect?.reading) || ev.unconfirmed === true, landed:ev.landed ?? 'none'};
  return {state,emit};
}
