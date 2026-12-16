// BREAKDOWN36 stage runner: carries the agent's plan through the stage's own sender. Imported only when the switch
// (APC_AGENT_BREAKDOWN) applies to the stage; nothing here runs on the off path. The decisions are in pure/breakdown.mjs.
//
// One plan is one tool command for the agent loop, so run() answers with exactly one reply and one text. Inside, the
// pieces' commands go out as ONE batch through the client's own loop: its rules stay the only authority on what runs
// after a page change, and on stopping the acts after a failure. The engine sends each command exactly as the agent
// wrote it, once. It never re-sends a piece, never changes its words and never chooses a control; a piece that does
// not hold stops the plan and goes back to the agent with the ledger and a look (review 1: the repair was removed).
// No verify of any kind is sent: a plain verify changes how a later finish is answered (owner.mjs lastTaskVerify).
import { BREAKDOWN_LIMITS, planNote, REFUSAL_WORDS, isPlanCommand, excludedCommand, viewThen, validatePlan, planConditions,
  gradePiece, effectOf, commandRecord, commandWitness, checkRecord, planText, splitPlanRuns, gearsPlanText, gearBackToken, gearBackHandUp, gearUnavailable, writerCommandWhy,
  complexSource, clickCapped, readWriterPlan, planUpRefusal, PLAN_NOTE_UP,
  keptPlan, keptMark, keptWitness, keptOpen, keptLine, markLowerGear } from './pure/breakdown.mjs'; // PLANUP36

export { markLowerGear }; // C22: the drive takes the lower gears' marker with this stage's import (no per-batch import)
const READS = new Set(['describe', 'read', 'find', 'scan', 'extract']);
const RESUME_OPS = new Set(['search', 'refine', 'scroll', 'find', 'extract', 'read', 'describe', 'scan', 'waitFor']);
const originOf = address => { try { const url = new URL(address); return ['http:', 'https:'].includes(url.protocol) ? url.origin : null; } catch { return null; } };
// Gears must return the same terminal codes the ordinary stepper hands to the agent loop. Routing revocation is
// also marked revoked because the existing loop recognizes owner_revoked/document_changed, not that routing token.
const gearsEnd = value => {
  const terminals = ['owner_revoked', 'routing_revoked', 'document_changed'];
  const reason = stopped(value) ?? [value?.code, value?.back, value?.why, value?.reply?.code,
    ...(Array.isArray(value?.replies) ? value.replies.map(reply => reply?.code) : [])].find(code => terminals.includes(code));
  if (!reason) return null;
  const own = value?.reply?.code ?? value?.replies?.find(reply => terminals.includes(reply?.code))?.code ?? reason;
  return { reason, ...(value?.revoked === true || reason === 'routing_revoked' ? { revoked: true } : {}),
    code: value?.code ?? reason, replies: [{ ok: false, code: own }] };
};
const urlOf = reply => [reply?.url, reply?.model?.url, reply?.view?.model?.url, reply?.page?.url].find(value => typeof value === 'string') ?? null;
const stopped = result => result?.revoked === true || result?.code === 'owner_revoked' ? 'owner_revoked'
  : result?.code === 'document_changed' ? 'document_changed'
    : (Array.isArray(result?.replies) ? result.replies : []).map(reply => reply?.code).find(code => code === 'owner_revoked' || code === 'document_changed') ?? null;
// A view named beside a command (`then`) is a read of the page after it. Only the last piece keeps its view: the
// plan's own answer shows the page where it stopped, and a view between pieces costs a page read each.
const withoutView = command => { if (!viewThen(command?.then)) return command; const { then, ...rest } = command; return rest; };

// createBreakdownStage({mode, sendBatch, expand, prepare, readOnly, remainingMs, clock})
//   sendBatch(commands) -> the stage's aligned result {replies, texts} (or its revoked / document_changed result)
//   expand, prepare: the client's expandThen and prepareAgentCommand
//   readOnly(op): the engine's read-only test (a plan made only of reads has not acted)
//   remainingMs(): what is left of the stage's wall time, read before a second send
//   known: what the drive knows of the task's shape before the first call (the kit's knownTaskShape, computed once by the
//          drive and handed to the reasoning router too); handback: the drive's reason for this hand-back (CONVERGE36)
export function createBreakdownStage({ mode, sendBatch, expand, prepare, readOnly = () => false, remainingMs = () => Infinity, clock = Date.now, shadow = null, gears = null, answer = null, known = null, handback = null } = {}) {
  const totals = { mode, plans: 0, refused: {}, pieces: 0, done: 0, stops: {}, sends: 0, ms: 0, checks: { declared: 0, dropped: 0 }, detail: [] };
  // The pieces graded done, in order across the stage's plans: what a finish check may take as the run's own acts.
  const carried = [];
  let byHandSaw = false; // C22: a not-ok refine met in gear 2's plan (reset with each run)
  // Only the gears arm retains private plan continuation. Neither goals nor commands enter its closed receipt.
  let spine = null;
  if (mode === 'stepper-gears') { totals.resumes = 0; totals.repairsUnreached = 0; totals.spineDropped = 'none'; }
  const dropSpine = reason => { if (spine) { spine = null; totals.spineDropped = reason; } };
  const modelTurn = () => {
    if (mode !== 'stepper-gears' || !spine) return;
    // The third response may still repair the stopped piece. A third read/failed repair expires below; a response
    // without a tool call expires on entry to the fourth model turn instead.
    if (++spine.turns > 3) dropSpine('expired');
  };
  const count = (bag, key) => { bag[key] = (bag[key] ?? 0) + 1; };
  // CONVERGE36: the one gate (the kit's complexSource), asked ONCE, here, with what is known before the first call. null:
  // the gate is closed for this stage, to its end: gear 2 plans first, the model may still send a plan by itself (read as
  // before), and the stage sends and records what the base does. Else what opened it: the task is KNOWN complex (declared,
  // or gear 1's confident multi). The big model is then this stage's planner from its first call: every plan it
  // sends is read by the writer's own reader before anything runs, and the open-pieces line below is shown. A run that
  // proves a task complex later changes reasoning only: this stage is never told and never changes its reader, its path
  // or a message during a run. At a hand-back made by the click cap the gate's behaviours stay off altogether: the plan
  // is skipped there whoever would write it. The record says it (`up`) only on a stage where the gate is open.
  const capped = clickCapped({ reason: handback });
  const planUp = mode === 'stepper-gears' && !capped ? complexSource({ known }) : null;
  if (planUp !== null) totals.up = { why: planUp, plans: 0, refused: {} };
  // PLANUP36 part 1 (information): the plan in force, kept to the end of the stage whoever wrote it and whatever happens
  // to the kept tail (the spine above is only what the stage may still carry by itself). A piece leaves the open list by
  // the run's own record alone: the stage graded it done, or the model's own same command held (keptWitness), or the
  // model answered the stopped piece with acts that all held. No page, address or condition is read for it.
  // Behind the gate only: while pieces are open and no tail waits, each reply to the model's own batch ends with one line naming them
  // (keptNoted): no call and no message is added. The record says it (`kept`) only on a stage where the line was shown.
  let kept = null, keptShown = 0;
  const keptNoted = result => {
    const line = kept && planUp !== null ? keptLine(keptOpen(kept)) : '';
    if (!line || !Array.isArray(result?.texts) || !result.texts.length || result.texts.some(text => typeof text !== 'string')) return result;
    // The same result object, its last text longer: a new object would read as an engine continuation (NEWTABAGENT36).
    result.texts[result.texts.length - 1] += `${line}\n`; keptShown++;
    return result;
  };

  // options.by: 'writer' when the CLI has matched the batch to gear 2's own plan (PLANUP36); anything else is the model's.
  async function run(commands, options) {
    if (mode === 'stepper-gears') return runGears(commands, null, options?.by === 'writer' ? 'writer' : 'model');
    const started = clock();
    const expanded = expand(commands);
    // A plan refused whole sent nothing: it did not act (`acted: false`), and it does not use the stage's plan budget.
    const refuse = why => {
      count(totals.refused, why);
      return { acted: false, replies: expanded.map(() => ({ ok: false, code: 'plan_refused', why })),
        texts: expanded.map((_, index) => index === 0 ? `${REFUSAL_WORDS[why]}\n` : '[refused: command not run]\n') };
    };
    if (expanded.length !== 1 || !isPlanCommand(expanded[0])) return refuse('plan_alone');
    if (totals.plans >= BREAKDOWN_LIMITS.plans) return refuse('plan_budget');
    const checked = validatePlan(expanded[0]);
    if (!checked.ok) return refuse(checked.why);
    const pieces = checked.pieces.map((piece, index) => index === checked.pieces.length - 1 ? piece : { ...piece, do: withoutView(piece.do) });
    // What the client will run is checked again after its own expansion: each piece must still be exactly one command,
    // and that command must not be one of the excluded ops, however it was spelled.
    let groups;
    try { groups = pieces.map(piece => expand([piece.do])); } catch { return refuse('do_invalid'); }
    if (groups.some(group => group.length !== 1)) return refuse('then_not_view');
    const sent = groups.map(group => group[0]);
    if (sent.some(excludedCommand)) return refuse('do_op');
    if (sent.some(command => prepare(command).error)) return refuse('do_invalid');

    totals.plans++; totals.pieces += pieces.length;
    const conditions = planConditions(pieces);
    totals.checks.declared += conditions.length; totals.checks.dropped += checked.droppedChecks;
    const acted = sent.some(command => !readOnly(command.op));
    const results = pieces.map(() => ({ status: 'not_run', why: 'not_run', texts: [] }));
    const facts = pieces.map(piece => ({ do: commandRecord(piece.do), status: 'not_run',
      ...(piece.check ? { check: { ...checkRecord(piece.check), status: 'open', why: 'unread' } } : {}) }));
    let sends = 0, pageNow = '', lastUrl = null, stopWhy = null, anyOk = false, recorded = false, look = null;
    const finishRecord = why => {
      const done = results.filter(result => result.status === 'done').length;
      totals.done += done; totals.ms += Math.max(0, clock() - started);
      if (why) count(totals.stops, why);
      if (totals.detail.length < BREAKDOWN_LIMITS.plans) totals.detail.push({ pieces: facts, over: checked.over, done,
        stoppedAt: why ? results.findIndex(result => result.status !== 'done') + 1 || null : null, why: why ?? null, sends,
        ...(look ? { look } : {}), ms: Math.max(0, clock() - started) });
      recorded = true;
      return done;
    };
    const ended = (result, end) => { finishRecord(end); return { acted, ...(result?.revoked === true ? { revoked: true } : {}), code: end, replies: [{ ok: false, code: end }] }; };

    try {
      const lastIsRead = READS.has(sent.at(-1).op);
      const batch = [...sent, ...(lastIsRead ? [] : [{ op: 'describe' }])];
      sends++; totals.sends++;
      const result = await sendBatch(batch);
      const end = stopped(result);
      if (end) return ended(result, end);
      const replies = Array.isArray(result?.replies) ? result.replies : [], texts = Array.isArray(result?.texts) ? result.texts : [];
      if (replies.length !== batch.length) throw Object.assign(new Error('agent_reply_shape'), { code: 'agent_reply_shape' });
      if (replies.some(reply => reply?.ok === true)) anyOk = true;
      let failedAt = -1;
      pieces.forEach((piece, index) => {
        const reply = replies[index], ran = reply !== null && reply !== undefined, text = typeof texts[index] === 'string' ? texts[index] : '';
        if (failedAt >= 0) {
          // After the first piece that did not hold, nothing is a done piece. What the client still ran (a read after a
          // failure; an act after a refine that answered ok but did not hold) is shown as that, never as "not run".
          results[index] = ran ? { status: 'late', texts: [text] } : { status: 'not_run', why: 'not_run', texts: [] };
          facts[index].status = results[index].status;
          return;
        }
        const grade = gradePiece({ commands: [sent[index]], replies: [reply] });
        const url = urlOf(reply);
        const landed = Boolean(reply && (reply._landed || reply.landed)) || (url !== null && lastUrl !== null && url !== lastUrl);
        if (url !== null) lastUrl = url;
        results[index] = { ...grade, texts: ran ? [text] : [] };
        const effect = effectOf(reply);
        Object.assign(facts[index], { status: grade.status, ...(grade.why ? { why: grade.why } : {}), landed, ...(effect ? { effect } : {}) });
        if (grade.status === 'done') carried.push({ do: commandWitness(sent[index]), landed, ...(effect ? { effect } : {}) });
        else failedAt = index;
      });
      if (!lastIsRead && replies[pieces.length]) { pageNow = texts[pieces.length] ?? ''; look = 'batch'; }
      if (failedAt >= 0) {
        stopWhy = results[failedAt].why ?? 'not_ok';
        // The page at the stop: the look in the same batch, or a read of the plan's own that still ran (shown under its
        // piece). Else one more send, a lone describe (the client ended the batch at a step that waits for a look),
        // and only while the stage's wall time is not spent.
        if (results.some(piece => piece.status === 'late')) look ??= 'late';
        if (!look) {
          if (remainingMs() > 0) {
            sends++; totals.sends++;
            const again = await sendBatch([{ op: 'describe' }]);
            const end2 = stopped(again);
            if (end2) return ended(again, end2);
            const reply = Array.isArray(again?.replies) ? again.replies[0] : null;
            if (reply?.ok === true) anyOk = true;
            if (reply) { pageNow = (Array.isArray(again?.texts) ? again.texts[0] : '') ?? ''; lastUrl = urlOf(reply) ?? lastUrl; look = 'extra'; }
          } else look = 'wall';
        }
        if (mode === 'stepper-shadow' && shadow) await shadow.observe({ plan: totals.plans, piece: failedAt + 1,
          command: sent[failedAt], goal: pieces[failedAt].goal, why: stopWhy, commands: batch, replies });
      }
    } catch (error) {
      // A throw (transport, a misaligned reply) is the loop's to end; the record still says which plan it was in.
      if (!recorded) finishRecord('error');
      throw error;
    }

    const done = finishRecord(stopWhy);
    const stoppedAt = results.findIndex(result => result.status !== 'done');
    const text = planText({ pieces, results, over: checked.over, pageNow, conditions });
    // ok as the loop reads a plain batch: something of it ran and held (a piece, or the look after a stop). A plan
    // whose first piece failed still showed the page, and a batch that did so today is not a no-progress turn.
    return { acted, ...(lastUrl ? { url: lastUrl } : {}),
      replies: [{ ok: anyOk, plan: { pieces: pieces.length, done, stoppedAt: stoppedAt < 0 ? null : stoppedAt + 1, why: stopWhy, sends },
        ...(lastUrl ? { url: lastUrl } : {}) }],
      texts: [text] };
  }

  // Both unseen declared continuations use this one gate: a model repair and a gear-1 act have the same
  // authority. The full post-act LOOK must be usable before any closed-form prefix or its first bound ACT runs.
  async function guardedDeclaredRun(pieces, commands, look) {
    const [{ fullLookAvailable, documentIdentityOf }, { stateOf }, { isSignInPage }] = await Promise.all([
      import('./pure/look-skip.mjs'), import('./pure/fast-surface.mjs'), import('./pure/breakdown-answer.mjs')]);
    if (fullLookAvailable({ replies: look?.replies, requireIdentity: true }).fresh !== true)
      return { commands: [], blockedAt: 0, why: 'look_unavailable' };
    const state = stateOf({ replies: look.replies }), identity = documentIdentityOf(look.replies[0]);
    if (Array.isArray(state.dialogs) && state.dialogs.length)
      return { commands: [], blockedAt: 0, why: 'dialog' };
    if (isSignInPage(state)) return { commands: [], blockedAt: 0, why: 'sign_in' };
    // Check the original raw pieces, before stripping a trailing view or binding the allowed command.
    const blockedAt = pieces.findIndex(piece => !RESUME_OPS.has(piece.do?.op) || writerCommandWhy(piece.do) !== null);
    const permitted = commands.slice(0, blockedAt < 0 ? commands.length : blockedAt);
    const firstAct = permitted.findIndex(command => !readOnly(command.op));
    if (firstAct >= 0) permitted[firstAct] = { ...permitted[firstAct], documentIdentity: { ...identity } };
    return { commands: permitted, blockedAt, why: blockedAt < 0 ? null : 'tail_act' };
  }

  // Only the gears arm splits a plan. A held but unreached goal stops immediately; only a tested model repair
  // can continue its retained tail. Declared runs before any gear-1 act keep the ordinary client's batch rules.
  async function runGears(commands, resumed = null, by = 'model') {
    if (!resumed) dropSpine('replan');
    const offset = resumed?.offset ?? 0;
    const started = clock(), expanded = expand(commands);
    const refuse = (why, words = REFUSAL_WORDS[why]) => {
      count(totals.refused, why);
      return { acted: false, replies: expanded.map(() => ({ ok: false, code: 'plan_refused', why })),
        texts: expanded.map((_, i) => i === 0 ? `${words}\n` : '[refused: command not run]\n') };
    };
    if (expanded.length !== 1 || !isPlanCommand(expanded[0])) return refuse('plan_alone');
    if (!resumed && totals.plans >= BREAKDOWN_LIMITS.plans) return refuse('plan_budget');
    // PLANUP36: on a stage whose planner is the big model, its plan goes through the writer's own reader first (the same
    // closed ops and keys, value shapes, commit words, 2 to 6 pieces, exactly {op, pieces}; a worded click becomes a goal
    // alone and its phrase is dropped). Refused: nothing runs and it is told why in closed words. Accepted: the reader's
    // copy is what the stage validates and runs, exactly as it runs gear 2's.
    const planBy = resumed ? resumed.by ?? 'model' : by, strict = !resumed && planUp !== null && planBy !== 'writer';
    let plan = expanded[0];
    if (strict) {
      let read;
      try { read = readWriterPlan(JSON.stringify(plan), { expand, prepare, mode }); } catch { read = { ok: false, why: 'not_json' }; }
      if (!read.ok) { count(totals.up.refused, read.why); return refuse(read.why, planUpRefusal(read.why)); }
      plan = read.command;
    }
    const checked = resumed ? { ok: true, pieces: resumed.pieces, over: 0, droppedChecks: 0 } : validatePlan(plan, { mode });
    if (!checked.ok) return refuse(checked.why);
    const pieces = checked.pieces.map((p, i) => p.do && i < checked.pieces.length - 1 ? { ...p, do: withoutView(p.do) } : p);
    const sent = [];
    try {
      for (const piece of pieces) {
        if (!piece.do) { sent.push(null); continue; }
        const group = expand([piece.do]);
        if (group.length !== 1) return refuse('then_not_view');
        if (excludedCommand(group[0])) return refuse('do_op');
        if (prepare(group[0]).error) return refuse('do_invalid');
        sent.push(group[0]);
      }
    } catch { return refuse('do_invalid'); }
    if (!resumed) { totals.plans++; totals.pieces += pieces.length; }
    if (strict) totals.up.plans++;
    if (!resumed) kept = keptPlan(checked.pieces, planBy); // PLANUP36 part 1: this plan is now the plan in force
    const conditions = planConditions(pieces);
    if (!resumed) { totals.checks.declared += conditions.length; totals.checks.dropped += checked.droppedChecks; }
    const results = pieces.map(() => ({ status: 'not_run', why: 'not_run', texts: [] }));
    // This arm's record is closed data. Commands and goals remain private for the ledger/finish witness only.
    const facts = pieces.map((p, index) => ({ ...(resumed ? { piece: offset + index + 1 } : {}), carriedBy: p.do ? 'stepper' : 'gear1', status: 'not_run',
      ...(p.do ? { do: { op: p.do.op } } : { confidence: 0, confidenceAlone: 0, agree: false, stepClass: 'other', held: false, reached: null, confidenceReached: 0 }),
      ...(p.check ? { check: { kind: p.check.kind, status: 'open', why: 'unread' } } : {}) }));
    let sends = resumed?.lookSends ?? 0, pageNow = resumed?.pageNow ?? '', lastUrl = resumed?.url ?? null, stopWhy = null, anyOk = false, acted = false, planAsked = resumed?.planAsked ?? 0, recorded = false;
    let terminal = null, guarded = Boolean(resumed), guardedLook = resumed?.look ?? null;
    const finishRecord = why => {
      const done = results.filter(r => r.status === 'done').length;
      totals.done += done; totals.ms += Math.max(0, clock() - started);
      if (why) count(totals.stops, why);
      if (totals.detail.length < BREAKDOWN_LIMITS.plans + 3) totals.detail.push({ pieces: facts, over: checked.over, done,
        ...(resumed ? { resume: true, fromPiece: offset + 1, fixed: resumed.fixed } : {}), ...(strict ? { up: true } : {}),
        stoppedAt: why ? offset + results.findIndex(r => r.status !== 'done') + 1 || null : null,
        why: why ?? null, sends, ms: Math.max(0, clock() - started) });
      recorded = true; return done;
    };
    const noteReply = reply => {
      anyOk ||= reply?.ok === true;
      const url = urlOf(reply); if (url !== null) lastUrl = url;
    };
    try {
      const runs = splitPlanRuns(pieces);
      for (const run of runs) {
        if (run.carriedBy === 'stepper' && !(remainingMs() > 0)) { stopWhy = 'wall'; results[run.from] = { status: 'failed', why: stopWhy, texts: [] }; Object.assign(facts[run.from], { status: 'failed', why: stopWhy }); break; }
        if (run.carriedBy === 'gear1') {
          const i = run.from;
          const result = gears ? await gears.carry({ goal: pieces[i].goal, planAsked })
            : gearUnavailable();
          planAsked += result.asked ? 1 : 0;
          sends += result.sends ?? 0; totals.sends += result.sends ?? 0;
          acted ||= result.acted === true;
          if (typeof result.pageNow === 'string' && result.pageNow) pageNow = result.pageNow;
          noteReply(result.reply);
          for (const reply of result.look?.replies ?? []) noteReply(reply);
          results[i] = { ...result, carriedBy: 'gear1' };
          terminal = gearsEnd(result);
          if (result.status === 'done' && result.held === true && result.acted === true) guarded = true;
          if (guarded && !terminal) guardedLook = result.look ?? null;
          Object.assign(facts[i], { status: result.status, confidence: result.confidence,
            ...(typeof result.confidenceAlone === 'number' ? { confidenceAlone: result.confidenceAlone } : {}),
            ...(typeof result.agree === 'boolean' ? { agree: result.agree } : {}), stepClass: result.stepClass, held: result.held === true,
            reached: typeof result.reached === 'boolean' ? result.reached : null,
            confidenceReached: typeof result.confidenceReached === 'number' ? result.confidenceReached : 0,
            ...(typeof result.chosenOp === 'string' ? { chosenOp: result.chosenOp } : {}),
            ...(typeof result.chosenOpAlone === 'string' ? { chosenOpAlone: result.chosenOpAlone } : {}),
            ...(typeof result.wouldStep === 'string' ? { wouldStep: result.wouldStep } : {}),
            ...(typeof result.ambiguity === 'string' ? { ambiguity: result.ambiguity } : {}),
            ...(result.back ? { back: result.back, handUp: gearBackHandUp(result.back) } : {}) }); // HANDUP0104: recorded only
          if (terminal) { stopWhy = terminal.reason; break; }
          if (result.status === 'done' && result.command) {
            carried.push({ do: commandWitness(result.command), landed: result.landed === true, ...(result.effect ? { effect: result.effect } : {}) });
          } else { stopWhy = gearBackToken(result.back ?? result.why, { reply: true }); break; }
          if (result.reached === false) {
            stopWhy = 'goal_not_reached';
            results[i].status = 'advanced'; results[i].why = stopWhy;
            Object.assign(facts[i], { status: 'advanced', why: stopWhy });
            break;
          }
          continue;
        }
        let commands = sent.slice(run.from, run.from + run.pieces.length), cut = null;
        const stopDeclared = () => {
          stopWhy = cut.why;
          const at = run.from + cut.blockedAt;
          results[at] = { status: 'not_run', why: stopWhy, texts: [] };
          Object.assign(facts[at], { status: 'not_run', why: stopWhy });
          if (stopWhy === 'tail_act') totals.spineDropped = 'tail_act';
        };
        if (guarded) {
          cut = await guardedDeclaredRun(checked.pieces.slice(run.from, run.from + run.pieces.length), commands, guardedLook);
          if (!(remainingMs() > 0)) cut = { commands: [], blockedAt: 0, why: 'wall' };
          commands = cut.commands;
          if (!commands.length) { stopDeclared(); break; }
        }
        const lastIsRead = READS.has(commands.at(-1).op);
        // stepper-gears-answer: the plan's last run ending in an act takes the answer look (the LOOK's describe and the
        // compact stage's read) in place of its trailing describe: one read more, not one send more.
        const answerLook = answer !== null && run === runs.at(-1) && !lastIsRead && !cut?.why;
        const batch = [...commands, ...(lastIsRead ? [] : answerLook ? answer.look() : [{ op: 'describe' }])];
        const changesPage = commands.some(command => !readOnly(command.op));
        if (changesPage) {
          acted = true;
          gears?.invalidateLook(); pageNow = '';
        }
        sends++; totals.sends++;
        // C22: gear 2's own plan is sent as the lower gear's (marked), so a not-ok on it carries nothing new and is noted for the hand-up.
        const response = await sendBatch(planBy === 'writer' ? markLowerGear(batch) : batch);
        const replies = Array.isArray(response?.replies) ? response.replies : [];
        const texts = Array.isArray(response?.texts) ? response.texts : [];
        // A routing stop may deliver a prefix. Account that prefix, never invent replies for the rest.
        if (replies.length !== batch.length && !stopped(response)) throw Object.assign(new Error('agent_reply_shape'), { code: 'agent_reply_shape' });
        let failed = false;
        for (let j = 0; j < commands.length; j++) {
          const i = run.from + j, reply = replies[j], text = typeof texts[j] === 'string' ? texts[j] : '';
          noteReply(reply);
          if (failed) { results[i] = reply ? { status: 'late', texts: [text] } : { status: 'not_run', why: 'not_run', texts: [] }; facts[i].status = results[i].status; continue; }
          const grade = gradePiece({ commands: [commands[j]], replies: [reply] });
          results[i] = { ...grade, texts: reply ? [text] : [] };
          const effect = effectOf(reply), landed = Boolean(reply?._landed || reply?.landed || effect === 'new_document');
          Object.assign(facts[i], { status: grade.status, ...(grade.why ? { why: grade.why } : {}), landed, ...(effect ? { effect } : {}) });
          if (grade.status === 'done') carried.push({ do: commandWitness(commands[j]), landed, ...(effect ? { effect } : {}) });
          else { failed = true; stopWhy = grade.why ?? 'not_ok'; if (commands[j]?.op === 'refine' && reply?.ok === false) byHandSaw = true; } // C22
        }
        terminal = gearsEnd(response);
        if (terminal) { stopWhy = terminal.reason; break; }
        const last = replies.length - 1;
        if (last >= 0 && READS.has(batch[last]?.op) && replies[last]?.ok === true) { pageNow = texts[last] ?? ''; noteReply(replies[last]); }
        if (answerLook && replies.length === batch.length) {
          answer.hold(replies.slice(-2));
          // The ledger's page now stays a describe (the answer look's), never the full read gear 2 was shown.
          if (replies[last - 1]?.ok === true && typeof texts[last - 1] === 'string') pageNow = texts[last - 1];
        }
        gears?.observeLook({ commands: batch, replies, texts });
        if (!failed && !stopWhy && cut?.why) { stopDeclared(); break; }
        if (failed || stopWhy) {
          if (!pageNow && remainingMs() > 0 && !response?.revoked) {
            sends++; totals.sends++;
            const look = await sendBatch([{ op: 'describe' }]);
            noteReply(look?.replies?.[0]);
            terminal = gearsEnd(look);
            if (terminal) { stopWhy = terminal.reason; break; }
            if (look?.replies?.[0]?.ok === true) pageNow = look.texts?.[0] ?? '';
          }
          break;
        }
      }
      if (!stopWhy && pieces.some(p => !p.do)) gears?.finishPlan();
      if (answer && !terminal) {
        // The last piece that acted (a declared act, or a gear-1 navigation that held) and its receipt's effect word.
        // A resumed tail starts after gear 3's one repair, which acted: it is the last act when the tail has none.
        let planActed = Boolean(resumed), lastActEffect = resumed?.fixEffect ?? null;
        pieces.forEach((piece, i) => {
          if (results[i]?.status !== 'done') return;
          if (piece.do ? !readOnly(sent[i]?.op) : results[i].acted === true) { planActed = true; lastActEffect = piece.do ? facts[i].effect ?? null : results[i].effect ?? null; }
        });
        const asked = await answer.consider({ pieces, results, stopWhy, planActed, lastActEffect, held: gears?.held?.() ?? null,
          plan: resumed?.plan ?? totals.plans, resumed: Boolean(resumed) });
        sends += asked.sends; totals.sends += asked.sends;
        if (!pageNow && asked.pageNow) pageNow = asked.pageNow;
      }
    } catch (error) { if (!recorded) finishRecord('error'); throw error; }
    const stoppedAt = results.findIndex(r => r.status !== 'done');
    results.forEach((r, i) => { if (r.status === 'done') kept = keptMark(kept, offset + i + 1, 'done'); }); // PLANUP36 part 1
    if (stopWhy && !terminal && stopWhy !== 'tail_act' && stoppedAt >= 0 &&
      (stopWhy === 'goal_not_reached' || stoppedAt + 1 < pieces.length)) {
      spine = { pieces: checked.pieces.slice(stoppedAt + 1), offset: offset + stoppedAt + 1,
        piece: offset + stoppedAt + 1, ...(stopWhy === 'goal_not_reached' ? { goalRepair: true, repairGoal: pieces[stoppedAt].goal } : {}),
        planAsked, turns: 0, origin: originOf(lastUrl), plan: resumed?.plan ?? totals.plans, by: planBy };
      if (totals.resumes >= 3 || !(remainingMs() > 0) || ['owner_revoked', 'routing_revoked'].includes(stopWhy)) dropSpine('expired');
    }
    // C22 (the hand-up): a not-ok refine of the lower gears' plan on a task condition arrives at the agent with what to do already
    // attached. Nothing was run for it: ONE bounded ask of the owner (taskReport {byHand:true}), counted in `sends` and in the
    // owner's counter, and its lines join the stage's text, the agent's first message. Never asked when nothing failed.
    let byHandText = '';
    if (byHandSaw && !terminal && stopWhy && remainingMs() > 0) {
      byHandSaw = false;
      try {
        const asked = await sendBatch([{ op: 'taskReport', byHand: true }]);
        sends++; totals.sends++;
        const lines = asked?.replies?.[0]?.lines;
        if (Array.isArray(lines) && lines.length > 1 && lines.every(line => typeof line === 'string')) byHandText = `${lines.join('\n')}\n`;
      } catch { /* the hand-up goes on without it */ }
    }
    const done = finishRecord(stopWhy);
    if (terminal) { const { reason, ...ending } = terminal; return { acted, ...ending }; }
    return { acted, ...(lastUrl ? { url: lastUrl } : {}),
      replies: [{ ok: anyOk, plan: { pieces: pieces.length, done, stoppedAt: stoppedAt < 0 ? null : stoppedAt + 1, why: stopWhy, sends }, ...(lastUrl ? { url: lastUrl } : {}) }],
      texts: [(resumed ? 'Resume: a fresh full look was taken first, before carrying the kept pieces.\n' : '')
        + gearsPlanText({ pieces, results, over: checked.over, pageNow, conditions,
          ...(spine ? { spinePiece: spine.piece, spineGoalRepair: spine.goalRepair === true } : {}), ...(resumed ? { pieceOffset: offset } : {}) })
        + (stopWhy === 'tail_act' ? 'The first disallowed tail act and every piece after it were not run and are left to the model.\n' : '')
        + byHandText] };
  }

  async function afterBatch(commands, result, { revoked = false } = {}) {
    if (mode !== 'stepper-gears') return result;
    const batch = Array.isArray(commands) ? commands : [];
    // PLANUP36 part 1: what the model's own acts in this batch witness, by the stage's own grade of each reply. The same
    // command as an open piece's, held: that piece. And while the tail waits on its stopped piece: the model's acts for
    // it (one or several), all held, did that piece, whether or not the stage can then carry the tail. (A goal gear 1
    // advanced and saw unreached is settled only by the reach test below.)
    if (kept) {
      const own = batch.map((command, index) => ({ command, held: gradePiece({ commands: [command], replies: [result?.replies?.[index]] }).status === 'done' }))
        .filter(({ command }) => !readOnly(command?.op) && command?.op !== 'finish' && !isPlanCommand(command));
      for (const { command, held } of own) if (held) kept = keptWitness(kept, command);
      if (spine && !spine.goalRepair && own.length > 0 && own.every(({ held }) => held)) kept = keptMark(kept, spine.piece, 'own');
    }
    // (No line on the reply to a finish the owner answered ok and found: that reply ends the run, or is followed by the
    // engine's own words, and a line nobody reads is not counted as shown.)
    if (!spine) return batch.some((command, index) => command?.op === 'finish' && result?.replies?.[index]?.ok === true && result.replies[index].found === true)
      ? result : keptNoted(result);
    if (batch.some(isPlanCommand)) { dropSpine('replan'); return result; }
    if (batch.some(command => command?.op === 'finish')) { dropSpine('finish'); return result; }
    const acts = batch.filter(command => !readOnly(command?.op));
    if (acts.length > 1) { dropSpine('several_acts'); return result; }
    // Check the original plan and stage choice budgets before dispatching even a declared prefix of a tail that
    // still needs gear1. A tail made solely of declared commands needs no further gear1 budget and may continue.
    const needsGear1 = spine.pieces.some(piece => !piece.do);
    const choiceBudgetSpent = needsGear1 && (spine.planAsked >= 6 || (gears?.receipt?.()?.asked ?? 0) >= 12);
    if (revoked || gearsEnd(result)
      || !(remainingMs() > 0) || totals.resumes >= 3 || choiceBudgetSpent) { dropSpine('expired'); return result; }
    const replies = Array.isArray(result?.replies) ? result.replies : [];
    const held = acts.length === 1 && replies.length === batch.length && replies.every(reply => reply?.ok === true);
    if (!held) { if (spine.turns >= 3) dropSpine('expired'); return result; }
    // The real CLI's alignAgentReplies always supplies command-aligned text strings. Do not run hidden continuation
    // when a future sender cannot return its ledger in the same tool reply.
    if (!Array.isArray(result.texts) || result.texts.length !== batch.length || !result.texts.length
      || result.texts.some(text => typeof text !== 'string')) {
      spine = null; totals.spineDropped = 'resume_failed'; return result;
    }
    const at = batch.indexOf(acts[0]), grade = gradePiece({ commands: [acts[0]], replies: [replies[at]] });
    if (grade.status !== 'done') { if (spine.turns >= 3) dropSpine('expired'); return result; }
    const pending = spine;
    try {
      // A repair may have landed on a different document/site. It and the tail are separate client invocations:
      // take a new validated carrier LOOK even when its choice budget is spent, before considering a resume.
      const fresh = typeof gears?.resumeLook === 'function' ? await gears.resumeLook({ expectedOrigin: pending.origin }) : null;
      totals.sends += fresh?.sends ?? 0;
      const ended = gearsEnd(fresh);
      if (ended) { spine = null; totals.spineDropped = 'expired'; const { reason, ...ending } = ended; return { ...result, ...ending }; }
      if (fresh?.back === 'other_site') { spine = null; totals.spineDropped = 'other_site'; return result; }
      if (fresh?.back === 'sign_in') { spine = null; totals.spineDropped = 'sign_in'; return result; }
      if (!fresh?.look || !fresh.identity || !Number.isSafeInteger(fresh.identity.kernelEpoch)
        || !Number.isSafeInteger(fresh.identity.documentGeneration)) {
        spine = null; totals.spineDropped = 'look_unavailable'; return result;
      }
      const origin = originOf(fresh.url);
      if (!pending.origin || !origin || origin !== pending.origin) { spine = null; totals.spineDropped = 'other_site'; return result; }
      let reach = null;
      if (pending.goalRepair) {
        reach = typeof gears?.testReach === 'function' ? await gears.testReach({ goal: pending.repairGoal, look: fresh.look }) : null;
        const stopped = gearsEnd(reach);
        if (stopped) { spine = null; totals.spineDropped = 'expired'; const { reason, ...ending } = stopped; return { ...result, ...ending }; }
        if (reach?.reached !== true) {
          totals.repairsUnreached++;
          dropSpine('repair_unreached');
          const texts = [...result.texts];
          texts[texts.length - 1] += '\nThe repairing act held, but that goal is not reached yet. The kept pieces were dropped; carry on from the page as it is.\n';
          return { ...result, texts };
        }
      }
      spine = null;
      kept = keptMark(kept, pending.piece, 'done'); // PLANUP36 part 1: the tested repair
      const fixed = { piece: pending.piece, carriedBy: 'gear3', held: true,
        ...(reach ? { reached: true, confidenceReached: reach.confidenceReached } : {}) };
      totals.done++;
      carried.push({ do: commandWitness(acts[0]), landed: Boolean(replies[at]?._landed || replies[at]?.landed),
        ...(effectOf(replies[at]) ? { effect: effectOf(replies[at]) } : {}) });
      totals.resumes++;
      const resumed = await runGears([{ op: 'plan', pieces: pending.pieces }], { ...pending, fixed,
        identity: fresh.identity, look: fresh.look, url: fresh.url, pageNow: fresh.pageNow, lookSends: fresh.sends ?? 0,
        ...(answer ? { fixEffect: effectOf(replies[at]) ?? null } : {}) });
      const texts = [...result.texts];
      texts[texts.length - 1] += `\n${resumed.texts?.join('\n') ?? ''}`;
      return { ...result, texts, ...(resumed.code ? { code: resumed.code, replies: resumed.replies } : {}), ...(resumed.revoked ? { revoked: true } : {}) };
    } catch {
      // The model's repair already held. An invisible continuation may not turn that success into a lost answer.
      spine = null; totals.spineDropped = 'resume_failed'; return result;
    }
  }

  return { note: planUp !== null ? PLAN_NOTE_UP : planNote(mode), isPlan: expanded => Array.isArray(expanded) && expanded.some(isPlanCommand), run, modelTurn, afterBatch,
    // CONVERGE36: what opened the gate on this stage (fixed when it was made), or null.
    planUp: () => planUp,
    receipt: () => { if (keptShown > 0) totals.kept = { by: kept.by, pieces: kept.pieces.length, open: keptOpen(kept).map(piece => piece.n), shown: keptShown };
      return JSON.parse(JSON.stringify(mode === 'stepper-shadow' && shadow ? { ...totals, shadow: shadow.receipt() }
      : mode === 'stepper-gears' && gears ? { ...totals, gear1: gears.receipt() } : totals)); },
    // PLANUP36 part 1: the plan in force as plain data (null: none). `open`: the act pieces neither graded done by the
    // stage nor witnessed by the model's own acts, by number and the ledger's own name for each.
    kept: () => kept ? { by: kept.by, pieces: kept.pieces.length, open: keptOpen(kept) } : null,
    invalidateLook: () => { if (mode === 'stepper-gears') gears?.invalidateLook(); },
    observeNext: commands => { if (mode === 'stepper-shadow' && shadow) shadow.next(commands); },
    planPending: () => spine !== null, // NEWTABAGENT36: a stopped plan waits for its repair (the agent stage's window follow declines then)
    // acts(): [{do, landed, effect?}], a copy (effect: the receipt's own effect kind, one closed token, effectOf): the commands whose own receipt held, as the agent wrote them (object arguments
    // kept as bounded objects: commandWitness), acts and reads alike, and whether the page moved. No address: a page address can carry secrets in its parameters (review 2,
    // N1). A piece that did not hold, and everything after it in its plan, is never here.
    acts: () => JSON.parse(JSON.stringify(carried)) };
}
