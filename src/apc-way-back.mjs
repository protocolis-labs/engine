// WAYBACK0104 (0.10.4 speed, slice 2a): the way back with the engine's own agent.
// Before: once the agent took over, it decided every step to the end. Now, after a clean agent step (every command answered
// ok, one act at least, no finish), the next step goes to first contact again: the drive's own first gear (runFastDrive,
// the same chooser, writer and gearbox that ran before the first hand-up) runs from the page as it is. Its hand-up returns
// to the agent's SAME conversation: one message with the steps it took, why it handed up and the page now (its own last
// look when nothing ran after it), and no new primer or opening look. Its answer is not sent by the drive (finishCheck:
// false): it becomes one engine finish turn of the agent loop, which checks it exactly as it checks the lower gears' finish
// (only an owner-verified finish ends the run; otherwise the agent goes on, told so). The router's rule is gearWayBack
// (src/pure/gearbox.mjs): a task known to be complex only, so short, medium and unknown tasks keep today's run, and not
// again on a page where the first gear handed up without a step.
import { gearWayBack } from './pure/gearbox.mjs';
import { isLeftAddressLine } from './pure/landing-cycle.mjs';
import { finishRefusalCheck } from './pure/finish-push.mjs';
import { replyWall } from './pure/drive-time-limit.mjs';

export const WAY_BACK_NOTE = 'APC: that finish was the first gear\'s answer and APC did not accept it. Continue the task from the page.';
const LOOK_OPS = new Set(['describe', 'read', 'scan', 'extract']);
const ENGINE_LINE = /^gear \S+ decider engine: /u;
const urlOf = reply => reply?.url ?? reply?.model?.url ?? reply?.view?.model?.url ?? reply?.page?.url;
const pageIn = (result, previous) => (Array.isArray(result?.replies) ? result.replies : [])
  .reduce((page, reply) => typeof urlOf(reply) === 'string' ? urlOf(reply) : page, previous);

// policy: the first gear's gearStart policy; shape: knownTaskShape's shape (or null); runDrive(send): the first gear's
// drive on this page, sending through `send`; send(commands): the stage's transport (raw owner replies); render(op, reply):
// the agent's own reply text; lookCommands: the agent's look; readOnly(op); allowed(): false while the run may not take a
// first-gear episode (the final-finish window, a revoked owner); onActed(): the first gear changed the page.
// holdFirstPage (STARTALONE0104, R9): the stage follows the first gear's own hand-up at first contact; the first page the stage
// sees (that hand-up's page) is held from the start, as a page where the first gear handed up is held.
// confirmAnswers (STARTALONE0104, R9, a task declared long): the first gear's answer never ends the run by itself. It is not
// sent as the engine's finish turn; the agent is told it and confirms it with its own finish (or goes on), and that page is
// held. Counted as `confirms`.
// finishTurnedBack (REFUSEDUP0104): the task's one correction is spent (the drive before the stage saw it, or the owner
// stated it; or a finish batch of the stage is refused by a check that spends it). The next finish stands whoever sends it, so from then on the first gear's
// answer (and gear 2's, which the first gear's drive is told to propose, not send) goes to the agent as confirmAnswers has it.
// been (WAYBACKLEFT0104, 17 Nov 2026): the addresses the drive process saw before the stage. Recorded: the agent moved from a
// comparison page to the page of the model the task names; the first gear, asked the whole task with no record of where
// the run had been, pressed the link back, and the agent had to open the model's page again. The stage keeps every address
// a reply shows (its own batches, the first gear's, the engine's looks) and tells the first gear's drive, as `leftPages`,
// those the run is no longer on: the drive takes no step along a link to one of them (src/apc-fast-drive.mjs) and hands the
// page up, as any hand-up here. Nothing is told when no address was left. Counted as `leftAddressStops`, only when above 0.
// It says why (correction round): the drive's one line for a step it did not send (the engine's, with the address the agent
// was on) reaches the agent once per episode: alone when the first gear sent nothing, else as the report's ending in place of
// the hand-up's reason (never among the numbered steps), and beside an answer the first gear found. An episode with no such
// step says exactly what it said before.
export function createWayBack({ policy, shape, runDrive, send, render, lookCommands, readOnly, allowed = () => true,
  onActed = () => {}, clock = Date.now, holdFirstPage = false, confirmAnswers = false, finishTurnedBack = false, been = [] }) {
  const counts = { offers: 0, held: 0, firstGearSteps: 0, handUps: 0, emptyHandUps: 0, finishes: 0, finishesPassed: 0,
    chooserCalls: 0, writerCalls: 0, ms: 0, ...(confirmAnswers ? { confirms: 0 } : {}) };
  const heldPages = new Set();
  // WAYBACKLEFT0104: every address the run has been on, in the order first seen (at most 256: a small list).
  const pages = [];
  const notePage = address => { if (typeof address === 'string' && address && pages.length < 256 && !pages.includes(address)) pages.push(address); };
  const notePages = result => { for (const reply of Array.isArray(result?.replies) ? result.replies : []) notePage(urlOf(reply)); };
  for (const address of Array.isArray(been) ? been : []) notePage(address);
  let expect = false, step = 'none', page = null, engine = false, turns = 0, firstHeld = false, turnedBack = finishTurnedBack === true;
  // WALLSTOP0104: what the latest page-describing reply the stage saw said of the page (replyWall; the owner judges walls).
  // The mark clears on a read that says no wall, when the page's address changes, and when any act's own view shows a clean
  // page (after the review: an agent that left the wall, or a wall that lifted, gets the first gear back as on the base).
  let walled = false, wallPage = null;
  const cleanView = view => view !== null && typeof view === 'object' && view.ok !== false && view.walled !== true && view.blocked !== true;
  const noteWall = (commands, result) => {
    (Array.isArray(result?.replies) ? result.replies : []).forEach((reply, k) => {
      const said = replyWall(commands?.[k] ?? null, reply);
      if (said === true) { walled = true; wallPage = page; }
      else if (said === false || cleanView(reply?.view)) walled = false;
    });
    if (walled && page !== wallPage) walled = false;
  };
  const lookText = (commands, replies) => commands.map((command, i) => render(command.op, replies[i])).join('\n');
  const episode = async () => {
    let lastLook = null, actedSince = false, drivePage = null, okSteps = 0;
    const calls = { chooser: 0, writer: 0 };
    const driveSend = async (commands, ...rest) => {
      const result = await send(commands, ...rest);
      page = drivePage = pageIn(result, drivePage ?? page);
      notePages(result);
      noteWall(commands, result);
      const replies = Array.isArray(result?.replies) ? result.replies : [];
      // A step the first gear took: a batch with an act in it, every act answered ok (a refused act is no step).
      const acts = commands.map((command, i) => [command, replies[i]]).filter(([command]) => !LOOK_OPS.has(command?.op));
      if (acts.length > 0 && acts.every(([, reply]) => reply?.ok === true)) okSteps++;
      if (commands.length >= 2 && commands.at(-2)?.op === 'describe' && commands.at(-1)?.op === 'read' && replies.length === commands.length) {
        lastLook = { commands: commands.slice(-2), replies: replies.slice(-2) }; actedSince = false;
      } else if (commands.some(command => !readOnly(command?.op))) actedSince = true;
      return result;
    };
    const started = clock();
    let result = null;
    // WAYBACKLEFT0104: the addresses the run has been on and is no longer on (the page it stands on is not one).
    const leftPages = pages.filter(address => address !== page);
    try { result = await runDrive(driveSend, calls, { ...(turnedBack ? { finishTurnedBack: true } : {}), ...(leftPages.length ? { leftPages } : {}) }); } catch { result = null; }
    counts.ms += Math.max(0, clock() - started);
    if (Number.isSafeInteger(result?.stats?.leftAddressStops) && result.stats.leftAddressStops > 0)
      counts.leftAddressStops = (counts.leftAddressStops ?? 0) + result.stats.leftAddressStops;
    // ran: acts the drive sent (ok or not: the page may have changed); steps: those answered ok.
    const ran = Number.isSafeInteger(result?.steps) ? result.steps : 0, steps = okSteps;
    counts.chooserCalls += calls.chooser; counts.writerCalls += calls.writer;
    counts.firstGearSteps += steps;
    if (ran > 0 || steps > 0) onActed();
    let now = '';
    if (ran > 0 || steps > 0) {
      if (lastLook && !actedSince) now = lookText(lastLook.commands, lastLook.replies);
      else {
        try { const look = await send(lookCommands.map(command => ({ ...command })));
          page = pageIn(look, page); notePages(look);
          now = Array.isArray(look?.replies) ? lookText(lookCommands, look.replies) : ''; } catch { now = ''; }
      }
    }
    return { result, steps, ran: Math.max(ran, steps), drivePage, now };
  };
  const report = (result, steps, now, ending) => [`APC's first gear took the next step${steps === 1 ? '' : 's'} itself (${steps}):`,
    ...(Array.isArray(result?.lines) ? result.lines : []).map((line, k) => `${k + 1}. ${line}`), ending,
    ...(now ? ['The page now:', now.trimEnd()] : [])].join('\n');

  return {
    // The agent model answered: its next batch (the first `observe` after this) is its own step.
    answered: response => {
      const message = response?.message ?? response;
      expect = Array.isArray(message?.tool_calls) && message.tool_calls.length > 0;
    },
    // Every batch the stage sends (commands expanded as the loop expands them).
    observe: (commands, result) => {
      page = pageIn(result, page); notePages(result);
      noteWall(commands, result);
      if (holdFirstPage && page !== null && !firstHeld) { firstHeld = true; heldPages.add(page); }
      const replies0 = Array.isArray(result?.replies) ? result.replies : [];
      // (only a refusal that spends the task's one correction: finishRefusalCheck names a check; one that could not run
      // spends nothing and changes nothing)
      if (commands.some((command, i) => command?.op === 'finish' && replies0[i] && replies0[i].ok !== true
        && finishRefusalCheck(replies0[i]) !== null)) turnedBack = true;
      if (!expect) return;
      expect = false;
      const replies = Array.isArray(result?.replies) ? result.replies : [];
      // (a plan is the agent's own decision carried by the engine's stage: its batch is not one step, and its open pieces
      // are the agent's to repair)
      const acted = commands.some(command => !readOnly(command?.op) && command?.op !== 'finish')
        && !commands.some(command => command?.op === 'plan');
      const finished = commands.some(command => command?.op === 'finish');
      const answered = !result?.revoked && !result?.code && replies.length === commands.length && replies.every(reply => reply?.ok === true);
      step = acted && !finished && answered ? 'clean' : 'unclean';
    },
    // Before each model call: null (call the model) or the engine's finish turn.
    chat: async messages => {
      if (engine) { engine = false; messages.push({ role: 'user', content: WAY_BACK_NOTE }); }
      const last = step;
      step = 'none'; expect = false;
      if (!allowed()) return null;
      // WALLSTOP0104: a page the latest read says is a wall or a challenge is never handed to the first gear.
      if (walled) return null;
      const rule = gearWayBack({ policy, shape, step: last, held: page !== null && heldPages.has(page) });
      if (rule.error || !rule.offer) { if (rule.row === 'page_held') counts.held++; return null; }
      counts.offers++;
      const { result: ended, steps, ran, drivePage, now } = await episode();
      // WAYBACKLEFT0104 (correction round): the drive's line for a step it did not send, without the record's label; the steps
      // the report numbers are the drive's other lines.
      const whyLine = Number.isSafeInteger(ended?.stats?.leftAddressStops) && ended.stats.leftAddressStops > 0 && Array.isArray(ended.lines)
        ? ended.lines.find(line => typeof line === 'string' && ENGINE_LINE.test(line) && isLeftAddressLine(line.replace(ENGINE_LINE, ''))) : undefined;
      const why = typeof whyLine === 'string' ? whyLine.replace(ENGINE_LINE, '') : null;
      const result = why ? { ...ended, lines: ended.lines.filter(line => line !== whyLine) } : ended;
      const answer = result?.resume === false && ['done', 'done_shown'].includes(result?.handoff) && Array.isArray(result?.answer)
        && result.answer.length > 0 ? result.answer
        : turnedBack && Array.isArray(result?.proposal) && result.proposal.length > 0 ? result.proposal : null;
      if (answer && (confirmAnswers || turnedBack)) {
        counts.confirms = (counts.confirms ?? 0) + 1;
        if (drivePage ?? page) heldPages.add(drivePage ?? page);
        const found = `It found this answer: ${answer.join(' | ')}. APC did not send it: check it on the page and finish with it if it is right; otherwise go on.`;
        messages.push({ role: 'user', content: ran > 0 ? report(result, ran, now, why ? `${why} ${found}` : found) : `APC's first gear read the page. ${why ? `${why} ` : ''}${found}` });
        return null;
      }
      if (answer) {
        counts.finishes++;
        if (ran > 0) messages.push({ role: 'user', content: report(result, ran, now, `${why ? `${why} ` : ''}It found the answer; APC checks it with finish now.`) });
        else if (why) messages.push({ role: 'user', content: `APC's first gear read the page. ${why}` });
        engine = true; turns++;
        return { message: { tool_calls: [{ id: `way_back_${turns}`, type: 'function', function: { name: 'apc',
          arguments: JSON.stringify({ commands: [{ op: 'finish', text: answer }] }) } }] },
        usage: { promptTokens: 0, completionTokens: 0, reasoningTokens: 0, cachedTokens: 0 } };
      }
      counts.handUps++;
      if (steps === 0) {
        counts.emptyHandUps++;
        if (drivePage ?? page) heldPages.add(drivePage ?? page);
        if (ran === 0) {
          // CONDITIONUP (0.10.4): the first gear chose no step because this page offers, as a filter it does not show as
          // applied, a firm range the task asks for. Its look used the page's notice up for this reader, so the agent is
          // told by the engine's own line (which carries that notice whole). Any other hand-up without a step: silent, as before.
          const line = result?.gears?.handUp?.reason === 'task_condition' && Array.isArray(result.lines) ? result.lines.at(-1) : null;
          const said = [why, typeof line === 'string' ? line.replace(/^gear \S+ decider engine: /u, '') : null].filter(Boolean);
          if (said.length) messages.push({ role: 'user', content: `APC's first gear read the page. ${said.join(' ')}` });
          return null;
        }
      }
      messages.push({ role: 'user', content: report(result, ran, now, why ? `Then it handed the page back to you. ${why}` : `Then it handed the page back to you: ${result?.words ?? 'it stopped'}.`) });
      return null;
    },
    // True only while the loop handles the turn this returned (the agent loop's engineTurn).
    engineTurn: () => engine,
    // The run record's counts, or null when the first gear was never offered or withheld.
    receipt: end => {
      if (counts.offers === 0 && counts.held === 0) return null;
      const passed = counts.finishesPassed + (engine && end === 'finish_passed' ? 1 : 0);
      return { ...counts, finishesPassed: passed,
        modelCalls: { added: counts.chooserCalls + counts.writerCalls, savedAtMost: counts.firstGearSteps + passed } };
    },
  };
}
