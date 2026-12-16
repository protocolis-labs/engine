// BREAKDOWN36 stepper-gears: one goal-only piece carried by the drive's own chooser.
// Imported only for this value. No goal words travel to the owner; one chosen command is sent alone and bound to
// the exact full LOOK's owner document identity. Declared `do` batches remain the stage/client runner's concern.
import { LOOK, clickKey } from './apc-fast-drive.mjs';
import { stateOf, elementsOf, rankElements, operationsOf, commandOf, siteOf } from './pure/fast-surface.mjs';
import { taskPhrases } from './pure/fast-phrases.mjs';
import { typeSafeActionQuestions, readTypeSafeAction, stepClassOf, routeWords } from './pure/fast-choice.mjs';
import { fullLookAvailable, documentIdentityOf, sameDocumentIdentity } from './pure/look-skip.mjs';
import { shadowTaskWords, gradePiece, effectOf, gearBackToken } from './pure/breakdown.mjs';
import { isSignInPage } from './pure/breakdown-answer.mjs';

const fullLookCommands = commands => Array.isArray(commands) && commands.length >= 2
  && commands.at(-2)?.op === 'describe' && commands.at(-2).full === true && commands.at(-2).links >= 300
  && commands.at(-1)?.op === 'read' && commands.at(-1).limit >= 60;
const identityOfLook = replies => {
  if (!Array.isArray(replies) || replies.length !== 2) return null;
  const identities = replies.map(documentIdentityOf), identity = identities[0];
  // Only the owner's complete Auto identity binds dispatch. A same-URL/since-only page observation is insufficient.
  return identity && Number.isSafeInteger(identity.kernelEpoch) && Number.isSafeInteger(identity.documentGeneration)
    && identities.every(other => sameDocumentIdentity(identity, other)) ? identity : null;
};
const urlOf = reply => reply?.page?.url ?? reply?.model?.url ?? reply?.view?.model?.url ?? reply?.url ?? null;
const ownCode = result => result?.revoked === true ? 'owner_revoked' : result?.code
  ?? result?.replies?.find(reply => reply?.ok !== true && typeof reply?.code === 'string')?.code;
const pageOf = result => Array.isArray(result?.texts) && result.texts.some(text => typeof text === 'string' && text.length)
  ? result.texts.filter(text => typeof text === 'string').join('\n') : stateOf({ replies: result?.replies }).text ?? '';
const readOps = new Set(['describe', 'read', 'find', 'scan', 'extract', 'waitFor']);
const absolute = (value, base) => { try { const url = new URL(value, base); return ['http:', 'https:'].includes(url.protocol) ? url.href : null; } catch { return null; } };
const forbidden = new Set(['FILL', 'SELECT', 'CHECK', 'DISMISS', 'WAIT', 'DONE', 'BLOCKED', 'INVALID']);

export function createBreakdownGears({ chooser, task, minConfidence = 0.5, doneConfidence = 0.9, sendBatch, remainingMs = () => Infinity,
  routingRevoked = () => false, bindingAvailable = () => true, requestCurrentIdentity = () => false, clock = Date.now,
  setTimer = setTimeout, clearTimer = clearTimeout, reportOp = false, cappedClick = null } = {}) {
  // CLICKCAP36: the capped control. A pick's cap names it (`target`); without a pick the drive knows only the words of its
  // request, which APC may have matched to a control with a longer name: those words name it, with no address.
  const cappedControl = cappedClick?.target ?? (() => {
    try { const [command] = JSON.parse(cappedClick.click); return typeof command?.phrase === 'string' && command.phrase ? { label: command.phrase } : null; }
    catch { return null; }
  })();
  const totals = { asked: 0, chooserCalls: 0, scans: 0, carried: 0, held: 0, back: {},
    reached: 0, unreached: 0, alreadyThere: 0 };
  let cached = null;
  const hasDialog = current => Array.isArray(current?.state.dialogs) && current.state.dialogs.length > 0;
  const sameSite = (link, page) => { try { const a = new URL(link, page), b = new URL(page);
    return ['http:', 'https:'].includes(a.protocol) && a.protocol === b.protocol && a.port === b.port && siteOf(a.href) !== '' && siteOf(a.href) === siteOf(b.href); } catch { return false; } };
  const originOf = address => { try { const url = new URL(address); return ['http:', 'https:'].includes(url.protocol) ? url.origin : null; } catch { return null; } };
  const countBack = token => { totals.back[token] = (totals.back[token] ?? 0) + 1; };
  const snapshot = result => {
    if (result?.revoked || result?.code || fullLookAvailable({ replies: result?.replies, requireIdentity: true }).fresh !== true) return null;
    const identity = identityOfLook(result.replies);
    if (!identity) return null;
    const state = stateOf({ replies: result.replies });
    if (!state.model) return null;
    return { result: structuredClone(result), identity, state, pageNow: pageOf(result) };
  };
  const observeLook = ({ commands, replies, texts } = {}) => {
    if (fullLookCommands(commands)) cached = snapshot({ replies: replies?.slice(-2), texts: texts?.slice(-2) });
    else if (!Array.isArray(commands) || commands.some(command => !readOps.has(command?.op))) cached = null;
    return cached !== null;
  };
  const early = () => routingRevoked() === true ? 'routing_revoked' : !(remainingMs() > 0) ? 'wall'
    : bindingAvailable() !== true ? 'binding_unavailable' : null;
  const scored = choice => typeof choice?.confidence === 'number' && Number.isFinite(choice.confidence)
    && choice.confidence >= 0 && choice.confidence <= 1 ? choice.confidence : 0;
  const questionPair = (current, goal) => {
    const taskWords = shadowTaskWords(task, goal);
    const listed = elementsOf({ model: current.state.model, startUrl: current.state.url, task: taskWords });
    const elements = rankElements({ elements: listed, task: taskWords });
    const ops = operationsOf({ elements, dialogs: current.state.dialogs }), phrases = taskPhrases({ task });
    const question = typeSafeActionQuestions({ task: taskWords, state: current.state, elements, ops, phrases });
    const alone = typeSafeActionQuestions({ task: goal, state: current.state, elements, ops, phrases, actions: question.actions });
    return { elements, ops, question, alone };
  };
  // Reach and would-step questions are observations, never dispatch authority. An optional absolute deadline lets
  // a false reach spend only the unused portion of the SAME post-act budget on measurement. Late fields stay unread.
  const observeChoices = async (questions, deadline = Infinity) => {
    if (early()) return { ran: false, answers: null };
    let timer = null;
    try {
      const started = clock(), waitMs = Math.min(3000, remainingMs(), deadline - started);
      if (!(waitMs > 0)) return { ran: false, answers: null };
      const waiting = Promise.all(questions.map(q => {
        if (early()) return Promise.resolve({ error: true });
        totals.chooserCalls++;
        try { return Promise.resolve(chooser.systemOne({ state: q.state, questions: q.questions }))
          .then(value => ({ value }), () => ({ error: true })); }
        catch { return Promise.resolve({ error: true }); }
      })).then(value => ({ value }));
      const bound = new Promise(resolve => { timer = setTimer(() => resolve({ timeout: true }), waitMs); });
      const arrived = await Promise.race([waiting, bound]);
      const timedOut = arrived.timeout === true || clock() - started >= waitMs;
      if (timedOut || early()) return { ran: true, answers: null, timedOut };
      return { ran: true, answers: arrived.value };
    } finally { if (timer !== null) clearTimer(timer); }
  };
  const readObserved = (answer, q, elements, ops) => {
    try { return answer?.error ? { op: 'INVALID', confidence: 0 }
      : readTypeSafeAction({ answers: answer?.value?.answers, questions: q.questions, actions: q.actions, elements, ops }); }
    catch { return { op: 'INVALID', confidence: 0 }; }
  };
  const wouldCarry = (answers, pair, current) => {
    if (!answers) return 'invalid';
    const a = readObserved(answers[0], pair.question, pair.elements, pair.ops);
    const b = readObserved(answers[1], pair.alone, pair.elements, pair.ops);
    if (a.op === 'INVALID' || b.op === 'INVALID') return 'invalid';
    if (a.op !== b.op || a.target !== b.target || ['FIND', 'SEARCH'].includes(a.op) && a.text !== b.text) return 'disagree';
    if (!(scored(a) >= minConfidence && scored(b) >= minConfidence)) return 'below_bar';
    const element = Number.isSafeInteger(a.target) ? pair.elements.find(element => element.i === a.target) : null;
    const link = element?.kind === 'link' && typeof element.href === 'string' && element.href.trim().length > 0;
    const listedClick = a.op === 'CLICK' && element?.ops?.includes('CLICK');
    if (a.op !== 'FIND' && !(listedClick && (link && sameSite(element.href, current.state.url)
      || ['tab', 'menuitem'].includes(element.kind)))) return 'class';
    // A concrete tab/menuitem would be scan-resolved in the acting path. Other candidate classes must still pass
    // the very same final class gate; measurement is not a second, more permissive action policy.
    const stepClass = listedClick && ['tab', 'menuitem'].includes(element.kind) ? 'navigate' : stepClassOf(a, pair.elements);
    if (!['read', 'navigate'].includes(stepClass)) return 'class';
    const commands = commandOf({ element, op: a.op, text: a.text, pick: a.pick });
    return Array.isArray(commands) && commands.length === 1 ? 'carry' : 'class';
  };
  // Synchronous construction/parsing keeps carry's original one-await LOOK send schedule intact.
  const freshLookCommands = () => {
    // DOCREAD36: only the reply binds; outside Auto BOTH reads request the current owner identity.
    const currentDocument = requestCurrentIdentity() === true;
    return LOOK.map(command => ({ ...command, ...(currentDocument ? { documentIdentity: 'current' } : {}) }));
  };
  const acceptFreshLook = (answer, commands) => {
    const code = ownCode(answer);
    if (code) return { back: gearBackToken(code, { reply: true }), code,
      ...(answer?.revoked === true ? { revoked: true } : {}), result: answer,
      ...(answer?.replies?.[0] ? { reply: answer.replies[0] } : {}) };
    const fresh = snapshot(answer);
    if (!fresh) return { back: Array.isArray(answer?.replies) && answer.replies.length === 2
      && answer.replies.every(reply => reply?.ok === true) && stateOf({ replies: answer.replies }).model
      && !identityOfLook(answer.replies) ? 'binding_unavailable' : 'not_ok' };
    cached = fresh;
    return { fresh, commands };
  };
  // A resume always sees the page AFTER its repair; no cached look, chooser call, or choice budget authorizes it.
  const resumeLook = async ({ expectedOrigin } = {}) => {
    cached = null;
    const before = early();
    if (before) return { back: before, sends: 0 };
    try {
      const commands = freshLookCommands();
      const answer = await sendBatch(commands);
      const next = acceptFreshLook(answer, commands), sends = 1;
      if (next.back) return { ...next, sends };
      const after = early();
      if (after) { cached = null; return { back: after, sends }; }
      if (expectedOrigin !== undefined && (!originOf(next.fresh.state.url) || originOf(next.fresh.state.url) !== expectedOrigin)) {
        cached = null; return { back: 'other_site', sends, url: next.fresh.state.url };
      }
      if (isSignInPage(next.fresh.state)) { cached = null; return { back: 'sign_in', sends }; }
      if (hasDialog(next.fresh)) { cached = null; return { back: 'dialog', sends }; }
      return { look: { commands: structuredClone(next.commands), replies: structuredClone(next.fresh.result.replies),
        texts: structuredClone(next.fresh.result.texts) }, identity: { ...next.fresh.identity },
        url: next.fresh.state.url, pageNow: next.fresh.pageNow, sends };
    } catch (error) { cached = null; throw error; }
  };
  // A model repair is judged on the caller's validated resume LOOK, without any owner lookup or piece budget.
  // Only chooserCalls changes: a repair check is not another carried piece or another initial reach observation.
  const testReach = async ({ goal, look } = {}) => {
    const untested = back => ({ reached: null, confidenceReached: 0, back });
    const before = early();
    if (before) return untested(before);
    if (chooser?.kind !== 'typesafe' || typeof chooser.systemOne !== 'function') return untested('no_chooser');
    if (typeof goal !== 'string' || !goal.trim() || !fullLookCommands(look?.commands)
      || !Array.isArray(look.replies)) return untested('not_ok');
    const code = ownCode(look);
    if (code) return untested(gearBackToken(code, { reply: true }));
    let current;
    try { current = snapshot({ replies: look.replies?.slice(-2), texts: look.texts?.slice(-2) }); }
    catch { return untested('not_ok'); }
    if (!current) return untested(!identityOfLook(look.replies?.slice(-2)) ? 'binding_unavailable' : 'not_ok');
    if (isSignInPage(current.state)) return untested('sign_in');
    if (hasDialog(current)) return untested('dialog');
    const pair = questionPair(current, goal);
    const observed = await observeChoices([pair.alone]);
    const choice = observed.answers ? readObserved(observed.answers[0], pair.alone, pair.elements, pair.ops) : { op: 'INVALID', confidence: 0 };
    const confidenceReached = scored(choice);
    const reached = observed.ran ? choice.op === 'DONE' && confidenceReached >= doneConfidence : null;
    const after = early();
    return { reached, confidenceReached, ...(after ? { back: after } : {}) };
  };
  async function carry({ goal, planAsked = 0, look } = {}) {
    const started = clock();
    let sends = 0, asked = false, acted = false, held = false, command, reply, texts = [], confidence = 0, confidenceAlone = 0, agree = false, stepClass = 'other', chosenOp = 'INVALID', chosenOpAlone = 'INVALID';
    let reached = null, confidenceReached = 0, wouldStep, ambiguity;
    let current = cached, pageNow = current?.pageNow ?? '';
    const result = (status, back = null) => ({ status, ...(back ? { why: back, back } : {}), carriedBy: 'gear1',
      confidence, confidenceAlone, agree, stepClass, held, asked, acted, sends,
      reached, confidenceReached,
      ...(asked ? { chosenOp, chosenOpAlone } : {}),
      ...(wouldStep ? { wouldStep } : {}), ...(ambiguity ? { ambiguity } : {}),
      ...(command ? { command } : {}), ...(reply ? { reply } : {}), texts, pageNow,
      ...(cached ? { look: structuredClone(cached.result) } : {}),
      ...(reply ? { landed: reply._landed === true || reply.landed === true
        || (typeof urlOf(reply) === 'string' && typeof current?.state.url === 'string' && urlOf(reply) !== current.state.url),
        ...(effectOf(reply) ? { effect: effectOf(reply) } : {}) } : {}), ms: Math.max(0, Math.round(clock() - started)) });
    const back = (token, options) => {
      const closed = gearBackToken(token, options);
      if (closed === 'target_ambiguous' && !ambiguity) ambiguity = 'mixed';
      countBack(closed); return result('failed', closed);
    };
    const askLook = async () => {
      sends++; cached = null;
      const commands = freshLookCommands();
      const answer = await sendBatch(commands);
      const next = acceptFreshLook(answer, commands);
      if (next.back) return next;
      pageNow = next.fresh.pageNow;
      return next;
    };
    try {
      const gate = early();
      if (gate) return back(gate);
      if (chooser?.kind !== 'typesafe' || typeof chooser.systemOne !== 'function') return back('no_chooser');
      if (totals.asked >= 12 || planAsked >= 6) return back('choice_budget');
      // A caller may supply an exact full LOOK it has just taken. It is never inferred from a compact describe.
      if (look) {
        const supplied = fullLookCommands(look.commands) ? snapshot({ replies: look.replies?.slice(-2), texts: look.texts?.slice(-2) }) : null;
        cached = current = supplied;
      }
      if (!current) {
        const next = await askLook();
        if (next.back) return back(next.back, { reply: true });
        current = next.fresh;
      }
      pageNow = current.pageNow;
      const afterLook = early();
      if (afterLook) return back(afterLook);
      if (hasDialog(current)) return back('dialog');
      const taskWords = shadowTaskWords(task, goal);
      const listed = elementsOf({ model: current.state.model, startUrl: current.state.url, task: taskWords });
      const elements = rankElements({ elements: listed, task: taskWords });
      const ops = operationsOf({ elements, dialogs: current.state.dialogs });
      const phrases = taskPhrases({ task });
      const question = typeSafeActionQuestions({ task: taskWords, state: current.state, elements, ops, phrases });
      const alone = typeSafeActionQuestions({ task: goal, state: current.state, elements, ops, phrases, actions: question.actions });
      // The configured uncounted route is supplied by the stage: no wrapper changes the drive's original stats.
      let timer = null, answers;
      try {
        const left = remainingMs();
        if (!(left > 0)) return back('wall');
        const askStarted = clock(), waitMs = Math.min(3000, left), timeoutBack = left <= 3000 ? 'wall' : 'chooser_slow';
        asked = true; totals.asked++;
        // Initiate both calls before awaiting either. A synchronous throw on one cannot prevent the other's call.
        const waiting = Promise.all([question, alone].map(q => {
          totals.chooserCalls++;
          try { return Promise.resolve(chooser.systemOne({ state: q.state, questions: q.questions }))
            .then(value => ({ value }), () => ({ error: true })); }
          catch { return Promise.resolve({ error: true }); }
        })).then(value => ({ value }));
        const bound = new Promise(resolve => { timer = setTimer(() => resolve({ timeout: true }), waitMs); });
        const arrived = await Promise.race([waiting, bound]);
        // A starved timer cannot make an answer past the short wait usable. Never read such answer fields.
        if (arrived.timeout || clock() - askStarted >= waitMs) return back(timeoutBack);
        answers = arrived.value.map(answer => answer.error ? { error: true } : answer.value);
      } finally { if (timer !== null) clearTimer(timer); }
      const afterAsk = early();
      if (afterAsk) return back(afterAsk);
      const readChoice = (answer, q) => answer?.error ? { op: 'INVALID', confidence: 0 }
        : readTypeSafeAction({ answers: answer?.answers, questions: q.questions, actions: question.actions, elements, ops });
      const chosen = readChoice(answers[0], question), chosenAlone = readChoice(answers[1], alone);
      confidence = scored(chosen); confidenceAlone = scored(chosenAlone);
      chosenOp = chosen.op; chosenOpAlone = chosenAlone.op;
      if (chosen.op === 'INVALID' || chosenAlone.op === 'INVALID') return back('chooser_invalid');
      if (chosen.op === 'DONE' && chosenAlone.op === 'DONE' && confidence >= doneConfidence
        && confidenceAlone >= doneConfidence && !hasDialog(current)) totals.alreadyThere++;
      agree = chosen.op === chosenAlone.op && chosen.target === chosenAlone.target
        && (!['FIND', 'SEARCH'].includes(chosen.op) || chosen.text === chosenAlone.text);
      if (!agree) return back('chooser_disagree');
      if (!(confidence >= minConfidence && confidenceAlone >= minConfidence)) return back('chooser_below_bar');
      const element = Number.isSafeInteger(chosen.target) ? elements.find(element => element.i === chosen.target) : null;
      const isLink = element?.kind === 'link' && typeof element.href === 'string' && element.href.trim().length > 0;
      const isListedClick = chosen.op === 'CLICK' && element?.ops?.includes('CLICK');
      if (isListedClick && isLink) {
        // A chosen link stays on the SITE: the same scheme and port, and the same registrable host by the engine's
        // own rule for gear 1 (siteOf), so only the subdomain may differ (www to a section's subdomain); another
        // site, a scheme change or another port never. (The exact origin is the RESUME's rule, where kept pieces run
        // on a page no model has seen.)
        if (!sameSite(element.href, current.state.url)) return back('target_ambiguous');
      }
      const duplicate = isListedClick && (element.duplicate === true
        || listed.filter(other => routeWords(other.label) === routeWords(element.label)).length > 1);
      stepClass = stepClassOf(chosen, elements);
      if (chosen.op === 'SEARCH' || forbidden.has(chosen.op) || !isListedClick && !['read', 'navigate'].includes(stepClass)) return back('step_class');
      // A generic/clickable is not itself a navigation-role control. Never substitute its named sibling.
      if (isListedClick && !isLink && !['tab', 'menuitem'].includes(element.kind)) return back('step_class');
      const commands = commandOf({ element, op: chosen.op, text: chosen.text, pick: chosen.pick });
      if (!Array.isArray(commands) || commands.length !== 1) return back('no_command');
      // CLICKCAP36: the drive handed back because this same click landed a third time on this full address; a lower
      // gear never presses it there a fourth time. The pick (before any scan or binding) is the drive's own key.
      if (cappedClick && cappedClick.at === current.state.url && cappedClick.click === clickKey(commands)) return back('repeat_click_same_address');
      const bindCommand = value => ({ ...value, documentIdentity: { ...current.identity },
        ...(value.op === 'clickPhrase' ? { pressRoles: 'navigation' } : {}) });
      const resolveTarget = async () => {
        const gate = early();
        if (gate) return { back: gate };
        sends++; totals.scans++;
        const scan = await sendBatch([{ op: 'scan', query: element.label, interactive: true, limit: 20 }]);
        const code = ownCode(scan), found = scan?.replies?.[0];
        if (code || found?.ok !== true) return { back: gearBackToken(code ?? 'not_ok', { reply: true }) };
        const afterScan = early();
        if (afterScan) return { back: afterScan };
        // scan refs are already bound by the runtime to the scanned loader. Most stage scan replies have no owner
        // document identity (capability-session only projects it on LOOK); never synthesize or advance our LOOK's
        // identity. A present conflict refuses, and the ACT still carries the original LOOK binding for dispatch.
        // FOUND LIVE (11 Nov, nine tasks, 3 scans, 3 false document_changed): every owner reply carries a top-level
        // kernelEpoch, and a scan reply carries nothing else of an identity, so "has some identity key" was always
        // true while the identity itself was null. The rule: a COMPLETE identity on the scan must equal the look's;
        // an explicit identity key that is not a complete identity is a conflict; a bare kernelEpoch must equal the
        // look's epoch and is otherwise no claim at all (the act still carries the look's binding to dispatch).
        const document = documentIdentityOf(found);
        const complete = document !== null && Number.isSafeInteger(document.kernelEpoch) && Number.isSafeInteger(document.documentGeneration);
        const explicit = ['documentIdentity', 'driveDocument'].some(key => Object.hasOwn(found, key));
        const epochMoved = Number.isSafeInteger(found.kernelEpoch) && found.kernelEpoch !== current.identity.kernelEpoch;
        if (complete ? !sameDocumentIdentity(current.identity, document) : (explicit || epochMoved)) {
          // The owner refused nothing: refresh the page and return only this piece to the model. Owner terminal
          // replies during that refresh still win; an unreadable refresh cannot turn a stale target into an act.
          pageNow = ''; cached = null;
          try {
            const refreshed = await askLook();
            if (['owner_revoked', 'routing_revoked', 'document_changed'].includes(refreshed.back)) return refreshed;
            if (routingRevoked() === true) return { back: 'routing_revoked' };
          } catch { /* Keep the carrier's own moved-target reason when a nonterminal refresh cannot be read. */ }
          return { back: 'target_moved' };
        }
        // Concrete tabs/menuitems count same-name refs BEFORE role filtering: a different-kind sibling cannot win.
        // Links additionally prove the chosen address. Generic/clickable/button rows were refused before this scan.
        const named = Array.isArray(found.refs) ? found.refs.filter(ref => ref && typeof ref.name === 'string'
          && routeWords(ref.name) === routeWords(element.label)) : [];
        const mainFrame = ref => typeof ref.ref === 'string' && /^e[1-9]\d*$/u.test(ref.ref);
        const address = value => {
          if (typeof value !== 'string' || !value.trim()) return null;
          try { const url = new URL(value, current.state.url); return ['http:', 'https:'].includes(url.protocol) ? url : null; }
          catch { return null; }
        };
        const pageAddress = address(current.state.url);
        const sameOrigin = value => typeof value === 'string' && value.trim() !== '' && sameSite(value, current.state.url);   // the same SITE, as above
        let refs;
        if (isLink) {
          const chosenAddress = address(element.href);
          refs = named.filter(ref => mainFrame(ref) && ref.role === 'link' && sameOrigin(ref.href)
            && chosenAddress && address(ref.href)?.href === chosenAddress.href);
        } else {
          refs = named.length === 1 && mainFrame(named[0]) && ['link', 'tab', 'menuitem'].includes(named[0].role)
            && (!['tab', 'menuitem'].includes(element.kind) || named[0].role === element.kind)
            && (!(typeof named[0].href === 'string' && named[0].href.trim()) || sameOrigin(named[0].href)) ? named : [];
        }
        if (found.truncated === true || refs.length !== 1) {
          // Measurement only: do not choose a representative from several matching controls.
          ambiguity = found.truncated === true ? 'truncated' : named.length === 0 ? 'none_found'
            : isLink && named.length > 1 && refs.length === named.length ? 'same_address' : 'mixed';
          return { back: 'target_ambiguous' };
        }
        return { command: bindCommand({ op: 'clickPhrase', target: refs[0].ref, phrase: element.label }), href: refs[0].href ?? null };
      };
      // CLICKCAP36 (F3): a capped ambiguity retry's key carries `pick`, which gear 1's pick never does; the cap names the
      // control APC listed for that pick (`target`: its own label, type and address; else the request's words, above)
      // and a different key does not make a different control. On the capped address gear 1's
      // actual target is compared with it before any send. Both addresses known: the same address is the same target
      // whatever the words, and a phrase press of the target's own name is handed back too (APC chooses among
      // same-named controls). Otherwise the same name, or one that cannot be told apart (one holds the other's words,
      // as a clipped or partial name does), or no name, is handed back.
      const sameAsPicked = (href, scanned) => {
        const target = cappedControl;
        if (!target || cappedClick.at !== current.state.url || commands[0].op !== 'clickPhrase') return false;
        const mine = href ? absolute(href, current.state.url) : null;
        // APC lists at most 200 characters of a candidate's address: one that long cannot be compared whole.
        const theirs = target.type === 'link' && typeof target.href === 'string' && target.href.length < 200 ? absolute(target.href, cappedClick.at) : null;
        if (mine && theirs) return mine === theirs || (!scanned && routeWords(commands[0].phrase) === routeWords(target.label));
        const words = value => routeWords(value).split(' ').filter(Boolean);
        const theirWords = words(target.label);
        return !theirWords.length || [element?.label, commands[0].phrase].some(name => {
          const mineWords = words(name);
          return mineWords.length > 0 && (mineWords.every(word => theirWords.includes(word)) || theirWords.every(word => mineWords.includes(word))
            || mineWords.join(' ').startsWith(theirWords.join(' ')) || theirWords.join(' ').startsWith(mineWords.join(' ')));
        });
      };
      // Non-link controls qualify as navigation only through one exact scanned navigation-role ref.
      let resolved = false;
      if (isListedClick && (duplicate || !isLink)) {
        const target = await resolveTarget();
        if (target.back) return back(target.back, { reply: true });
        if (sameAsPicked(target.href, true)) return back('repeat_click_same_address');
        command = target.command; stepClass = 'navigate'; resolved = true;
      } else if (sameAsPicked(isLink ? element.href : null, false)) return back('repeat_click_same_address');
      else command = bindCommand(commands[0]);
      if (!['read', 'navigate'].includes(stepClass)) return back('step_class');
      let answerToAct, grade, code;
      for (let attempt = 0; attempt < 2; attempt++) {
        const beforeAct = early();
        if (beforeAct) return back(beforeAct);
        cached = null; pageNow = ''; sends++; acted ||= stepClass !== 'read';
        if (attempt === 0) totals.carried++;
        answerToAct = await sendBatch([command]);
        reply = answerToAct?.replies?.[0];
        texts = typeof answerToAct?.texts?.[0] === 'string' ? [answerToAct.texts[0]] : [];
        grade = gradePiece({ commands: [command], replies: [reply] });
        code = ownCode(answerToAct);
        if (answerToAct?.revoked === true || code === 'owner_revoked') return back('owner_revoked', { reply: true });
        if (code === 'document_changed') return back('document_changed', { reply: true });
        // The guard proved no press occurred. One scan and one target retry may recover a unique words click;
        // scanned targets and a second refusal are never retried or silently recovered by words.
        if (attempt === 0 && isListedClick && !resolved && command.target === undefined
          && reply?.code === 'commit_guard_refused' && reply.refused === 'role_not_navigation') {
          const target = await resolveTarget();
          if (target.back) return back(target.back, { reply: true });
          command = target.command; resolved = true;
          continue;
        }
        break;
      }
      held = grade.status === 'done';
      if (held) totals.held++;
      // A revocation cannot be followed by another owner call. Every other settled command gets a fresh LOOK,
      // including one that refused or found nothing; the refusal remains the plan's stop reason.
      if (answerToAct?.revoked === true || code === 'owner_revoked') return back('owner_revoked', { reply: true });
      const afterAct = early();
      if (afterAct) return back(grade.status === 'done' ? afterAct : code ?? grade.why, { reply: true });
      const next = await askLook();
      if (grade.status !== 'done') return back(code ?? grade.why ?? 'not_ok', { reply: true });
      if (next.back) return back(next.back, { reply: true });
      // A held act that landed on an untouched document is done. Its page-load banner belongs to the next piece.
      if (hasDialog(next.fresh) && stepClass !== 'read' && sameDocumentIdentity(current.identity, next.fresh.identity)) return back('dialog');
      const afterFresh = early();
      if (afterFresh) return back(afterFresh);
      if (chosen.op === 'CLICK') {
        const pair = questionPair(next.fresh, goal);
        // Reach runs first. A reached piece spends no calls on measurement; an unreached one can spend only the
        // remaining time of this one deadline, never a second three-second post-act wait.
        const deadline = clock() + Math.min(3000, remainingMs());
        const observed = await observeChoices([pair.alone], deadline);
        if (observed.ran) {
          const choice = observed.answers ? readObserved(observed.answers[0], pair.alone, pair.elements, pair.ops) : { op: 'INVALID', confidence: 0 };
          confidenceReached = scored(choice);
          reached = choice.op === 'DONE' && confidenceReached >= doneConfidence;
          totals[reached ? 'reached' : 'unreached']++;
          const afterReach = early();
          if (afterReach) return back(afterReach);
          if (!reached) {
            const measured = observed.timedOut || !(deadline > clock()) ? null
              : await observeChoices([pair.question, pair.alone], deadline);
            wouldStep = wouldCarry(measured?.answers, pair, next.fresh);
            const afterMeasurement = early();
            if (afterMeasurement) return back(afterMeasurement);
          }
        }
      }
      const beforeDone = early();
      if (beforeDone) return back(beforeDone);
      return result('done');
    } catch {
      cached = null;
      return back(asked && !acted ? 'chooser_invalid' : 'not_ok');
    }
  }
  return { carry, resumeLook, testReach, observeLook, invalidateLook: () => { cached = null; },
    // stepper-gears-answer only: the current full LOOK, when nothing acted since it was taken.
    ...(reportOp === true ? { held: () => cached ? { state: cached.state, identity: { ...cached.identity } } : null } : {}),
    finishPlan: () => { countBack('pieces_done'); },
    receipt: () => structuredClone(totals) };
}
