import { encodeFinalFinishWire, encodeFinalFinishOwnerChanged } from './final-finish-transport.mjs';
import { finishMissingWords } from './finish-missing-read.mjs';
import { leverEnabled } from './apc-lever-context.mjs';
// Socket delivery seam, deliberately independent of browser startup. A raw
// caller receives the projected structured payload. Compact presentation is
// generated from the scrubbed answer and never becomes journal evidence.
import { projectActReceipt } from './apc-receipt-projection.mjs';
import { projectActReceiptMarked } from './apc-receipt-marks.mjs';
import { encodeTaskReply, measureTaskDone } from './task-reply-codec.mjs';
import { runWithLeverDecisions, leverReplyCandidates, leverControlReply } from './apc-lever-context.mjs';
import { prepareEvalSource } from './apc-eval-source.mjs';
import { waitTruth } from './apc-agent-command.mjs';
import { projectFreshness } from './page-freshness-projection.mjs';
import { verificationSay } from './pure/person-can-solve.mjs';
import { coveredSay } from './pure/route-order.mjs';
import { opCardSay } from './pure/op-cards.mjs';
import { renderAnswer } from '../research/experiments/exp239-warm-session-owner/client-render.mjs';

const anonymousReaders = new WeakMap();
let anonymousReaderSequence = 0;

export async function deliverAgentReply({ socket, payload, stamp, correlationId = null, history,
  mode, command, taskLinksProjection = null, taskLine = null, consumerId = null, deliveryTimeoutMs = 1000, revision = null, viewCommand = null, scrub = value => value, offer = null, onPrepared = null, finalize = null,
  onFinalized = null, continuationForReply = null, finalFinishOwnerChanged = null, freshnessGuard = null, finishScreenGuard = null,
  missingReadForReply = null, frameWarmReply = null,
  deltasEnabled = leverEnabled('describe-deltas'), onDelta = null, onDeltaCandidate = null, onReplyBytes = null, onDelivery = null, decisions = null, outputPrefix = '', onShadow = null, shadowDecisions = decisions, readerPolicy = null, onFire = null, sessionNote = null, refusalNext = null }) {
  const report = command?.op === 'taskReport';
  let offered = null, preparationDone = false, deliveryReported = false, finalizedTaskDone;
  const altered = new Map();
  const delivery = { bytes: 0, wireBytes: null, fullRenderBytes: null, deltaDeliveredBytes: null, compactText: null, fullCompactText: null };
  const reportDelivery = delivered => {
    if (deliveryReported) return;
    deliveryReported = true;
    const deliveredAt = new Date().toISOString();
    if (delivered) for (const [id, reason] of altered) { try { onFire?.(id, reason); } catch {} }
    try { onDelivery?.({ ...delivery, delivered, deliveredAt }); } catch { /* telemetry never changes delivery */ }
    // Legacy hook now runs at the delivery boundary too, never at preparation.
    try { onReplyBytes?.(delivery.bytes, { ...delivery, delivered, deliveredAt }); } catch { /* telemetry only */ }
  };
  const ready = () => {
    if (preparationDone) return;
    preparationDone = true;
    try { onPrepared?.(); } catch { /* an internal readiness hook cannot break delivery */ }
  };
  const reset = () => { try { if (!report) history.reset(); } catch { /* failed delivery cannot escape the seam */ } };
  const confirm = success => {
    try { Promise.resolve(offered?.delivered(success)).catch(() => {}); } catch { /* discovery never breaks delivery */ }
  };
  try {
    if (socket.destroyed || socket.writableEnded) { reset(); return false; }
    // WAITTRUTH0101: a wait without text says how long it took, and when it returned on quiet or its time was cut (this copy only).
    if (command?.op === 'waitFor' || command?.op === 'settle') payload = waitTruth(command, payload);
    // Control-arm eval eligibility is a parse/compile-only probe. Expressions
    // already receive main's return wrapper; only body+auto-return is a shadow.
    if (command?.op === 'eval' && (payload?.ok === true || /^eval (?:returned nothing|ran but returned no value):/u.test(payload?.error ?? '')) && onShadow
      && shadowDecisions?.some(row => row.lever === 'TU-EVAL1' && !row.enabled)) {
      const given = typeof command.source === 'string' ? command.source : command.expression;
      if (typeof given === 'string' && given.trim() && given.length <= 4096) {
        const candidate = await prepareEvalSource(given, { maxLength: 4096 });
        if (candidate.form === 'body+auto-return') {
          try { onShadow('TU-EVAL1', 'shadow:eval-autoreturn'); } catch { /* diagnostics only */ }
        }
      }
    }
    // Project only the delivery copy, after the owner has finished using full
    // destinations for follow, landing detection, task state and journaling.
    let reply = JSON.parse(JSON.stringify({ ...projectActReceiptMarked(payload, command, viewCommand),
      ...(correlationId === null ? {} : { id: correlationId }), ...stamp }));
    const shownTask = taskLine ? projectActReceipt({ text: taskLine }, command).text : null;
    // Discovery matches the owner's unprojected landing; only the delivered
    // copy is projected.
    const observed = { ...payload, ...stamp };
    if (offer && observed.ok === true && (['navigate', 'describe'].includes(command?.op)
      || observed._landed || observed.view?.op === 'describe' || observed.recipes?.length)) {
      try { offered = await offer({ command, reply: JSON.parse(JSON.stringify(observed)) }); } catch { /* discovery never breaks a page reply */ }
    }
    // Synchronous proof/emission boundary after all asynchronous discovery.
    // The callback owns generation checks; no await separates it from write.
    if (finalize) {
      const { taskDone, ...baseline } = finalize(payload);
      // The finalizer has already bounded this member. Receipt projection can
      // strip query data or expand Unicode URLs, so project only the baseline.
      finalizedTaskDone = JSON.stringify(taskDone);
      reply = JSON.parse(JSON.stringify({ ...projectActReceiptMarked(baseline, command, viewCommand),
        ...(correlationId === null ? {} : { id: correlationId }), ...stamp,
        ...(taskDone === undefined ? {} : { taskDone }) }));
    }
    // A notice is one operation's metadata, never a durable claim about the
    // next task/document. Recheck after awaited discovery, immediately before render/write.
    if (Object.hasOwn(reply, 'freshness')) {
      let freshness = null;
      try { if (freshnessGuard?.() === true) freshness = projectFreshness(reply.freshness); } catch { /* silent */ }
      if (freshness) reply.freshness = freshness;
      else delete reply.freshness;
    }
    // Output-only link projection follows all admission/recipe/finish consumers.
    // No await intervenes before history/render/write; policy keeps payload.
    if (taskLinksProjection) reply = taskLinksProjection(reply, value =>
      scrub(JSON.parse(JSON.stringify(projectActReceiptMarked(value, command, viewCommand)))));
    ready();
    if (socket.destroyed || socket.writableEnded) { confirm(false); reset(); return false; }
    // VERIFYSAY01428: a verification check that stands beside a reply is named on this delivered copy only
    // (src/pure/person-can-solve.mjs), before a model rule's words: a rule never speaks over a next.
    reply = verificationSay(command, reply);
    reply = coveredSay(reply); // ROUTEORDER01015 (census #21): a dialog over the control says the keyboard and dismiss, never nothing
    reply = opCardSay(command, reply); // BROKERHELP1812: a refused broker op says its next step or shows its example; a listing says how an entry is used (this copy only)
    // MODELRULES32: a model rule's words go on this delivered copy only; the owner's answer never holds them.
    const ruledNext = refusalNext?.(reply) ?? null;
    if (ruledNext !== null) reply.next = ruledNext;
    // Sample the final owner's read once, after async offers and the finalizer.
    // Only the delivered copy gets the wording. The owner and journal keep the verdict they made.
    const finalizedReply = reply;
    let missingRead = null;
    if (command?.op === 'finish' && missingReadForReply && finalFinishOwnerChanged === null) {
      try { missingRead = missingReadForReply(reply); } catch { /* unavailable diagnostic */ }
      reply = finishMissingWords(reply, missingRead);
    }
    // Discovery renders its structured recipes once, in the appended block.
    // Raw JSON still contains the complete projection and framing.
    const presented = offered && reply.recipes || reply.taskDone ? { ...reply } : reply;
    if (offered && reply.recipes) { delete presented.recipes; delete presented.recipesNote; delete presented.recipesMore; }
    // D-302 exempts only taskDone. Keep _presentation and every other field
    // free of duplicate proof bytes; the client appends the member once.
    if (reply.taskDone) delete presented.taskDone;
    let delta = null;
    // The request owns one immutable reader/decision snapshot, including
    // across an awaited offer and any later caller collision.
    // Resolve after awaited discovery, so a quarantined reader cannot consume a base. Anonymous/ambiguous callers may use only
    // their own live stream's delivered base, never another reader on the label.
    const reader = readerPolicy?.() ?? { consumerId, deltasEnabled };
    let anonymous = anonymousReaders.get(socket);
    if (!reader.consumerId && !anonymous) {
      anonymous = { id: `affordance-stream:${++anonymousReaderSequence}`, calls: 0 };
      anonymousReaders.set(socket, anonymous);
    }
    const historyConsumer = reader.consumerId ?? anonymous.id;
    // Internal compatibility probes do not advance the reader's baseline.
    const call = command?.op === 'hello' || report ? 0 : reader.consumerId
      ? history.noteCall(historyConsumer) : ++anonymous.calls;
    const explicitDelta = command?.op === 'describe' && command.delta === true && command.identityId === undefined;
    const controls = [];
    for (const [id, reason] of leverReplyCandidates(payload)) {
      if (!shadowDecisions?.some(row => row.lever === id && row.enabled)) continue;
      controls.push({ id, reason, controlReply: leverControlReply(payload, id) });
    }
    const prepare = () => !report && (mode === 'compact-v1' || command?.op === 'describe' || reply.view?.op === 'describe')
      ? history.prepare(command, presented, { revision, viewCommand, consumerId: mode === 'compact-v1' ? historyConsumer : null,
        deliveryStream: mode === 'compact-v1' ? socket : null, call, deltasEnabled: explicitDelta || reader.deltasEnabled, onDeltaCandidate,
        onDelta: value => { delta = value; onDelta?.(value); } }) : null;
    const prepared = decisions ? runWithLeverDecisions(decisions, prepare) : prepare();
    const rendered = mode === 'compact-v1' ? prepared : null;
    return await new Promise(resolve => {
      let finished = false, deadline;
      const finish = success => {
        if (finished) return;
        finished = true;
        clearTimeout(deadline);
        socket.off('close', closed);
        try { if (success) rendered?.commit(); } catch { success = false; }
        if (!success) reset();
        confirm(success);
        reportDelivery(success);
        resolve(success);
      };
      const closed = () => finish(false);
      socket.once('close', closed);
      deadline = setTimeout(() => finish(false), deliveryTimeoutMs);
      try {
        // MODELRULES32: a rule's session note is a line of its own after the page's words; claimed here, at the write.
        const note = sessionNote?.() ?? null;
        const suffix = `${offered ? `\n${offered.text}` : ''}${shownTask ? `\n${shownTask}` : ''}${note === null ? '' : `\n${note}`}`;
        const presentation = rendered ? scrub({ text: `${rendered.text}${suffix}` }) : null;
        const notedField = note !== null && !presentation ? { sessionNote: note } : {};
        if (typeof presentation?.text === 'string') {
          delivery.compactText = presentation.text;
          // Client text mode writes one newline after this exact rendered text.
          delivery.bytes = Buffer.byteLength(`${outputPrefix}${presentation.text}\n`);
          if (delta) {
            const fullText = rendered.fullText;
            const full = scrub({ text: `${fullText}${suffix}` });
            delivery.fullCompactText = typeof full?.text === 'string' ? full.text : null;
            delivery.fullRenderBytes = typeof full?.text === 'string' ? Buffer.byteLength(`${outputPrefix}${full.text}\n`) : null;
            delivery.deltaDeliveredBytes = delivery.bytes;
          }
        }
        const offeredFields = offered ? { ...(offered.recipes.length ? { recipes: scrub(offered.recipes) } : {}), recipesNote: offered.note,
          ...(offered.more ? { recipesMore: offered.more } : {}) } : {};
        const outgoing = { ...reply,
          ...offeredFields, ...notedField,
          ...(presentation ? { _presentation: presentation } : {}) };
        // A page can change while an offer is being prepared. Only the native finish
        // that read these positions can keep its proof on the bytes about to be sent.
        if (command?.op === 'finish' && Object.hasOwn(outgoing, 'screenProof')) {
          let current = false;
          try { current = finishScreenGuard?.(outgoing) === true; } catch { /* uncertain */ }
          if (!current) delete outgoing.screenProof;
        }
        // Check the actual outgoing member, after presentation/framing, in
        // both representations. Refusals have no total byte ceiling (INT r7);
        // reject malformed/changed members, never trim a finalized requirement.
        if (finalizedTaskDone !== undefined && (JSON.stringify(outgoing.taskDone) !== finalizedTaskDone
          || !measureTaskDone(outgoing.taskDone).pass)) throw new TypeError('invalid taskDone emission');
        // Only the owner-supplied callback can issue private transport metadata;
        // no similarly named field in a page/reply is consulted.
        const wireAnswer = finalize && outgoing.taskDone ? encodeTaskReply(outgoing) : outgoing;
        const encoded = finalFinishOwnerChanged !== null
          ? encodeFinalFinishOwnerChanged(outgoing, finalFinishOwnerChanged)
          : encodeFinalFinishWire(wireAnswer, continuationForReply?.() ?? null, missingRead);
        const wire = `${frameWarmReply ? frameWarmReply(encoded) : encoded}\n`;
        // Noncompact clients render without a policy envelope. Use that exact
        // renderer/context for both arms; raw JSON clients declare raw-v1.
        const visible = answer => mode === 'raw' || mode === 'raw-v1'
          ? `${JSON.stringify(answer)}\n`
          : `${outputPrefix}${runWithLeverDecisions([], () => renderAnswer(command?.op, answer, { verbose: true }))}\n`;
        const deliveredText = presentation ? `${outputPrefix}${presentation.text}\n` : visible({ ...reply, ...offeredFields, ...notedField });
        delivery.bytes = Buffer.byteLength(deliveredText);
        delivery.renderedText = deliveredText;
        delivery.comparisons = {};
        // Compare the selected delivered observation with its lever-off
        // projection. Preparation alone never fires; socket failure discards all.
        for (const { id, reason, controlReply } of controls) {
          const presentedControl = finishMissingWords(controlReply, missingRead);
          const control = JSON.parse(JSON.stringify({ ...projectActReceipt(presentedControl, command, viewCommand),
            ...(correlationId === null ? {} : { id: correlationId }), ...stamp }));
          if (mode === 'compact-v1' && offered && control.recipes) { delete control.recipes; delete control.recipesNote; delete control.recipesMore; }
          if (ruledNext !== null) control.next = ruledNext;
          const off = shadowDecisions.map(row => row.lever === id ? { ...row, enabled: false } : row);
          const controlText = mode === 'compact-v1' ? runWithLeverDecisions(off, () => rendered.renderCounterfactual(control)) : null;
          const controlDelivered = mode === 'compact-v1'
            ? `${outputPrefix}${scrub({ text: `${controlText}${suffix}` })?.text}\n`
            : visible({ ...control, ...offeredFields, ...notedField });
          const changed = deliveredText !== controlDelivered;
          delivery.comparisons[id] = { bytes: delivery.bytes, controlBytes: Buffer.byteLength(controlDelivered), equal: !changed };
          if (changed) altered.set(id, reason);
        }
        if (delta && rendered) {
          const fullDelivered = `${outputPrefix}${scrub({ text: `${rendered.fullText}${suffix}` })?.text}\n`;
          delivery.comparisons['describe-deltas'] = { bytes: delivery.bytes, controlBytes: Buffer.byteLength(fullDelivered), equal: deliveredText === fullDelivered };
          if (deliveredText !== fullDelivered) altered.set('describe-deltas', 'describe-difference');
        }
        delivery.wireBytes = Buffer.byteLength(wire);
        // TUILAYOUT21: observe only the validated final reply; never change delivery.
        try { onFinalized?.(finalizedReply, outgoing, missingRead); } catch { /* display telemetry never changes the reply */ }
        socket.write(wire, error => finish(!error));
      } catch { finish(false); }
    });
  } catch { confirm(false); reset(); return false; }
  finally { ready(); reportDelivery(false); }
}
