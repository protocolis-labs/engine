import { leverEnabled } from './apc-lever-context.mjs';
import { renderAnswer, appendReplyNotices } from '../research/experiments/exp239-warm-session-owner/client-render.mjs';
import { projectReceiptText, projectReceiptUrls } from './apc-receipt-projection.mjs';
import { projectFreshness } from './page-freshness-projection.mjs';
import { formatFreshnessLine } from './pure/page-freshness.mjs';

// The renderer's describe freshness line (client-render renderAnswer), added to a
// delivery once: never twice, and not when the text already carries it as a
// delta's added line.
const describeFreshnessLine = freshness => freshness === undefined ? null : formatFreshnessLine(projectFreshness(freshness));
const withFreshnessLine = (text, line) => typeof text !== 'string' || !line
  || text.split('\n').some(shown => shown === line || shown === '+ ' + line) ? text : `${text}\n${line}`;

// Owner-private document evidence; symbols never enter JSON or the journal.
export const DESCRIBE_REVISION = Symbol('describeRevision');
const always = line => /^(?:page |wall:|query |dialog |alert |readiness |busy$|links:|\d+\+? more links |\{)/u.test(line);
const recovery = '; {"full":true} shows all';

function projectDescribeReceipt(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return projectReceiptUrls(value);
  if (!Array.isArray(value.failedCalls)) return projectReceiptUrls(value);
  // The owner has already masked these root server diagnostics. Their query
  // is part of the diagnostic (for example, page=null), while nested values
  // named failedCalls remain ordinary receipt metadata.
  const { failedCalls, ...receipt } = value;
  const projected = projectReceiptUrls(receipt);
  if (Array.isArray(failedCalls)) projected.failedCalls = failedCalls;
  return projected;
}

function projectDescribeLines(text) {
  // Renderer metadata is a JSON line. It may contain the root failed-call
  // diagnostics, whose masked query is meaningful; receipt text projection
  // must never parse across its JSON punctuation. Legacy JSON is reprojected
  // structurally so nested receipt URLs still redact correctly.
  return text.split('\n').map(line => {
    if (!line.startsWith('{')) return projectReceiptText(line);
    try { return JSON.stringify(projectDescribeReceipt(JSON.parse(line))); }
    catch { return projectReceiptText(line); }
  }).join('\n');
}

// Ordered line diff (including multiplicity/reordering), not a set of lines.
// Status and unrecognised structured metadata are always repeated in full.
export function renderDescribeDelta(previousText, currentText, callsAgo) {
  // Defense in depth for older/raw histories, including removed lines and
  // every full/unchanged/size-bounded fallback below.
  previousText = projectDescribeLines(previousText);
  currentText = projectDescribeLines(currentText);
  const before = previousText.split('\n').filter(line => !always(line));
  const after = currentText.split('\n').filter(line => !always(line));
  const missingStatus = previousText.split('\n').filter(always);
  const status = currentText.split('\n').filter(always);
  // Multiset subtraction preserves repeated status lines that disappeared.
  for (const line of status) {
    const index = missingStatus.indexOf(line);
    if (index !== -1) missingStatus.splice(index, 1);
  }
  const shorter = delta => Buffer.byteLength(delta) < Buffer.byteLength(currentText) ? delta : currentText;
  if (previousText === currentText) {
    return shorter([`unchanged since your last describe (${callsAgo} calls ago)${recovery}`, ...status].join('\n'));
  }
  const lines = [`changed since your last describe (${callsAgo} calls ago)${recovery}`, ...status,
    ...missingStatus.map(line => `- ${line}`)];
  // Keep work bounded even for unusually large caller-supplied models.
  if (before.length * after.length > 250_000) {
    return shorter([...lines, ...before.map(line => `- ${line}`), ...after.map(line => `+ ${line}`)].join('\n'));
  }
  const lcs = Array.from({ length: before.length + 1 }, () => new Uint16Array(after.length + 1));
  for (let i = before.length - 1; i >= 0; --i) for (let j = after.length - 1; j >= 0; --j) {
    lcs[i][j] = before[i] === after[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
  }
  let i = 0, j = 0;
  while (i < before.length || j < after.length) {
    if (i < before.length && j < after.length && before[i] === after[j]) { ++i; ++j; }
    else if (i < before.length && (j === after.length || lcs[i + 1][j] >= lcs[i][j + 1])) lines.push(`- ${before[i++]}`);
    else lines.push(`+ ${after[j++]}`);
  }
  return shorter(lines.join('\n'));
}

// One instance per live owner. Never persisted: restart, lost document or
// unknown navigation identity means a full observation. Only compact CLI
// deliveries seed history; raw JSON and verbose consumers cannot consume it.
export function createDescribeHistory({ maximum = 32 } = {}) {
  // Shadow observations have their own eviction budget; telemetry must never
  // evict a base an active legacy reader can still consume.
  const lane = () => ({ snapshots: new Map(), inFlight: new Map(), masking: new Map(), generation: 0 });
  const active = lane(), shadow = lane();
  const calls = new Map();
  const noteCall = (consumerId = null) => {
    const count = (calls.get(consumerId) ?? 0) + 1;
    calls.set(consumerId, count); return count;
  };
  let generation = 0;
  const reset = () => {
    for (const state of [active, shadow]) { state.snapshots.clear(); state.inFlight.clear(); state.masking.clear(); }
    generation++;
  };
  return {
    reset,
    noteCall,
    prepare(command, answer, { revision = null, viewCommand = null, consumerId = null,
      deliveryStream = null, call = noteCall(consumerId), deltasEnabled = leverEnabled('describe-deltas'), onDelta = null, onDeltaCandidate = null } = {}) {
      const state = deltasEnabled ? active : shadow;
      const { snapshots, inFlight, masking } = state;
      let startedGeneration = generation, startedLaneGeneration = state.generation;
      let pending = null;
      let fullDescribeText = null;
      let counterfactualDescribe = (_op, value) => renderAnswer('describe', projectDescribeReceipt(value));
      const describeBody = (op, value) => {
        // Project before rendering can clip a link's query delimiter away,
        // and store only projected lines. Root server diagnostics are already
        // masked and retain their query; never scan rendered JSON metadata.
        const text = renderAnswer('describe', projectDescribeReceipt(value));
        fullDescribeText = text;
        if (value?.ok !== true || !value.model) return text;
        if (revision === null) { reset(); return text; }
        const page = JSON.stringify([revision, value.model.url, op.identityId ?? null]);
        const classification = JSON.stringify((value.model.fields ?? []).map(field =>
          [field.label, field.name, field.frame, field.type, field.sensitiveKind, field.value === '[masked]']));
        // A newly masked field invalidates ALL scopes and readers, including
        // pending writes. Never resurrect an older plaintext scope later.
        if ([active, shadow].some(lane => lane.masking.has(page) && lane.masking.get(page) !== classification)) reset();
        masking.set(page, classification);
        if (masking.size > Math.max(1, maximum)) {
          snapshots.clear(); inFlight.clear(); masking.clear(); state.generation++;
          masking.set(page, classification);
        }
        startedGeneration = generation; startedLaneGeneration = state.generation;
        if (typeof consumerId !== 'string' || !consumerId.trim()) return text;
        const key = JSON.stringify([consumerId, page, op.query ?? null, op.links ?? null]);
        const outstanding = inFlight.get(key) ?? [];
        // Writes on one stream arrive in order even when their callbacks lag.
        // Different connections sharing a reader have no such ordering proof.
        const uncertain = outstanding.some(entry => entry.uncertain || deliveryStream === null
          || entry.deliveryStream !== deliveryStream);
        if (uncertain) {
          snapshots.delete(key);
          for (const entry of outstanding) entry.uncertain = true;
        }
        const alternate = (state === active ? shadow : active).snapshots.get(key);
        const ownPrevious = outstanding.at(-1) ?? snapshots.get(key);
        const previous = uncertain ? null : command.delta === true && alternate
          && (!ownPrevious || alternate.call > ownPrevious.call) ? alternate : ownPrevious;
        pending = { key, text, call, deliveryStream, uncertain };
        counterfactualDescribe = (controlOp, value) => {
          const full = renderAnswer('describe', projectDescribeReceipt(value));
          return deltasEnabled && previous && controlOp.full !== true
            ? renderDescribeDelta(previous.text, full, call - previous.call) : full;
        };
        const candidate = previous && op.full !== true ? renderDescribeDelta(previous.text, text, call - previous.call) : text;
        if (candidate !== text) onDeltaCandidate?.({ before: text, after: candidate });
        const rendered = deltasEnabled ? candidate : text;
        if (rendered !== text) onDelta?.({ before: text, after: rendered });
        return rendered;
      };
      // The task-condition notice and the freshness notice are one-call events,
      // not page observations (0.10.2 kept its loss notices out the same way).
      // Keep them out of history so neither a + addition nor a later - removal
      // replays them; append them to this delivery only, after any page delta,
      // in the renderer's order (the notice, then the freshness line).
      // (TOOLASK: an outside agent's statement note and its one ask are one-call lines too.)
      const withOneCallLines = (text, { taskConditionNotice, statedNote, statedAsk, freshness }) => withFreshnessLine(
        appendReplyNotices(text, projectReceiptUrls({ taskConditionNotice, statedNote, statedAsk })), describeFreshnessLine(freshness));
      const describe = (op, value) => {
        const { taskConditionNotice, statedNote, statedAsk, freshness, ...body } = value ?? {};
        const rendered = describeBody(op, body);
        fullDescribeText = withOneCallLines(fullDescribeText, { taskConditionNotice, statedNote, statedAsk, freshness });
        return withOneCallLines(rendered, { taskConditionNotice, statedNote, statedAsk, freshness });
      };
      const counterfactualWithOneCallLines = (op, value) => {
        const { taskConditionNotice, statedNote, statedAsk, freshness, ...body } = value ?? {};
        return withOneCallLines(counterfactualDescribe(op, body), { taskConditionNotice, statedNote, statedAsk, freshness });
      };
      const { view, ...own } = answer ?? {};
      let text = command?.op === 'describe' ? describe(command, own) : renderAnswer(command?.op, own);
      let fullText = command?.op === 'describe' ? fullDescribeText : text;
      if (view && typeof view === 'object') {
        const { op, ...value } = view;
        const renderedView = op === 'describe' ? describe(viewCommand ?? {}, value)
          : renderAnswer(op === 'text' ? 'read' : op, value);
        text += `\n— ${op}:\n${renderedView}`;
        fullText += `\n— ${op}:\n${op === 'describe' ? fullDescribeText : renderedView}`;
      }
      // The wire seam prepares immediately before socket.write. Plain callers
      // of prepare do not claim a delivery until they explicitly commit it.
      if (pending && deliveryStream !== null) {
        const outstanding = inFlight.get(pending.key) ?? [];
        outstanding.push(pending);
        inFlight.set(pending.key, outstanding);
      }
      return {
        text, fullText,
        // Counterfactual rendering uses this exact pre-delivery base without
        // advancing calls, reserving writes, or changing masking/history.
        renderCounterfactual(value) {
          const { view, ...own } = value ?? {};
          let result = command?.op === 'describe' ? counterfactualWithOneCallLines(command, own) : renderAnswer(command?.op, own);
          if (view && typeof view === 'object') {
            const { op, ...answer } = view;
            result += `\n— ${op}:\n${op === 'describe' ? counterfactualWithOneCallLines(viewCommand ?? {}, answer)
              : renderAnswer(op === 'text' ? 'read' : op, answer)}`;
          }
          return result;
        },
        // Called only after the socket accepts this reply. A failed delivery
        // invalidates pending baselines too. A later commit never rolls back
        // a newer observation of the same key.
        commit() {
          if (!pending || startedGeneration !== generation || startedLaneGeneration !== state.generation) return;
          const outstanding = inFlight.get(pending.key);
          if (outstanding) {
            // A later successful write on the same stream establishes all
            // preceding writes, regardless of callback completion order.
            const remaining = outstanding.filter(entry => entry !== pending
              && (pending.uncertain || entry.deliveryStream !== pending.deliveryStream || entry.call > call));
            if (remaining.length) inFlight.set(pending.key, remaining);
            else inFlight.delete(pending.key);
          }
          if (pending.uncertain) return;
          if ((snapshots.get(pending.key)?.call ?? -1) > call) return;
          snapshots.delete(pending.key);
          snapshots.set(pending.key, pending);
          while (snapshots.size > maximum) snapshots.delete(snapshots.keys().next().value);
        },
      };
    },
  };
}
