import { gearObservations } from './pure/gearbox.mjs';

// Invocation-local shadow evidence. No I/O, clock, page words or controller state.
export function createDriveObservations({ class: modelClass = 'unknown', declaredEffort = null } = {}) {
  let conditions = null, describe = null, read = null, since = null, origin = null;
  let familiarSite = false, readinessWaitMs = 0, busyRefusals = 0;
  let before = null, after = null, lookMs = null, missingMs = false;
  const ms = value => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.min(value, 86_400_000) : null;
  const originOf = value => { try { return new URL(value).origin; } catch { return null; } };
  return {
    begin(modelDigest) { before = modelDigest ?? null; after = null; lookMs = null; missingMs = false; },
    observe(commands, result) {
      const replies = result.replies ?? [];
      // A batch may expose identity only in its final describe, after navigate readiness.
      const identity = replies.map(r => r?.confirm?.since ?? r?.model?.since ?? r?.view?.since).findLast(Number.isFinite);
      if (identity !== undefined && identity !== since) {
        readinessWaitMs = 0; busyRefusals = 0; describe = null; read = null;
        since = identity;
      }
      let looked = false;
      for (const [i, reply] of replies.entries()) {
        if (!reply || typeof reply !== 'object') continue;
        const model = reply.model ?? reply.view?.model;
        const nextOrigin = originOf(model?.url ?? reply.page?.url);
        if (nextOrigin !== null && nextOrigin !== origin) { origin = nextOrigin; familiarSite = false; }
        const waited = ms(reply.readiness?.waitedMs);
        if (waited !== null) readinessWaitMs = Math.min(86_400_000, readinessWaitMs + waited);
        if (reply.ok === false && (reply.code === 'page_busy' || reply.reason === 'page_busy')) busyRefusals = Math.min(10_000, busyRefusals + 1);
        // The pure observer counts act/read kinds; subject and word conditions add no work.
        if (Array.isArray(reply.task) && reply.taskIgnored !== true) conditions = reply.task.map(c => ({ kind: c?.kind }));
        if ((Array.isArray(reply.bundled) && reply.bundled.some(m => m?.source === 'history' && ['clickPhrase', 'check', 'fill'].includes(m.op)))
          || (Array.isArray(reply.recipes) && reply.recipes.length > 0)
          || (reply.confirm?.source === 'learned' && reply.confirm.by !== 'shape')) familiarSite = true;
        if (model && typeof model === 'object') {
          describe = { linksTotal: model.linksTotal, activationsCapped: model.activationsCapped, fieldsCapped: model.fieldsCapped };
        }
        const op = commands[i]?.op;
        if (op === 'describe' || op === 'read') {
          looked = true;
          if (op === 'describe') after = null;
          if (model && typeof model.modelDigest === 'string') after = model.modelDigest;
          if (op === 'read' && typeof reply.text === 'string') {
            // Retain lengths only; the sidecar observer never retains the read's words.
            read = { of: reply.of ?? (reply.more ? (reply.more.from ?? 0) + (reply.more.characters ?? 0) : reply.text.length) };
          }
        }
      }
      if (looked) {
        const elapsed = ms(result.ms);
        if (elapsed !== null) lookMs = Math.min(86_400_000, (lookMs ?? 0) + elapsed);
        // A missing attempt's time makes the whole step's measured cost unavailable.
        if (elapsed === null) missingMs = true;
      }
    },
    signal() {
      return gearObservations({ conditions, class: modelClass, describe, read, familiarSite,
        readinessWaitMs, busyRefusals, declaredEffort, modelDigestBefore: before, modelDigestAfter: after, lookMs: missingMs ? null : lookMs });
    },
  };
}
