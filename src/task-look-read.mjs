import { facetsInDocument, facetNameScore } from './browser-page-facets.mjs';
import { extractInDocument } from './browser-page-surface-actions.mjs';
import { taskLookInDocument } from './browser-page-tasklook.mjs';
import { ARIA_ENGINE_INSTALL } from './vendor/playwright-aria/aria-engine.generated.mjs';
import { taskProofReadInDocument } from './browser-page-task-proof-read.mjs';

// Ports are isolated-world reads only. In particular, never use facetsOnPage:
// its wider background deadline is inappropriate for an op-scoped task look.
export async function readTaskLook(input = {}, { read, frameReader, frames = () => [], revision = () => null,
  clock = Date.now, deadlineAtMs = clock() + 5_000, signal = null } = {}) {
  // The done feature's proof read (a host-bound task's gated finish only; the
  // owner alone passes `proof`): one isolated evaluation through this same
  // port, and no other part of the look. Every other call is as it was.
  if (input.proof !== undefined && input.proof !== null) return readTaskProof(input.proof, { read, revision, clock, deadlineAtMs, signal });
  const started = clock();
  const until = Math.min(deadlineAtMs, started + 5_000);
  let exhausted = false;
  const stopped = () => exhausted || signal?.aborted === true || clock() >= until;
  const parts = Object.fromEntries(['facets', 'items', 'page', 'frames'].map(name =>
    [name, { complete: false, ms: 0, timedOut: false }]));
  const before = revision();
  const raw = { hints: input.hints ?? {}, revision: before, settled: false, parts, facets: null, items: null, page: null, frames: [] };
  const slot = async (name, budget, work) => {
    const at = clock();
    if (stopped()) { parts[name].timedOut = clock() >= until; parts[name].reason = signal?.aborted ? 'cancelled' : 'deadline'; return null; }
    const end = Math.min(until, at + budget);
    const own = new AbortController();
    const partSignal = signal ? AbortSignal.any([signal, own.signal]) : own.signal;
    const check = () => {
      if (partSignal.aborted || clock() >= end) throw new Error('task look part ended');
    };
    let timer, onAbort;
    try {
      const stop = new Promise(resolve => {
        timer = setTimeout(() => { if (end === until) exhausted = true; own.abort('deadline'); resolve(null); }, Math.max(0, end - clock()));
        onAbort = () => resolve(null);
        partSignal.addEventListener('abort', onAbort, { once: true });
      });
      const result = await Promise.race([Promise.resolve().then(() => { check(); return work({ end, partSignal, check }); }).catch(() => null), stop]);
      const late = partSignal.aborted || clock() >= end;
      parts[name] = { complete: !late && (name === 'facets' ? (result?.facts ?? result)?.complete === true
          : name === 'page' ? result?.complete === true && result?.digestComplete === true : result?.complete === true),
        ms: Math.max(0, clock() - at), timedOut: clock() >= end || own.signal.reason === 'deadline',
        ...(late || result === null ? { reason: signal?.aborted ? 'cancelled' : late ? 'deadline' : 'unread' }
          : result?.incompleteReasons?.length ? { reason: result.incompleteReasons.join(',') } : {}) };
      return late ? null : result;
    } finally {
      clearTimeout(timer);
      partSignal.removeEventListener('abort', onAbort);
      // Even an abandoned CDP world setup must not begin a later read.
      own.abort('part_finished');
    }
  };
  const answers = (Array.isArray(input.answers) ? input.answers : []).filter(x => typeof x === 'string' && x.trim()).slice(0, 12).map(x => x.slice(0, 200));
  raw.facets = await slot('facets', 800, ({ end, partSignal, check }) => {
    check(); return read(facetsInDocument, { paths: true, looks: true, budgetMs: Math.max(1, end - clock()) }, end, partSignal);
  });
  raw.items = await slot('items', 500, ({ end, partSignal, check }) => {
    check(); return read(extractInDocument, { ...(input.hints?.extract?.spec?.what ? { what: input.hints.extract.spec.what } : {}), keys: true, hrefsOf: true, links: true, limit: 12, budget: 12_000, looks: true }, end, partSignal);
  });
  const pageRead = async (readAt, args, { end, partSignal, check }) => {
    check();
    let result = await readAt(taskLookInDocument, { ...args, budgetMs: Math.max(1, end - clock()) }, end, partSignal);
    check();
    if (result?.missing === 'engine') {
      await readAt(ARIA_ENGINE_INSTALL, null, end, partSignal);
      check();
      result = await readAt(taskLookInDocument, { ...args, budgetMs: Math.max(1, end - clock()) }, end, partSignal);
      check();
    }
    return result;
  };
  const conditionNames = (input.conditions ?? []).flatMap(condition => [condition.name, condition.role]).filter(Boolean);
  // Use the verifier's generic facet vocabulary for stability as well: Cost
  // is relevant to price, Colour to color, Make to brand, etc.
  const relevantControlNames = ((raw.facets?.facts ?? raw.facets)?.groups ?? [])
    .filter(group => conditionNames.some(name => facetNameScore(name, group.title) >= 60)).map(group => group.title);
  raw.page = await slot('page', 4000, scope => pageRead(read,
    { answers, hints: input.hints ?? {}, conditions: input.conditions ?? [], relevantControlNames, facets: raw.facets, items: raw.items }, scope));
  // A duplicate in a child frame matters even when main content has a hit.
  // Inventory every visible frame before choosing a unique answer occurrence.
  const missing = answers;
  const frameCounts = { candidates: 0, inspected: 0, hidden: 0, visible: 0, unread: 0, read: 0 };
  const frameReasons = new Set();
  const frameResult = await slot('frames', Math.max(0, until - clock()), async scope => {
    scope.check();
    const candidates = frames();
    frameCounts.candidates = candidates.length;
    if (!missing.length || !candidates.length) return { complete: true, entries: [] };
    const reader = frameReader?.(scope.end, scope.partSignal);
    if (!reader?.readFrame || !reader?.frameBox) { frameReasons.add('frame_reader_unavailable'); return null; }
    let complete = candidates.length <= 512;
    if (!complete) frameReasons.add('frame_inventory_cap');
    const entries = [];
    for (const frame of candidates.slice(0, 512)) {
      scope.check();
      frameCounts.inspected++;
      const box = await reader.frameBox(frame);
      scope.check();
      if (!box) {
        const visible = reader.frameVisible ? await reader.frameVisible(frame) : null;
        scope.check();
        if (visible === false) frameCounts.hidden++;
        else { frameCounts.unread++; complete = false; frameReasons.add('frame_owner_unread'); }
        continue;
      }
      frameCounts.visible++;
      if (frameCounts.visible > 16) { complete = false; frameReasons.add('visible_frame_cap'); continue; }
      const page = await pageRead((fn, args) => reader.readFrame(frame, fn, args),
        { answers: missing, conditions: input.conditions ?? [], frameOnly: true }, scope);
      scope.check();
      frameCounts.read++;
      complete &&= page?.complete === true;
      if (page?.complete !== true) frameReasons.add('frame_page_incomplete');
      const map = reader.frameMap ? await reader.frameMap(frame) : null;
      scope.check();
      // Child controls are not projected into the parent task look. A fully
      // read child with a complete absence for every requested answer cannot
      // change its evidence, but remains in the inventory/ref coordinate map.
      const stabilityRelevant = !(page?.complete === true && !page.wall && missing.every(value => {
        const answer = page.answers?.find(answer => answer.value === value);
        return answer?.complete === true && Array.isArray(answer.occurrences) && answer.occurrences.length === 0;
      }));
      entries.push({ page, box, map, stabilityRelevant });
    }
    return { complete, entries };
  });
  parts.frames.counts = frameCounts;
  if (frameReasons.size) parts.frames.reason = [parts.frames.reason, ...frameReasons].filter(Boolean).join(',');
  raw.frames = frameResult?.entries ?? [];
  const after = revision();
  raw.settled = !stopped() && before !== null && before.navigationPending !== true
    && JSON.stringify(before) === JSON.stringify(after)
    && raw.page?.digestComplete === true && typeof raw.page.digest === 'string'
    && raw.page.digest === raw.page.baselineDigest && !raw.page.busy
    && raw.frames.every(frame => frame.stabilityRelevant === false || frame.page?.settled === true && !frame.page.busy);
  raw.unsettledReasons = [
    ...(before === null || before?.navigationPending === true || JSON.stringify(before) !== JSON.stringify(after) ? ['document_changed'] : []),
    ...(raw.page?.digestComplete !== true ? ['stability_read_incomplete'] : []),
    ...(raw.page?.digest !== raw.page?.baselineDigest ? ['relevant_evidence_changed'] : []),
    ...(raw.page?.busy ? ['busy'] : []), ...(raw.page?.wall ? ['wall'] : []),
    ...(raw.frames.some(frame => frame.stabilityRelevant !== false && (frame.page?.settled !== true || frame.page?.busy)) ? ['frame_unsettled'] : []),
    ...(stopped() ? [signal?.aborted ? 'cancelled' : 'deadline'] : []),
  ];
  raw.frameDigest = JSON.stringify(raw.frames.flatMap((frame, index) => frame.stabilityRelevant === false ? [] : [[index, frame.page?.digest ?? null]]));
  raw.complete = Object.values(parts).every(part => part.complete);
  raw.ms = Math.max(0, clock() - started);
  return raw;
}

// One read, bracketed by the kernel's passive revision. The result is the
// reader's private payload; it is never a look and carries no verdict.
// CERT r4: the caller's deadline is the bound (the gated finish passes what is left of its total ceiling,
// task-proof-measure.mjs); the figure here is only that ceiling again, so a caller without one stays bounded.
async function readTaskProof(proof, { read, revision, clock, deadlineAtMs, signal }) {
  const started = clock(), until = Math.min(deadlineAtMs, started + 2_500);
  const before = revision();
  let payload = null, reason = null;
  if (signal?.aborted === true || clock() >= until) reason = signal?.aborted ? 'cancelled' : 'deadline';
  else {
    try { payload = await read(taskProofReadInDocument, proof && typeof proof === 'object' ? proof : {}, until, signal); }
    catch { payload = null; reason = 'unread'; }
  }
  const after = revision(), late = clock() >= until || signal?.aborted === true;
  return { proofOnly: true, revision: before, revisionAfter: after,
    proof: late ? null : payload, proofReason: late ? (signal?.aborted ? 'cancelled' : 'deadline') : payload === null ? reason ?? 'unread' : null,
    ms: Math.max(0, clock() - started) };
}
