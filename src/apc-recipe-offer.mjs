import { recipeReplayableBeforeStop } from './apc-recipe.mjs';
import { recipePageBlocked, recipePageUnsettled } from './apc-recipe-page-state.mjs';
import { recipeGapLabel } from './apc-recipe-replay.mjs';
import { sendContinuation } from './pure/send-continuation.mjs';

// Discovery describes sealed procedures, never chooses a task or binds values.
// All disk reads and validity/staleness decisions belong to the recipe store.
export const RECIPE_OFFER_HEADER = 'recorded procedure for this page — APC checks each step and stops at the first difference; you still read and answer; use only if it is your task';
export const RECIPE_LIST_HEADER = 'recorded procedures on this site — each runs only on its own start page; APC checks each step and stops at the first difference; you still read and answer; use only if it is your task';
const BOUND = 900;
const GAP_CONTINUATION = 'continue by hand; the printed resume works only if the page did not change';
const LANDING_PAGE_OPS = new Set(['clickPhrase', 'press', 'submit', 'back', 'forward', 'follow']);
const words = value => {
  if (value && typeof value === 'object') {
    if (Object.hasOwn(value, '$slot')) return `{${value.$slot}}`;
    if (Object.hasOwn(value, '$url')) {
      const url = value.$url;
      return `${url.origin}${url.path.map(words).join('/')}`
        + (url.query.length ? `?${url.query.map(pair => `${words(pair.key)}=${words(pair.value)}`).join('&')}` : '')
        + (url.hash ? `#${words(url.hash)}` : '');
    }
    return Object.entries(value).map(([name, child]) => `${name}:${words(child)}`).join(' ');
  }
  return String(value ?? '');
};
const stepWords = step => step.gap ? 'your step' : step.barrier?.kind === 'credential' ? 'secret'
  : step.barrier && !step.template ? step.barrier.kind === 'consequential' ? 'send' : 'your step'
  : [step.op, ...Object.entries(step.template ?? {}).filter(([key]) => key !== 'op').map(([, value]) => words(value))].join(' ');
const finalRead = recipe => {
  const step = recipe.steps[(recipe.finalReads.at(-1) ?? 0) - 1];
  return step ? typeof step.template?.then === 'string' ? step.template.then : step.template?.then?.op ?? step.op : 'none';
};
const dateOf = row => {
  const time = Math.max(row.lastCompletedAt ?? 0, Date.parse(row.recipe.provenance.recordedAt) || 0);
  return time ? new Date(time).toISOString().slice(0, 10) : 'undated';
};
function stopLabel(recipe) {
  if (recipe.steps.some(step => step.barrier?.kind === 'credential')) return 'secret';
  const last = recipe.steps.at(-1), barrier = recipe.barrier ?? last?.barrier;
  if (barrier?.reason === 'write_unobservable') return 'unobservable write';
  if (last?.op === 'dismissConsent' && barrier) return 'consent';
  if (barrier?.kind === 'consequential') return 'send';
  return barrier || recipe.steps.some(step => step.gap) ? 'your step' : 'none';
}
const continuedSends = recipe => recipe.steps.flatMap((step, i) => step.barrier && sendContinuation({ op: 'offers',
  kind: step.barrier.kind, bound: !!step.template, act: step.template?.op ?? null, k: i + 1, steps: recipe.steps.length }).continues === true ? [i + 1] : []);
// WARM RECORDING (release A, brief section 3): an AUTOMATIC recording (the store row's `automatic: true`) is offered
// only as its opening, up to its first barrier: no send step, no "continues after your send" line, and only when that
// opening has at least two steps that are not gaps. A requested recording is projected exactly as on 0.10.13.
function openingLength(recipe) {
  const first = recipe.steps.findIndex(step => step.barrier);
  const cut = [first >= 0 ? first : recipe.steps.length, Number.isSafeInteger(recipe.barrier?.k) ? recipe.barrier.k - 1 : recipe.steps.length];
  return Math.max(0, Math.min(...cut));
}
const openingOffered = recipe => recipe.steps.slice(0, openingLength(recipe)).filter(step => !step.gap).length >= 2;
function projectOpening(row) {
  const { recipe, counters } = row;
  const length = openingLength(recipe), steps = recipe.steps.slice(0, length);
  const slots = recipe.slots.filter(slot => !slot.source);
  const read = recipe.finalReads.filter(k => k <= length).at(-1);
  const landing = steps.flatMap((step, i) => step.safety?.landingWrote === true ? [i + 1] : []);
  const gaps = recipe.gaps.filter(k => k <= length);
  return { id: recipe.id, steps: steps.length, ops: steps.map(stepWords),
    finalRead: read ? finalRead({ ...recipe, finalReads: [read] }) : 'none',
    slots: slots.map(slot => ({ name: slot.name, kind: slot.kind })),
    stopsBefore: length < recipe.steps.length ? 'your step' : stopLabel(recipe),
    ...(landing.length ? { landingWrites: landing } : {}),
    ...(gaps.length ? { pauses: gaps.map(k => ({ step: k, kind: recipeGapLabel(recipe.steps[k - 1].gap), continuation: GAP_CONTINUATION })) } : {}),
    ...(steps[0]?.gap ? { startNote: 'starts with your step; APC checks the first recorded page before replay' } : {}),
    verified: counters.completed, handbacks: counters.handback, date: dateOf(row),
    ...(recipe.provenance.restAtClose ? { restAtClose: true } : {}),
    command: { op: 'replay', id: recipe.id, slots: Object.fromEntries(slots.map(slot => [slot.name, `{${slot.name}}`])) } };
}
const opsOf = row => row.automatic === true ? row.recipe.steps.slice(0, openingLength(row.recipe)) : row.recipe.steps;
function project(row) {
  if (row.automatic === true) return projectOpening(row);
  const { recipe, counters } = row;
  const slots = recipe.slots.filter(slot => !slot.source);
  const sends = continuedSends(recipe);
  // REPLAYDESIGN27: steps whose landing page wrote by itself replay only with allow:"landing-writes" on the command.
  const landing = recipe.steps.flatMap((step, i) => step.safety?.landingWrote === true ? [i + 1] : []);
  return { id: recipe.id, steps: recipe.steps.length, ops: recipe.steps.map(stepWords), finalRead: finalRead(recipe),
    slots: slots.map(slot => ({ name: slot.name, kind: slot.kind })), stopsBefore: stopLabel(recipe),
    ...(landing.length ? { landingWrites: landing } : {}),
    ...(recipe.gaps.length ? { pauses: recipe.gaps.map(k => ({ step: k, kind: recipeGapLabel(recipe.steps[k - 1].gap), continuation: GAP_CONTINUATION })) } : {}),
    ...(recipe.steps[0]?.gap ? { startNote: 'starts with your step; APC checks the first recorded page before replay' } : {}),
    ...(sends.length ? { continuesAfter: sends } : {}),
    verified: counters.completed, handbacks: counters.handback, date: dateOf(row),
    ...(recipe.provenance.restAtClose ? { restAtClose: true } : {}),
    command: { op: 'replay', id: recipe.id, slots: Object.fromEntries(slots.map(slot => [slot.name, `{${slot.name}}`])) } };
}
export function renderRecipeOffers(recipes, more = 0, displayOps = null, header = RECIPE_OFFER_HEADER) {
  if (!recipes.length && !more) return '';
  return `${header}${recipes.length ? '\n' : ''}${recipes.map((recipe, i) =>
    `r:${recipe.id.slice(7, 15)} ${recipe.steps}: ${(displayOps?.[i] ?? recipe.ops).join(' → ')}; final ${recipe.finalRead}; slots ${recipe.slots.map(slot => `${slot.name}:${slot.kind}`).join(',') || 'none'}; stops before ${recipe.stopsBefore}${recipe.pauses?.map(pause => `; pauses at step ${pause.step} for your own step (${pause.kind}); ${GAP_CONTINUATION}`).join('') ?? ''}${recipe.continuesAfter?.map(k => `; continues after your send at step ${k}`).join('') ?? ''}${recipe.startNote ? `; ${recipe.startNote}` : ''}${recipe.landingWrites ? `; lands on pages that write on their own at step${recipe.landingWrites.length > 1 ? 's' : ''} ${recipe.landingWrites.join(', ')}: pass allow:"landing-writes" to replay them (replay then repeats the writes those pages make by themselves during those steps)` : ''}; verified ${recipe.verified} · handbacks ${recipe.handbacks} · ${recipe.date}${recipe.restAtClose ? '; rest at close' : ''}\n${JSON.stringify(recipe.command)}`
  ).join('\n')}${more ? `\n+${more} more: {"op":"capability"}` : ''}`;
}
function bounded(rows) {
  let chosen = rows.slice(0, 2).map(row => ({ row, view: project(row), ops: opsOf(row).map(stepWords) }));
  const bytes = () => Buffer.byteLength(`\n${renderRecipeOffers(chosen.map(item => item.view), rows.length - chosen.length, chosen.map(item => item.ops))}`);
  // Drop the second recipe first. Never shorten an op that explains a slot.
  if (bytes() > BOUND) chosen = chosen.slice(0, 1);
  if (bytes() > BOUND) for (const item of chosen) {
    const last = item.ops.length - 1;
    item.ops = item.ops.filter((op, i) => i === 0 || i === last || /\{s\d+\}/u.test(op) || item.row.recipe.steps[i].gap);
  }
  if (bytes() > BOUND) for (const item of chosen) {
    item.ops = opsOf(item.row).map(step => stepWords(step)).map((op, i) => /\{s\d+\}/u.test(op) ? op : item.row.recipe.steps[i].op ?? 'your step');
    const last = item.ops.length - 1;
    item.ops = item.ops.filter((op, i) => i === 0 || i === last || /\{s\d+\}/u.test(op) || item.row.recipe.steps[i].gap);
  }
  // JSON retains the full ops. Irreducible inline recipes get a discovery
  // pointer, never an ambiguous slot or a clipped executable command.
  return bytes() <= BOUND ? chosen : [];
}
const modal = (reply, state) => [state?.layers, reply?.layers, reply?.overlays, reply?.model?.overlays,
  reply?.view?.model?.overlays, reply?.model?.dialogs, reply?.view?.model?.dialogs]
  .some(layers => Array.isArray(layers) && layers.some(layer => layer?.modal || layer?.blocking));
// Start lookup needs only ordinary reply/address metadata. Full page, layer
// and write-observation guards are evaluated only after a matching row exists.
function startPageFor(command, reply, state) {
  const op = command?.op;
  const directPageOp = op === 'navigate' || op === 'describe';
  if (reply?.ok !== true || (!directPageOp && (!LANDING_PAGE_OPS.has(op) || !reply?._landed)) || command?.replay
    || reply.replay || reply.replayStep || reply.code?.startsWith('replay_') || reply.status === 'procedure_completed'
    || reply._landed === 'pending') return null;
  const describe = op === 'describe';
  const url = reply._landed?.url ?? reply.page?.url ?? reply.model?.page?.url ?? reply.model?.url
    ?? reply.view?.page?.url ?? reply.view?.model?.url ?? (describe || reply._landed === true ? state?.url : null);
  try {
    const page = new URL(url);
    if (!['http:', 'https:'].includes(page.protocol)) return null;
    if (state?.url && new URL(state.url).href !== page.href) return null;
    return { origin: page.origin, url: page.href };
  } catch { return null; }
}
function pageFor(command, reply, state) {
  if (state?.navigationPending || state?.observable === false
    || recipePageBlocked(reply, state) || recipePageUnsettled(reply, state) || modal(reply, state)) return null;
  return startPageFor(command, reply, state);
}
export function createRecipeOffers({ store, owner }) {
  const delivered = new Set(), pending = new Set();
  const eligible = rows => {
    const state = owner.offerState();
    return state.openRun ? [] : rows.filter(row => recipeReplayableBeforeStop(row.recipe) > 0 && !row.stale && !row.safetyLocked
      && (row.automatic !== true || openingOffered(row.recipe))
      && !state.safetyLocked.includes(row.recipe.id) && !(state.continuations ?? []).includes(row.recipe.id));
  };
  const unshown = rows => rows.filter(row => !delivered.has(row.recipe.id) && !pending.has(row.recipe.id));
  return {
    async list(origin) {
      try { return eligible(await store.listForOrigin(origin)).slice(0, 16).map(project); }
      catch { return []; }
    },
    async prepare({ command, reply, state, refreshState, onStartRows, onNoStartRows }) {
      if (reply?.ok === true && (command?.op === 'capability' || command?.op === 'help' && command.topic === 'replay') && reply.recipes?.length) {
        return { recipes: reply.recipes, note: RECIPE_LIST_HEADER, text: renderRecipeOffers(reply.recipes, 0, null, RECIPE_LIST_HEADER), delivered() {} };
      }
      const start = startPageFor(command, reply, state);
      if (!start) return null;
      let rows;
      try {
        rows = await store.listForStart(start.url);
        // A warm empty/nonmatching index costs its one generation lstat only:
        // no page guard, observer snapshot, owner lookup or coverage refresh.
        if (!rows.length) { onNoStartRows?.(); return null; }
        if (onStartRows) { try { await onStartRows(start, rows); } catch { /* optional private offer */ } }
        rows = unshown(eligible(rows));
      }
      catch { return null; }
      if (!rows.length) return null;
      const page = pageFor(command, reply, refreshState ? { ...state, observable: undefined } : state);
      if (!page) return null;
      if (refreshState) {
        // The lookup awaited disk. A different caller may now own a replay.
        if (owner.offerState().openRun) return null;
        let fresh;
        try { fresh = await refreshState(); } catch { return null; }
        const freshPage = pageFor(command, reply, fresh);
        if (!freshPage || freshPage.origin !== page.origin || freshPage.url !== page.url
          || ['url', 'kernelEpoch', 'documentGeneration'].some(key => state?.[key] !== undefined && state[key] !== fresh?.[key])) return null;
        try { rows = unshown(eligible(await store.listForStart(page.url))); } catch { return null; }
      }
      if (!rows.length) return null;
      const chosen = bounded(rows);
      // An overflow pointer covers every omitted candidate. Reserve and spend
      // those ids on confirmed delivery too, including pointer-only replies.
      const keys = new Set(rows.map(item => item.recipe.id));
      for (const key of keys) pending.add(key);
      let finished = false;
      const recipes = chosen.map(item => item.view), more = rows.length - recipes.length;
      return { recipes, more, note: RECIPE_OFFER_HEADER, text: renderRecipeOffers(recipes, more, chosen.map(item => item.ops)), delivered(success) {
        if (finished) return;
        finished = true;
        for (const key of keys) { pending.delete(key); if (success) delivered.add(key); }
      } };
    },
  };
}
