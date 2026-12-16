import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { selectTaskLinks } from './pure/task-links.mjs';
import { scrubTaskLinkCandidates } from './task-links-candidate-scrub.mjs';
import { makeNavigationHint } from './navigation-rank-hint.mjs';
import { documentIdentityOf } from './pure/look-skip.mjs';
import { rankNavigationCandidates, selectFullNavigationLinks, selectNavigationLinks } from './navrank-selection.mjs';

// Only host object identities carry the witness. Policy/finish/gear/replay see
// the unchanged model; no enumerable field carries candidates or task words.
const gathers = new WeakMap(), models = new WeakMap();
export async function readTaskLinksFacts(dispatch, reader, args, budget, proof) {
  const ticket = budget.reserve();
  let facts;
  try {
    facts = await dispatch(reader, { ...args, exportTaskLinks: !!ticket, ...(ticket ? { privacyBudget: ticket } : {}) });
  } catch (error) {
    if (ticket) budget.settle(ticket, null);
    throw error;
  }
  const envelope = facts?._taskLinks36;
  if (facts && typeof facts === 'object') delete facts._taskLinks36;
  const settled = ticket && budget.settle(ticket, envelope);
  const rows = settled && envelope?.version === 'task-links-privacy.v3' && envelope.kind === 'candidates'
    && Array.isArray(envelope.rows) ? envelope.rows : null;
  if (ticket && !rows) budget.invalidate();
  if (facts && typeof facts === 'object') gathers.set(facts, { rows, budget, view: args.navigationRankFull === true ? 'full' : 'compact', branches: [{ rows, valid: proof() }] });
  return facts;
}
export function carryTaskLinksFacts(from, to) {
  const witness = gathers.get(from);
  if (witness && to && typeof to === 'object' && canonicalJson(from.links) === canonicalJson(to.links)) gathers.set(to, witness);
}
export function mergeTaskLinksFacts(facts, framed, metadata) {
  const own = gathers.get(facts), other = gathers.get(framed);
  if (!own || !other || own.budget !== other.budget) { own?.budget.invalidate(); return; }
  // Unavailable/blocked owner provenance leaves that branch's legacy output.
  // All its work was nevertheless charged to the same aggregate ledger.
  // Host-added display metadata was not present during the child-document
  // privacy traversal. An unsafe frame name invalidates the entire promotion
  // branch; baseline page output remains untouched.
  const metadataSafe = metadata.taskLinksMetadataSafe !== false;
  for (const branch of other.branches) own.branches.push({ valid: () => metadataSafe && branch.valid(), rows: branch.rows?.map(row => ({ ...row,
    ...(metadata.frame === undefined ? {} : { frame: metadata.frame }),
    ...(metadata.frameName === undefined ? {} : { frameName: metadata.frameName }) })) ?? null });
}
export function retainTaskLinksModel(model, facts, projectLink, core) {
  const witness = gathers.get(facts);
  if (!witness || !witness.budget.valid()) return;
  const candidates = [];
  for (const branch of witness.branches) {
    if (!branch.rows || !branch.valid()) continue;
    for (const raw of branch.rows) {
      const link = projectLink(raw);
      // No altered/truncated spelling or destination is a promotion.
      if (link && link.phrase === raw.phrase && link.href === raw.href
        && (!raw.frame || link.frame === raw.frame) && (!raw.frameName || link.frameName === raw.frameName))
        candidates.push({ id: candidates.length, link, visible: raw.unworded !== true && !raw.nameFrom, valid: branch.valid });
    }
  }
  const available = candidates.slice();
  const baseline = (model.links ?? []).map((link, index) => {
    const at = available.findIndex(row => canonicalJson(row.link) === canonicalJson(link));
    return at < 0 ? { id: `baseline:${index}`, link, visible: false } : { ...available.splice(at, 1)[0], link };
  });
  models.set(model, { candidates, baseline, view: witness.view, valid: witness.budget.valid,
    coreKeys: Object.keys(core).filter(key => !['modelDigest', 'candidateOnly'].includes(key)) });
}
export function guardTaskLinksModel(model, valid) {
  const witness = models.get(model);
  if (witness) { const previous = witness.valid; witness.valid = () => previous() && valid(); }
}
export function acceptTaskLinksModel(model, text, valid = () => true) {
  const witness = models.get(model);
  if (witness) { witness.text = typeof text === 'string' ? text : null; guardTaskLinksModel(model, valid); }
}
function takeTaskLinksChanges(reply) {
  const changes = [];
  for (const path of [['model'], ['view', 'model']]) {
    const model = path.length === 1 ? reply?.model : reply?.view?.model;
    const witness = models.get(model);
    if (!witness) continue;
    models.delete(model);
    changes.push({ path, model, witness });
  }
  return changes;
}
export function prepareTaskLinksReply(reply, scrub = value => value) {
  return taskLinksProjector(takeTaskLinksChanges(reply), scrub);
}
export async function prepareRankedTaskLinksReply(reply, scrub = value => value, options = {}) {
  const changes = takeTaskLinksChanges(reply), rankings = new Map();
  if (!changes.length) options.onEvidence?.({ mode: options.mode, state: options.skipReason ?? 'no_witness',
    view: 'unsupported', candidateCount: 0, scoredCount: 0, applied: false });
  for (const { witness } of changes) {
    if (!witness.valid() || options.valid?.() === false) {
      const evidence = { mode: options.mode, state: 'stale', view: witness.view, candidateCount: 0, scoredCount: 0 };
      rankings.set(witness, { ranked: null, evidence, identity: new Map() });
      options.onEvidence?.({ ...evidence, applied: false });
      continue;
    }
    const safe = new Set(scrubTaskLinkCandidates(witness.candidates.filter(row => row.valid()).map(row => row.link), scrub));
    const members = witness.view === 'full' ? new Set(witness.baseline.map(row => row.id)) : null;
    const candidates = witness.candidates.filter(row => safe.has(row.link) && (!members || members.has(row.id)));
    const identity = new Map(candidates.map(row => [row.id, canonicalJson(row.link)]));
    const result = await rankNavigationCandidates({ mode: options.mode, text: witness.text, view: witness.view,
      baseline: witness.baseline, candidates, ...(options.score ? { score: options.score } : {}),
      ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }) });
    result.evidence.view = witness.view;
    rankings.set(witness, { ...result, identity });
    options.onEvidence?.({ ...result.evidence, applied: false });
  }
  return taskLinksProjector(changes, scrub, rankings, options);
}
function taskLinksProjector(changes, scrub, rankings = null, options = {}) {
  if (!changes.length) return null;
  // Invoked synchronously after asynchronous discovery/finalization, directly
  // before history/render/write. Recheck generations, accepted task and typed
  // secrets here, including secrets learned while discovery was awaiting.
  return (payload, projection = value => value) => {
    let answer = payload;
    for (const { path, model, witness } of changes) {
      const ranking = rankings?.get(witness);
      const record = (state, extra = {}) => ranking && options.onEvidence?.({ ...ranking.evidence, state, applied: false, ...extra });
      const current = path.length === 1 ? answer?.model : answer?.view?.model;
      if (!current || !witness.valid()) { record('stale'); continue; }
      const baseline = projection({ model: scrub(model) }).model;
      if (canonicalJson(current) !== canonicalJson(baseline)) { record('baseline_changed'); continue; }
      const candidates = scrubTaskLinkCandidates(witness.candidates.filter(row => row.valid()).map(row => row.link), scrub);
      const allowed = new Set(candidates);
      const available = witness.candidates.filter(row => allowed.has(row.link));
      let selected = null;
      if (ranking?.ranked && options.valid?.() !== false) {
        // Learned scores can reorder only still-admitted, byte-identical
        // candidates. All page/task/typed-secret checks occur after inference
        // and again here, with no await between this point and delivery.
        const unchanged = available.filter(row => ranking.identity.get(row.id) === canonicalJson(row.link));
        selected = witness.view === 'full'
          ? selectFullNavigationLinks(witness.baseline, unchanged, ranking.ranked)
          : selectNavigationLinks(witness.baseline, unchanged, ranking.ranked);
      }
      const usedRanking = selected !== null;
      selected ??= witness.view === 'full'
        ? (options.valid?.() === false ? witness.baseline : selectFullNavigationLinks(witness.baseline, available, null, witness.text) ?? witness.baseline)
        : selectTaskLinks(witness.baseline, available, witness.text);
      const equal = selected === witness.baseline || canonicalJson(selected.map(row => row.link)) === canonicalJson(model.links);
      record(usedRanking ? 'ranked' : 'fallback', { applied: usedRanking && !equal, selectionEqual: equal,
        ...(usedRanking ? {} : { reason: options.valid?.() === false ? options.invalidReason?.() ?? 'setting_changed' : ranking?.evidence.state }) });
      if (equal && !(usedRanking && witness.view === 'full')) continue;
      const delivered = projection({ model: scrub({ ...model, links: selected.map(row => row.link) }) }).model;
      const core = Object.fromEntries(witness.coreKeys.filter(key => Object.hasOwn(delivered, key)).map(key => [key, delivered[key]]));
      delivered.modelDigest = createHash('sha256').update(`APC-SURFACE-MODEL-V2\u0000${canonicalJson(core)}`).digest('hex');
      if (usedRanking && witness.view === 'full') {
        // Hash only the final projected/scrubbed rows, never hidden candidate bytes.
        const admitted = new Set(ranking.ranked.map(row => row.id).filter(id => available.some(row =>
          row.id === id && ranking.identity.get(id) === canonicalJson(row.link))));
        const order = selected.flatMap((row, at) => admitted.has(row.id) && row.link.foreground !== true ? [at] : []);
        const hint = makeNavigationHint(delivered, documentIdentityOf(answer), witness.text, order);
        if (hint) delivered.navigationRank = hint;
        record('ranked', { applied: !equal, selectionEqual: equal, hint: !!hint, consumer: 'owner_full' });
      }
      answer = path.length === 1 ? { ...answer, model: delivered } : { ...answer, view: { ...answer.view, model: delivered } };
    }
    // Keep the ordinary final scrub on the entire delivery copy, even when
    // stale proof or a late typed secret disabled selection. History receives
    // these exact bytes, and its digest describes the scrubbed model.
    const beforeScrub = answer;
    answer = scrub(answer);
    for (const { path, witness } of changes) {
      const before = path.length === 1 ? beforeScrub?.model : beforeScrub?.view?.model;
      const after = path.length === 1 ? answer?.model : answer?.view?.model;
      if (!after || canonicalJson(before) === canonicalJson(after)) continue;
      const core = Object.fromEntries(witness.coreKeys.filter(key => Object.hasOwn(after, key)).map(key => [key, after[key]]));
      // A final scrub changing any bytes invalidates advice rather than rebinding it.
      const { navigationRank: ignoredHint, ...safeAfter } = after;
      const model = { ...safeAfter, modelDigest: createHash('sha256').update(`APC-SURFACE-MODEL-V2\u0000${canonicalJson(core)}`).digest('hex') };
      answer = path.length === 1 ? { ...answer, model } : { ...answer, view: { ...answer.view, model } };
    }
    return answer;
  };
}
