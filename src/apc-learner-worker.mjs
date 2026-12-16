// The owner never parses or folds a prior. Refused priors leave local learning intact.
import { parentPort } from 'node:worker_threads';
import path from 'node:path';
import { failurePrivateFile } from './apc-failure-log.mjs';
import { CORPUS_FILES } from './apc-corpus-client.mjs';
import { SHARED_PRIOR_MAX_BYTES, sharedDocValid, sharedFoldDoc } from './pure/shared-corpus.mjs';
import { ACT_ROUTES, ACT_FORM_CLASSES } from './pure/act-record.mjs';
import { SHAPE_INDEX_LIMIT, SHAPE_PROPOSAL_FORMS, shapeKeyFromString, shapeKeyString, shapeCoarseKey,
  shapeRuleId, shapeRuleIdParts, shapeFormStats, promotionState, validateShapeCorpus, foldShapeCorpus, mergeShapeAssociations } from './pure/shape-learner.mjs';
import { routeRuleId, routeRuleIdParts, routeStats, routeKeyOf, validateRouteCorpus, foldRouteCorpus, mergeRouteAssociations } from './pure/route-learner.mjs';
import { learnerSnapshot, learnerSnapshotData, packForeign, packEntries, packLearnerStates, learnerInputMaps, mergeLearnerOwn, mergeLearnerActs } from './apc-learner-snapshot.mjs';

async function foreign(root, cloud, routes) {
  const prior = { shape: 0, route: 0, sites: 0 };
  const read = async (name, validate, limit = 4 * 1048576) => {
    try {
      const bytes = await failurePrivateFile(path.join(root, name), limit);
      if (!bytes) return null;
      const doc = JSON.parse(bytes.toString('utf8'));
      return validate(doc).ok ? doc : null;
    } catch { return null; }
  };
  const received = async family => {
    const doc = cloud ? await read(CORPUS_FILES[family], doc => sharedDocValid(doc, family), SHARED_PRIOR_MAX_BYTES) : null;
    if (doc) {
      prior[family] = doc.rows.length;
      for (const row of doc.rows) prior.sites += row.sites;
    }
    return doc;
  };
  // The received prior is held to the exchange's own rule (explicit keys, the count ceiling); the file import keeps its
  // own. One key's rows, in one file or both, fold summed under the ceiling.
  const shape = foldShapeCorpus(sharedFoldDoc([await read('shape-corpus.json', validateShapeCorpus),
    await received('shape')], 'shape'));
  const route = routes ? foldRouteCorpus(sharedFoldDoc([await read('route-corpus.json', validateRouteCorpus),
    await received('route')], 'route')) : new Map();
  return { shapeBuffer: packForeign(shape), routeBuffer: packForeign(route, true), prior };
}
function evaluate(data, input) {
  // Evaluation adopts its private buffers; keep the transferable output for the owner.
  const view = learnerSnapshot({ ...data, shapeBuffer: data.shapeBuffer.slice(0), routeBuffer: data.routeBuffer.slice(0) }), transitions = [];
  for (const family of ['shape', ...(data.routesOn ? ['route'] : [])]) {
    const route = family === 'route', forms = route ? ACT_ROUTES : SHAPE_PROPOSAL_FORMS;
    const ruleId = route ? routeRuleId : shapeRuleId, parts = route ? routeRuleIdParts : shapeRuleIdParts;
    const statsOf = route ? routeStats : shapeFormStats, states = data[`${family}States`];
    // Main visits live keys before scanned-only keys, then retained promotions.
    const keys = new Set([...input[`${family}Live`].keys(), ...input[`${family}Scanned`].keys()]);
    for (const [id, rule] of states) if (rule.state === 'promoted') keys.add(shapeKeyString(parts(id)?.key));
    const judge = key => {
      const assoc = key.near === 'any' ? view[`${family}Coarse`](key) : view[`${family}Merged`](shapeKeyString(key));
      for (const form of forms) {
        const stats = statsOf(assoc, form), rule = ruleId(key, form), previous = states.get(rule)?.state ?? 'candidate';
        if (!stats && previous !== 'promoted') continue;
        const next = promotionState(stats, data.gates, previous);
        if (next === previous || next === 'candidate') continue;
        states.set(rule, { state: next, at: data.at });
        if (states.size > 2 * SHAPE_INDEX_LIMIT * (route ? ACT_ROUTES : ACT_FORM_CLASSES).length) states.delete(states.keys().next().value);
        transitions.push({ family, key, form, next, stats });
      }
    };
    for (const id of keys) {
      const key = shapeKeyFromString(id); if (!key || route && !routeKeyOf(key)) continue;
      // A fine key's coarse rules enter at that fine key's turn, as in main.
      if (key.near !== 'any') judge(key);
      judge(shapeCoarseKey(key));
    }
  }
  return transitions;
}
parentPort.on('message', async ({ id, input: received }) => {
  try {
    const input = { ...received, ...learnerInputMaps(received) };
    const data = { ...await foreign(input.root, input.cloud, input.routesOn), ready: true, routesOn: input.routesOn, at: input.at, gates: input.gates,
      shapeOwn: mergeLearnerOwn(input.shapeLive, input.shapeScanned, mergeShapeAssociations),
      routeOwn: mergeLearnerOwn(input.routeLive, input.routeScanned, mergeRouteAssociations),
      shapeStates: input.shapeStates, routeStates: input.routeStates, shapeAct: mergeLearnerActs(input.shapeActLive, input.shapeActScanned) };
    const transitions = evaluate(data, input);
    // Records, acts, states and transitions cross as framed chunks; the owner decodes one chunk per idle slice step.
    const out = { ...learnerSnapshotData(learnerSnapshot(data), { packed: true }),
      shapeStatesBuffer: packLearnerStates(data.shapeStates), routeStatesBuffer: packLearnerStates(data.routeStates) };
    const transitionsBuffer = packEntries(transitions, 64);
    parentPort.postMessage({ id, data: out, transitionsBuffer, prior: data.prior }, [out.shapeBuffer, out.routeBuffer, out.shapePriorBuffer, out.routePriorBuffer,
      out.shapeRecordsBuffer, out.routeRecordsBuffer, out.shapeActBuffer, out.shapeStatesBuffer, out.routeStatesBuffer, transitionsBuffer]);
  } catch { parentPort.postMessage({ id, failed: true }); }
});
