// The closed-shadow-root inventory of the current document, for the gated
// finish of a host-bound task and for nothing else. The kernel runtime supplies
// two ports only: openSession (a CDP session of its own on the page target) and
// revision (its passive pageRevision()). Everything here is a read:
//
//   on the session            Target.getTargetInfo, Page.getFrameTree
//   on a nested, unflattened  Page.getFrameTree, DOM.getDocument {depth:-1, pierce:true},
//   attachment to the target  Page.getFrameTree
//
// No domain is enabled by name, no event is subscribed for the page, no target
// is paused, no auto-attach is set, nothing is evaluated in the page, and the
// session is detached when the read ends. The pierced graph never reaches the
// owner as an object: a worker decodes it, classifies it within the budget and
// returns a bounded receipt (browser-root-closure*.mjs).
//
// Identity comes from the read itself: the page is the session's own target
// id, the frame is the frame tree's main frame, the document is that frame's
// loader id; its address is the frame tree's `url` and `urlFragment` together
// (compared whole with the engine's own address for the page: a fragment is
// part of both, a path or query difference refuses). The frame tree's digest
// (every frame's id, loader id and address)
// is stated before the read and recomputed by the worker on both sides of the
// document read; the kernel's revision is compared before and after.
import { createRootClosureProducer, rootClosureNow, ROOT_CLOSURE_DEADLINE_MS } from './browser-root-closure.mjs';
import { createRootClosureRelay } from './browser-root-closure-relay.mjs';
import { frameTreeDigest, frameAddress } from './browser-root-closure-graph.mjs';

const text = value => typeof value === 'string' && value.length > 0;
const settled = revision => text(revision?.url) && Number.isSafeInteger(revision.documentGeneration)
  && Number.isSafeInteger(revision.navigationEpoch) && revision.navigationPending === false;
const sameRevision = (a, b) => settled(a) && settled(b) && a.url === b.url
  && a.documentGeneration === b.documentGeneration && a.navigationEpoch === b.navigationEpoch;
const within = (promise, ms) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('root_identity_timeout')), ms);
  Promise.resolve(promise).then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error); });
});

/**
 * input: { gated: true, op: 'finish', sequence, revisionBefore, neighbourhood, deadlineMs, spentMs, workerPool }
 * deadlineMs: what the gated finish allows this read (the rest of its total ceiling); never more than the
 * inventory's own deadline (ROOT_CLOSURE_DEADLINE_MS), which also stands when none is given. The whole read
 * (session, identity, the worker's graph read and classification) ends inside it or is unavailable with
 * root_acquisition_timeout: no partial inventory is returned.
 * Returns null when not asked by a gated finish (no session is opened), else
 * { closure, identity, commands } where closure is the producer's receipt.
 */
export async function readTaskRootClosure(input = {}, { openSession, revision } = {}) {
  if (input?.gated !== true || input.op !== 'finish' || !Number.isSafeInteger(input.sequence) || input.sequence < 0
    || typeof openSession !== 'function' || typeof revision !== 'function') return null;
  const started = rootClosureNow(), commands = [];
  const allowed = Number.isFinite(input.deadlineMs) && input.deadlineMs >= 0 ? Math.min(input.deadlineMs, ROOT_CLOSURE_DEADLINE_MS) : ROOT_CLOSURE_DEADLINE_MS;
  const spent = Number.isFinite(input.spentMs) && input.spentMs >= 0 ? input.spentMs : 0;
  // What is left of this read's allowance, for its own awaited steps (at least one timer tick).
  const left = () => Math.max(1, allowed - spent - (rootClosureNow() - started));
  if (!(allowed - spent > 0)) return { closure: null, identity: null, commands, reason: 'root_acquisition_timeout' };
  const read = () => { try { return revision(); } catch { return null; } };
  const before = read();
  if (!sameRevision(before, input.revisionBefore)) return { closure: null, identity: null, commands, reason: 'root_binding_changed' };
  let session = null, relay = null;
  try {
    const opening = Promise.resolve().then(() => openSession());
    // A session that opens after its time is detached, never left attached.
    try { session = await within(opening, left()); }
    catch (error) { void opening.then(late => late?.detach?.()).catch(() => {}); throw error; }
    commands.push('Target.getTargetInfo', 'Page.getFrameTree');
    const [info, tree] = await within(Promise.all([session.send('Target.getTargetInfo'), session.send('Page.getFrameTree')]), left());
    const main = tree?.frameTree?.frame, targetId = info?.targetInfo?.targetId, digest = frameTreeDigest(tree);
    if (!text(targetId) || !text(main?.id) || !text(main.loaderId) || digest === null)
      return { closure: null, identity: null, commands, reason: 'root_identity_unavailable' };
    // The frame tree states the address in two parts; `address` is the document's whole address (url + fragment).
    const identity = { pageId: targetId, targetId, frameId: main.id, documentId: main.loaderId,
      url: main.url, urlFragment: typeof main.urlFragment === 'string' ? main.urlFragment : null, address: frameAddress(main), mimeType: typeof main.mimeType === 'string' ? main.mimeType : null,
      unreachable: text(main.unreachableUrl), frameTreeDigest: digest, source: 'Page.getFrameTree' };
    const binding = current => !settled(current) ? null : { pageId: identity.pageId, frameId: identity.frameId,
      documentGeneration: current.documentGeneration, navigationEpoch: current.navigationEpoch, frameTreeEpoch: digest,
      navigationPending: current.navigationPending, url: current.url,
      revision: JSON.stringify([identity.documentId, { url: current.url, documentGeneration: current.documentGeneration,
        navigationEpoch: current.navigationEpoch, navigationPending: current.navigationPending }]),
      measurementSequence: input.sequence };
    const held = binding(before), heldKey = JSON.stringify(held);
    const current = () => binding(read());
    const own = session;
    relay = createRootClosureRelay({ targetId, openSession: async () => own,
      current: () => JSON.stringify(current()) === heldKey });
    commands.push('Target.attachToTarget', 'Target.sendMessageToTarget(Page.getFrameTree)',
      'Target.sendMessageToTarget(DOM.getDocument depth:-1 pierce:true)', 'Target.sendMessageToTarget(Page.getFrameTree)', 'Target.detachFromTarget');
    relay.start();
    const producer = createRootClosureProducer({ sessionWorker: relay.descriptor, current, workerPool: input.workerPool,
      currentPolicy: () => ({ generation: 0, method: 'pierce', measured: true, itemsOnly: false, reasons: [] }) });
    const measurement = { binding: held, sequence: input.sequence, final: true, agreeing: true,
      addedMs: spent + rootClosureNow() - started, budgetMs: allowed, neighbourhood: input.neighbourhood ?? null };
    const result = producer.consume(await producer.acquire({ mode: 'on', op: 'finish', gated: true, measurement }), measurement);
    const addedMs = rootClosureNow() - started;
    return { closure: { ...result, metrics: { ...result.metrics, addedMs, totalAddedMs: spent + addedMs } }, identity, commands };
  } catch (error) {
    // The session or the identity did not answer inside the read's allowance: the same named reason as the worker's.
    return { closure: null, identity: null, commands, reason: error?.message === 'root_identity_timeout' ? 'root_acquisition_timeout' : 'root_acquisition_failed' };
  } finally {
    // The relay detaches its nested attachment and the session; a session that never reached the relay is detached here.
    if (relay) relay.close();
    else void Promise.resolve(session?.detach?.()).catch(() => {});
  }
}
