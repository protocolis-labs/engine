// Privileged held-facet confirmation: eligibility first, then one immutable CDP snapshot.
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { FACET_SNAPSHOT_STYLES, prepareFacetSnapshot, validateFacetAX } from './browser-page-facet-snapshot.mjs';
import { certifyFacetAX, readFacetAX } from './browser-page-facet-ax.mjs';

const callFlags = { awaitPromise: false, silent: true, userGesture: false };
const valueOf = reply => {
  if (reply?.exceptionDetails || !reply?.result || !('value' in reply.result)) throw new Error('facet snapshot isolated call failed');
  return reply.result.value;
};
const decline = facts => {
  if (facts && typeof facts === 'object' && !Array.isArray(facts)) {
    const { alreadyHeld: _held, ...base } = facts; return base;
  }
  return facts;
};
export async function readFacetPaint({ fn, argument, world, send, release = send, admit = null }) {
  if (!Number.isSafeInteger(world?.contextId) || world.contextId <= 0 || typeof world.objectId !== 'string' || !world.objectId)
    throw new Error('facet snapshot isolated world unavailable');
  const group = `apc-facet-snapshot-${randomUUID()}`;
  let facts, started, retained = false, retainedId, guardFinished = false, axMs = 0;
  try {
    // One by-value scan, identical transport count on a cheap miss. The slot
    // contains identity references only; no prior layout is used for admission.
    facts = valueOf(await send('Runtime.callFunctionOn', {
      objectId: world.objectId, arguments: [{ value: argument }],
      functionDeclaration: `function (options) {
        const bindings = [];
        const facts = (${fn.toString()})({...options, paintProbe: () => true,
          paintTarget: (element, groupIndex) => bindings.push({element, groupIndex})});
        const key = '__apcFacetPaintPending', previous = this[key];
        if (previous) clearTimeout(previous.timer);
        delete this[key];
        if (bindings.length > 0 && bindings.length <= 128 && facts?.alreadyHeld) {
          const pending = {id:${JSON.stringify(group)},bindings}; this[key] = pending;
          pending.timer = setTimeout(() => { if (this[key] === pending) delete this[key]; }, 3000);
        }
        return facts;
      }`, returnByValue: true, ...callFlags,
    }));
    let admitted = false;
    try { admitted = typeof admit === 'function' && admit(facts) === true; } catch {}
    if (!admitted || !facts?.alreadyHeld) return { facts: decline(facts), hitTestMs: 0, snapshotMs: 0 };
    started = performance.now(); retained = true;
    const pending = await send('Runtime.callFunctionOn', {
      objectId: world.objectId, objectGroup: group,
      functionDeclaration: `function () {
        const key = '__apcFacetPaintPending', pending = this[key];
        if (pending?.id !== ${JSON.stringify(group)}) return null;
        clearTimeout(pending.timer); delete this[key];
        const bindings = pending.bindings, doc = bindings[0].element.ownerDocument;
        if (!doc || bindings.some(binding => binding.element.ownerDocument !== doc)) return null;
        const shadowScopes = () => {
          const roots = [doc];
          for (let i = 0; i < roots.length; i++) {
            for (const element of roots[i].querySelectorAll('*')) if (element.shadowRoot) roots.push(element.shadowRoot);
            if (roots.length > 500) throw new Error('facet mutation scopes incomplete');
          }
          return roots;
        };
        const roots = shadowScopes();
        if (bindings.some(binding => !roots.includes(binding.element.getRootNode()))) return null;
        let dirty = false, expired = false;
        const observer = new MutationObserver(records => { if (records.length) dirty = true; });
        for (const root of roots) observer.observe(root, {subtree:true, childList:true, attributes:true, characterData:true});
        const timer = setTimeout(() => { expired = true; observer.disconnect(); }, 3000);
        bindings.guard = {finish() {
          try {
            const currentRoots = shadowScopes();
            return !dirty && !expired && observer.takeRecords().length === 0
              && doc === document && currentRoots.length === roots.length && currentRoots.every(root => roots.includes(root))
              && bindings.every(binding => binding.element.isConnected && binding.element.ownerDocument === doc
                && roots.includes(binding.element.getRootNode()));
          } finally { observer.disconnect(); clearTimeout(timer); }
        }};
        return bindings;
      }`, returnByValue: false, ...callFlags,
    });
    if (pending?.exceptionDetails || !pending?.result?.objectId) throw new Error('facet snapshot retention unavailable');
    const objectId = retainedId = pending.result.objectId;
    const indices = valueOf(await send('Runtime.callFunctionOn', { objectId,
      functionDeclaration: 'function () { return this["map"](binding => ({groupIndex: binding.groupIndex})); }', returnByValue: true, ...callFlags }));
    if (!Array.isArray(indices) || !indices.length || indices.length > 128) throw new Error('facet snapshot invalid bindings');
    const bindings = [];
    for (let i = 0; i < indices.length; i++) {
      const handle = await send('Runtime.callFunctionOn', { objectId, objectGroup: group,
        functionDeclaration: 'function (i) { return this[i].element; }', arguments: [{ value: i }], returnByValue: false, ...callFlags });
      if (handle?.exceptionDetails || !handle?.result?.objectId) throw new Error('facet snapshot missing control');
      const described = await send('DOM.describeNode', { objectId: handle.result.objectId, depth: 0 });
      if (!Number.isSafeInteger(described?.node?.backendNodeId)) throw new Error('facet snapshot missing identity');
      const binding = { backendNodeId: described.node.backendNodeId, groupIndex: indices[i].groupIndex };
      bindings.push(binding);
    }
    // Paint and reply words come only from this capture. AX reads may veto
    // them, under a document mutation guard covering the whole sequence.
    const snapshot = await send('DOMSnapshot.captureSnapshot', {
      computedStyles: FACET_SNAPSHOT_STYLES, includePaintOrder: true, includeDOMRects: true,
    });
    const plan = prepareFacetSnapshot(snapshot, bindings, facts), priorGroups = [], axCache = new Map();
    let evidence;
    for (const candidate of plan.candidates) {
      const at = performance.now();
      let response;
      try { response = await readFacetAX(plan, candidate.backendNodeId, send, axCache); }
      finally { axMs += performance.now() - at; }
      const checked = validateFacetAX(plan, candidate.backendNodeId, response);
      if (candidate.boundary || checked.hasOtherControl) {
        evidence = { ...response, groupBackendNodeId: candidate.backendNodeId, priorGroups }; break;
      }
      priorGroups.push({ ...response, backendNodeId: candidate.backendNodeId });
    }
    const stable = valueOf(await send('Runtime.callFunctionOn', { objectId,
      functionDeclaration: 'function () { return this.guard.finish(); }', returnByValue: true, ...callFlags }));
    guardFinished = true;
    const certified = certifyFacetAX(plan, { ...evidence, stable });
    return { facts: certified, snapshotMs: performance.now() - started, axMs, hitTestMs: 0 };
  } catch (error) {
    if (facts === undefined) throw error;
    return { facts: decline(facts), snapshotMs: started === undefined ? 0 : performance.now() - started, axMs, hitTestMs: 0 };
  } finally {
    if (retained) {
      let timer;
      try {
        await Promise.race([
          Promise.resolve().then(async () => {
            if (retainedId && !guardFinished) await release('Runtime.callFunctionOn', { objectId: retainedId,
              functionDeclaration: 'function () { return this.guard?.finish(); }', returnByValue: true, ...callFlags }).catch(() => {});
            await release('Runtime.releaseObjectGroup', { objectGroup: group });
          }).catch(() => {}),
          new Promise(resolve => { timer = setTimeout(resolve, 25); }),
        ]);
      } finally { clearTimeout(timer); }
    }
  }
}
