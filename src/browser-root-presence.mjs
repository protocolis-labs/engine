// Host-only, read-only root PRESENCE, not population closure. Never call a
// driver, evaluate page code, retain a graph, or infer closed-root absence
// from Element.shadowRoot here. Both Chromium drivers use the CDP Node shape.
//
// R3-P / PROOF-SPEC clauses C-SHADOW, CLOSED, REVISION and G5:
// rootPresenceFromGraph consumes one already obtained, fully pierced protocol
// graph plus the host's before/after binding. It is a diagnostic receipt;
// standalone DOM snapshots are NOT an existing final agreeing measurement.
// The runtime's passive rootPresence() therefore reports unavailable today.
// R3 integration must establish a same-transaction producer and pass G5 before
// anything here may be used for certification. No cache or fallback scan.

// `roots` is the cap on AUTHOR shadow roots (open and closed). CERT r4 (director's ruling): a user-agent
// shadow root is the browser's own rendering of a control (a text field's editor, a select's popup, a media
// element's buttons); it can hold no author control, no author root and no author frame. Such roots are
// counted and reported (userAgentRoots) and still walked, but they are not listed as hosts and do not count
// toward the cap on author roots. A closed author root is judged exactly as before.
// CERT9-d-5: 2,048 author roots (was 200), as the proof read's walks: a measured results page held 159 to over
// 200 open roots between loads (one per small component). Bounded still by 60,000 nodes and the closure's deadline.
export const ROOT_PRESENCE_CAPS = Object.freeze({ nodes: 60_000, depth: 400, roots: 2048, frames: 200 });
const BINDING_KEYS = ['pageId', 'frameId', 'documentGeneration', 'navigationEpoch', 'frameTreeEpoch', 'url'];
const integer = value => Number.isSafeInteger(value) && value >= 0;
const id = value => Number.isSafeInteger(value) && value > 0;
const text = value => typeof value === 'string' && value.length > 0;
const freeze = value => {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
};
const origin = value => {
  if (!text(value)) return null;
  try {
    const parsed = new URL(value);
    return parsed.origin === 'null' || !['http:', 'https:'].includes(parsed.protocol) ? null : parsed.origin;
  } catch { return null; }
};
const bound = binding => binding && text(binding.pageId) && text(binding.frameId) && text(binding.url)
  && integer(binding.documentGeneration) && integer(binding.navigationEpoch) && integer(binding.frameTreeEpoch)
  && binding.navigationPending === false;

function receipt(binding = {}) {
  return {
    schema: 'apc-root-presence.v1',
    pageId: text(binding?.pageId) ? binding.pageId : null,
    frameId: text(binding?.frameId) ? binding.frameId : null,
    documentId: null,
    documentGeneration: integer(binding?.documentGeneration) ? binding.documentGeneration : null,
    navigationEpoch: integer(binding?.navigationEpoch) ? binding.navigationEpoch : null,
    frameTreeEpoch: integer(binding?.frameTreeEpoch) ? binding.frameTreeEpoch : null,
    url: text(binding?.url) ? binding.url : null,
    measurementSequence: null, atRead: null,
    hosts: [], frames: [], userAgentRoots: 0,
    available: false, unavailable: true, complete: false,
    capped: false, cap: { ...ROOT_PRESENCE_CAPS }, capsHit: [],
    error: false, scanFailure: false, reasons: [],
    visitedNodes: 0, certificationEligible: false,
    source: 'unavailable',
  };
}

// A stable shape even without a page, driver support or a current graph. The
// empty arrays in this receipt are explicitly NOT an absence observation.
export function unavailableRootPresence(binding = {}) {
  const result = receipt(binding);
  result.reasons.push('no_current_pierced_graph');
  return freeze(result);
}

/**
 * Classify an existing protocol graph; this function performs zero I/O.
 * All arguments are host-owned, never agent assertions or page-provided JSON.
 * before/after: pageId, frameId, documentGeneration, navigationEpoch,
 * frameTreeEpoch (including subframe attach/detach/navigation), full url,
 * navigationPending. A caller must bracket the actual graph read, not its
 * later consumption. current is the host binding at consumption, with its
 * measurementSequence; sequence identifies this read, not a cache sequence.
 * frameOrigins contains protocol-observed effective security origins keyed
 * by frame id; src, documentURL and URL equality are not access witnesses.
 * DOM.describeNode may describe a detached old document. Unlike getDocument,
 * it also requires a protocol-witnessed documentNodeId in all three bindings.
 * Missing/OOPIF documents or unknown origins conservatively fail completion.
 */
export function rootPresenceFromGraph(input = {}) {
  const result = receipt(input?.current ?? input?.after);
  const problem = (reason, error = false) => {
    if (!result.reasons.includes(reason)) result.reasons.push(reason);
    result.error ||= error;
  };
  const capHit = name => {
    result.capped = true;
    if (!result.capsHit.includes(name)) result.capsHit.push(name);
    problem('cap_hit');
  };
  const finish = () => {
    result.complete = result.reasons.length === 0;
    result.available = result.complete;
    result.unavailable = !result.available;
    return freeze(result);
  };
  try {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      problem('malformed_measurement', true); return finish();
    }
    for (const name of Object.keys(ROOT_PRESENCE_CAPS)) {
      const value = input.caps?.[name] ?? ROOT_PRESENCE_CAPS[name];
      if (!integer(value) || value > ROOT_PRESENCE_CAPS[name]) problem('invalid_cap', true);
      else result.cap[name] = value;
    }
    if (input.scanError) { result.scanFailure = true; problem('scan_failure', true); }
    if (input.cached === true || input.throttled === true) problem('not_current');
    if (!bound(input.before) || !bound(input.after) || !bound(input.current) || !text(input.sessionId)
      || !integer(input.sequence) || !Number.isFinite(input.startedAtMs) || !Number.isFinite(input.endedAtMs)
      || !integer(input.current?.measurementSequence)
      || input.startedAtMs > input.endedAtMs || input.clock !== 'host-monotonic-ms') problem('unbound_measurement');
    else {
      if (BINDING_KEYS.some(key => input.before[key] !== input.after[key] || input.after[key] !== input.current[key])) problem('generation_changed');
      if (input.sequence !== input.current.measurementSequence) problem('not_current');
    }
    if (!['DOM.getDocument', 'DOM.describeNode'].includes(input.request?.method)
      || input.request?.params?.depth !== -1 || input.request?.params?.pierce !== true) problem('unpierced_or_partial_request');
    if (!input.root) problem('missing_graph');
    if (result.reasons.length) return finish();
    const root = input.root;
    if (root.nodeType !== 9 || !id(root.backendNodeId) || root.documentURL !== input.after.url) {
      problem('document_mismatch', true); return finish();
    }
    if (input.request.method === 'DOM.describeNode'
      && [input.before, input.after, input.current].some(binding => binding.documentNodeId !== root.backendNodeId)) {
      problem('unbound_document_handle'); return finish();
    }
    result.documentId = `${input.sessionId}:${root.backendNodeId}`;
    result.measurementSequence = input.sequence;
    result.atRead = { clock: input.clock, startedAtMs: input.startedAtMs, endedAtMs: input.endedAtMs };
    result.source = 'diagnostic-pierced-graph';
    const seen = new Set();
    const ancestors = [];
    const array = (node, key) => {
      if (node[key] === undefined) return [];
      if (Array.isArray(node[key])) return node[key];
      problem('malformed_graph', true); return [];
    };
    // CERT9 lane f: `template` is true only for a <template> element's content fragment, reached through its
    // templateContent. The protocol serializes that fragment at depth 0 whatever depth the read asked for
    // (Chromium's DOM agent: childNodeCount stated, children not sent), so its children are never in the graph.
    // The fragment belongs to the template's inert content document: it is not in this document's tree, it is
    // never rendered, its frames never load and nothing in it is read by the in-page reader (whose element walk
    // leaves template contents out, as elementTreeFromGraph does). Such a fragment, with no children sent, is
    // counted (inertTemplateFragments, stated only when there is one) and not walked; it is not a missing-children graph. Any other node whose
    // childNodeCount differs from its children, and a template fragment whose children ARE sent but disagree with
    // its count, still refuse as before.
    const walk = (node, depth, frameId, readable, template = false) => {
      // Optional host deadline for D-311 A1. Diagnostic callers retain their
      // original behavior; a gated acquisition may never accept an overrun.
      if (input.expired?.()) { problem('time_budget'); return; }
      if (result.capped) return;
      if (depth > result.cap.depth) { capHit('depth'); return; }
      if (result.visitedNodes >= result.cap.nodes) { capHit('nodes'); return; }
      if (!node || !id(node.backendNodeId) || !integer(node.nodeType) || !text(node.nodeName)) {
        problem('malformed_graph', true); return;
      }
      if (seen.has(node.backendNodeId)) { problem('duplicate_node', true); return; }
      seen.add(node.backendNodeId);
      result.visitedNodes += 1;
      const children = array(node, 'children');
      if (template && node.nodeType === 11 && node.children === undefined && integer(node.childNodeCount)
        && node.shadowRootType === undefined && node.shadowRoots === undefined && node.contentDocument === undefined) {
        result.inertTemplateFragments = (result.inertTemplateFragments ?? 0) + 1;
        return;
      }
      if (([1, 9, 11].includes(node.nodeType) && !integer(node.childNodeCount))
        || (node.childNodeCount !== undefined && node.childNodeCount !== children.length)) problem('missing_children', true);
      const isFrame = ['IFRAME', 'FRAME'].includes((node.localName ?? node.nodeName).toUpperCase()) || node.contentDocument !== undefined;
      const shadows = array(node, 'shadowRoots');
      for (const shadow of shadows) {
        const rootType = shadow?.shadowRootType;
        // The browser's own control internals: counted, reported, walked below; not an author root.
        if (rootType === 'user-agent') { result.userAgentRoots += 1; continue; }
        if (result.hosts.length >= result.cap.roots) { capHit('roots'); return; }
        const classification = rootType === 'open' || rootType === 'closed' ? rootType : 'unreadable';
        if (!['open', 'closed', 'user-agent'].includes(rootType)) problem('unknown_root_type', true);
        result.hosts.push({
          nodeId: node.backendNodeId, rootNodeId: id(shadow?.backendNodeId) ? shadow.backendNodeId : null,
          frameId, rootType: ['open', 'closed', 'user-agent'].includes(rootType) ? rootType : null,
          classification, readable: readable && rootType === 'open',
          parentNodeId: ancestors.at(-1) ?? null, ancestorNodeIds: [...ancestors],
        });
      }
      let childFrame = frameId;
      let childReadable = readable;
      if (isFrame) {
        if (result.frames.length >= result.cap.frames) { capHit('frames'); return; }
        childFrame = text(node.frameId) ? node.frameId : null;
        const parentOrigin = origin(input.frameOrigins?.[frameId]);
        const childOrigin = origin(input.frameOrigins?.[childFrame]);
        const classification = parentOrigin && childOrigin
          ? parentOrigin === childOrigin ? 'same-origin' : 'cross-origin' : 'unreadable';
        if (!childFrame) problem('missing_frame_id', true);
        if (classification === 'unreadable') problem('unknown_frame_origin');
        if (node.contentDocument?.nodeType !== 9) problem('missing_frame_document');
        childReadable = readable && classification === 'same-origin' && node.contentDocument?.nodeType === 9;
        result.frames.push({ nodeId: node.backendNodeId, frameId: childFrame, parentFrameId: frameId,
          documentNodeId: id(node.contentDocument?.backendNodeId) ? node.contentDocument.backendNodeId : null,
          classification, readable: childReadable,
          parentNodeId: ancestors.at(-1) ?? null, ancestorNodeIds: [...ancestors] });
      }
      ancestors.push(node.backendNodeId);
      for (const child of children) { if (result.capped) break; walk(child, depth + 1, frameId, readable); }
      for (const shadow of shadows) { if (result.capped) break; walk(shadow, depth + 1, frameId, readable && shadow?.shadowRootType === 'open'); }
      if (node.contentDocument) walk(node.contentDocument, depth + 1, childFrame, childReadable);
      if (node.templateContent) walk(node.templateContent, depth + 1, frameId, readable, /^template$/iu.test(node.localName ?? node.nodeName));
      for (const pseudo of array(node, 'pseudoElements')) { if (result.capped) break; walk(pseudo, depth + 1, frameId, readable); }
      // distributedNodes are references, not children; traversing them would
      // duplicate slotted hosts. Their actual children were visited above.
      ancestors.pop();
    };
    walk(root, 0, input.after.frameId, true);
  } catch {
    // Do not expose exception text (which may contain page values).
    result.scanFailure = true; problem('scan_failure', true);
  }
  return finish();
}
