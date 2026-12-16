// Structural metadata from the existing fenced native graph. No browser calls,
// page writes, relevance verdicts, URL matching, or coordinate comparisons.
export function frameBindingsFromGraph(root, frameIds, expired = () => false) {
  const bindings = [], seen = new Set(); let visited = 0;
  const walk = (parent, prefix, shadow = false, depth = 0) => {
    if (expired() || depth > 400 || ++visited > 60_000) return false;
    const children = (Array.isArray(parent?.children) ? parent.children : []).filter(node => node?.nodeType === 1);
    for (const [index, node] of children.entries()) {
      const tag = String(node.localName ?? node.nodeName ?? '').toLowerCase();
      if (!tag) return false;
      const nodeId = [...prefix, `${shadow ? 'shadow:' : ''}${tag}:${index}`];
      if (tag === 'iframe' || tag === 'frame') {
        const frameId = node.frameId;
        if (typeof frameId !== 'string' || !frameId || !frameIds.has(frameId) || seen.has(frameId)) return false;
        seen.add(frameId); bindings.push({ nodeId: nodeId.join('/'), frameId });
      }
      const open = (Array.isArray(node.shadowRoots) ? node.shadowRoots : []).filter(item => item?.shadowRootType === 'open');
      if (open.length > 1 || open.length && !walk(open[0], nodeId, true, depth + 1)) return false;
      if (!walk(node, nodeId, false, depth + 1)) return false;
    }
    return true;
  };
  return walk(root, []) ? bindings : null;
}
