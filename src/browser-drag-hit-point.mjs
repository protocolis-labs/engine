// Runs in the page. A candidate point is usable only when the top hit belongs
// to the requested endpoint. Clipping the search also handles a partly visible box.
export function supportedDragPoint(node, box, accepts, preferred) {
  const doc = node?.ownerDocument ?? document;
  const topHit = (root, x, y) => root.elementFromPoint ? root.elementFromPoint(x, y) : root.elementsFromPoint?.(x, y)?.[0];
  // A document hit can be retargeted to a shadow host. Descend only the
  // target's own root chain, and only when that host really owns the top hit.
  const roots = [];
  for (let root = node?.getRootNode?.(); root?.host; root = root.host.getRootNode?.()) roots.push(root);
  const hitAt = (x, y) => {
    let hit = topHit(doc, x, y);
    for (let at = roots.length - 1; at >= 0; at--) {
      if (hit !== roots[at].host) break;
      hit = topHit(roots[at], x, y);
    }
    return hit;
  };
  const owns = accepts ?? (hit => hit && (hit === node || node.contains(hit)));
  // The sealed gesture can land on an overflowing child, even outside the
  // endpoint's own box. Ask the browser before constraining fallback samples.
  if (preferred) {
    const hit = hitAt(preferred.x, preferred.y);
    if (hit && owns(hit, preferred.x, preferred.y)) return preferred;
  }
  const left = Math.max(0, box.x), top = Math.max(0, box.y);
  const right = Math.min(typeof innerWidth === 'number' ? innerWidth : Infinity, box.x + box.width);
  const bottom = Math.min(typeof innerHeight === 'number' ? innerHeight : Infinity, box.y + box.height);
  if (!(right > left && bottom > top)) return null;
  const middleX = box.x + box.width / 2, middleY = box.y + box.height / 2;
  const at = (x, y) => {
    if (x < left || x >= right || y < top || y >= bottom) return null;
    const hit = hitAt(x, y);
    return hit && owns(hit, x, y) ? { x, y } : null;
  };
  const middle = at(middleX, middleY);
  if (middle) return middle;
  // Progressively subdivide the visible box. This bounds work for holes and
  // occlusion while testing both disconnected edges and concave interiors.
  for (const divisions of [1, 2, 4, 8]) {
    for (let row = 0; row < divisions; row++) {
      for (let column = 0; column < divisions; column++) {
        const point = at(left + (column + 0.5) * (right - left) / divisions,
          top + (row + 0.5) * (bottom - top) / divisions);
        if (point) return point;
      }
    }
  }
  return null;
}
