// Geometry only. The caller owns input, deadlines and identity checks.
export function hoverExit(input = {}) {
  if (input.op !== 'point') return {};
  const { box, viewport, point } = input;
  if (!box || !viewport || !point || ![box.left, box.top, box.right, box.bottom,
    viewport.width, viewport.height, point.y].every(Number.isFinite)
    || viewport.width <= 2 || viewport.height <= 2 || box.right <= box.left || box.bottom <= box.top) return {};
  const left = 1, right = viewport.width - 1, top = 1, bottom = viewport.height - 1;
  const y = Math.max(top, Math.min(bottom, point.y));
  const clampX = x => Math.max(left, Math.min(right, x));
  const targetX = Number.isFinite(point.x) ? point.x : (box.left + box.right) / 2;
  const sides = [clampX(box.left - 8), clampX(box.right + 8)]
    .filter(x => x < box.left || x > box.right)
    .sort((a, b) => Math.abs(a - targetX) - Math.abs(b - targetX));
  if (sides.length) return { point: { x: sides[0], y } };
  const distance = ({ x, y }) => Math.hypot(Math.max(box.left - x, 0, x - box.right), Math.max(box.top - y, 0, y - box.bottom));
  const points = [{ x: left, y: top }, { x: right, y: top }, { x: left, y: bottom }, { x: right, y: bottom }];
  points.sort((a, b) => distance(b) - distance(a));
  return distance(points[0]) > 0 ? { point: points[0] } : {};
}
