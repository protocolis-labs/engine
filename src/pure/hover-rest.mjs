// A hover rests where its target is after the page answered the gesture.
// Geometry only: the caller owns the pointer, hit-target check and deadline.
export function hoverRest({ point, box, reasserted = 0 } = {}) {
  if (!point || ![point.x, point.y].every(Number.isFinite)
    || !box || ![box.x, box.y, box.width, box.height].every(Number.isFinite)
    || box.width <= 0 || box.height <= 0 || !Number.isSafeInteger(reasserted)
    || reasserted < 0 || reasserted >= 2) return { again: false };
  return { again: point.x < box.x - 1 || point.x > box.x + box.width + 1
    || point.y < box.y - 1 || point.y > box.y + box.height + 1 };
}
