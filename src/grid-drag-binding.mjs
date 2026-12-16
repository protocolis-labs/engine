// Private to this process. The owner preserves the frozen grid object as it adds reply fields.
const bindings = new WeakMap();
export function bindGridDrag(grid, phrase, to, fromCell, toCell) {
  bindings.set(grid, { phrase, to, fromCell, toCell });
}
export function gridDragBinding(grid) {
  return bindings.get(grid);
}
